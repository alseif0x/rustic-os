// SPDX-License-Identifier: Apache-2.0
//! Dynamic `M112` `RBus` service provider (`service:context-engine`) for `apps/context-srv`.
//!
//! Hosts [`ContextServer`] dispatching `journal_*`, `context_*`, and `graph_*` actions over
//! broker-authorized [`ForwardedCall`] envelopes and provides the Ring-3 `run()` event loop.

mod handlers;
mod schema;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::{
    CallerAuthView, is_coarse_tier_token, is_hard_excluded_path, path_within_scope,
};
use rustic_rbus::{
    CallRequest, CallResponse, ForwardedCall, RBusError, SubjectId, Value, normalize_workspace_path,
};

use crate::context_engine::ContextEngine;
use crate::continuum_rpc::ContinuumRpcRuntime;
use crate::graph::SemanticGraph;
use crate::journal::{
    AttestationKind, CAUSAL_JOURNAL_SCHEMA_VERSION, CausalJournal, CommitPhase, EffectClass,
    JournalActionKind, JournalError, JournalQuery, ObjectRevRef, PrepareOpRequest, PrepareOutcome,
};
use crate::search_rpc::SearchVaultRuntime;

pub use schema::{
    CONTEXT_ENGINE_SERVICE_NAME, CONTEXT_ENGINE_SERVICE_VERSION, context_engine_service_desc,
};

/// Stateful Ring-3 service host for `service:context-engine`.
#[derive(Clone, Debug)]
pub struct ContextServer {
    pub journal: CausalJournal,
    pub context: ContextEngine,
    pub graph: SemanticGraph,
    pub search_vault: SearchVaultRuntime,
    pub continuum: ContinuumRpcRuntime,
    caller_auth_bindings: BTreeMap<SubjectId, CallerAuthView>,
}

impl Default for ContextServer {
    fn default() -> Self {
        Self::new()
    }
}

impl ContextServer {
    /// Creates a new `ContextServer` with journal capture enabled by default for RPC handling.
    pub fn new() -> Self {
        Self {
            journal: CausalJournal::new(true),
            context: ContextEngine::new(),
            graph: SemanticGraph::new(),
            search_vault: SearchVaultRuntime::new(),
            continuum: ContinuumRpcRuntime::new(),
            caller_auth_bindings: BTreeMap::new(),
        }
    }

    /// Creates a `ContextServer` with explicit journal opt-in state.
    pub fn with_journal_capture(capture_enabled: bool) -> Self {
        Self {
            journal: CausalJournal::new(capture_enabled),
            context: ContextEngine::new(),
            graph: SemanticGraph::new(),
            search_vault: SearchVaultRuntime::new(),
            continuum: ContinuumRpcRuntime::new(),
            caller_auth_bindings: BTreeMap::new(),
        }
    }

    /// Binds an authoritative server-side [`CallerAuthView`] to a kernel-authenticated [`SubjectId`].
    pub fn bind_caller_auth(&mut self, subject: SubjectId, auth: CallerAuthView) {
        self.caller_auth_bindings.insert(subject, auth);
    }

    /// Dispatches one broker-authorized [`ForwardedCall`] targeting `service:context-engine`.
    pub fn handle_forwarded_call(&mut self, call: &ForwardedCall, tick: u64) -> CallResponse {
        let req = &call.request;
        if req.service != CONTEXT_ENGINE_SERVICE_NAME {
            return err_resp(RBusError::NotFound, "unknown_service");
        }
        let effective_tick = tick.max(call.tick);
        let caller_auth = match self.resolve_caller_auth(call) {
            Ok(auth) => auth,
            Err(err) => return err_resp(err, "caller_auth_denied"),
        };

        match req.action.as_str() {
            "journal_prepare" => self.handle_journal_prepare(req, &caller_auth, effective_tick),
            "journal_commit" => self.handle_journal_commit(req, &caller_auth, effective_tick),
            "journal_abort" => self.handle_journal_abort(req, &caller_auth, effective_tick),
            "journal_query" => self.handle_journal_query(req, &caller_auth),
            "context_append" => self.handle_context_append(req, &caller_auth, effective_tick),
            "context_query" => self.handle_context_query(req, &caller_auth),
            "context_invalidate" => {
                self.handle_context_invalidate(req, &caller_auth, effective_tick)
            }
            "context_handoff" => self.handle_context_handoff(req, &caller_auth),
            "context_forget" => self.handle_context_forget(req, &caller_auth),
            "graph_link" => self.handle_graph_link(req, &caller_auth, effective_tick),
            "graph_query" => self.handle_graph_query(req, &caller_auth),
            "graph_archive_preview" => self.handle_graph_archive_preview(req, &caller_auth),
            "graph_forget" => self.handle_graph_forget(req, &caller_auth, effective_tick),
            other => self
                .search_vault
                .handle_action(
                    other,
                    req,
                    &caller_auth.space_id,
                    &caller_auth.authorized_scopes,
                    caller_auth.is_admin,
                    effective_tick,
                )
                .or_else(|| {
                    self.continuum
                        .handle_action(other, req, &caller_auth, effective_tick)
                })
                .unwrap_or_else(|| err_resp(RBusError::NotFound, "unknown_action")),
        }
    }

    fn resolve_caller_auth(&self, call: &ForwardedCall) -> Result<CallerAuthView, RBusError> {
        let req = &call.request;
        if let Some(bound) = self.caller_auth_bindings.get(&call.caller_subject) {
            return Ok(bound.clone());
        }

        let space_id = opt_str(req, "space_id")
            .or_else(|| opt_str(req, "workspace_id"))
            .unwrap_or("default");
        let scopes = parse_scopes_arg(req)?;

        if call.caller_is_admin {
            Ok(CallerAuthView::admin(space_id, scopes))
        } else {
            Ok(CallerAuthView::scoped(space_id, scopes))
        }
    }

    pub(super) fn enforce_write_scope(
        &self,
        caller: &CallerAuthView,
        space_id: &str,
        raw_path: &str,
    ) -> Result<(), CallResponse> {
        let norm = normalize_workspace_path(raw_path)
            .map_err(|_| err_resp(RBusError::Invalid, "invalid_path"))?;
        if is_hard_excluded_path(&norm).is_some() {
            return Err(err_resp(RBusError::Denied, "hard_excluded_path"));
        }
        if caller.space_id != space_id {
            return Err(err_resp(RBusError::Denied, "workspace_scope_denied"));
        }
        if caller.is_admin && caller.authorized_scopes.is_empty() {
            return Ok(());
        }
        let allowed = caller.authorized_scopes.iter().any(|s| {
            normalize_workspace_path(s)
                .ok()
                .is_some_and(|scope| scope != "/" && path_within_scope(&norm, &scope))
        });
        if !allowed {
            return Err(err_resp(RBusError::Denied, "scope_not_authorized"));
        }
        Ok(())
    }

    fn handle_journal_prepare(
        &mut self,
        req: &CallRequest,
        caller: &CallerAuthView,
        tick: u64,
    ) -> CallResponse {
        let (Ok(workspace_id), Ok(service), Ok(actor), Ok(object_id), Ok(path), Ok(action_raw)) = (
            req_str(req, "workspace_id"),
            req_str(req, "service"),
            req_str(req, "actor"),
            req_str(req, "object_id"),
            req_str(req, "path"),
            req_str(req, "action_kind"),
        ) else {
            return err_resp(RBusError::Invalid, "missing_journal_prepare_fields");
        };
        let Some(action_kind) = JournalActionKind::parse(action_raw) else {
            return err_resp(RBusError::Invalid, "invalid_action_kind");
        };
        if let Err(resp) = self.enforce_write_scope(caller, workspace_id, path) {
            return resp;
        }

        let effect_class = match opt_str(req, "effect_class") {
            Some(s) => match EffectClass::parse(s) {
                Some(ec) => ec,
                None => return err_resp(RBusError::Invalid, "invalid_effect_class"),
            },
            None => EffectClass::Unknown,
        };
        let attestation = match opt_str(req, "attestation") {
            Some(s) => match AttestationKind::parse(s) {
                Some(a) => a,
                None => return err_resp(RBusError::Invalid, "invalid_attestation"),
            },
            None => AttestationKind::AuthoritativeBoundary,
        };
        let idempotency_key = opt_str(req, "idempotency_key")
            .map(String::from)
            .or_else(|| req.idempotency_key.map(|k| format!("{k}")));

        let preimage_revision = match (
            opt_u64(req, "preimage_rev"),
            opt_str(req, "preimage_sha256"),
        ) {
            (Some(rev), Some(sha)) => Some(ObjectRevRef {
                object_id: String::from(object_id),
                path: String::from(path),
                revision: rev,
                content_sha256: String::from(sha),
            }),
            _ => None,
        };
        let planned_output_revision =
            match (opt_u64(req, "planned_rev"), opt_str(req, "planned_sha256")) {
                (Some(rev), Some(sha)) => Some(ObjectRevRef {
                    object_id: String::from(object_id),
                    path: String::from(path),
                    revision: rev,
                    content_sha256: String::from(sha),
                }),
                _ => None,
            };
        let input_revisions = match parse_rev_list(req, "input_revisions") {
            Ok(list) => list,
            Err(resp) => return resp,
        };

        let prep = PrepareOpRequest {
            explicit_op_id: opt_u64(req, "op_id"),
            intent_id: opt_u64(req, "intent_id"),
            mission_id: opt_u64(req, "mission_id"),
            attempt_id: opt_u64(req, "attempt_id"),
            service: String::from(service),
            actor: String::from(actor),
            workspace_id: String::from(workspace_id),
            object_id: String::from(object_id),
            path: String::from(path),
            old_path: opt_str(req, "old_path").map(String::from),
            action_kind,
            input_revisions,
            preimage_revision,
            planned_output_revision,
            effect_class,
            verifier_ref: opt_str(req, "verifier_ref").map(String::from),
            receipt_id: opt_str(req, "receipt_id").map(String::from),
            attestation,
            tick,
            idempotency_key,
            note: opt_str(req, "note").map(String::from),
        };

        match self.journal.prepare_op(prep) {
            Ok(PrepareOutcome::Prepared {
                op_id,
                deduplicated,
            }) => ok_resp(Value::Map(vec![
                kv("op_id", Value::U64(op_id)),
                kv("deduplicated", Value::Bool(deduplicated)),
                kv("capture_enabled", Value::Bool(true)),
                kv("phase", sv(CommitPhase::Prepared.as_str())),
            ])),
            Ok(PrepareOutcome::CaptureDisabled) => ok_resp(Value::Map(vec![
                kv("capture_enabled", Value::Bool(false)),
                kv("phase", sv("capture_disabled")),
            ])),
            Err(err) => err_resp(map_journal_err(err), err.code()),
        }
    }

    fn handle_journal_commit(
        &mut self,
        req: &CallRequest,
        caller: &CallerAuthView,
        tick: u64,
    ) -> CallResponse {
        let Some(op_id) = opt_u64(req, "op_id") else {
            return err_resp(RBusError::Invalid, "missing_op_id");
        };
        let Some((ws, op_obj, op_path)) = self
            .journal
            .get_operation(op_id)
            .map(|o| (o.workspace_id.clone(), o.object_id.clone(), o.path.clone()))
        else {
            return err_resp(RBusError::NotFound, JournalError::OperationNotFound.code());
        };
        if let Err(resp) = self.enforce_write_scope(caller, &ws, &op_path) {
            return resp;
        }
        let output_rev = match (opt_u64(req, "revision"), opt_str(req, "content_sha256")) {
            (Some(rev), Some(sha)) => Some(ObjectRevRef {
                object_id: opt_str(req, "object_id")
                    .map(String::from)
                    .unwrap_or(op_obj),
                path: opt_str(req, "path").map(String::from).unwrap_or(op_path),
                revision: rev,
                content_sha256: String::from(sha),
            }),
            (None, None) => None,
            _ => return err_resp(RBusError::Invalid, "incomplete_output_revision"),
        };

        match self.journal.commit_op(
            op_id,
            output_rev,
            opt_str(req, "receipt_id").map(String::from),
            opt_str(req, "verifier_ref").map(String::from),
            tick,
        ) {
            Ok(out) => ok_resp(Value::Map(vec![
                kv("op_id", Value::U64(out.op_id)),
                kv("already_committed", Value::Bool(out.already_committed)),
                kv("phase", sv(CommitPhase::Committed.as_str())),
            ])),
            Err(err) => err_resp(map_journal_err(err), err.code()),
        }
    }

    fn handle_journal_abort(
        &mut self,
        req: &CallRequest,
        caller: &CallerAuthView,
        tick: u64,
    ) -> CallResponse {
        let Some(op_id) = opt_u64(req, "op_id") else {
            return err_resp(RBusError::Invalid, "missing_op_id");
        };
        let Some((ws, op_path)) = self
            .journal
            .get_operation(op_id)
            .map(|o| (o.workspace_id.clone(), o.path.clone()))
        else {
            return err_resp(RBusError::NotFound, JournalError::OperationNotFound.code());
        };
        if let Err(resp) = self.enforce_write_scope(caller, &ws, &op_path) {
            return resp;
        }
        match self.journal.abort_op(op_id, opt_str(req, "reason"), tick) {
            Ok(()) => ok_resp(Value::Map(vec![
                kv("op_id", Value::U64(op_id)),
                kv("phase", sv(CommitPhase::Aborted.as_str())),
            ])),
            Err(err) => err_resp(map_journal_err(err), err.code()),
        }
    }

    fn handle_journal_query(&self, req: &CallRequest, caller: &CallerAuthView) -> CallResponse {
        let commit_phase = match opt_str(req, "commit_phase") {
            Some(s) => match CommitPhase::parse(s) {
                Some(p) => Some(p),
                None => return err_resp(RBusError::Invalid, "invalid_commit_phase"),
            },
            None => None,
        };
        let query = JournalQuery {
            workspace_id: opt_str(req, "workspace_id").map(String::from),
            path_prefix: opt_str(req, "path_prefix").map(String::from),
            commit_phase,
            intent_id: opt_u64(req, "intent_id"),
            mission_id: opt_u64(req, "mission_id"),
            limit: opt_u64(req, "limit").and_then(|v| usize::try_from(v).ok()),
        };
        let ops = self.journal.query_operations(&query, caller);
        let gaps = self
            .journal
            .query_gaps(query.workspace_id.as_deref(), caller);
        let uninst = self
            .journal
            .query_uninstrumented_writes(query.workspace_id.as_deref(), caller);
        let encoded_ops: Vec<Value> = ops
            .iter()
            .map(|op| {
                Value::Map(vec![
                    kv("op_id", Value::U64(op.op_id)),
                    kv("workspace_id", sv(&op.workspace_id)),
                    kv("object_id", sv(&op.object_id)),
                    kv("path", sv(&op.path)),
                    kv("service", sv(&op.service)),
                    kv("actor", sv(&op.actor)),
                    kv("action_kind", sv(op.action_kind.as_str())),
                    kv("effect_class", sv(op.effect_class.as_str())),
                    kv("attestation", sv(op.attestation.as_str())),
                    kv("commit_phase", sv(op.commit_phase.as_str())),
                    kv("tick", Value::U64(op.tick)),
                ])
            })
            .collect();

        ok_resp(Value::Map(vec![
            kv("schema_version", sv(CAUSAL_JOURNAL_SCHEMA_VERSION)),
            kv("count", Value::U64(encoded_ops.len() as u64)),
            kv("operations", Value::List(encoded_ops)),
            kv("gap_count", Value::U64(gaps.len() as u64)),
            kv("uninstrumented_count", Value::U64(uninst.len() as u64)),
        ]))
    }
}

/// Real Ring-3 dynamic `RBus` daemon loop for `/bin/context-srv.elf`.
#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub fn run(rbus_ep: u64, _arg_vmo: u64, _arg_len: u64) -> u64 {
    use rustic_sdk::rbus::RBusClient;
    use rustic_sdk::runtime;

    if rbus_ep == 0 {
        return 1;
    }
    let Ok(mut client) = RBusClient::connect(rbus_ep) else {
        return 2;
    };
    let desc = context_engine_service_desc();
    if client.register_service(&desc).is_err() {
        return 3;
    }

    let mut server = ContextServer::new();
    loop {
        match client.poll_forward() {
            Ok(Some(call)) => {
                let tick = runtime::clock();
                let resp = server.handle_forwarded_call(&call, tick);
                if client.complete_forward(call.forward_id, &resp).is_err() && client.is_closed() {
                    break;
                }
            }
            Ok(None) => {
                if client.is_closed() {
                    break;
                }
                let token = client.endpoint_token();
                if token == 0 {
                    break;
                }
                match runtime::wait_set(&[token], 10) {
                    Ok(()) | Err(runtime::Error::WouldBlock) => {}
                    Err(_) => {
                        if client.is_closed() {
                            break;
                        }
                    }
                }
            }
            Err(_) => {
                if client.is_closed() {
                    break;
                }
            }
        }
    }

    let _ = client.unregister_service(CONTEXT_ENGINE_SERVICE_NAME);
    0
}

pub(super) fn kv(key: &str, value: Value) -> (String, Value) {
    (String::from(key), value)
}

pub(super) fn sv(s: &str) -> Value {
    Value::Str(String::from(s))
}

pub(super) fn str_list(items: &[String]) -> Value {
    Value::List(items.iter().map(|s| Value::Str(s.clone())).collect())
}

pub(super) fn ok_resp(payload: Value) -> CallResponse {
    CallResponse {
        status: Ok(()),
        new_version: None,
        payload,
        audit_seq: 0,
    }
}

pub(super) fn err_resp(err: RBusError, code: &str) -> CallResponse {
    CallResponse {
        status: Err(err),
        new_version: None,
        payload: Value::Map(vec![kv("error", sv(code))]),
        audit_seq: 0,
    }
}

pub(super) fn req_str<'a>(req: &'a CallRequest, key: &str) -> Result<&'a str, ()> {
    req.arg(key).and_then(Value::as_str).ok_or(())
}

pub(super) fn opt_str<'a>(req: &'a CallRequest, key: &str) -> Option<&'a str> {
    req.arg(key).and_then(Value::as_str)
}

pub(super) fn opt_u64(req: &CallRequest, key: &str) -> Option<u64> {
    req.arg(key).and_then(Value::as_u64)
}

pub(super) fn opt_bool(req: &CallRequest, key: &str) -> Option<bool> {
    req.arg(key).and_then(Value::as_bool)
}

pub(super) fn split_csv_arg(req: &CallRequest, key: &str) -> Vec<String> {
    match req.arg(key) {
        Some(Value::List(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(String::from)
            .collect(),
        Some(Value::Str(s)) => s
            .split(',')
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(String::from)
            .collect(),
        _ => Vec::new(),
    }
}

fn parse_scopes_arg(req: &CallRequest) -> Result<Vec<String>, RBusError> {
    let raw_list = split_csv_arg(req, "authorized_scopes");
    let mut out = Vec::new();
    for raw in raw_list {
        if is_coarse_tier_token(&raw) {
            return Err(RBusError::Denied);
        }
        let norm = normalize_workspace_path(&raw)?;
        if norm == "/" || is_hard_excluded_path(&norm).is_some() {
            return Err(RBusError::Denied);
        }
        out.push(norm);
    }
    Ok(out)
}

fn parse_rev_list(req: &CallRequest, key: &str) -> Result<Vec<ObjectRevRef>, CallResponse> {
    let raw_items = split_csv_arg(req, key);
    let mut out = Vec::with_capacity(raw_items.len());
    for entry in raw_items {
        let parts: Vec<&str> = entry.split('|').collect();
        if parts.len() != 4 {
            return Err(err_resp(RBusError::Invalid, "invalid_input_revision_ref"));
        }
        let Ok(revision) = parts[2].parse::<u64>() else {
            return Err(err_resp(RBusError::Invalid, "invalid_input_revision_num"));
        };
        out.push(ObjectRevRef {
            object_id: String::from(parts[0]),
            path: String::from(parts[1]),
            revision,
            content_sha256: String::from(parts[3]),
        });
    }
    Ok(out)
}

const fn map_journal_err(err: JournalError) -> RBusError {
    match err {
        JournalError::OperationNotFound => RBusError::NotFound,
        JournalError::ExcludedOrSecretForbidden | JournalError::CoarseTierForbidden => {
            RBusError::Denied
        }
        JournalError::DuplicateOpId | JournalError::InvalidTransition => RBusError::Conflict,
        JournalError::StoreFull => RBusError::Full,
        _ => RBusError::Invalid,
    }
}
