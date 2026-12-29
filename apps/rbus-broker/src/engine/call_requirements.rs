// SPDX-License-Identifier: Apache-2.0
//! What a service call needs before it may run (`ADR-0002`).
//!
//! A call names its target in its own arguments, so the schema's `required_action` on one scope
//! is not always enough: a rename also touches a destination, a sandbox reads its whole scope
//! with broker rights, and a click may land in somebody else's window. This module lists every
//! `(scope, actions)` pair a non-administrator must hold live, all confirmed by the same
//! single-use ticket, and the label a human sees when approving that ticket.

use super::ui_ops::{require_u32_arg, require_window_id_arg, ui_action_label};
use super::*;
use crate::mission::{MissionState, parse_branch_id_from_vfs_path, path_within_scope};
use crate::open_file_ops::{is_launchable, open_path_arg};
use crate::pty::pty_spawn_target;
use crate::workflow::{MAX_PLAN_STEPS, PlanStep};
use crate::workflow_ops::{is_reserved_snapshot_name, parse_request_plan_steps};
use rustic_rbus::ActionMask;

/// Longest escaped `ui.action` argument a ticket carries, so the approver sees all of it.
const MAX_TICKET_ARG_BYTES: usize = 160;

/// Arguments that decide what a `pkg.*` call installs, removes or trusts.
const PKG_LABEL_ARGS: [&str; 8] = [
    "path",
    "name",
    "pkg_name",
    "snapshot",
    "host",
    "index_path",
    "dest",
    "pubkey_path",
];

/// Outcome of a permitted call, consumed by [`BrokerEngine::handle_call`].
pub(super) struct CallAuthorization {
    pub(super) grant_id: Option<GrantId>,
    pub(super) consumed_approval_id: Option<u64>,
    pub(super) idempotent_replay: Option<CallResponse>,
    pub(super) resource_label: String,
    pub(super) raw_path: String,
}

/// Every right a call needs plus the resource label used for its ticket and audit records.
pub(crate) struct CallRequirements {
    pub(crate) label: String,
    pub(crate) needed: Vec<(ResourceScope, ActionMask)>,
    pub(crate) force_confirmation: bool,
}

impl CallRequirements {
    pub(crate) fn new(label: String, scope: ResourceScope, required_action: ActionMask) -> Self {
        Self {
            label,
            needed: vec![(scope, required_action)],
            force_confirmation: false,
        }
    }

    /// The caller must hold `actions` over the workspace path `scope`.
    fn also(mut self, scope: &str, actions: ActionMask) -> Self {
        self.needed
            .push((ResourceScope::Workspace(String::from(scope)), actions));
        self
    }

    /// The caller must read everything the broker reads for it inside `scope`.
    fn also_read(self, scope: &str) -> Self {
        self.also(scope, ActionMask::READ)
    }

    fn labelled(mut self, label: String) -> Self {
        self.label = label;
        self
    }
}

/// Label naming both ends of a rename or an archive operation; quoting keeps the two paths unambiguous.
pub(super) fn rename_label(source: &str, dest: &str) -> String {
    format!("{source:?} -> {dest:?}")
}

/// Workspace scope of a new mission or workflow (`scope` argument, default `/work`).
pub(crate) fn sandbox_scope_arg(req: &CallRequest) -> Result<String, ExecFailure> {
    let raw = optional_str_arg(req, "scope")?.unwrap_or("/work");
    normalize_workspace_path(raw).map_err(ExecFailure::from_err)
}

impl<F: BrokerFs> BrokerEngine<F> {
    /// Authorizes `req` for `caller`. Only a live approved ticket for this exact
    /// call, arguments included, confirms a [`rustic_rbus::ConfirmationPolicy::Required`]
    /// grant; it is consumed once every requirement holds. `Err` is the recorded refusal.
    pub(super) fn authorize_call(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        required_action: ActionMask,
        call_hash: Option<[u8; 32]>,
        tick: u64,
    ) -> Result<CallAuthorization, CallResponse> {
        let (scope, base_label, raw_path) = match resolve_scope(caller, req) {
            Ok(resolved) => resolved,
            Err(err) => {
                let failure = ExecFailure::from_err(err);
                return Err(self.refuse_call(caller, req, &req.resource, failure, tick));
            }
        };
        if caller.is_admin {
            let idempotent_replay = req
                .idempotency_key
                .zip(call_hash)
                .and_then(|(key, hash)| self.lookup_idempotency(caller.subject, key, hash));
            return Ok(CallAuthorization {
                grant_id: None,
                consumed_approval_id: None,
                idempotent_replay,
                resource_label: base_label,
                raw_path,
            });
        }

        if !caller.is_admin
            && let Some((run_id, _, _, _)) = self.runs.active_run_for_pid(caller.subject.pid)
        {
            if self.runs.get(run_id).is_some_and(|r| r.kill_requested) {
                return Err(self.refuse_call(
                    caller,
                    req,
                    &base_label,
                    ExecFailure::with_detail(RBusError::Revoked, "run_stop_enforced"),
                    tick,
                ));
            }
            let permitted = matches!(
                (req.service.as_str(), req.action.as_str()),
                ("run", "append_output")
                    | (
                        "vfs",
                        "read"
                            | "write"
                            | "list"
                            | "stat"
                            | "mkdir"
                            | "unlink"
                            | "rmdir"
                            | "rename"
                    )
            );
            if !permitted {
                return Err(self.refuse_call(
                    caller,
                    req,
                    &base_label,
                    denied("run_worker_sandbox_denied"),
                    tick,
                ));
            }
        }

        if !caller.is_admin && self.agent_sessions.is_subject_stopping(caller.subject) {
            return Err(self.refuse_call(
                caller,
                req,
                &base_label,
                ExecFailure::with_detail(RBusError::Revoked, "agent_session_stopping"),
                tick,
            ));
        }
        if !caller.is_admin
            && req.service == "agent"
            && matches!(
                req.action.as_str(),
                "session_info" | "session_list" | "session_stop"
            )
            && let Some(active_sid) = self.active_agent_session_id(caller.subject)
        {
            if let Some(req_sid) = req
                .arg("session_id")
                .and_then(Value::as_u64)
                .filter(|&id| id > 0)
                && req_sid != active_sid
            {
                return Err(self.refuse_call(
                    caller,
                    req,
                    &base_label,
                    denied("agent_session_mismatch"),
                    tick,
                ));
            }
            let idempotent_replay = req
                .idempotency_key
                .zip(call_hash)
                .and_then(|(key, hash)| self.lookup_idempotency(caller.subject, key, hash));
            return Ok(CallAuthorization {
                grant_id: None,
                consumed_approval_id: None,
                idempotent_replay,
                resource_label: base_label,
                raw_path,
            });
        }

        if !caller.is_admin
            && ((req.service == "approval" && matches!(req.action.as_str(), "wait" | "request"))
                || (req.service == "agent"
                    && matches!(
                        req.action.as_str(),
                        "grants" | "pair_request" | "pair_poll" | "pair_cancel"
                    )))
        {
            let idempotent_replay = req
                .idempotency_key
                .zip(call_hash)
                .and_then(|(key, hash)| self.lookup_idempotency(caller.subject, key, hash));
            return Ok(CallAuthorization {
                grant_id: None,
                consumed_approval_id: None,
                idempotent_replay,
                resource_label: base_label,
                raw_path,
            });
        }
        if !caller.is_admin && req.service == "mission" && req.action == "wait" {
            let caller_sid = self.active_agent_session_id(caller.subject);
            if let Some(m) = self.missions.resolve_request_target_for_session(
                req,
                caller.subject,
                caller_sid,
                false,
            ) && self.caller_owns_mission(caller, m)
            {
                let idempotent_replay = req
                    .idempotency_key
                    .zip(call_hash)
                    .and_then(|(key, hash)| self.lookup_idempotency(caller.subject, key, hash));
                return Ok(CallAuthorization {
                    grant_id: None,
                    consumed_approval_id: None,
                    idempotent_replay,
                    resource_label: format!("mission/{}@{}", m.id, m.scope),
                    raw_path,
                });
            }
        }

        let subject = caller.subject;
        let base = CallRequirements {
            label: base_label.clone(),
            needed: vec![(scope.clone(), required_action)],
            force_confirmation: false,
        };
        let CallRequirements {
            label,
            needed,
            force_confirmation,
        } = match self.call_requirements(caller, req, &raw_path, base, tick) {
            Ok(requirements) => requirements,
            Err(failure) => {
                // Only a caller holding the base right learns why its target is refused.
                let failure = self
                    .authority
                    .authorize(subject, &scope, required_action, tick, true)
                    .map_or_else(ExecFailure::from_err, |_| failure);
                let label = match (req.service.as_str(), window_target_label(req)) {
                    ("ui", Ok(target)) => target,
                    _ => base_label,
                };
                return Err(self.refuse_call(caller, req, &label, failure, tick));
            }
        };

        let mut grant_id = None;
        let mut all_grants = Vec::new();
        let mut asking = Vec::new();
        for (scope, actions) in &needed {
            let allowed_by = |confirmed| {
                self.authority
                    .authorize(subject, scope, *actions, tick, confirmed)
            };
            let granted = match allowed_by(false) {
                Err(RBusError::ConfirmationRequired) => {
                    allowed_by(true).inspect(|id| asking.push(*id))
                }
                other => other,
            };
            match granted {
                Ok(id) => {
                    grant_id = grant_id.or(Some(id));
                    if !all_grants.contains(&id) {
                        all_grants.push(id);
                    }
                }
                Err(err) => {
                    let failure = ExecFailure::from_err(err);
                    return Err(self.refuse_call(caller, req, &label, failure, tick));
                }
            }
        }
        if force_confirmation {
            for id in all_grants {
                if !asking.contains(&id) {
                    asking.push(id);
                }
            }
        }
        // Check idempotent replay AFTER verifying live grants but BEFORE consuming any
        // approved single-use ticket (or queueing a duplicate pending ticket on retry).
        if let Some((key, hash)) = req.idempotency_key.zip(call_hash)
            && let Some(cached) = self.lookup_idempotency(subject, key, hash)
        {
            return Ok(CallAuthorization {
                grant_id,
                consumed_approval_id: None,
                idempotent_replay: Some(cached),
                resource_label: label,
                raw_path,
            });
        }
        let ticket = match self
            .find_approved_ticket_checked(caller, req, &label, &raw_path, &asking, tick)
        {
            Ok(found) => found,
            Err(failure) => return Err(self.refuse_call(caller, req, &label, failure, tick)),
        };
        if ticket.is_none() && !asking.is_empty() {
            return Err(self.request_confirmation(caller, req, &label, &raw_path, asking, tick));
        }
        let consumed_approval_id = ticket.map(|(idx, is_once)| {
            let id = self.approvals[idx].exact.id;
            if is_once {
                let _ = self.approvals[idx].exact.mark_executed(0, tick);
                self.approvals[idx].exact.executed_audit_seq = None;
                self.approvals[idx].drop_secret_payload();
            }
            id
        });
        Ok(CallAuthorization {
            grant_id,
            consumed_approval_id,
            idempotent_replay: None,
            resource_label: label,
            raw_path,
        })
    }

    fn refuse_call(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        label: &str,
        failure: ExecFailure,
        tick: u64,
    ) -> CallResponse {
        let audit_seq = self.record_audit(
            tick,
            caller.subject,
            None,
            &req.service,
            &req.action,
            label,
            AuditOutcome::from_error(failure.error),
            failure.detail,
        );
        CallResponse {
            status: Err(failure.error),
            new_version: failure.new_version,
            payload: failure.payload,
            audit_seq,
        }
    }

    /// Queues (or finds) the pending ticket for this call and reports its id.
    fn request_confirmation(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        label: &str,
        raw_path: &str,
        asking: Vec<GrantId>,
        tick: u64,
    ) -> CallResponse {
        let queued = self.enqueue_pending_approval(caller, req, label, raw_path, asking, tick);
        let approval_id = match queued {
            Ok(id) => id,
            Err(failure) => return self.refuse_call(caller, req, label, failure, tick),
        };
        let (digest, expires_tick, precondition) = self
            .approvals
            .iter()
            .find(|r| r.exact.id == approval_id)
            .map(|r| {
                (
                    r.exact.request_digest_hex.clone(),
                    r.exact.expires_tick,
                    crate::approval_exec::encode_precondition(r.exact.precondition.as_ref()),
                )
            })
            .unwrap_or_else(|| (String::new(), tick, Value::Null));
        let audit_seq = self.record_audit(
            tick,
            caller.subject,
            None,
            &req.service,
            &req.action,
            label,
            AuditOutcome::from_error(RBusError::ConfirmationRequired),
            &format!("approval_id={approval_id}"),
        );
        CallResponse {
            status: Err(RBusError::ConfirmationRequired),
            new_version: None,
            payload: Value::Map(vec![
                (String::from("approval_id"), Value::U64(approval_id)),
                (String::from("state"), Value::Str(String::from("pending"))),
                (String::from("status"), Value::Str(String::from("pending"))),
                (String::from("request_digest"), Value::Str(digest)),
                (String::from("expires_tick"), Value::U64(expires_tick)),
                (String::from("precondition"), precondition),
            ]),
            audit_seq,
        }
    }

    /// Extends `base` with the rights implied by the target a non-administrator names.
    /// Targets that do not exist add nothing; their handler reports the error.
    pub(crate) fn call_requirements(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        raw_path: &str,
        base: CallRequirements,
        tick: u64,
    ) -> Result<CallRequirements, ExecFailure> {
        match (req.service.as_str(), req.action.as_str()) {
            ("vfs", "read" | "list" | "stat" | "tar_list")
                if is_vfs_mission_call(req, raw_path) =>
            {
                self.vfs_mission_requirements(caller, req, raw_path, false, base)
            }
            (
                "vfs",
                "write" | "mkdir" | "unlink" | "rmdir" | "rename" | "tar_create" | "tar_extract",
            ) if is_vfs_mission_call(req, raw_path) => {
                self.vfs_mission_requirements(caller, req, raw_path, true, base)
            }
            ("vfs", "write") => {
                let Some(content) = content_label(req) else {
                    return Ok(base);
                };
                let label = format!("{:?} ({content})", base.label);
                Ok(base.labelled(label))
            }
            ("vfs", "rename") => {
                let source = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
                let dest = path_arg(req, "dest")?;
                Ok(base
                    .labelled(rename_label(&source, &dest))
                    .also(&dest, ActionMask::CREATE | ActionMask::WRITE))
            }
            ("vfs", "tar_create") => {
                let archive = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
                let source = path_arg(req, "source")?;
                Ok(base
                    .labelled(rename_label(&source, &archive))
                    .also_read(&source))
            }
            ("vfs", "tar_extract") => {
                let dest = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
                let archive = path_arg(req, "archive")?;
                Ok(base
                    .labelled(rename_label(&archive, &dest))
                    .also_read(&archive))
            }
            ("snap", "create" | "rollback" | "delete") => {
                let name = require_str_arg(req, "name")?;
                let label = format!("snap:{} {name:?} on {:?}", req.action, base.label);
                Ok(base.labelled(label))
            }
            ("pkg", action) => {
                let mut reqs = base.labelled(pkg_label(req));
                if action == "remove" {
                    reqs.needed.push((
                        ResourceScope::Service(String::from("pkg")),
                        ActionMask::ADMIN,
                    ));
                } else if action == "upgrade_diff"
                    && let Some(raw_pkg) = optional_str_arg(req, "path")?
                {
                    let pkg_path =
                        normalize_workspace_path(raw_pkg).map_err(ExecFailure::from_err)?;
                    reqs = reqs.also_read(&pkg_path);
                }
                if matches!(action, "repo_list" | "check_update") {
                    let pkg_scope = ResourceScope::Service(String::from("pkg"));
                    let net_scope = ResourceScope::Service(String::from("net"));
                    if self
                        .authority
                        .authorize(caller.subject, &pkg_scope, ActionMask::ADMIN, tick, false)
                        .is_ok()
                    {
                        reqs.needed.push((pkg_scope, ActionMask::ADMIN));
                    } else if self
                        .authority
                        .authorize(caller.subject, &net_scope, ActionMask::READ, tick, false)
                        .is_ok()
                    {
                        reqs.needed.push((net_scope, ActionMask::READ));
                    } else if self
                        .authority
                        .authorize(caller.subject, &pkg_scope, ActionMask::ADMIN, tick, true)
                        .is_ok()
                    {
                        reqs.needed.push((pkg_scope, ActionMask::ADMIN));
                    } else {
                        reqs.needed.push((net_scope, ActionMask::READ));
                    }
                }
                if let Some(raw_pk) = optional_str_arg(req, "pubkey_path")? {
                    let pk_path =
                        normalize_workspace_path(raw_pk).map_err(ExecFailure::from_err)?;
                    if pk_path != DEFAULT_PKG_PUBKEY_PATH {
                        reqs.needed.push((
                            ResourceScope::Service(String::from("pkg")),
                            ActionMask::ADMIN,
                        ));
                        reqs = reqs.also_read(&pk_path);
                    }
                }
                Ok(reqs)
            }
            ("sys", "launch_app") => {
                let app = require_str_arg(req, "app")?.trim();
                Ok(base.labelled(format!("sys:launch:{app:?}")))
            }
            ("sys", "private_mode") => {
                let mut reqs = base;
                if [
                    "enabled",
                    "suppress_optional_index",
                    "suppress_context_deltas",
                ]
                .iter()
                .any(|key| arg_is_present(req, key))
                {
                    reqs.needed.push((
                        ResourceScope::Service(String::from("sys")),
                        ActionMask::ADMIN,
                    ));
                }
                Ok(reqs)
            }
            ("sys", "repair_diagnose") => {
                let mut reqs = base;
                let op = req.arg("op").and_then(Value::as_str).unwrap_or("diagnose");
                if op == "apply" {
                    reqs.needed.push((
                        ResourceScope::Service(String::from("sys")),
                        ActionMask::ADMIN,
                    ));
                }
                Ok(reqs.labelled(format!("sys:repair_diagnose:{op}")))
            }
            ("sys", "resource_profile_set") => {
                let p = req.arg("profile").and_then(Value::as_str).unwrap_or("?");
                Ok(base.labelled(format!("sys:resource_profile:{p}")))
            }
            ("sys", "resource_budget_reserve" | "resource_budget_reconcile") => {
                let sc = req.arg("scope").and_then(Value::as_str).unwrap_or("res");
                Ok(base.labelled(format!("sys:{}:{sc}", req.action)))
            }
            ("sys", "cred_vault_op") => {
                let mut reqs = base;
                let op = req.arg("op").and_then(Value::as_str).unwrap_or("status");
                if !matches!(op, "status" | "list" | "diagnostics") {
                    reqs.needed.push((
                        ResourceScope::Service(String::from("sys")),
                        ActionMask::WRITE,
                    ));
                }
                Ok(reqs.labelled(format!("sys:cred_vault_op:{op}")))
            }
            ("sys", "compat_doctor_scan" | "passport_preview" | "trial_plan" | "recipe_verify") => {
                crate::migration_ops::migration_call_requirements(req, base)
            }
            (
                "sys",
                "exit_export_preview" | "exit_export_run" | "rcapsule_pack" | "rcapsule_inspect",
            ) => crate::portability_ops::portability_call_requirements(req, base),
            (
                "sys",
                "record_store_op"
                | "live_component_sync"
                | "morph_layout_apply"
                | "ambient_panel_status",
            ) => crate::composable_ops::composable_call_requirements(req, base),
            ("sys", a) if crate::local_intel_ops::is_local_intel_action(a) => {
                crate::local_intel_ops::local_intel_call_requirements(req, base)
            }
            ("sys", a) if crate::runtime_twin_ops::is_runtime_twin_action(a) => {
                crate::runtime_twin_ops::runtime_twin_call_requirements(req, base)
            }
            ("sys", a) if crate::studio_ops::is_studio_action(a) => {
                crate::studio_ops::studio_call_requirements(req, base)
            }
            ("pty", "spawn") => {
                let (program, path) = pty_spawn_target(req)?;
                Ok(base.labelled(format!("pty:spawn:{program} {path:?}")).also(
                    &path,
                    ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE,
                ))
            }
            ("ui", "screenshot") => {
                let dest = self.screenshot_path(req)?;
                Ok(base
                    .labelled(format!("ui:screenshot -> {dest:?}"))
                    .also(&dest, ActionMask::WRITE))
            }
            ("sys", "open_file") => {
                let path = open_path_arg(req)?;
                let mut reqs = base.labelled(format!("sys:open:{path}")).also_read(&path);
                if is_launchable(&path) {
                    reqs.needed.push((
                        ResourceScope::Service(String::from("sys")),
                        ActionMask::EXEC,
                    ));
                }
                Ok(reqs)
            }
            ("ui", "action" | "activate" | "resize" | "focus_next") => {
                self.window_requirements(caller, req, base)
            }
            ("ui", "tree") => {
                let window_id = require_window_id_arg(req)?;
                let ui = self.ui.as_deref_mut().ok_or_else(|| {
                    ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable")
                })?;
                let owner_pid = ui
                    .list_windows()
                    .map_err(ExecFailure::from_ui)?
                    .into_iter()
                    .find(|window| window.id == window_id)
                    .map(|window| window.owner_pid)
                    .ok_or_else(|| ExecFailure::from_err(RBusError::NotFound))?;
                if self.admin_pids.contains(&owner_pid) {
                    return Err(denied("admin_window"));
                }
                Ok(base.labelled(format!("ui:window:{window_id}/tree")))
            }
            ("ui", "capture") => {
                let window_id = require_window_id_arg(req)?;
                let ui = self.ui.as_deref_mut().ok_or_else(|| {
                    ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable")
                })?;
                let owner_pid = ui
                    .list_windows()
                    .map_err(ExecFailure::from_ui)?
                    .into_iter()
                    .find(|window| window.id == window_id)
                    .map(|window| window.owner_pid)
                    .ok_or_else(|| ExecFailure::from_err(RBusError::NotFound))?;
                if self.admin_pids.contains(&owner_pid) {
                    return Err(denied("admin_window"));
                }
                if owner_pid != caller.subject.pid {
                    return Err(ExecFailure {
                        error: RBusError::Denied,
                        detail: "capture_unauthorized",
                        new_version: None,
                        payload: Value::Str(String::from("capture_unauthorized")),
                    });
                }
                Ok(base.labelled(format!("ui:window:{window_id}/capture")))
            }
            ("ui", "keymap") => {
                let mut reqs = base;
                if arg_is_present(req, "layout") {
                    reqs.needed.push((
                        ResourceScope::Service(String::from("ui")),
                        ActionMask::ADMIN,
                    ));
                }
                Ok(reqs)
            }
            ("ui", "theme") => {
                let mut reqs = base;
                if arg_is_present(req, "mode") {
                    reqs.needed.push((
                        ResourceScope::Service(String::from("ui")),
                        ActionMask::ADMIN,
                    ));
                }
                Ok(reqs)
            }
            ("ui", "monitors") => {
                let mut reqs = base;
                if ["secondary", "width", "height", "scale_pct"]
                    .iter()
                    .any(|key| arg_is_present(req, key))
                {
                    reqs.needed.push((
                        ResourceScope::Service(String::from("ui")),
                        ActionMask::ADMIN,
                    ));
                }
                Ok(reqs)
            }
            ("ui", "experience_profile") => {
                let mut reqs = base;
                let op = req.arg("op").and_then(Value::as_str).unwrap_or("query");
                let preview =
                    op == "preview" || matches!(req.arg("preview"), Some(Value::Bool(true)));
                if !preview
                    && (matches!(op, "apply" | "reset")
                        || arg_is_present(req, "layout")
                        || arg_is_present(req, "preset"))
                {
                    reqs.needed.push((
                        ResourceScope::Service(String::from("ui")),
                        ActionMask::WRITE,
                    ));
                }
                Ok(reqs)
            }
            // The desktop shell itself: the approval counter, do-not-disturb, what covers the
            // screen, global focus announcements, and where every window goes, those of
            // administrators included.
            (
                "ui",
                "set_telemetry"
                | "shell_overlay"
                | "tiling"
                | "a11y_log"
                | "trusted_prompt_show"
                | "trusted_prompt_poll"
                | "trusted_prompt_dismiss",
            ) => Err(denied("admin_required")),
            ("keyring", _) => {
                let scope = req.arg("scope").and_then(Value::as_str).unwrap_or("user");
                let label = match (
                    req.arg("app").and_then(Value::as_str),
                    req.arg("key").and_then(Value::as_str),
                ) {
                    (Some(app), Some(key)) => format!("keyring:{scope}:{app}:{key}"),
                    (Some(app), None) => format!("keyring:{scope}:{app}"),
                    _ => base.label.clone(),
                };
                Ok(base.labelled(label))
            }
            ("mission", "open" | "create") => {
                let scope = sandbox_scope_arg(req)?;
                Ok(base
                    .labelled(format!("mission:open@{scope}"))
                    .also_read(&scope))
            }
            (
                "mission",
                "status" | "step" | "diff" | "submit" | "merge" | "refresh" | "discard" | "abandon"
                | "suspend" | "wait",
            ) => self.mission_requirements(caller, req, base),
            ("run", "start") => self.run_start_requirements(caller, req, base),
            ("workflow", "add_rule") => Ok(base.also_read(raw_path)),
            ("workflow", "define") => {
                let name = require_str_arg(req, "name")?;
                let scope = sandbox_scope_arg(req)?;
                if let Some(def) = self.workflows.get_def(name)
                    && def.owner != caller.subject
                {
                    return Err(denied("workflow_owner_mismatch"));
                }
                let steps = parse_request_plan_steps(req, MAX_PLAN_STEPS)?;
                let reqs = base
                    .labelled(format!("workflow/{name}@{scope}"))
                    .also_read(&scope);
                plan_snap_requirements(&steps, reqs)
            }
            ("workflow", "run") => {
                let name = require_str_arg(req, "name")?;
                let Some(def) = self.workflows.get_def(name) else {
                    return Ok(base);
                };
                // What administrators define is there for everybody, each with their own rights
                // over its scope. From another client it could be a trap with a familiar name.
                if def.owner != caller.subject && !self.admin_pids.contains(&def.owner.pid) {
                    return Err(denied("workflow_owner_mismatch"));
                }
                let reqs = base
                    .labelled(format!("workflow/{name}@{}", def.scope))
                    .also_read(&def.scope);
                plan_snap_requirements(&def.steps, reqs)
            }
            ("workflow", "run_plan") => {
                let name = require_str_arg(req, "branch")?;
                let max_steps = match req.arg("max_steps") {
                    None | Some(Value::Null) => MAX_PLAN_STEPS,
                    Some(Value::U64(n)) => usize::try_from(*n).unwrap_or(MAX_PLAN_STEPS),
                    _ => {
                        return Err(ExecFailure::simple(RBusError::Invalid, "invalid_max_steps"));
                    }
                };
                let steps = parse_request_plan_steps(req, max_steps)?;
                let reqs = plan_snap_requirements(&steps, base.also_read(raw_path))?;
                let caller_sid = self.active_agent_session_id(caller.subject);
                if let Some(m) =
                    self.missions
                        .find_by_name_for_session(name, caller.subject, caller_sid)
                    && matches!(m.state, MissionState::Open)
                {
                    self.check_mission_ownership(caller, m)?;
                    return Ok(reqs.also_read(&m.scope));
                }
                Ok(reqs)
            }
            ("agent", "object_offer_create") => {
                let raw = require_str_arg(req, "source_path")?;
                let norm = normalize_workspace_path(raw).map_err(ExecFailure::from_err)?;
                if rustic_agent::continuum_privacy::is_hard_excluded_path(&norm).is_some() {
                    return Err(denied("dlp_protected_path_excluded"));
                }
                Ok(base
                    .labelled(format!("agent:object_offer_create@{norm}"))
                    .also_read(&norm))
            }
            ("agent", "object_offer_apply") => {
                if let Some(oid) = req.arg("offer_id").and_then(Value::as_u64)
                    && let Some(stored) = self.contracts.living_objects.get(oid)
                    && stored.owner == caller.subject
                {
                    let path = stored.offer.source_path.clone();
                    return Ok(base
                        .labelled(format!("agent:object_offer_apply@{path}"))
                        .also(&path, ActionMask::READ | ActionMask::WRITE));
                }
                Ok(base)
            }
            ("agent", "decision_submit") => {
                for raw in crate::contract_schema::parse_string_list(req, "affected_resources")? {
                    if raw.starts_with('/') {
                        let norm = normalize_workspace_path(&raw).map_err(ExecFailure::from_err)?;
                        if rustic_agent::continuum_privacy::is_hard_excluded_path(&norm).is_some() {
                            return Err(denied("vault_scope_forbidden"));
                        }
                    }
                }
                Ok(base.labelled(String::from("agent:decision_submit")))
            }
            ("agent", "decision_resolve") => {
                let rid = req.arg("request_id").and_then(Value::as_u64).unwrap_or(0);
                Ok(base.labelled(format!("agent:decision_resolve:{rid}")))
            }
            ("agent", "focus_set") => {
                let mode = req
                    .arg("mode")
                    .and_then(Value::as_str)
                    .unwrap_or("available");
                Ok(base.labelled(format!("agent:focus_set:{mode}")))
            }
            ("agent", "space_list") => Ok(base.labelled(String::from("agent:space_list"))),
            ("agent", "space_create") => {
                let name = req.arg("name").and_then(Value::as_str).unwrap_or("space");
                Ok(base.labelled(format!("agent:space_create:{name}")))
            }
            ("agent", "space_switch" | "space_lock" | "space_delete") => {
                let sid = req.arg("space_id").and_then(Value::as_u64).unwrap_or(0);
                Ok(base.labelled(format!("agent:{}:{sid}", req.action)))
            }
            ("agent", "space_transfer") => {
                for key in ["source_ref", "destination_ref"] {
                    if let Some(raw) = req.arg(key).and_then(Value::as_str)
                        && raw.starts_with('/')
                        && rustic_agent::continuum_privacy::is_hard_excluded_path(raw).is_some()
                    {
                        return Err(denied("vault_scope_forbidden"));
                    }
                }
                let act = req
                    .arg("action")
                    .and_then(Value::as_str)
                    .unwrap_or("propose");
                Ok(base.labelled(format!("agent:space_transfer:{act}")))
            }
            ("agent", "router_select" | "connector_call" | "skill_run" | "guest_action") => {
                for key in ["source_path", "host_path", "scope"] {
                    if let Some(raw) = req.arg(key).and_then(Value::as_str)
                        && rustic_agent::continuum_privacy::is_hard_excluded_path(raw).is_some()
                    {
                        return Err(denied("vault_scope_forbidden"));
                    }
                }
                Ok(base.labelled(format!("agent:{}", req.action)))
            }
            _ => Ok(base),
        }
    }

    fn vfs_mission_requirements(
        &self,
        caller: CallerContext,
        req: &CallRequest,
        raw_path: &str,
        mutating: bool,
        base: CallRequirements,
    ) -> Result<CallRequirements, ExecFailure> {
        let explicit_mid = req
            .arg("mission_id")
            .and_then(Value::as_u64)
            .filter(|&id| id > 0);
        let norm = normalize_workspace_path(raw_path).map_err(ExecFailure::from_err)?;
        let mission = if let Some(mid) = explicit_mid {
            self.missions.get(mid)
        } else {
            let bid =
                parse_branch_id_from_vfs_path(&norm).ok_or_else(|| denied("admin_required"))?;
            self.missions.find_by_branch_id(bid)
        };
        let Some(mission) = mission else {
            return Err(denied("mission_not_found"));
        };
        self.check_mission_ownership(caller, mission)?;

        let path_confined = |p: &str| -> bool {
            if explicit_mid.is_some() {
                path_within_scope(p, &mission.scope)
            } else {
                parse_branch_id_from_vfs_path(p) == Some(mission.branch_id)
            }
        };
        if !path_confined(&norm) {
            return Err(denied("path_outside_mission_scope"));
        }
        let secondary_arg = match req.action.as_str() {
            "rename" => Some("dest"),
            "tar_create" => Some("source"),
            "tar_extract" => Some("archive"),
            _ => None,
        };
        if let Some(key) = secondary_arg {
            let sec_norm = path_arg(req, key)?;
            if !path_confined(&sec_norm) {
                return Err(denied("path_outside_mission_scope"));
            }
        }

        let svc_act = if mutating {
            ActionMask::SNAPSHOT
        } else {
            ActionMask::READ
        };
        let label = format!("mission/{}:vfs.{}@{raw_path}", mission.id, req.action);
        let _ = base;
        let mut needed = vec![
            (ResourceScope::Service(String::from("mission")), svc_act),
            (
                ResourceScope::Workspace(mission.scope.clone()),
                ActionMask::READ,
            ),
        ];
        if mutating {
            needed.push((
                ResourceScope::Workspace(mission.scope.clone()),
                ActionMask::SNAPSHOT,
            ));
        }
        Ok(CallRequirements {
            label,
            needed,
            force_confirmation: false,
        })
    }

    /// Checks ownership, workspace read scope, and mandatory human confirmation for native `elf`
    /// `run.start` calls.
    fn run_start_requirements(
        &self,
        caller: CallerContext,
        req: &CallRequest,
        base: CallRequirements,
    ) -> Result<CallRequirements, ExecFailure> {
        let Some(mid) = req
            .arg("mission_id")
            .and_then(Value::as_u64)
            .filter(|&id| id > 0)
        else {
            return Ok(base);
        };
        let Some(mission) = self.missions.get(mid) else {
            return Err(ExecFailure::with_detail(
                RBusError::NotFound,
                "mission_not_found",
            ));
        };
        self.check_mission_ownership(caller, mission)?;
        let kind = req
            .arg("kind")
            .and_then(Value::as_str)
            .and_then(rustic_agent::RunKind::parse);
        let Some(kind) = kind else {
            return Ok(base.also_read(&mission.scope));
        };
        let entry_label = match req.arg("entry").and_then(Value::as_str) {
            Some(raw) => rustic_agent::resolve_run_entry(kind, &mission.scope, raw)
                .unwrap_or_else(|_| String::from(raw)),
            None => String::from("?"),
        };
        let mut reqs = base
            .labelled(format!(
                "run:start:{} mission/{} {entry_label}",
                kind.as_str(),
                mission.id
            ))
            .also_read(&mission.scope);
        if kind == rustic_agent::RunKind::Elf {
            reqs.force_confirmation = true;
        }
        Ok(reqs)
    }

    /// Checks ownership and live workspace read scope for `mission.*` calls targeting a mission.
    fn mission_requirements(
        &self,
        caller: CallerContext,
        req: &CallRequest,
        base: CallRequirements,
    ) -> Result<CallRequirements, ExecFailure> {
        let caller_sid = self.active_agent_session_id(caller.subject);
        let Some(mission) = self.missions.resolve_request_target_for_session(
            req,
            caller.subject,
            caller_sid,
            false,
        ) else {
            return Ok(base);
        };
        self.check_mission_ownership(caller, mission)?;
        if req.action == "merge" && !matches!(mission.state, MissionState::Submitted { .. }) {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "mission_not_submitted",
            ));
        }
        let mut label = format!("mission/{}@{}", mission.id, mission.scope);
        if req.action == "step" {
            let op = require_str_arg(req, "op")?;
            label.push_str(&format!(" {op} {:?}", path_arg(req, "path")?));
        }
        Ok(base.labelled(label).also_read(&mission.scope))
    }

    /// Own windows keep the schema's right. Windows of administrator clients are never
    /// reachable; any other window needs `EXEC` instead, under a label naming the exact effect.
    fn window_requirements(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        base: CallRequirements,
    ) -> Result<CallRequirements, ExecFailure> {
        let window_id = require_window_id_arg(req)?;
        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let owner_pid = ui
            .list_windows()
            .map_err(ExecFailure::from_ui)?
            .into_iter()
            .find(|window| window.id == window_id)
            .map(|window| window.owner_pid)
            .ok_or_else(|| ExecFailure::from_err(RBusError::NotFound))?;
        if owner_pid == caller.subject.pid {
            return Ok(base);
        }
        if self.admin_pids.contains(&owner_pid) {
            return Err(denied("admin_window"));
        }
        let mut label = window_target_label(req)?;
        if req.action == "action"
            && let Some(text) = optional_text_arg(req, "arg")?
        {
            let shown = format!("({text:?})");
            if shown.len() > MAX_TICKET_ARG_BYTES {
                return Err(ExecFailure::with_detail(
                    RBusError::TooLarge,
                    "action_arg_too_long_to_approve",
                ));
            }
            label.push_str(&shown);
        }
        Ok(CallRequirements {
            label,
            needed: vec![(ResourceScope::Service(String::from("ui")), ActionMask::EXEC)],
            force_confirmation: false,
        })
    }
}

/// Names the window, node and effect of a `ui.*` call that targets one window.
fn window_target_label(req: &CallRequest) -> Result<String, ExecFailure> {
    let window_id = require_window_id_arg(req)?;
    match req.action.as_str() {
        "action" => {
            let node_id = require_u32_arg(req, "node_id")?;
            let action = require_str_arg(req, "action")?;
            if !action
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_action",
                ));
            }
            Ok(ui_action_label(window_id, node_id, action))
        }
        "resize" => Ok(format!(
            "ui:window:{window_id}/resize:{}x{}",
            require_u32_arg(req, "w")?,
            require_u32_arg(req, "h")?
        )),
        other => Ok(format!("ui:window:{window_id}/{other}")),
    }
}

fn plan_snap_requirements(
    steps: &[PlanStep],
    mut base: CallRequirements,
) -> Result<CallRequirements, ExecFailure> {
    let mut needs_root_snap = false;
    for step in steps {
        if let PlanStep::SnapCreate { name } = step {
            if is_reserved_snapshot_name(name) {
                return Err(denied("reserved_snapshot_name"));
            }
            needs_root_snap = true;
        }
    }
    if needs_root_snap {
        base = base.also("/", ActionMask::SNAPSHOT);
    }
    Ok(base)
}

fn path_arg(req: &CallRequest, key: &str) -> Result<String, ExecFailure> {
    normalize_workspace_path(require_str_arg(req, key)?).map_err(ExecFailure::from_err)
}

/// Names the package, its source and the trust anchor a `pkg.*` call chooses.
fn pkg_label(req: &CallRequest) -> String {
    let mut label = format!("pkg:{}", req.action);
    for key in PKG_LABEL_ARGS {
        if let Some(Value::Str(text)) = req.arg(key) {
            label.push_str(&format!(" {key}={text:?}"));
        }
    }
    label
}

/// Tells two writes to the same file apart. The content itself may be long or a secret.
fn content_label(req: &CallRequest) -> Option<String> {
    let content = match req.arg("content")? {
        Value::Str(text) => text.as_bytes(),
        Value::Bytes(bytes) => bytes.as_slice(),
        _ => return None,
    };
    let append = req.arg("append").and_then(Value::as_bool).unwrap_or(false);
    let how = if append { "append " } else { "" };
    let mut label = format!("{how}{} bytes, sha256 ", content.len());
    for byte in &rustic_crypto::sha256(content)[..8] {
        label.push_str(&format!("{byte:02x}"));
    }
    Some(label)
}

fn is_vfs_mission_action(action: &str) -> bool {
    matches!(
        action,
        "read"
            | "list"
            | "stat"
            | "write"
            | "mkdir"
            | "unlink"
            | "rmdir"
            | "rename"
            | "tar_list"
            | "tar_extract"
            | "tar_create"
    )
}

fn is_vfs_mission_call(req: &CallRequest, raw_path: &str) -> bool {
    if !is_vfs_mission_action(&req.action) {
        return false;
    }
    if req
        .arg("mission_id")
        .and_then(Value::as_u64)
        .is_some_and(|id| id > 0)
    {
        return true;
    }
    normalize_workspace_path(raw_path)
        .is_ok_and(|p| p == "/missions" || p.starts_with("/missions/"))
}

fn arg_is_present(req: &CallRequest, key: &str) -> bool {
    req.arg(key).is_some_and(|v| !matches!(v, Value::Null))
}

fn denied(detail: &'static str) -> ExecFailure {
    ExecFailure::with_detail(RBusError::Denied, detail)
}

/// Optional free text: absent, null and empty all mean "no argument".
fn optional_text_arg<'a>(req: &'a CallRequest, key: &str) -> Result<Option<&'a str>, ExecFailure> {
    match req.arg(key) {
        Some(Value::Str(s)) if s.is_empty() => Ok(None),
        _ => optional_str_arg(req, key),
    }
}

/// Scope, label and path of a call on a workspace path. The label shows the path that will be
/// used; one that is not valid stays as it came, for the record of its refusal.
fn workspace_target(raw: String) -> (ResourceScope, String, String) {
    let label = normalize_workspace_path(&raw).unwrap_or_else(|_| raw.clone());
    (ResourceScope::Workspace(raw.clone()), label, raw)
}

pub(crate) fn resolve_scope(
    caller: CallerContext,
    req: &CallRequest,
) -> Result<(ResourceScope, String, String), RBusError> {
    match req.service.as_str() {
        "vfs" => {
            if matches!(
                req.action.as_str(),
                "vault_unlock" | "vault_lock" | "vault_status"
            ) {
                return Ok((
                    ResourceScope::Workspace(String::from("/vault")),
                    String::from("/vault"),
                    String::from("/vault"),
                ));
            }
            let raw = extract_path(req, false, caller.is_admin)?;
            if is_vfs_mission_call(req, &raw) {
                return Ok((
                    ResourceScope::Service(String::from("mission")),
                    raw.clone(),
                    raw,
                ));
            }
            Ok(workspace_target(raw))
        }
        "snap" => {
            let raw = extract_path(req, true, caller.is_admin)?;
            Ok(workspace_target(raw))
        }
        "audit" => Ok((
            ResourceScope::Service(String::from("audit")),
            String::from("audit"),
            String::new(),
        )),
        "net" => match req.action.as_str() {
            "tcp_listen" | "tcp_unlisten" | "tcp_accept" | "tcp_io" | "tcp_close" => Ok((
                ResourceScope::Service(String::from("net_listen")),
                String::from("service:net_listen"),
                String::new(),
            )),
            _ => Ok((
                ResourceScope::Service(String::from("net")),
                String::from("service:net"),
                String::new(),
            )),
        },
        "audio" => match req.action.as_str() {
            "capture_info" | "capture_start" | "capture_read" | "capture_stop" => Ok((
                ResourceScope::Service(String::from("audio_capture")),
                String::from("service:audio_capture"),
                String::new(),
            )),
            _ => Ok((
                ResourceScope::Service(String::from("audio")),
                String::from("service:audio"),
                String::new(),
            )),
        },
        "index" => {
            let scope = match req.arg("path") {
                Some(Value::Str(s)) if !s.is_empty() => String::from(s.as_str()),
                _ if !req.resource.is_empty() && req.resource.starts_with('/') => {
                    req.resource.clone()
                }
                _ => String::from("/work"),
            };
            Ok(workspace_target(scope))
        }
        "context" => {
            let scope = crate::context_ops::extract_context_scope(req, caller.is_admin)?;
            Ok(workspace_target(scope))
        }
        "workflow" => match req.action.as_str() {
            "add_rule" => {
                let raw = extract_path(req, false, caller.is_admin)?;
                Ok(workspace_target(raw))
            }
            _ => {
                let scope = match req.arg("path") {
                    Some(Value::Str(s)) if !s.is_empty() => String::from(s.as_str()),
                    _ if !req.resource.is_empty() && req.resource.starts_with('/') => {
                        req.resource.clone()
                    }
                    _ => String::from("/work"),
                };
                Ok(workspace_target(scope))
            }
        },
        svc @ ("pkg" | "ui" | "pty" | "js" | "mission" | "approval" | "keyring" | "session"
        | "sys" | "ssh" | "agent" | "run" | "apps") => Ok((
            ResourceScope::Service(String::from(svc)),
            format!("service:{svc}"),
            String::new(),
        )),
        #[cfg(feature = "llm-bridge")]
        svc @ "llm" => Ok((
            ResourceScope::Service(String::from(svc)),
            format!("service:{svc}"),
            String::new(),
        )),
        #[cfg(feature = "ai-local")]
        svc @ "ai" => Ok((
            ResourceScope::Service(String::from(svc)),
            format!("service:{svc}"),
            String::new(),
        )),
        _ => Err(RBusError::NotFound),
    }
}

fn extract_path(
    req: &CallRequest,
    default_root: bool,
    is_admin: bool,
) -> Result<String, RBusError> {
    let path_arg = match req.arg("path") {
        None | Some(Value::Null) => None,
        Some(Value::Str(s)) => Some(s.as_str()),
        _ => return Err(RBusError::Invalid),
    };
    if let Some(p) = path_arg {
        if !req.resource.is_empty() && req.resource != p {
            return Err(if is_admin {
                RBusError::Invalid
            } else {
                RBusError::Denied
            });
        }
        if p.is_empty() {
            return Err(RBusError::Invalid);
        }
        return Ok(String::from(p));
    }
    if !req.resource.is_empty() {
        return Ok(req.resource.clone());
    }
    if default_root {
        Ok(String::from("/"))
    } else {
        Err(RBusError::Invalid)
    }
}
