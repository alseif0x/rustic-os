// SPDX-License-Identifier: Apache-2.0
//! First-party `service:agent` RBus handlers for `#352` Persistent Intent and `#312`
//! Predicate-Verified Continuation.
//!
//! Binds actors from authenticated [`CallerContext`], enforces live `ADR-0002` authority at
//! dispatch/resume/wake, and keeps all runtime state strictly in RAM (`ADR-0005`).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::{
    DEFAULT_INTENT_RETRY_LIMIT, DEFAULT_INTENT_TIME_LIMIT_MS, IncomingEvent, IntentId,
    IntentLimits, NewIntentParams, NewWaitCheckpointParams, ResumePolicy, WaitEventKind,
    WaitPredicate, redact_intent_text,
};
use rustic_rbus::{ActionMask, CallRequest, RBusError, ResourceScope, Value};

use crate::contract_schema::{
    encode_str_list, kv, parse_bool_arg, parse_string_list, parse_u64_arg, sv,
};
use crate::engine::{
    BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess, optional_str_arg,
    require_str_arg,
};
use crate::intent_schema::{
    encode_intent_inspect, encode_u64_list, map_intent_err, require_intent_id,
};

fn parse_optional_bool_arg(req: &CallRequest, key: &str) -> Result<Option<bool>, ExecFailure> {
    match req.arg(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_bool_argument",
        )),
    }
}

fn scope_to_resource_scope(scope: &str) -> ResourceScope {
    if let Some(svc) = scope.strip_prefix("service:") {
        ResourceScope::Service(String::from(svc))
    } else {
        ResourceScope::Workspace(String::from(scope))
    }
}

impl<F: BrokerFs> BrokerEngine<F> {
    fn authenticated_intent_principal(&self, caller: CallerContext) -> String {
        if caller.is_admin {
            return String::from("admin");
        }
        if let Some(session) = self.agent_sessions.live_for_subject(caller.subject) {
            return session.name.clone();
        }
        format!("pid:{}", caller.subject.pid)
    }

    fn caller_owns_or_works_intent(&self, caller: CallerContext, id: IntentId) -> bool {
        if caller.is_admin {
            return true;
        }
        if self.contracts.intents.owner_subjects.get(&id.raw()) == Some(&caller.subject)
            || self.contracts.intents.worker_subjects.get(&id.raw()) == Some(&caller.subject)
        {
            return true;
        }
        let principal = self.authenticated_intent_principal(caller);
        self.contracts
            .intents
            .store
            .get(id)
            .is_some_and(|rec| rec.owner == principal)
    }

    fn ensure_intent_access(&self, caller: CallerContext, id: IntentId) -> Result<(), ExecFailure> {
        if self.contracts.intents.store.get(id).is_none() {
            return Err(ExecFailure::with_detail(
                RBusError::NotFound,
                "intent_not_found",
            ));
        }
        if !self.caller_owns_or_works_intent(caller, id) {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "intent_owner_mismatch",
            ));
        }
        Ok(())
    }

    /// Evaluates live `ADR-0002` authority for `caller` across `service:agent` (`WRITE`) and
    /// every concrete scope referenced by the intent.
    fn has_live_intent_authority(
        &self,
        caller: CallerContext,
        scopes: &[String],
        tick: u64,
    ) -> bool {
        if caller.is_admin {
            return true;
        }
        let agent_scope = ResourceScope::Service(String::from("agent"));
        if self
            .authority
            .authorize(caller.subject, &agent_scope, ActionMask::WRITE, tick, false)
            .is_err()
        {
            return false;
        }
        for scope in scopes {
            let rs = scope_to_resource_scope(scope);
            if self
                .authority
                .authorize(caller.subject, &rs, ActionMask::READ, tick, false)
                .is_err()
            {
                return false;
            }
        }
        true
    }

    pub(crate) fn exec_agent_intent_create(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        self.contracts.intents.observe_tick(tick);
        let objective = require_str_arg(req, "objective")?;
        let bound_principal = self.authenticated_intent_principal(caller);
        let owner = match optional_str_arg(req, "owner")? {
            None => bound_principal,
            Some(requested) => {
                let trimmed = requested.trim();
                if !caller.is_admin && trimmed != bound_principal {
                    return Err(ExecFailure::with_detail(
                        RBusError::Denied,
                        "owner_spoofing_forbidden",
                    ));
                }
                String::from(trimmed)
            }
        };
        let scopes = parse_string_list(req, "scopes")?;
        let time_limit_ms =
            parse_u64_arg(req, "time_limit_ms")?.unwrap_or(DEFAULT_INTENT_TIME_LIMIT_MS);
        let spend_ceiling_minor = parse_u64_arg(req, "spend_ceiling_minor")?.unwrap_or(0);
        let success_checks = parse_string_list(req, "success_checks")?;
        let idempotency_key = parse_u64_arg(req, "idempotency_key")?;

        let outcome = self
            .contracts
            .intents
            .store
            .create_intent(NewIntentParams {
                owner,
                objective: String::from(objective),
                scope_references: scopes,
                limits: IntentLimits {
                    time_limit_ms,
                    spend_ceiling_minor,
                    spent_minor: 0,
                    retry_limit: DEFAULT_INTENT_RETRY_LIMIT,
                },
                success_checks,
                idempotency_key,
                now_tick: tick,
            })
            .map_err(map_intent_err)?;

        let iid = outcome.intent.id.raw();
        if !outcome.deduplicated && !caller.is_admin {
            self.contracts
                .intents
                .owner_subjects
                .insert(iid, caller.subject);
        }

        let payload = Value::Map(vec![
            kv("intent_id", Value::U64(iid)),
            kv("state", sv(outcome.intent.state.as_str())),
            kv("state_version", Value::U64(outcome.intent.state_version)),
            kv("owner", sv(&redact_intent_text(&outcome.intent.owner))),
            kv(
                "objective",
                sv(&redact_intent_text(&outcome.intent.objective)),
            ),
            kv("scopes", encode_str_list(&outcome.intent.scope_references)),
            kv("deduplicated", Value::Bool(outcome.deduplicated)),
        ]);
        Ok((None, payload, format!("intent:{iid}")))
    }

    pub(crate) fn exec_agent_intent_inspect(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        if let Some(raw_id) = parse_u64_arg(req, "intent_id")? {
            let id = IntentId::new(raw_id)
                .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "missing_intent_id"))?;
            self.ensure_intent_access(caller, id)?;
            let rec = self
                .contracts
                .intents
                .store
                .get(id)
                .expect("verified access");
            let active_leases = self.contracts.intents.store.active_lease_count(id);
            let payload = encode_intent_inspect(rec, active_leases);
            return Ok((None, payload, format!("intent:{}", id.raw())));
        }

        let mut items = Vec::new();
        for rec in self.contracts.intents.store.all() {
            if self.caller_owns_or_works_intent(caller, rec.id) {
                let leases = self.contracts.intents.store.active_lease_count(rec.id);
                items.push(encode_intent_inspect(rec, leases));
            }
        }
        let payload = Value::Map(vec![
            kv("count", Value::U64(items.len() as u64)),
            kv("intents", Value::List(items)),
        ]);
        Ok((None, payload, String::from("intent:list")))
    }

    pub(crate) fn exec_agent_intent_pause(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        self.contracts.intents.observe_tick(tick);
        let id = require_intent_id(req)?;
        self.ensure_intent_access(caller, id)?;
        let reason = optional_str_arg(req, "reason")?;
        let out = self
            .contracts
            .intents
            .store
            .pause_intent(id, reason, tick)
            .map_err(map_intent_err)?;
        let payload = Value::Map(vec![
            kv("intent_id", Value::U64(out.intent_id.raw())),
            kv("state", sv(out.state.as_str())),
            kv("released_leases", Value::U64(out.released_leases)),
            kv("state_version", Value::U64(out.state_version)),
        ]);
        Ok((None, payload, format!("intent:{}", id.raw())))
    }

    pub(crate) fn exec_agent_intent_resume(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        self.contracts.intents.observe_tick(tick);
        let id = require_intent_id(req)?;
        self.ensure_intent_access(caller, id)?;

        let scopes = self
            .contracts
            .intents
            .store
            .get(id)
            .expect("verified")
            .scope_references
            .clone();
        let req_authorized = parse_optional_bool_arg(req, "authorized")?.unwrap_or(true);
        let live_authorized = self.has_live_intent_authority(caller, &scopes, tick);
        let effective_authorized = req_authorized && live_authorized;

        let default_worker = self.authenticated_intent_principal(caller);
        let worker_actor = match optional_str_arg(req, "worker_actor")? {
            None => default_worker,
            Some(w) => {
                let trimmed = w.trim();
                if !caller.is_admin && trimmed != default_worker {
                    return Err(ExecFailure::with_detail(
                        RBusError::Denied,
                        "worker_spoofing_forbidden",
                    ));
                }
                String::from(trimmed)
            }
        };
        let expected_revision = optional_str_arg(req, "expected_revision")?;

        let out = self
            .contracts
            .intents
            .store
            .resume_intent(
                id,
                &worker_actor,
                None,
                expected_revision,
                effective_authorized,
                tick,
            )
            .map_err(map_intent_err)?;

        if !caller.is_admin {
            self.contracts
                .intents
                .worker_subjects
                .insert(id.raw(), caller.subject);
        }

        let payload = Value::Map(vec![
            kv("intent_id", Value::U64(out.intent_id.raw())),
            kv("state", sv(out.state.as_str())),
            kv("attempt_id", Value::U64(out.attempt_id)),
            kv("worker_actor", sv(&redact_intent_text(&out.worker_actor))),
            kv("state_version", Value::U64(out.state_version)),
        ]);
        Ok((None, payload, format!("intent:{}", id.raw())))
    }

    pub(crate) fn exec_agent_intent_cancel(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        self.contracts.intents.observe_tick(tick);
        let id = require_intent_id(req)?;
        self.ensure_intent_access(caller, id)?;
        let reason = optional_str_arg(req, "reason")?;
        let out = self
            .contracts
            .intents
            .store
            .cancel_intent(id, reason, tick)
            .map_err(map_intent_err)?;
        let payload = Value::Map(vec![
            kv("intent_id", Value::U64(out.intent_id.raw())),
            kv("state", sv(out.state.as_str())),
            kv("released_leases", Value::U64(out.released_leases)),
            kv("state_version", Value::U64(out.state_version)),
        ]);
        Ok((None, payload, format!("intent:{}", id.raw())))
    }

    pub(crate) fn exec_agent_intent_handoff(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        self.contracts.intents.observe_tick(tick);
        let id = require_intent_id(req)?;
        self.ensure_intent_access(caller, id)?;
        let new_worker = require_str_arg(req, "new_worker")?;
        let new_mission_id = parse_u64_arg(req, "new_mission_id")?;
        let reason = optional_str_arg(req, "reason")?;
        let prior_failed = reason.is_some_and(|r| {
            let lower = r.to_ascii_lowercase();
            lower.contains("fail") || lower.contains("crash") || lower.contains("oom")
        });

        let out = self
            .contracts
            .intents
            .store
            .handoff_intent(id, new_worker, new_mission_id, reason, prior_failed, tick)
            .map_err(map_intent_err)?;

        let payload = Value::Map(vec![
            kv("intent_id", Value::U64(out.intent_id.raw())),
            kv("state", sv(out.state.as_str())),
            kv("attempt_id", Value::U64(out.attempt_id)),
            kv("active_worker", sv(&redact_intent_text(&out.active_worker))),
            kv("linked_missions", encode_u64_list(&out.linked_missions)),
            kv("state_version", Value::U64(out.state_version)),
        ]);
        Ok((None, payload, format!("intent:{}", id.raw())))
    }

    pub(crate) fn exec_agent_intent_wait(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        self.contracts.intents.observe_tick(tick);
        let id = require_intent_id(req)?;
        self.ensure_intent_access(caller, id)?;

        let blocked_step = require_str_arg(req, "blocked_step")?;
        let raw_event = require_str_arg(req, "expected_event")?;
        let expected_event = WaitEventKind::parse(raw_event).ok_or_else(|| {
            ExecFailure::with_detail(RBusError::Invalid, "intent_invalid_event_kind")
        })?;
        let predicate_target = require_str_arg(req, "predicate_target")?;
        let expected_revision = optional_str_arg(req, "expected_revision")?;
        let deadline_tick = parse_u64_arg(req, "deadline_tick")?.ok_or_else(|| {
            ExecFailure::with_detail(RBusError::Invalid, "intent_invalid_deadline")
        })?;
        let retry_limit_u64 =
            parse_u64_arg(req, "retry_limit")?.unwrap_or(u64::from(DEFAULT_INTENT_RETRY_LIMIT));
        let retry_limit = u32::try_from(retry_limit_u64)
            .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "intent_invalid_limits"))?;
        let resume_policy = match optional_str_arg(req, "resume_policy")? {
            None => ResumePolicy::ResumeWhenAuthorized,
            Some(raw) => ResumePolicy::parse(raw).ok_or_else(|| {
                ExecFailure::with_detail(RBusError::Invalid, "intent_invalid_resume_policy")
            })?,
        };
        let allow_independent_steps = parse_bool_arg(req, "allow_independent_steps", false)?;

        let mut predicate = WaitPredicate::for_target(predicate_target);
        predicate.expected_revision = expected_revision.map(String::from);

        let cp = self
            .contracts
            .intents
            .store
            .enter_wait(
                id,
                NewWaitCheckpointParams {
                    blocked_step: String::from(blocked_step),
                    dependencies: Vec::new(),
                    expected_event,
                    verification_predicate: predicate,
                    deadline_tick,
                    retry_limit,
                    resume_policy,
                    allow_independent_steps,
                    now_tick: tick,
                },
            )
            .map_err(map_intent_err)?;

        let payload = Value::Map(vec![
            kv("intent_id", Value::U64(id.raw())),
            kv("state", sv("waiting")),
            kv("checkpoint_id", Value::U64(cp.checkpoint_id)),
            kv("blocked_step", sv(&redact_intent_text(&cp.blocked_step))),
            kv("expected_event", sv(cp.expected_event.as_str())),
            kv(
                "predicate_target",
                sv(&redact_intent_text(&cp.verification_predicate.target)),
            ),
            kv("resume_policy", sv(cp.resume_policy.as_str())),
            kv(
                "model_calls_during_wait",
                Value::U64(cp.model_calls_during_wait),
            ),
        ]);
        Ok((None, payload, format!("intent:{}", id.raw())))
    }

    pub(crate) fn exec_agent_intent_event(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        self.contracts.intents.observe_tick(tick);
        let id = require_intent_id(req)?;
        self.ensure_intent_access(caller, id)?;

        let raw_kind = require_str_arg(req, "event_kind")?;
        let event_kind = WaitEventKind::parse(raw_kind).ok_or_else(|| {
            ExecFailure::with_detail(RBusError::Invalid, "intent_invalid_event_kind")
        })?;
        let event_target = require_str_arg(req, "event_target")?;
        let verified_payload = optional_str_arg(req, "verified_payload")?.map(String::from);
        let observed_value = verified_payload
            .as_deref()
            .and_then(|s| s.trim().parse::<u64>().ok());
        let current_revision = optional_str_arg(req, "current_revision")?.map(String::from);
        let event_id = optional_str_arg(req, "event_id")?.map(String::from);
        let cost_within_budget = parse_bool_arg(req, "cost_within_budget", true)?;

        let scopes = self
            .contracts
            .intents
            .store
            .get(id)
            .expect("verified")
            .scope_references
            .clone();
        let req_perm = parse_optional_bool_arg(req, "permission_valid")?.unwrap_or(true);
        let live_perm = self.has_live_intent_authority(caller, &scopes, tick);
        let permission_valid = req_perm && live_perm;

        let eval = self
            .contracts
            .intents
            .store
            .handle_wait_event(
                id,
                IncomingEvent {
                    event_kind,
                    event_target: String::from(event_target),
                    observed_model: None,
                    observed_serial: None,
                    verified_payload,
                    observed_value,
                    current_revision,
                    permission_valid,
                    cost_within_budget,
                    event_id,
                    now_tick: tick,
                },
            )
            .map_err(map_intent_err)?;

        let payload = Value::Map(vec![
            kv("intent_id", Value::U64(id.raw())),
            kv("state", sv(eval.state.as_str())),
            kv("resumed", Value::Bool(eval.resumed)),
            kv("deduplicated", Value::Bool(eval.deduplicated)),
            kv("resume_count", Value::U64(eval.resume_count)),
            kv("explanation", sv(&redact_intent_text(&eval.explanation))),
            kv(
                "model_calls_during_wait",
                Value::U64(eval.model_calls_during_wait),
            ),
        ]);
        Ok((None, payload, format!("intent:{}", id.raw())))
    }

    pub(crate) fn exec_agent_intent_complete(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        self.contracts.intents.observe_tick(tick);
        let id = require_intent_id(req)?;
        self.ensure_intent_access(caller, id)?;
        let receipt_id = parse_u64_arg(req, "receipt_id")?
            .filter(|&r| r > 0)
            .ok_or_else(|| {
                ExecFailure::with_detail(RBusError::Invalid, "intent_missing_verified_receipt")
            })?;

        let state_version = self
            .contracts
            .intents
            .store
            .complete_intent_with_ledger(id, receipt_id, &self.contracts.ledger, tick)
            .map_err(map_intent_err)?;

        let payload = Value::Map(vec![
            kv("intent_id", Value::U64(id.raw())),
            kv("state", sv("completed")),
            kv("receipt_id", Value::U64(receipt_id)),
            kv("state_version", Value::U64(state_version)),
        ]);
        Ok((None, payload, format!("intent:{}", id.raw())))
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::String;

    use rustic_agent::IntentId;
    use rustic_rbus::{
        ActionMask, AutonomyMode, CallRequest, CallResponse, ConfirmationPolicy, GrantIssuePayload,
        RBusError, ResourceScope, SubjectId, Value,
    };

    use crate::contract_schema::{kv, sv};
    use crate::engine::mock_fs::MockFs;
    use crate::engine::{BOOT_GEN, BrokerEngine, CallerContext};

    const ADMIN: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 1),
        is_admin: true,
    };
    const AGENT: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 42),
        is_admin: false,
    };
    const OTHER: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 99),
        is_admin: false,
    };

    fn call(
        eng: &mut BrokerEngine<MockFs>,
        who: CallerContext,
        svc: &str,
        act: &str,
        args: &[(&str, Value)],
        tick: u64,
    ) -> CallResponse {
        eng.handle_call(
            who,
            &CallRequest {
                service: String::from(svc),
                action: String::from(act),
                resource: alloc::format!("service:{svc}"),
                args: args.iter().map(|(k, v)| kv(k, v.clone())).collect(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            tick,
        )
    }

    fn ag(
        eng: &mut BrokerEngine<MockFs>,
        who: CallerContext,
        act: &str,
        args: &[(&str, Value)],
        tick: u64,
    ) -> CallResponse {
        call(eng, who, "agent", act, args, tick)
    }

    fn s<'a>(resp: &'a CallResponse, key: &str) -> Option<&'a str> {
        resp.payload.get(key).and_then(Value::as_str)
    }

    fn u(resp: &CallResponse, key: &str) -> Option<u64> {
        resp.payload.get(key).and_then(Value::as_u64)
    }

    fn b(resp: &CallResponse, key: &str) -> Option<bool> {
        resp.payload.get(key).and_then(Value::as_bool)
    }

    fn grant_scope(
        eng: &mut BrokerEngine<MockFs>,
        subject: SubjectId,
        scope: ResourceScope,
        actions: ActionMask,
        tick: u64,
    ) {
        eng.handle_grant_issue(
            ADMIN,
            GrantIssuePayload {
                subject,
                scope,
                actions,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: Some(tick + 10_000),
                snapshot_name: None,
            },
            tick,
        )
        .unwrap();
    }

    fn grant_agent_and_ws(eng: &mut BrokerEngine<MockFs>, subject: SubjectId, ws: &str, tick: u64) {
        let mask = ActionMask::READ | ActionMask::CREATE | ActionMask::WRITE;
        grant_scope(
            eng,
            subject,
            ResourceScope::service("agent").unwrap(),
            mask,
            tick,
        );
        grant_scope(
            eng,
            subject,
            ResourceScope::workspace(ws).unwrap(),
            ActionMask::READ | ActionMask::WRITE,
            tick,
        );
    }

    fn create_simple(
        eng: &mut BrokerEngine<MockFs>,
        who: CallerContext,
        obj: &str,
        scope: &str,
        tick: u64,
    ) -> u64 {
        let r = ag(
            eng,
            who,
            "intent_create",
            &[("objective", sv(obj)), ("scopes", sv(scope))],
            tick,
        );
        assert_eq!(r.status, Ok(()));
        u(&r, "intent_id").unwrap()
    }

    fn resume_simple(
        eng: &mut BrokerEngine<MockFs>,
        who: CallerContext,
        id: u64,
        tick: u64,
    ) -> CallResponse {
        ag(
            eng,
            who,
            "intent_resume",
            &[("intent_id", Value::U64(id))],
            tick,
        )
    }

    fn inspect_one(
        eng: &mut BrokerEngine<MockFs>,
        who: CallerContext,
        id: u64,
        tick: u64,
    ) -> CallResponse {
        ag(
            eng,
            who,
            "intent_inspect",
            &[("intent_id", Value::U64(id))],
            tick,
        )
    }

    #[test]
    fn broker_full_intent_lifecycle_wait_dedup_handoff_and_verified_receipt_completion() {
        let mut eng = BrokerEngine::new(MockFs::new());
        grant_agent_and_ws(&mut eng, AGENT.subject, "/work/app", 10);

        let create_args = [
            ("objective", sv("Build and verify firmware")),
            ("scopes", sv("/work/app")),
            ("time_limit_ms", Value::U64(600_000)),
            ("spend_ceiling_minor", Value::U64(500)),
            ("success_checks", sv("unit tests pass")),
            ("idempotency_key", Value::U64(777)),
        ];
        let c1 = ag(&mut eng, AGENT, "intent_create", &create_args, 20);
        assert_eq!(c1.status, Ok(()));
        assert_eq!(s(&c1, "state"), Some("planned"));
        assert_eq!(b(&c1, "deduplicated"), Some(false));
        let iid = u(&c1, "intent_id").unwrap();

        let c2 = ag(&mut eng, AGENT, "intent_create", &create_args, 21);
        assert_eq!(u(&c2, "intent_id"), Some(iid));
        assert_eq!(b(&c2, "deduplicated"), Some(true));

        let bad_vault = ag(
            &mut eng,
            AGENT,
            "intent_create",
            &[("objective", sv("Steal")), ("scopes", sv("/vault/secrets"))],
            22,
        );
        assert_eq!(bad_vault.status, Err(RBusError::Denied));
        let bad_owner = ag(
            &mut eng,
            AGENT,
            "intent_create",
            &[("objective", sv("Spoof")), ("owner", sv("admin"))],
            23,
        );
        assert_eq!(bad_owner.status, Err(RBusError::Denied));

        let r1 = ag(
            &mut eng,
            AGENT,
            "intent_resume",
            &[
                ("intent_id", Value::U64(iid)),
                ("expected_revision", sv("rev-10")),
            ],
            30,
        );
        assert_eq!(r1.status, Ok(()));
        assert_eq!(s(&r1, "state"), Some("running"));

        let h1 = ag(
            &mut eng,
            AGENT,
            "intent_handoff",
            &[
                ("intent_id", Value::U64(iid)),
                ("new_worker", sv("worker-replacement")),
                ("new_mission_id", Value::U64(11)),
                ("reason", sv("primary_worker_failed")),
            ],
            35,
        );
        assert_eq!(s(&h1, "active_worker"), Some("worker-replacement"));

        let w1 = ag(
            &mut eng,
            AGENT,
            "intent_wait",
            &[
                ("intent_id", Value::U64(iid)),
                ("blocked_step", sv("flash_board")),
                ("expected_event", sv("device_connected")),
                ("predicate_target", sv("dev-board-x")),
                ("expected_revision", sv("rev-10")),
                ("deadline_tick", Value::U64(500)),
                ("resume_policy", sv("resume_when_authorized")),
                ("allow_independent_steps", Value::Bool(true)),
            ],
            40,
        );
        assert_eq!(s(&w1, "state"), Some("waiting"));
        assert_eq!(u(&w1, "model_calls_during_wait"), Some(0));

        let wrong = ag(
            &mut eng,
            AGENT,
            "intent_event",
            &[
                ("intent_id", Value::U64(iid)),
                ("event_kind", sv("device_connected")),
                ("event_target", sv("dev-board-other")),
                ("current_revision", sv("rev-10")),
                ("event_id", sv("evt-wrong")),
            ],
            50,
        );
        assert_eq!(s(&wrong, "state"), Some("waiting"));
        assert_eq!(b(&wrong, "resumed"), Some(false));
        assert_eq!(u(&wrong, "resume_count"), Some(0));

        let match_args = [
            ("intent_id", Value::U64(iid)),
            ("event_kind", sv("device_connected")),
            ("event_target", sv("dev-board-x")),
            ("current_revision", sv("rev-10")),
            ("event_id", sv("evt-x-1")),
        ];
        let ok_ev = ag(&mut eng, AGENT, "intent_event", &match_args, 60);
        assert_eq!(s(&ok_ev, "state"), Some("running"));
        assert_eq!(b(&ok_ev, "resumed"), Some(true));
        assert_eq!(u(&ok_ev, "resume_count"), Some(1));
        assert_eq!(u(&ok_ev, "model_calls_during_wait"), Some(0));

        let dup_ev = ag(&mut eng, AGENT, "intent_event", &match_args, 61);
        assert_eq!(b(&dup_ev, "deduplicated"), Some(true));
        assert_eq!(b(&dup_ev, "resumed"), Some(false));
        assert_eq!(u(&dup_ev, "resume_count"), Some(1));

        let bad_done = ag(
            &mut eng,
            AGENT,
            "intent_complete",
            &[
                ("intent_id", Value::U64(iid)),
                ("receipt_id", Value::U64(999)),
            ],
            70,
        );
        assert_eq!(bad_done.status, Err(RBusError::Invalid));

        let rec = ag(
            &mut eng,
            AGENT,
            "receipt_record",
            &[
                ("operation_id", sv("op-fw-done")),
                ("mission_id", Value::U64(11)),
                ("step_id", sv("flash_board")),
                ("actor", sv("worker-replacement")),
                ("authorized_target", sv("/work/app/fw.bin")),
                ("input_revision", sv("rev-10")),
                ("expected_effect", sv("firmware flashed")),
                ("verifier", sv("file_change")),
                ("expected_revision", sv("rev-11")),
                ("observed_revision", sv("rev-11")),
                ("request_accepted", Value::Bool(true)),
            ],
            75,
        );
        let rid = u(&rec, "receipt_id").unwrap();
        let done = ag(
            &mut eng,
            AGENT,
            "intent_complete",
            &[
                ("intent_id", Value::U64(iid)),
                ("receipt_id", Value::U64(rid)),
            ],
            80,
        );
        assert_eq!(s(&done, "state"), Some("completed"));

        let insp = inspect_one(&mut eng, AGENT, iid, 85);
        assert_eq!(u(&insp, "attempt_count"), Some(2));
        assert_eq!(u(&insp, "idle_wakeups"), Some(1));
        assert_eq!(u(&insp, "model_calls_during_wait"), Some(0));
    }

    #[test]
    fn broker_lock_and_stop_all_suspend_active_intents_and_reject_unauthorized_resume() {
        let mut eng = BrokerEngine::new(MockFs::new());
        grant_agent_and_ws(&mut eng, AGENT.subject, "/work/repo", 10);
        grant_agent_and_ws(&mut eng, OTHER.subject, "/work/other", 10);

        let iid = create_simple(&mut eng, AGENT, "Maintain repo", "/work/repo", 20);
        assert_eq!(resume_simple(&mut eng, AGENT, iid, 25).status, Ok(()));
        assert_eq!(
            inspect_one(&mut eng, OTHER, iid, 26).status,
            Err(RBusError::Denied)
        );

        // session.lock suspends active intents with zero live grants.
        assert_eq!(
            call(&mut eng, ADMIN, "session", "lock", &[], 30).status,
            Ok(())
        );
        assert_eq!(
            s(&inspect_one(&mut eng, ADMIN, iid, 31), "state"),
            Some("suspended")
        );

        // Revoke AGENT's /work/repo grant (keep service:agent) -> live ADR-0002 check denies resume!
        let _ = eng.authority.revoke_subject(AGENT.subject, 35);
        let rw = ActionMask::READ | ActionMask::WRITE;
        grant_scope(
            &mut eng,
            AGENT.subject,
            ResourceScope::service("agent").unwrap(),
            rw,
            36,
        );
        assert_eq!(
            resume_simple(&mut eng, AGENT, iid, 40).status,
            Err(RBusError::Denied)
        );
        let deny_flag = ag(
            &mut eng,
            ADMIN,
            "intent_resume",
            &[
                ("intent_id", Value::U64(iid)),
                ("authorized", Value::Bool(false)),
            ],
            41,
        );
        assert_eq!(deny_flag.status, Err(RBusError::Denied));

        // Re-grant /work/repo -> authorized resume succeeds; agent.stop_all suspends again.
        grant_agent_and_ws(&mut eng, AGENT.subject, "/work/repo", 45);
        assert_eq!(resume_simple(&mut eng, AGENT, iid, 50).status, Ok(()));
        assert_eq!(
            ag(
                &mut eng,
                ADMIN,
                "stop_all",
                &[("reason", sv("emergency_stop"))],
                60
            )
            .status,
            Ok(())
        );
        assert_eq!(
            s(&inspect_one(&mut eng, ADMIN, iid, 61), "state"),
            Some("suspended")
        );

        let list = ag(&mut eng, ADMIN, "intent_inspect", &[], 62);
        assert_eq!(u(&list, "count"), Some(1));
        assert!(matches!(list.payload.get("intents"), Some(Value::List(v)) if v.len() == 1));
    }

    #[test]
    fn broker_pause_cancel_leases_and_event_revalidation_failures() {
        let mut eng = BrokerEngine::new(MockFs::new());
        grant_agent_and_ws(&mut eng, AGENT.subject, "/work/a", 10);

        let iid_a = create_simple(&mut eng, AGENT, "Job A", "/work/a", 10);
        let iid_b = create_simple(&mut eng, AGENT, "Job B", "/work/a", 11);
        assert_eq!(resume_simple(&mut eng, AGENT, iid_a, 15).status, Ok(()));
        assert_eq!(resume_simple(&mut eng, AGENT, iid_b, 15).status, Ok(()));

        eng.contracts
            .intents
            .store
            .acquire_service_lease(IntentId(iid_a), "service:build", 100, 16)
            .unwrap();
        eng.contracts
            .intents
            .store
            .acquire_service_lease(IntentId(iid_b), "service:build", 100, 16)
            .unwrap();

        let p = ag(
            &mut eng,
            AGENT,
            "intent_pause",
            &[("intent_id", Value::U64(iid_a)), ("reason", sv("pause"))],
            20,
        );
        assert_eq!(s(&p, "state"), Some("suspended"));
        assert_eq!(u(&p, "released_leases"), Some(1));

        let k = ag(
            &mut eng,
            AGENT,
            "intent_cancel",
            &[("intent_id", Value::U64(iid_a)), ("reason", sv("done"))],
            25,
        );
        assert_eq!(s(&k, "state"), Some("cancelled"));
        assert_eq!(u(&k, "released_leases"), Some(0));
        assert!(
            eng.contracts
                .intents
                .store
                .is_service_usable_for(IntentId(iid_b), "service:build")
        );

        let w = ag(
            &mut eng,
            AGENT,
            "intent_wait",
            &[
                ("intent_id", Value::U64(iid_b)),
                ("blocked_step", sv("deploy")),
                ("expected_event", sv("build_complete")),
                ("predicate_target", sv("ci-job")),
                ("expected_revision", sv("rev-1")),
                ("deadline_tick", Value::U64(100)),
            ],
            30,
        );
        assert_eq!(w.status, Ok(()));

        let drift = ag(
            &mut eng,
            AGENT,
            "intent_event",
            &[
                ("intent_id", Value::U64(iid_b)),
                ("event_kind", sv("build_complete")),
                ("event_target", sv("ci-job")),
                ("current_revision", sv("rev-2")),
                ("event_id", sv("evt-drift")),
            ],
            40,
        );
        assert_eq!(s(&drift, "state"), Some("suspended"));
        assert_eq!(b(&drift, "resumed"), Some(false));
    }
}
