// SPDX-License-Identifier: Apache-2.0
//! First-party `agent.*` `RBus` service handlers, `/etc/agents/policy` fail-closed loader,
//! mandatory agent TTL enforcement, session-bound ownership helpers, expiry/disconnect
//! cleanup, and staged stop execution.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::{
    AGENT_POLICY_PATH, AGENT_TICK_MS, AgentKind, AgentPolicy, AgentSessionId, AgentSessionState,
    DEFAULT_AGENT_SESSION_TTL_MS, MAX_AGENT_TTL, MAX_AGENT_TTL_TICKS, MissionRecord,
    NewSessionParams, PairingInfo, PolicyRule, PolicyScope, SessionError, ms_to_ticks,
    parse_policy_bytes, path_within_scope, render_policy, validate_agent_grant_ttl,
    validate_agent_name, validate_agent_ttl,
};
use rustic_rbus::{
    AuditOutcome, AutonomyMode, CallRequest, RBusError, ResourceScope, SubjectId, Value,
    normalize_workspace_path,
};
use rustic_sdk::vfs::VfsError;

use crate::agent_schema::{encode_policy_rule, encode_session, encode_staged_stop};
use crate::engine::{
    BOOT_GEN, BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess, optional_str_arg,
    require_str_arg,
};

/// Cached load status of `/etc/agents/policy`.
#[derive(Clone, Debug, Default)]
pub(crate) enum AgentPolicyState {
    #[default]
    Missing,
    Loaded(AgentPolicy),
    Corrupt {
        code: &'static str,
        detail: String,
    },
}

const fn map_session_error(err: SessionError) -> RBusError {
    match err {
        SessionError::SessionNotFound | SessionError::RunNotPending => RBusError::NotFound,
        SessionError::TooManySessions => RBusError::Full,
        SessionError::SubjectAlreadyHasSession => RBusError::Conflict,
        SessionError::SessionNotActive | SessionError::SessionNotStopping => RBusError::Invalid,
        SessionError::InvalidName
        | SessionError::InvalidKind
        | SessionError::InvalidPairing
        | SessionError::InvalidScope
        | SessionError::IndefiniteTtlForbidden
        | SessionError::ExpiredTtl
        | SessionError::TtlExceedsMax
        | SessionError::TtlExceedsSession => RBusError::Invalid,
    }
}

fn parse_requested_scopes(req: &CallRequest) -> Result<Option<Vec<String>>, ExecFailure> {
    let raw_items: Vec<&str> = match req.arg("scopes") {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::List(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let Some(raw) = item.as_str() else {
                    return Err(ExecFailure::with_detail(
                        RBusError::Invalid,
                        "invalid_requested_scope",
                    ));
                };
                out.push(raw);
            }
            out
        }
        Some(Value::Str(csv)) => csv
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect(),
        Some(_) => {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_requested_scope",
            ));
        }
    };
    let mut out = Vec::with_capacity(raw_items.len());
    for raw in raw_items {
        let trimmed = raw.trim();
        if let Some(svc) = trimmed.strip_prefix("service:") {
            if !rustic_rbus::is_valid_service_name(svc) {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_requested_scope",
                ));
            }
            out.push(String::from(trimmed));
        } else {
            let norm = normalize_workspace_path(trimmed).map_err(ExecFailure::from_err)?;
            if norm == "/vault"
                || norm.starts_with("/vault/")
                || norm == "/missions"
                || norm.starts_with("/missions/")
            {
                return Err(ExecFailure::with_detail(
                    RBusError::Denied,
                    "scope_not_permitted_by_policy",
                ));
            }
            out.push(norm);
        }
    }
    Ok(Some(out))
}

/// Computes the narrowed policy grants for an optional list of requested scopes.
/// Never widens beyond what `/etc/agents/policy` explicitly permits.
fn select_policy_grants<'a>(
    rules: &[&'a PolicyRule],
    requested_scopes: Option<&[String]>,
) -> Result<Vec<(ResourceScope, String, &'a PolicyRule)>, ExecFailure> {
    let Some(req_scopes) = requested_scopes else {
        return Ok(rules
            .iter()
            .map(|r| (r.scope.to_resource_scope(), r.scope.as_display(), *r))
            .collect());
    };

    let mut grants = Vec::new();
    for wanted in req_scopes {
        let mut matched_any = false;
        for &rule in rules {
            match (&rule.scope, wanted.strip_prefix("service:")) {
                (PolicyScope::Service(svc), Some(req_svc)) if svc == req_svc => {
                    grants.push((
                        ResourceScope::Service(svc.clone()),
                        format!("service:{svc}"),
                        rule,
                    ));
                    matched_any = true;
                }
                (PolicyScope::Workspace(policy_dir), None)
                    if path_within_scope(wanted, policy_dir) =>
                {
                    grants.push((
                        ResourceScope::Workspace(wanted.clone()),
                        wanted.clone(),
                        rule,
                    ));
                    matched_any = true;
                }
                _ => {}
            }
        }
        if !matched_any {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "scope_not_permitted_by_policy",
            ));
        }
    }
    Ok(grants)
}

fn parse_requested_ttl_ticks(req: &CallRequest, tick: u64) -> Result<Option<u64>, ExecFailure> {
    if let Some(val) = req.arg("expires_tick") {
        let exp = match val {
            Value::U64(v) => Some(*v),
            Value::Null => None,
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_expires_tick",
                ));
            }
        };
        let valid_exp = validate_agent_ttl(tick, exp)
            .map_err(|e| ExecFailure::with_detail(map_session_error(e), e.as_str()))?;
        return Ok(Some(valid_exp - tick));
    }

    if let Some(val) = req.arg("ttl_ms") {
        return match val {
            Value::Null | Value::U64(0) => Err(ExecFailure::with_detail(
                RBusError::Invalid,
                SessionError::IndefiniteTtlForbidden.as_str(),
            )),
            Value::U64(ms) if *ms > MAX_AGENT_TTL => Err(ExecFailure::with_detail(
                RBusError::Invalid,
                SessionError::TtlExceedsMax.as_str(),
            )),
            Value::U64(ms) => Ok(Some(ms_to_ticks(*ms))),
            _ => Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_ttl_ms",
            )),
        };
    }

    match req.arg("ttl_ticks") {
        None => Ok(None),
        Some(Value::Null | Value::U64(0)) => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            SessionError::IndefiniteTtlForbidden.as_str(),
        )),
        Some(Value::U64(ticks)) if *ticks > MAX_AGENT_TTL_TICKS => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            SessionError::TtlExceedsMax.as_str(),
        )),
        Some(Value::U64(ticks)) => Ok(Some(*ticks)),
        Some(_) => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_ttl_ticks",
        )),
    }
}

impl<F: BrokerFs> BrokerEngine<F> {
    /// Returns the currently `Active` [`AgentSessionId`] bound to `subject`, if any.
    pub(crate) fn active_agent_session_id(&self, subject: SubjectId) -> Option<AgentSessionId> {
        self.agent_sessions
            .active_for_subject(subject)
            .map(|s| s.id)
    }

    /// Returns `true` if `caller` owns `mission` (admins own all; non-admins must match
    /// both `SubjectId` and active `Option<AgentSessionId>`).
    pub(crate) fn caller_owns_mission(
        &self,
        caller: CallerContext,
        mission: &MissionRecord,
    ) -> bool {
        if caller.is_admin {
            return true;
        }
        mission.owner() == caller.subject
            && mission.session_id == self.active_agent_session_id(caller.subject)
    }

    /// Verifies that `caller` owns `mission`, distinguishing session mismatch from PID mismatch.
    pub(crate) fn check_mission_ownership(
        &self,
        caller: CallerContext,
        mission: &MissionRecord,
    ) -> Result<(), ExecFailure> {
        if caller.is_admin {
            return Ok(());
        }
        if mission.owner() != caller.subject {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "mission_subject_mismatch",
            ));
        }
        if mission.session_id != self.active_agent_session_id(caller.subject) {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "mission_session_mismatch",
            ));
        }
        Ok(())
    }

    /// Registers an active run ID against `session_id` so staged stop waits for confirmation
    /// before transitioning to `Stopped` (hook for PR 10 runs).
    pub fn register_agent_run(
        &mut self,
        session_id: AgentSessionId,
        run_id: u64,
    ) -> Result<(), SessionError> {
        self.agent_sessions.register_run(session_id, run_id)
    }

    /// Removes a normally completed run ID from `session_id`.
    pub fn finish_agent_run(&mut self, session_id: AgentSessionId, run_id: u64) -> bool {
        self.agent_sessions.finish_run(session_id, run_id)
    }

    /// Validates grant TTL rules when issuing a grant via `handle_grant_issue`.
    ///
    /// Non-agent desktop/shell subjects keep their existing behavior unchanged; subjects with
    /// an active or stopping `AgentSession` are strictly bound to mandatory finite TTLs capped
    /// at `session.expires_tick`.
    pub(crate) fn validate_grant_for_agent_session(
        &self,
        subject: SubjectId,
        expires_tick: Option<u64>,
        tick: u64,
    ) -> Result<(), (RBusError, &'static str)> {
        if self.agent_sessions.is_subject_stopping(subject) {
            return Err((RBusError::Revoked, "agent_session_stopping"));
        }
        if let Some(session) = self.agent_sessions.active_for_subject(subject) {
            validate_agent_grant_ttl(tick, expires_tick, session.expires_tick)
                .map_err(|e| (RBusError::Invalid, e.as_str()))?;
        }
        Ok(())
    }

    /// Loads and validates `/etc/agents/policy` from RusticFS, updating `self.agent_policy`.
    ///
    /// - Missing file (`VfsError::NotFound`): valid empty deny-all policy (`Ok((policy, false))`).
    /// - Present and valid: `Ok((policy, true))`.
    /// - Present and corrupt / unreadable: caches `AgentPolicyState::Corrupt` and returns `Err`.
    pub(crate) fn load_agent_policy(
        &mut self,
    ) -> Result<(AgentPolicy, bool), (&'static str, String)> {
        match self.fs.read_file(AGENT_POLICY_PATH) {
            Ok(bytes) => match parse_policy_bytes(&bytes) {
                Ok(policy) => {
                    self.agent_policy = AgentPolicyState::Loaded(policy.clone());
                    Ok((policy, true))
                }
                Err(err) => {
                    let code = err.code();
                    let detail = err.describe();
                    self.agent_policy = AgentPolicyState::Corrupt {
                        code,
                        detail: detail.clone(),
                    };
                    Err((code, detail))
                }
            },
            Err(VfsError::NotFound) => {
                self.agent_policy = AgentPolicyState::Missing;
                Ok((AgentPolicy::empty(), false))
            }
            Err(vfs_err) => {
                let code = "policy_io_error";
                let detail = format!("failed to read {AGENT_POLICY_PATH}: {vfs_err:?}");
                self.agent_policy = AgentPolicyState::Corrupt {
                    code,
                    detail: detail.clone(),
                };
                Err((code, detail))
            }
        }
    }

    /// Sweeps all due agent sessions at broker `tick`, immediately revoking their grants,
    /// closing their pending approvals, and suspending their active missions (branches intact).
    pub(crate) fn sweep_expired_agent_sessions(&mut self, tick: u64) {
        let expired = self.agent_sessions.expire_due(tick);
        for (session_id, subject) in expired {
            let revoked_grants = self.authority.revoke_subject(subject, tick) as u64;
            self.app_firewall.clear_session_egress(session_id);
            self.close_approvals(|ticket| {
                ticket.subject() == subject || ticket.session_id() == Some(session_id)
            });
            self.workflows.forget_owner(subject);
            let _ = self.runs.request_kill_for_session(session_id, tick);
            let suspended =
                self.suspend_session_missions(session_id, "agent_session_expired", tick);
            let detail = format!(
                "pid={} revoked_grants={revoked_grants} suspended_missions={suspended}",
                subject.pid
            );
            let _ = self.record_audit(
                tick,
                subject,
                None,
                "agent",
                "session_expire",
                &format!("session:{session_id}"),
                AuditOutcome::Allowed,
                &detail,
            );
        }
    }

    /// Permanently ends any live agent sessions bound to `subject` when its last IPC
    /// connection disconnects, revoking all grants, closing approvals, and suspending missions.
    pub(crate) fn end_agent_session_on_disconnect(&mut self, subject: SubjectId, tick: u64) {
        let ended = self.agent_sessions.disconnect_subject(subject, tick);
        if ended.is_empty() {
            return;
        }
        let revoked_grants = self.authority.revoke_subject(subject, tick) as u64;
        for session_id in ended {
            self.app_firewall.clear_session_egress(session_id);
            self.close_approvals(|ticket| {
                ticket.subject() == subject || ticket.session_id() == Some(session_id)
            });
            let _ = self.runs.request_kill_for_session(session_id, tick);
            let suspended =
                self.suspend_session_missions(session_id, "agent_session_disconnected", tick);
            let detail = format!(
                "pid={} revoked_grants={revoked_grants} suspended_missions={suspended}",
                subject.pid
            );
            let _ = self.record_audit(
                tick,
                subject,
                None,
                "agent",
                "session_disconnect",
                &format!("session:{session_id}"),
                AuditOutcome::Allowed,
                &detail,
            );
        }
    }

    /// Suspends all active (`Open | Submitted`) missions belonging to `session_id`, persisting
    /// updated metadata while leaving RusticFS branches untouched for human review.
    pub(crate) fn suspend_session_missions(
        &mut self,
        session_id: AgentSessionId,
        reason: &str,
        tick: u64,
    ) -> u64 {
        let mission_ids: Vec<u64> = self
            .missions
            .all()
            .iter()
            .filter(|m| m.session_id == Some(session_id) && m.state.is_active())
            .map(|m| m.id)
            .collect();
        let mut suspended = 0u64;
        for mid in mission_ids {
            if let Some(snapshot) = self.missions.get(mid).cloned() {
                let _ = self.revoke_mission_authority(&snapshot, tick);
                if let Some(m) = self.missions.get_mut(mid)
                    && m.suspend(Some(reason), tick).is_ok()
                {
                    suspended += 1;
                }
                let _ = self.persist_mission_record(mid);
            }
        }
        suspended
    }

    fn count_live_grants_for(&self, subject: SubjectId, tick: u64) -> u64 {
        self.authority
            .list_grants()
            .iter()
            .filter(|g| g.subject == subject && self.authority.is_grant_live(g.id, tick))
            .count() as u64
    }

    pub(crate) fn exec_agent_session_open(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let raw_name = require_str_arg(req, "name")?;
        let name = validate_agent_name(raw_name)
            .map_err(|e| ExecFailure::with_detail(map_session_error(e), e.as_str()))?;
        let kind = match optional_str_arg(req, "kind")? {
            None => AgentKind::Custom,
            Some(raw) => AgentKind::parse(raw).ok_or_else(|| {
                ExecFailure::with_detail(RBusError::Invalid, SessionError::InvalidKind.as_str())
            })?,
        };
        let target_pid = req
            .arg("subject_pid")
            .and_then(Value::as_u64)
            .unwrap_or(caller.subject.pid);
        if target_pid == 0 {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_subject_pid",
            ));
        }
        if !caller.is_admin && target_pid != caller.subject.pid {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required_for_other_pid",
            ));
        }
        let target_subject = SubjectId::new(BOOT_GEN, target_pid);

        let pairing = match (
            optional_str_arg(req, "client_name")?,
            optional_str_arg(req, "pairing_code")?.or(optional_str_arg(req, "code")?),
        ) {
            (None, None) => None,
            (client_opt, code_opt) => Some(PairingInfo {
                client_name: String::from(client_opt.unwrap_or(name.as_str())),
                code: String::from(code_opt.unwrap_or("")),
                paired_tick: tick,
            }),
        };

        let requested_scopes = parse_requested_scopes(req)?;
        let requested_ttl_ticks_opt = parse_requested_ttl_ticks(req, tick)?;

        // Fail-closed: load & validate `/etc/agents/policy` BEFORE opening any agent session!
        let (policy, policy_loaded) = match self.load_agent_policy() {
            Ok(loaded) => loaded,
            Err((code, detail)) => {
                return Err(ExecFailure {
                    error: RBusError::Denied,
                    detail: "policy_corrupt",
                    new_version: None,
                    payload: Value::Map(vec![
                        (
                            String::from("error"),
                            Value::Str(String::from("policy_corrupt")),
                        ),
                        (String::from("policy_code"), Value::Str(String::from(code))),
                        (String::from("policy_error"), Value::Str(detail)),
                    ]),
                });
            }
        };

        let matched_rules = policy.matching_rules(&name, kind);
        let selected_grants = select_policy_grants(&matched_rules, requested_scopes.as_deref())?;

        let policy_max_ttl_ms = selected_grants
            .iter()
            .map(|(_, _, r)| r.max_ttl_ms)
            .max()
            .unwrap_or(DEFAULT_AGENT_SESSION_TTL_MS);
        let policy_max_ttl_ticks = ms_to_ticks(policy_max_ttl_ms);
        let requested_ttl_ticks =
            requested_ttl_ticks_opt.unwrap_or(ms_to_ticks(DEFAULT_AGENT_SESSION_TTL_MS));
        let effective_ttl_ticks = requested_ttl_ticks
            .min(policy_max_ttl_ticks)
            .min(MAX_AGENT_TTL_TICKS);
        let session_expires_tick = tick
            .checked_add(effective_ttl_ticks)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "ttl_overflow"))?;

        let allowed_scopes: Vec<String> = selected_grants
            .iter()
            .map(|(_, label, _)| label.clone())
            .collect();

        let session = self
            .agent_sessions
            .open(NewSessionParams {
                kind,
                name: name.clone(),
                subject: target_subject,
                pairing,
                created_tick: tick,
                expires_tick: Some(session_expires_tick),
                allowed_scopes,
            })
            .map_err(|e| ExecFailure::with_detail(map_session_error(e), e.as_str()))?
            .clone();

        // Issue policy-permitted concrete scoped grants with mandatory finite TTL <= session expiry.
        let mut grant_ids = Vec::with_capacity(selected_grants.len());
        for (scope, _, rule) in &selected_grants {
            let grant_ttl_ticks = effective_ttl_ticks.min(ms_to_ticks(rule.max_ttl_ms));
            let grant_expires = tick
                .saturating_add(grant_ttl_ticks)
                .min(session.expires_tick);
            let gid = self.authority.issue_grant(
                target_subject,
                scope.clone(),
                rule.actions,
                AutonomyMode::Delegated,
                rule.confirmation,
                tick,
                Some(grant_expires),
                None,
            );
            grant_ids.push(gid.raw());
        }

        let active_grants = self.count_live_grants_for(target_subject, tick);
        let Value::Map(mut fields) = encode_session(&session, active_grants) else {
            unreachable!();
        };
        fields.push((
            String::from("ttl_ms"),
            Value::U64(effective_ttl_ticks.saturating_mul(AGENT_TICK_MS)),
        ));
        fields.push((String::from("ttl_ticks"), Value::U64(effective_ttl_ticks)));
        fields.push((
            String::from("grant_ids"),
            Value::List(grant_ids.into_iter().map(Value::U64).collect()),
        ));
        fields.push((String::from("policy_loaded"), Value::Bool(policy_loaded)));
        let res = format!("session:{}", session.id);
        Ok((None, Value::Map(fields), res))
    }

    pub(crate) fn exec_agent_session_info(
        &self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let requested_id = req
            .arg("session_id")
            .and_then(Value::as_u64)
            .filter(|&id| id > 0);
        let session = match requested_id {
            Some(sid) => {
                if !caller.is_admin && self.active_agent_session_id(caller.subject) != Some(sid) {
                    return Err(ExecFailure::with_detail(
                        RBusError::Denied,
                        "agent_session_mismatch",
                    ));
                }
                self.agent_sessions.get(sid).ok_or_else(|| {
                    ExecFailure::with_detail(RBusError::NotFound, "agent_session_not_found")
                })?
            }
            None => self
                .agent_sessions
                .active_for_subject(caller.subject)
                .ok_or_else(|| {
                    ExecFailure::with_detail(RBusError::NotFound, "agent_session_not_found")
                })?,
        };
        let active_grants = self.count_live_grants_for(session.subject, tick);
        let grants = crate::agent_pairing_ops::encode_live_grants_for(
            &self.authority,
            session.subject,
            tick,
        );
        let Value::Map(mut fields) = encode_session(session, active_grants) else {
            unreachable!();
        };
        fields.push((String::from("grants"), Value::List(grants)));
        fields.push((String::from("now_tick"), Value::U64(tick)));
        fields.push((
            String::from("compositor_available"),
            Value::Bool(self.ui.is_some()),
        ));
        let res = format!("session:{}", session.id);
        Ok((None, Value::Map(fields), res))
    }

    pub(crate) fn exec_agent_session_list(
        &self,
        caller: CallerContext,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let items: Vec<Value> = if caller.is_admin {
            self.agent_sessions
                .all()
                .iter()
                .map(|s| encode_session(s, self.count_live_grants_for(s.subject, tick)))
                .collect()
        } else {
            self.agent_sessions
                .active_for_subject(caller.subject)
                .into_iter()
                .map(|s| encode_session(s, self.count_live_grants_for(s.subject, tick)))
                .collect()
        };
        let count = items.len() as u64;
        let payload = Value::Map(vec![
            (String::from("sessions"), Value::List(items)),
            (String::from("count"), Value::U64(count)),
        ]);
        Ok((None, payload, String::from("service:agent")))
    }

    pub(crate) fn exec_agent_session_stop(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let requested_id = req
            .arg("session_id")
            .and_then(Value::as_u64)
            .filter(|&id| id > 0);
        let sid = match requested_id {
            Some(id) => {
                if !caller.is_admin && self.active_agent_session_id(caller.subject) != Some(id) {
                    return Err(ExecFailure::with_detail(
                        RBusError::Denied,
                        "agent_session_mismatch",
                    ));
                }
                id
            }
            None => self
                .active_agent_session_id(caller.subject)
                .ok_or_else(|| {
                    ExecFailure::with_detail(RBusError::NotFound, "agent_session_not_found")
                })?,
        };

        let mut extra_runs = Vec::new();
        if let Some(raw_runs) = req.arg("pending_run_ids")
            && !matches!(raw_runs, Value::Null)
        {
            if !caller.is_admin {
                return Err(ExecFailure::with_detail(
                    RBusError::Denied,
                    "admin_required",
                ));
            }
            match raw_runs {
                Value::List(items) => {
                    for item in items {
                        let Some(rid) = item.as_u64().filter(|&r| r > 0) else {
                            return Err(ExecFailure::with_detail(
                                RBusError::Invalid,
                                "invalid_pending_run_ids",
                            ));
                        };
                        extra_runs.push(rid);
                    }
                }
                Value::Str(csv) => {
                    for tok in csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                        let rid = tok.parse::<u64>().ok().filter(|&r| r > 0).ok_or_else(|| {
                            ExecFailure::with_detail(RBusError::Invalid, "invalid_pending_run_ids")
                        })?;
                        extra_runs.push(rid);
                    }
                }
                _ => {
                    return Err(ExecFailure::with_detail(
                        RBusError::Invalid,
                        "invalid_pending_run_ids",
                    ));
                }
            }
        }
        let reason = optional_str_arg(req, "reason")?.unwrap_or("agent_session_stopped");

        let (subject, initial_state) = {
            let s = self.agent_sessions.get(sid).ok_or_else(|| {
                ExecFailure::with_detail(RBusError::NotFound, "agent_session_not_found")
            })?;
            (s.subject, s.state)
        };

        // Already terminal: return current stop status idempotently.
        if initial_state.is_terminal() {
            let s = self.agent_sessions.get(sid).expect("exists").clone();
            let payload = stop_response_payload(&s, 0, 0);
            return Ok((None, payload, format!("session:{sid}")));
        }

        // Flush audit anchor before stopping the session (and again when `agent.session_stop` is logged).
        self.audit_chain.flush_anchor(&mut self.fs);

        // Include every active run tracked by `RunTable` for this session before staged stop begins.
        for run_id in self.runs.active_run_ids_for_session(sid) {
            if !extra_runs.contains(&run_id) {
                extra_runs.push(run_id);
            }
        }

        // Stage 0 -> Stopping (records active + extra pending run IDs).
        self.agent_sessions
            .begin_stop(sid, &extra_runs, tick)
            .map_err(|e| ExecFailure::with_detail(map_session_error(e), e.as_str()))?;

        // Stage 1: immediately revoke ALL grants, close pending approvals, clear workflows & egress,
        // and request immediate termination of all runs owned by this session.
        let revoked_grants = self.authority.revoke_subject(subject, tick) as u64;
        self.app_firewall.clear_session_egress(sid);
        self.close_approvals(|ticket| {
            ticket.subject() == subject || ticket.session_id() == Some(sid)
        });
        self.workflows.forget_owner(subject);
        let cancelled_queued = self.runs.request_kill_for_session(sid, tick);
        for run_id in cancelled_queued {
            let _ = self.agent_sessions.confirm_run_stopped(sid, run_id, tick);
            self.agent_sessions.finish_run(sid, run_id);
        }

        // Stage 2: suspend all active missions of this session (branches untouched!).
        let suspended_missions = self.suspend_session_missions(sid, reason, tick);

        // Stage 3: mark stages 1 & 2 fenced; reach Stopped ONLY if 0 pending runs remain.
        let updated = self
            .agent_sessions
            .record_stop_fenced(sid, tick)
            .map_err(|e| ExecFailure::with_detail(map_session_error(e), e.as_str()))?
            .clone();

        let payload = stop_response_payload(&updated, revoked_grants, suspended_missions);
        Ok((None, payload, format!("session:{sid}")))
    }

    pub(crate) fn exec_agent_confirm_run_stopped(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required",
            ));
        }
        let sid = req
            .arg("session_id")
            .and_then(Value::as_u64)
            .filter(|&id| id > 0)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "missing_session_id"))?;
        let run_id = req
            .arg("run_id")
            .and_then(Value::as_u64)
            .filter(|&id| id > 0)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "missing_run_id"))?;

        let updated = self
            .agent_sessions
            .confirm_run_stopped(sid, run_id, tick)
            .map_err(|e| ExecFailure::with_detail(map_session_error(e), e.as_str()))?
            .clone();

        let Value::Map(mut fields) = stop_response_payload(&updated, 0, 0) else {
            unreachable!();
        };
        fields.push((String::from("confirmed_run_id"), Value::U64(run_id)));
        Ok((None, Value::Map(fields), format!("session:{sid}")))
    }

    pub(crate) fn exec_agent_policy_show(
        &mut self,
        caller: CallerContext,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required",
            ));
        }
        let _ = self.load_agent_policy();
        let (status, rule_count, rendered, error_code, error_msg, rules) = match &self.agent_policy
        {
            AgentPolicyState::Missing => (
                "missing",
                0u64,
                render_policy(&AgentPolicy::empty()),
                String::new(),
                String::new(),
                Vec::new(),
            ),
            AgentPolicyState::Loaded(policy) => (
                "loaded",
                policy.rules.len() as u64,
                render_policy(policy),
                String::new(),
                String::new(),
                policy.rules.iter().map(encode_policy_rule).collect(),
            ),
            AgentPolicyState::Corrupt { code, detail } => (
                "corrupt",
                0u64,
                String::new(),
                String::from(*code),
                detail.clone(),
                Vec::new(),
            ),
        };
        let payload = Value::Map(vec![
            (
                String::from("path"),
                Value::Str(String::from(AGENT_POLICY_PATH)),
            ),
            (String::from("status"), Value::Str(String::from(status))),
            (String::from("rule_count"), Value::U64(rule_count)),
            (String::from("rendered"), Value::Str(rendered)),
            (String::from("error_code"), Value::Str(error_code)),
            (String::from("error"), Value::Str(error_msg)),
            (String::from("rules"), Value::List(rules)),
        ]);
        Ok((None, payload, String::from(AGENT_POLICY_PATH)))
    }

    pub(crate) fn exec_agent_policy_reload(
        &mut self,
        caller: CallerContext,
    ) -> Result<ExecSuccess, ExecFailure> {
        if !caller.is_admin {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "admin_required",
            ));
        }
        match self.load_agent_policy() {
            Ok((policy, loaded)) => {
                let status = if loaded { "loaded" } else { "missing" };
                let payload = Value::Map(vec![
                    (
                        String::from("path"),
                        Value::Str(String::from(AGENT_POLICY_PATH)),
                    ),
                    (String::from("status"), Value::Str(String::from(status))),
                    (
                        String::from("rule_count"),
                        Value::U64(policy.rules.len() as u64),
                    ),
                    (String::from("rendered"), Value::Str(render_policy(&policy))),
                ]);
                Ok((None, payload, String::from(AGENT_POLICY_PATH)))
            }
            Err((code, detail)) => Err(ExecFailure {
                error: RBusError::Invalid,
                detail: "policy_corrupt",
                new_version: None,
                payload: Value::Map(vec![
                    (
                        String::from("path"),
                        Value::Str(String::from(AGENT_POLICY_PATH)),
                    ),
                    (String::from("status"), Value::Str(String::from("corrupt"))),
                    (
                        String::from("error"),
                        Value::Str(String::from("policy_corrupt")),
                    ),
                    (String::from("policy_code"), Value::Str(String::from(code))),
                    (String::from("policy_error"), Value::Str(detail)),
                ]),
            }),
        }
    }
}

fn stop_response_payload(
    session: &rustic_agent::AgentSession,
    revoked_grants: u64,
    suspended_missions: u64,
) -> Value {
    let (stage, access_revoked, missions_suspended, pending, confirmed_tick, stop_val) =
        match &session.stop {
            Some(stop) => (
                stop.stage.as_str(),
                stop.access_revoked,
                stop.missions_suspended,
                stop.pending_run_ids
                    .iter()
                    .map(|&id| Value::U64(id))
                    .collect(),
                stop.confirmed_tick,
                encode_staged_stop(stop),
            ),
            None => (
                if session.state == AgentSessionState::Stopped
                    || session.state == AgentSessionState::Expired
                {
                    "stopped"
                } else {
                    "revoking_access"
                },
                session.state.is_terminal(),
                session.state.is_terminal(),
                Vec::new(),
                None,
                Value::Null,
            ),
        };
    Value::Map(vec![
        (String::from("session_id"), Value::U64(session.id)),
        (
            String::from("state"),
            Value::Str(String::from(session.state.as_str())),
        ),
        (String::from("stage"), Value::Str(String::from(stage))),
        (String::from("access_revoked"), Value::Bool(access_revoked)),
        (
            String::from("missions_suspended"),
            Value::Bool(missions_suspended),
        ),
        (String::from("pending_run_ids"), Value::List(pending)),
        (
            String::from("confirmed_tick"),
            confirmed_tick.map_or(Value::Null, Value::U64),
        ),
        (String::from("revoked_grants"), Value::U64(revoked_grants)),
        (
            String::from("suspended_missions"),
            Value::U64(suspended_missions),
        ),
        (String::from("stop"), stop_val),
    ])
}
