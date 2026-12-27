// SPDX-License-Identifier: Apache-2.0
//! Broker self-grant introspection (`agent.grants`), Trusted System Prompt external agent
//! pairing (`agent.pair_request`, `agent.pair_poll`, `agent.pair_cancel`), and explicit
//! agent permission requests (`approval.request`).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::{
    AgentKind, DEFAULT_AGENT_SESSION_TTL_MS, ExactApprovalRecord, MAX_AGENT_TTL,
    NewExactApprovalParams, NewSessionParams, PairingInfo, ms_to_ticks, validate_agent_name,
};
use rustic_rbus::{
    ActionMask, AuditOutcome, AuthorityTable, AutonomyMode, CallRequest, ConfirmationPolicy,
    GrantRecord, RBusError, ResourceScope, SubjectId, Value, normalize_workspace_path,
};

use crate::agent_schema::encode_grant_record;
use crate::approval_schema::{encode_exact_summary, ticket_call_bundle};
use crate::engine::{
    ApprovalRecord, BrokerEngine, BrokerFs, CallerContext, DEFAULT_APPROVAL_TTL_TICKS, ExecFailure,
    ExecSuccess, MAX_APPROVAL_ENTRIES, MAX_PENDING_APPROVALS_PER_SUBJECT, optional_str_arg,
    require_str_arg,
};
use crate::permission_ops::parse_permission_request;
use crate::ui_client::{TRUSTED_PROMPT_ARMING_DELAY_MS, UiTrustedPromptRequest};

/// Mandatory external-egress privacy warning shown on every external agent pairing prompt.
pub const MANDATORY_EXTERNAL_EGRESS_WARNING: &str = "Files read by an external agent are sent to its external provider (Anthropic/OpenAI). RusticOS only controls actions inside RusticOS.";

/// Default recommended poll interval (ms) for pairing trusted prompts.
pub const PAIR_POLL_RECOMMENDED_MS: u64 = 250;

/// Active external-agent pairing prompt waiting for human confirmation in the compositor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PendingPairing {
    pub(crate) prompt_id: u64,
    pub(crate) subject: SubjectId,
    pub(crate) client_name: String,
    pub(crate) pairing_code: String,
    pub(crate) scope: String,
    pub(crate) ttl_ms: u64,
    pub(crate) created_tick: u64,
}

/// Encodes all currently live grants owned by `subject` at `tick`.
pub(crate) fn encode_live_grants_for(
    authority: &AuthorityTable,
    subject: SubjectId,
    tick: u64,
) -> Vec<Value> {
    authority
        .list_grants()
        .iter()
        .filter(|g| g.subject == subject && authority.is_grant_live(g.id, tick))
        .map(encode_grant_record)
        .collect()
}

fn format_scope_display(scope: &ResourceScope) -> String {
    match scope {
        ResourceScope::Workspace(p) => p.clone(),
        ResourceScope::Service(s) => format!("service:{s}"),
        ResourceScope::Process(p) => format!("pid:{p}"),
        ResourceScope::Global => String::from("*"),
    }
}

pub(crate) fn is_forbidden_agent_workspace(norm: &str) -> bool {
    norm == "/"
        || norm == "/vault"
        || norm.starts_with("/vault/")
        || norm == "/missions"
        || norm.starts_with("/missions/")
        || norm == "/etc"
        || norm.starts_with("/etc/")
        || norm == "/var"
        || norm.starts_with("/var/")
        || norm == "/bin"
        || norm.starts_with("/bin/")
        || norm == "/dev"
        || norm.starts_with("/dev/")
}

fn is_clean_pairing_code(raw: &str) -> bool {
    raw.len() == 6 && raw.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn derive_pairing_code(subject: SubjectId, client_name: &str, scope: &str, tick: u64) -> String {
    let mut input = Vec::new();
    input.extend_from_slice(&subject.boot_gen.to_le_bytes());
    input.extend_from_slice(&subject.pid.to_le_bytes());
    input.extend_from_slice(&tick.to_le_bytes());
    input.extend_from_slice(client_name.as_bytes());
    input.push(b':');
    input.extend_from_slice(scope.as_bytes());
    let digest = rustic_crypto::sha256(&input);
    const ALPHABET: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(6);
    for &byte in &digest[..3] {
        out.push(ALPHABET[(byte >> 4) as usize] as char);
        out.push(ALPHABET[(byte & 0x0F) as usize] as char);
    }
    out
}

fn is_clean_token(raw: &str, max_len: usize) -> bool {
    let trimmed = raw.trim();
    !trimmed.is_empty()
        && trimmed.len() <= max_len
        && trimmed
            .chars()
            .all(|ch| (ch as u32) >= 0x20 && ch != '\x7F')
}

impl<F: BrokerFs> BrokerEngine<F> {
    /// Returns the caller's own live grants, session state, broker clock, and compositor
    /// availability without ever exposing another subject's grants.
    pub(crate) fn exec_agent_grants(
        &self,
        caller: CallerContext,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let grants = encode_live_grants_for(&self.authority, caller.subject, tick);
        let active_grants = grants.len() as u64;
        let session = self.agent_sessions.active_for_subject(caller.subject);
        let allowed_scopes: Vec<Value> = if let Some(s) = session {
            s.allowed_scopes
                .iter()
                .map(|sc| Value::Str(sc.clone()))
                .collect()
        } else {
            self.authority
                .list_grants()
                .iter()
                .filter(|g| g.subject == caller.subject && self.authority.is_grant_live(g.id, tick))
                .map(|g: &GrantRecord| Value::Str(format_scope_display(&g.scope)))
                .collect()
        };
        let payload = Value::Map(vec![
            (String::from("subject_pid"), Value::U64(caller.subject.pid)),
            (
                String::from("boot_gen"),
                Value::U64(caller.subject.boot_gen),
            ),
            (String::from("now_tick"), Value::U64(tick)),
            (String::from("has_session"), Value::Bool(session.is_some())),
            (
                String::from("session_id"),
                session.map_or(Value::Null, |s| Value::U64(s.id)),
            ),
            (
                String::from("state"),
                Value::Str(String::from(
                    session.map_or("unpaired", |s| s.state.as_str()),
                )),
            ),
            (String::from("active_grants"), Value::U64(active_grants)),
            (String::from("grants"), Value::List(grants)),
            (String::from("allowed_scopes"), Value::List(allowed_scopes)),
            (
                String::from("compositor_available"),
                Value::Bool(self.ui.is_some()),
            ),
        ]);
        Ok((None, payload, format!("pid:{}", caller.subject.pid)))
    }

    /// Initiates a hardware-confirmed Trusted System Prompt pairing flow for an external agent.
    ///
    /// Returns `Unsupported / ui_unavailable` in headless environments (no compositor attached),
    /// ensuring `mode=rbus` and CLI workflows never block on a desktop compositor.
    pub(crate) fn exec_agent_pair_request(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        if self.ui.is_none() {
            return Err(ExecFailure::with_detail(
                RBusError::Unsupported,
                "ui_unavailable",
            ));
        }

        // Enforce single active external MCP agent session at a time.
        if self
            .agent_sessions
            .all()
            .iter()
            .any(|s| s.kind == AgentKind::ExternalMcp && s.state.is_live())
        {
            return Err(ExecFailure::with_detail(
                RBusError::Conflict,
                "external_agent_session_already_active",
            ));
        }
        if let Some(existing) = self.pending_pairing.as_ref()
            && existing.subject != caller.subject
        {
            return Err(ExecFailure::with_detail(
                RBusError::Conflict,
                "pairing_already_in_progress",
            ));
        }

        let raw_client = optional_str_arg(req, "client_name")?.unwrap_or("external-mcp");
        let client_name = validate_agent_name(raw_client)
            .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "invalid_client_name"))?;
        let raw_scope = require_str_arg(req, "scope")?;
        let scope = normalize_workspace_path(raw_scope).map_err(ExecFailure::from_err)?;
        if is_forbidden_agent_workspace(&scope) {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "scope_not_permitted",
            ));
        }

        let ttl_ms = match req.arg("ttl_ms") {
            None | Some(Value::Null) => DEFAULT_AGENT_SESSION_TTL_MS,
            Some(Value::U64(0)) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "indefinite_agent_ttl_forbidden",
                ));
            }
            Some(Value::U64(ms)) if *ms > MAX_AGENT_TTL => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "agent_ttl_exceeds_max",
                ));
            }
            Some(Value::U64(ms)) => *ms,
            Some(_) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_ttl_ms",
                ));
            }
        };

        // Fail-closed if `/etc/agents/policy` is present and corrupt.
        if let Err((code, detail)) = self.load_agent_policy() {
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

        let pairing_code = match optional_str_arg(req, "pairing_code")? {
            Some(code) if is_clean_pairing_code(code) => code.to_ascii_uppercase(),
            Some(_) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_pairing_code",
                ));
            }
            None => derive_pairing_code(caller.subject, &client_name, &scope, tick),
        };

        let detail_lines = vec![
            format!("Client: {client_name}"),
            format!("Pairing code: {pairing_code}"),
            format!("Requested folder: {scope}"),
            String::from(MANDATORY_EXTERNAL_EGRESS_WARNING),
        ];

        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let shown = ui
            .trusted_prompt_show(&UiTrustedPromptRequest {
                prompt_id: 0,
                kind: 1, // pairing
                title: String::from("External Agent Pairing"),
                actor: client_name.clone(),
                action_summary: format!("Allow {client_name} access to {scope}"),
                detail_lines,
                agent_reason: None,
                digest_short: pairing_code.clone(),
                allow_label: String::from("Pair & Allow"),
                deny_label: String::from("Deny"),
                created_ms: tick.saturating_mul(10),
            })
            .map_err(ExecFailure::from_ui)?;

        self.pending_pairing = Some(PendingPairing {
            prompt_id: shown.prompt_id,
            subject: caller.subject,
            client_name: client_name.clone(),
            pairing_code: pairing_code.clone(),
            scope: scope.clone(),
            ttl_ms,
            created_tick: tick,
        });

        let payload = Value::Map(vec![
            (String::from("prompt_id"), Value::U64(shown.prompt_id)),
            (String::from("pairing_code"), Value::Str(pairing_code)),
            (String::from("client_name"), Value::Str(client_name)),
            (String::from("scope"), Value::Str(scope.clone())),
            (String::from("status"), Value::Str(String::from("pending"))),
            (
                String::from("warning"),
                Value::Str(String::from(MANDATORY_EXTERNAL_EGRESS_WARNING)),
            ),
            (
                String::from("arming_delay_ms"),
                Value::U64(TRUSTED_PROMPT_ARMING_DELAY_MS),
            ),
            (
                String::from("recommended_poll_ms"),
                Value::U64(PAIR_POLL_RECOMMENDED_MS),
            ),
        ]);
        Ok((None, payload, format!("pair:{scope}")))
    }

    /// Non-blocking poll of an in-flight external agent pairing Trusted System Prompt.
    ///
    /// On human hardware approval, atomically opens an `ExternalMcp` session with finite TTL
    /// and concrete scoped grants.
    pub(crate) fn exec_agent_pair_poll(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let Some(pending) = self.pending_pairing.clone() else {
            return Err(ExecFailure::with_detail(
                RBusError::NotFound,
                "no_pending_pairing",
            ));
        };
        if !caller.is_admin && pending.subject != caller.subject {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "pairing_owner_mismatch",
            ));
        }
        if let Some(req_pid) = req.arg("prompt_id").and_then(Value::as_u64)
            && req_pid != 0
            && req_pid != pending.prompt_id
        {
            return Err(ExecFailure::with_detail(
                RBusError::NotFound,
                "pairing_prompt_mismatch",
            ));
        }

        let ui = self
            .ui
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "ui_unavailable"))?;
        let st = ui.trusted_prompt_poll().map_err(ExecFailure::from_ui)?;

        if st.has_decision && st.decision_prompt_id == pending.prompt_id {
            self.pending_pairing = None;
            let decision = st.decision_str();
            if decision == "approved" {
                return self.complete_approved_pairing(pending, tick);
            }
            let payload = Value::Map(vec![
                (String::from("resolved"), Value::Bool(true)),
                (String::from("status"), Value::Str(String::from(decision))),
                (String::from("decision"), Value::Str(String::from(decision))),
                (String::from("prompt_id"), Value::U64(pending.prompt_id)),
                (
                    String::from("pairing_code"),
                    Value::Str(pending.pairing_code),
                ),
                (String::from("scope"), Value::Str(pending.scope.clone())),
            ]);
            return Ok((None, payload, format!("pair:{}", pending.scope)));
        }

        if !st.active {
            self.pending_pairing = None;
            let payload = Value::Map(vec![
                (String::from("resolved"), Value::Bool(true)),
                (
                    String::from("status"),
                    Value::Str(String::from("dismissed")),
                ),
                (
                    String::from("decision"),
                    Value::Str(String::from("dismissed")),
                ),
                (String::from("prompt_id"), Value::U64(pending.prompt_id)),
                (
                    String::from("pairing_code"),
                    Value::Str(pending.pairing_code),
                ),
                (String::from("scope"), Value::Str(pending.scope.clone())),
            ]);
            return Ok((None, payload, format!("pair:{}", pending.scope)));
        }

        let payload = Value::Map(vec![
            (String::from("resolved"), Value::Bool(false)),
            (String::from("status"), Value::Str(String::from("pending"))),
            (String::from("decision"), Value::Null),
            (String::from("prompt_id"), Value::U64(pending.prompt_id)),
            (
                String::from("pairing_code"),
                Value::Str(pending.pairing_code),
            ),
            (String::from("armed"), Value::Bool(st.armed)),
            (
                String::from("remaining_arming_ms"),
                Value::U64(st.remaining_arming_ms),
            ),
            (
                String::from("recommended_poll_ms"),
                Value::U64(PAIR_POLL_RECOMMENDED_MS),
            ),
        ]);
        Ok((None, payload, format!("pair:{}", pending.scope)))
    }

    fn complete_approved_pairing(
        &mut self,
        pending: PendingPairing,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let (policy, _) = match self.load_agent_policy() {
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

        let ttl_ticks = ms_to_ticks(pending.ttl_ms.min(MAX_AGENT_TTL));
        let expires_tick = tick
            .checked_add(ttl_ticks)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "ttl_overflow"))?;

        let session = self
            .agent_sessions
            .open(NewSessionParams {
                kind: AgentKind::ExternalMcp,
                name: pending.client_name.clone(),
                subject: pending.subject,
                pairing: Some(PairingInfo {
                    client_name: pending.client_name.clone(),
                    code: pending.pairing_code.clone(),
                    paired_tick: tick,
                }),
                created_tick: tick,
                expires_tick: Some(expires_tick),
                allowed_scopes: vec![
                    pending.scope.clone(),
                    String::from("service:mission"),
                    String::from("service:run"),
                    String::from("service:agent"),
                    String::from("service:approval"),
                ],
            })
            .map_err(|_| ExecFailure::with_detail(RBusError::Conflict, "session_open_failed"))?
            .clone();

        // Issue concrete finite grants for the human-approved scope plus isolated mission/run
        // services. Rule 1 vs Rule 3: live workspace receives ONLY `READ | SNAPSHOT` (never
        // direct live `WRITE`, `CREATE`, or `DELETE`); edits happen freely inside `Open`
        // CoW mission branches (`/missions/<branch_id>`) by passing `mission_id`.
        // If `/etc/agents/policy` defines a tighter TTL for this agent, honor that ceiling.
        let policy_max_ttl_ms = policy
            .matching_rules(&pending.client_name, AgentKind::ExternalMcp)
            .iter()
            .map(|r| r.max_ttl_ms)
            .max()
            .unwrap_or(pending.ttl_ms);
        let grant_ttl_ticks = ms_to_ticks(pending.ttl_ms.min(policy_max_ttl_ms));
        let grant_expires = tick
            .saturating_add(grant_ttl_ticks)
            .min(session.expires_tick);

        let mut grant_ids = Vec::with_capacity(5);
        let ws_grant = self.authority.issue_grant(
            pending.subject,
            ResourceScope::Workspace(pending.scope.clone()),
            ActionMask::READ | ActionMask::SNAPSHOT,
            AutonomyMode::Delegated,
            ConfirmationPolicy::None,
            tick,
            Some(grant_expires),
            None,
        );
        grant_ids.push(ws_grant.raw());

        let mission_grant = self.authority.issue_grant(
            pending.subject,
            ResourceScope::Service(String::from("mission")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::SNAPSHOT,
            AutonomyMode::Delegated,
            ConfirmationPolicy::None,
            tick,
            Some(grant_expires),
            None,
        );
        grant_ids.push(mission_grant.raw());

        let run_grant = self.authority.issue_grant(
            pending.subject,
            ResourceScope::Service(String::from("run")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::EXEC,
            AutonomyMode::Delegated,
            ConfirmationPolicy::None,
            tick,
            Some(grant_expires),
            None,
        );
        grant_ids.push(run_grant.raw());

        let agent_grant = self.authority.issue_grant(
            pending.subject,
            ResourceScope::Service(String::from("agent")),
            ActionMask::READ | ActionMask::WRITE,
            AutonomyMode::Delegated,
            ConfirmationPolicy::None,
            tick,
            Some(grant_expires),
            None,
        );
        grant_ids.push(agent_grant.raw());

        let approval_grant = self.authority.issue_grant(
            pending.subject,
            ResourceScope::Service(String::from("approval")),
            ActionMask::READ | ActionMask::CREATE,
            AutonomyMode::Delegated,
            ConfirmationPolicy::None,
            tick,
            Some(grant_expires),
            None,
        );
        grant_ids.push(approval_grant.raw());

        let payload = Value::Map(vec![
            (String::from("resolved"), Value::Bool(true)),
            (String::from("status"), Value::Str(String::from("approved"))),
            (
                String::from("decision"),
                Value::Str(String::from("approved")),
            ),
            (String::from("prompt_id"), Value::U64(pending.prompt_id)),
            (String::from("session_id"), Value::U64(session.id)),
            (String::from("client_name"), Value::Str(pending.client_name)),
            (
                String::from("pairing_code"),
                Value::Str(pending.pairing_code),
            ),
            (String::from("scope"), Value::Str(pending.scope.clone())),
            (
                String::from("expires_tick"),
                Value::U64(session.expires_tick),
            ),
            (
                String::from("grant_ids"),
                Value::List(grant_ids.into_iter().map(Value::U64).collect()),
            ),
            (
                String::from("warning"),
                Value::Str(String::from(MANDATORY_EXTERNAL_EGRESS_WARNING)),
            ),
        ]);
        Ok((None, payload, format!("session:{}", session.id)))
    }

    /// Cancels an active pairing prompt belonging to `caller` and dismisses it in the compositor.
    pub(crate) fn exec_agent_pair_cancel(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let Some(pending) = self.pending_pairing.clone() else {
            return Ok((
                None,
                Value::Map(vec![(String::from("cancelled"), Value::Bool(false))]),
                String::from("service:agent"),
            ));
        };
        if !caller.is_admin && pending.subject != caller.subject {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "pairing_owner_mismatch",
            ));
        }
        if let Some(req_pid) = req.arg("prompt_id").and_then(Value::as_u64)
            && req_pid != 0
            && req_pid != pending.prompt_id
        {
            return Err(ExecFailure::with_detail(
                RBusError::NotFound,
                "pairing_prompt_mismatch",
            ));
        }
        self.pending_pairing = None;
        if let Some(ui) = self.ui.as_deref_mut() {
            let _ = ui.trusted_prompt_dismiss(pending.prompt_id);
        }
        let payload = Value::Map(vec![
            (String::from("cancelled"), Value::Bool(true)),
            (String::from("prompt_id"), Value::U64(pending.prompt_id)),
        ]);
        Ok((None, payload, format!("pair:{}", pending.scope)))
    }

    /// Clears any pending pairing prompt owned by `subject` when it disconnects or is revoked.
    pub(crate) fn clear_pending_pairing_for(&mut self, subject: SubjectId) {
        if self
            .pending_pairing
            .as_ref()
            .is_some_and(|p| p.subject == subject)
            && let Some(pending) = self.pending_pairing.take()
            && let Some(ui) = self.ui.as_deref_mut()
        {
            let _ = ui.trusted_prompt_dismiss(pending.prompt_id);
        }
    }

    /// Submits an explicit confirmation-required permission request ticket (`approval.request`)
    /// so connected agents can request workspace, service, or egress access and poll it via
    /// `approval.wait` (`permission_wait`). Upon human approval, the broker applies the concrete
    /// finite-TTL authority grant or exact `(host, port)` firewall egress rule.
    pub(crate) fn exec_approval_request(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let kind = require_str_arg(req, "kind")?;
        if !matches!(kind, "workspace" | "service" | "egress" | "action") {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_permission_kind",
            ));
        }
        let raw_resource = require_str_arg(req, "resource")?;
        let action = match optional_str_arg(req, "action")? {
            Some(a) if !a.trim().is_empty() => a,
            _ if kind == "egress" => "read",
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "missing_action",
                ));
            }
        };
        let reason = require_str_arg(req, "reason")?;

        if !is_clean_token(action, 64) {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_permission_action",
            ));
        }

        let session_id = self.active_agent_session_id(caller.subject);
        let session_expires = session_id
            .and_then(|sid| self.agent_sessions.get(sid))
            .map(|s| s.expires_tick);

        let validated =
            parse_permission_request(req, kind, raw_resource, action, tick, session_expires)?;

        if let Some(mid) = req
            .arg("mission_id")
            .and_then(Value::as_u64)
            .filter(|&id| id > 0)
        {
            let m = self.missions.get(mid).ok_or_else(|| {
                ExecFailure::with_detail(RBusError::NotFound, "mission_not_found")
            })?;
            self.check_mission_ownership(caller, m)?;
        }

        // Enforce per-subject pending ticket quota so one agent cannot flood the approval queue.
        let subject_pending = self
            .approvals
            .iter()
            .filter(|rec| rec.subject() == caller.subject && rec.is_live(tick))
            .count();
        if subject_pending >= MAX_PENDING_APPROVALS_PER_SUBJECT {
            return Err(ExecFailure::with_detail(
                RBusError::Full,
                "pending_approval_quota_exceeded",
            ));
        }

        if self.approvals.len() >= MAX_APPROVAL_ENTRIES {
            let evict_idx = self
                .approvals
                .iter()
                .position(|rec| !rec.is_live(tick))
                .ok_or_else(|| ExecFailure::with_detail(RBusError::Full, "approval_queue_full"))?;
            self.approvals.remove(evict_idx);
        }

        let (canonical_req, call_bytes, digest) = ticket_call_bundle(req)?;
        let id = self.next_approval_id;
        self.next_approval_id = self.next_approval_id.saturating_add(1);

        let default_exp = tick.saturating_add(DEFAULT_APPROVAL_TTL_TICKS);
        let expires_tick = session_expires.map_or(default_exp, |cap| default_exp.min(cap));

        let canonical_resource = validated.canonical_resource;
        let canonical_kind = validated.canonical_kind;
        let pinned_resource = format!("permission:{canonical_kind}:{canonical_resource}");

        let exact = ExactApprovalRecord::new(NewExactApprovalParams {
            id,
            session_id,
            subject: caller.subject,
            service: String::from("permission"),
            action: String::from(canonical_kind),
            resource: canonical_resource.clone(),
            request_digest: digest,
            preview: validated.preview,
            agent_reason: Some(String::from(reason.trim())),
            precondition: None,
            created_tick: tick,
            expires_tick,
        });
        let summary = encode_exact_summary(&exact, tick);
        self.approvals.push(ApprovalRecord {
            exact,
            call: call_bytes,
            stored_request: Some(canonical_req),
            grants: Vec::new(),
            orig_idempotency_key: req.idempotency_key,
            net_host: validated.net_host,
            pinned_resource,
            permission_spec: Some(validated.spec),
        });

        let _ = self.record_audit(
            tick,
            caller.subject,
            None,
            "permission",
            canonical_kind,
            &canonical_resource,
            AuditOutcome::ConfirmationRequired,
            &format!("approval_id={id}"),
        );

        let Value::Map(mut fields) = summary else {
            unreachable!();
        };
        fields.push((String::from("approval_id"), Value::U64(id)));
        fields.push((
            String::from("kind"),
            Value::Str(String::from(canonical_kind)),
        ));
        fields.push((
            String::from("requested_action"),
            Value::Str(String::from(action)),
        ));
        fields.push((String::from("ttl_ms"), Value::U64(validated.ttl_ms)));
        Ok((None, Value::Map(fields), format!("approval:{id}")))
    }
}
