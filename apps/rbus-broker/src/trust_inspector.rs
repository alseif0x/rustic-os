// SPDX-License-Identifier: Apache-2.0
//! Wave 1 / M117 Unified Read-Only Target Inspector (`#266` Dev Mode + `#296` Explain Everything).
//!
//! Strictly immutable (`&self`), offline, zero-AI target inspection over live grants, sessions,
//! runs, open handles, and `AuditEntry v2` correlation with direct vs timing-only separation.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::path_within_scope;
use rustic_rbus::{
    AuditEntry, CallRequest, GrantRecord, RBusError, ResourceScope, Value, normalize_workspace_path,
};

use crate::engine::{
    BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess, optional_str_arg,
    require_str_arg,
};
pub(crate) use crate::trust_center_schema::register_sys_inspector_actions;
use crate::trust_center_schema::{
    REDACTED_LABEL, REMEDIATION_HANDOFF, encode_direct_grant, encode_inspect_audit,
    encode_open_handle, encode_proc_row, encode_timing_proximity, is_sensitive_audit_target, kv,
    sv, unavail_row,
};

pub const MAX_OPEN_HANDLES: usize = 256;
const MAX_PROXIMITY_EVENTS: usize = 16;
const TIMING_PROXIMITY_WINDOW_TICKS: u64 = 50;
const MAX_INSPECT_AUDIT_EVENTS: usize = 32;

/// In-memory open volume/path handle record tracked for read-only inspection (`#296`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenHandleRecord {
    pub handle_id: u64,
    pub holder_pid: u64,
    pub process_name: String,
    pub path: String,
    pub volume: String,
    pub mode: String,
    pub opened_tick: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum TargetSpec {
    Correlation(u64),
    Pid(u64),
    Path(String),
    Service(String),
    Volume(String),
}

impl TargetSpec {
    const fn kind_str(&self) -> &'static str {
        match self {
            Self::Correlation(_) => "correlation",
            Self::Pid(_) => "pid",
            Self::Path(_) => "path",
            Self::Service(_) => "service",
            Self::Volume(_) => "volume",
        }
    }

    fn id_string(&self) -> String {
        match self {
            Self::Correlation(c) => format!("{c}"),
            Self::Pid(p) => format!("{p}"),
            Self::Path(p) | Self::Service(p) | Self::Volume(p) => p.clone(),
        }
    }
}

#[derive(Default)]
struct InspectReport {
    direct: Vec<Value>,
    proximity: Vec<Value>,
    handles: Vec<Value>,
    grants: Vec<Value>,
    sessions: Vec<Value>,
    runs: Vec<Value>,
    audits: Vec<Value>,
    procs: Vec<Value>,
    unavailable: Vec<Value>,
    redacted_count: u64,
}

impl InspectReport {
    fn into_success(self, spec: &TargetSpec, is_admin: bool) -> ExecSuccess {
        let redacted = self.redacted_count > 0 || !self.unavailable.is_empty();
        let holders = self.handles.len() as u64;
        let lbl = if redacted { REDACTED_LABEL } else { "none" };
        let scope = if is_admin { "admin" } else { "restricted" };
        let payload = Value::Map(vec![
            kv("target_kind", sv(spec.kind_str())),
            kv("target_id", Value::Str(spec.id_string())),
            kv("read_only", Value::Bool(true)),
            kv("offline_capable", Value::Bool(true)),
            kv("requires_ai", Value::Bool(false)),
            kv("remediation_handoff", sv(REMEDIATION_HANDOFF)),
            kv("causation_asserted", Value::Bool(false)),
            kv("access_scope", sv(scope)),
            kv("redacted", Value::Bool(redacted)),
            kv("redacted_count", Value::U64(self.redacted_count)),
            kv("unavailable_evidence_label", sv(lbl)),
            kv("unavailable_evidence", Value::List(self.unavailable)),
            kv("direct_evidence", Value::List(self.direct)),
            kv("timing_proximity_events", Value::List(self.proximity)),
            kv("open_handles", Value::List(self.handles)),
            kv("open_holders_count", Value::U64(holders)),
            kv("grants", Value::List(self.grants)),
            kv("sessions", Value::List(self.sessions)),
            kv("runs", Value::List(self.runs)),
            kv("audit_events", Value::List(self.audits)),
            kv("processes", Value::List(self.procs)),
        ]);
        (
            None,
            payload,
            format!("inspect:{}:{}", spec.kind_str(), spec.id_string()),
        )
    }
}

impl<F: BrokerFs> BrokerEngine<F> {
    /// Registers an open file/volume handle for read-only inspection (`#296`).
    pub fn register_open_handle(
        &mut self,
        holder_pid: u64,
        process_name: &str,
        path: &str,
        volume: &str,
        mode: &str,
        tick: u64,
    ) -> u64 {
        let norm_path = normalize_workspace_path(path).unwrap_or_else(|_| String::from(path));
        let norm_vol = normalize_workspace_path(volume).unwrap_or_else(|_| String::from(volume));
        if self.trust_center.open_handles.len() >= MAX_OPEN_HANDLES {
            self.trust_center.open_handles.remove(0);
        }
        let id = self.trust_center.next_open_handle_id;
        self.trust_center.next_open_handle_id = id.saturating_add(1).max(1);
        self.trust_center.open_handles.push(OpenHandleRecord {
            handle_id: id,
            holder_pid,
            process_name: String::from(process_name),
            path: norm_path,
            volume: norm_vol,
            mode: String::from(mode),
            opened_tick: tick,
        });
        id
    }

    pub fn close_open_handle(&mut self, handle_id: u64) -> bool {
        let pos = self
            .trust_center
            .open_handles
            .iter()
            .position(|h| h.handle_id == handle_id);
        if let Some(i) = pos {
            self.trust_center.open_handles.remove(i);
            true
        } else {
            false
        }
    }

    pub fn close_open_handles_for_pid(&mut self, holder_pid: u64) -> usize {
        let before = self.trust_center.open_handles.len();
        self.trust_center
            .open_handles
            .retain(|h| h.holder_pid != holder_pid);
        before.saturating_sub(self.trust_center.open_handles.len())
    }

    /// Strictly read-only target inspector (`&self` structurally prevents state mutation).
    pub(crate) fn exec_sys_inspect_target(
        &self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let spec = parse_target_spec(req)?;
        let extra_corr = match req.arg("correlation_id") {
            None | Some(Value::Null) => None,
            Some(Value::U64(c)) if *c > 0 => Some(*c),
            Some(_) => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_correlation_id",
                ));
            }
        };

        let mut rep = InspectReport::default();
        if !caller.is_admin
            && let TargetSpec::Path(ref p) | TargetSpec::Volume(ref p) = spec
            && is_vault_path(p)
        {
            rep.redacted_count = 1;
            rep.unavailable.push(unavail_row(
                "vault_scope",
                "protected_vault_scope_requires_admin",
            ));
            return Ok(rep.into_success(&spec, false));
        }

        let (mut direct_ticks, mut direct_seqs, mut holder_pids) =
            (Vec::new(), Vec::new(), Vec::new());
        for h in &self.trust_center.open_handles {
            if !handle_matches(&spec, h) {
                continue;
            }
            holder_pids.push(h.holder_pid);
            if !caller.is_admin && (h.holder_pid != caller.subject.pid || is_vault_path(&h.path)) {
                rep.redacted_count += 1;
                continue;
            }
            direct_ticks.push(h.opened_tick);
            rep.handles.push(encode_open_handle(h, false));
            rep.direct.push(encode_open_handle(h, true));
        }
        for g in self.authority.list_grants() {
            if !self.authority.is_grant_live(g.id, tick) || !grant_matches(&spec, g) {
                continue;
            }
            if !caller.is_admin && (g.subject != caller.subject || grant_touches_vault(&g.scope)) {
                rep.redacted_count += 1;
                continue;
            }
            direct_ticks.push(g.issued_tick);
            rep.grants.push(crate::agent_schema::encode_grant_record(g));
            rep.direct.push(encode_direct_grant(g));
        }
        for s in self.agent_sessions.all() {
            if !session_matches(&spec, s) {
                continue;
            }
            if !caller.is_admin && s.subject != caller.subject {
                rep.redacted_count += 1;
                continue;
            }
            rep.sessions.push(crate::agent_schema::encode_session(s, 0));
        }
        let sid = self.active_agent_session_id(caller.subject);
        for r in self.runs.list_for_caller(None, caller.subject, sid, true) {
            if !run_matches(&spec, r) {
                continue;
            }
            if !caller.is_admin && r.owner != caller.subject {
                rep.redacted_count += 1;
                continue;
            }
            rep.runs.push(crate::run_schema::encode_run_summary(r));
        }
        for pr in &self.sys.telemetry_procs {
            let matched = match &spec {
                TargetSpec::Pid(p) => pr.pid == *p,
                _ => holder_pids.contains(&pr.pid),
            };
            if !matched {
                continue;
            }
            if !caller.is_admin && pr.pid != caller.subject.pid {
                rep.redacted_count += 1;
                continue;
            }
            rep.procs
                .push(encode_proc_row(pr.pid, &pr.name, &pr.role, pr.killable));
        }
        for entry in self.audit.entries().iter().rev() {
            if !audit_matches(&spec, extra_corr, entry) {
                continue;
            }
            let sens = is_sensitive_audit_target(&entry.service, &entry.action, &entry.resource);
            if !caller.is_admin && (entry.subject != caller.subject || sens) {
                rep.redacted_count += 1;
                continue;
            }
            direct_ticks.push(entry.tick);
            direct_seqs.push(entry.seq);
            let row = encode_inspect_audit(entry, sens, "audit_correlation");
            rep.audits.push(row.clone());
            rep.direct.push(row);
            if rep.audits.len() >= MAX_INSPECT_AUDIT_EVENTS {
                break;
            }
        }
        rep.audits.reverse();

        if !direct_ticks.is_empty() {
            for entry in self.audit.entries().iter().rev() {
                if direct_seqs.contains(&entry.seq) {
                    continue;
                }
                let sens =
                    is_sensitive_audit_target(&entry.service, &entry.action, &entry.resource);
                if !caller.is_admin && (entry.subject != caller.subject || sens) {
                    continue;
                }
                if !direct_ticks
                    .iter()
                    .any(|&t| entry.tick.abs_diff(t) <= TIMING_PROXIMITY_WINDOW_TICKS)
                {
                    continue;
                }
                rep.proximity.push(encode_timing_proximity(entry));
                if rep.proximity.len() >= MAX_PROXIMITY_EVENTS {
                    break;
                }
            }
            rep.proximity.reverse();
        }

        if !caller.is_admin {
            if let TargetSpec::Pid(p) = spec
                && p != caller.subject.pid
            {
                rep.redacted_count = rep.redacted_count.max(1);
                rep.unavailable.push(unavail_row(
                    "other_subject_details",
                    "caller_lacks_admin_authority",
                ));
            } else if rep.redacted_count > 0 {
                rep.unavailable.push(unavail_row(
                    "protected_or_other_subject_records",
                    "caller_lacks_admin_authority",
                ));
            }
        }
        Ok(rep.into_success(&spec, caller.is_admin))
    }
}

fn parse_target_spec(req: &CallRequest) -> Result<TargetSpec, ExecFailure> {
    let parse_u64 = |raw: &str, err: &'static str| {
        raw.trim()
            .parse::<u64>()
            .ok()
            .filter(|&v| v > 0)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, err))
    };
    match require_str_arg(req, "target_kind")?.trim() {
        "correlation" => {
            if let Some(Value::U64(cid)) = req.arg("correlation_id")
                && *cid > 0
            {
                return Ok(TargetSpec::Correlation(*cid));
            }
            let raw = optional_str_arg(req, "target_id")?.ok_or_else(|| {
                ExecFailure::with_detail(RBusError::Invalid, "missing_correlation_id")
            })?;
            Ok(TargetSpec::Correlation(parse_u64(
                raw,
                "invalid_correlation_id",
            )?))
        }
        "pid" => Ok(TargetSpec::Pid(parse_u64(
            require_str_arg(req, "target_id")?,
            "invalid_target_pid",
        )?)),
        "path" => normalize_workspace_path(require_str_arg(req, "target_id")?.trim())
            .map(TargetSpec::Path)
            .map_err(|e| ExecFailure::with_detail(e, "invalid_target_path")),
        "volume" => normalize_workspace_path(require_str_arg(req, "target_id")?.trim())
            .map(TargetSpec::Volume)
            .map_err(|e| ExecFailure::with_detail(e, "invalid_target_volume")),
        "service" => {
            let raw = require_str_arg(req, "target_id")?.trim();
            let svc = raw.strip_prefix("service:").unwrap_or(raw);
            if !rustic_rbus::is_valid_service_name(svc) {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_target_service",
                ));
            }
            Ok(TargetSpec::Service(String::from(svc)))
        }
        _ => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_target_kind",
        )),
    }
}

fn is_vault_path(path: &str) -> bool {
    path == "/vault"
        || path.starts_with("/vault/")
        || path == "/var/vault.rfsenc"
        || path == "/var/wifi-system.rfsenc"
        || path == "/var/wifi-system.key"
}

fn grant_touches_vault(scope: &ResourceScope) -> bool {
    matches!(scope, ResourceScope::Workspace(p) if is_vault_path(p))
}

fn handle_matches(spec: &TargetSpec, h: &OpenHandleRecord) -> bool {
    match spec {
        TargetSpec::Pid(p) => h.holder_pid == *p,
        TargetSpec::Path(p) => path_within_scope(&h.path, p) || path_within_scope(p, &h.path),
        TargetSpec::Volume(v) => h.volume == *v || path_within_scope(&h.path, v),
        TargetSpec::Correlation(_) | TargetSpec::Service(_) => false,
    }
}

fn grant_matches(spec: &TargetSpec, g: &GrantRecord) -> bool {
    match spec {
        TargetSpec::Pid(p) => g.subject.pid == *p,
        TargetSpec::Path(p) | TargetSpec::Volume(p) => match &g.scope {
            ResourceScope::Workspace(w) => path_within_scope(p, w) || path_within_scope(w, p),
            ResourceScope::Global => true,
            _ => false,
        },
        TargetSpec::Service(svc) => {
            matches!(&g.scope, ResourceScope::Service(s) if s == svc)
                || matches!(&g.scope, ResourceScope::Global)
        }
        TargetSpec::Correlation(_) => false,
    }
}

fn session_matches(spec: &TargetSpec, s: &rustic_agent::AgentSession) -> bool {
    match spec {
        TargetSpec::Pid(p) => s.subject.pid == *p,
        TargetSpec::Path(p) | TargetSpec::Volume(p) => s.allowed_scopes.iter().any(|sc| {
            sc.starts_with('/') && (path_within_scope(p, sc) || path_within_scope(sc, p))
        }),
        TargetSpec::Service(svc) => s
            .allowed_scopes
            .iter()
            .any(|sc| sc == &format!("service:{svc}")),
        TargetSpec::Correlation(_) => false,
    }
}

fn run_matches(spec: &TargetSpec, r: &rustic_agent::RunRecord) -> bool {
    match spec {
        TargetSpec::Pid(p) => r.owner.pid == *p || r.worker_pid == Some(*p),
        TargetSpec::Path(p) | TargetSpec::Volume(p) => {
            path_within_scope(&r.mission_scope, p) || path_within_scope(p, &r.mission_scope)
        }
        TargetSpec::Service(svc) => svc == "run",
        TargetSpec::Correlation(_) => false,
    }
}

fn audit_matches(spec: &TargetSpec, extra_corr: Option<u64>, entry: &AuditEntry) -> bool {
    if extra_corr.is_some_and(|cid| entry.correlation_id != cid) {
        return false;
    }
    match spec {
        TargetSpec::Correlation(cid) => entry.correlation_id == *cid,
        TargetSpec::Pid(p) => entry.subject.pid == *p,
        TargetSpec::Service(svc) => entry.service == *svc,
        TargetSpec::Path(p) | TargetSpec::Volume(p) => {
            entry.resource == *p
                || (entry.resource.starts_with('/') && path_within_scope(&entry.resource, p))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{BOOT_GEN, mock_fs::MockFs};
    use rustic_rbus::{
        ActionMask, AuditMeta, AuditOutcome, AutonomyMode, CallResponse, ConfirmationPolicy,
        GrantIssuePayload, SubjectId,
    };

    const fn ctx(pid: u64, is_admin: bool) -> CallerContext {
        CallerContext {
            subject: SubjectId::new(BOOT_GEN, pid),
            is_admin,
        }
    }
    const ADMIN: CallerContext = ctx(2, true);
    const RESTRICTED: CallerContext = ctx(50, false);
    const OTHER: CallerContext = ctx(51, false);

    fn inspect(
        e: &mut BrokerEngine<MockFs>,
        who: CallerContext,
        kind: &str,
        id: &str,
        corr: Option<u64>,
        tick: u64,
    ) -> CallResponse {
        let mut args = vec![kv("target_kind", sv(kind)), kv("target_id", sv(id))];
        if let Some(c) = corr {
            args.push(kv("correlation_id", Value::U64(c)));
        }
        let req = CallRequest {
            service: String::from("sys"),
            action: String::from("inspect_target"),
            resource: String::from("service:sys"),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        e.handle_call(who, &req, tick)
    }

    fn bf(r: &CallResponse, k: &str) -> Option<bool> {
        r.payload.get(k).and_then(Value::as_bool)
    }
    fn uf(r: &CallResponse, k: &str) -> Option<u64> {
        r.payload.get(k).and_then(Value::as_u64)
    }
    fn sf<'a>(r: &'a CallResponse, k: &str) -> Option<&'a str> {
        r.payload.get(k).and_then(Value::as_str)
    }

    #[test]
    fn volume_inspector_finds_usb_holder_updates_after_close_without_forced_eject() {
        let mut e = BrokerEngine::new(MockFs::new());
        let hid = e.register_open_handle(42, "backup", "/mnt/usb/a.tar", "/mnt/usb", "rw", 100);
        let r0 = inspect(&mut e, ADMIN, "volume", "/mnt/usb", None, 101);
        assert_eq!(r0.status, Ok(()));
        assert_eq!(
            (bf(&r0, "read_only"), bf(&r0, "offline_capable")),
            (Some(true), Some(true))
        );
        assert_eq!(
            (bf(&r0, "requires_ai"), sf(&r0, "remediation_handoff")),
            (Some(false), Some(REMEDIATION_HANDOFF))
        );
        assert_eq!(uf(&r0, "open_holders_count"), Some(1));
        assert!(!e.sys.pending_usb_eject && e.sys.pending_kill_pid.is_none());

        assert!(e.close_open_handle(hid));
        let r1 = inspect(&mut e, ADMIN, "volume", "/mnt/usb", None, 102);
        assert_eq!(uf(&r1, "open_holders_count"), Some(0));
        assert!(!e.sys.pending_usb_eject);
    }

    #[test]
    fn inspector_separates_direct_correlation_from_timing_proximity_and_redacts_for_restricted() {
        let mut e = BrokerEngine::new(MockFs::new());
        for (subj, scope) in [
            (RESTRICTED.subject, ResourceScope::service("sys").unwrap()),
            (
                OTHER.subject,
                ResourceScope::workspace("/work/private").unwrap(),
            ),
        ] {
            let g = GrantIssuePayload {
                subject: subj,
                scope,
                actions: ActionMask::READ,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: Some(5000),
                snapshot_name: None,
            };
            e.handle_grant_issue(ADMIN, g, 1).unwrap();
        }
        let m1 = AuditMeta {
            correlation_id: 777,
            resource_class: String::from("files"),
            ..AuditMeta::default()
        };
        let m2 = AuditMeta {
            correlation_id: 999,
            resource_class: String::from("network"),
            ..AuditMeta::default()
        };
        let _ = e.record_audit_with_meta(
            200,
            OTHER.subject,
            None,
            "vfs",
            "read",
            "/work/private/a.txt",
            AuditOutcome::Allowed,
            "ok",
            m1,
        );
        let _ = e.record_audit_with_meta(
            205,
            RESTRICTED.subject,
            None,
            "net",
            "dns",
            "example.com",
            AuditOutcome::Denied,
            "nearby",
            m2,
        );

        let corr = inspect(&mut e, ADMIN, "correlation", "777", Some(777), 210);
        assert_eq!(
            (corr.status, bf(&corr, "causation_asserted")),
            (Ok(()), Some(false))
        );
        let direct = corr
            .payload
            .get("direct_evidence")
            .and_then(Value::as_list)
            .unwrap();
        assert_eq!(direct.len(), 1);
        assert_eq!(
            direct[0].get("evidence_kind").and_then(Value::as_str),
            Some("audit_correlation")
        );
        let prox = corr
            .payload
            .get("timing_proximity_events")
            .and_then(Value::as_list)
            .unwrap();
        assert!(!prox.is_empty());
        assert_eq!(
            prox[0].get("evidence_kind").and_then(Value::as_str),
            Some("timing_proximity_only")
        );
        assert_eq!(
            prox[0].get("causation_asserted").and_then(Value::as_bool),
            Some(false)
        );

        let r_pid = inspect(&mut e, RESTRICTED, "pid", "51", None, 211);
        assert_eq!(
            (
                bf(&r_pid, "redacted"),
                sf(&r_pid, "unavailable_evidence_label")
            ),
            (Some(true), Some(REDACTED_LABEL))
        );
        assert!(
            r_pid
                .payload
                .get("grants")
                .and_then(Value::as_list)
                .unwrap()
                .is_empty()
        );

        let r_vault = inspect(&mut e, RESTRICTED, "path", "/vault/keys", None, 212);
        assert_eq!(
            sf(&r_vault, "unavailable_evidence_label"),
            Some(REDACTED_LABEL)
        );
        for protected in ["/var/wifi-system.rfsenc", "/var/wifi-system.key"] {
            let r_wifi = inspect(&mut e, RESTRICTED, "path", protected, None, 213);
            assert_eq!(
                sf(&r_wifi, "unavailable_evidence_label"),
                Some(REDACTED_LABEL)
            );
        }
    }
}
