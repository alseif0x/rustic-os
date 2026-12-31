// SPDX-License-Identifier: Apache-2.0
//! Schema descriptors, payload encoders, redaction rules, and coverage-gap builders
//! for Trust Center (`#321`), Privacy Radar (`#265`), and Read-Only Target Inspector (`#266`/`#296`).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{
    ActionDesc, ActionMask, AuditEntry, CallRequest, GrantRecord, ParamDesc, ParamType, RBusError,
    ResourceScope, Value,
};

use crate::engine::{ExecFailure, optional_str_arg, require_str_arg};
use crate::trust_center_ops::{
    DEFAULT_PRIVACY_RADAR_LIMIT, MAX_NET_ISOLATION_TTL_MS, MAX_PRIVACY_RADAR_LIMIT,
    MIN_NET_ISOLATION_TTL_MS,
};
use crate::trust_inspector::OpenHandleRecord;

/// Scope governed by timed network isolation (`net.isolate`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetworkIsolationScope {
    All,
    Agents,
    NonLocal,
}

impl NetworkIsolationScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Agents => "agents",
            Self::NonLocal => "non_local",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "all" => Some(Self::All),
            "agents" => Some(Self::Agents),
            "non_local" => Some(Self::NonLocal),
            _ => None,
        }
    }
}

/// Active timed network isolation policy held strictly in RAM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkIsolationState {
    pub scope: NetworkIsolationScope,
    pub started_tick: u64,
    pub expires_tick: u64,
    pub ttl_ms: u64,
    pub reason: String,
}

/// Explicit Private Mode policy record (`ADR-0005`: RAM-only, never disables audit).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct PrivateModeState {
    pub enabled: bool,
    pub suppress_optional_index: bool,
    pub suppress_context_deltas: bool,
    pub updated_tick: u64,
    pub ephemeral_view_epoch: u64,
}

impl PrivateModeState {
    pub const fn new() -> Self {
        Self {
            enabled: false,
            suppress_optional_index: false,
            suppress_context_deltas: false,
            updated_tick: 0,
            ephemeral_view_epoch: 0,
        }
    }
}

/// Compact broker-owned state for Trust Center, Privacy Radar, and Target Inspector.
#[derive(Clone, Debug, Default)]
pub(crate) struct TrustCenterState {
    pub(crate) net_isolation: Option<NetworkIsolationState>,
    pub(crate) private_mode: PrivateModeState,
    pub(crate) radar_last_seen_seq: u64,
    pub(crate) radar_dropped_pending: u64,
    pub(crate) stop_all_count: u64,
    pub(crate) last_stop_all_tick: Option<u64>,
    pub(crate) open_handles: Vec<OpenHandleRecord>,
    pub(crate) next_open_handle_id: u64,
}

impl TrustCenterState {
    pub const fn new() -> Self {
        Self {
            net_isolation: None,
            private_mode: PrivateModeState::new(),
            radar_last_seen_seq: 0,
            radar_dropped_pending: 0,
            stop_all_count: 0,
            last_stop_all_tick: None,
            open_handles: Vec::new(),
            next_open_handle_id: 1,
        }
    }

    pub const fn suppress_optional_index(&self) -> bool {
        self.private_mode.enabled && self.private_mode.suppress_optional_index
    }

    pub const fn suppress_context_deltas(&self) -> bool {
        self.private_mode.enabled && self.private_mode.suppress_context_deltas
    }

    pub fn expire_isolation_if_due(&mut self, tick: u64) -> bool {
        if self
            .net_isolation
            .as_ref()
            .is_some_and(|i| tick >= i.expires_tick)
        {
            self.net_isolation = None;
            return true;
        }
        false
    }

    pub fn on_session_lock(&mut self) {
        self.private_mode.enabled = false;
        self.private_mode.suppress_optional_index = false;
        self.private_mode.suppress_context_deltas = false;
        let next = self.private_mode.ephemeral_view_epoch.saturating_add(1);
        self.private_mode.ephemeral_view_epoch = next;
    }
}

pub(crate) struct PrivateModeArgs {
    pub enabled: Option<bool>,
    pub suppress_optional_index: Option<bool>,
    pub suppress_context_deltas: Option<bool>,
}

pub(crate) struct PrivacyRadarQuery<'a> {
    pub class_filter: Option<&'a str>,
    pub pid_filter: Option<u64>,
    pub outcome_filter: Option<&'a str>,
    pub limit: usize,
}

pub(crate) fn parse_net_isolate_args(
    req: &CallRequest,
) -> Result<(NetworkIsolationScope, u64, &str), ExecFailure> {
    let scope = NetworkIsolationScope::parse(require_str_arg(req, "scope")?)
        .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_isolation_scope"))?;
    let ttl_ms = match req.arg("ttl_ms") {
        Some(Value::U64(ms))
            if (*ms >= MIN_NET_ISOLATION_TTL_MS && *ms <= MAX_NET_ISOLATION_TTL_MS) =>
        {
            *ms
        }
        _ => {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_isolation_ttl_ms",
            ));
        }
    };
    let reason = optional_str_arg(req, "reason")?.unwrap_or("operator_network_isolation");
    Ok((scope, ttl_ms, reason))
}

pub(crate) fn parse_private_mode_args(req: &CallRequest) -> Result<PrivateModeArgs, ExecFailure> {
    let opt_b = |key: &str, err: &'static str| match req.arg(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(ExecFailure::with_detail(RBusError::Invalid, err)),
    };
    Ok(PrivateModeArgs {
        enabled: opt_b("enabled", "invalid_enabled")?,
        suppress_optional_index: opt_b(
            "suppress_optional_index",
            "invalid_suppress_optional_index",
        )?,
        suppress_context_deltas: opt_b(
            "suppress_context_deltas",
            "invalid_suppress_context_deltas",
        )?,
    })
}

pub(crate) fn parse_privacy_radar_args(
    req: &CallRequest,
) -> Result<PrivacyRadarQuery<'_>, ExecFailure> {
    let class_filter = match optional_str_arg(req, "resource_class")?.map(str::trim) {
        None => None,
        Some(c) if is_valid_resource_class(c) => Some(c),
        Some(_) => {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_resource_class",
            ));
        }
    };
    let pid_filter = match req.arg("actor_pid") {
        None | Some(Value::Null) => None,
        Some(Value::U64(p)) if *p > 0 => Some(*p),
        Some(_) => {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_actor_pid",
            ));
        }
    };
    let outcome_filter = optional_str_arg(req, "outcome")?.map(str::trim);
    let limit = match req.arg("limit") {
        None | Some(Value::Null) => DEFAULT_PRIVACY_RADAR_LIMIT,
        Some(Value::U64(n)) => usize::try_from(*n)
            .unwrap_or(MAX_PRIVACY_RADAR_LIMIT)
            .clamp(1, MAX_PRIVACY_RADAR_LIMIT),
        Some(_) => {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_limit",
            ));
        }
    };
    Ok(PrivacyRadarQuery {
        class_filter,
        pid_filter,
        outcome_filter,
        limit,
    })
}

pub(crate) const RETENTION_POLICY: &str =
    "ram_only_ephemeral_suppress_optional_never_disables_audit";
pub(crate) const CANNOT_ERASE_NOTE: &str = "Private Mode only suppresses future optional indexing and context deltas; prior files, external effects, and required audit logs are never retroactively erased.";
pub(crate) const LOCK_RESET_POLICY: &str = "clears_ephemeral_view_preserves_audit";
pub(crate) const REMEDIATION_HANDOFF: &str = "preview_and_fresh_approval_required";
pub(crate) const REDACTED_LABEL: &str = "redacted_or_unavailable";

pub(crate) fn kv(k: &str, v: Value) -> (String, Value) {
    (String::from(k), v)
}

pub(crate) fn sv(s: &str) -> Value {
    Value::Str(String::from(s))
}

pub(crate) fn p(name: &str, kind: ParamType, required: bool, desc: &str) -> ParamDesc {
    ParamDesc {
        name: String::from(name),
        kind,
        required,
        description: String::from(desc),
    }
}

pub(crate) fn act(
    name: &str,
    required_action: ActionMask,
    desc: &str,
    params: Vec<ParamDesc>,
) -> ActionDesc {
    ActionDesc {
        name: String::from(name),
        description: String::from(desc),
        required_action,
        params,
    }
}

pub(crate) fn agent_stop_all_action_desc() -> ActionDesc {
    act(
        "stop_all",
        ActionMask::ADMIN,
        "Admin: immediately stop all active/stopping agent sessions, revoke grants, cancel approvals/runs, and report unconfirmed external effects",
        vec![p("reason", ParamType::Str, false, "Optional stop reason")],
    )
}

pub(crate) fn net_isolation_action_descs() -> Vec<ActionDesc> {
    vec![
        act(
            "isolate",
            ActionMask::ADMIN,
            "Admin: activate timed network isolation (scope: all|agents|non_local, ttl_ms: 1000..=86400000)",
            vec![
                p("scope", ParamType::Str, true, "all|agents|non_local"),
                p(
                    "ttl_ms",
                    ParamType::U64,
                    true,
                    "Duration ms (1000..=86400000)",
                ),
                p("reason", ParamType::Str, false, "Optional isolation reason"),
            ],
        ),
        act(
            "isolate_restore",
            ActionMask::ADMIN,
            "Admin: immediately restore local network connectivity offline",
            Vec::new(),
        ),
        act(
            "isolate_status",
            ActionMask::READ,
            "Query timed network isolation state, remaining ticks, warnings, and coverage gaps",
            Vec::new(),
        ),
    ]
}

pub(crate) fn register_sys_trust_actions(actions: &mut Vec<ActionDesc>) {
    actions.extend([
        act(
            "private_mode",
            ActionMask::READ,
            "Query (READ) or toggle (ADMIN) ephemeral Private Mode preserving required audit",
            vec![
                p(
                    "enabled",
                    ParamType::Bool,
                    false,
                    "Admin: enable/disable Private Mode",
                ),
                p(
                    "suppress_optional_index",
                    ParamType::Bool,
                    false,
                    "Admin: suppress index",
                ),
                p(
                    "suppress_context_deltas",
                    ParamType::Bool,
                    false,
                    "Admin: suppress deltas",
                ),
            ],
        ),
        act(
            "privacy_radar",
            ActionMask::READ,
            "Query bounded redacted observed-fact privacy events from AuditEntry v2",
            vec![
                p(
                    "resource_class",
                    ParamType::Str,
                    false,
                    "files|network|audio|clipboard|ui|agent|pkg|system",
                ),
                p(
                    "actor_pid",
                    ParamType::U64,
                    false,
                    "Optional subject PID filter",
                ),
                p("outcome", ParamType::Str, false, "Optional outcome filter"),
                p(
                    "limit",
                    ParamType::U64,
                    false,
                    "Max events (1..=64, default 32)",
                ),
            ],
        ),
    ]);
}

pub(crate) fn register_sys_inspector_actions(actions: &mut Vec<ActionDesc>) {
    actions.push(act(
        "inspect_target",
        ActionMask::READ,
        "Strictly read-only offline target inspector (grants, sessions, runs, open handles, AuditEntry v2)",
        vec![
            p("target_kind", ParamType::Str, true, "correlation|pid|path|service|volume"),
            p("target_id", ParamType::Str, true, "Target identifier"),
            p("correlation_id", ParamType::U64, false, "Optional AuditEntry v2 correlation_id"),
        ],
    ));
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn encode_stop_all_payload(
    stopped_ids: Vec<u64>,
    stopping: u64,
    revoked: u64,
    cancelled_approvals: u64,
    cancelled_runs: u64,
    suspended: u64,
    reason: &str,
    effects: Vec<Value>,
) -> Value {
    let stopped_n = stopped_ids.len() as u64;
    let ids_val: Vec<Value> = stopped_ids.into_iter().map(Value::U64).collect();
    Value::Map(vec![
        kv("stopped_sessions", Value::U64(stopped_n)),
        kv("stopping_sessions", Value::U64(stopping)),
        kv("stopped_session_ids", Value::List(ids_val)),
        kv("revoked_grants", Value::U64(revoked)),
        kv("cancelled_approvals", Value::U64(cancelled_approvals)),
        kv("cancelled_runs", Value::U64(cancelled_runs)),
        kv("suspended_missions", Value::U64(suspended)),
        kv("no_new_dispatch_enforced", Value::Bool(true)),
        kv("waited_for_llm", Value::Bool(false)),
        kv("reason", sv(reason)),
        kv("reconciliation_required", Value::Bool(!effects.is_empty())),
        kv("outstanding_external_effects", Value::List(effects)),
    ])
}

pub(crate) fn encode_isolate_active_payload(
    iso: &NetworkIsolationState,
    tick: u64,
    interrupted_streams: Option<u64>,
) -> Value {
    let mut fields = vec![
        kv("active", Value::Bool(true)),
        kv("scope", sv(iso.scope.as_str())),
        kv("started_tick", Value::U64(iso.started_tick)),
        kv("expires_tick", Value::U64(iso.expires_tick)),
        kv(
            "remaining_ticks",
            Value::U64(iso.expires_tick.saturating_sub(tick)),
        ),
        kv("ttl_ms", Value::U64(iso.ttl_ms)),
        kv("reason", sv(&iso.reason)),
        kv("warnings", isolation_warnings(iso.scope)),
        kv("uncovered_interfaces", isolation_uncovered_interfaces()),
    ];
    if let Some(streams) = interrupted_streams {
        fields.push(kv("interrupted_streams", Value::U64(streams)));
        fields.push(kv("local_restore_always_available", Value::Bool(true)));
    } else {
        fields.push(kv("auto_expired", Value::Bool(false)));
    }
    Value::Map(fields)
}

pub(crate) fn encode_isolate_inactive_payload(auto_expired: bool) -> Value {
    Value::Map(vec![
        kv("active", Value::Bool(false)),
        kv("scope", Value::Null),
        kv("started_tick", Value::Null),
        kv("expires_tick", Value::Null),
        kv("remaining_ticks", Value::U64(0)),
        kv("ttl_ms", Value::U64(0)),
        kv("reason", sv("")),
        kv("auto_expired", Value::Bool(auto_expired)),
        kv("warnings", Value::List(Vec::new())),
        kv("uncovered_interfaces", isolation_uncovered_interfaces()),
    ])
}

pub(crate) fn encode_private_mode_payload(pm: &PrivateModeState, audit_tip_seq: u64) -> Value {
    Value::Map(vec![
        kv("enabled", Value::Bool(pm.enabled)),
        kv(
            "suppress_optional_index",
            Value::Bool(pm.enabled && pm.suppress_optional_index),
        ),
        kv(
            "suppress_context_deltas",
            Value::Bool(pm.enabled && pm.suppress_context_deltas),
        ),
        kv("retain_required_audit", Value::Bool(true)),
        kv("retention_policy", sv(RETENTION_POLICY)),
        kv("cannot_erase_retroactively_note", sv(CANNOT_ERASE_NOTE)),
        kv("lock_reset_policy", sv(LOCK_RESET_POLICY)),
        kv("ephemeral_view_epoch", Value::U64(pm.ephemeral_view_epoch)),
        kv("updated_tick", Value::U64(pm.updated_tick)),
        kv("audit_chain_tip_seq", Value::U64(audit_tip_seq)),
    ])
}

pub(crate) fn in_flight_run_effect(
    run_id: u64,
    session_id: Option<u64>,
    mission_id: u64,
    worker_pid: Option<u64>,
    entry: &str,
) -> Value {
    Value::Map(vec![
        kv("kind", sv("in_flight_run")),
        kv("run_id", Value::U64(run_id)),
        kv("session_id", session_id.map_or(Value::Null, Value::U64)),
        kv("mission_id", Value::U64(mission_id)),
        kv("worker_pid", worker_pid.map_or(Value::Null, Value::U64)),
        kv("entry", sv(entry)),
        kv("status", sv("unknown_requires_reconciliation")),
        kv(
            "detail",
            sv("worker_kill_queued_external_effect_unconfirmed"),
        ),
    ])
}

pub(crate) fn in_flight_stream_effect(stream_id: u64, pid: u64) -> Value {
    Value::Map(vec![
        kv("kind", sv("in_flight_network_stream")),
        kv("stream_id", Value::U64(stream_id)),
        kv("subject_pid", Value::U64(pid)),
        kv("status", sv("unknown_requires_reconciliation")),
        kv(
            "detail",
            sv("agent_stream_severed_remote_side_effect_unconfirmed"),
        ),
    ])
}

pub(crate) fn isolation_warnings(scope: NetworkIsolationScope) -> Value {
    let mut list = vec![
        sv("active_network_calls_interrupted"),
        sv("remote_client_and_mcp_access_blocked"),
    ];
    if scope != NetworkIsolationScope::Agents {
        list.push(sv("cloud_and_package_sync_paused"));
    }
    Value::List(list)
}

pub(crate) fn isolation_uncovered_interfaces() -> Value {
    let row = |iface: &str, status: &str, note: &str| {
        Value::Map(vec![
            kv("interface", sv(iface)),
            kv("status", sv(status)),
            kv("note", sv(note)),
        ])
    };
    Value::List(vec![
        row(
            "guest_passthrough_nic",
            "uninstrumented_outside_broker",
            "Direct guest passthrough NICs bypass rbus-broker net.* mediation",
        ),
        row(
            "hardware_usb_or_dma_link",
            "unmonitored_if_direct_hardware_bypass",
            "Direct hardware links outside net-srv are not enforced by broker isolation",
        ),
        row(
            "bluetooth_radio",
            "separate_radio_domain",
            "Bluetooth policy is governed separately by net.set_bt_domain",
        ),
    ])
}

pub(crate) fn is_local_destination(host: &str, forced_ip: Option<&str>) -> bool {
    let target = forced_ip.unwrap_or(host).trim();
    let bare = target
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(target);
    if bare.eq_ignore_ascii_case("localhost") || bare == "::1" {
        return true;
    }
    let lower = bare.to_ascii_lowercase();
    if lower.starts_with("fe80:") || lower.starts_with("fc") || lower.starts_with("fd") {
        return true;
    }
    let mut parts = bare.split('.');
    let mut ip = [0u8; 4];
    for slot in &mut ip {
        let Some(octet) = parts.next().and_then(|x| x.parse::<u8>().ok()) else {
            return false;
        };
        *slot = octet;
    }
    parts.next().is_none()
        && (ip[0] == 127
            || ip[0] == 10
            || (ip[0] == 192 && ip[1] == 168)
            || (ip[0] == 172 && (16..=31).contains(&ip[1]))
            || (ip[0] == 169 && ip[1] == 254))
}

pub(crate) fn is_valid_resource_class(raw: &str) -> bool {
    matches!(
        raw,
        "files" | "network" | "audio" | "clipboard" | "ui" | "agent" | "pkg" | "system"
    )
}

pub(crate) fn classify_resource_class(entry: &AuditEntry) -> &'static str {
    match entry.resource_class.as_str() {
        "files" => return "files",
        "network" => return "network",
        "audio" => return "audio",
        "clipboard" => return "clipboard",
        "ui" => return "ui",
        "agent" => return "agent",
        "pkg" => return "pkg",
        "system" => return "system",
        _ => {}
    }
    match (entry.service.as_str(), entry.action.as_str()) {
        ("vfs" | "snap" | "index" | "context", _) => "files",
        ("net" | "ssh", _) => "network",
        ("audio", _) => "audio",
        ("ui", "clipboard_get" | "clipboard_set") | ("apps", "clipboard") => "clipboard",
        ("ui", _) => "ui",
        ("agent" | "mission" | "run" | "approval" | "workflow" | "llm" | "ai", _) => "agent",
        ("pkg", _) => "pkg",
        _ => "system",
    }
}

pub(crate) fn is_sensitive_audit_target(service: &str, action: &str, resource: &str) -> bool {
    let lower = resource.to_ascii_lowercase();
    service == "keyring"
        || (service == "session"
            && matches!(
                action,
                "unlock" | "login" | "set_password" | "verify_admin" | "verify_user"
            ))
        || lower == "/vault"
        || lower.starts_with("/vault/")
        || lower.contains("/vault/")
        || lower.contains("vault.rfsenc")
        || lower.contains("wifi-system.rfsenc")
        || lower.contains("wifi-system.key")
        || lower.contains("passphrase")
        || lower.contains("password")
        || lower.contains("secret")
        || lower.contains("token")
}

pub(crate) fn sanitize_policy_token(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    if [
        "pass",
        "secret",
        "token",
        "/vault",
        "bearer",
        "wifi-system.rfsenc",
        "wifi-system.key",
    ]
    .iter()
    .any(|k| lower.contains(k))
    {
        return String::from("redacted_policy_detail");
    }
    let clean: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(96)
        .collect();
    if clean.is_empty() {
        String::from("ok")
    } else {
        clean
    }
}

pub(crate) fn encode_radar_event(entry: &AuditEntry, rclass: &'static str) -> Value {
    let sensitive = is_sensitive_audit_target(&entry.service, &entry.action, &entry.resource);
    let target = if sensitive {
        String::from("[redacted_protected_target]")
    } else {
        entry
            .resource
            .split('(')
            .next()
            .unwrap_or(&entry.resource)
            .trim()
            .chars()
            .take(96)
            .collect()
    };
    let policy_reason = if sensitive {
        String::from("protected_scope_redacted")
    } else {
        sanitize_policy_token(&entry.detail)
    };
    let origin = entry
        .delegated_origin
        .map_or(Value::Null, |s| Value::U64(s.pid));
    Value::Map(vec![
        kv("seq", Value::U64(entry.seq)),
        kv("actor_pid", Value::U64(entry.subject.pid)),
        kv("delegated_origin", origin),
        kv("resource_class", sv(rclass)),
        kv(
            "operation",
            Value::Str(format!("{}.{}", entry.service, entry.action)),
        ),
        kv("target_summary", Value::Str(target)),
        kv("outcome", sv(entry.outcome.as_str())),
        kv("tick", Value::U64(entry.tick)),
        kv("byte_count", Value::U64(entry.byte_count)),
        kv("policy_reason", Value::Str(policy_reason)),
        kv("correlation_id", Value::U64(entry.correlation_id)),
        kv("observed_vs_inferred", sv("observed_fact")),
    ])
}

pub(crate) fn build_privacy_radar_coverage(audio_ok: bool, net_ok: bool) -> (Value, Vec<Value>) {
    let audio_st = if audio_ok {
        "observed_via_broker"
    } else {
        "unavailable_no_audio_backend"
    };
    let net_st = if net_ok {
        "observed_via_broker"
    } else {
        "unavailable_no_net_backend"
    };
    let mut unavail = vec![
        sv("camera"),
        sv("guest_unattributed_traffic"),
        sv("microphone_hw_bypass"),
    ];
    if !audio_ok {
        unavail.push(sv("audio_broker_capture"));
    }
    if !net_ok {
        unavail.push(sv("network_broker_egress"));
    }
    let gaps = Value::Map(vec![
        kv("camera", sv("unavailable_no_driver")),
        kv(
            "guest_unattributed_traffic",
            sv("uninstrumented_outside_broker"),
        ),
        kv("microphone_hw_bypass", sv("unmonitored_if_direct_dma")),
        kv("audio_broker_capture", sv(audio_st)),
        kv("network_broker_egress", sv(net_st)),
    ]);
    (gaps, unavail)
}

pub(crate) fn encode_open_handle(h: &OpenHandleRecord, with_kind: bool) -> Value {
    let mut fields = Vec::with_capacity(8);
    if with_kind {
        fields.push(kv("evidence_kind", sv("direct_handle")));
    }
    fields.extend([
        kv("handle_id", Value::U64(h.handle_id)),
        kv("holder_pid", Value::U64(h.holder_pid)),
        kv("process_name", sv(&h.process_name)),
        kv("path", sv(&h.path)),
        kv("volume", sv(&h.volume)),
        kv("mode", sv(&h.mode)),
        kv("opened_tick", Value::U64(h.opened_tick)),
    ]);
    Value::Map(fields)
}

pub(crate) fn encode_inspect_audit(
    entry: &AuditEntry,
    sensitive: bool,
    kind: &'static str,
) -> Value {
    let target = if sensitive {
        "[redacted_protected_target]"
    } else {
        &entry.resource
    };
    Value::Map(vec![
        kv("evidence_kind", sv(kind)),
        kv("seq", Value::U64(entry.seq)),
        kv("tick", Value::U64(entry.tick)),
        kv("actor_pid", Value::U64(entry.subject.pid)),
        kv("resource_class", sv(classify_resource_class(entry))),
        kv(
            "operation",
            Value::Str(format!("{}.{}", entry.service, entry.action)),
        ),
        kv("target", sv(target)),
        kv("outcome", sv(entry.outcome.as_str())),
        kv("correlation_id", Value::U64(entry.correlation_id)),
    ])
}

pub(crate) fn encode_timing_proximity(entry: &AuditEntry) -> Value {
    Value::Map(vec![
        kv("evidence_kind", sv("timing_proximity_only")),
        kv("causation_asserted", Value::Bool(false)),
        kv("note", sv("nearby_in_time_only_not_causal_proof")),
        kv("seq", Value::U64(entry.seq)),
        kv("tick", Value::U64(entry.tick)),
        kv("actor_pid", Value::U64(entry.subject.pid)),
        kv(
            "operation",
            Value::Str(format!("{}.{}", entry.service, entry.action)),
        ),
        kv("outcome", sv(entry.outcome.as_str())),
    ])
}

pub(crate) fn unavail_row(category: &str, reason: &str) -> Value {
    Value::Map(vec![
        kv("category", sv(category)),
        kv("status", sv(REDACTED_LABEL)),
        kv("reason", sv(reason)),
    ])
}

pub(crate) fn encode_isolate_restore_payload(
    was_active: bool,
    prev_scope: Value,
    tick: u64,
) -> Value {
    Value::Map(vec![
        kv("active", Value::Bool(false)),
        kv("restored", Value::Bool(true)),
        kv("was_active", Value::Bool(was_active)),
        kv("previous_scope", prev_scope),
        kv("restored_tick", Value::U64(tick)),
        kv("local_restore_succeeded", Value::Bool(true)),
    ])
}

pub(crate) fn encode_privacy_radar_payload(
    events: Vec<Value>,
    limit: usize,
    dropped: u64,
    audio_ok: bool,
    net_ok: bool,
    private_mode_active: bool,
    network_isolated: bool,
) -> Value {
    let (gaps, unavail) = build_privacy_radar_coverage(audio_ok, net_ok);
    let all_clear = unavail.is_empty() && dropped == 0;
    let count = events.len() as u64;
    Value::Map(vec![
        kv("events", Value::List(events)),
        kv("count", Value::U64(count)),
        kv("limit", Value::U64(limit as u64)),
        kv("dropped_since_last", Value::U64(dropped)),
        kv("observed_vs_inferred", sv("observed_fact")),
        kv("coverage_gaps", gaps),
        kv("unavailable_monitors", Value::List(unavail)),
        kv("all_clear_allowed", Value::Bool(all_clear)),
        kv("private_mode_active", Value::Bool(private_mode_active)),
        kv("network_isolated", Value::Bool(network_isolated)),
    ])
}

pub(crate) fn encode_direct_grant(g: &GrantRecord) -> Value {
    let scope = match &g.scope {
        ResourceScope::Workspace(p) => p.clone(),
        ResourceScope::Service(s) => format!("service:{s}"),
        ResourceScope::Process(p) => format!("pid:{p}"),
        ResourceScope::Global => String::from("*"),
    };
    Value::Map(vec![
        kv("evidence_kind", sv("direct_grant")),
        kv("grant_id", Value::U64(g.id.raw())),
        kv("subject_pid", Value::U64(g.subject.pid)),
        kv("scope", Value::Str(scope)),
        kv("actions", Value::U64(u64::from(g.actions.bits()))),
        kv("issued_tick", Value::U64(g.issued_tick)),
    ])
}

pub(crate) fn encode_proc_row(pid: u64, name: &str, role: &str, killable: bool) -> Value {
    Value::Map(vec![
        kv("pid", Value::U64(pid)),
        kv("name", sv(name)),
        kv("role", sv(role)),
        kv("killable", Value::Bool(killable)),
    ])
}
