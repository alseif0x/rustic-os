// SPDX-License-Identifier: Apache-2.0
//! Concrete permission-request (`approval.request`) validation & grant/egress execution,
//! exact `for_mission` resource pinning, and full-payload `approval.show` inspection helpers.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_agent::{
    AGENT_TICK_MS, ApprovalDecisionKind, ApprovalError, DEFAULT_APPROVAL_SHOW_MAX_BYTES,
    MAX_AGENT_TTL, MAX_AGENT_TTL_TICKS, MAX_APPROVAL_SHOW_MAX_BYTES, SessionError,
    format_duration_ms, ms_to_ticks, sanitize_approval_text,
};
use rustic_rbus::{
    ActionMask, AuditOutcome, AutonomyMode, CallRequest, ConfirmationPolicy, RBusError,
    ResourceScope, Value, is_valid_service_name, normalize_workspace_path,
};

use crate::agent_pairing_ops::is_forbidden_agent_workspace;
use crate::app_firewall::{
    AppEgressMode, canonicalize_ip_literal, is_valid_exact_egress_host, strip_host_brackets,
};
use crate::approval_preview::{
    format_binary_preview, format_net_approval_full_content, format_run_args_preview,
    format_value_full,
};
use crate::approval_schema::{encode_exact_summary, map_approval_error};
use crate::engine::{
    ApprovalRecord, BrokerEngine, BrokerFs, DEFAULT_APPROVAL_TTL_TICKS, ExecFailure, ExecSuccess,
    optional_str_arg,
};

/// Live workspace mutating actions that MUST ALWAYS require per-operation exact-content
/// confirmation (Rule 3), even when granted via an approved `permission_request`.
const LIVE_WORKSPACE_MUTATING_ACTIONS: ActionMask = ActionMask::WRITE
    .union(ActionMask::CREATE)
    .union(ActionMask::DELETE);

/// Concrete, validated permission mutation executed when a human approves an `approval.request`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PermissionGrantSpec {
    /// Issue a concrete finite-TTL grant in `self.authority`.
    AuthorityGrant {
        scope: ResourceScope,
        actions: ActionMask,
        ttl_ticks: u64,
    },
    /// Add an exact `(host, port, actions, expires_tick, pinned_ip)` allow rule in
    /// `self.app_firewall` plus a matching finite-TTL `service:net` grant.
    EgressAllow {
        host: String,
        port: u16,
        net_actions: ActionMask,
        pinned_ip: Option<String>,
        ttl_ticks: u64,
    },
}

/// Validated parameters returned by [`parse_permission_request`].
pub(crate) struct ValidatedPermissionRequest {
    pub(crate) canonical_kind: &'static str,
    pub(crate) canonical_resource: String,
    pub(crate) preview: String,
    pub(crate) net_host: Option<String>,
    pub(crate) ttl_ms: u64,
    pub(crate) spec: PermissionGrantSpec,
}

/// Returns `true` if `svc` is an unprivileged service an agent is allowed to self-request.
fn is_requestable_service(svc: &str) -> bool {
    match svc {
        "mission" | "run" | "net" | "index" | "context" | "workflow" | "js" | "audio" => true,
        #[cfg(feature = "llm-bridge")]
        "llm" => true,
        #[cfg(feature = "ai-local")]
        "ai" => true,
        _ => false,
    }
}

/// Parses concrete non-privileged workspace/service actions (comma-separated).
///
/// Rejects empty strings, coarse tier names (`all`, `low`, `medium`, `high`, `total`),
/// and privileged actions (`admin`, `rollback`, `audit_read`).
fn parse_requestable_actions(raw: &str, allow_exec: bool) -> Result<ActionMask, ExecFailure> {
    let mut mask = ActionMask::NONE;
    let mut count = 0usize;
    for tok in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        count += 1;
        let bit = match tok.to_ascii_lowercase().as_str() {
            "read" => ActionMask::READ,
            "write" => ActionMask::WRITE,
            "create" => ActionMask::CREATE,
            "delete" => ActionMask::DELETE,
            "snapshot" => ActionMask::SNAPSHOT,
            "exec" if allow_exec => ActionMask::EXEC,
            "admin" | "rollback" | "audit_read" => {
                return Err(ExecFailure::with_detail(
                    RBusError::Denied,
                    "action_not_requestable",
                ));
            }
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_permission_action",
                ));
            }
        };
        mask |= bit;
    }
    if count == 0 || mask.is_empty() {
        return Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_permission_action",
        ));
    }
    Ok(mask)
}

pub(crate) fn parse_egress_actions(raw: &str) -> Result<ActionMask, ExecFailure> {
    let mut mask = ActionMask::NONE;
    let mut count = 0usize;
    for tok in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        count += 1;
        let bits = match tok.to_ascii_lowercase().as_str() {
            "dns" | "http_get" | "https_get" | "read" => ActionMask::READ,
            "https_post" | "https_stream_start" | "ws_send" | "write" => ActionMask::WRITE,
            "admin" | "rollback" | "audit_read" => {
                return Err(ExecFailure::with_detail(
                    RBusError::Denied,
                    "action_not_requestable",
                ));
            }
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_permission_action",
                ));
            }
        };
        mask |= bits;
    }
    if count == 0 || mask.is_empty() {
        return Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_permission_action",
        ));
    }
    Ok(mask)
}

fn parse_optional_egress_ip(req: &CallRequest) -> Result<Option<String>, ExecFailure> {
    match nested_arg(req, "ip") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Str(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            let canonical = canonicalize_ip_literal(trimmed)
                .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_egress_ip"))?;
            Ok(Some(canonical))
        }
        Some(_) => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_egress_ip",
        )),
    }
}

fn nested_arg<'a>(req: &'a CallRequest, key: &str) -> Option<&'a Value> {
    req.arg(key).or_else(|| req.arg("args")?.get(key))
}

/// Validates optional `ttl_ms` / `ttl_ticks` on `approval.request`, enforcing finite
/// bounds `<= MAX_AGENT_TTL_TICKS` and `<= session_remaining_ticks` (when in a session).
fn parse_permission_ttl_ticks(
    req: &CallRequest,
    tick: u64,
    session_expires_tick: Option<u64>,
) -> Result<u64, ExecFailure> {
    let remaining_session = session_expires_tick.map(|exp| exp.saturating_sub(tick));
    if let Some(0) = remaining_session {
        return Err(ExecFailure::with_detail(
            RBusError::Expired,
            SessionError::SessionNotActive.as_str(),
        ));
    }

    let explicit_ticks = match (nested_arg(req, "ttl_ms"), nested_arg(req, "ttl_ticks")) {
        (Some(Value::Null), None) | (None, Some(Value::Null)) => {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                SessionError::IndefiniteTtlForbidden.as_str(),
            ));
        }
        (Some(Value::U64(0)), _) | (_, Some(Value::U64(0))) => {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                SessionError::IndefiniteTtlForbidden.as_str(),
            ));
        }
        (Some(Value::U64(ms)), _) => {
            if *ms > MAX_AGENT_TTL {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    SessionError::TtlExceedsMax.as_str(),
                ));
            }
            Some(ms_to_ticks(*ms))
        }
        (Some(_), _) => {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_ttl_ms",
            ));
        }
        (None, Some(Value::U64(ticks))) => {
            if *ticks > MAX_AGENT_TTL_TICKS {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    SessionError::TtlExceedsMax.as_str(),
                ));
            }
            Some(*ticks)
        }
        (None, Some(_)) => {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_ttl_ticks",
            ));
        }
        (None, None) => None,
    };

    match (explicit_ticks, remaining_session) {
        (Some(req_ticks), Some(rem)) => {
            if req_ticks > rem {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    SessionError::TtlExceedsSession.as_str(),
                ));
            }
            Ok(req_ticks)
        }
        (Some(req_ticks), None) => Ok(req_ticks),
        (None, Some(rem)) => Ok(rem.min(MAX_AGENT_TTL_TICKS)),
        (None, None) => Ok(DEFAULT_APPROVAL_TTL_TICKS),
    }
}

/// Parses an egress `(host, port)` specification from `raw_resource` (or explicit `host`/`port` args).
fn parse_egress_host_port(
    req: &CallRequest,
    raw_resource: &str,
    action: &str,
) -> Result<(String, u16), ExecFailure> {
    let explicit_host = optional_str_arg(req, "host")?
        .or_else(|| {
            req.arg("args")
                .and_then(|v| v.get("host"))
                .and_then(Value::as_str)
        })
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let explicit_port = match nested_arg(req, "port") {
        None | Some(Value::Null) => None,
        Some(Value::U64(p)) => {
            let port = u16::try_from(*p).ok().filter(|&v| v > 0).ok_or_else(|| {
                ExecFailure::with_detail(RBusError::Invalid, "invalid_egress_port")
            })?;
            Some(port)
        }
        Some(_) => {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_egress_port",
            ));
        }
    };

    let target = explicit_host.unwrap_or(raw_resource).trim();
    if target.is_empty() || target.len() > 255 || target.contains('/') || target.contains("..") {
        return Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_egress_target",
        ));
    }
    if !target
        .chars()
        .all(|ch| (ch as u32) > 0x20 && ch != '\x7F' && !ch.is_whitespace())
    {
        return Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_egress_target",
        ));
    }

    let (raw_host, parsed_port) = if let Some(rest) = target.strip_prefix('[') {
        let Some((bracketed, after)) = rest.split_once(']') else {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_egress_target",
            ));
        };
        let port = if after.is_empty() {
            None
        } else if let Some(p_str) = after.strip_prefix(':') {
            let p = p_str
                .parse::<u16>()
                .ok()
                .filter(|&v| v > 0)
                .ok_or_else(|| {
                    ExecFailure::with_detail(RBusError::Invalid, "invalid_egress_port")
                })?;
            Some(p)
        } else {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_egress_target",
            ));
        };
        (bracketed, port)
    } else if let Some((h, p_str)) = target.rsplit_once(':')
        && !h.contains(':')
    {
        let p = p_str
            .parse::<u16>()
            .ok()
            .filter(|&v| v > 0)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_egress_port"))?;
        (h, Some(p))
    } else {
        (target, None)
    };

    if !is_valid_exact_egress_host(raw_host) {
        return Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_egress_target",
        ));
    }
    if let (Some(a), Some(b)) = (parsed_port, explicit_port)
        && a != b
    {
        return Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_egress_port",
        ));
    }
    let default_port = if action.eq_ignore_ascii_case("dns") {
        53
    } else {
        443
    };
    let port = explicit_port.or(parsed_port).unwrap_or(default_port);
    let host = strip_host_brackets(raw_host).to_ascii_lowercase();
    Ok((host, port))
}

/// Strictly validates an `approval.request` (`permission_request`) call and builds the
/// concrete [`PermissionGrantSpec`] to be executed upon human approval.
pub(crate) fn parse_permission_request(
    req: &CallRequest,
    kind: &str,
    raw_resource: &str,
    action: &str,
    tick: u64,
    session_expires_tick: Option<u64>,
) -> Result<ValidatedPermissionRequest, ExecFailure> {
    let ttl_ticks = parse_permission_ttl_ticks(req, tick, session_expires_tick)?;

    let effective_kind = match kind {
        "workspace" => "workspace",
        "service" => "service",
        "egress" => "egress",
        "action" => {
            let trimmed = raw_resource.trim();
            if trimmed.starts_with('/') {
                "workspace"
            } else if trimmed.starts_with("service:") {
                "service"
            } else {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_permission_resource",
                ));
            }
        }
        _ => {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_permission_kind",
            ));
        }
    };

    let ttl_ms = ttl_ticks.saturating_mul(AGENT_TICK_MS);
    let ttl_text = format_duration_ms(ttl_ms);

    match effective_kind {
        "workspace" => {
            let norm = normalize_workspace_path(raw_resource).map_err(ExecFailure::from_err)?;
            if is_forbidden_agent_workspace(&norm) {
                return Err(ExecFailure::with_detail(
                    RBusError::Denied,
                    "resource_not_requestable",
                ));
            }
            let actions = parse_requestable_actions(action, false)?;
            let action_text = rustic_agent::format_action_mask(actions);
            let mutating = !actions
                .intersection(LIVE_WORKSPACE_MUTATING_ACTIONS)
                .is_empty();
            let preview = if mutating {
                format!(
                    "permission.workspace path={norm} actions={action_text} ttl={ttl_text} confirm=required"
                )
            } else {
                format!("permission.workspace path={norm} actions={action_text} ttl={ttl_text}")
            };
            Ok(ValidatedPermissionRequest {
                canonical_kind: if kind == "action" {
                    "action"
                } else {
                    "workspace"
                },
                canonical_resource: norm.clone(),
                preview,
                net_host: None,
                ttl_ms,
                spec: PermissionGrantSpec::AuthorityGrant {
                    scope: ResourceScope::Workspace(norm),
                    actions,
                    ttl_ticks,
                },
            })
        }
        "service" => {
            let svc = raw_resource
                .trim()
                .strip_prefix("service:")
                .unwrap_or(raw_resource.trim());
            if !is_valid_service_name(svc) {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_permission_resource",
                ));
            }
            if !is_requestable_service(svc) {
                return Err(ExecFailure::with_detail(
                    RBusError::Denied,
                    "resource_not_requestable",
                ));
            }
            let actions = parse_requestable_actions(action, svc == "run")?;
            let action_text = rustic_agent::format_action_mask(actions);
            let canonical_resource = format!("service:{svc}");
            let preview = format!(
                "permission.service resource={canonical_resource} actions={action_text} ttl={ttl_text}"
            );
            Ok(ValidatedPermissionRequest {
                canonical_kind: if kind == "action" {
                    "action"
                } else {
                    "service"
                },
                canonical_resource,
                preview,
                net_host: None,
                ttl_ms,
                spec: PermissionGrantSpec::AuthorityGrant {
                    scope: ResourceScope::Service(String::from(svc)),
                    actions,
                    ttl_ticks,
                },
            })
        }
        "egress" => {
            let net_actions = parse_egress_actions(action)?;
            let (host, port) = parse_egress_host_port(req, raw_resource, action)?;
            let pinned_ip = parse_optional_egress_ip(req)?;
            let action_text = rustic_agent::format_action_mask(net_actions);
            let canonical_resource = format!("{host}:{port}");
            let preview = match &pinned_ip {
                Some(ip) => format!(
                    "permission.egress dest={canonical_resource} ip={ip} actions={action_text} ttl={ttl_text}"
                ),
                None => format!(
                    "permission.egress dest={canonical_resource} actions={action_text} ttl={ttl_text}"
                ),
            };
            Ok(ValidatedPermissionRequest {
                canonical_kind: "egress",
                canonical_resource,
                preview,
                net_host: Some(host.clone()),
                ttl_ms,
                spec: PermissionGrantSpec::EgressAllow {
                    host,
                    port,
                    net_actions,
                    pinned_ip,
                    ttl_ticks,
                },
            })
        }
        _ => unreachable!(),
    }
}

/// Computes the canonical exact resource key pinned on `for_mission` approvals so an
/// approval for one file, keyring key, host/port/ip, or target NEVER authorizes another.
pub(crate) fn compute_pinned_resource(req: &CallRequest, label: &str, raw_path: &str) -> String {
    match (req.service.as_str(), req.action.as_str()) {
        ("vfs", "rename") => {
            let src = normalize_workspace_path(raw_path).unwrap_or_else(|_| String::from(raw_path));
            let dst = req
                .arg("dest")
                .and_then(Value::as_str)
                .and_then(|d| normalize_workspace_path(d).ok())
                .unwrap_or_else(|| {
                    String::from(req.arg("dest").and_then(Value::as_str).unwrap_or("?"))
                });
            format!("vfs:rename:{src}->{dst}")
        }
        ("vfs", "tar_create") => {
            let arc = normalize_workspace_path(raw_path).unwrap_or_else(|_| String::from(raw_path));
            let src = req
                .arg("source")
                .and_then(Value::as_str)
                .and_then(|s| normalize_workspace_path(s).ok())
                .unwrap_or_else(|| {
                    String::from(req.arg("source").and_then(Value::as_str).unwrap_or("?"))
                });
            format!("vfs:tar_create:{src}->{arc}")
        }
        ("vfs", "tar_extract") => {
            let dst = normalize_workspace_path(raw_path).unwrap_or_else(|_| String::from(raw_path));
            let arc = req
                .arg("archive")
                .and_then(Value::as_str)
                .and_then(|s| normalize_workspace_path(s).ok())
                .unwrap_or_else(|| {
                    String::from(req.arg("archive").and_then(Value::as_str).unwrap_or("?"))
                });
            format!("vfs:tar_extract:{arc}->{dst}")
        }
        ("vfs", _) => {
            let norm =
                normalize_workspace_path(raw_path).unwrap_or_else(|_| String::from(raw_path));
            format!("vfs:{norm}")
        }
        ("keyring", _) => {
            let scope = req.arg("scope").and_then(Value::as_str).unwrap_or("user");
            let app = req.arg("app").and_then(Value::as_str).unwrap_or("*");
            let key = req.arg("key").and_then(Value::as_str).unwrap_or("*");
            format!("keyring:{scope}:{app}:{key}")
        }
        ("net", _) => {
            let host = req
                .arg("host")
                .and_then(Value::as_str)
                .map(|h| h.trim().to_ascii_lowercase())
                .unwrap_or_else(|| String::from("-"));
            let port = req.arg("port").and_then(Value::as_u64).unwrap_or(443);
            let forced_ip = req
                .arg("ip")
                .or_else(|| req.arg("ip6"))
                .or_else(|| req.arg("server_ip"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match forced_ip {
                Some(ip) => format!("net:{host}:{port}:ip={ip}"),
                None => format!("net:{host}:{port}"),
            }
        }
        _ => String::from(label),
    }
}

/// Parses optional `offset` and `max_bytes` window arguments for `approval.show`.
pub(crate) fn parse_approval_show_window(req: &CallRequest) -> Result<(usize, usize), ExecFailure> {
    let offset = match req.arg("offset") {
        None | Some(Value::Null) => 0usize,
        Some(Value::U64(n)) => usize::try_from(*n).unwrap_or(usize::MAX),
        _ => {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_offset",
            ));
        }
    };
    let max_bytes = match req.arg("max_bytes") {
        None | Some(Value::Null) => DEFAULT_APPROVAL_SHOW_MAX_BYTES,
        Some(Value::U64(n)) => usize::try_from(*n)
            .unwrap_or(MAX_APPROVAL_SHOW_MAX_BYTES)
            .min(MAX_APPROVAL_SHOW_MAX_BYTES),
        _ => {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_max_bytes",
            ));
        }
    };
    Ok((offset, max_bytes))
}

/// Returns `true` when `rec` carries sensitive credentials/vault material that MUST remain redacted.
fn record_is_secret_bearing(rec: &ApprovalRecord) -> bool {
    if rec.exact.service == "keyring" {
        return true;
    }
    if rec.exact.service == "session"
        && matches!(
            rec.exact.action.as_str(),
            "login" | "unlock" | "set_password" | "create_user" | "verify_admin" | "verify_user"
        )
    {
        return true;
    }
    if rec.exact.service == "vfs" && rec.exact.action == "vault_unlock" {
        return true;
    }
    if let Ok(norm) = normalize_workspace_path(&rec.exact.resource)
        && (norm == "/vault"
            || norm.starts_with("/vault/")
            || norm == "/etc/shadow"
            || norm == "/var/wifi-system.rfsenc"
            || norm == "/var/wifi-system.key")
    {
        return true;
    }
    if let Some(ref req) = rec.stored_request
        && let Some(path) = req.arg("path").and_then(Value::as_str)
        && let Ok(norm) = normalize_workspace_path(path)
        && (norm == "/vault"
            || norm.starts_with("/vault/")
            || norm == "/etc/shadow"
            || norm == "/var/wifi-system.rfsenc"
            || norm == "/var/wifi-system.key")
    {
        return true;
    }
    false
}

/// Returns `true` when `action` mutates filesystem state on the `vfs` service.
pub(crate) fn is_mutating_vfs_action(action: &str) -> bool {
    matches!(
        action,
        "write" | "mkdir" | "unlink" | "rmdir" | "rename" | "tar_create" | "tar_extract"
    )
}

fn is_mission_branch_path(raw: &str) -> bool {
    normalize_workspace_path(raw).is_ok_and(|p| p.starts_with("/missions/"))
}

/// Returns `true` when `req` mutates live workspace files (not isolated inside a mission branch).
///
/// Rule 3 requires single-use exact-content approval (`mode="once"`) for every live workspace
/// mutation; standing `mode="for_mission"` approvals are forbidden on live VFS mutations so
/// subsequent unseen content can never overwrite real user files without re-asking.
pub(crate) fn is_live_vfs_mutation_req(req: &CallRequest, raw_path: &str) -> bool {
    if req.service != "vfs" || !is_mutating_vfs_action(&req.action) {
        return false;
    }
    if req
        .arg("mission_id")
        .and_then(Value::as_u64)
        .is_some_and(|id| id > 0)
    {
        return false;
    }
    let path_in_branch = !raw_path.is_empty() && is_mission_branch_path(raw_path);
    let dest_in_branch = req
        .arg("dest")
        .and_then(Value::as_str)
        .is_none_or(is_mission_branch_path);
    !(path_in_branch && dest_in_branch)
}

/// Returns `true` when an [`ApprovalRecord`] gates a live workspace VFS mutation.
pub(crate) fn is_live_vfs_mutation(rec: &ApprovalRecord) -> bool {
    if rec.permission_spec.is_some() {
        return false;
    }
    if let Some(ref req) = rec.stored_request {
        let raw_path = req
            .arg("path")
            .and_then(Value::as_str)
            .unwrap_or(&rec.exact.resource);
        return is_live_vfs_mutation_req(req, raw_path);
    }
    rec.exact.service == "vfs"
        && is_mutating_vfs_action(&rec.exact.action)
        && !is_mission_branch_path(&rec.exact.resource)
}

fn append_formatted_arg(extra: &mut String, k: &str, v: &Value) {
    if !extra.is_empty() {
        extra.push_str(", ");
    }
    match v {
        Value::Str(s) => {
            let _ = write!(extra, "{k}={s}");
        }
        Value::U64(n) => {
            let _ = write!(extra, "{k}={n}");
        }
        Value::Bool(b) => {
            let _ = write!(extra, "{k}={b}");
        }
        Value::Bytes(b) => {
            let _ = write!(extra, "{k}={}", format_binary_preview(b, 64));
        }
        other => {
            let formatted = format_value_full(other, 0);
            let _ = write!(extra, "{k}={formatted}");
        }
    }
}

/// Extracts the full exact non-secret payload of an approval ticket for human inspection.
pub(crate) fn extract_approval_full_content(rec: &ApprovalRecord) -> String {
    if record_is_secret_bearing(rec) {
        return String::from("[secret redacted]");
    }
    let Some(ref req) = rec.stored_request else {
        return rec.exact.preview.clone();
    };
    match (req.service.as_str(), req.action.as_str()) {
        ("vfs", "write") | ("mission", "step") => match req.arg("content") {
            Some(Value::Str(s)) => s.clone(),
            Some(Value::Bytes(b)) => match core::str::from_utf8(b) {
                Ok(text) => String::from(text),
                Err(_) => format_binary_preview(b, 256),
            },
            _ => rec.exact.preview.clone(),
        },
        ("net", action) => format_net_approval_full_content(action, req),
        ("run", "start") => {
            let args_str = format_run_args_preview(req.arg("args"));
            let prefix = rec
                .exact
                .preview
                .match_indices(" args=[")
                .find_map(|(idx, _)| {
                    let tail = &rec.exact.preview[idx + " args=".len()..];
                    args_str
                        .starts_with(tail)
                        .then(|| String::from(&rec.exact.preview[..idx]))
                })
                .or_else(|| {
                    rec.exact
                        .preview
                        .find(" args=[")
                        .map(|idx| String::from(&rec.exact.preview[..idx]))
                })
                .unwrap_or_else(|| {
                    let mid = req.arg("mission_id").and_then(Value::as_u64).unwrap_or(0);
                    let kind = req.arg("kind").and_then(Value::as_str).unwrap_or("?");
                    let entry = req.arg("entry").and_then(Value::as_str).unwrap_or("?");
                    let clean_kind = sanitize_approval_text(kind, kind.len());
                    let clean_entry = sanitize_approval_text(entry, entry.len());
                    format!("run.start kind={clean_kind} mission={mid} entry={clean_entry}")
                });
            let mut out = format!("{prefix} args={args_str}");
            let mut extra = String::new();
            for (k, v) in &req.args {
                if matches!(
                    k.as_str(),
                    "reason" | "agent_reason" | "args" | "mission_id" | "kind" | "entry"
                ) {
                    continue;
                }
                append_formatted_arg(&mut extra, k, v);
            }
            if !extra.is_empty() && !out.contains(&extra) {
                let _ = write!(out, "\nargs: {extra}");
            }
            out
        }
        _ => {
            let mut out = rec.exact.preview.clone();
            let mut extra = String::new();
            for (k, v) in &req.args {
                if matches!(k.as_str(), "reason" | "agent_reason") {
                    continue;
                }
                append_formatted_arg(&mut extra, k, v);
            }
            if !extra.is_empty() && !out.contains(&extra) {
                let _ = write!(out, "\nargs: {extra}");
            }
            out
        }
    }
}

/// UTF-8 safe byte window slice returning `(slice, next_offset, truncated)`.
pub(crate) fn slice_utf8_window(
    text: &str,
    offset: usize,
    max_bytes: usize,
) -> (&str, usize, bool) {
    let total = text.len();
    if offset >= total || max_bytes == 0 {
        let clamped = offset.min(total);
        return ("", clamped, clamped < total);
    }
    let mut start = offset;
    while start < total && !text.is_char_boundary(start) {
        start += 1;
    }
    let mut end = start.saturating_add(max_bytes).min(total);
    while end > start && !text.is_char_boundary(end) {
        end -= 1;
    }
    let slice = &text[start..end];
    (slice, end, end < total)
}

impl<F: BrokerFs> BrokerEngine<F> {
    /// Executes an approved `approval.request` (`permission_request`) ticket by issuing
    /// the concrete finite-TTL authority grant or exact `(host, port)` firewall egress rule.
    pub(crate) fn execute_permission_grant_ticket(
        &mut self,
        rec_idx: usize,
        decision: ApprovalDecisionKind,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let id = self.approvals[rec_idx].exact.id;
        let subject = self.approvals[rec_idx].exact.subject;
        let session_id = self.approvals[rec_idx].exact.session_id;

        if self.approvals[rec_idx].exact.executed_audit_seq.is_some() {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                ApprovalError::AlreadyExecuted.as_str(),
            ));
        }

        let Some(spec) = self.approvals[rec_idx].permission_spec.take() else {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "permission_spec_unavailable",
            ));
        };

        let session_cap =
            session_id.and_then(|sid| self.agent_sessions.get(sid).map(|s| s.expires_tick));
        let mission_id = decision.mission_id();
        let mission_cap =
            mission_id.and_then(|mid| self.missions.get(mid).and_then(|m| m.expires_tick));

        let spec_ttl_ticks = match &spec {
            PermissionGrantSpec::AuthorityGrant { ttl_ticks, .. }
            | PermissionGrantSpec::EgressAllow { ttl_ticks, .. } => *ttl_ticks,
        };
        let mut effective_expires = tick.saturating_add(spec_ttl_ticks.min(MAX_AGENT_TTL_TICKS));
        if let Some(cap) = session_cap {
            effective_expires = effective_expires.min(cap);
        }
        if let Some(cap) = mission_cap {
            effective_expires = effective_expires.min(cap);
        }
        if effective_expires <= tick {
            self.approvals[rec_idx].expire(tick);
            return Err(ExecFailure::simple(
                RBusError::Expired,
                ApprovalError::Expired.as_str(),
            ));
        }

        let mut grant_ids: Vec<u64> = Vec::new();
        let (audit_action, audit_resource, extra_detail) = match spec {
            PermissionGrantSpec::AuthorityGrant {
                scope,
                actions,
                ttl_ticks: _,
            } => {
                // Rule 3: Live workspace mutating grants (`WRITE | CREATE | DELETE`) issued via
                // `permission_request` MUST ALWAYS use `ConfirmationPolicy::Required` so every
                // live mutation still requires exact-content human confirmation before execution.
                // Non-mutating bits (`READ | SNAPSHOT`) are split onto a frictionless grant.
                if matches!(scope, ResourceScope::Workspace(_)) {
                    let mutating = actions.intersection(LIVE_WORKSPACE_MUTATING_ACTIONS);
                    let non_mutating = actions.without(LIVE_WORKSPACE_MUTATING_ACTIONS);
                    if !non_mutating.is_empty() {
                        let gid = self.authority.issue_grant(
                            subject,
                            scope.clone(),
                            non_mutating,
                            AutonomyMode::Delegated,
                            ConfirmationPolicy::None,
                            tick,
                            Some(effective_expires),
                            None,
                        );
                        grant_ids.push(gid.raw());
                        if let Some(mid) = mission_id
                            && let Some(m) = self.missions.get_mut(mid)
                        {
                            m.grant_ids.push(gid);
                        }
                    }
                    if !mutating.is_empty() {
                        let gid = self.authority.issue_grant(
                            subject,
                            scope.clone(),
                            mutating,
                            AutonomyMode::Delegated,
                            ConfirmationPolicy::Required,
                            tick,
                            Some(effective_expires),
                            None,
                        );
                        grant_ids.push(gid.raw());
                        if let Some(mid) = mission_id
                            && let Some(m) = self.missions.get_mut(mid)
                        {
                            m.grant_ids.push(gid);
                        }
                    }
                } else {
                    let gid = self.authority.issue_grant(
                        subject,
                        scope.clone(),
                        actions,
                        AutonomyMode::Delegated,
                        ConfirmationPolicy::None,
                        tick,
                        Some(effective_expires),
                        None,
                    );
                    grant_ids.push(gid.raw());
                    if let Some(mid) = mission_id
                        && let Some(m) = self.missions.get_mut(mid)
                    {
                        m.grant_ids.push(gid);
                    }
                }
                let res = match &scope {
                    ResourceScope::Workspace(p) => p.clone(),
                    ResourceScope::Service(s) => format!("service:{s}"),
                    ResourceScope::Process(p) => format!("pid:{p}"),
                    ResourceScope::Global => String::from("*"),
                };
                let first_gid = grant_ids.first().copied().unwrap_or(0);
                (
                    "grant",
                    res,
                    format!(
                        "approval_id={id} grant_id={first_gid} grants={} expires={effective_expires}",
                        grant_ids.len()
                    ),
                )
            }
            PermissionGrantSpec::EgressAllow {
                host,
                port,
                net_actions,
                pinned_ip,
                ttl_ticks: _,
            } => {
                let fw_res = if let (Some(_sid), Some(mid)) = (session_id, mission_id) {
                    self.app_firewall.allow_mission_egress(
                        mid,
                        &host,
                        port,
                        net_actions,
                        Some(effective_expires),
                        pinned_ip.as_deref(),
                        tick,
                    )
                } else if let Some(sid) = session_id {
                    self.app_firewall.allow_session_egress(
                        sid,
                        &host,
                        port,
                        net_actions,
                        Some(effective_expires),
                        pinned_ip.as_deref(),
                        tick,
                    )
                } else {
                    self.app_firewall.set_pid_policy(
                        subject.pid,
                        AppEgressMode::AllowHost {
                            host: host.clone(),
                            port,
                        },
                    )
                };
                if let Err(detail) = fw_res {
                    return Err(ExecFailure::with_detail(RBusError::Invalid, detail));
                }
                let gid = self.authority.issue_grant(
                    subject,
                    ResourceScope::Service(String::from("net")),
                    net_actions,
                    AutonomyMode::Delegated,
                    ConfirmationPolicy::None,
                    tick,
                    Some(effective_expires),
                    None,
                );
                grant_ids.push(gid.raw());
                if let Some(mid) = mission_id
                    && let Some(m) = self.missions.get_mut(mid)
                {
                    m.grant_ids.push(gid);
                }
                let dest = match &pinned_ip {
                    Some(ip) => format!("{host}:{port}:ip={ip}"),
                    None => format!("{host}:{port}"),
                };
                (
                    "egress_allow",
                    dest,
                    format!(
                        "approval_id={id} grant_id={} expires={effective_expires}",
                        gid.raw()
                    ),
                )
            }
        };

        let audit_seq = self.record_audit(
            tick,
            subject,
            None,
            "permission",
            audit_action,
            &audit_resource,
            AuditOutcome::Allowed,
            &extra_detail,
        );

        self.approvals[rec_idx]
            .exact
            .mark_executed(audit_seq, tick)
            .map_err(|e| ExecFailure::with_detail(map_approval_error(e), e.as_str()))?;
        self.approvals[rec_idx].drop_secret_payload();

        let Value::Map(mut fields) = encode_exact_summary(&self.approvals[rec_idx].exact, tick)
        else {
            unreachable!();
        };
        fields.push((String::from("executed"), Value::Bool(true)));
        fields.push((String::from("granted"), Value::Bool(true)));
        fields.push((
            String::from("grant_ids"),
            Value::List(grant_ids.into_iter().map(Value::U64).collect()),
        ));
        fields.push((
            String::from("grant_expires_tick"),
            Value::U64(effective_expires),
        ));
        Ok((None, Value::Map(fields), format!("approval:{id}")))
    }
}
