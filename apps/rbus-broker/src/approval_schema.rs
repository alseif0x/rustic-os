// SPDX-License-Identifier: Apache-2.0
//! First-party `approval` `RBus` schema registration, canonical request hashing,
//! and exact-content approval payload encoders.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::{
    ApprovalError, ApprovalPrecondition, ExactApprovalRecord, MAX_APPROVAL_LIST_PREVIEW_LEN,
};
use rustic_rbus::{
    ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, SchemaRegistry,
    ServiceDesc, Value,
};

use crate::engine::{ExecFailure, MAX_TICKET_CALL_BYTES, optional_str_arg};

fn p(name: &str, kind: ParamType, required: bool, description: &str) -> ParamDesc {
    ParamDesc {
        name: String::from(name),
        kind,
        required,
        description: String::from(description),
    }
}

/// Registers the upgraded `approval` service schema with `list`, `show`, `approve`,
/// `deny`, `decide`, `execute`, and `wait` (`permission_wait`).
pub(crate) fn register_approval_schema(registry: &mut SchemaRegistry) {
    registry.register(ServiceDesc {
        name: String::from("approval"),
        version: String::from("0.2.0"),
        description: String::from(
            "Exact-content human-in-the-loop ADR-0002 approval queue with canonical SHA-256 binding, preconditions, single-shot execution, and non-blocking wait",
        ),
        actions: vec![
            ActionDesc {
                name: String::from("list"),
                description: String::from(
                    "List pending and decided human approval tickets with short codes and digests (admin only)",
                ),
                required_action: ActionMask::ADMIN,
                params: Vec::new(),
            },
            ActionDesc {
                name: String::from("show"),
                description: String::from(
                    "Inspect full exact-content details, full payload slice, preview, precondition, and short code for one ticket (admin only)",
                ),
                required_action: ActionMask::ADMIN,
                params: vec![
                    p("id", ParamType::U64, true, "Approval ticket ID"),
                    p(
                        "offset",
                        ParamType::U64,
                        false,
                        "Optional byte offset into exact inspectable content (default 0)",
                    ),
                    p(
                        "max_bytes",
                        ParamType::U64,
                        false,
                        "Optional maximum UTF-8 content bytes to return (default 8192, cap 32768)",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("approve"),
                description: String::from(
                    "Approve a pending ticket once or for an active mission, optionally executing the exact stored request once (admin only)",
                ),
                required_action: ActionMask::ADMIN,
                params: vec![
                    p("id", ParamType::U64, true, "Approval ticket ID"),
                    p(
                        "code",
                        ParamType::Str,
                        false,
                        "Optional 6-char hex short confirmation code",
                    ),
                    p(
                        "mode",
                        ParamType::Str,
                        false,
                        "Decision mode: once (default) or for_mission",
                    ),
                    p(
                        "mission_id",
                        ParamType::U64,
                        false,
                        "Active mission ID required when mode=for_mission",
                    ),
                    p(
                        "execute",
                        ParamType::Bool,
                        false,
                        "When true, immediately execute the exact stored request once",
                    ),
                    p("comment", ParamType::Str, false, "Optional reviewer comment"),
                ],
            },
            ActionDesc {
                name: String::from("deny"),
                description: String::from(
                    "Permanently deny a pending or approved ticket with optional human comment (admin only)",
                ),
                required_action: ActionMask::ADMIN,
                params: vec![
                    p("id", ParamType::U64, true, "Approval ticket ID"),
                    p(
                        "code",
                        ParamType::Str,
                        false,
                        "Optional 6-char hex short confirmation code",
                    ),
                    p("comment", ParamType::Str, false, "Optional denial comment"),
                    p(
                        "mode",
                        ParamType::Str,
                        false,
                        "Optional mode: deny (default) or request_changes",
                    ),
                    p(
                        "mission_id",
                        ParamType::U64,
                        false,
                        "Optional mission ID for request_changes",
                    ),
                ],
            },
            ActionDesc {
                name: String::from("decide"),
                description: String::from(
                    "Record an explicit once, for_mission, deny, or request_changes decision with optional single-shot execution (admin only)",
                ),
                required_action: ActionMask::ADMIN,
                params: vec![
                    p("id", ParamType::U64, false, "Approval ticket ID"),
                    p(
                        "mode",
                        ParamType::Str,
                        true,
                        "Decision mode: once, for_mission, deny, or request_changes",
                    ),
                    p(
                        "code",
                        ParamType::Str,
                        false,
                        "Optional 6-char hex short confirmation code",
                    ),
                    p(
                        "mission_id",
                        ParamType::U64,
                        false,
                        "Mission ID for for_mission or request_changes",
                    ),
                    p(
                        "execute",
                        ParamType::Bool,
                        false,
                        "When true on once/for_mission, execute the exact stored request once",
                    ),
                    p("comment", ParamType::Str, false, "Optional reviewer comment"),
                ],
            },
            ActionDesc {
                name: String::from("execute"),
                description: String::from(
                    "Verify live grants, digest, and precondition and execute the exact stored request once (admin only)",
                ),
                required_action: ActionMask::ADMIN,
                params: vec![
                    p("id", ParamType::U64, true, "Approval ticket ID"),
                    p(
                        "code",
                        ParamType::Str,
                        false,
                        "Optional 6-char hex short confirmation code",
                    ),
                    p("comment", ParamType::Str, false, "Optional reviewer comment"),
                ],
            },
            ActionDesc {
                name: String::from("wait"),
                description: String::from(
                    "Return an immediate non-blocking wait snapshot for an approval ticket (pollable within 45s timeout)",
                ),
                required_action: ActionMask::READ,
                params: vec![p("id", ParamType::U64, true, "Approval ticket ID")],
            },
            ActionDesc {
                name: String::from("request"),
                description: String::from(
                    "Submit an explicit confirmation-required permission request (workspace, service, egress, or action) and return its ticket ID",
                ),
                required_action: ActionMask::CREATE,
                params: vec![
                    p(
                        "kind",
                        ParamType::Str,
                        true,
                        "Permission kind: workspace, service, egress, or action",
                    ),
                    p(
                        "resource",
                        ParamType::Str,
                        true,
                        "Target workspace path, destination host[:port], or service resource",
                    ),
                    p("action", ParamType::Str, true, "Requested concrete action"),
                    p(
                        "reason",
                        ParamType::Str,
                        true,
                        "Caller-stated reason shown to human reviewer (marked untrusted)",
                    ),
                    p(
                        "mission_id",
                        ParamType::U64,
                        false,
                        "Optional associated open mission ID",
                    ),
                    p(
                        "ttl_ms",
                        ParamType::U64,
                        false,
                        "Optional finite grant TTL in ms (bounded by session TTL and 8h cap)",
                    ),
                    p(
                        "host",
                        ParamType::Str,
                        false,
                        "Optional destination host for kind=egress",
                    ),
                    p(
                        "port",
                        ParamType::U64,
                        false,
                        "Optional destination port for kind=egress (1..=65535)",
                    ),
                    p(
                        "ip",
                        ParamType::Str,
                        false,
                        "Optional pinned destination IPv4/IPv6 address for kind=egress",
                    ),
                    p(
                        "args",
                        ParamType::Str,
                        false,
                        "Optional structured request parameters",
                    ),
                ],
            },
        ],
    });
}

/// Returns a canonicalized clone of `req` with transient confirmation/replay fields stripped.
pub(crate) fn canonicalize_request(req: &CallRequest) -> CallRequest {
    let mut call = req.clone();
    call.confirmed = false;
    call.idempotency_key = None;
    call.args
        .retain(|(key, _)| !matches!(key.as_str(), "tick" | "confirmed" | "idempotency_key"));
    call
}

/// Canonical encoded call bytes for approval tickets and idempotency binding.
pub(crate) fn canonical_call_bytes(req: &CallRequest) -> Option<Vec<u8>> {
    canonicalize_request(req).encode().ok()
}

/// SHA-256 fingerprint of a call without transient replay/confirmation fields.
pub(crate) fn canonical_call_hash(req: &CallRequest) -> Option<[u8; 32]> {
    canonical_call_bytes(req).map(|bytes| rustic_crypto::sha256(&bytes))
}

/// Encodes and hashes `req`, refusing calls that exceed [`MAX_TICKET_CALL_BYTES`].
pub(crate) fn ticket_call_bundle(
    req: &CallRequest,
) -> Result<(CallRequest, Vec<u8>, [u8; 32]), ExecFailure> {
    let canonical = canonicalize_request(req);
    let encoded = canonical
        .encode()
        .ok()
        .filter(|bytes| bytes.len() <= MAX_TICKET_CALL_BYTES)
        .ok_or_else(|| {
            ExecFailure::with_detail(RBusError::TooLarge, "call_too_large_to_approve")
        })?;
    let digest = rustic_crypto::sha256(&encoded);
    Ok((canonical, encoded, digest))
}

pub(crate) fn map_approval_error(err: ApprovalError) -> RBusError {
    match err {
        ApprovalError::Expired => RBusError::Expired,
        ApprovalError::PreconditionFailed => RBusError::Conflict,
        ApprovalError::NotPending
        | ApprovalError::AlreadyFinal
        | ApprovalError::ShortCodeMismatch
        | ApprovalError::InvalidMissionId
        | ApprovalError::InvalidDecisionMode
        | ApprovalError::NotApproved
        | ApprovalError::AlreadyExecuted => RBusError::Invalid,
    }
}

pub(crate) fn encode_precondition(pre: Option<&ApprovalPrecondition>) -> Value {
    let Some(pre) = pre else {
        return Value::Null;
    };
    match pre {
        ApprovalPrecondition::FileGeneration {
            path,
            expected_generation,
        } => Value::Map(vec![
            (
                String::from("kind"),
                Value::Str(String::from(pre.kind_str())),
            ),
            (String::from("path"), Value::Str(path.clone())),
            (
                String::from("expected_generation"),
                Value::U64(*expected_generation),
            ),
            (String::from("summary"), Value::Str(pre.describe())),
        ]),
        ApprovalPrecondition::FileRename {
            source_path,
            source_generation,
            dest_path,
            dest_generation,
        } => Value::Map(vec![
            (
                String::from("kind"),
                Value::Str(String::from(pre.kind_str())),
            ),
            (String::from("source_path"), Value::Str(source_path.clone())),
            (
                String::from("source_generation"),
                Value::U64(*source_generation),
            ),
            (String::from("dest_path"), Value::Str(dest_path.clone())),
            (
                String::from("dest_generation"),
                Value::U64(*dest_generation),
            ),
            (String::from("summary"), Value::Str(pre.describe())),
        ]),
        ApprovalPrecondition::MissionReviewDigest {
            mission_id,
            review_digest,
            frozen_generation,
        } => Value::Map(vec![
            (
                String::from("kind"),
                Value::Str(String::from(pre.kind_str())),
            ),
            (String::from("mission_id"), Value::U64(*mission_id)),
            (
                String::from("review_digest"),
                Value::Str(review_digest.clone()),
            ),
            (
                String::from("frozen_generation"),
                frozen_generation.map_or(Value::Null, Value::U64),
            ),
            (String::from("summary"), Value::Str(pre.describe())),
        ]),
    }
}

fn concise_preview_text(raw: &str) -> String {
    if raw.len() <= MAX_APPROVAL_LIST_PREVIEW_LEN {
        return String::from(raw);
    }
    let mut end = MAX_APPROVAL_LIST_PREVIEW_LEN.saturating_sub(3);
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + 3);
    out.push_str(&raw[..end]);
    out.push_str("...");
    out
}

pub(crate) fn encode_exact_summary(rec: &ExactApprovalRecord, tick: u64) -> Value {
    encode_exact_summary_with_preview(rec, tick, rec.preview.clone())
}

pub(crate) fn encode_list_summary(rec: &ExactApprovalRecord, tick: u64) -> Value {
    encode_exact_summary_with_preview(rec, tick, concise_preview_text(&rec.preview))
}

fn encode_exact_summary_with_preview(
    rec: &ExactApprovalRecord,
    tick: u64,
    preview: String,
) -> Value {
    let eff = rec.effective_status(tick);
    Value::Map(vec![
        (String::from("id"), Value::U64(rec.id)),
        (String::from("pid"), Value::U64(rec.subject.pid)),
        (
            String::from("session_id"),
            rec.session_id.map_or(Value::Null, Value::U64),
        ),
        (String::from("service"), Value::Str(rec.service.clone())),
        (String::from("action"), Value::Str(rec.action.clone())),
        (String::from("resource"), Value::Str(rec.resource.clone())),
        (
            String::from("state"),
            Value::Str(String::from(eff.legacy_state_str())),
        ),
        (
            String::from("status"),
            Value::Str(String::from(eff.as_str())),
        ),
        (
            String::from("short_code"),
            Value::Str(rec.short_code.clone()),
        ),
        (
            String::from("request_digest"),
            Value::Str(rec.request_digest_hex.clone()),
        ),
        (String::from("preview"), Value::Str(preview)),
        (
            String::from("agent_reason"),
            rec.agent_reason
                .as_ref()
                .map_or(Value::Null, |r| Value::Str(r.clone())),
        ),
        (
            String::from("agent_reason_untrusted"),
            Value::Bool(rec.agent_reason.is_some()),
        ),
        (
            String::from("precondition"),
            encode_precondition(rec.precondition.as_ref()),
        ),
        (
            String::from("decision"),
            rec.decision_kind
                .map_or(Value::Null, |d| Value::Str(String::from(d.as_str()))),
        ),
        (
            String::from("mission_id"),
            eff.mission_id()
                .or_else(|| rec.decision_kind.and_then(|d| d.mission_id()))
                .or_else(|| rec.precondition.as_ref().and_then(|p| p.mission_id()))
                .map_or(Value::Null, Value::U64),
        ),
        (
            String::from("decision_comment"),
            rec.decision_comment
                .as_ref()
                .map_or(Value::Null, |c| Value::Str(c.clone())),
        ),
        (
            String::from("executed_audit_seq"),
            rec.executed_audit_seq.map_or(Value::Null, Value::U64),
        ),
        (String::from("created_tick"), Value::U64(rec.created_tick)),
        (String::from("expires_tick"), Value::U64(rec.expires_tick)),
        (
            String::from("decided_tick"),
            rec.decided_tick.map_or(Value::Null, Value::U64),
        ),
    ])
}

pub(crate) fn require_approval_id(req: &CallRequest) -> Result<u64, ExecFailure> {
    match req.arg("id") {
        Some(Value::U64(v)) if *v > 0 => Ok(*v),
        _ => Err(ExecFailure::simple(RBusError::Invalid, "missing_id")),
    }
}

pub(crate) fn optional_code_arg(req: &CallRequest) -> Result<Option<&str>, ExecFailure> {
    if let Some(c) = optional_str_arg(req, "code")? {
        return Ok(Some(c));
    }
    optional_str_arg(req, "short_code")
}

pub(crate) fn optional_execute_arg(req: &CallRequest) -> Result<bool, ExecFailure> {
    match req.arg("execute") {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_execute_flag",
        )),
    }
}
