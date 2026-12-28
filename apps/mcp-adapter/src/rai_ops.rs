// SPDX-License-Identifier: Apache-2.0
//! Opt-in `rai/v1` session summary, progressive action discovery (`action_discover` /
//! `action_schema`), live-grant re-verification, and descriptor-revision guards for
//! `apps/mcp-adapter`.
//!
//! Classic MCP clients that omit `_meta["io.rusticos/raiMode"]` never enter progressive
//! mode and receive 100% conventional `initialize`, `server/discover`, and `tools/list`.

use alloc::{format, string::String, vec, vec::Vec};

use rustic_agent_tools::{
    DiscoverQuery, RAI_ACTION_CATALOG, RaiActionDescriptor, RaiClientState, RaiSessionContext,
    RaiSessionSummary, SchemaExpandRequest, SelfGrantsSnapshot, ToolSpec,
    build_rai_session_summary, descriptor_revision, discover_actions, expand_action_schemas,
    find_descriptor_in_catalog, is_grant_live, is_tool_permitted, query_self_grants,
};
use rustic_rbus::{
    CallResponse, JSONRPC_INTERNAL_ERROR, JSONRPC_INVALID_PARAMS, JsonValue, McpId, RBusError,
    Value, encode_jsonrpc_error, encode_jsonrpc_result, serialize_json,
};

use crate::bridge::{BridgeToolExecutor, RBusBridge, SERVER_VERSION};

/// Negotiated RAI mode for the active MCP client session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RaiMode {
    /// Classic MCP compatibility mode (default when `_meta["io.rusticos/raiMode"]` is omitted).
    #[default]
    Classic,
    /// Opt-in compact `rai/v1` session summary in handshake metadata, keeping classic `tools/list`.
    Summary,
    /// Opt-in `rai/v1` compact summary plus progressive 5-tool bootstrap `tools/list`.
    Progressive,
}

impl RaiMode {
    /// Parses a normalized optional RAI mode string from `McpRequest`.
    pub fn from_opt(raw: Option<&str>) -> Self {
        match raw {
            Some("progressive") => Self::Progressive,
            Some("summary") => Self::Summary,
            _ => Self::Classic,
        }
    }

    /// Returns `true` when the client opted into `rai/v1` (`summary` or `progressive`).
    pub const fn is_rai(self) -> bool {
        !matches!(self, Self::Classic)
    }

    /// Returns `true` when the client opted into progressive `tools/list` bootstrap.
    pub const fn is_progressive(self) -> bool {
        matches!(self, Self::Progressive)
    }
}

/// Outcome of checking an optional `_rai_revision` argument on a canonical tool invocation.
pub(crate) enum RevisionCheck {
    Proceed(JsonValue),
    Rejected(String),
}

/// Returns `true` when `name` is one of the two opt-in progressive discovery meta-tools.
pub(crate) fn is_rai_meta_tool(name: &str) -> bool {
    matches!(name, "action_discover" | "action_schema")
}

/// Queries live `agent.grants` from the broker and ensures monotonic `now_tick` is reflected.
pub(crate) fn query_live_snapshot(
    rbus: &mut impl RBusBridge,
    now_tick: u64,
) -> Result<SelfGrantsSnapshot, RBusError> {
    let mut exec = BridgeToolExecutor(rbus);
    let mut snap = query_self_grants(&mut exec)?;
    if now_tick > snap.now_tick {
        snap.now_tick = now_tick;
    }
    Ok(snap)
}

/// Returns `true` when `snapshot` holds at least one live (unrevoked, unexpired) grant.
pub(crate) fn snapshot_has_live_grants(snapshot: &SelfGrantsSnapshot) -> bool {
    snapshot
        .grants
        .iter()
        .any(|g| is_grant_live(g, snapshot.now_tick))
}

/// Builds a compact `rai/v1` session summary for the active adapter client.
pub(crate) fn build_adapter_summary(
    snapshot: &SelfGrantsSnapshot,
    had_prior_grants: bool,
    rai_mode: RaiMode,
    active_mission_id: Option<u64>,
) -> RaiSessionSummary {
    let mut ctx = RaiSessionContext::new(SERVER_VERSION);
    ctx.active_mission_id = active_mission_id;
    ctx.had_prior_grants = had_prior_grants;
    ctx.progressive_mode = rai_mode.is_progressive();
    build_rai_session_summary(snapshot, &ctx)
}

/// Queries live broker grants and builds `_meta["io.rusticos/rai"]` for opt-in `rai/v1`
/// handshake responses (`initialize`, `server/discover`, or approved pairing).
///
/// Returns `None` immediately in [`RaiMode::Classic`] without issuing extra broker calls.
pub(crate) fn build_handshake_rai_meta(
    rbus: &mut impl RBusBridge,
    now_tick: u64,
    had_prior_grants: &mut bool,
    rai_mode: RaiMode,
) -> Option<JsonValue> {
    if !rai_mode.is_rai() {
        return None;
    }
    let snap = query_live_snapshot(rbus, now_tick).unwrap_or_else(|_| empty_snapshot(now_tick));
    if snapshot_has_live_grants(&snap) {
        *had_prior_grants = true;
    }
    Some(build_adapter_summary(&snap, *had_prior_grants, rai_mode, None).to_json())
}

/// Handles opt-in `action_discover` and `action_schema` invocations strictly against live
/// broker grants. Unpaired or expired clients are denied cleanly with a bounded recovery hint
/// and refreshed `rai_session` so hidden capabilities can never be probed.
#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_rai_meta_tool(
    id: &McpId,
    name: &str,
    arguments: &JsonValue,
    rbus: &mut impl RBusBridge,
    now_tick: u64,
    had_prior_grants: &mut bool,
    rai_mode: RaiMode,
    catalog_override: Option<&[RaiActionDescriptor]>,
) -> String {
    let snap = match query_live_snapshot(rbus, now_tick) {
        Ok(s) => s,
        Err(RBusError::Denied | RBusError::Revoked | RBusError::Expired) => {
            empty_snapshot(now_tick)
        }
        Err(err) => {
            return encode_jsonrpc_error(
                id,
                JSONRPC_INTERNAL_ERROR,
                &format!("failed to query live grants: {err}"),
            );
        }
    };

    let has_live = snapshot_has_live_grants(&snap);
    if has_live {
        *had_prior_grants = true;
    }
    if !has_live {
        let summary = build_adapter_summary(&snap, *had_prior_grants, rai_mode, None);
        let tag = if summary.state == RaiClientState::Expired {
            "expired"
        } else {
            "unpaired"
        };
        let body = JsonValue::Object(vec![
            jbool("ok", false),
            jstr("error", tag),
            jstr(
                "message",
                "progressive action discovery requires an active paired session with live grants",
            ),
            jstr(
                "recovery_hint",
                "Call session_info or permission_request (or complete pairing) before calling action_discover or action_schema.",
            ),
            (String::from("rai_session"), summary.to_json()),
        ]);
        return encode_mcp_text_result(id, body, true);
    }

    match name {
        "action_discover" => {
            let query = match DiscoverQuery::from_json(arguments) {
                Ok(q) => q,
                Err(err) => return encode_mcp_text_result(id, err.to_json(), true),
            };
            match discover_actions(&query, &snap.grants, snap.now_tick, catalog_override) {
                Ok(resp) => encode_mcp_text_result(
                    id,
                    JsonValue::Object(vec![
                        jbool("ok", true),
                        (String::from("payload"), resp.to_json()),
                    ]),
                    false,
                ),
                Err(err) => encode_mcp_text_result(id, err.to_json(), true),
            }
        }
        "action_schema" => {
            let req = match SchemaExpandRequest::from_json(arguments) {
                Ok(r) => r,
                Err(err) => return encode_mcp_text_result(id, err.to_json(), true),
            };
            let resp = expand_action_schemas(&req, &snap.grants, snap.now_tick, catalog_override);
            encode_mcp_text_result(
                id,
                JsonValue::Object(vec![
                    jbool("ok", true),
                    (String::from("payload"), resp.to_json()),
                ]),
                false,
            )
        }
        _ => encode_jsonrpc_error(id, JSONRPC_INVALID_PARAMS, "unknown RAI meta tool"),
    }
}

/// Validates optional `_rai_revision` pinned by the caller on a canonical `tools/call` and
/// strips the meta-key before forwarding arguments to `execute_tool`.
///
/// If the target handler was removed or its `descriptor_revision` changed, rejects the call
/// cleanly with a bounded recovery hint without invoking any tool.
pub(crate) fn verify_rai_revision_and_strip(
    id: &McpId,
    tool_name: &str,
    arguments: &JsonValue,
    catalog_override: Option<&[RaiActionDescriptor]>,
) -> RevisionCheck {
    let Some(entries) = arguments.as_object() else {
        return RevisionCheck::Proceed(arguments.clone());
    };
    let supplied = match arguments.get("_rai_revision") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::Str(rev)) => Some(rev.trim()),
        Some(_) => {
            return RevisionCheck::Rejected(encode_jsonrpc_error(
                id,
                JSONRPC_INVALID_PARAMS,
                "_rai_revision must be a string",
            ));
        }
    };

    if let Some(expected_rev) = supplied {
        let catalog = catalog_override.unwrap_or(RAI_ACTION_CATALOG);
        let Some(desc) = find_descriptor_in_catalog(catalog, tool_name) else {
            let body = JsonValue::Object(vec![
                jbool("ok", false),
                jstr("error", "handler_unavailable"),
                jstr("tool", tool_name),
                jstr(
                    "message",
                    "requested tool handler is no longer registered in the active action catalog",
                ),
                jstr(
                    "recovery_hint",
                    "Call action_discover to inspect currently available authorized actions; do not retry the removed revision.",
                ),
            ]);
            return RevisionCheck::Rejected(encode_mcp_text_result(id, body, true));
        };
        let current_rev = descriptor_revision(desc);
        if expected_rev != current_rev {
            let body = JsonValue::Object(vec![
                jbool("ok", false),
                jstr("error", "stale_descriptor"),
                jstr("tool", tool_name),
                jstr("expected_revision", expected_rev),
                jstr("current_revision", &current_rev),
                jstr(
                    "message",
                    "descriptor revision is obsolete; tool call rejected without execution",
                ),
                jstr(
                    "recovery_hint",
                    "Re-run action_discover and action_schema to obtain the updated schema and descriptor_revision before retrying.",
                ),
            ]);
            return RevisionCheck::Rejected(encode_mcp_text_result(id, body, true));
        }
    }

    let cleaned = entries
        .iter()
        .filter(|(k, _)| k != "_rai_revision")
        .cloned()
        .collect();
    RevisionCheck::Proceed(JsonValue::Object(cleaned))
}

/// Re-verifies live `agent.grants` at `now_tick` for opt-in `rai/v1` sessions before invoking
/// a canonical tool so expired or unauthorized grants are rejected immediately with a refreshed
/// `rai_session` and updated `session_revision`.
///
/// Classic MCP clients (`RaiMode::Classic`) and empty-grant revocation cases always pass through
/// to `rbus-broker` so the broker remains the single authoritative source of `Revoked`/`Denied`
/// status codes and audit entries.
pub(crate) fn precheck_live_grants_for_call(
    id: &McpId,
    spec: &ToolSpec,
    rbus: &mut impl RBusBridge,
    now_tick: u64,
    had_prior_grants: &mut bool,
    rai_mode: RaiMode,
) -> Option<String> {
    if !rai_mode.is_rai()
        || matches!(
            spec.name,
            "session_info" | "permission_request" | "permission_wait"
        )
    {
        return None;
    }

    match query_live_snapshot(rbus, now_tick) {
        Ok(snap) => {
            if snapshot_has_live_grants(&snap) {
                *had_prior_grants = true;
            }
            if !snap.grants.is_empty() && !is_tool_permitted(spec, &snap.grants, snap.now_tick) {
                let summary = build_adapter_summary(&snap, *had_prior_grants, rai_mode, None);
                let err = if summary.state == RaiClientState::Expired {
                    RBusError::Expired
                } else {
                    RBusError::Denied
                };
                return Some(encode_rai_auth_rejection(id, err, spec.name, &summary));
            }
            None
        }
        Err(err @ (RBusError::Expired | RBusError::Revoked | RBusError::Denied)) => {
            let snap = empty_snapshot(now_tick);
            let summary = build_adapter_summary(&snap, *had_prior_grants, rai_mode, None);
            Some(encode_rai_auth_rejection(id, err, spec.name, &summary))
        }
        Err(_) => None,
    }
}

/// Attaches or refreshes live `rai_session` metadata on `session_info` responses and on
/// authority-denied/expired canonical tool responses.
pub(crate) fn enrich_tool_response(
    tool_name: &str,
    resp: &mut CallResponse,
    rbus: &mut impl RBusBridge,
    now_tick: u64,
    had_prior_grants: &mut bool,
    rai_mode: RaiMode,
) {
    let should_refresh = (tool_name == "session_info" && resp.status.is_ok())
        || (matches!(
            resp.status,
            Err(RBusError::Expired | RBusError::Revoked | RBusError::Denied)
        ) && (rai_mode.is_rai() || *had_prior_grants));
    if !should_refresh {
        return;
    }

    let snap = query_live_snapshot(rbus, now_tick).unwrap_or_else(|_| empty_snapshot(now_tick));
    if snapshot_has_live_grants(&snap) {
        *had_prior_grants = true;
    }
    let active_mission_id = resp
        .payload
        .get("active_mission_id")
        .and_then(Value::as_u64);
    let summary_val = build_adapter_summary(&snap, *had_prior_grants, rai_mode, active_mission_id)
        .to_rbus_value();

    match &mut resp.payload {
        Value::Map(entries) => {
            entries.retain(|(k, _)| k != "rai_session");
            entries.push((String::from("rai_session"), summary_val));
        }
        Value::Null => {
            resp.payload = Value::Map(vec![(String::from("rai_session"), summary_val)]);
        }
        _ => {}
    }
}

fn encode_rai_auth_rejection(
    id: &McpId,
    err: RBusError,
    tool_name: &str,
    summary: &RaiSessionSummary,
) -> String {
    let hint = if err == RBusError::Expired || summary.state == RaiClientState::Expired {
        "Grant expired; cached session summaries do not grant authority. Re-pair or call permission_request to obtain fresh grants."
    } else {
        "Tool is not permitted by live grants; call session_info or permission_request."
    };
    let body = JsonValue::Object(vec![
        jbool("ok", false),
        jstr("error", err.as_str()),
        (String::from("code"), JsonValue::Int(i64::from(err.code()))),
        jstr("message", &format!("{err}")),
        jstr("tool", tool_name),
        jstr("recovery_hint", hint),
        (String::from("rai_session"), summary.to_json()),
    ]);
    encode_mcp_text_result(id, body, true)
}

fn encode_mcp_text_result(id: &McpId, body: JsonValue, is_error: bool) -> String {
    let content_item = JsonValue::Object(vec![
        jstr("type", "text"),
        jstr("text", &serialize_json(&body)),
    ]);
    let result = JsonValue::Object(vec![
        (
            String::from("content"),
            JsonValue::Array(vec![content_item]),
        ),
        jbool("isError", is_error),
    ]);
    encode_jsonrpc_result(id, result)
}

fn empty_snapshot(now_tick: u64) -> SelfGrantsSnapshot {
    SelfGrantsSnapshot {
        grants: Vec::new(),
        now_tick,
        has_session: false,
        session_id: None,
        compositor_available: false,
    }
}

fn jstr(k: &str, v: &str) -> (String, JsonValue) {
    (String::from(k), JsonValue::Str(String::from(v)))
}

fn jbool(k: &str, v: bool) -> (String, JsonValue) {
    (String::from(k), JsonValue::Bool(v))
}
