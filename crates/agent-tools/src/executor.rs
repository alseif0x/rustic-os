// SPDX-License-Identifier: Apache-2.0
//! Deterministic execution and translation layer from the 20 canonical tools to typed `RBus` calls.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use rustic_rbus::{
    ActionMask, AutonomyMode, CallRequest, CallResponse, ConfirmationPolicy, GrantId, GrantRecord,
    JsonValue, RBusError, ResourceScope, SubjectId, Value, json_to_value, normalize_workspace_path,
};

use crate::catalog::{MAX_WAIT_SECONDS, find_tool};

/// Maximum directory recursion depth for `fs_search`.
pub const MAX_SEARCH_DEPTH: usize = 8;
/// Maximum number of files read during one `fs_search` invocation.
pub const MAX_SEARCH_FILES: usize = 128;
/// Maximum cumulative file bytes inspected during one `fs_search` invocation (1 MiB).
pub const MAX_SEARCH_TOTAL_BYTES: usize = 1_048_576;
/// Default `max_results` limit for `fs_search`.
pub const DEFAULT_SEARCH_MAX_RESULTS: usize = 50;
/// Hard cap on `max_results` returned by `fs_search`.
pub const MAX_SEARCH_RESULTS_CAP: usize = 200;
const MAX_MATCH_LINE_BYTES: usize = 240;

/// Minimal `RBus` call transport consumed by [`execute_tool`] and [`query_self_grants`].
pub trait ToolExecutor {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError>;
}

/// Errors raised while validating or dispatching a canonical tool invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToolExecError {
    /// Tool name is not one of the 20 canonical tools in [`crate::CANONICAL_TOOLS`].
    UnknownTool(String),
    /// Arguments failed structural or type validation before/during translation.
    InvalidParams(String),
    /// Underlying `RBus` IPC/wire transport error (broker never returned a [`CallResponse`]).
    Transport(RBusError),
}

impl fmt::Display for ToolExecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownTool(name) => write!(f, "unknown tool: {name}"),
            Self::InvalidParams(msg) => write!(f, "invalid params: {msg}"),
            Self::Transport(err) => write!(f, "rbus transport error: {err}"),
        }
    }
}

impl core::error::Error for ToolExecError {}

/// Decoded snapshot returned by `agent.grants` for live tool filtering and pairing checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelfGrantsSnapshot {
    pub grants: Vec<GrantRecord>,
    pub now_tick: u64,
    pub has_session: bool,
    pub session_id: Option<u64>,
    pub compositor_available: bool,
}

/// Queries the broker's `agent.grants` action for the caller's own live grants.
pub fn query_self_grants(
    executor: &mut impl ToolExecutor,
) -> Result<SelfGrantsSnapshot, RBusError> {
    let req = simple_call("agent", "grants", "service:agent", Vec::new());
    let resp = executor.call(&req)?;
    resp.status?;
    decode_self_grants_payload(&resp.payload).ok_or(RBusError::Io)
}

/// Decodes an `agent.grants` (or `agent.session_info` with embedded `grants`) payload into
/// a [`SelfGrantsSnapshot`].
pub fn decode_self_grants_payload(payload: &Value) -> Option<SelfGrantsSnapshot> {
    let now_tick = payload.get("now_tick").and_then(Value::as_u64).unwrap_or(0);
    let subject_pid = payload
        .get("subject_pid")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let boot_gen = payload.get("boot_gen").and_then(Value::as_u64).unwrap_or(1);
    let session_id = payload.get("session_id").and_then(Value::as_u64);
    let has_session = payload
        .get("has_session")
        .and_then(Value::as_bool)
        .unwrap_or(session_id.is_some());
    let compositor_available = payload
        .get("compositor_available")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let mut grants = Vec::new();
    if let Some(Value::List(items)) = payload.get("grants") {
        for item in items {
            if let Some(rec) = decode_grant_item(item, boot_gen, subject_pid) {
                grants.push(rec);
            }
        }
    }

    Some(SelfGrantsSnapshot {
        grants,
        now_tick,
        has_session,
        session_id,
        compositor_available,
    })
}

fn decode_grant_item(item: &Value, default_boot_gen: u64, default_pid: u64) -> Option<GrantRecord> {
    let id = item.get("id").and_then(Value::as_u64)?;
    let pid = item
        .get("pid")
        .and_then(Value::as_u64)
        .unwrap_or(default_pid);
    let boot_gen = item
        .get("boot_gen")
        .and_then(Value::as_u64)
        .unwrap_or(default_boot_gen);
    let scope_raw = item.get("scope").and_then(Value::as_str)?;
    let scope = parse_scope_label(scope_raw)?;
    let bits = item
        .get("actions")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())?;
    let actions = ActionMask::from_bits(bits)?;
    let autonomy = match item.get("autonomy").and_then(Value::as_str) {
        Some("manual") => AutonomyMode::Manual,
        _ => AutonomyMode::Delegated,
    };
    let confirmation = match item.get("confirmation").and_then(Value::as_str) {
        Some("required") => ConfirmationPolicy::Required,
        _ => ConfirmationPolicy::None,
    };
    let issued_tick = item.get("issued_tick").and_then(Value::as_u64).unwrap_or(0);
    let expires_tick = item.get("expires_tick").and_then(Value::as_u64);
    let generation = item.get("generation").and_then(Value::as_u64).unwrap_or(1);
    let revoked = item
        .get("revoked")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let revoked_tick = item.get("revoked_tick").and_then(Value::as_u64);
    let snapshot_name = item
        .get("snapshot_name")
        .and_then(Value::as_str)
        .map(String::from);

    Some(GrantRecord {
        id: GrantId(id),
        subject: SubjectId::new(boot_gen, pid),
        scope,
        actions,
        autonomy,
        confirmation,
        issued_tick,
        expires_tick,
        generation,
        revoked,
        revoked_tick,
        snapshot_name,
    })
}

fn parse_scope_label(raw: &str) -> Option<ResourceScope> {
    if raw == "*" || raw == "global" {
        return Some(ResourceScope::Global);
    }
    if let Some(svc) = raw.strip_prefix("service:") {
        return ResourceScope::service(svc).ok();
    }
    if let Some(pid_str) = raw.strip_prefix("pid:") {
        return pid_str.parse::<u64>().ok().map(ResourceScope::Process);
    }
    if raw.starts_with('/') {
        return ResourceScope::workspace(raw).ok();
    }
    None
}

/// Extracts and validates the requested wait duration (in seconds, clamped `<= 45`)
/// for `permission_wait`, `mission_wait`, and `run_wait`.
pub fn requested_wait_seconds(name: &str, arguments: &JsonValue) -> Result<u64, ToolExecError> {
    if !crate::catalog::is_wait_tool(name) {
        return Ok(0);
    }
    let obj = require_object(arguments)?;
    let raw = obj
        .iter()
        .rev()
        .find(|(k, _)| k == "max_wait_s" || k == "wait_s")
        .map(|(_, v)| v);
    match raw {
        None | Some(JsonValue::Null) => Ok(MAX_WAIT_SECONDS),
        Some(val) => {
            let secs = val.as_u64().ok_or_else(|| {
                ToolExecError::InvalidParams(String::from(
                    "max_wait_s must be a non-negative integer",
                ))
            })?;
            Ok(secs.min(MAX_WAIT_SECONDS))
        }
    }
}

/// Returns `true` when a non-blocking broker wait response indicates completion.
pub fn is_wait_resolved(tool_name: &str, resp: &CallResponse) -> bool {
    if resp.status.is_err() {
        return true;
    }
    match tool_name {
        "permission_wait" | "mission_wait" => {
            resp.payload.get("resolved").and_then(Value::as_bool) == Some(true)
        }
        "run_wait" => resp.payload.get("done").and_then(Value::as_bool) == Some(true),
        _ => true,
    }
}

/// Extracts the broker's recommended poll interval in milliseconds (clamped `50..=1000`, default `250`).
pub fn recommended_wait_poll_ms(resp: &CallResponse) -> u64 {
    resp.payload
        .get("recommended_poll_ms")
        .and_then(Value::as_u64)
        .filter(|&ms| ms > 0)
        .unwrap_or(250)
        .clamp(50, 1000)
}

/// Translates and executes one of the 20 canonical tools through `executor`.
pub fn execute_tool(
    executor: &mut impl ToolExecutor,
    name: &str,
    arguments: &JsonValue,
) -> Result<CallResponse, ToolExecError> {
    if find_tool(name).is_none() {
        return Err(ToolExecError::UnknownTool(String::from(name)));
    }
    let _ = require_object(arguments)?;

    match name {
        "session_info" => exec_session_info(executor, arguments),
        "mission_open" => exec_mission_open(executor, arguments),
        "mission_status" => exec_mission_target(executor, "status", arguments),
        "mission_diff" => exec_mission_target(executor, "diff", arguments),
        "mission_submit" => exec_mission_submit(executor, arguments),
        "mission_wait" => exec_mission_target(executor, "wait", arguments),
        "mission_refresh" => exec_mission_target(executor, "refresh", arguments),
        "mission_abandon" => exec_mission_target(executor, "abandon", arguments),
        "fs_list" => exec_fs_list(executor, arguments),
        "fs_read" => exec_fs_read(executor, arguments),
        "fs_search" => exec_fs_search(executor, arguments),
        "fs_write" => exec_fs_write(executor, arguments),
        "fs_edit" => exec_fs_edit(executor, arguments),
        "fs_move" => exec_fs_move(executor, arguments),
        "fs_delete" => exec_fs_delete(executor, arguments),
        "run_start" => exec_run_start(executor, arguments),
        "run_wait" => exec_run_wait(executor, arguments),
        "run_cancel" => exec_run_cancel(executor, arguments),
        "permission_request" => exec_permission_request(executor, arguments),
        "permission_wait" => exec_permission_wait(executor, arguments),
        _ => Err(ToolExecError::UnknownTool(String::from(name))),
    }
}

fn simple_call(
    service: &str,
    action: &str,
    resource: &str,
    args: Vec<(String, Value)>,
) -> CallRequest {
    CallRequest {
        service: String::from(service),
        action: String::from(action),
        resource: String::from(resource),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

fn require_object(val: &JsonValue) -> Result<&[(String, JsonValue)], ToolExecError> {
    val.as_object().ok_or_else(|| {
        ToolExecError::InvalidParams(String::from("arguments must be a JSON object"))
    })
}

fn require_str<'a>(arguments: &'a JsonValue, key: &str) -> Result<&'a str, ToolExecError> {
    match arguments.get(key) {
        Some(JsonValue::Str(s)) if !s.is_empty() => Ok(s.as_str()),
        _ => Err(ToolExecError::InvalidParams(format!(
            "missing or empty string argument '{key}'"
        ))),
    }
}

fn require_str_allow_empty<'a>(
    arguments: &'a JsonValue,
    key: &str,
) -> Result<&'a str, ToolExecError> {
    match arguments.get(key) {
        Some(JsonValue::Str(s)) => Ok(s.as_str()),
        _ => Err(ToolExecError::InvalidParams(format!(
            "missing string argument '{key}'"
        ))),
    }
}

fn optional_str<'a>(arguments: &'a JsonValue, key: &str) -> Result<Option<&'a str>, ToolExecError> {
    match arguments.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Str(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(ToolExecError::InvalidParams(format!(
            "argument '{key}' must be a string"
        ))),
    }
}

fn require_u64(arguments: &JsonValue, key: &str) -> Result<u64, ToolExecError> {
    match arguments.get(key).and_then(JsonValue::as_u64) {
        Some(v) if v > 0 => Ok(v),
        _ => Err(ToolExecError::InvalidParams(format!(
            "missing or invalid positive integer argument '{key}'"
        ))),
    }
}

fn optional_u64(arguments: &JsonValue, key: &str) -> Result<Option<u64>, ToolExecError> {
    match arguments.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(val) => val.as_u64().map(Some).ok_or_else(|| {
            ToolExecError::InvalidParams(format!("argument '{key}' must be a non-negative integer"))
        }),
    }
}

fn optional_bool(arguments: &JsonValue, key: &str) -> Result<Option<bool>, ToolExecError> {
    match arguments.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(ToolExecError::InvalidParams(format!(
            "argument '{key}' must be a boolean"
        ))),
    }
}

fn push_optional_mission_id(
    arguments: &JsonValue,
    args: &mut Vec<(String, Value)>,
) -> Result<Option<u64>, ToolExecError> {
    let mid = optional_u64(arguments, "mission_id")?;
    if let Some(id) = mid {
        if id == 0 {
            return Err(ToolExecError::InvalidParams(String::from(
                "mission_id must be positive",
            )));
        }
        args.push((String::from("mission_id"), Value::U64(id)));
    }
    Ok(mid)
}

fn push_optional_reason(
    arguments: &JsonValue,
    args: &mut Vec<(String, Value)>,
) -> Result<(), ToolExecError> {
    if let Some(reason) = optional_str(arguments, "reason")?
        && !reason.is_empty()
    {
        args.push((String::from("reason"), Value::Str(String::from(reason))));
    }
    Ok(())
}

fn exec_session_info(
    executor: &mut impl ToolExecutor,
    arguments: &JsonValue,
) -> Result<CallResponse, ToolExecError> {
    let requested_sid = optional_u64(arguments, "session_id")?;
    if let Some(sid) = requested_sid {
        let req = simple_call(
            "agent",
            "session_info",
            "service:agent",
            vec![(String::from("session_id"), Value::U64(sid))],
        );
        return executor.call(&req).map_err(ToolExecError::Transport);
    }

    // Check `agent.grants` first so headless/pre-session callers (e.g. `mode=rbus` where
    // admin granted workspace access without opening a formal `AgentSession`) can inspect
    // their own grants without recording a spurious `Denied` audit entry on `agent.session_info`.
    let grants_req = simple_call("agent", "grants", "service:agent", Vec::new());
    let grants_resp = executor
        .call(&grants_req)
        .map_err(ToolExecError::Transport)?;
    let live_snapshot = if grants_resp.status.is_ok() {
        decode_self_grants_payload(&grants_resp.payload)
    } else {
        None
    };

    if grants_resp.status.is_ok() {
        let has_session = grants_resp
            .payload
            .get("has_session")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !has_session {
            let mut resp = grants_resp;
            if let Some(snapshot) = live_snapshot.as_ref() {
                attach_rai_session_summary(&mut resp.payload, snapshot, None);
            }
            return Ok(resp);
        }
    }

    let req = simple_call("agent", "session_info", "service:agent", Vec::new());
    let mut session_resp = executor.call(&req).map_err(ToolExecError::Transport)?;
    if session_resp.status.is_ok()
        && let Some(snapshot) = live_snapshot.as_ref()
    {
        let active_mission_id = session_resp
            .payload
            .get("active_mission_id")
            .and_then(Value::as_u64);
        attach_rai_session_summary(&mut session_resp.payload, snapshot, active_mission_id);
    }
    Ok(session_resp)
}

fn attach_rai_session_summary(
    payload: &mut Value,
    snapshot: &SelfGrantsSnapshot,
    active_mission_id: Option<u64>,
) {
    let mut ctx = crate::rai_session::RaiSessionContext::new(env!("CARGO_PKG_VERSION"));
    ctx.active_mission_id = active_mission_id;
    let summary = crate::rai_session::build_rai_session_summary(snapshot, &ctx);
    if let Value::Map(entries) = payload {
        entries.push((String::from("rai_session"), summary.to_rbus_value()));
    }
}

fn exec_mission_open(
    executor: &mut impl ToolExecutor,
    arguments: &JsonValue,
) -> Result<CallResponse, ToolExecError> {
    let mut args = Vec::new();
    let scope = optional_str(arguments, "scope")?.unwrap_or("/work");
    args.push((String::from("scope"), Value::Str(String::from(scope))));
    if let Some(name) = optional_str(arguments, "name")?
        && !name.is_empty()
    {
        args.push((String::from("name"), Value::Str(String::from(name))));
    }
    if let Some(max_steps) = optional_u64(arguments, "max_steps")? {
        args.push((String::from("max_steps"), Value::U64(max_steps)));
    }
    if let Some(ttl_ticks) = optional_u64(arguments, "ttl_ticks")? {
        args.push((String::from("ttl_ticks"), Value::U64(ttl_ticks)));
    }
    if let Some(comment) = optional_str(arguments, "comment")?
        && !comment.is_empty()
    {
        args.push((String::from("comment"), Value::Str(String::from(comment))));
    }
    let req = simple_call("mission", "open", scope, args);
    executor.call(&req).map_err(ToolExecError::Transport)
}

fn collect_mission_target_args(
    arguments: &JsonValue,
) -> Result<Vec<(String, Value)>, ToolExecError> {
    let mut args = Vec::new();
    if let Some(id) = optional_u64(arguments, "mission_id")? {
        if id == 0 {
            return Err(ToolExecError::InvalidParams(String::from(
                "mission_id must be positive",
            )));
        }
        args.push((String::from("mission_id"), Value::U64(id)));
    }
    if let Some(name) = optional_str(arguments, "name")?
        && !name.is_empty()
    {
        args.push((String::from("name"), Value::Str(String::from(name))));
    }
    Ok(args)
}

fn exec_mission_target(
    executor: &mut impl ToolExecutor,
    action: &str,
    arguments: &JsonValue,
) -> Result<CallResponse, ToolExecError> {
    let args = collect_mission_target_args(arguments)?;
    let req = simple_call("mission", action, "service:mission", args);
    executor.call(&req).map_err(ToolExecError::Transport)
}

fn exec_mission_submit(
    executor: &mut impl ToolExecutor,
    arguments: &JsonValue,
) -> Result<CallResponse, ToolExecError> {
    let mut args = collect_mission_target_args(arguments)?;
    if let Some(comment) = optional_str(arguments, "comment")?
        && !comment.is_empty()
    {
        args.push((String::from("comment"), Value::Str(String::from(comment))));
    }
    let req = simple_call("mission", "submit", "service:mission", args);
    executor.call(&req).map_err(ToolExecError::Transport)
}

fn exec_fs_list(
    executor: &mut impl ToolExecutor,
    arguments: &JsonValue,
) -> Result<CallResponse, ToolExecError> {
    let path = require_str(arguments, "path")?;
    let mut args = vec![(String::from("path"), Value::Str(String::from(path)))];
    push_optional_mission_id(arguments, &mut args)?;
    let req = simple_call("vfs", "list", path, args);
    executor.call(&req).map_err(ToolExecError::Transport)
}

fn exec_fs_read(
    executor: &mut impl ToolExecutor,
    arguments: &JsonValue,
) -> Result<CallResponse, ToolExecError> {
    let path = require_str(arguments, "path")?;
    let mut args = vec![(String::from("path"), Value::Str(String::from(path)))];
    push_optional_mission_id(arguments, &mut args)?;
    let req = simple_call("vfs", "read", path, args);
    executor.call(&req).map_err(ToolExecError::Transport)
}

fn exec_fs_write(
    executor: &mut impl ToolExecutor,
    arguments: &JsonValue,
) -> Result<CallResponse, ToolExecError> {
    let path = require_str(arguments, "path")?;
    let content = require_str_allow_empty(arguments, "content")?;
    let expected_version = optional_u64(arguments, "expected_version")?;
    let idempotency_key = optional_u64(arguments, "idempotency_key")?;
    let append = optional_bool(arguments, "append")?;

    let mut args = vec![
        (String::from("path"), Value::Str(String::from(path))),
        (String::from("content"), Value::Str(String::from(content))),
    ];
    if let Some(app) = append {
        args.push((String::from("append"), Value::Bool(app)));
    }
    push_optional_mission_id(arguments, &mut args)?;
    push_optional_reason(arguments, &mut args)?;

    let req = CallRequest {
        service: String::from("vfs"),
        action: String::from("write"),
        resource: String::from(path),
        args,
        expected_version,
        idempotency_key,
        confirmed: false,
    };
    executor.call(&req).map_err(ToolExecError::Transport)
}

fn exec_fs_edit(
    executor: &mut impl ToolExecutor,
    arguments: &JsonValue,
) -> Result<CallResponse, ToolExecError> {
    let path = require_str(arguments, "path")?;
    let old_text = require_str(arguments, "old_text")?;
    let new_text = require_str_allow_empty(arguments, "new_text")?;
    let caller_expected = optional_u64(arguments, "expected_version")?;
    let idempotency_key = optional_u64(arguments, "idempotency_key")?;

    let mut read_args = vec![(String::from("path"), Value::Str(String::from(path)))];
    let mission_id = push_optional_mission_id(arguments, &mut read_args)?;
    let read_req = simple_call("vfs", "read", path, read_args);
    let read_resp = executor.call(&read_req).map_err(ToolExecError::Transport)?;
    if read_resp.status.is_err() {
        return Ok(read_resp);
    }

    let read_version = read_resp
        .payload
        .get("version")
        .and_then(Value::as_u64)
        .or(read_resp.new_version)
        .ok_or_else(|| {
            ToolExecError::InvalidParams(String::from("vfs.read response missing version"))
        })?;

    if let Some(expected) = caller_expected
        && expected != read_version
    {
        return Ok(CallResponse {
            status: Err(RBusError::Conflict),
            new_version: Some(read_version),
            payload: Value::Map(vec![
                (
                    String::from("error"),
                    Value::Str(String::from("expected_version_mismatch")),
                ),
                (String::from("path"), Value::Str(String::from(path))),
                (String::from("expected_version"), Value::U64(expected)),
                (String::from("current_version"), Value::U64(read_version)),
            ]),
            audit_seq: read_resp.audit_seq,
        });
    }

    let content = match read_resp.payload.get("content") {
        Some(Value::Str(text)) => text.as_str(),
        _ => {
            return Ok(CallResponse {
                status: Err(RBusError::Invalid),
                new_version: Some(read_version),
                payload: Value::Map(vec![
                    (
                        String::from("error"),
                        Value::Str(String::from("file_not_utf8")),
                    ),
                    (String::from("path"), Value::Str(String::from(path))),
                ]),
                audit_seq: read_resp.audit_seq,
            });
        }
    };

    let Some(first_idx) = content.find(old_text) else {
        return Ok(CallResponse {
            status: Err(RBusError::NotFound),
            new_version: Some(read_version),
            payload: Value::Map(vec![
                (
                    String::from("error"),
                    Value::Str(String::from("old_text_not_found")),
                ),
                (String::from("path"), Value::Str(String::from(path))),
                (String::from("version"), Value::U64(read_version)),
            ]),
            audit_seq: read_resp.audit_seq,
        });
    };

    // Check for any second occurrence (including overlapping matches) so edits are unambiguous.
    let next_start = next_char_boundary(content, first_idx);
    if next_start <= content.len() && content[next_start..].contains(old_text) {
        let mut matches = 1u64;
        let mut cursor = next_start;
        while cursor <= content.len() {
            if let Some(rel) = content[cursor..].find(old_text) {
                matches = matches.saturating_add(1);
                cursor = next_char_boundary(content, cursor + rel);
            } else {
                break;
            }
        }
        return Ok(CallResponse {
            status: Err(RBusError::Conflict),
            new_version: Some(read_version),
            payload: Value::Map(vec![
                (
                    String::from("error"),
                    Value::Str(String::from("old_text_ambiguous")),
                ),
                (String::from("path"), Value::Str(String::from(path))),
                (String::from("matches"), Value::U64(matches)),
                (String::from("version"), Value::U64(read_version)),
            ]),
            audit_seq: read_resp.audit_seq,
        });
    }

    let mut updated = String::with_capacity(content.len() - old_text.len() + new_text.len());
    updated.push_str(&content[..first_idx]);
    updated.push_str(new_text);
    updated.push_str(&content[first_idx + old_text.len()..]);

    let mut write_args = vec![
        (String::from("path"), Value::Str(String::from(path))),
        (String::from("content"), Value::Str(updated)),
    ];
    if let Some(mid) = mission_id {
        write_args.push((String::from("mission_id"), Value::U64(mid)));
    }
    push_optional_reason(arguments, &mut write_args)?;

    let write_req = CallRequest {
        service: String::from("vfs"),
        action: String::from("write"),
        resource: String::from(path),
        args: write_args,
        expected_version: Some(read_version),
        idempotency_key,
        confirmed: false,
    };
    executor.call(&write_req).map_err(ToolExecError::Transport)
}

fn next_char_boundary(s: &str, idx: usize) -> usize {
    if idx >= s.len() {
        return s.len() + 1;
    }
    let ch = s[idx..].chars().next().map_or(1, char::len_utf8);
    idx + ch
}

fn exec_fs_search(
    executor: &mut impl ToolExecutor,
    arguments: &JsonValue,
) -> Result<CallResponse, ToolExecError> {
    let raw_path = require_str(arguments, "path")?;
    let query = require_str(arguments, "query")?;
    let mission_id = optional_u64(arguments, "mission_id")?;
    if mission_id == Some(0) {
        return Err(ToolExecError::InvalidParams(String::from(
            "mission_id must be positive",
        )));
    }
    let max_results = match optional_u64(arguments, "max_results")? {
        None => DEFAULT_SEARCH_MAX_RESULTS,
        Some(0) => {
            return Err(ToolExecError::InvalidParams(String::from(
                "max_results must be positive",
            )));
        }
        Some(n) => usize::try_from(n)
            .unwrap_or(MAX_SEARCH_RESULTS_CAP)
            .min(MAX_SEARCH_RESULTS_CAP),
    };

    // Call broker on `raw_path` first so broker authority & audit enforce scope/traversal.
    let list_resp = call_vfs_with_mission(executor, "list", raw_path, mission_id)?;
    let mut last_audit_seq = list_resp.audit_seq;
    let mut matches: Vec<Value> = Vec::new();
    let mut files_scanned = 0usize;
    let mut bytes_scanned = 0usize;
    let mut truncated = false;

    if list_resp.status.is_err() {
        // If `raw_path` is a single regular file rather than a directory, `vfs.list` fails
        // with `Invalid`/`NotFound` on some backends while `vfs.read` succeeds; denials and
        // revocations always propagate immediately.
        if matches!(
            list_resp.status,
            Err(RBusError::Denied
                | RBusError::Revoked
                | RBusError::Expired
                | RBusError::ConfirmationRequired)
        ) {
            return Ok(list_resp);
        }
        let read_resp = call_vfs_with_mission(executor, "read", raw_path, mission_id)?;
        if read_resp.status.is_err() {
            return Ok(list_resp);
        }
        last_audit_seq = read_resp.audit_seq;
        let display = read_resp
            .payload
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or(raw_path);
        files_scanned = 1;
        if let Some(Value::Str(text)) = read_resp.payload.get("content") {
            bytes_scanned = text.len();
            scan_file_text(
                display,
                text,
                query,
                max_results,
                &mut matches,
                &mut truncated,
            );
        }
        return Ok(build_search_response(
            display,
            query,
            matches,
            files_scanned,
            bytes_scanned,
            truncated,
            last_audit_seq,
        ));
    }

    let root_norm = normalize_workspace_path(raw_path)
        .map_err(|_| ToolExecError::InvalidParams(String::from("invalid search root path")))?;

    // Deterministic stack-based DFS with sorted entries per directory.
    let mut stack: Vec<SearchTask> = Vec::new();
    enqueue_sorted_entries(
        &root_norm,
        0,
        &list_resp.payload,
        &mut stack,
        &mut truncated,
    );

    while let Some(task) = stack.pop() {
        if matches.len() >= max_results {
            truncated = true;
            break;
        }
        match task {
            SearchTask::Dir { path, depth } => {
                if depth >= MAX_SEARCH_DEPTH {
                    truncated = true;
                    continue;
                }
                let sub = call_vfs_with_mission(executor, "list", &path, mission_id)?;
                if sub.audit_seq != 0 {
                    last_audit_seq = sub.audit_seq;
                }
                if sub.status.is_ok() {
                    enqueue_sorted_entries(&path, depth, &sub.payload, &mut stack, &mut truncated);
                }
            }
            SearchTask::File { path } => {
                if files_scanned >= MAX_SEARCH_FILES || bytes_scanned >= MAX_SEARCH_TOTAL_BYTES {
                    truncated = true;
                    break;
                }
                let read = call_vfs_with_mission(executor, "read", &path, mission_id)?;
                if read.audit_seq != 0 {
                    last_audit_seq = read.audit_seq;
                }
                if read.status.is_err() {
                    continue;
                }
                files_scanned += 1;
                if let Some(Value::Str(text)) = read.payload.get("content") {
                    let remaining = MAX_SEARCH_TOTAL_BYTES.saturating_sub(bytes_scanned);
                    let inspect = if text.len() > remaining {
                        truncated = true;
                        truncate_utf8(text, remaining)
                    } else {
                        text.as_str()
                    };
                    bytes_scanned = bytes_scanned.saturating_add(inspect.len());
                    scan_file_text(
                        &path,
                        inspect,
                        query,
                        max_results,
                        &mut matches,
                        &mut truncated,
                    );
                }
            }
        }
    }

    Ok(build_search_response(
        &root_norm,
        query,
        matches,
        files_scanned,
        bytes_scanned,
        truncated,
        last_audit_seq,
    ))
}

fn call_vfs_with_mission(
    executor: &mut impl ToolExecutor,
    action: &str,
    path: &str,
    mission_id: Option<u64>,
) -> Result<CallResponse, ToolExecError> {
    let mut args = vec![(String::from("path"), Value::Str(String::from(path)))];
    if let Some(mid) = mission_id {
        args.push((String::from("mission_id"), Value::U64(mid)));
    }
    let req = simple_call("vfs", action, path, args);
    executor.call(&req).map_err(ToolExecError::Transport)
}

fn join_clean_child(dir: &str, name: &str) -> Option<String> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return None;
    }
    let raw = if dir == "/" {
        format!("/{name}")
    } else {
        format!("{dir}/{name}")
    };
    normalize_workspace_path(&raw).ok()
}

fn scan_file_text(
    path: &str,
    text: &str,
    query: &str,
    max_results: usize,
    matches: &mut Vec<Value>,
    truncated: &mut bool,
) {
    for (idx, line) in text.lines().enumerate() {
        if let Some(byte_col) = line.find(query) {
            if matches.len() >= max_results {
                *truncated = true;
                return;
            }
            let col = line[..byte_col].chars().count() + 1;
            let snippet = truncate_utf8(line, MAX_MATCH_LINE_BYTES);
            matches.push(Value::Map(vec![
                (String::from("path"), Value::Str(String::from(path))),
                (String::from("line"), Value::U64((idx + 1) as u64)),
                (String::from("column"), Value::U64(col as u64)),
                (String::from("text"), Value::Str(String::from(snippet))),
            ]));
        }
    }
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn build_search_response(
    root: &str,
    query: &str,
    matches: Vec<Value>,
    files_scanned: usize,
    bytes_scanned: usize,
    truncated: bool,
    audit_seq: u64,
) -> CallResponse {
    let count = matches.len() as u64;
    CallResponse {
        status: Ok(()),
        new_version: None,
        payload: Value::Map(vec![
            (String::from("path"), Value::Str(String::from(root))),
            (String::from("query"), Value::Str(String::from(query))),
            (String::from("matches"), Value::List(matches)),
            (String::from("count"), Value::U64(count)),
            (
                String::from("files_scanned"),
                Value::U64(files_scanned as u64),
            ),
            (
                String::from("bytes_scanned"),
                Value::U64(bytes_scanned as u64),
            ),
            (String::from("truncated"), Value::Bool(truncated)),
        ]),
        audit_seq,
    }
}

enum SearchTask {
    Dir { path: String, depth: usize },
    File { path: String },
}

fn enqueue_sorted_entries(
    dir: &str,
    depth: usize,
    payload: &Value,
    stack: &mut Vec<SearchTask>,
    truncated: &mut bool,
) {
    let Some(Value::List(entries)) = payload.get("entries") else {
        return;
    };
    let mut sorted: Vec<(&str, &str)> = Vec::with_capacity(entries.len());
    for entry in entries {
        let Some(name) = entry.get("name").and_then(Value::as_str) else {
            continue;
        };
        let Some(kind) = entry.get("kind").and_then(Value::as_str) else {
            continue;
        };
        sorted.push((name, kind));
    }
    sorted.sort_by(|a, b| a.0.cmp(b.0));

    // Push in reverse lexicographic order so LIFO pops visit entries in deterministic ascending order.
    for (name, kind) in sorted.into_iter().rev() {
        let Some(child) = join_clean_child(dir, name) else {
            continue;
        };
        match kind {
            "file" => stack.push(SearchTask::File { path: child }),
            "dir" => {
                if depth + 1 >= MAX_SEARCH_DEPTH {
                    *truncated = true;
                } else {
                    stack.push(SearchTask::Dir {
                        path: child,
                        depth: depth + 1,
                    });
                }
            }
            _ => {}
        }
    }
}

fn exec_fs_move(
    executor: &mut impl ToolExecutor,
    arguments: &JsonValue,
) -> Result<CallResponse, ToolExecError> {
    let path = require_str(arguments, "path")?;
    let dest = require_str(arguments, "dest")?;
    let mut args = vec![
        (String::from("path"), Value::Str(String::from(path))),
        (String::from("dest"), Value::Str(String::from(dest))),
    ];
    push_optional_mission_id(arguments, &mut args)?;
    push_optional_reason(arguments, &mut args)?;
    let req = simple_call("vfs", "rename", path, args);
    executor.call(&req).map_err(ToolExecError::Transport)
}

fn exec_fs_delete(
    executor: &mut impl ToolExecutor,
    arguments: &JsonValue,
) -> Result<CallResponse, ToolExecError> {
    let path = require_str(arguments, "path")?;
    let is_dir = optional_bool(arguments, "dir")?.unwrap_or(false);
    let action = if is_dir { "rmdir" } else { "unlink" };
    let mut args = vec![(String::from("path"), Value::Str(String::from(path)))];
    push_optional_mission_id(arguments, &mut args)?;
    push_optional_reason(arguments, &mut args)?;
    let req = simple_call("vfs", action, path, args);
    executor.call(&req).map_err(ToolExecError::Transport)
}

fn exec_run_start(
    executor: &mut impl ToolExecutor,
    arguments: &JsonValue,
) -> Result<CallResponse, ToolExecError> {
    let mission_id = require_u64(arguments, "mission_id")?;
    let kind = require_str(arguments, "kind")?;
    if !matches!(kind, "js" | "wasm" | "elf") {
        return Err(ToolExecError::InvalidParams(String::from(
            "run_start kind must be js, wasm, or elf",
        )));
    }
    let entry = require_str(arguments, "entry")?;

    let mut args = vec![
        (String::from("mission_id"), Value::U64(mission_id)),
        (String::from("kind"), Value::Str(String::from(kind))),
        (String::from("entry"), Value::Str(String::from(entry))),
    ];
    if let Some(raw_args) = arguments.get("args")
        && !matches!(raw_args, JsonValue::Null)
    {
        let Some(items) = raw_args.as_array() else {
            return Err(ToolExecError::InvalidParams(String::from(
                "run_start args must be an array of strings",
            )));
        };
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let Some(s) = item.as_str() else {
                return Err(ToolExecError::InvalidParams(String::from(
                    "run_start args elements must be strings",
                )));
            };
            out.push(Value::Str(String::from(s)));
        }
        args.push((String::from("args"), Value::List(out)));
    }
    if let Some(timeout_s) = optional_u64(arguments, "timeout_s")? {
        args.push((String::from("timeout_s"), Value::U64(timeout_s)));
    }
    push_optional_reason(arguments, &mut args)?;

    let req = simple_call("run", "start", "service:run", args);
    executor.call(&req).map_err(ToolExecError::Transport)
}

fn exec_run_wait(
    executor: &mut impl ToolExecutor,
    arguments: &JsonValue,
) -> Result<CallResponse, ToolExecError> {
    let run_id = require_u64(arguments, "run_id")?;
    let mut args = vec![(String::from("run_id"), Value::U64(run_id))];
    if let Some(max_wait_s) = optional_u64(arguments, "max_wait_s")? {
        args.push((
            String::from("max_wait_s"),
            Value::U64(max_wait_s.clamp(1, MAX_WAIT_SECONDS)),
        ));
    }
    if let Some(offset) = optional_u64(arguments, "offset")? {
        args.push((String::from("offset"), Value::U64(offset)));
    }
    if let Some(max_bytes) = optional_u64(arguments, "max_bytes")? {
        args.push((String::from("max_bytes"), Value::U64(max_bytes)));
    }
    let req = simple_call("run", "wait", "service:run", args);
    executor.call(&req).map_err(ToolExecError::Transport)
}

fn exec_run_cancel(
    executor: &mut impl ToolExecutor,
    arguments: &JsonValue,
) -> Result<CallResponse, ToolExecError> {
    let run_id = require_u64(arguments, "run_id")?;
    let req = simple_call(
        "run",
        "cancel",
        "service:run",
        vec![(String::from("run_id"), Value::U64(run_id))],
    );
    executor.call(&req).map_err(ToolExecError::Transport)
}

fn exec_permission_request(
    executor: &mut impl ToolExecutor,
    arguments: &JsonValue,
) -> Result<CallResponse, ToolExecError> {
    let kind = require_str(arguments, "kind")?;
    if !matches!(kind, "workspace" | "service" | "egress" | "action") {
        return Err(ToolExecError::InvalidParams(String::from(
            "permission_request kind must be workspace, service, egress, or action",
        )));
    }
    let resource = require_str(arguments, "resource")?;
    let action = require_str(arguments, "action")?;
    let reason = require_str(arguments, "reason")?;

    let mut args = vec![
        (String::from("kind"), Value::Str(String::from(kind))),
        (String::from("resource"), Value::Str(String::from(resource))),
        (String::from("action"), Value::Str(String::from(action))),
        (String::from("reason"), Value::Str(String::from(reason))),
    ];
    push_optional_mission_id(arguments, &mut args)?;
    if let Some(ttl_ms) = optional_u64(arguments, "ttl_ms")? {
        args.push((String::from("ttl_ms"), Value::U64(ttl_ms)));
    }
    if let Some(host) = optional_str(arguments, "host")?
        && !host.is_empty()
    {
        args.push((String::from("host"), Value::Str(String::from(host))));
    }
    if let Some(port) = optional_u64(arguments, "port")? {
        args.push((String::from("port"), Value::U64(port)));
    }
    if let Some(ip) = optional_str(arguments, "ip")?
        && !ip.is_empty()
    {
        args.push((String::from("ip"), Value::Str(String::from(ip))));
    }
    if let Some(extra) = arguments.get("args")
        && !matches!(extra, JsonValue::Null)
    {
        if extra.as_object().is_none() {
            return Err(ToolExecError::InvalidParams(String::from(
                "permission_request args must be a JSON object",
            )));
        }
        let converted = json_to_value(extra).map_err(|_| {
            ToolExecError::InvalidParams(String::from("invalid permission_request args"))
        })?;
        args.push((String::from("args"), converted));
    }
    let req = simple_call("approval", "request", "service:approval", args);
    executor.call(&req).map_err(ToolExecError::Transport)
}

fn exec_permission_wait(
    executor: &mut impl ToolExecutor,
    arguments: &JsonValue,
) -> Result<CallResponse, ToolExecError> {
    let id = match arguments
        .get("id")
        .or_else(|| arguments.get("approval_id"))
        .and_then(JsonValue::as_u64)
    {
        Some(v) if v > 0 => v,
        _ => {
            return Err(ToolExecError::InvalidParams(String::from(
                "missing or invalid positive integer argument 'id'",
            )));
        }
    };
    let req = simple_call(
        "approval",
        "wait",
        "service:approval",
        vec![(String::from("id"), Value::U64(id))],
    );
    executor.call(&req).map_err(ToolExecError::Transport)
}
