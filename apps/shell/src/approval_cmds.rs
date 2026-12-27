// SPDX-License-Identifier: Apache-2.0
//! Console human-in-the-loop approval commands:
//! - `approvals` (pending-first listing with `short_code`, digest prefix, and tagged `[agent reason: ...]`)
//! - `approval show <id>` / `approvals show <id>` (full preview, SHA-256 digest, precondition, short code)
//! - `approve <id> [code=<short_code>] [once|mission=<mid>] [exec=1] [comment="..."]`
//! - `deny <id> [code=<short_code>] [request_changes] [mission=<mid>] [comment...]`

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write;

use rustic_sdk::rbus::{CallRequest, Value};

use crate::m4_cmds::call_error_detail;
use crate::rbus_cmds::ShellRBus;

const USAGE_APPROVALS: &str = "usage: approvals | approval show <id> [offset=<n>] [max_bytes=<n>]";
const USAGE_APPROVE: &str =
    "usage: approve <id> [code=<hex6>] [once|mission=<mid>] [exec=1] [comment=\"...\"]";
const USAGE_DENY: &str =
    "usage: deny <id> [code=<hex6>] [request_changes] [mission=<mid>] [comment...]";

fn require_rbus(rbus: &impl ShellRBus) -> Result<(), String> {
    if rbus.available() {
        Ok(())
    } else {
        Err(String::from("rbus: unavailable"))
    }
}

fn approval_call(action: &str, args: Vec<(String, Value)>) -> CallRequest {
    CallRequest {
        service: String::from("approval"),
        action: String::from(action),
        resource: String::from("service:approval"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

fn parse_positive_id(raw: &str, verb: &str, label: &str) -> Result<u64, String> {
    raw.parse::<u64>()
        .ok()
        .filter(|&v| v > 0)
        .ok_or_else(|| format!("{verb}: invalid {label} '{raw}'"))
}

fn is_valid_hex_code(raw: &str) -> bool {
    raw.len() == 6 && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

fn verify_ticket_short_code(
    verb: &str,
    id: u64,
    candidate: &str,
    rbus: &mut impl ShellRBus,
) -> Result<(), String> {
    let trimmed = candidate.trim();
    if !is_valid_hex_code(trimmed) {
        return Err(format!("{verb}: invalid short code '{candidate}'"));
    }
    let show_req = approval_call("show", vec![(String::from("id"), Value::U64(id))]);
    let resp = rbus.call(&show_req).map_err(|e| format!("{verb}: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("{verb}: {}", call_error_detail(&resp, err)));
    }
    let expected = resp
        .payload
        .get("short_code")
        .and_then(Value::as_str)
        .unwrap_or("");
    if expected.is_empty() || !trimmed.eq_ignore_ascii_case(expected) {
        return Err(format!("{verb}: short code mismatch for approval {id}"));
    }
    Ok(())
}

/// Dispatches `approvals`, `approvals show <id>`, and `approval show <id> [offset=<n>] [max_bytes=<n>]`.
pub fn cmd_approvals_or_show(
    cmd: &str,
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    match (cmd, args) {
        ("approvals", []) => cmd_approvals(&[], rbus, out),
        ("approvals" | "approval", [sub, raw_id, rest @ ..]) if sub == "show" => {
            cmd_approval_show_window(raw_id, rest, rbus, out)
        }
        _ => Err(String::from(USAGE_APPROVALS)),
    }
}

/// Lists queued human-in-the-loop confirmation tickets, pending first, with short code,
/// digest prefix, and clearly tagged untrusted `[agent reason: ...]`.
pub fn cmd_approvals(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    require_rbus(rbus)?;
    if let [sub, raw_id] = args
        && sub == "show"
    {
        return cmd_approval_show(raw_id, rbus, out);
    }
    if !args.is_empty() {
        return Err(String::from("usage: approvals"));
    }
    let resp = rbus
        .call(&approval_call("list", Vec::new()))
        .map_err(|e| format!("approvals: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("approvals: {}", call_error_detail(&resp, err)));
    }
    let entries = resp
        .payload
        .get("entries")
        .and_then(Value::as_list)
        .unwrap_or(&[]);
    let mut text = String::new();
    if entries.is_empty() {
        let _ = writeln!(text, "(no approvals)");
    } else {
        let mut sorted: Vec<&Value> = entries.iter().collect();
        sorted.sort_by(|a, b| {
            let a_pending = a
                .get("state")
                .and_then(Value::as_str)
                .is_some_and(|s| s == "pending");
            let b_pending = b
                .get("state")
                .and_then(Value::as_str)
                .is_some_and(|s| s == "pending");
            let a_id = a.get("id").and_then(Value::as_u64).unwrap_or(0);
            let b_id = b.get("id").and_then(Value::as_u64).unwrap_or(0);
            match (a_pending, b_pending) {
                (true, false) => core::cmp::Ordering::Less,
                (false, true) => core::cmp::Ordering::Greater,
                (true, true) => a_id.cmp(&b_id),
                (false, false) => b_id.cmp(&a_id),
            }
        });
        let _ = writeln!(
            text,
            "ID   PID   STATUS        CODE   DIGEST   CALL             RESOURCE"
        );
        for item in sorted {
            let id = item.get("id").and_then(Value::as_u64).unwrap_or(0);
            let pid = item.get("pid").and_then(Value::as_u64).unwrap_or(0);
            let status = item
                .get("status")
                .and_then(Value::as_str)
                .or_else(|| item.get("state").and_then(Value::as_str))
                .unwrap_or("?");
            let code = item
                .get("short_code")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("-");
            let digest = item
                .get("request_digest")
                .and_then(Value::as_str)
                .unwrap_or("");
            let digest_prefix = if digest.is_empty() {
                "-"
            } else {
                &digest[..digest.len().min(8)]
            };
            let svc = item.get("service").and_then(Value::as_str).unwrap_or("?");
            let act = item.get("action").and_then(Value::as_str).unwrap_or("?");
            let res = item.get("resource").and_then(Value::as_str).unwrap_or("?");
            let call = format!("{svc}.{act}");
            let reason = item
                .get("agent_reason")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            if let Some(reason_text) = reason {
                let _ = writeln!(
                    text,
                    "{id:<4} {pid:<5} {status:<13} {code:<6} {digest_prefix:<8} {call:<16} {res} [agent reason: {reason_text}]"
                );
            } else {
                let _ = writeln!(
                    text,
                    "{id:<4} {pid:<5} {status:<13} {code:<6} {digest_prefix:<8} {call:<16} {res}"
                );
            }
        }
    }
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

/// Displays full exact-content details for one approval ticket (`approval show <id>`).
pub fn cmd_approval_show(
    raw_id: &str,
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    cmd_approval_show_window(raw_id, &[], rbus, out)
}

fn cmd_approval_show_window(
    raw_id: &str,
    extra: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    require_rbus(rbus)?;
    let id = parse_positive_id(raw_id, "approval show", "approval id")?;
    let mut call_args = vec![(String::from("id"), Value::U64(id))];
    for tok in extra {
        if let Some(raw_off) = tok.strip_prefix("offset=") {
            let off = raw_off
                .parse::<u64>()
                .map_err(|_| format!("approval show: invalid offset '{raw_off}'"))?;
            call_args.push((String::from("offset"), Value::U64(off)));
        } else if let Some(raw_max) = tok.strip_prefix("max_bytes=") {
            let max_b = raw_max
                .parse::<u64>()
                .map_err(|_| format!("approval show: invalid max_bytes '{raw_max}'"))?;
            call_args.push((String::from("max_bytes"), Value::U64(max_b)));
        } else {
            return Err(String::from(USAGE_APPROVALS));
        }
    }
    let resp = rbus
        .call(&approval_call("show", call_args))
        .map_err(|e| format!("approval show: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("approval show: {}", call_error_detail(&resp, err)));
    }
    let p = &resp.payload;
    let pid = p.get("pid").and_then(Value::as_u64).unwrap_or(0);
    let session_str = p
        .get("session_id")
        .and_then(Value::as_u64)
        .map_or_else(|| String::from("-"), |s| format!("{s}"));
    let status = p
        .get("status")
        .and_then(Value::as_str)
        .or_else(|| p.get("state").and_then(Value::as_str))
        .unwrap_or("?");
    let svc = p.get("service").and_then(Value::as_str).unwrap_or("?");
    let act = p.get("action").and_then(Value::as_str).unwrap_or("?");
    let res = p.get("resource").and_then(Value::as_str).unwrap_or("?");
    let code = p.get("short_code").and_then(Value::as_str).unwrap_or("-");
    let digest = p
        .get("request_digest")
        .and_then(Value::as_str)
        .unwrap_or("-");
    let preview = p.get("preview").and_then(Value::as_str).unwrap_or("-");
    let created = p.get("created_tick").and_then(Value::as_u64).unwrap_or(0);
    let expires = p.get("expires_tick").and_then(Value::as_u64).unwrap_or(0);

    let mut text = String::new();
    let _ = writeln!(
        text,
        "approval {id} [{status}] pid={pid} session={session_str}"
    );
    let _ = writeln!(text, "  call: {svc}.{act} {res}");
    let _ = writeln!(text, "  short_code: {code}");
    let _ = writeln!(text, "  request_digest: {digest}");
    let _ = writeln!(text, "  preview: {preview}");
    if let Some(full_content) = p
        .get("full_content")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && *s != preview)
    {
        let total = p
            .get("content_bytes")
            .and_then(Value::as_u64)
            .unwrap_or(full_content.len() as u64);
        let truncated = p.get("truncated").and_then(Value::as_bool).unwrap_or(false);
        let next_off = p.get("next_offset").and_then(Value::as_u64).unwrap_or(0);
        if truncated {
            let _ = writeln!(
                text,
                "  content ({total}B, truncated, next_offset={next_off}):\n{full_content}"
            );
        } else {
            let _ = writeln!(text, "  content ({total}B):\n{full_content}");
        }
    }
    if let Some(reason) = p
        .get("agent_reason")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        let _ = writeln!(text, "  agent_reason (untrusted): [agent reason: {reason}]");
    }
    if let Some(pre) = p.get("precondition")
        && !matches!(pre, Value::Null)
    {
        let summary = pre
            .get("summary")
            .and_then(Value::as_str)
            .or_else(|| pre.get("kind").and_then(Value::as_str))
            .unwrap_or("present");
        let _ = writeln!(text, "  precondition: {summary}");
    }
    if let Some(decision) = p.get("decision").and_then(Value::as_str) {
        let _ = writeln!(text, "  decision: {decision}");
    }
    if let Some(comment) = p
        .get("decision_comment")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        let _ = writeln!(text, "  comment: {comment}");
    }
    if let Some(seq) = p.get("executed_audit_seq").and_then(Value::as_u64) {
        let _ = writeln!(text, "  executed_audit_seq: {seq}");
    }
    let _ = writeln!(text, "  ticks: created={created} expires={expires}");
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

/// Executes `approve <id> [code=<hex6>] [once|mission=<mid>] [exec=1] [comment="..."]`.
pub fn cmd_approve(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    require_rbus(rbus)?;
    let Some(raw_id) = args.first() else {
        return Err(String::from(USAGE_APPROVE));
    };
    let id = parse_positive_id(raw_id, "approve", "approval id")?;

    let mut code: Option<String> = None;
    let mut mode: Option<&'static str> = None;
    let mut mission_id: Option<u64> = None;
    let mut execute = false;
    let mut comment: Option<String> = None;

    for tok in &args[1..] {
        if let Some(val) = tok.strip_prefix("code=") {
            code = Some(String::from(val));
        } else if tok == "once" {
            if mode.is_some() {
                return Err(String::from(USAGE_APPROVE));
            }
            mode = Some("once");
        } else if let Some(raw_mid) = tok.strip_prefix("mission=") {
            if mode.is_some() {
                return Err(String::from(USAGE_APPROVE));
            }
            let mid = parse_positive_id(raw_mid, "approve", "mission id")?;
            mode = Some("for_mission");
            mission_id = Some(mid);
        } else if let Some(raw_exec) = tok
            .strip_prefix("exec=")
            .or_else(|| tok.strip_prefix("execute="))
        {
            execute = match raw_exec {
                "1" | "true" | "yes" => true,
                "0" | "false" | "no" => false,
                _ => return Err(format!("approve: invalid exec flag '{raw_exec}'")),
            };
        } else if let Some(raw_comment) = tok.strip_prefix("comment=") {
            comment = Some(String::from(raw_comment));
        } else {
            return Err(String::from(USAGE_APPROVE));
        }
    }

    if let Some(ref candidate) = code {
        verify_ticket_short_code("approve", id, candidate, rbus)?;
    }

    let mut call_args = vec![(String::from("id"), Value::U64(id))];
    if let Some(c) = code {
        call_args.push((String::from("code"), Value::Str(c)));
    }
    if let Some(m) = mode {
        call_args.push((String::from("mode"), Value::Str(String::from(m))));
    }
    if let Some(mid) = mission_id {
        call_args.push((String::from("mission_id"), Value::U64(mid)));
    }
    if execute {
        call_args.push((String::from("execute"), Value::Bool(true)));
    }
    if let Some(ref note) = comment
        && !note.is_empty()
    {
        call_args.push((String::from("comment"), Value::Str(note.clone())));
    }

    let resp = rbus
        .call(&approval_call("approve", call_args))
        .map_err(|e| format!("approve: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("approve: {}", call_error_detail(&resp, err)));
    }
    let state = resp
        .payload
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("approved");
    let exec_seq = resp
        .payload
        .get("executed_audit_seq")
        .and_then(Value::as_u64);

    let mut line = format!("approval {id} {state}");
    if let Some(mid) = mission_id {
        let _ = write!(line, " (mission={mid})");
    }
    if let Some(seq) = exec_seq
        && (execute || state == "executed")
    {
        let _ = write!(line, " (audit_seq={seq})");
    }
    if let Some(note) = comment.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(line, " (comment: {note})");
    }
    line.push('\n');
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

/// Executes `deny <id> [code=<hex6>] [request_changes] [mission=<mid>] [comment...]`.
pub fn cmd_deny(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    require_rbus(rbus)?;
    let Some(raw_id) = args.first() else {
        return Err(String::from(USAGE_DENY));
    };
    let id = parse_positive_id(raw_id, "deny", "approval id")?;

    let mut code: Option<String> = None;
    let mut request_changes = false;
    let mut mission_id: Option<u64> = None;
    let mut comment_parts: Vec<String> = Vec::new();

    for tok in &args[1..] {
        if let Some(val) = tok.strip_prefix("code=")
            && comment_parts.is_empty()
        {
            code = Some(String::from(val));
        } else if (tok == "request_changes" || tok == "mode=request_changes")
            && comment_parts.is_empty()
        {
            request_changes = true;
        } else if let Some(raw_mid) = tok.strip_prefix("mission=")
            && comment_parts.is_empty()
        {
            mission_id = Some(parse_positive_id(raw_mid, "deny", "mission id")?);
        } else if let Some(raw_comment) = tok.strip_prefix("comment=") {
            if !raw_comment.is_empty() {
                comment_parts.push(String::from(raw_comment));
            }
        } else {
            comment_parts.push(tok.clone());
        }
    }

    if let Some(ref candidate) = code {
        verify_ticket_short_code("deny", id, candidate, rbus)?;
    }

    let comment = if comment_parts.is_empty() {
        None
    } else {
        Some(comment_parts.join(" "))
    };

    let mut call_args = vec![(String::from("id"), Value::U64(id))];
    if let Some(c) = code {
        call_args.push((String::from("code"), Value::Str(c)));
    }
    if request_changes {
        call_args.push((
            String::from("mode"),
            Value::Str(String::from("request_changes")),
        ));
    }
    if let Some(mid) = mission_id {
        call_args.push((String::from("mission_id"), Value::U64(mid)));
    }
    if let Some(ref note) = comment {
        call_args.push((String::from("comment"), Value::Str(note.clone())));
    }

    let resp = rbus
        .call(&approval_call("deny", call_args))
        .map_err(|e| format!("deny: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("deny: {}", call_error_detail(&resp, err)));
    }
    let state = if request_changes {
        "request_changes"
    } else {
        resp.payload
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("denied")
    };
    let mut line = format!("approval {id} {state}");
    if request_changes
        && let Some(mid) = resp
            .payload
            .get("reopened_mission_id")
            .and_then(Value::as_u64)
            .or(mission_id)
    {
        let _ = write!(line, " (mission={mid})");
    }
    if let Some(note) = comment.as_deref().filter(|s| !s.is_empty()) {
        let _ = write!(line, " (comment: {note})");
    }
    line.push('\n');
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use rustic_sdk::rbus::{
        AuditEntry, CallResponse, GrantId, GrantIssuePayload, GrantRecord, RBusError, ServiceDesc,
        SubjectId,
    };

    struct ApprovalMockRBus {
        calls: Vec<CallRequest>,
        short_code: String,
    }

    impl ApprovalMockRBus {
        fn new(short_code: &str) -> Self {
            Self {
                calls: Vec::new(),
                short_code: String::from(short_code),
            }
        }
    }

    impl ShellRBus for ApprovalMockRBus {
        fn available(&self) -> bool {
            true
        }
        fn mcp_pid(&self) -> u64 {
            6
        }
        fn clock_ticks(&self) -> u64 {
            1000
        }
        fn list(&mut self) -> Result<Vec<String>, RBusError> {
            Ok(vec![String::from("approval")])
        }
        fn describe(&mut self, _service: &str) -> Result<ServiceDesc, RBusError> {
            Err(RBusError::NotFound)
        }
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            self.calls.push(req.clone());
            match (req.service.as_str(), req.action.as_str()) {
                ("approval", "list") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(
                        String::from("entries"),
                        Value::List(vec![
                            Value::Map(vec![
                                (String::from("id"), Value::U64(1)),
                                (String::from("pid"), Value::U64(6)),
                                (String::from("state"), Value::Str(String::from("denied"))),
                                (String::from("status"), Value::Str(String::from("denied"))),
                                (
                                    String::from("short_code"),
                                    Value::Str(String::from("111111")),
                                ),
                                (
                                    String::from("request_digest"),
                                    Value::Str(String::from("aaaaaaaaaaaaaaaa")),
                                ),
                                (String::from("service"), Value::Str(String::from("vfs"))),
                                (String::from("action"), Value::Str(String::from("unlink"))),
                                (
                                    String::from("resource"),
                                    Value::Str(String::from("/work/old.txt")),
                                ),
                            ]),
                            Value::Map(vec![
                                (String::from("id"), Value::U64(2)),
                                (String::from("pid"), Value::U64(6)),
                                (String::from("state"), Value::Str(String::from("pending"))),
                                (String::from("status"), Value::Str(String::from("pending"))),
                                (
                                    String::from("short_code"),
                                    Value::Str(self.short_code.clone()),
                                ),
                                (
                                    String::from("request_digest"),
                                    Value::Str(String::from("deadbeef00112233445566778899aabb")),
                                ),
                                (String::from("service"), Value::Str(String::from("vfs"))),
                                (String::from("action"), Value::Str(String::from("write"))),
                                (
                                    String::from("resource"),
                                    Value::Str(String::from("/work/alpha/doc.txt")),
                                ),
                                (
                                    String::from("agent_reason"),
                                    Value::Str(String::from("update readme")),
                                ),
                            ]),
                        ]),
                    )]),
                    audit_seq: 1,
                }),
                ("approval", "show") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("id"), Value::U64(2)),
                        (String::from("pid"), Value::U64(6)),
                        (String::from("session_id"), Value::U64(4)),
                        (String::from("state"), Value::Str(String::from("pending"))),
                        (String::from("status"), Value::Str(String::from("pending"))),
                        (String::from("service"), Value::Str(String::from("vfs"))),
                        (String::from("action"), Value::Str(String::from("write"))),
                        (
                            String::from("resource"),
                            Value::Str(String::from("/work/alpha/doc.txt")),
                        ),
                        (
                            String::from("short_code"),
                            Value::Str(self.short_code.clone()),
                        ),
                        (
                            String::from("request_digest"),
                            Value::Str(String::from("deadbeef00112233445566778899aabb")),
                        ),
                        (
                            String::from("preview"),
                            Value::Str(String::from(
                                "write /work/alpha/doc.txt [overwrite=true gen=1]",
                            )),
                        ),
                        (
                            String::from("agent_reason"),
                            Value::Str(String::from("update readme")),
                        ),
                        (
                            String::from("precondition"),
                            Value::Map(vec![
                                (
                                    String::from("kind"),
                                    Value::Str(String::from("file_generation")),
                                ),
                                (
                                    String::from("summary"),
                                    Value::Str(String::from("file /work/alpha/doc.txt gen=1")),
                                ),
                            ]),
                        ),
                        (String::from("created_tick"), Value::U64(100)),
                        (String::from("expires_tick"), Value::U64(30100)),
                    ]),
                    audit_seq: 2,
                }),
                ("approval", "approve") => {
                    let exec = req.arg("execute").and_then(Value::as_bool).unwrap_or(false);
                    let state = if exec { "executed" } else { "approved" };
                    let mut fields = vec![
                        (
                            String::from("id"),
                            req.arg("id").cloned().unwrap_or(Value::U64(2)),
                        ),
                        (String::from("state"), Value::Str(String::from(state))),
                    ];
                    if exec {
                        fields.push((String::from("executed_audit_seq"), Value::U64(42)));
                    }
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(fields),
                        audit_seq: 3,
                    })
                }
                ("approval", "deny") => {
                    let mut fields = vec![
                        (
                            String::from("id"),
                            req.arg("id").cloned().unwrap_or(Value::U64(2)),
                        ),
                        (String::from("state"), Value::Str(String::from("denied"))),
                    ];
                    if req.arg("mode").and_then(Value::as_str) == Some("request_changes") {
                        fields.push((String::from("reopened_mission_id"), Value::U64(5)));
                    }
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(fields),
                        audit_seq: 4,
                    })
                }
                _ => Err(RBusError::NotFound),
            }
        }
        fn grant_issue(&mut self, _: &GrantIssuePayload) -> Result<GrantId, RBusError> {
            Err(RBusError::Unsupported)
        }
        fn grant_revoke(&mut self, _: GrantId) -> Result<(), RBusError> {
            Err(RBusError::Unsupported)
        }
        fn revoke_subject(&mut self, _: SubjectId) -> Result<u64, RBusError> {
            Err(RBusError::Unsupported)
        }
        fn grant_list(&mut self) -> Result<Vec<GrantRecord>, RBusError> {
            Ok(Vec::new())
        }
        fn audit_tail(&mut self, _: usize) -> Result<Vec<AuditEntry>, RBusError> {
            Ok(Vec::new())
        }
    }

    fn s(v: &str) -> String {
        v.to_string()
    }

    #[test]
    fn approvals_lists_pending_first_with_code_digest_and_agent_reason() {
        let mut rbus = ApprovalMockRBus::new("a1b2c3");
        let mut out = Vec::new();
        cmd_approvals_or_show("approvals", &[], &mut rbus, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        let pending_pos = text.find("pending").unwrap();
        let denied_pos = text.find("denied").unwrap();
        assert!(pending_pos < denied_pos, "pending must come first:\n{text}");
        assert!(text.contains("a1b2c3"));
        assert!(text.contains("deadbeef"));
        assert!(text.contains("[agent reason: update readme]"));
    }

    #[test]
    fn approval_show_displays_preview_digest_precondition_and_short_code() {
        let mut rbus = ApprovalMockRBus::new("a1b2c3");
        let mut out = Vec::new();
        cmd_approvals_or_show(
            "approval",
            &[s("show"), s("2"), s("offset=0"), s("max_bytes=4096")],
            &mut rbus,
            &mut out,
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("short_code: a1b2c3"));
        assert!(text.contains("request_digest: deadbeef00112233445566778899aabb"));
        assert!(text.contains("preview: write /work/alpha/doc.txt [overwrite=true gen=1]"));
        assert!(text.contains("precondition: file /work/alpha/doc.txt gen=1"));
        assert!(text.contains("[agent reason: update readme]"));
        let show_req = rbus.calls.last().unwrap();
        assert_eq!(show_req.arg("offset").and_then(Value::as_u64), Some(0));
        assert_eq!(
            show_req.arg("max_bytes").and_then(Value::as_u64),
            Some(4096)
        );
    }

    #[test]
    fn approve_verifies_short_code_and_rejects_mismatch_before_approving() {
        let mut rbus = ApprovalMockRBus::new("a1b2c3");
        let err = cmd_approve(
            &[s("2"), s("code=ffffff"), s("once")],
            &mut rbus,
            &mut Vec::new(),
        )
        .unwrap_err();
        assert!(err.contains("short code mismatch"), "{err}");
        // Must have only called `show`, never `approve`!
        assert_eq!(rbus.calls.len(), 1);
        assert_eq!(rbus.calls[0].action, "show");

        let mut out = Vec::new();
        cmd_approve(
            &[
                s("2"),
                s("code=A1B2C3"),
                s("mission=7"),
                s("exec=1"),
                s("comment=verified diff"),
            ],
            &mut rbus,
            &mut out,
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("approval 2 executed"));
        assert!(text.contains("mission=7"));
        assert!(text.contains("audit_seq=42"));
        assert!(text.contains("comment: verified diff"));
        let approve_call = rbus.calls.last().unwrap();
        assert_eq!(approve_call.action, "approve");
        assert_eq!(
            approve_call.arg("mode").and_then(Value::as_str),
            Some("for_mission")
        );
        assert_eq!(
            approve_call.arg("mission_id").and_then(Value::as_u64),
            Some(7)
        );
        assert_eq!(
            approve_call.arg("execute").and_then(Value::as_bool),
            Some(true)
        );
    }

    #[test]
    fn deny_preserves_plain_compat_and_supports_comment_and_request_changes() {
        let mut rbus = ApprovalMockRBus::new("a1b2c3");
        let mut out = Vec::new();
        cmd_deny(&[s("2")], &mut rbus, &mut out).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "approval 2 denied\n");

        let mut out = Vec::new();
        cmd_deny(&[s("2"), s("too"), s("risky")], &mut rbus, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text, "approval 2 denied (comment: too risky)\n");
        assert_eq!(
            rbus.calls
                .last()
                .unwrap()
                .arg("comment")
                .and_then(Value::as_str),
            Some("too risky")
        );

        let mut out = Vec::new();
        cmd_deny(
            &[
                s("2"),
                s("code=a1b2c3"),
                s("request_changes"),
                s("mission=5"),
                s("add"),
                s("tests"),
            ],
            &mut rbus,
            &mut out,
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("approval 2 request_changes"));
        assert!(text.contains("mission=5"));
        assert!(text.contains("comment: add tests"));
    }
}
