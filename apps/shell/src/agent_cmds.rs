// SPDX-License-Identifier: Apache-2.0
//! Shell commands for inspecting and controlling agent sessions and `/etc/agents/policy`:
//! - `agent sessions`
//! - `agent info [id]`
//! - `agent policy [reload]`
//! - `agent stop <id>`

use alloc::{format, string::String, vec, vec::Vec};
use core::fmt::Write;
use rustic_sdk::rbus::{CallRequest, Value};

use crate::{m4_cmds::call_error_detail, rbus_cmds::ShellRBus};

const USAGE: &str = "usage: agent <sessions|info [id]|policy [reload]|stop <id>>";

/// Returns `true` when `args` selects one of the `agent` session/policy subcommands rather
/// than launching an ELF binary via `m4_cmds::cmd_agent`.
pub fn is_agent_session_subcommand(args: &[String]) -> bool {
    matches!(
        args.first().map(String::as_str),
        Some("sessions" | "info" | "policy" | "stop")
    )
}

/// Dispatches `agent sessions`, `agent info [id]`, `agent policy [reload]`, and `agent stop <id>`.
pub fn cmd_agent_session(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !rbus.available() {
        return Err(String::from("agent: RBus unavailable"));
    }
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(String::from(USAGE));
    };
    let rest = &args[1..];
    match sub {
        "sessions" => cmd_sessions(rest, rbus, out),
        "info" => cmd_info(rest, rbus, out),
        "policy" => cmd_policy(rest, rbus, out),
        "stop" => cmd_stop(rest, rbus, out),
        _ => Err(String::from(USAGE)),
    }
}

fn agent_call(action: &str, args: Vec<(String, Value)>) -> CallRequest {
    CallRequest {
        service: String::from("agent"),
        action: String::from(action),
        resource: String::from("service:agent"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

fn parse_session_id(raw: &str, cmd: &str) -> Result<u64, String> {
    raw.parse::<u64>()
        .ok()
        .filter(|&id| id > 0)
        .ok_or_else(|| format!("agent {cmd}: invalid session id '{raw}'"))
}

fn format_str_list(val: Option<&Value>) -> String {
    let Some(Value::List(items)) = val else {
        return String::from("-");
    };
    if items.is_empty() {
        return String::from("-");
    }
    let mut buf = String::new();
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            buf.push(',');
        }
        buf.push_str(item.as_str().unwrap_or("?"));
    }
    buf
}

fn format_u64_list(val: Option<&Value>) -> String {
    let Some(Value::List(items)) = val else {
        return String::new();
    };
    let mut buf = String::new();
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            buf.push(',');
        }
        let _ = write!(buf, "{}", item.as_u64().unwrap_or(0));
    }
    buf
}

fn cmd_sessions(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !rest.is_empty() {
        return Err(String::from("usage: agent sessions"));
    }
    let resp = rbus
        .call(&agent_call("session_list", Vec::new()))
        .map_err(|e| format!("agent sessions: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("agent sessions: {}", call_error_detail(&resp, err)));
    }
    let Some(Value::List(sessions)) = resp.payload.get("sessions") else {
        out.extend_from_slice(b"no agent sessions\n");
        return Ok(());
    };
    if sessions.is_empty() {
        out.extend_from_slice(b"no agent sessions\n");
        return Ok(());
    }
    let mut text = String::new();
    for entry in sessions {
        let id = entry.get("session_id").and_then(Value::as_u64).unwrap_or(0);
        let state = entry.get("state").and_then(Value::as_str).unwrap_or("?");
        let kind = entry.get("kind").and_then(Value::as_str).unwrap_or("?");
        let name = entry.get("name").and_then(Value::as_str).unwrap_or("?");
        let pid = entry
            .get("subject_pid")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let expires = entry
            .get("expires_tick")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let grants = entry
            .get("active_grants")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let scopes = format_str_list(entry.get("allowed_scopes"));
        let mission = entry
            .get("active_mission_id")
            .and_then(Value::as_u64)
            .map_or_else(|| String::from("-"), |m| format!("{m}"));
        let _ = writeln!(
            text,
            "id={id} state={state} kind={kind} name={name} pid={pid} expires={expires} grants={grants} mission={mission} scopes={scopes}"
        );
    }
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

fn cmd_info(rest: &[String], rbus: &mut impl ShellRBus, out: &mut Vec<u8>) -> Result<(), String> {
    if rest.len() > 1 {
        return Err(String::from("usage: agent info [id]"));
    }
    let mut args = Vec::new();
    if let Some(raw_id) = rest.first() {
        let sid = parse_session_id(raw_id, "info")?;
        args.push((String::from("session_id"), Value::U64(sid)));
    }
    let resp = rbus
        .call(&agent_call("session_info", args))
        .map_err(|e| format!("agent info: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("agent info: {}", call_error_detail(&resp, err)));
    }
    let p = &resp.payload;
    let id = p.get("session_id").and_then(Value::as_u64).unwrap_or(0);
    let name = p.get("name").and_then(Value::as_str).unwrap_or("?");
    let kind = p.get("kind").and_then(Value::as_str).unwrap_or("?");
    let state = p.get("state").and_then(Value::as_str).unwrap_or("?");
    let pid = p.get("subject_pid").and_then(Value::as_u64).unwrap_or(0);
    let created = p.get("created_tick").and_then(Value::as_u64).unwrap_or(0);
    let expires = p.get("expires_tick").and_then(Value::as_u64).unwrap_or(0);
    let grants = p.get("active_grants").and_then(Value::as_u64).unwrap_or(0);
    let scopes = format_str_list(p.get("allowed_scopes"));
    let mission = p
        .get("active_mission_id")
        .and_then(Value::as_u64)
        .map_or_else(|| String::from("-"), |m| format!("{m}"));

    let mut text = String::new();
    let _ = writeln!(text, "session {id} ({name})");
    let _ = writeln!(text, "  kind={kind} state={state} pid={pid}");
    let _ = writeln!(
        text,
        "  created_tick={created} expires_tick={expires} active_grants={grants}"
    );
    let _ = writeln!(text, "  scopes={scopes} active_mission={mission}");
    if let Some(pairing) = p.get("pairing")
        && !matches!(pairing, Value::Null)
    {
        let client = pairing
            .get("client_name")
            .and_then(Value::as_str)
            .unwrap_or("?");
        let code = pairing.get("code").and_then(Value::as_str).unwrap_or("-");
        let tick = pairing
            .get("paired_tick")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let _ = writeln!(
            text,
            "  pairing: client={client} code={code} paired_tick={tick}"
        );
    }
    if let Some(stop) = p.get("stop")
        && !matches!(stop, Value::Null)
    {
        let stage = stop.get("stage").and_then(Value::as_str).unwrap_or("?");
        let revoked = stop
            .get("access_revoked")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let suspended = stop
            .get("missions_suspended")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let runs = format_u64_list(stop.get("pending_run_ids"));
        let confirmed = stop
            .get("confirmed_tick")
            .and_then(Value::as_u64)
            .map_or_else(|| String::from("-"), |t| format!("{t}"));
        let _ = writeln!(
            text,
            "  stop: stage={stage} access_revoked={revoked} missions_suspended={suspended} pending_runs=[{runs}] confirmed_tick={confirmed}"
        );
    }
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

fn cmd_policy(rest: &[String], rbus: &mut impl ShellRBus, out: &mut Vec<u8>) -> Result<(), String> {
    match rest {
        [] => {
            let resp = rbus
                .call(&agent_call("policy_show", Vec::new()))
                .map_err(|e| format!("agent policy: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("agent policy: {}", call_error_detail(&resp, err)));
            }
            let p = &resp.payload;
            let path = p
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or("/etc/agents/policy");
            let status = p.get("status").and_then(Value::as_str).unwrap_or("?");
            let count = p.get("rule_count").and_then(Value::as_u64).unwrap_or(0);
            let error = p.get("error").and_then(Value::as_str).unwrap_or("");
            let rendered = p.get("rendered").and_then(Value::as_str).unwrap_or("");

            let mut text = String::new();
            let _ = writeln!(text, "policy path={path} status={status} rules={count}");
            if !error.is_empty() {
                let _ = writeln!(text, "error: {error}");
            }
            if !rendered.is_empty() {
                text.push_str(rendered);
                if !text.ends_with('\n') {
                    text.push('\n');
                }
            }
            out.extend_from_slice(text.as_bytes());
            Ok(())
        }
        [sub] if sub == "reload" => {
            let resp = rbus
                .call(&agent_call("policy_reload", Vec::new()))
                .map_err(|e| format!("agent policy reload: {e}"))?;
            if let Err(err) = resp.status {
                let detail = resp
                    .payload
                    .get("policy_error")
                    .and_then(Value::as_str)
                    .unwrap_or_else(|| call_error_detail(&resp, err));
                return Err(format!("agent policy reload: {detail}"));
            }
            let status = resp
                .payload
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("?");
            let count = resp
                .payload
                .get("rule_count")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let line = format!("policy reloaded: status={status} rules={count}\n");
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        _ => Err(String::from("usage: agent policy [reload]")),
    }
}

fn cmd_stop(rest: &[String], rbus: &mut impl ShellRBus, out: &mut Vec<u8>) -> Result<(), String> {
    if rest.len() != 1 {
        return Err(String::from("usage: agent stop <id>"));
    }
    let sid = parse_session_id(&rest[0], "stop")?;
    let resp = rbus
        .call(&agent_call(
            "session_stop",
            vec![(String::from("session_id"), Value::U64(sid))],
        ))
        .map_err(|e| format!("agent stop: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("agent stop: {}", call_error_detail(&resp, err)));
    }
    let p = &resp.payload;
    let state = p.get("state").and_then(Value::as_str).unwrap_or("?");
    let stage = p.get("stage").and_then(Value::as_str).unwrap_or("?");
    let revoked = p.get("revoked_grants").and_then(Value::as_u64).unwrap_or(0);
    let suspended = p
        .get("suspended_missions")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let pending = format_u64_list(p.get("pending_run_ids"));
    let line = format!(
        "session {sid} {state} stage={stage} revoked_grants={revoked} suspended_missions={suspended} pending_runs=[{pending}]\n"
    );
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

/// Parsed optional `session=<name>`, `ttl=<ms>`, and `allow_host=<host>:<port>` options
/// stripped from `agent <elf> [args...]` before forwarding remaining args to the child.
pub(crate) struct ChildSessionSpec<'a> {
    pub name: Option<&'a str>,
    pub ttl_ms: u64,
    pub allow_hosts: Vec<(&'a str, u16)>,
    pub allow_actions: Option<&'a str>,
    pub allow_ttl_ms: Option<u64>,
    pub fw_policy: Option<&'a str>,
    pub forwarded: Vec<&'a str>,
}

pub(crate) fn parse_child_session_args<'a>(
    args: &'a [String],
    default_ttl_ms: u64,
) -> Result<ChildSessionSpec<'a>, String> {
    let mut spec = ChildSessionSpec {
        name: None,
        ttl_ms: default_ttl_ms,
        allow_hosts: Vec::new(),
        allow_actions: None,
        allow_ttl_ms: None,
        fw_policy: None,
        forwarded: Vec::with_capacity(args.len()),
    };
    for tok in args {
        if let Some(pol) = tok.strip_prefix("fw_policy=") {
            spec.fw_policy = Some(pol);
        } else if let Some(name) = tok.strip_prefix("session=") {
            spec.name = Some(name);
        } else if let Some(raw_ttl) = tok.strip_prefix("ttl=") {
            spec.ttl_ms = raw_ttl
                .parse::<u64>()
                .ok()
                .filter(|&v| v > 0)
                .ok_or_else(|| format!("agent: invalid ttl '{raw_ttl}'"))?;
        } else if let Some(acts) = tok.strip_prefix("allow_actions=") {
            spec.allow_actions = Some(acts);
        } else if let Some(raw_allow_ttl) = tok.strip_prefix("allow_ttl_ms=") {
            spec.allow_ttl_ms = Some(
                raw_allow_ttl
                    .parse::<u64>()
                    .ok()
                    .filter(|&v| v > 0)
                    .ok_or_else(|| format!("agent: invalid allow_ttl_ms '{raw_allow_ttl}'"))?,
            );
        } else if let Some(hp) = tok.strip_prefix("allow_host=") {
            let Some((h, p)) = hp.rsplit_once(':') else {
                return Err(format!(
                    "agent: invalid allow_host '{hp}' (expected host:port)"
                ));
            };
            let port = p
                .parse::<u16>()
                .ok()
                .filter(|&v| v > 0)
                .ok_or_else(|| format!("agent allow_host: invalid port '{p}'"))?;
            spec.allow_hosts.push((h, port));
        } else {
            spec.forwarded.push(tok.as_str());
        }
    }
    Ok(spec)
}

/// Opens a finite-TTL `AgentSession` for a freshly spawned dormant Ring-3 child PID,
/// optionally adding explicit `session:<id>` egress host allow rules before execution starts.
pub(crate) fn open_child_session(
    spec: &ChildSessionSpec<'_>,
    pid: u64,
    rbus: &mut impl ShellRBus,
) -> Result<Option<u64>, String> {
    let Some(name) = spec.name else {
        return Ok(None);
    };
    let resp = rbus
        .call(&agent_call(
            "session_open",
            vec![
                (String::from("name"), Value::Str(String::from(name))),
                (String::from("kind"), Value::Str(String::from("custom"))),
                (String::from("subject_pid"), Value::U64(pid)),
                (String::from("ttl_ms"), Value::U64(spec.ttl_ms)),
            ],
        ))
        .map_err(|e| format!("agent: session_open failed: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!(
            "agent: session_open failed: {}",
            call_error_detail(&resp, err)
        ));
    }
    let sid = resp
        .payload
        .get("session_id")
        .and_then(Value::as_u64)
        .filter(|&id| id > 0)
        .ok_or_else(|| String::from("agent: session_open returned invalid session_id"))?;
    for &(host, port) in &spec.allow_hosts {
        let mut fw_args = vec![
            (String::from("target"), Value::Str(format!("session:{sid}"))),
            (
                String::from("policy"),
                Value::Str(String::from("allow_host")),
            ),
            (String::from("host"), Value::Str(String::from(host))),
            (String::from("port"), Value::U64(u64::from(port))),
        ];
        if let Some(actions) = spec.allow_actions {
            fw_args.push((String::from("actions"), Value::Str(String::from(actions))));
        }
        if let Some(allow_ttl_ms) = spec.allow_ttl_ms {
            fw_args.push((String::from("ttl_ms"), Value::U64(allow_ttl_ms)));
        }
        let fw = rbus
            .call(&CallRequest {
                service: String::from("net"),
                action: String::from("set_app_policy"),
                resource: String::from("service:net"),
                args: fw_args,
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            })
            .map_err(|e| format!("agent: allow_host {host}:{port} failed: {e}"))?;
        if let Err(err) = fw.status {
            stop_child_session(Some(sid), rbus);
            return Err(format!(
                "agent: allow_host {host}:{port} failed: {}",
                call_error_detail(&fw, err)
            ));
        }
    }
    Ok(Some(sid))
}

/// Stops a child's `AgentSession` cleanly after the foreground process exits.
pub(crate) fn stop_child_session(session_id: Option<u64>, rbus: &mut impl ShellRBus) {
    if let Some(sid) = session_id {
        let _ = rbus.call(&agent_call(
            "session_stop",
            vec![(String::from("session_id"), Value::U64(sid))],
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use rustic_sdk::rbus::{
        AuditEntry, CallResponse, GrantId, GrantIssuePayload, GrantRecord, RBusError, ServiceDesc,
        SubjectId,
    };

    struct MockAgentRBus {
        available: bool,
        last_call: Option<CallRequest>,
        policy_corrupt: bool,
        pending_runs: Vec<u64>,
    }

    impl MockAgentRBus {
        fn new() -> Self {
            Self {
                available: true,
                last_call: None,
                policy_corrupt: false,
                pending_runs: Vec::new(),
            }
        }
    }

    impl ShellRBus for MockAgentRBus {
        fn available(&self) -> bool {
            self.available
        }
        fn mcp_pid(&self) -> u64 {
            6
        }
        fn clock_ticks(&self) -> u64 {
            1000
        }
        fn list(&mut self) -> Result<Vec<String>, RBusError> {
            Ok(vec![String::from("agent")])
        }
        fn describe(&mut self, _service: &str) -> Result<ServiceDesc, RBusError> {
            Err(RBusError::NotFound)
        }
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            self.last_call = Some(req.clone());
            match (req.service.as_str(), req.action.as_str()) {
                ("agent", "session_list") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (
                            String::from("sessions"),
                            Value::List(vec![Value::Map(vec![
                                (String::from("session_id"), Value::U64(3)),
                                (String::from("state"), Value::Str(String::from("active"))),
                                (
                                    String::from("kind"),
                                    Value::Str(String::from("external_mcp")),
                                ),
                                (String::from("name"), Value::Str(String::from("claude"))),
                                (String::from("subject_pid"), Value::U64(42)),
                                (String::from("expires_tick"), Value::U64(9000)),
                                (String::from("active_grants"), Value::U64(2)),
                                (String::from("active_mission_id"), Value::U64(7)),
                                (
                                    String::from("allowed_scopes"),
                                    Value::List(vec![
                                        Value::Str(String::from("/work/alpha")),
                                        Value::Str(String::from("service:mission")),
                                    ]),
                                ),
                            ])]),
                        ),
                        (String::from("count"), Value::U64(1)),
                    ]),
                    audit_seq: 1,
                }),
                ("agent", "session_info") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("session_id"), Value::U64(3)),
                        (String::from("name"), Value::Str(String::from("claude"))),
                        (
                            String::from("kind"),
                            Value::Str(String::from("external_mcp")),
                        ),
                        (String::from("state"), Value::Str(String::from("stopping"))),
                        (String::from("subject_pid"), Value::U64(42)),
                        (String::from("created_tick"), Value::U64(100)),
                        (String::from("expires_tick"), Value::U64(9000)),
                        (String::from("active_grants"), Value::U64(0)),
                        (
                            String::from("allowed_scopes"),
                            Value::List(vec![Value::Str(String::from("/work/alpha"))]),
                        ),
                        (String::from("active_mission_id"), Value::Null),
                        (
                            String::from("pairing"),
                            Value::Map(vec![
                                (
                                    String::from("client_name"),
                                    Value::Str(String::from("Claude Desktop")),
                                ),
                                (String::from("code"), Value::Str(String::from("PAIR-42"))),
                                (String::from("paired_tick"), Value::U64(100)),
                            ]),
                        ),
                        (
                            String::from("stop"),
                            Value::Map(vec![
                                (
                                    String::from("stage"),
                                    Value::Str(String::from("terminating_runs")),
                                ),
                                (String::from("access_revoked"), Value::Bool(true)),
                                (String::from("missions_suspended"), Value::Bool(true)),
                                (
                                    String::from("pending_run_ids"),
                                    Value::List(vec![Value::U64(55)]),
                                ),
                                (String::from("confirmed_tick"), Value::Null),
                            ]),
                        ),
                    ]),
                    audit_seq: 2,
                }),
                ("agent", "policy_show") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (
                            String::from("path"),
                            Value::Str(String::from("/etc/agents/policy")),
                        ),
                        (
                            String::from("status"),
                            Value::Str(String::from(if self.policy_corrupt {
                                "corrupt"
                            } else {
                                "loaded"
                            })),
                        ),
                        (
                            String::from("rule_count"),
                            Value::U64(u64::from(!self.policy_corrupt)),
                        ),
                        (
                            String::from("error"),
                            Value::Str(String::from(if self.policy_corrupt {
                                "permission tiers are forbidden on line 2"
                            } else {
                                ""
                            })),
                        ),
                        (
                            String::from("rendered"),
                            Value::Str(String::from(if self.policy_corrupt {
                                ""
                            } else {
                                "[rule alpha]\nagent = claude\nscope = /work/alpha\n"
                            })),
                        ),
                    ]),
                    audit_seq: 3,
                }),
                ("agent", "policy_reload") => {
                    if self.policy_corrupt {
                        Ok(CallResponse {
                            status: Err(RBusError::Invalid),
                            new_version: None,
                            payload: Value::Map(vec![
                                (
                                    String::from("error"),
                                    Value::Str(String::from("policy_corrupt")),
                                ),
                                (
                                    String::from("policy_error"),
                                    Value::Str(String::from("syntax error on line 4")),
                                ),
                            ]),
                            audit_seq: 4,
                        })
                    } else {
                        Ok(CallResponse {
                            status: Ok(()),
                            new_version: None,
                            payload: Value::Map(vec![
                                (String::from("status"), Value::Str(String::from("loaded"))),
                                (String::from("rule_count"), Value::U64(1)),
                            ]),
                            audit_seq: 4,
                        })
                    }
                }
                ("agent", "session_stop") => {
                    let state = if self.pending_runs.is_empty() {
                        "stopped"
                    } else {
                        "stopping"
                    };
                    let stage = if self.pending_runs.is_empty() {
                        "stopped"
                    } else {
                        "terminating_runs"
                    };
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("state"), Value::Str(String::from(state))),
                            (String::from("stage"), Value::Str(String::from(stage))),
                            (String::from("revoked_grants"), Value::U64(2)),
                            (String::from("suspended_missions"), Value::U64(1)),
                            (
                                String::from("pending_run_ids"),
                                Value::List(
                                    self.pending_runs.iter().map(|&r| Value::U64(r)).collect(),
                                ),
                            ),
                        ]),
                        audit_seq: 5,
                    })
                }
                _ => Err(RBusError::NotFound),
            }
        }
        fn grant_issue(&mut self, _payload: &GrantIssuePayload) -> Result<GrantId, RBusError> {
            Err(RBusError::Unsupported)
        }
        fn grant_revoke(&mut self, _id: GrantId) -> Result<(), RBusError> {
            Err(RBusError::Unsupported)
        }
        fn revoke_subject(&mut self, _subject: SubjectId) -> Result<u64, RBusError> {
            Err(RBusError::Unsupported)
        }
        fn grant_list(&mut self) -> Result<Vec<GrantRecord>, RBusError> {
            Ok(Vec::new())
        }
        fn audit_tail(&mut self, _max_entries: usize) -> Result<Vec<AuditEntry>, RBusError> {
            Ok(Vec::new())
        }
    }

    fn s(v: &str) -> String {
        v.to_string()
    }

    #[test]
    fn executes_agent_sessions_info_policy_and_stop_commands() {
        let mut rbus = MockAgentRBus::new();

        assert!(is_agent_session_subcommand(&[s("sessions")]));
        assert!(is_agent_session_subcommand(&[s("info"), s("3")]));
        assert!(is_agent_session_subcommand(&[s("policy")]));
        assert!(is_agent_session_subcommand(&[s("stop"), s("3")]));
        assert!(!is_agent_session_subcommand(&[s("/bin/bot.elf")]));

        let mut out = Vec::new();
        cmd_agent_session(&[s("sessions")], &mut rbus, &mut out).unwrap();
        let sessions_out = String::from_utf8(out).unwrap();
        assert!(sessions_out.contains("id=3 state=active kind=external_mcp name=claude pid=42"));
        assert!(sessions_out.contains("scopes=/work/alpha,service:mission"));

        let mut out = Vec::new();
        cmd_agent_session(&[s("info"), s("3")], &mut rbus, &mut out).unwrap();
        let info_out = String::from_utf8(out).unwrap();
        assert!(info_out.contains("session 3 (claude)"));
        assert!(info_out.contains("pairing: client=Claude Desktop code=PAIR-42"));
        assert!(info_out.contains("stage=terminating_runs"));
        assert!(info_out.contains("pending_runs=[55]"));
        assert_eq!(
            rbus.last_call
                .as_ref()
                .and_then(|c| c.arg("session_id"))
                .and_then(Value::as_u64),
            Some(3)
        );

        let mut out = Vec::new();
        cmd_agent_session(&[s("policy")], &mut rbus, &mut out).unwrap();
        let pol_out = String::from_utf8(out).unwrap();
        assert!(pol_out.contains("status=loaded rules=1"));
        assert!(pol_out.contains("[rule alpha]"));

        let mut out = Vec::new();
        cmd_agent_session(&[s("policy"), s("reload")], &mut rbus, &mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "policy reloaded: status=loaded rules=1\n"
        );

        rbus.policy_corrupt = true;
        let err =
            cmd_agent_session(&[s("policy"), s("reload")], &mut rbus, &mut Vec::new()).unwrap_err();
        assert!(err.contains("syntax error on line 4"));

        rbus.pending_runs = vec![55];
        let mut out = Vec::new();
        cmd_agent_session(&[s("stop"), s("3")], &mut rbus, &mut out).unwrap();
        let stop_out = String::from_utf8(out).unwrap();
        assert!(stop_out.contains("session 3 stopping stage=terminating_runs"));
        assert!(stop_out.contains("pending_runs=[55]"));

        rbus.pending_runs.clear();
        let mut out = Vec::new();
        cmd_agent_session(&[s("stop"), s("3")], &mut rbus, &mut out).unwrap();
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains("session 3 stopped stage=stopped")
        );
    }

    #[test]
    fn rejects_invalid_agent_session_subcommand_arguments() {
        let mut rbus = MockAgentRBus::new();
        assert!(cmd_agent_session(&[s("stop")], &mut rbus, &mut Vec::new()).is_err());
        assert!(cmd_agent_session(&[s("stop"), s("0")], &mut rbus, &mut Vec::new()).is_err());
        assert!(cmd_agent_session(&[s("info"), s("abc")], &mut rbus, &mut Vec::new()).is_err());
        assert!(cmd_agent_session(&[s("sessions"), s("x")], &mut rbus, &mut Vec::new()).is_err());
        assert!(cmd_agent_session(&[s("policy"), s("bad")], &mut rbus, &mut Vec::new()).is_err());

        rbus.available = false;
        assert!(cmd_agent_session(&[s("sessions")], &mut rbus, &mut Vec::new()).is_err());
    }
}
