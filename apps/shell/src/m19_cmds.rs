// SPDX-License-Identifier: Apache-2.0
//! M19 AI-Native shell commands: `branch`, `index`, `llm`, and `workflow`.

use alloc::{format, string::String, vec, vec::Vec};
use core::fmt::Write;
use rustic_sdk::rbus::{CallRequest, Value};

use crate::fs_cmds::resolve_path;
use crate::rbus_cmds::ShellRBus;

fn require_rbus(rbus: &impl ShellRBus) -> Result<(), String> {
    if rbus.available() {
        Ok(())
    } else {
        Err(String::from("error: rbus service unavailable"))
    }
}

/// Executes `branch <create|list|read|write|delete|diff|merge|discard> ...`.
pub fn cmd_branch(
    cwd: &str,
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    require_rbus(rbus)?;
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(String::from(
            "usage: branch <create|list|read|write|delete|diff|merge|discard> ...",
        ));
    };
    let rest = &args[1..];
    match sub {
        "create" => {
            if rest.is_empty() || rest.len() > 2 {
                return Err(String::from("usage: branch create <name> [scope]"));
            }
            let scope = if let Some(raw) = rest.get(1) {
                resolve_path(cwd, raw).map_err(|e| format!("branch create: {e}"))?
            } else {
                String::from("/work")
            };
            let req = CallRequest {
                service: String::from("branch"),
                action: String::from("create"),
                resource: scope.clone(),
                args: vec![
                    (String::from("name"), Value::Str(rest[0].clone())),
                    (String::from("scope"), Value::Str(scope)),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("branch create: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("branch create: {err}"));
            }
            let snap = resp
                .payload
                .get("base_snapshot")
                .and_then(Value::as_str)
                .unwrap_or("?");
            let line = format!("branch {} created base_snapshot={snap}\n", rest[0]);
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "list" => {
            let req = CallRequest {
                service: String::from("branch"),
                action: String::from("list"),
                resource: String::from("/work"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("branch list: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("branch list: {err}"));
            }
            let mut text = String::new();
            let list = resp
                .payload
                .get("branches")
                .and_then(Value::as_list)
                .unwrap_or(&[]);
            if list.is_empty() {
                let _ = writeln!(text, "(no branches)");
            } else {
                for item in list {
                    let name = item.get("name").and_then(Value::as_str).unwrap_or("?");
                    let state = item.get("state").and_then(Value::as_str).unwrap_or("?");
                    let changes = item.get("changes").and_then(Value::as_u64).unwrap_or(0);
                    let conflicts = item.get("conflicts").and_then(Value::as_u64).unwrap_or(0);
                    let scope = item.get("scope").and_then(Value::as_str).unwrap_or("/");
                    let _ = writeln!(
                        text,
                        "branch={name} state={state} scope={scope} changes={changes} conflicts={conflicts}"
                    );
                }
            }
            out.extend_from_slice(text.as_bytes());
            Ok(())
        }
        "read" => {
            if rest.len() != 2 {
                return Err(String::from("usage: branch read <branch> <path>"));
            }
            let path = resolve_path(cwd, &rest[1]).map_err(|e| format!("branch read: {e}"))?;
            let req = CallRequest {
                service: String::from("branch"),
                action: String::from("read"),
                resource: path.clone(),
                args: vec![
                    (String::from("branch"), Value::Str(rest[0].clone())),
                    (String::from("path"), Value::Str(path)),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("branch read: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("branch read: {err}"));
            }
            let src = resp
                .payload
                .get("source")
                .and_then(Value::as_str)
                .unwrap_or("?");
            let header = format!("source={src}\n");
            out.extend_from_slice(header.as_bytes());
            if let Some(Value::Str(s)) = resp.payload.get("content") {
                out.extend_from_slice(s.as_bytes());
                if !s.ends_with('\n') {
                    out.push(b'\n');
                }
            }
            Ok(())
        }
        "write" => {
            if rest.len() < 3 {
                return Err(String::from("usage: branch write <branch> <path> <text>"));
            }
            let path = resolve_path(cwd, &rest[1]).map_err(|e| format!("branch write: {e}"))?;
            let mut content = rest[2..].join(" ");
            content.push('\n');
            let req = CallRequest {
                service: String::from("branch"),
                action: String::from("write"),
                resource: path.clone(),
                args: vec![
                    (String::from("branch"), Value::Str(rest[0].clone())),
                    (String::from("path"), Value::Str(path.clone())),
                    (String::from("content"), Value::Str(content)),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("branch write: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("branch write: {err}"));
            }
            let count = resp
                .payload
                .get("staged_count")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let line = format!("staged {} in branch={} count={count}\n", path, rest[0]);
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "delete" => {
            if rest.len() != 2 {
                return Err(String::from("usage: branch delete <branch> <path>"));
            }
            let path = resolve_path(cwd, &rest[1]).map_err(|e| format!("branch delete: {e}"))?;
            let req = CallRequest {
                service: String::from("branch"),
                action: String::from("delete"),
                resource: path.clone(),
                args: vec![
                    (String::from("branch"), Value::Str(rest[0].clone())),
                    (String::from("path"), Value::Str(path.clone())),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("branch delete: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("branch delete: {err}"));
            }
            let line = format!("staged delete {} in branch={}\n", path, rest[0]);
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "diff" => {
            if rest.len() != 1 {
                return Err(String::from("usage: branch diff <branch>"));
            }
            let req = CallRequest {
                service: String::from("branch"),
                action: String::from("diff"),
                resource: String::from("/work"),
                args: vec![(String::from("branch"), Value::Str(rest[0].clone()))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("branch diff: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("branch diff: {err}"));
            }
            let conflicts = resp
                .payload
                .get("conflicts")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let mut text = format!("branch={} conflicts={conflicts}\n", rest[0]);
            if let Some(entries) = resp.payload.get("entries").and_then(Value::as_list) {
                for e in entries {
                    let kind = e.get("kind").and_then(Value::as_str).unwrap_or("?");
                    let path = e.get("path").and_then(Value::as_str).unwrap_or("?");
                    let bytes = e.get("bytes").and_then(Value::as_u64).unwrap_or(0);
                    let conflict =
                        u8::from(e.get("conflict").and_then(Value::as_bool).unwrap_or(false));
                    let _ = writeln!(text, "  {kind} {path} bytes={bytes} conflict={conflict}");
                }
            }
            out.extend_from_slice(text.as_bytes());
            Ok(())
        }
        "merge" => {
            if rest.len() != 1 {
                return Err(String::from("usage: branch merge <branch>"));
            }
            let req = CallRequest {
                service: String::from("branch"),
                action: String::from("merge"),
                resource: String::from("service:branch"),
                args: vec![(String::from("branch"), Value::Str(rest[0].clone()))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("branch merge: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("branch merge: {}: {err}", rest[0]));
            }
            let applied = resp
                .payload
                .get("applied")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let snap = resp
                .payload
                .get("merge_snapshot")
                .and_then(Value::as_str)
                .unwrap_or("?");
            let line = format!(
                "merged branch={} applied={applied} merge_snapshot={snap}\n",
                rest[0]
            );
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "discard" => {
            if rest.len() != 1 {
                return Err(String::from("usage: branch discard <branch>"));
            }
            let req = CallRequest {
                service: String::from("branch"),
                action: String::from("discard"),
                resource: String::from("/work"),
                args: vec![(String::from("branch"), Value::Str(rest[0].clone()))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus
                .call(&req)
                .map_err(|e| format!("branch discard: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("branch discard: {err}"));
            }
            let dropped = resp
                .payload
                .get("dropped_changes")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let line = format!("discarded branch={} dropped={dropped}\n", rest[0]);
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        _ => Err(format!("branch: unknown subcommand '{sub}'")),
    }
}

/// Executes `index <rebuild|search|stats> ...`.
pub fn cmd_index(
    cwd: &str,
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    require_rbus(rbus)?;
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(String::from("usage: index <rebuild|search|stats> ..."));
    };
    let rest = &args[1..];
    match sub {
        "rebuild" => {
            let path = if let Some(raw) = rest.first() {
                resolve_path(cwd, raw).map_err(|e| format!("index rebuild: {e}"))?
            } else {
                String::from("/work")
            };
            let req = CallRequest {
                service: String::from("index"),
                action: String::from("rebuild"),
                resource: path.clone(),
                args: vec![(String::from("path"), Value::Str(path.clone()))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("index rebuild: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("index rebuild: {err}"));
            }
            let docs = resp
                .payload
                .get("docs")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let terms = resp
                .payload
                .get("terms")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let line =
                format!("index rebuilt path={path} docs={docs} terms={terms} vault_excluded=1\n");
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "search" => {
            if rest.is_empty() {
                return Err(String::from("usage: index search <query> [path]"));
            }
            let (query, scope) = if rest.len() >= 2 && rest[rest.len() - 1].starts_with('/') {
                let p = resolve_path(cwd, &rest[rest.len() - 1])
                    .map_err(|e| format!("index search: {e}"))?;
                (rest[..rest.len() - 1].join(" "), p)
            } else {
                (rest.join(" "), String::from("/work"))
            };
            let req = CallRequest {
                service: String::from("index"),
                action: String::from("search"),
                resource: scope.clone(),
                args: vec![
                    (String::from("query"), Value::Str(query.clone())),
                    (String::from("path"), Value::Str(scope)),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("index search: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("index search: {err}"));
            }
            let hits = resp
                .payload
                .get("hits")
                .and_then(Value::as_list)
                .unwrap_or(&[]);
            let mut text = format!("hits={} query={query}\n", hits.len());
            for h in hits {
                let path = h.get("path").and_then(Value::as_str).unwrap_or("?");
                let score = h.get("score").and_then(Value::as_u64).unwrap_or(0);
                let line_no = h.get("line").and_then(Value::as_u64).unwrap_or(1);
                let snippet = h.get("snippet").and_then(Value::as_str).unwrap_or("");
                let _ = writeln!(text, "  score={score} {path}:{line_no} {snippet}");
            }
            out.extend_from_slice(text.as_bytes());
            Ok(())
        }
        "stats" => {
            let req = CallRequest {
                service: String::from("index"),
                action: String::from("stats"),
                resource: String::from("/work"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("index stats: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("index stats: {err}"));
            }
            let docs = resp
                .payload
                .get("docs")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let terms = resp
                .payload
                .get("terms")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let revs = resp
                .payload
                .get("revisions")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let line =
                format!("index docs={docs} terms={terms} revisions={revs} vault_excluded=1\n");
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        _ => Err(format!("index: unknown subcommand '{sub}'")),
    }
}

/// Executes `llm <info|ask> ...`.
pub fn cmd_llm(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    require_rbus(rbus)?;
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(String::from("usage: llm <info|ask> ..."));
    };
    let rest = &args[1..];
    match sub {
        "info" => {
            let req = CallRequest {
                service: String::from("llm"),
                action: String::from("info"),
                resource: String::from("service:llm"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("llm info: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("llm info: {err}"));
            }
            let attached = u8::from(
                resp.payload
                    .get("attached")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            );
            let connected = u8::from(
                resp.payload
                    .get("connected")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            );
            let transport = resp
                .payload
                .get("transport")
                .and_then(Value::as_str)
                .unwrap_or("none");
            let line =
                format!("llm attached={attached} connected={connected} transport={transport}\n");
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "ask" => {
            if rest.is_empty() {
                return Err(String::from("usage: llm ask <prompt>"));
            }
            let prompt = rest.join(" ").replace('"', "'");
            let body = format!(
                "{{\"model\":\"local-vsock\",\"messages\":[{{\"role\":\"user\",\"content\":\"{prompt}\"}}]}}"
            );
            let req = CallRequest {
                service: String::from("llm"),
                action: String::from("complete"),
                resource: String::from("service:llm"),
                args: vec![(String::from("body"), Value::Str(body))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("llm ask: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("llm ask: {err}"));
            }
            let transport = resp
                .payload
                .get("transport")
                .and_then(Value::as_str)
                .unwrap_or("vsock");
            let reply_body = resp
                .payload
                .get("body")
                .and_then(Value::as_str)
                .unwrap_or("");
            let line = format!("llm transport={transport} body={reply_body}\n");
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        _ => Err(format!("llm: unknown subcommand '{sub}'")),
    }
}

/// Executes `workflow <add-rule|del-rule|list|events|run-plan> ...`.
pub fn cmd_workflow(
    cwd: &str,
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    require_rbus(rbus)?;
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(String::from(
            "usage: workflow <add-rule|del-rule|list|events|run-plan|define|defs|run|runs> ...",
        ));
    };
    let rest = &args[1..];
    match sub {
        "add-rule" => {
            if rest.len() < 3 || rest.len() > 4 {
                return Err(String::from(
                    "usage: workflow add-rule <name> <path_prefix> <log|stage> [branch]",
                ));
            }
            let path =
                resolve_path(cwd, &rest[1]).map_err(|e| format!("workflow add-rule: {e}"))?;
            let mut req_args = vec![
                (String::from("name"), Value::Str(rest[0].clone())),
                (String::from("path"), Value::Str(path.clone())),
                (String::from("action"), Value::Str(rest[2].clone())),
            ];
            if let Some(br) = rest.get(3) {
                req_args.push((String::from("branch"), Value::Str(br.clone())));
            }
            let req = CallRequest {
                service: String::from("workflow"),
                action: String::from("add_rule"),
                resource: path.clone(),
                args: req_args,
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus
                .call(&req)
                .map_err(|e| format!("workflow add-rule: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("workflow add-rule: {err}"));
            }
            let line = format!(
                "workflow rule {} added path={path} action={}\n",
                rest[0], rest[2]
            );
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "del-rule" => {
            if rest.len() != 1 {
                return Err(String::from("usage: workflow del-rule <name>"));
            }
            let req = CallRequest {
                service: String::from("workflow"),
                action: String::from("del_rule"),
                resource: String::from("/work"),
                args: vec![(String::from("name"), Value::Str(rest[0].clone()))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus
                .call(&req)
                .map_err(|e| format!("workflow del-rule: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("workflow del-rule: {err}"));
            }
            let line = format!("workflow rule {} deleted\n", rest[0]);
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "list" => {
            let req = CallRequest {
                service: String::from("workflow"),
                action: String::from("list"),
                resource: String::from("/work"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("workflow list: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("workflow list: {err}"));
            }
            let mut text = String::new();
            let rules = resp
                .payload
                .get("rules")
                .and_then(Value::as_list)
                .unwrap_or(&[]);
            if rules.is_empty() {
                let _ = writeln!(text, "(no workflow rules)");
            } else {
                for r in rules {
                    let name = r.get("name").and_then(Value::as_str).unwrap_or("?");
                    let path = r.get("path").and_then(Value::as_str).unwrap_or("?");
                    let action = r.get("action").and_then(Value::as_str).unwrap_or("?");
                    let triggers = r.get("triggers").and_then(Value::as_u64).unwrap_or(0);
                    let _ = writeln!(
                        text,
                        "rule={name} path={path} action={action} triggers={triggers}"
                    );
                }
            }
            out.extend_from_slice(text.as_bytes());
            Ok(())
        }
        "events" => {
            let req = CallRequest {
                service: String::from("workflow"),
                action: String::from("events"),
                resource: String::from("/work"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus
                .call(&req)
                .map_err(|e| format!("workflow events: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("workflow events: {err}"));
            }
            let mut text = String::new();
            let events = resp
                .payload
                .get("events")
                .and_then(Value::as_list)
                .unwrap_or(&[]);
            if events.is_empty() {
                let _ = writeln!(text, "(no workflow events)");
            } else {
                for e in events {
                    let seq = e.get("seq").and_then(Value::as_u64).unwrap_or(0);
                    let kind = e.get("kind").and_then(Value::as_str).unwrap_or("?");
                    let rule = e.get("rule").and_then(Value::as_str).unwrap_or("?");
                    let path = e.get("path").and_then(Value::as_str).unwrap_or("?");
                    let detail = e.get("detail").and_then(Value::as_str).unwrap_or("");
                    let _ = writeln!(text, "#{seq} [{kind}] {rule} {path} {detail}");
                }
            }
            out.extend_from_slice(text.as_bytes());
            Ok(())
        }
        "run-plan" => {
            if rest.len() < 4 {
                return Err(String::from(
                    "usage: workflow run-plan <name> <branch> <query> <out_path> [content...]",
                ));
            }
            let out_path =
                resolve_path(cwd, &rest[3]).map_err(|e| format!("workflow run-plan: {e}"))?;
            let content = if rest.len() > 4 {
                format!("{}\n", rest[4..].join(" "))
            } else {
                format!("plan={} query={}\n", rest[0], rest[2])
            };
            let steps = Value::List(vec![
                Value::Map(vec![
                    (String::from("op"), Value::Str(String::from("index.search"))),
                    (String::from("query"), Value::Str(rest[2].clone())),
                ]),
                Value::Map(vec![
                    (String::from("op"), Value::Str(String::from("branch.write"))),
                    (String::from("path"), Value::Str(out_path)),
                    (String::from("content"), Value::Str(content)),
                ]),
                Value::Map(vec![(
                    String::from("op"),
                    Value::Str(String::from("branch.diff")),
                )]),
            ]);
            let req = CallRequest {
                service: String::from("workflow"),
                action: String::from("run_plan"),
                resource: String::from("/work"),
                args: vec![
                    (String::from("name"), Value::Str(rest[0].clone())),
                    (String::from("branch"), Value::Str(rest[1].clone())),
                    (String::from("steps"), steps),
                    (String::from("max_steps"), Value::U64(4)),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus
                .call(&req)
                .map_err(|e| format!("workflow run-plan: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("workflow run-plan: {err}"));
            }
            let executed = resp
                .payload
                .get("steps_executed")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let changes = resp
                .payload
                .get("changes")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let line = format!(
                "plan {} branch={} steps={executed} changes={changes}\n",
                rest[0], rest[1]
            );
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "define" => crate::m63_cmds::cmd_workflow_define(cwd, rest, rbus, out),
        "defs" => crate::m63_cmds::cmd_workflow_defs(rbus, out),
        "run" => crate::m63_cmds::cmd_workflow_run(rest, rbus, out),
        "runs" => crate::m63_cmds::cmd_workflow_runs(rbus, out),
        _ => Err(format!("workflow: unknown subcommand '{sub}'")),
    }
}
