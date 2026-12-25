// SPDX-License-Identifier: Apache-2.0
//! M61 shell commands for CoW Mission Sandboxes & Transactional Agent Branches (`mission`).

use alloc::{format, string::String, vec, vec::Vec};
use core::fmt::Write;
use rustic_sdk::rbus::{CallRequest, Value};

use crate::{fs_cmds::resolve_path, m4_cmds::call_error_detail, rbus_cmds::ShellRBus};

const USAGE: &str = "usage: mission <create <title> <pid> [scope] [max_steps] [deny|allow_host <host> <port>] | list | step <id> <write|delete|read> <path> [content...] | diff <id> | merge <id> | rollback <id>>";

pub(crate) fn cmd_mission(
    cwd: &str,
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(String::from(USAGE));
    };
    let rest = &args[1..];
    match sub {
        "create" => cmd_mission_create(cwd, rest, rbus, out),
        "list" => cmd_mission_list(rest, rbus, out),
        "step" => cmd_mission_step(cwd, rest, rbus, out),
        "diff" => cmd_mission_diff(rest, rbus, out),
        "merge" => cmd_mission_merge(rest, rbus, out),
        "rollback" => cmd_mission_rollback(rest, rbus, out),
        _ => Err(String::from(USAGE)),
    }
}

fn mission_call(action: &str, args: Vec<(String, Value)>) -> CallRequest {
    CallRequest {
        service: String::from("mission"),
        action: String::from(action),
        resource: String::from("service:mission"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

fn cmd_mission_create(
    cwd: &str,
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if rest.len() < 2 {
        return Err(String::from(
            "usage: mission create <title> <pid> [scope] [max_steps] [deny|allow_host <host> <port>]",
        ));
    }
    let title = rest[0].clone();
    let pid = rest[1]
        .parse::<u64>()
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| format!("mission create: invalid pid '{}'", rest[1]))?;
    let scope = match rest.get(2) {
        Some(s) => {
            resolve_path(cwd, s).map_err(|_| format!("mission create: invalid scope '{s}'"))?
        }
        None => String::from("/work"),
    };
    let max_steps = match rest.get(3) {
        Some(raw) => raw
            .parse::<u64>()
            .ok()
            .filter(|&n| n > 0)
            .ok_or_else(|| format!("mission create: invalid max_steps '{raw}'"))?,
        None => 16,
    };

    let mut args = vec![
        (String::from("title"), Value::Str(title)),
        (String::from("subject_pid"), Value::U64(pid)),
        (String::from("scope"), Value::Str(scope)),
        (String::from("max_steps"), Value::U64(max_steps)),
    ];

    if let Some(egress) = rest.get(4).map(String::as_str) {
        match egress {
            "deny" => {
                args.push((
                    String::from("egress_policy"),
                    Value::Str(String::from("deny")),
                ));
            }
            "allow_host" => {
                let host = rest.get(5).ok_or_else(|| {
                    String::from("mission create: allow_host requires <host> <port>")
                })?;
                let port = rest
                    .get(6)
                    .and_then(|p| p.parse::<u64>().ok())
                    .ok_or_else(|| String::from("mission create: invalid allow_host port"))?;
                args.push((
                    String::from("egress_policy"),
                    Value::Str(String::from("allow_host")),
                ));
                args.push((String::from("egress_host"), Value::Str(host.clone())));
                args.push((String::from("egress_port"), Value::U64(port)));
            }
            other => {
                return Err(format!("mission create: invalid egress policy '{other}'"));
            }
        }
    }

    let resp = rbus
        .call(&mission_call("create", args))
        .map_err(|e| format!("mission create: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("mission create: {}", call_error_detail(&resp, err)));
    }
    let id = resp
        .payload
        .get("mission_id")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let br = resp
        .payload
        .get("display_branch")
        .and_then(Value::as_str)
        .unwrap_or("mission/?");
    let snap = resp
        .payload
        .get("base_snapshot")
        .and_then(Value::as_str)
        .unwrap_or("");
    let egress = resp
        .payload
        .get("egress_policy")
        .and_then(Value::as_str)
        .unwrap_or("deny");
    let grants = resp
        .payload
        .get("grant_ids")
        .and_then(Value::as_list)
        .map_or(0, <[Value]>::len);
    let line = format!(
        "mission created id={id} branch={br} pid={pid} max_steps={max_steps} egress={egress} grants={grants} snap={snap}\n"
    );
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

fn cmd_mission_list(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !rest.is_empty() {
        return Err(String::from("usage: mission list"));
    }
    let resp = rbus
        .call(&mission_call("list", Vec::new()))
        .map_err(|e| format!("mission list: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("mission list: {}", call_error_detail(&resp, err)));
    }
    let mut text = String::new();
    let list = resp
        .payload
        .get("missions")
        .and_then(Value::as_list)
        .unwrap_or(&[]);
    if list.is_empty() {
        text.push_str("(no missions)\n");
    } else {
        for m in list {
            let id = m.get("mission_id").and_then(Value::as_u64).unwrap_or(0);
            let state = m.get("state").and_then(Value::as_str).unwrap_or("?");
            let title = m.get("title").and_then(Value::as_str).unwrap_or("?");
            let pid = m.get("subject_pid").and_then(Value::as_u64).unwrap_or(0);
            let used = m.get("steps_used").and_then(Value::as_u64).unwrap_or(0);
            let max = m.get("max_steps").and_then(Value::as_u64).unwrap_or(0);
            let chg = m.get("changes").and_then(Value::as_u64).unwrap_or(0);
            let conf = m.get("conflicts").and_then(Value::as_u64).unwrap_or(0);
            let egress = m
                .get("egress_policy")
                .and_then(Value::as_str)
                .unwrap_or("deny");
            let grants = m.get("active_grants").and_then(Value::as_u64).unwrap_or(0);
            let _ = writeln!(
                text,
                "#{id} [{state}] {title} pid={pid} steps={used}/{max} changes={chg} conflicts={conf} egress={egress} grants={grants}"
            );
        }
    }
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

fn cmd_mission_step(
    cwd: &str,
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if rest.len() < 3 {
        return Err(String::from(
            "usage: mission step <id> <write|delete|read> <path> [content...]",
        ));
    }
    let id = rest[0]
        .parse::<u64>()
        .ok()
        .filter(|&n| n > 0)
        .ok_or_else(|| format!("mission step: invalid id '{}'", rest[0]))?;
    let op = rest[1].as_str();
    let path = resolve_path(cwd, &rest[2])
        .map_err(|_| format!("mission step: invalid path '{}'", rest[2]))?;
    let mut args = vec![
        (String::from("mission_id"), Value::U64(id)),
        (String::from("op"), Value::Str(String::from(op))),
        (String::from("path"), Value::Str(path.clone())),
    ];
    if op == "write" {
        if rest.len() < 4 {
            return Err(String::from("mission step write: missing content"));
        }
        let raw_content = rest[3..].join(" ").replace("\\n", "\n");
        args.push((String::from("content"), Value::Str(raw_content)));
    }
    let resp = rbus
        .call(&mission_call("step", args))
        .map_err(|e| format!("mission step: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("mission step: {}", call_error_detail(&resp, err)));
    }
    if op == "read" {
        let src = resp
            .payload
            .get("source")
            .and_then(Value::as_str)
            .unwrap_or("?");
        let body = resp
            .payload
            .get("content")
            .and_then(Value::as_str)
            .unwrap_or("");
        let line = format!("[{src}] {path}\n{body}\n");
        out.extend_from_slice(line.as_bytes());
    } else {
        let used = resp
            .payload
            .get("steps_used")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let max = resp
            .payload
            .get("max_steps")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let staged = resp
            .payload
            .get("staged_count")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let line = format!(
            "mission step ok id={id} op={op} path={path} steps={used}/{max} staged={staged}\n"
        );
        out.extend_from_slice(line.as_bytes());
    }
    Ok(())
}

fn cmd_mission_diff(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if rest.len() != 1 {
        return Err(String::from("usage: mission diff <id>"));
    }
    let id = rest[0]
        .parse::<u64>()
        .ok()
        .filter(|&n| n > 0)
        .ok_or_else(|| format!("mission diff: invalid id '{}'", rest[0]))?;
    let resp = rbus
        .call(&mission_call(
            "diff",
            vec![(String::from("mission_id"), Value::U64(id))],
        ))
        .map_err(|e| format!("mission diff: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("mission diff: {}", call_error_detail(&resp, err)));
    }
    let mut text = String::new();
    let br = resp
        .payload
        .get("display_branch")
        .and_then(Value::as_str)
        .unwrap_or("mission/?");
    let conf = resp
        .payload
        .get("conflicts")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let _ = writeln!(text, "diff {br} conflicts={conf}");
    if let Some(files) = resp.payload.get("files").and_then(Value::as_list) {
        for f in files {
            let path = f.get("path").and_then(Value::as_str).unwrap_or("?");
            let kind = f.get("kind").and_then(Value::as_str).unwrap_or("?");
            let add = f.get("added_lines").and_then(Value::as_u64).unwrap_or(0);
            let rem = f.get("removed_lines").and_then(Value::as_u64).unwrap_or(0);
            let _ = writeln!(text, "--- {path} [{kind}] (+{add} -{rem})");
            if let Some(rows) = f.get("rows").and_then(Value::as_list) {
                for r in rows {
                    let rk = r.get("kind").and_then(Value::as_str).unwrap_or("same");
                    let l = r.get("left").and_then(Value::as_str).unwrap_or("");
                    let rr = r.get("right").and_then(Value::as_str).unwrap_or("");
                    match rk {
                        "del" => {
                            let _ = writeln!(text, "  - {l}");
                        }
                        "add" => {
                            let _ = writeln!(text, "  + {rr}");
                        }
                        "chg" => {
                            let _ = writeln!(text, "  - {l}");
                            let _ = writeln!(text, "  + {rr}");
                        }
                        _ => {
                            let _ = writeln!(text, "    {l}");
                        }
                    }
                }
            }
        }
    }
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

fn cmd_mission_merge(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if rest.len() != 1 {
        return Err(String::from("usage: mission merge <id>"));
    }
    let id = rest[0]
        .parse::<u64>()
        .ok()
        .filter(|&n| n > 0)
        .ok_or_else(|| format!("mission merge: invalid id '{}'", rest[0]))?;
    let resp = rbus
        .call(&mission_call(
            "merge",
            vec![(String::from("mission_id"), Value::U64(id))],
        ))
        .map_err(|e| format!("mission merge: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("mission merge: {}", call_error_detail(&resp, err)));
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
        .unwrap_or("");
    let revoked = resp
        .payload
        .get("revoked_grants")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let line =
        format!("mission merged id={id} applied={applied} revoked_grants={revoked} snap={snap}\n");
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

fn cmd_mission_rollback(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if rest.len() != 1 {
        return Err(String::from("usage: mission rollback <id>"));
    }
    let id = rest[0]
        .parse::<u64>()
        .ok()
        .filter(|&n| n > 0)
        .ok_or_else(|| format!("mission rollback: invalid id '{}'", rest[0]))?;
    let resp = rbus
        .call(&mission_call(
            "rollback",
            vec![(String::from("mission_id"), Value::U64(id))],
        ))
        .map_err(|e| format!("mission rollback: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!(
            "mission rollback: {}",
            call_error_detail(&resp, err)
        ));
    }
    let mode = resp
        .payload
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("?");
    let snap = resp
        .payload
        .get("restored_snapshot")
        .and_then(Value::as_str)
        .unwrap_or("");
    let revoked = resp
        .payload
        .get("revoked_grants")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let line =
        format!("mission rolled_back id={id} mode={mode} revoked_grants={revoked} snap={snap}\n");
    out.extend_from_slice(line.as_bytes());
    Ok(())
}
