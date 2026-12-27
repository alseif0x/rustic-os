// SPDX-License-Identifier: Apache-2.0
//! Shell commands for persistent RusticFS-backed CoW Missions (`mission`).

use alloc::{format, string::String, vec, vec::Vec};
use core::fmt::Write;
use rustic_sdk::rbus::{CallRequest, Value};

use crate::{fs_cmds::resolve_path, m4_cmds::call_error_detail, rbus_cmds::ShellRBus};

const USAGE: &str = "usage: mission <open|create|list|status|step|write|read|delete|diff|submit|request-changes|merge|refresh|undo|rollback|discard|abandon|suspend|resume|reconcile> ...";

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
        "open" => cmd_mission_open(cwd, rest, rbus, out),
        "create" => cmd_mission_create(cwd, rest, rbus, out),
        "list" => cmd_mission_list(rest, rbus, out),
        "status" => cmd_mission_status(rest, rbus, out),
        "step" => cmd_mission_step(cwd, rest, rbus, out),
        "write" => cmd_mission_write(cwd, rest, rbus, out),
        "read" => cmd_mission_read(cwd, rest, rbus, out),
        "delete" => cmd_mission_delete(cwd, rest, rbus, out),
        "diff" => cmd_mission_diff(rest, rbus, out),
        "submit" => cmd_mission_submit(rest, rbus, out),
        "request-changes" | "request_changes" => cmd_mission_request_changes(rest, rbus, out),
        "merge" => cmd_mission_merge(rest, rbus, out),
        "refresh" => cmd_mission_refresh(rest, rbus, out),
        "undo" => cmd_mission_undo(rest, rbus, out),
        "rollback" => cmd_mission_rollback(rest, rbus, out),
        "discard" | "abandon" => cmd_mission_discard(rest, rbus, out),
        "suspend" => cmd_mission_suspend(rest, rbus, out),
        "resume" => cmd_mission_resume(rest, rbus, out),
        "reconcile" => cmd_mission_reconcile(rest, rbus, out),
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

fn target_arg(raw: &str) -> (String, Value) {
    if let Ok(id) = raw.parse::<u64>()
        && id > 0
    {
        (String::from("mission_id"), Value::U64(id))
    } else {
        (String::from("name"), Value::Str(String::from(raw)))
    }
}

fn cmd_mission_open(
    cwd: &str,
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if rest.is_empty() || rest.len() > 4 {
        return Err(String::from(
            "usage: mission open <name> [scope] [pid] [max_steps]",
        ));
    }
    let name = rest[0].clone();
    let scope = match rest.get(1) {
        Some(s) => {
            resolve_path(cwd, s).map_err(|_| format!("mission open: invalid scope '{s}'"))?
        }
        None => String::from("/work"),
    };
    let mut args = vec![
        (String::from("name"), Value::Str(name.clone())),
        (String::from("scope"), Value::Str(scope.clone())),
    ];
    if let Some(raw_pid) = rest.get(2) {
        let pid = raw_pid
            .parse::<u64>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| format!("mission open: invalid pid '{raw_pid}'"))?;
        args.push((String::from("subject_pid"), Value::U64(pid)));
    }
    if let Some(raw_steps) = rest.get(3) {
        let max_steps = raw_steps
            .parse::<u64>()
            .ok()
            .filter(|&n| n > 0)
            .ok_or_else(|| format!("mission open: invalid max_steps '{raw_steps}'"))?;
        args.push((String::from("max_steps"), Value::U64(max_steps)));
    }
    let resp = rbus
        .call(&mission_call("open", args))
        .map_err(|e| format!("mission open: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("mission open: {}", call_error_detail(&resp, err)));
    }
    let id = resp
        .payload
        .get("mission_id")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let bid = resp
        .payload
        .get("branch_id")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let br = resp
        .payload
        .get("branch")
        .and_then(Value::as_str)
        .unwrap_or("/missions/?");
    let line =
        format!("mission opened id={id} branch_id={bid} branch={br} name={name} scope={scope}\n");
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

fn cmd_mission_create(
    cwd: &str,
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if rest.is_empty() {
        return Err(String::from(
            "usage: mission create <title> [pid] [scope] [max_steps] [deny|allow_host <host> <port>]",
        ));
    }
    // Ergonomic form: `mission create <name>` or `mission create <name> <scope>` (non-numeric 2nd arg).
    if rest.len() == 1 || (rest.len() == 2 && rest[1].parse::<u64>().is_err()) {
        return cmd_mission_open(cwd, rest, rbus, out);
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
    let bid = resp
        .payload
        .get("branch_id")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let br = resp
        .payload
        .get("display_branch")
        .and_then(Value::as_str)
        .unwrap_or("mission/?");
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
        "mission created id={id} branch_id={bid} branch={br} pid={pid} max_steps={max_steps} egress={egress} grants={grants}\n"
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
            let bid = m.get("branch_id").and_then(Value::as_u64).unwrap_or(0);
            let state = m.get("state").and_then(Value::as_str).unwrap_or("?");
            let title = m.get("title").and_then(Value::as_str).unwrap_or("?");
            let pid = m.get("subject_pid").and_then(Value::as_u64).unwrap_or(0);
            let used = m.get("steps_used").and_then(Value::as_u64).unwrap_or(0);
            let max = m.get("max_steps").and_then(Value::as_u64).unwrap_or(0);
            let chg = m.get("changes").and_then(Value::as_u64).unwrap_or(0);
            let conf = m.get("conflicts").and_then(Value::as_u64).unwrap_or(0);
            let rec = m
                .get("reconcile_status")
                .and_then(Value::as_str)
                .unwrap_or("ok");
            let _ = writeln!(
                text,
                "#{id} [{state}] {title} branch=/missions/{bid} pid={pid} steps={used}/{max} changes={chg} conflicts={conf} reconcile={rec}"
            );
        }
    }
    if let Some(orphans) = resp.payload.get("orphans").and_then(Value::as_list) {
        for o in orphans {
            let bid = o.get("branch_id").and_then(Value::as_u64).unwrap_or(0);
            let scope = o.get("scope").and_then(Value::as_str).unwrap_or("/");
            let st = o.get("state").and_then(Value::as_str).unwrap_or("?");
            let _ = writeln!(
                text,
                "orphan branch=/missions/{bid} scope={scope} state={st}"
            );
        }
    }
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

fn cmd_mission_status(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if rest.len() != 1 {
        return Err(String::from("usage: mission status <id|name>"));
    }
    let resp = rbus
        .call(&mission_call("status", vec![target_arg(&rest[0])]))
        .map_err(|e| format!("mission status: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("mission status: {}", call_error_detail(&resp, err)));
    }
    let p = &resp.payload;
    let id = p.get("mission_id").and_then(Value::as_u64).unwrap_or(0);
    let bid = p.get("branch_id").and_then(Value::as_u64).unwrap_or(0);
    let name = p.get("name").and_then(Value::as_str).unwrap_or("?");
    let state = p.get("state").and_then(Value::as_str).unwrap_or("?");
    let scope = p.get("scope").and_then(Value::as_str).unwrap_or("/");
    let chg = p.get("changes").and_then(Value::as_u64).unwrap_or(0);
    let conf = p.get("conflicts").and_then(Value::as_u64).unwrap_or(0);
    let rec = p
        .get("reconcile_status")
        .and_then(Value::as_str)
        .unwrap_or("ok");
    let blocks = p.get("own_blocks").and_then(Value::as_u64).unwrap_or(0);
    let digest = p.get("review_digest").and_then(Value::as_str).unwrap_or("");
    let line = if digest.is_empty() {
        format!(
            "mission id={id} name={name} state={state} branch=/missions/{bid} scope={scope} changes={chg} conflicts={conf} own_blocks={blocks} reconcile={rec}\n"
        )
    } else {
        format!(
            "mission id={id} name={name} state={state} branch=/missions/{bid} scope={scope} changes={chg} conflicts={conf} own_blocks={blocks} reconcile={rec} digest={digest}\n"
        )
    };
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

fn run_step(
    cwd: &str,
    target: &str,
    op: &str,
    raw_path: &str,
    content: Option<String>,
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let path = resolve_path(cwd, raw_path)
        .map_err(|_| format!("mission {op}: invalid path '{raw_path}'"))?;
    let mut args = vec![
        target_arg(target),
        (String::from("op"), Value::Str(String::from(op))),
        (String::from("path"), Value::Str(path.clone())),
    ];
    if let Some(body) = content {
        args.push((String::from("content"), Value::Str(body)));
    }
    let resp = rbus
        .call(&mission_call("step", args))
        .map_err(|e| format!("mission {op}: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("mission {op}: {}", call_error_detail(&resp, err)));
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
        let mut line = format!("source={src}\n{body}");
        if !line.ends_with('\n') {
            line.push('\n');
        }
        out.extend_from_slice(line.as_bytes());
    } else {
        let id = resp
            .payload
            .get("mission_id")
            .and_then(Value::as_u64)
            .unwrap_or(0);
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

fn cmd_mission_step(
    cwd: &str,
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if rest.len() < 3 {
        return Err(String::from(
            "usage: mission step <id|name> <write|delete|read> <path> [content...]",
        ));
    }
    let op = rest[1].as_str();
    let content = if op == "write" {
        if rest.len() < 4 {
            return Err(String::from("mission step write: missing content"));
        }
        Some(rest[3..].join(" ").replace("\\n", "\n"))
    } else {
        None
    };
    run_step(cwd, &rest[0], op, &rest[2], content, rbus, out)
}

fn cmd_mission_write(
    cwd: &str,
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if rest.len() < 3 {
        return Err(String::from(
            "usage: mission write <id|name> <path> <content...>",
        ));
    }
    let mut body = rest[2..].join(" ").replace("\\n", "\n");
    if !body.ends_with('\n') {
        body.push('\n');
    }
    run_step(cwd, &rest[0], "write", &rest[1], Some(body), rbus, out)
}

fn cmd_mission_read(
    cwd: &str,
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if rest.len() != 2 {
        return Err(String::from("usage: mission read <id|name> <path>"));
    }
    run_step(cwd, &rest[0], "read", &rest[1], None, rbus, out)
}

fn cmd_mission_delete(
    cwd: &str,
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if rest.len() != 2 {
        return Err(String::from("usage: mission delete <id|name> <path>"));
    }
    run_step(cwd, &rest[0], "delete", &rest[1], None, rbus, out)
}

fn cmd_mission_diff(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if rest.len() != 1 {
        return Err(String::from("usage: mission diff <id|name>"));
    }
    let resp = rbus
        .call(&mission_call("diff", vec![target_arg(&rest[0])]))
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
    let digest = resp
        .payload
        .get("review_digest")
        .and_then(Value::as_str)
        .unwrap_or("");
    let _ = writeln!(text, "diff {br} conflicts={conf} digest={digest}");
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

fn cmd_mission_submit(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if rest.is_empty() {
        return Err(String::from("usage: mission submit <id|name> [comment...]"));
    }
    let mut args = vec![target_arg(&rest[0])];
    if rest.len() > 1 {
        args.push((String::from("comment"), Value::Str(rest[1..].join(" "))));
    }
    let resp = rbus
        .call(&mission_call("submit", args))
        .map_err(|e| format!("mission submit: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("mission submit: {}", call_error_detail(&resp, err)));
    }
    let id = resp
        .payload
        .get("mission_id")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let digest = resp
        .payload
        .get("review_digest")
        .and_then(Value::as_str)
        .unwrap_or("");
    let files = resp
        .payload
        .get("files")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let bytes = resp
        .payload
        .get("bytes")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let line = format!("mission submitted id={id} files={files} bytes={bytes} digest={digest}\n");
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

fn cmd_mission_request_changes(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if rest.is_empty() {
        return Err(String::from(
            "usage: mission request-changes <id|name> [comment...]",
        ));
    }
    let mut args = vec![target_arg(&rest[0])];
    if rest.len() > 1 {
        args.push((String::from("comment"), Value::Str(rest[1..].join(" "))));
    }
    let resp = rbus
        .call(&mission_call("request_changes", args))
        .map_err(|e| format!("mission request-changes: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!(
            "mission request-changes: {}",
            call_error_detail(&resp, err)
        ));
    }
    let id = resp
        .payload
        .get("mission_id")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let line = format!("mission reopened id={id} state=open\n");
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

fn cmd_mission_merge(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if rest.len() != 2 || rest[1].trim().is_empty() {
        return Err(String::from(
            "usage: mission merge <id|name> <expected_review_digest>\nrun `mission diff <id|name>` or `mission status <id|name>` first and pass the reviewed digest",
        ));
    }
    let dig = rest[1].trim();
    let args = vec![
        target_arg(&rest[0]),
        (
            String::from("expected_review_digest"),
            Value::Str(String::from(dig)),
        ),
        (
            String::from("expected_digest"),
            Value::Str(String::from(dig)),
        ),
    ];
    let resp = rbus
        .call(&mission_call("merge", args))
        .map_err(|e| format!("mission merge: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("mission merge: {}", call_error_detail(&resp, err)));
    }
    let id = resp
        .payload
        .get("mission_id")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let applied = resp
        .payload
        .get("applied")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let revoked = resp
        .payload
        .get("revoked_grants")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let line = format!("mission merged id={id} applied={applied} revoked_grants={revoked}\n");
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

fn cmd_mission_refresh(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if rest.len() != 1 {
        return Err(String::from("usage: mission refresh <id|name>"));
    }
    let resp = rbus
        .call(&mission_call("refresh", vec![target_arg(&rest[0])]))
        .map_err(|e| format!("mission refresh: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!(
            "mission refresh: {}",
            call_error_detail(&resp, err)
        ));
    }
    let id = resp
        .payload
        .get("mission_id")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let gen_u64 = resp
        .payload
        .get("generation")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let line = format!("mission refreshed id={id} generation={gen_u64}\n");
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

fn cmd_mission_undo(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if rest.len() != 1 {
        return Err(String::from("usage: mission undo <id|name>"));
    }
    let resp = rbus
        .call(&mission_call("undo", vec![target_arg(&rest[0])]))
        .map_err(|e| format!("mission undo: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("mission undo: {}", call_error_detail(&resp, err)));
    }
    let id = resp
        .payload
        .get("mission_id")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let line = format!("mission undone id={id} state=undone\n");
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

fn cmd_mission_rollback(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if rest.len() != 1 {
        return Err(String::from("usage: mission rollback <id|name>"));
    }
    let resp = rbus
        .call(&mission_call("rollback", vec![target_arg(&rest[0])]))
        .map_err(|e| format!("mission rollback: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!(
            "mission rollback: {}",
            call_error_detail(&resp, err)
        ));
    }
    let id = resp
        .payload
        .get("mission_id")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let mode = resp
        .payload
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("?");
    let revoked = resp
        .payload
        .get("revoked_grants")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let line = format!("mission rolled_back id={id} mode={mode} revoked_grants={revoked}\n");
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

fn cmd_mission_discard(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if rest.len() != 1 {
        return Err(String::from("usage: mission discard <id|name>"));
    }
    let resp = rbus
        .call(&mission_call("discard", vec![target_arg(&rest[0])]))
        .map_err(|e| format!("mission discard: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!(
            "mission discard: {}",
            call_error_detail(&resp, err)
        ));
    }
    let id = resp
        .payload
        .get("mission_id")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let dropped = resp
        .payload
        .get("dropped_changes")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let line = format!("mission discarded id={id} dropped={dropped}\n");
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

fn cmd_mission_suspend(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if rest.is_empty() {
        return Err(String::from(
            "usage: mission suspend <id|name> [comment...]",
        ));
    }
    let mut args = vec![target_arg(&rest[0])];
    if rest.len() > 1 {
        args.push((String::from("comment"), Value::Str(rest[1..].join(" "))));
    }
    let resp = rbus
        .call(&mission_call("suspend", args))
        .map_err(|e| format!("mission suspend: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!(
            "mission suspend: {}",
            call_error_detail(&resp, err)
        ));
    }
    let id = resp
        .payload
        .get("mission_id")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let line = format!("mission suspended id={id}\n");
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

fn cmd_mission_resume(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if rest.is_empty() || rest.len() > 2 {
        return Err(String::from("usage: mission resume <id|name> [pid]"));
    }
    let mut args = vec![target_arg(&rest[0])];
    if let Some(raw_pid) = rest.get(1) {
        let pid = raw_pid
            .parse::<u64>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| format!("mission resume: invalid pid '{raw_pid}'"))?;
        args.push((String::from("subject_pid"), Value::U64(pid)));
    }
    let resp = rbus
        .call(&mission_call("resume", args))
        .map_err(|e| format!("mission resume: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("mission resume: {}", call_error_detail(&resp, err)));
    }
    let id = resp
        .payload
        .get("mission_id")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let line = format!("mission resumed id={id} state=open\n");
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

fn cmd_mission_reconcile(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !rest.is_empty() {
        return Err(String::from("usage: mission reconcile"));
    }
    let resp = rbus
        .call(&mission_call("reconcile", Vec::new()))
        .map_err(|e| format!("mission reconcile: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!(
            "mission reconcile: {}",
            call_error_detail(&resp, err)
        ));
    }
    let p = &resp.payload;
    let mm = p
        .get("mismatches")
        .and_then(Value::as_list)
        .map_or(0, <[Value]>::len);
    let orph = p
        .get("orphans")
        .and_then(Value::as_list)
        .map_or(0, <[Value]>::len);
    let line = format!("mission reconcile ok mismatches={mm} orphans={orph}\n");
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustic_sdk::rbus::{
        AuditEntry, CallResponse, GrantId, GrantIssuePayload, GrantRecord, RBusError, ServiceDesc,
        SubjectId,
    };

    struct MissionMockRBus {
        calls: Vec<CallRequest>,
    }

    impl MissionMockRBus {
        fn new() -> Self {
            Self { calls: Vec::new() }
        }
    }

    impl ShellRBus for MissionMockRBus {
        fn available(&self) -> bool {
            true
        }
        fn mcp_pid(&self) -> u64 {
            0
        }
        fn clock_ticks(&self) -> u64 {
            100
        }
        fn list(&mut self) -> Result<Vec<String>, RBusError> {
            Ok(Vec::new())
        }
        fn describe(&mut self, _: &str) -> Result<ServiceDesc, RBusError> {
            Err(RBusError::Unsupported)
        }
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            self.calls.push(req.clone());
            match (req.service.as_str(), req.action.as_str()) {
                ("mission", "merge") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("mission_id"), Value::U64(1)),
                        (String::from("applied"), Value::U64(2)),
                        (String::from("revoked_grants"), Value::U64(1)),
                    ]),
                    audit_seq: 10,
                }),
                ("mission", "status") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("mission_id"), Value::U64(1)),
                        (String::from("state"), Value::Str(String::from("submitted"))),
                        (
                            String::from("review_digest"),
                            Value::Str(String::from("auto-fetched-digest")),
                        ),
                    ]),
                    audit_seq: 9,
                }),
                _ => Ok(CallResponse {
                    status: Err(RBusError::Unsupported),
                    new_version: None,
                    payload: Value::Null,
                    audit_seq: 0,
                }),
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
        String::from(v)
    }

    #[test]
    fn mission_merge_rejects_missing_digest_without_silently_fetching_status() {
        let mut rbus = MissionMockRBus::new();
        let mut out = Vec::new();
        let err = cmd_mission("/", &[s("merge"), s("1")], &mut rbus, &mut out).unwrap_err();
        assert!(
            err.contains("<expected_review_digest>"),
            "missing usage hint: {err}"
        );
        assert!(
            err.contains("mission diff") && err.contains("mission status"),
            "missing review instructions: {err}"
        );
        assert!(
            rbus.calls.is_empty(),
            "mission merge without digest MUST NOT silently query status or call merge: {:?}",
            rbus.calls
        );
    }

    #[test]
    fn mission_merge_forwards_explicit_reviewed_digest() {
        let mut rbus = MissionMockRBus::new();
        let mut out = Vec::new();
        cmd_mission(
            "/",
            &[s("merge"), s("1"), s("abcdef123456")],
            &mut rbus,
            &mut out,
        )
        .unwrap();
        assert_eq!(rbus.calls.len(), 1);
        assert_eq!(rbus.calls[0].service, "mission");
        assert_eq!(rbus.calls[0].action, "merge");
        assert_eq!(
            rbus.calls[0]
                .arg("expected_review_digest")
                .and_then(Value::as_str),
            Some("abcdef123456")
        );
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("mission merged id=1 applied=2"), "{text}");
    }
}
