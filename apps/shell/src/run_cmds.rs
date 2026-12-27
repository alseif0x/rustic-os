// SPDX-License-Identifier: Apache-2.0
//! Shell commands for managing isolated mission runs via `RBus` `run.*`:
//! - `run start <mission_id> <js|wasm|elf> <entry> [--timeout <s|timeout_s>] [--] [args...]`
//! - `run wait <run_id> [--max-wait <s>] [--offset <n>] [--max-bytes <n>]`
//! - `run cancel <run_id>`
//! - `run output <run_id> [--offset <n>] [--max-bytes <n>]`
//! - `run list [mission_id]`

use alloc::{format, string::String, vec, vec::Vec};
use core::fmt::Write;
use rustic_sdk::rbus::{CallRequest, Value};

use crate::{m4_cmds::call_error_detail, rbus_cmds::ShellRBus};

const USAGE: &str = "usage: run <start <mission_id> <js|wasm|elf> <entry> [--timeout <s>] [--] [args...] | wait <run_id> [--max-wait <s>] [--offset <n>] [--max-bytes <n>] | cancel <run_id> | output <run_id> [--offset <n>] [--max-bytes <n>] | list [mission_id]>";

/// Appends the `run` isolated mission execution summary to shell `help` output.
pub(crate) fn write_help_line(out: &mut Vec<u8>) {
    out.extend_from_slice(
        b"  run <start|wait|cancel|output|list>  Isolated JS/WASM/ELF runs inside missions\n",
    );
}

/// Returns `true` when `args` selects one of the `run.*` isolated execution subcommands
/// rather than launching an ELF binary via `m21_cmds::cmd_run`.
pub fn is_run_service_subcommand(args: &[String]) -> bool {
    matches!(
        args.first().map(String::as_str),
        Some("start" | "wait" | "cancel" | "output" | "list")
    )
}

/// Dispatches `run start|wait|cancel|output|list` over `RBus`.
pub fn cmd_run_service(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !rbus.available() {
        return Err(String::from("run: RBus unavailable"));
    }
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(String::from(USAGE));
    };
    let rest = &args[1..];
    match sub {
        "start" => cmd_start(rest, rbus, out),
        "wait" => cmd_wait(rest, rbus, out),
        "cancel" => cmd_cancel(rest, rbus, out),
        "output" => cmd_output(rest, rbus, out),
        "list" => cmd_list(rest, rbus, out),
        _ => Err(String::from(USAGE)),
    }
}

fn run_call(action: &str, args: Vec<(String, Value)>) -> CallRequest {
    CallRequest {
        service: String::from("run"),
        action: String::from(action),
        resource: String::from("service:run"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

fn parse_pos_u64(raw: &str, label: &str) -> Result<u64, String> {
    raw.parse::<u64>()
        .ok()
        .filter(|&v| v > 0)
        .ok_or_else(|| format!("run: invalid {label} '{raw}'"))
}

fn parse_u64(raw: &str, label: &str) -> Result<u64, String> {
    raw.parse::<u64>()
        .map_err(|_| format!("run: invalid {label} '{raw}'"))
}

fn cmd_start(rest: &[String], rbus: &mut impl ShellRBus, out: &mut Vec<u8>) -> Result<(), String> {
    if rest.len() < 3 {
        return Err(String::from(
            "usage: run start <mission_id> <js|wasm|elf> <entry> [--timeout <s>] [--] [args...]",
        ));
    }
    let mission_id = parse_pos_u64(&rest[0], "mission_id")?;
    let kind = rest[1].as_str();
    let entry = rest[2].as_str();

    let mut timeout_s: Option<u64> = None;
    let mut passthrough = false;
    let mut extra_args: Vec<Value> = Vec::new();
    let mut i = 3;
    while i < rest.len() {
        if passthrough {
            extra_args.push(Value::Str(rest[i].clone()));
            i += 1;
            continue;
        }
        match rest[i].as_str() {
            "--" => {
                passthrough = true;
                i += 1;
            }
            "--timeout" => {
                let raw = rest
                    .get(i + 1)
                    .ok_or_else(|| String::from("run start: --timeout requires seconds"))?;
                timeout_s = Some(parse_pos_u64(raw, "timeout")?);
                i += 2;
            }
            other => {
                extra_args.push(Value::Str(String::from(other)));
                i += 1;
            }
        }
    }

    let mut call_args = vec![
        (String::from("mission_id"), Value::U64(mission_id)),
        (String::from("kind"), Value::Str(String::from(kind))),
        (String::from("entry"), Value::Str(String::from(entry))),
    ];
    if !extra_args.is_empty() {
        call_args.push((String::from("args"), Value::List(extra_args)));
    }
    if let Some(ts) = timeout_s {
        call_args.push((String::from("timeout_s"), Value::U64(ts)));
    }

    let resp = rbus
        .call(&run_call("start", call_args))
        .map_err(|e| format!("run start: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("run start: {}", call_error_detail(&resp, err)));
    }
    let run_id = resp
        .payload
        .get("run_id")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let state = resp
        .payload
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("?");
    let resolved_entry = resp
        .payload
        .get("entry")
        .and_then(Value::as_str)
        .unwrap_or(entry);
    let eff_timeout = resp
        .payload
        .get("timeout_s")
        .and_then(Value::as_u64)
        .unwrap_or(30);
    let line = format!(
        "run_id={run_id} mission_id={mission_id} kind={kind} state={state} timeout_s={eff_timeout} entry={resolved_entry}\n"
    );
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

fn cmd_wait(rest: &[String], rbus: &mut impl ShellRBus, out: &mut Vec<u8>) -> Result<(), String> {
    let Some(raw_id) = rest.first() else {
        return Err(String::from(
            "usage: run wait <run_id> [--max-wait <s>] [--offset <n>] [--max-bytes <n>]",
        ));
    };
    let run_id = parse_pos_u64(raw_id, "run_id")?;
    let mut call_args = vec![(String::from("run_id"), Value::U64(run_id))];
    let mut i = 1;
    while i < rest.len() {
        match rest[i].as_str() {
            "--max-wait" => {
                let raw = rest
                    .get(i + 1)
                    .ok_or_else(|| String::from("run wait: --max-wait requires seconds"))?;
                call_args.push((
                    String::from("max_wait_s"),
                    Value::U64(parse_pos_u64(raw, "max_wait_s")?),
                ));
                i += 2;
            }
            "--offset" => {
                let raw = rest
                    .get(i + 1)
                    .ok_or_else(|| String::from("run wait: --offset requires bytes"))?;
                call_args.push((
                    String::from("offset"),
                    Value::U64(parse_u64(raw, "offset")?),
                ));
                i += 2;
            }
            "--max-bytes" => {
                let raw = rest
                    .get(i + 1)
                    .ok_or_else(|| String::from("run wait: --max-bytes requires bytes"))?;
                call_args.push((
                    String::from("max_bytes"),
                    Value::U64(parse_u64(raw, "max_bytes")?),
                ));
                i += 2;
            }
            other => return Err(format!("run wait: unknown option '{other}'")),
        }
    }

    let resp = rbus
        .call(&run_call("wait", call_args))
        .map_err(|e| format!("run wait: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("run wait: {}", call_error_detail(&resp, err)));
    }
    let state = resp
        .payload
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("?");
    let done = resp
        .payload
        .get("done")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let kind = resp
        .payload
        .get("kind")
        .and_then(Value::as_str)
        .unwrap_or("?");
    let mission_id = resp
        .payload
        .get("mission_id")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let exit_code = resp
        .payload
        .get("exit_code")
        .and_then(Value::as_u64)
        .map_or_else(|| String::from("-"), |c| format!("{c}"));
    let output_bytes = resp
        .payload
        .get("output_bytes")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let truncated = resp
        .payload
        .get("truncated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let detail = resp
        .payload
        .get("error_detail")
        .and_then(Value::as_str)
        .unwrap_or("");
    let mut header = format!(
        "run_id={run_id} mission_id={mission_id} kind={kind} state={state} done={done} exit_code={exit_code} output_bytes={output_bytes} truncated={truncated}"
    );
    if !detail.is_empty() {
        let _ = write!(header, " detail={detail}");
    }
    header.push('\n');
    out.extend_from_slice(header.as_bytes());
    if let Some(text) = resp.payload.get("output").and_then(Value::as_str)
        && !text.is_empty()
    {
        out.extend_from_slice(text.as_bytes());
        if !text.ends_with('\n') {
            out.push(b'\n');
        }
    }
    Ok(())
}

fn cmd_cancel(rest: &[String], rbus: &mut impl ShellRBus, out: &mut Vec<u8>) -> Result<(), String> {
    if rest.len() != 1 {
        return Err(String::from("usage: run cancel <run_id>"));
    }
    let run_id = parse_pos_u64(&rest[0], "run_id")?;
    let resp = rbus
        .call(&run_call(
            "cancel",
            vec![(String::from("run_id"), Value::U64(run_id))],
        ))
        .map_err(|e| format!("run cancel: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("run cancel: {}", call_error_detail(&resp, err)));
    }
    let state = resp
        .payload
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("?");
    let kill_req = resp
        .payload
        .get("kill_requested")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let line = format!("run_id={run_id} state={state} kill_requested={kill_req}\n");
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

fn cmd_output(rest: &[String], rbus: &mut impl ShellRBus, out: &mut Vec<u8>) -> Result<(), String> {
    let Some(raw_id) = rest.first() else {
        return Err(String::from(
            "usage: run output <run_id> [--offset <n>] [--max-bytes <n>]",
        ));
    };
    let run_id = parse_pos_u64(raw_id, "run_id")?;
    let mut call_args = vec![(String::from("run_id"), Value::U64(run_id))];
    let mut i = 1;
    while i < rest.len() {
        match rest[i].as_str() {
            "--offset" => {
                let raw = rest
                    .get(i + 1)
                    .ok_or_else(|| String::from("run output: --offset requires bytes"))?;
                call_args.push((
                    String::from("offset"),
                    Value::U64(parse_u64(raw, "offset")?),
                ));
                i += 2;
            }
            "--max-bytes" => {
                let raw = rest
                    .get(i + 1)
                    .ok_or_else(|| String::from("run output: --max-bytes requires bytes"))?;
                call_args.push((
                    String::from("max_bytes"),
                    Value::U64(parse_u64(raw, "max_bytes")?),
                ));
                i += 2;
            }
            other => return Err(format!("run output: unknown option '{other}'")),
        }
    }
    let resp = rbus
        .call(&run_call("output", call_args))
        .map_err(|e| format!("run output: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("run output: {}", call_error_detail(&resp, err)));
    }
    if let Some(text) = resp.payload.get("output").and_then(Value::as_str) {
        out.extend_from_slice(text.as_bytes());
        if !text.is_empty() && !text.ends_with('\n') {
            out.push(b'\n');
        }
    }
    Ok(())
}

fn cmd_list(rest: &[String], rbus: &mut impl ShellRBus, out: &mut Vec<u8>) -> Result<(), String> {
    if rest.len() > 1 {
        return Err(String::from("usage: run list [mission_id]"));
    }
    let mut call_args = Vec::new();
    if let Some(raw_mid) = rest.first() {
        call_args.push((
            String::from("mission_id"),
            Value::U64(parse_pos_u64(raw_mid, "mission_id")?),
        ));
    }
    let resp = rbus
        .call(&run_call("list", call_args))
        .map_err(|e| format!("run list: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("run list: {}", call_error_detail(&resp, err)));
    }
    let Some(Value::List(runs)) = resp.payload.get("runs") else {
        out.extend_from_slice(b"no runs\n");
        return Ok(());
    };
    if runs.is_empty() {
        out.extend_from_slice(b"no runs\n");
        return Ok(());
    }
    let mut text = String::new();
    for entry in runs {
        let id = entry.get("run_id").and_then(Value::as_u64).unwrap_or(0);
        let mid = entry.get("mission_id").and_then(Value::as_u64).unwrap_or(0);
        let kind = entry.get("kind").and_then(Value::as_str).unwrap_or("?");
        let state = entry.get("state").and_then(Value::as_str).unwrap_or("?");
        let pid = entry
            .get("worker_pid")
            .and_then(Value::as_u64)
            .map_or_else(|| String::from("-"), |p| format!("{p}"));
        let exit = entry
            .get("exit_code")
            .and_then(Value::as_u64)
            .map_or_else(|| String::from("-"), |c| format!("{c}"));
        let bytes = entry
            .get("output_bytes")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let path = entry.get("entry").and_then(Value::as_str).unwrap_or("?");
        let _ = writeln!(
            text,
            "id={id} mission={mid} kind={kind} state={state} pid={pid} exit={exit} bytes={bytes} entry={path}"
        );
    }
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustic_sdk::rbus::{
        AuditEntry, CallResponse, GrantId, GrantIssuePayload, GrantRecord, RBusError, ServiceDesc,
        SubjectId,
    };

    struct MockRunRBus {
        last_req: Option<CallRequest>,
    }

    impl ShellRBus for MockRunRBus {
        fn available(&self) -> bool {
            true
        }
        fn list(&mut self) -> Result<Vec<String>, RBusError> {
            Ok(vec![String::from("run")])
        }
        fn describe(&mut self, _service: &str) -> Result<ServiceDesc, RBusError> {
            Err(RBusError::NotFound)
        }
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            self.last_req = Some(req.clone());
            let payload = match req.action.as_str() {
                "start" => Value::Map(vec![
                    (String::from("run_id"), Value::U64(7)),
                    (String::from("state"), Value::Str(String::from("queued"))),
                    (
                        String::from("entry"),
                        Value::Str(String::from("/work/app/test.js")),
                    ),
                    (String::from("timeout_s"), Value::U64(15)),
                ]),
                "wait" => Value::Map(vec![
                    (String::from("run_id"), Value::U64(7)),
                    (String::from("mission_id"), Value::U64(2)),
                    (String::from("kind"), Value::Str(String::from("js"))),
                    (String::from("state"), Value::Str(String::from("completed"))),
                    (String::from("done"), Value::Bool(true)),
                    (String::from("exit_code"), Value::U64(0)),
                    (String::from("output"), Value::Str(String::from("PASS\n"))),
                    (String::from("output_bytes"), Value::U64(5)),
                    (String::from("truncated"), Value::Bool(false)),
                    (String::from("error_detail"), Value::Str(String::new())),
                ]),
                "cancel" => Value::Map(vec![
                    (String::from("run_id"), Value::U64(7)),
                    (String::from("state"), Value::Str(String::from("cancelled"))),
                    (String::from("kill_requested"), Value::Bool(true)),
                ]),
                "output" => Value::Map(vec![(
                    String::from("output"),
                    Value::Str(String::from("hello from run\n")),
                )]),
                "list" => Value::Map(vec![(
                    String::from("runs"),
                    Value::List(vec![Value::Map(vec![
                        (String::from("run_id"), Value::U64(7)),
                        (String::from("mission_id"), Value::U64(2)),
                        (String::from("kind"), Value::Str(String::from("js"))),
                        (String::from("state"), Value::Str(String::from("completed"))),
                        (String::from("worker_pid"), Value::U64(42)),
                        (String::from("exit_code"), Value::U64(0)),
                        (String::from("output_bytes"), Value::U64(5)),
                        (
                            String::from("entry"),
                            Value::Str(String::from("/work/app/test.js")),
                        ),
                    ])]),
                )]),
                _ => Value::Null,
            };
            Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload,
                audit_seq: 1,
            })
        }
        fn grant_issue(&mut self, _payload: &GrantIssuePayload) -> Result<GrantId, RBusError> {
            Ok(GrantId(1))
        }
        fn grant_revoke(&mut self, _id: GrantId) -> Result<(), RBusError> {
            Ok(())
        }
        fn revoke_subject(&mut self, _subject: SubjectId) -> Result<u64, RBusError> {
            Ok(0)
        }
        fn grant_list(&mut self) -> Result<Vec<GrantRecord>, RBusError> {
            Ok(Vec::new())
        }
        fn audit_tail(&mut self, _max_entries: usize) -> Result<Vec<AuditEntry>, RBusError> {
            Ok(Vec::new())
        }
        fn clock_ticks(&self) -> u64 {
            100
        }
        fn mcp_pid(&self) -> u64 {
            0
        }
    }

    #[test]
    fn run_service_subcommands_dispatch_and_format_cleanly() {
        let av = |xs: &[&str]| xs.iter().map(|s| String::from(*s)).collect::<Vec<_>>();
        assert!(is_run_service_subcommand(&av(&[
            "start", "2", "js", "t.js"
        ])));
        assert!(is_run_service_subcommand(&av(&["list"])));
        assert!(!is_run_service_subcommand(&av(&["/apps/qjs.elf"])));

        let mut bus = MockRunRBus { last_req: None };
        let mut out = Vec::new();
        cmd_run_service(
            &av(&[
                "start",
                "2",
                "js",
                "test.js",
                "--timeout",
                "15",
                "--",
                "--flag",
            ]),
            &mut bus,
            &mut out,
        )
        .unwrap();
        let started = core::str::from_utf8(&out).unwrap();
        assert!(started.contains("run_id=7 mission_id=2 kind=js state=queued timeout_s=15"));
        let req = bus.last_req.as_ref().unwrap();
        assert_eq!(req.arg("timeout_s").and_then(Value::as_u64), Some(15));

        out.clear();
        cmd_run_service(&av(&["wait", "7", "--max-wait", "10"]), &mut bus, &mut out).unwrap();
        let waited = core::str::from_utf8(&out).unwrap();
        assert!(waited.contains("state=completed done=true exit_code=0"));
        assert!(waited.contains("PASS\n"));

        out.clear();
        cmd_run_service(&av(&["output", "7", "--offset", "0"]), &mut bus, &mut out).unwrap();
        assert_eq!(core::str::from_utf8(&out).unwrap(), "hello from run\n");

        out.clear();
        cmd_run_service(&av(&["list", "2"]), &mut bus, &mut out).unwrap();
        assert!(
            core::str::from_utf8(&out)
                .unwrap()
                .contains("id=7 mission=2 kind=js state=completed pid=42")
        );

        out.clear();
        cmd_run_service(&av(&["cancel", "7"]), &mut bus, &mut out).unwrap();
        assert!(
            core::str::from_utf8(&out)
                .unwrap()
                .contains("state=cancelled kill_requested=true")
        );
    }
}
