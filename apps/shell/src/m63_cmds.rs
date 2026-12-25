// SPDX-License-Identifier: Apache-2.0
//! M63 shell commands for deterministic offline Rustic Workflows
//! (`workflow define|defs|run|runs`) and launching the Live `RBus` Inspector (`inspector`).

use alloc::{format, string::String, vec, vec::Vec};
use core::fmt::Write;
use rustic_sdk::rbus::{CallRequest, Value};

use crate::{fs_cmds::resolve_path, m4_cmds::call_error_detail, rbus_cmds::ShellRBus};

pub(crate) fn cmd_workflow_define(
    cwd: &str,
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if rest.len() < 3 {
        return Err(String::from(
            "usage: workflow define <name> <scope> <steps_json> [description]",
        ));
    }
    let scope = resolve_path(cwd, &rest[1]).map_err(|e| format!("workflow define: {e}"))?;
    let mut args = vec![
        (String::from("name"), Value::Str(rest[0].clone())),
        (String::from("scope"), Value::Str(scope.clone())),
        (String::from("steps"), Value::Str(rest[2].clone())),
    ];
    if rest.len() > 3 {
        args.push((String::from("description"), Value::Str(rest[3..].join(" "))));
    }
    let req = CallRequest {
        service: String::from("workflow"),
        action: String::from("define"),
        resource: scope,
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = rbus
        .call(&req)
        .map_err(|e| format!("workflow define: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!(
            "workflow define: {}",
            call_error_detail(&resp, err)
        ));
    }
    let steps = resp
        .payload
        .get("step_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let line = format!(
        "workflow {} defined scope={} steps={steps}\n",
        rest[0], rest[1]
    );
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

pub(crate) fn cmd_workflow_defs(
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let req = CallRequest {
        service: String::from("workflow"),
        action: String::from("defs"),
        resource: String::from("/work"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = rbus.call(&req).map_err(|e| format!("workflow defs: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("workflow defs: {}", call_error_detail(&resp, err)));
    }
    let mut text = String::new();
    let list = resp
        .payload
        .get("workflows")
        .and_then(Value::as_list)
        .unwrap_or(&[]);
    if list.is_empty() {
        let _ = writeln!(text, "(no offline workflows)");
    } else {
        for item in list {
            let name = item.get("name").and_then(Value::as_str).unwrap_or("?");
            let scope = item.get("scope").and_then(Value::as_str).unwrap_or("/work");
            let steps = item.get("step_count").and_then(Value::as_u64).unwrap_or(0);
            let runs = item.get("run_count").and_then(Value::as_u64).unwrap_or(0);
            let desc = item
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("");
            let _ = writeln!(
                text,
                "workflow={name} scope={scope} steps={steps} runs={runs} desc={desc}"
            );
        }
    }
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

pub(crate) fn cmd_workflow_run(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if rest.len() != 1 {
        return Err(String::from("usage: workflow run <name>"));
    }
    let req = CallRequest {
        service: String::from("workflow"),
        action: String::from("run"),
        resource: String::from("/work"),
        args: vec![(String::from("name"), Value::Str(rest[0].clone()))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = rbus.call(&req).map_err(|e| format!("workflow run: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("workflow run: {}", call_error_detail(&resp, err)));
    }
    let run_id = resp
        .payload
        .get("run_id")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let mid = resp
        .payload
        .get("mission_id")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let branch = resp
        .payload
        .get("display_branch")
        .and_then(Value::as_str)
        .unwrap_or("?");
    let steps = resp
        .payload
        .get("steps_executed")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let changes = resp
        .payload
        .get("changes")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let offline = u8::from(
        resp.payload
            .get("offline")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    );
    let line = format!(
        "workflow {} ok run_id={run_id} mission_id={mid} branch={branch} steps={steps} changes={changes} offline={offline}\n",
        rest[0]
    );
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

pub(crate) fn cmd_workflow_runs(
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let req = CallRequest {
        service: String::from("workflow"),
        action: String::from("runs"),
        resource: String::from("/work"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = rbus.call(&req).map_err(|e| format!("workflow runs: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("workflow runs: {}", call_error_detail(&resp, err)));
    }
    let mut text = String::new();
    let list = resp
        .payload
        .get("runs")
        .and_then(Value::as_list)
        .unwrap_or(&[]);
    if list.is_empty() {
        let _ = writeln!(text, "(no workflow runs)");
    } else {
        for r in list {
            let run_id = r.get("run_id").and_then(Value::as_u64).unwrap_or(0);
            let wf = r.get("name").and_then(Value::as_str).unwrap_or("?");
            let mid = r.get("mission_id").and_then(Value::as_u64).unwrap_or(0);
            let status = r.get("status").and_then(Value::as_str).unwrap_or("?");
            let steps = r.get("steps_executed").and_then(Value::as_u64).unwrap_or(0);
            let changes = r.get("changes").and_then(Value::as_u64).unwrap_or(0);
            let _ = writeln!(
                text,
                "run={run_id} workflow={wf} mission={mid} status={status} steps={steps} changes={changes}"
            );
        }
    }
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

/// Queues the supervisor to launch the admin-scoped Live `RBus` Inspector GUI app
/// (`/bin/rbus-inspector.elf`) via `sys.launch_app`.
pub(crate) fn cmd_inspector(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !args.is_empty() {
        return Err(String::from("usage: inspector"));
    }
    if !rbus.available() {
        return Err(String::from("error: rbus service unavailable"));
    }
    let req = CallRequest {
        service: String::from("sys"),
        action: String::from("launch_app"),
        resource: String::from("service:sys"),
        args: vec![(String::from("app"), Value::Str(String::from("inspector")))],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = rbus.call(&req).map_err(|e| format!("inspector: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("inspector: {}", call_error_detail(&resp, err)));
    }
    out.extend_from_slice(b"queued rbus-inspector launch\n");
    Ok(())
}
