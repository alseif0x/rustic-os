// SPDX-License-Identifier: Apache-2.0
//! Full-OS Semantic Tool Executor for RusticOS Copilot (`/bin/assistant.elf`, M62).
//!
//! Executes capability-scoped read/inspect tools across Files, Browser/UI DOM,
//! SysMon/Power, App Store, Editor IDE, and M61 CoW Mission Sandboxes, returning
//! structured observations for the multi-step agent loop while keeping direct live
//! writes strictly gated by `ADR-0002` `ConfirmationPolicy::Required`.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, RBusError, Value};

use crate::app::AssistantBus;
use crate::client::ToolCall;

/// A call the broker queued for human approval, kept to be sent again once approved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingApproval {
    pub id: u64,
    pub req: CallRequest,
    /// What the call does, as shown to the user.
    pub effect: String,
}

/// Structured result of executing one OS semantic tool step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolExecutionOutcome {
    /// Short display badge shown in the Copilot trace pane.
    pub trace_line: String,
    /// Structured observation fed back to the LLM on the next turn of the agent loop.
    pub observation: String,
    /// Short status bar summary.
    pub status: String,
    /// `true` if the tool call succeeded.
    pub ok: bool,
    /// Set when the call waits for a human decision in Agent Guard.
    pub approval: Option<PendingApproval>,
}

/// Active CoW Mission Sandbox tracked by the Copilot session.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MissionContext {
    pub mission_id: u64,
    pub steps_used: u64,
    pub max_steps: u64,
}

impl MissionContext {
    pub fn badge_text(&self) -> String {
        if self.mission_id == 0 {
            String::from("CoW Mission: ready (auto-sandboxes edits)")
        } else {
            format!(
                "CoW Mission #{}: {}/{} steps (review in Guard)",
                self.mission_id, self.steps_used, self.max_steps
            )
        }
    }
}

fn call_simple(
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

/// Ensures the Copilot session has an open M61 CoW Mission Sandbox (`mission.create`).
pub fn ensure_mission(
    ctx: &mut MissionContext,
    title: &str,
    bus: &mut impl AssistantBus,
) -> Result<u64, &'static str> {
    if ctx.mission_id > 0 {
        return Ok(ctx.mission_id);
    }
    let req = call_simple(
        "mission",
        "create",
        "service:mission",
        vec![
            (String::from("title"), Value::Str(String::from(title))),
            (String::from("scope"), Value::Str(String::from("/work"))),
            (String::from("max_steps"), Value::U64(16)),
            (
                String::from("egress_policy"),
                Value::Str(String::from("inherit")),
            ),
        ],
    );
    let resp = bus.call(&req).map_err(RBusError::as_str)?;
    if let Err(err) = resp.status {
        return Err(err.as_str());
    }
    let id = resp
        .payload
        .get("mission_id")
        .and_then(Value::as_u64)
        .filter(|&id| id > 0)
        .ok_or("missing_mission_id")?;
    let max = resp
        .payload
        .get("max_steps")
        .and_then(Value::as_u64)
        .unwrap_or(16);
    ctx.mission_id = id;
    ctx.steps_used = 0;
    ctx.max_steps = max;
    Ok(id)
}

/// Executes any non-blocking OS semantic tool (everything except direct `VfsWrite`,
/// which is routed through the transactional `ADR-0002` approval flow in `app.rs`).
pub fn execute_os_tool(
    tool: &ToolCall,
    mission: &mut MissionContext,
    bus: &mut impl AssistantBus,
) -> ToolExecutionOutcome {
    match tool {
        ToolCall::VfsList { path } => {
            let req = call_simple(
                "vfs",
                "list",
                path,
                vec![(String::from("path"), Value::Str(path.clone()))],
            );
            match bus.call(&req) {
                Ok(resp) if resp.status.is_ok() => {
                    let entries = resp
                        .payload
                        .get("entries")
                        .and_then(Value::as_list)
                        .unwrap_or(&[]);
                    let names: Vec<&str> = entries
                        .iter()
                        .filter_map(|e| e.get("name").and_then(Value::as_str))
                        .take(10)
                        .collect();
                    let joined = names.join(", ");
                    ToolExecutionOutcome {
                        trace_line: format!("[Tool] vfs.list {path} -> {} items", entries.len()),
                        observation: format!("vfs.list({path}): [{joined}]"),
                        status: format!("Listed {path} ({} entries)", entries.len()),
                        ok: true,
                        approval: None,
                    }
                }
                _ => err_out("vfs.list", path),
            }
        }
        ToolCall::VfsRead { path } => {
            let req = call_simple(
                "vfs",
                "read",
                path,
                vec![(String::from("path"), Value::Str(path.clone()))],
            );
            match bus.call(&req) {
                Ok(resp) if resp.status.is_ok() => {
                    let text = resp
                        .payload
                        .get("content")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let first = text.lines().next().unwrap_or("");
                    let preview: String = text.chars().take(400).collect();
                    ToolExecutionOutcome {
                        trace_line: format!("Read {path}: {first}"),
                        observation: format!("vfs.read({path}) ({}B): {preview}", text.len()),
                        status: format!("Read {path} ({} bytes)", text.len()),
                        ok: true,
                        approval: None,
                    }
                }
                _ => err_out("vfs.read", path),
            }
        }
        ToolCall::MissionStage { path, content } => {
            let mid = match ensure_mission(mission, "CopilotMission", bus) {
                Ok(id) => id,
                Err(reason) => {
                    return ToolExecutionOutcome {
                        trace_line: format!("[Tool] mission.create failed: {reason}"),
                        observation: format!("error: mission.create failed ({reason})"),
                        status: format!("Mission create blocked: {reason}"),
                        ok: false,
                        approval: None,
                    };
                }
            };
            let req = call_simple(
                "mission",
                "step",
                "service:mission",
                vec![
                    (String::from("mission_id"), Value::U64(mid)),
                    (String::from("op"), Value::Str(String::from("write"))),
                    (String::from("path"), Value::Str(path.clone())),
                    (String::from("content"), Value::Str(content.clone())),
                ],
            );
            match bus.call(&req) {
                Ok(resp) if resp.status.is_ok() => {
                    let used = resp
                        .payload
                        .get("steps_used")
                        .and_then(Value::as_u64)
                        .unwrap_or(mission.steps_used + 1);
                    let max = resp
                        .payload
                        .get("max_steps")
                        .and_then(Value::as_u64)
                        .unwrap_or(mission.max_steps);
                    mission.steps_used = used;
                    mission.max_steps = max;
                    ToolExecutionOutcome {
                        trace_line: format!(
                            "[Tool] mission/{mid} staged {path} ({used}/{max} stp)"
                        ),
                        observation: format!(
                            "mission.step ok: mission_id={mid} staged write {path} ({}B, steps={used}/{max}). Live workspace untouched; human can inspect side-by-side diff in Agent Guard.",
                            content.len()
                        ),
                        status: format!("Staged {path} in mission #{mid} ({used}/{max})"),
                        ok: true,
                        approval: None,
                    }
                }
                Ok(resp) => {
                    let reason = resp
                        .payload
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or_else(|| resp.status.err().map_or("failed", RBusError::as_str));
                    err_out("mission.step", reason)
                }
                Err(e) => err_out("mission.step", e.as_str()),
            }
        }
        ToolCall::MissionDelete { path } => {
            let mid = match ensure_mission(mission, "CopilotMission", bus) {
                Ok(id) => id,
                Err(reason) => return err_out("mission.create", reason),
            };
            let req = call_simple(
                "mission",
                "step",
                "service:mission",
                vec![
                    (String::from("mission_id"), Value::U64(mid)),
                    (String::from("op"), Value::Str(String::from("delete"))),
                    (String::from("path"), Value::Str(path.clone())),
                ],
            );
            match bus.call(&req) {
                Ok(resp) if resp.status.is_ok() => {
                    mission.steps_used = resp
                        .payload
                        .get("steps_used")
                        .and_then(Value::as_u64)
                        .unwrap_or(mission.steps_used + 1);
                    ToolExecutionOutcome {
                        trace_line: format!("[Tool] mission/{mid} staged delete {path}"),
                        observation: format!("mission.step delete ok on {path}"),
                        status: format!("Staged delete {path} in mission #{mid}"),
                        ok: true,
                        approval: None,
                    }
                }
                _ => err_out("mission.step", path),
            }
        }
        ToolCall::UiWindows => {
            let req = call_simple("ui", "windows", "service:ui", Vec::new());
            match bus.call(&req) {
                Ok(resp) if resp.status.is_ok() => {
                    let wins = resp
                        .payload
                        .get("windows")
                        .and_then(Value::as_list)
                        .unwrap_or(&[]);
                    let mut parts = Vec::new();
                    for w in wins {
                        let wid = w.get("id").and_then(Value::as_u64).unwrap_or(0);
                        let title = w.get("title").and_then(Value::as_str).unwrap_or("?");
                        parts.push(format!("{wid}:{title}"));
                    }
                    let joined = parts.join(", ");
                    ToolExecutionOutcome {
                        trace_line: format!("[Tool] ui.windows ({}) -> {joined}", wins.len()),
                        observation: format!("ui.windows({}): {joined}", wins.len()),
                        status: format!("Inspected {} open semantic windows", wins.len()),
                        ok: true,
                        approval: None,
                    }
                }
                _ => err_out("ui.windows", "unavailable"),
            }
        }
        ToolCall::UiTree { window_id } => {
            let req = call_simple(
                "ui",
                "tree",
                "service:ui",
                vec![(String::from("window_id"), Value::U64(*window_id))],
            );
            match bus.call(&req) {
                Ok(resp) if resp.status.is_ok() => {
                    let nodes = resp
                        .payload
                        .get("nodes")
                        .and_then(Value::as_list)
                        .unwrap_or(&[]);
                    let mut summary = Vec::new();
                    for n in nodes.iter().take(8) {
                        let id = n.get("id").and_then(Value::as_u64).unwrap_or(0);
                        let name = n.get("name").and_then(Value::as_str).unwrap_or("?");
                        let txt = n.get("text").and_then(Value::as_str).unwrap_or("");
                        if !txt.is_empty() {
                            let clip: String = txt.chars().take(24).collect();
                            summary.push(format!("#{id}:{name}({clip})"));
                        } else {
                            summary.push(format!("#{id}:{name}"));
                        }
                    }
                    ToolExecutionOutcome {
                        trace_line: format!(
                            "[Tool] ui.tree win={window_id} -> {} nodes",
                            nodes.len()
                        ),
                        observation: format!(
                            "ui.tree(win={window_id}, total={}): {}",
                            nodes.len(),
                            summary.join(", ")
                        ),
                        status: format!("Inspected win={window_id} ({} nodes)", nodes.len()),
                        ok: true,
                        approval: None,
                    }
                }
                _ => err_out("ui.tree", "failed"),
            }
        }
        ToolCall::UiAction {
            window_id,
            node_id,
            action,
            arg,
        } => {
            let mut args = vec![
                (String::from("window_id"), Value::U64(*window_id)),
                (String::from("node_id"), Value::U64(*node_id)),
                (String::from("action"), Value::Str(action.clone())),
            ];
            if !arg.is_empty() {
                args.push((String::from("arg"), Value::Str(arg.clone())));
            }
            let req = call_simple("ui", "action", "service:ui", args);
            match bus.call(&req) {
                Ok(resp) if resp.status.is_ok() => ToolExecutionOutcome {
                    trace_line: format!("[Tool] ui.action win={window_id} node={node_id} {action}"),
                    observation: format!("ui.action ok: win={window_id} node={node_id} {action}"),
                    status: format!("Triggered {action} on win={window_id}#{node_id}"),
                    ok: true,
                    approval: None,
                },
                // Another application's window: a person must approve this exact action.
                Ok(resp) if resp.status == Err(RBusError::ConfirmationRequired) => {
                    let id = resp
                        .payload
                        .get("approval_id")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let effect = format!("ui.action {action} on win={window_id}#{node_id}");
                    ToolExecutionOutcome {
                        trace_line: format!("Approval #{id} required for {effect}"),
                        observation: format!("{effect} is waiting for approval #{id}"),
                        status: format!("Waiting approval #{id} in Agent Guard"),
                        ok: false,
                        approval: Some(PendingApproval { id, req, effect }),
                    }
                }
                Ok(resp) => {
                    let reason = resp
                        .payload
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or_else(|| resp.status.err().map_or("failed", RBusError::as_str));
                    err_out("ui.action", reason)
                }
                Err(e) => err_out("ui.action", e.as_str()),
            }
        }
        ToolCall::SysPowerInfo => {
            let req = call_simple("sys", "power_info", "service:sys", Vec::new());
            match bus.call(&req) {
                Ok(resp) if resp.status.is_ok() => {
                    let ac = resp
                        .payload
                        .get("ac_online")
                        .and_then(Value::as_bool)
                        .unwrap_or(true);
                    let pct = resp
                        .payload
                        .get("battery_pct")
                        .and_then(Value::as_u64)
                        .unwrap_or(100);
                    let temp = resp
                        .payload
                        .get("temp_deci_c")
                        .and_then(Value::as_u64)
                        .unwrap_or(380);
                    let nic = resp
                        .payload
                        .get("nic_driver")
                        .and_then(Value::as_str)
                        .unwrap_or("none");
                    let obs = format!(
                        "ac={} pct={}% temp={}.{}C nic={nic}",
                        if ac { "online" } else { "battery" },
                        pct,
                        temp / 10,
                        temp % 10
                    );
                    ToolExecutionOutcome {
                        trace_line: format!("[Tool] sys.power_info -> {obs}"),
                        observation: format!("sys.power_info: {obs}"),
                        status: format!("Power: {obs}"),
                        ok: true,
                        approval: None,
                    }
                }
                _ => err_out("sys.power_info", "unavailable"),
            }
        }
        ToolCall::SysTelemetry => {
            let req = call_simple("sys", "telemetry", "service:sys", Vec::new());
            match bus.call(&req) {
                Ok(resp) if resp.status.is_ok() => {
                    let procs = resp
                        .payload
                        .get("processes")
                        .and_then(Value::as_list)
                        .map_or(0, <[Value]>::len);
                    let free_kb = resp
                        .payload
                        .get("free_frames")
                        .and_then(Value::as_u64)
                        .unwrap_or(0)
                        * 4;
                    let obs = format!("procs={procs} free_mem={free_kb}KiB");
                    ToolExecutionOutcome {
                        trace_line: format!("[Tool] sys.telemetry -> {obs}"),
                        observation: format!("sys.telemetry: {obs}"),
                        status: format!("Telemetry: {obs}"),
                        ok: true,
                        approval: None,
                    }
                }
                _ => err_out("sys.telemetry", "unavailable"),
            }
        }
        ToolCall::PkgList => {
            let req = call_simple("pkg", "list", "service:pkg", Vec::new());
            match bus.call(&req) {
                Ok(resp) if resp.status.is_ok() => {
                    let pkgs = resp
                        .payload
                        .get("packages")
                        .and_then(Value::as_list)
                        .unwrap_or(&[]);
                    let names: Vec<&str> = pkgs
                        .iter()
                        .filter_map(|p| p.get("name").and_then(Value::as_str))
                        .take(8)
                        .collect();
                    ToolExecutionOutcome {
                        trace_line: format!("[Tool] pkg.list -> {} installed", pkgs.len()),
                        observation: format!("pkg.list({}): [{}]", pkgs.len(), names.join(", ")),
                        status: format!("App Store: {} packages installed", pkgs.len()),
                        ok: true,
                        approval: None,
                    }
                }
                _ => err_out("pkg.list", "unavailable"),
            }
        }
        ToolCall::PkgSlots => {
            let req = call_simple("pkg", "slots", "service:pkg", Vec::new());
            match bus.call(&req) {
                Ok(resp) if resp.status.is_ok() => {
                    let active = resp
                        .payload
                        .get("active_slot")
                        .and_then(Value::as_str)
                        .unwrap_or("A");
                    ToolExecutionOutcome {
                        trace_line: format!("[Tool] pkg.slots -> active={active}"),
                        observation: format!("pkg.slots: active_slot={active}"),
                        status: format!("Active A/B slot: {active}"),
                        ok: true,
                        approval: None,
                    }
                }
                _ => err_out("pkg.slots", "unavailable"),
            }
        }
        ToolCall::EditorOpen { path } => {
            let req = call_simple(
                "sys",
                "open_file",
                "service:sys",
                vec![(String::from("path"), Value::Str(path.clone()))],
            );
            match bus.call(&req) {
                Ok(resp) if resp.status.is_ok() => ToolExecutionOutcome {
                    trace_line: format!("[Tool] editor.open -> {path}"),
                    observation: format!("sys.open_file ok: queued {path} in Editor IDE"),
                    status: format!("Opened {path} in Editor"),
                    ok: true,
                    approval: None,
                },
                _ => err_out("sys.open_file", path),
            }
        }
        ToolCall::SnapDiff { from } => {
            let req = call_simple(
                "snap",
                "diff",
                "/work",
                vec![(String::from("from"), Value::Str(from.clone()))],
            );
            match bus.call(&req) {
                Ok(resp) if resp.status.is_ok() => {
                    let count = resp
                        .payload
                        .get("entries")
                        .and_then(Value::as_list)
                        .map_or(0, <[Value]>::len);
                    ToolExecutionOutcome {
                        trace_line: format!("Diff from {from}: {count} changed entries"),
                        observation: format!("snap.diff({from}): {count} entries"),
                        status: format!("Diff {from}: {count} changes"),
                        ok: true,
                        approval: None,
                    }
                }
                _ => err_out("snap.diff", from),
            }
        }
        ToolCall::IndexSearch { query } => {
            let req = call_simple(
                "index",
                "search",
                "/work",
                vec![
                    (String::from("query"), Value::Str(query.clone())),
                    (String::from("path"), Value::Str(String::from("/work"))),
                ],
            );
            match bus.call(&req) {
                Ok(resp) if resp.status.is_ok() => {
                    let hits = resp
                        .payload
                        .get("hits")
                        .and_then(Value::as_list)
                        .unwrap_or(&[]);
                    let top = hits
                        .first()
                        .and_then(|h| h.get("path"))
                        .and_then(Value::as_str)
                        .unwrap_or("none");
                    ToolExecutionOutcome {
                        trace_line: format!("Index '{query}': {} hits (top={top})", hits.len()),
                        observation: format!(
                            "index.search('{query}'): {} hits, top={top}",
                            hits.len()
                        ),
                        status: format!("Search '{query}': {} hits", hits.len()),
                        ok: true,
                        approval: None,
                    }
                }
                _ => err_out("index.search", query),
            }
        }
        ToolCall::NamedMissionStage {
            name,
            path,
            content,
        } => {
            let open_req = call_simple(
                "mission",
                "open",
                "/work",
                vec![
                    (String::from("name"), Value::Str(name.clone())),
                    (String::from("scope"), Value::Str(String::from("/work"))),
                ],
            );
            let opened_id = bus
                .call(&open_req)
                .ok()
                .filter(|r| r.status.is_ok())
                .and_then(|r| r.payload.get("mission_id").and_then(Value::as_u64))
                .filter(|&id| id > 0);
            let mut step_args = vec![
                (String::from("op"), Value::Str(String::from("write"))),
                (String::from("path"), Value::Str(path.clone())),
                (String::from("content"), Value::Str(content.clone())),
            ];
            if let Some(mid) = opened_id {
                step_args.insert(0, (String::from("mission_id"), Value::U64(mid)));
            } else {
                step_args.insert(0, (String::from("name"), Value::Str(name.clone())));
            }
            let write_req = call_simple("mission", "step", "service:mission", step_args);
            match bus.call(&write_req) {
                Ok(resp) if resp.status.is_ok() => {
                    let mid = resp
                        .payload
                        .get("mission_id")
                        .and_then(Value::as_u64)
                        .or(opened_id)
                        .unwrap_or(mission.mission_id);
                    let used = resp
                        .payload
                        .get("steps_used")
                        .and_then(Value::as_u64)
                        .unwrap_or(mission.steps_used + 1);
                    let max = resp
                        .payload
                        .get("max_steps")
                        .and_then(Value::as_u64)
                        .unwrap_or(mission.max_steps);
                    if mid > 0 {
                        mission.mission_id = mid;
                        mission.steps_used = used;
                        mission.max_steps = max;
                    }
                    ToolExecutionOutcome {
                        trace_line: format!(
                            "Staged {path} in persistent mission '{name}' (#{mid}, review in Agent Guard)"
                        ),
                        observation: format!("mission.step ok: {name} (#{mid}) -> {path}"),
                        status: format!("Staged in mission {name}"),
                        ok: true,
                        approval: None,
                    }
                }
                _ => err_out("mission.step", name),
            }
        }
        ToolCall::WorkflowRun { name } => {
            let req = call_simple(
                "workflow",
                "run",
                "/work",
                vec![(String::from("name"), Value::Str(name.clone()))],
            );
            match bus.call(&req) {
                Ok(resp) if resp.status.is_ok() => {
                    let mid = resp
                        .payload
                        .get("mission_id")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let steps = resp
                        .payload
                        .get("steps_executed")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let chg = resp
                        .payload
                        .get("changes")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    if mid > 0 {
                        mission.mission_id = mid;
                        mission.steps_used = steps;
                        mission.max_steps = steps.max(1);
                    }
                    ToolExecutionOutcome {
                        trace_line: format!(
                            "[Tool] workflow.run {name} -> mission/{mid} ({steps} stp, {chg} chg)"
                        ),
                        observation: format!(
                            "workflow.run({name}) ok offline: mission_id={mid} steps={steps} changes={chg}"
                        ),
                        status: format!("Workflow {name} staged in mission #{mid}"),
                        ok: true,
                        approval: None,
                    }
                }
                _ => err_out("workflow.run", name),
            }
        }
        ToolCall::VfsWrite { path, .. } => ToolExecutionOutcome {
            trace_line: format!("[Tool] vfs.write {path} routed to Agent Guard"),
            observation: String::from("vfs.write pending human confirmation"),
            status: format!("Awaiting approval for {path}"),
            ok: true,
            approval: None,
        },
    }
}

fn err_out(tool: &str, detail: &str) -> ToolExecutionOutcome {
    ToolExecutionOutcome {
        trace_line: format!("[Tool] {tool} failed: {detail}"),
        observation: format!("error: {tool} failed ({detail})"),
        status: format!("{tool} failed: {detail}"),
        ok: false,
        approval: None,
    }
}
