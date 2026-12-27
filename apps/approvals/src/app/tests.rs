// SPDX-License-Identifier: Apache-2.0
//! Comprehensive unit tests for the Aurora Forge **Agents** app (`/bin/approvals.elf`)
//! covering all 4 tabs (`Changes`, `Runs`, `Permissions`, `History`), Dark & Light themes,
//! `800x600` & `960x640` layouts, scrollable diffs, isolated runs, exact-content approvals,
//! chained audit verification, session pause/staged-stop, and strict `InputOrigin` checks.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};
use rustic_sdk::ui_kit::ThemePalette;

use super::*;

#[derive(Clone)]
struct MockEvent {
    node_id: u64,
    action: &'static str,
    arg: String,
    origin: &'static str,
    synthetic_admin: bool,
}

impl MockEvent {
    fn hw(node_id: u64, action: &'static str, arg: &str) -> Self {
        Self {
            node_id,
            action,
            arg: String::from(arg),
            origin: "hardware",
            synthetic_admin: false,
        }
    }

    fn syn(node_id: u64, action: &'static str, arg: &str, admin: bool) -> Self {
        Self {
            node_id,
            action,
            arg: String::from(arg),
            origin: "synthetic",
            synthetic_admin: admin,
        }
    }
}

struct MockAgentsBus {
    events: VecDeque<MockEvent>,
    opened_title: String,
    shell_config: Option<Value>,
    session_state: String,
    session_stop_stage: Option<String>,
    session_pending_runs: Vec<u64>,
    mission_state: String,
    mission_comment: String,
    mission_digest: String,
    diff_rows_count: usize,
    run_state: String,
    run_truncated: bool,
    run_output_lines: usize,
    run_list_filters: Vec<Option<u64>>,
    approval_tickets: Vec<MockTicket>,
    audit_verify_ok: bool,
    audit_rollback_events: u64,
    audit_tampered_seq: Option<u64>,
    policy_status: &'static str,
    calls: Vec<(String, String, String)>,
    last_scene_nodes: Vec<Value>,
    last_scene_cmds: Vec<Value>,
    last_scene_wire_bytes: usize,
}

#[derive(Clone)]
struct MockTicket {
    id: u64,
    state: &'static str,
    short_code: &'static str,
    resource: String,
    preview: String,
    reason: Option<String>,
    precondition: Option<String>,
    mission_id: Option<u64>,
}

impl MockAgentsBus {
    fn new(events: impl Into<VecDeque<MockEvent>>) -> Self {
        Self {
            events: events.into(),
            opened_title: String::new(),
            shell_config: None,
            session_state: String::from("active"),
            session_stop_stage: None,
            session_pending_runs: Vec::new(),
            mission_state: String::from("submitted"),
            mission_comment: String::new(),
            mission_digest: String::from("abcdef1234567890fedcba0987654321"),
            diff_rows_count: 36,
            run_state: String::from("running"),
            run_truncated: true,
            run_output_lines: 24,
            run_list_filters: Vec::new(),
            approval_tickets: vec![MockTicket {
                id: 1,
                state: "pending",
                short_code: "a1b2c3",
                resource: String::from("https://api.example.test/v1/rates"),
                preview: String::from("GET https://api.example.test/v1/rates (host egress)"),
                reason: Some(String::from("Fetch live discount rates for unit test")),
                precondition: Some(String::from("/work/store/price.js gen=4")),
                mission_id: Some(1),
            }],
            audit_verify_ok: true,
            audit_rollback_events: 0,
            audit_tampered_seq: None,
            policy_status: "loaded",
            calls: Vec::new(),
            last_scene_nodes: Vec::new(),
            last_scene_cmds: Vec::new(),
            last_scene_wire_bytes: 0,
        }
    }

    fn encode_ticket(t: &MockTicket) -> Value {
        let pre = match &t.precondition {
            Some(s) => Value::Map(vec![
                (
                    String::from("kind"),
                    Value::Str(String::from("file_generation")),
                ),
                (String::from("summary"), Value::Str(s.clone())),
            ]),
            None => Value::Null,
        };
        Value::Map(vec![
            (String::from("id"), Value::U64(t.id)),
            (String::from("pid"), Value::U64(42)),
            (String::from("session_id"), Value::U64(1)),
            (String::from("state"), Value::Str(String::from(t.state))),
            (String::from("status"), Value::Str(String::from(t.state))),
            (String::from("service"), Value::Str(String::from("net"))),
            (String::from("action"), Value::Str(String::from("http_get"))),
            (String::from("resource"), Value::Str(t.resource.clone())),
            (
                String::from("short_code"),
                Value::Str(String::from(t.short_code)),
            ),
            (
                String::from("request_digest"),
                Value::Str(String::from("7692c3ad3540bb80deadbeef12345678")),
            ),
            (String::from("preview"), Value::Str(t.preview.clone())),
            (
                String::from("agent_reason"),
                t.reason
                    .as_ref()
                    .map_or(Value::Null, |r| Value::Str(r.clone())),
            ),
            (
                String::from("agent_reason_untrusted"),
                Value::Bool(t.reason.is_some()),
            ),
            (String::from("precondition"), pre),
            (
                String::from("mission_id"),
                t.mission_id.map_or(Value::Null, Value::U64),
            ),
            (String::from("expires_tick"), Value::U64(900_000)),
        ])
    }

    fn rendered_text(&self) -> String {
        self.last_scene_cmds
            .iter()
            .filter_map(|c| c.get("text").and_then(Value::as_str))
            .collect::<Vec<&str>>()
            .join(" ")
    }

    fn node_text(&self, name: &str) -> &str {
        self.last_scene_nodes
            .iter()
            .find(|n| n.get("name").and_then(Value::as_str) == Some(name))
            .and_then(|n| n.get("text").and_then(Value::as_str))
            .unwrap_or("")
    }
}

impl GuardBus for MockAgentsBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        let ok = |payload: Value| {
            Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload,
                audit_seq: 1,
            })
        };
        match (req.service.as_str(), req.action.as_str()) {
            ("ui", "shell_config") => {
                if let Some(cfg) = self.shell_config.clone() {
                    ok(cfg)
                } else {
                    Err(RBusError::NotFound)
                }
            }
            ("ui", "open") => {
                self.opened_title =
                    String::from(req.arg("title").and_then(Value::as_str).unwrap_or(""));
                ok(Value::Map(vec![(String::from("window_id"), Value::U64(7))]))
            }
            ("ui", "set_scene") => {
                self.last_scene_wire_bytes = req.encode().map(|b| b.len()).unwrap_or(usize::MAX);
                if let Some(nodes) = req.arg("nodes").and_then(Value::as_list) {
                    self.last_scene_nodes = nodes.to_vec();
                }
                if let Some(cmds) = req.arg("cmds").and_then(Value::as_list) {
                    self.last_scene_cmds = cmds.to_vec();
                }
                ok(Value::Null)
            }
            ("ui", "close") => ok(Value::Null),
            ("ui", "poll_event") => {
                if let Some(ev) = self.events.pop_front() {
                    ok(Value::Map(vec![
                        (String::from("has_event"), Value::Bool(true)),
                        (String::from("node_id"), Value::U64(ev.node_id)),
                        (String::from("action"), Value::Str(String::from(ev.action))),
                        (String::from("arg"), Value::Str(ev.arg)),
                        (String::from("origin"), Value::Str(String::from(ev.origin))),
                        (
                            String::from("synthetic_admin"),
                            Value::Bool(ev.synthetic_admin),
                        ),
                    ]))
                } else {
                    ok(Value::Map(vec![(
                        String::from("has_event"),
                        Value::Bool(false),
                    )]))
                }
            }

            // Agent sessions & policy
            ("agent", "session_list") => {
                let stop_val = match &self.session_stop_stage {
                    Some(stage) => Value::Map(vec![
                        (String::from("stage"), Value::Str(stage.clone())),
                        (String::from("access_revoked"), Value::Bool(true)),
                        (String::from("missions_suspended"), Value::Bool(true)),
                        (
                            String::from("pending_run_ids"),
                            Value::List(
                                self.session_pending_runs
                                    .iter()
                                    .map(|&r| Value::U64(r))
                                    .collect(),
                            ),
                        ),
                    ]),
                    None => Value::Null,
                };
                ok(Value::Map(vec![
                    (
                        String::from("sessions"),
                        Value::List(vec![
                            Value::Map(vec![
                                (String::from("session_id"), Value::U64(1)),
                                (
                                    String::from("name"),
                                    Value::Str(String::from("claude-code")),
                                ),
                                (
                                    String::from("kind"),
                                    Value::Str(String::from("external_mcp")),
                                ),
                                (
                                    String::from("state"),
                                    Value::Str(self.session_state.clone()),
                                ),
                                (String::from("subject_pid"), Value::U64(42)),
                                (String::from("created_tick"), Value::U64(100)),
                                (String::from("expires_tick"), Value::U64(3_600_100)),
                                (String::from("active_mission_id"), Value::U64(1)),
                                (String::from("active_grants"), Value::U64(3)),
                                (String::from("stop"), stop_val),
                            ]),
                            Value::Map(vec![
                                (String::from("session_id"), Value::U64(2)),
                                (String::from("name"), Value::Str(String::from("copilot"))),
                                (
                                    String::from("kind"),
                                    Value::Str(String::from("internal_assistant")),
                                ),
                                (String::from("state"), Value::Str(String::from("expired"))),
                                (String::from("subject_pid"), Value::U64(18)),
                                (String::from("created_tick"), Value::U64(10)),
                                (String::from("expires_tick"), Value::U64(50)),
                                (String::from("active_mission_id"), Value::Null),
                                (String::from("active_grants"), Value::U64(0)),
                                (String::from("stop"), Value::Null),
                            ]),
                        ]),
                    ),
                    (String::from("count"), Value::U64(2)),
                ]))
            }
            ("agent", "session_stop") => {
                let sid = req.arg("session_id").and_then(Value::as_u64).unwrap_or(0);
                self.calls.push((
                    String::from("agent"),
                    String::from("session_stop"),
                    format!("{sid}"),
                ));
                let stage = if !self.session_pending_runs.is_empty() {
                    self.session_state = String::from("stopping");
                    "terminating_runs"
                } else {
                    self.session_state = String::from("stopped");
                    "stopped"
                };
                self.session_stop_stage = Some(String::from(stage));
                ok(Value::Map(vec![
                    (String::from("session_id"), Value::U64(sid)),
                    (
                        String::from("state"),
                        Value::Str(self.session_state.clone()),
                    ),
                    (String::from("stage"), Value::Str(String::from(stage))),
                    (String::from("access_revoked"), Value::Bool(true)),
                    (String::from("missions_suspended"), Value::Bool(true)),
                    (
                        String::from("pending_run_ids"),
                        Value::List(
                            self.session_pending_runs
                                .iter()
                                .map(|&r| Value::U64(r))
                                .collect(),
                        ),
                    ),
                    (String::from("revoked_grants"), Value::U64(3)),
                    (String::from("suspended_missions"), Value::U64(1)),
                ]))
            }
            ("agent", "policy_show") => ok(Value::Map(vec![
                (
                    String::from("status"),
                    Value::Str(String::from(self.policy_status)),
                ),
                (String::from("rule_count"), Value::U64(1)),
                (String::from("error_code"), Value::Str(String::new())),
                (String::from("error"), Value::Str(String::new())),
                (
                    String::from("rules"),
                    Value::List(vec![Value::Map(vec![
                        (String::from("label"), Value::Str(String::from("dev-mcp"))),
                        (
                            String::from("agent"),
                            Value::Str(String::from("claude-code")),
                        ),
                        (
                            String::from("kind"),
                            Value::Str(String::from("external_mcp")),
                        ),
                        (
                            String::from("scope"),
                            Value::Str(String::from("/work/tienda")),
                        ),
                        (
                            String::from("actions"),
                            Value::Str(String::from("read,write")),
                        ),
                        (
                            String::from("confirmation"),
                            Value::Str(String::from("none")),
                        ),
                        (String::from("max_ttl_ms"), Value::U64(3_600_000)),
                    ])]),
                ),
            ])),
            ("agent", "policy_reload") => {
                self.calls.push((
                    String::from("agent"),
                    String::from("policy_reload"),
                    String::new(),
                ));
                ok(Value::Map(vec![(
                    String::from("status"),
                    Value::Str(String::from("loaded")),
                )]))
            }

            // Missions
            ("mission", "list") => ok(Value::Map(vec![
                (
                    String::from("missions"),
                    Value::List(vec![
                        Value::Map(vec![
                            (String::from("mission_id"), Value::U64(1)),
                            (
                                String::from("name"),
                                Value::Str(String::from("Fix discounts")),
                            ),
                            (
                                String::from("scope"),
                                Value::Str(String::from("/work/tienda")),
                            ),
                            (
                                String::from("display_branch"),
                                Value::Str(String::from("mission/1")),
                            ),
                            (String::from("subject_pid"), Value::U64(42)),
                            (String::from("session_id"), Value::U64(1)),
                            (
                                String::from("state"),
                                Value::Str(self.mission_state.clone()),
                            ),
                            (
                                String::from("review_digest"),
                                Value::Str(self.mission_digest.clone()),
                            ),
                            (
                                String::from("comment"),
                                Value::Str(self.mission_comment.clone()),
                            ),
                            (String::from("steps_used"), Value::U64(3)),
                            (String::from("max_steps"), Value::U64(16)),
                            (String::from("changes"), Value::U64(2)),
                            (String::from("conflicts"), Value::U64(0)),
                            (
                                String::from("egress_policy"),
                                Value::Str(String::from("deny")),
                            ),
                            (String::from("active_grants"), Value::U64(2)),
                            (
                                String::from("reconcile_status"),
                                Value::Str(String::from("ok")),
                            ),
                            (
                                String::from("undo_available"),
                                Value::Bool(self.mission_state == "merged"),
                            ),
                        ]),
                        Value::Map(vec![
                            (String::from("mission_id"), Value::U64(2)),
                            (
                                String::from("name"),
                                Value::Str(String::from("Old cleanup")),
                            ),
                            (
                                String::from("scope"),
                                Value::Str(String::from("/work/docs")),
                            ),
                            (
                                String::from("display_branch"),
                                Value::Str(String::from("mission/2")),
                            ),
                            (String::from("subject_pid"), Value::U64(18)),
                            (String::from("session_id"), Value::U64(2)),
                            (String::from("state"), Value::Str(String::from("merged"))),
                            (String::from("changes"), Value::U64(1)),
                            (String::from("conflicts"), Value::U64(0)),
                            (
                                String::from("reconcile_status"),
                                Value::Str(String::from("ok")),
                            ),
                            (String::from("undo_available"), Value::Bool(true)),
                        ]),
                    ]),
                ),
                (String::from("orphans"), Value::List(Vec::new())),
            ])),
            ("mission", "diff") => {
                let mut rows = Vec::new();
                for i in 1..=self.diff_rows_count {
                    let kind = if i == 2 || i == 34 {
                        "chg"
                    } else if i == 35 {
                        "add"
                    } else {
                        "same"
                    };
                    rows.push(Value::Map(vec![
                        (String::from("kind"), Value::Str(String::from(kind))),
                        (
                            String::from("left_no"),
                            Value::U64(if kind == "add" { 0 } else { i as u64 }),
                        ),
                        (
                            String::from("left"),
                            Value::Str(if kind == "add" {
                                String::new()
                            } else {
                                format!("old_line_{i}();")
                            }),
                        ),
                        (String::from("right_no"), Value::U64(i as u64)),
                        (
                            String::from("right"),
                            Value::Str(format!("new_line_{i}_hunk();")),
                        ),
                    ]));
                }
                ok(Value::Map(vec![
                    (String::from("mission_id"), Value::U64(1)),
                    (
                        String::from("display_branch"),
                        Value::Str(String::from("mission/1")),
                    ),
                    (
                        String::from("name"),
                        Value::Str(String::from("Fix discounts")),
                    ),
                    (
                        String::from("state"),
                        Value::Str(self.mission_state.clone()),
                    ),
                    (
                        String::from("review_digest"),
                        Value::Str(self.mission_digest.clone()),
                    ),
                    (String::from("conflicts"), Value::U64(0)),
                    (
                        String::from("files"),
                        Value::List(vec![
                            Value::Map(vec![
                                (
                                    String::from("path"),
                                    Value::Str(String::from("/work/tienda/price.js")),
                                ),
                                (String::from("kind"), Value::Str(String::from("modified"))),
                                (String::from("conflict"), Value::Bool(false)),
                                (String::from("added_lines"), Value::U64(3)),
                                (String::from("removed_lines"), Value::U64(2)),
                                (String::from("rows"), Value::List(rows)),
                            ]),
                            Value::Map(vec![
                                (
                                    String::from("path"),
                                    Value::Str(String::from("/work/tienda/test.js")),
                                ),
                                (String::from("kind"), Value::Str(String::from("added"))),
                                (String::from("conflict"), Value::Bool(false)),
                                (String::from("added_lines"), Value::U64(1)),
                                (String::from("removed_lines"), Value::U64(0)),
                                (
                                    String::from("rows"),
                                    Value::List(vec![Value::Map(vec![
                                        (String::from("kind"), Value::Str(String::from("add"))),
                                        (String::from("left_no"), Value::U64(0)),
                                        (String::from("left"), Value::Str(String::new())),
                                        (String::from("right_no"), Value::U64(1)),
                                        (
                                            String::from("right"),
                                            Value::Str(String::from(
                                                "assert(discount(100) === 90);",
                                            )),
                                        ),
                                    ])]),
                                ),
                            ]),
                        ]),
                    ),
                ]))
            }
            ("mission", "merge") => {
                let mid = req.arg("mission_id").and_then(Value::as_u64).unwrap_or(0);
                let dig = req
                    .arg("expected_digest")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                self.mission_state = String::from("merged");
                self.calls.push((
                    String::from("mission"),
                    String::from("merge"),
                    format!("{mid}:{dig}"),
                ));
                ok(Value::Map(vec![
                    (String::from("applied"), Value::U64(2)),
                    (String::from("revoked_grants"), Value::U64(2)),
                ]))
            }
            ("mission", "request_changes") => {
                let mid = req.arg("mission_id").and_then(Value::as_u64).unwrap_or(0);
                let note = req.arg("comment").and_then(Value::as_str).unwrap_or("");
                self.mission_state = String::from("open");
                self.mission_comment = String::from(note);
                self.calls.push((
                    String::from("mission"),
                    String::from("request_changes"),
                    format!("{mid}:{note}"),
                ));
                ok(Value::Map(vec![
                    (String::from("mission_id"), Value::U64(mid)),
                    (String::from("state"), Value::Str(String::from("open"))),
                ]))
            }
            ("mission", "refresh") => {
                let mid = req.arg("mission_id").and_then(Value::as_u64).unwrap_or(0);
                self.calls.push((
                    String::from("mission"),
                    String::from("refresh"),
                    format!("{mid}"),
                ));
                ok(Value::Map(vec![(
                    String::from("mission_id"),
                    Value::U64(mid),
                )]))
            }
            ("mission", "undo") => {
                let mid = req.arg("mission_id").and_then(Value::as_u64).unwrap_or(0);
                if mid == 1 {
                    self.mission_state = String::from("undone");
                }
                self.calls.push((
                    String::from("mission"),
                    String::from("undo"),
                    format!("{mid}"),
                ));
                ok(Value::Map(vec![(
                    String::from("state"),
                    Value::Str(String::from("undone")),
                )]))
            }
            ("mission", "abandon") => {
                let mid = req.arg("mission_id").and_then(Value::as_u64).unwrap_or(0);
                self.mission_state = String::from("discarded");
                self.calls.push((
                    String::from("mission"),
                    String::from("abandon"),
                    format!("{mid}"),
                ));
                ok(Value::Map(vec![(
                    String::from("discarded"),
                    Value::Bool(true),
                )]))
            }
            ("mission", "suspend") => {
                let mid = req.arg("mission_id").and_then(Value::as_u64).unwrap_or(0);
                self.mission_state = String::from("suspended");
                self.calls.push((
                    String::from("mission"),
                    String::from("suspend"),
                    format!("{mid}"),
                ));
                ok(Value::Map(vec![(
                    String::from("state"),
                    Value::Str(String::from("suspended")),
                )]))
            }
            ("mission", "resume") => {
                let mid = req.arg("mission_id").and_then(Value::as_u64).unwrap_or(0);
                self.mission_state = String::from("open");
                self.calls.push((
                    String::from("mission"),
                    String::from("resume"),
                    format!("{mid}"),
                ));
                ok(Value::Map(vec![(
                    String::from("state"),
                    Value::Str(String::from("open")),
                )]))
            }

            // Isolated runs
            ("run", "list") => {
                let mid_filter = req.arg("mission_id").and_then(Value::as_u64);
                self.run_list_filters.push(mid_filter);
                let mut runs = vec![Value::Map(vec![
                    (String::from("run_id"), Value::U64(11)),
                    (String::from("mission_id"), Value::U64(1)),
                    (String::from("kind"), Value::Str(String::from("js"))),
                    (
                        String::from("entry"),
                        Value::Str(String::from("/work/tienda/test.js")),
                    ),
                    (String::from("state"), Value::Str(self.run_state.clone())),
                    (
                        String::from("done"),
                        Value::Bool(!matches!(self.run_state.as_str(), "queued" | "running")),
                    ),
                    (String::from("exit_code"), Value::U64(0)),
                    (String::from("output_bytes"), Value::U64(262_144)),
                    (String::from("truncated"), Value::Bool(self.run_truncated)),
                ])];
                if mid_filter.is_none() {
                    runs.push(Value::Map(vec![
                        (String::from("run_id"), Value::U64(12)),
                        (String::from("mission_id"), Value::U64(2)),
                        (String::from("kind"), Value::Str(String::from("wasm"))),
                        (
                            String::from("entry"),
                            Value::Str(String::from("/work/docs/check.wasm")),
                        ),
                        (String::from("state"), Value::Str(String::from("completed"))),
                        (String::from("done"), Value::Bool(true)),
                        (String::from("exit_code"), Value::U64(0)),
                        (String::from("output_bytes"), Value::U64(128)),
                        (String::from("truncated"), Value::Bool(false)),
                    ]));
                }
                ok(Value::Map(vec![
                    (String::from("runs"), Value::List(runs)),
                    (String::from("count"), Value::U64(1)),
                ]))
            }
            ("run", "output") => {
                let rid = req.arg("run_id").and_then(Value::as_u64).unwrap_or(0);
                let mut text = String::new();
                for i in 1..=self.run_output_lines {
                    text.push_str(&format!("test line {i}: PASS\n"));
                }
                ok(Value::Map(vec![
                    (String::from("run_id"), Value::U64(rid)),
                    (String::from("output"), Value::Str(text)),
                    (String::from("output_bytes"), Value::U64(262_144)),
                    (String::from("truncated"), Value::Bool(self.run_truncated)),
                ]))
            }
            ("run", "cancel") => {
                let rid = req.arg("run_id").and_then(Value::as_u64).unwrap_or(0);
                self.run_state = String::from("cancelled");
                self.calls.push((
                    String::from("run"),
                    String::from("cancel"),
                    format!("{rid}"),
                ));
                ok(Value::Map(vec![
                    (String::from("run_id"), Value::U64(rid)),
                    (String::from("state"), Value::Str(String::from("cancelled"))),
                    (String::from("done"), Value::Bool(true)),
                ]))
            }

            // Exact-content approvals
            ("approval", "list") => {
                let entries = self
                    .approval_tickets
                    .iter()
                    .map(Self::encode_ticket)
                    .collect();
                ok(Value::Map(vec![(
                    String::from("entries"),
                    Value::List(entries),
                )]))
            }
            ("approval", "show") => {
                let id = req.arg("id").and_then(Value::as_u64).unwrap_or(0);
                if let Some(t) = self.approval_tickets.iter().find(|t| t.id == id) {
                    ok(Self::encode_ticket(t))
                } else {
                    Err(RBusError::NotFound)
                }
            }
            ("approval", "approve") => {
                let id = req.arg("id").and_then(Value::as_u64).unwrap_or(0);
                let mode = req.arg("mode").and_then(Value::as_str).unwrap_or("once");
                let code = req.arg("code").and_then(Value::as_str).unwrap_or("");
                let mid = req.arg("mission_id").and_then(Value::as_u64).unwrap_or(0);
                if let Some(t) = self.approval_tickets.iter_mut().find(|t| t.id == id) {
                    t.state = "approved";
                }
                self.calls.push((
                    String::from("approval"),
                    String::from("approve"),
                    format!("{id}:{mode}:{mid}:{code}"),
                ));
                ok(Value::Map(vec![(
                    String::from("state"),
                    Value::Str(String::from("approved")),
                )]))
            }
            ("approval", "deny") => {
                let id = req.arg("id").and_then(Value::as_u64).unwrap_or(0);
                let code = req.arg("code").and_then(Value::as_str).unwrap_or("");
                if let Some(t) = self.approval_tickets.iter_mut().find(|t| t.id == id) {
                    t.state = "denied";
                }
                self.calls.push((
                    String::from("approval"),
                    String::from("deny"),
                    format!("{id}:{code}"),
                ));
                ok(Value::Map(vec![(
                    String::from("state"),
                    Value::Str(String::from("denied")),
                )]))
            }

            // Snapshots, Audit & Firewall
            ("snap", "list") => ok(Value::Map(vec![(
                String::from("snapshots"),
                Value::List(vec![Value::Map(vec![(
                    String::from("name"),
                    Value::Str(String::from("ai-pre-1")),
                )])]),
            )])),
            ("snap", "diff") => ok(Value::Map(vec![(
                String::from("entries"),
                Value::List(vec![Value::Map(vec![
                    (String::from("kind"), Value::Str(String::from("modified"))),
                    (
                        String::from("path"),
                        Value::Str(String::from("/work/tienda/price.js")),
                    ),
                ])]),
            )])),
            ("snap", "rollback") => {
                let snap = req.arg("name").and_then(Value::as_str).unwrap_or("");
                self.calls.push((
                    String::from("snap"),
                    String::from("rollback"),
                    String::from(snap),
                ));
                ok(Value::Map(vec![(
                    String::from("rolled_back"),
                    Value::Bool(true),
                )]))
            }
            ("audit", "grants") => ok(Value::Map(vec![(
                String::from("grants"),
                Value::List(vec![Value::Map(vec![
                    (String::from("id"), Value::U64(1)),
                    (String::from("pid"), Value::U64(42)),
                    (
                        String::from("scope"),
                        Value::Str(String::from("/work/tienda")),
                    ),
                    (String::from("revoked"), Value::Bool(false)),
                ])]),
            )])),
            ("audit", "tail") => ok(Value::Map(vec![(
                String::from("entries"),
                Value::List(vec![Value::Map(vec![
                    (String::from("seq"), Value::U64(42)),
                    (String::from("pid"), Value::U64(42)),
                    (String::from("outcome"), Value::Str(String::from("denied"))),
                    (String::from("service"), Value::Str(String::from("vfs"))),
                    (String::from("action"), Value::Str(String::from("read"))),
                    (String::from("resource"), Value::Str(String::from("/vault"))),
                ])]),
            )])),
            ("audit", "verify") => {
                self.calls
                    .push((String::from("audit"), String::from("verify"), String::new()));
                ok(Value::Map(vec![
                    (String::from("ok"), Value::Bool(self.audit_verify_ok)),
                    (String::from("entries_checked"), Value::U64(42)),
                    (String::from("tip_seq"), Value::U64(42)),
                    (
                        String::from("tip_hash"),
                        Value::Str(String::from("0123456789abcdef")),
                    ),
                    (
                        String::from("rollback_events"),
                        Value::U64(self.audit_rollback_events),
                    ),
                    (
                        String::from("tampered_seq"),
                        self.audit_tampered_seq.map_or(Value::Null, Value::U64),
                    ),
                    (
                        String::from("error"),
                        if self.audit_verify_ok {
                            Value::Null
                        } else {
                            Value::Str(String::from("entry_hash_mismatch"))
                        },
                    ),
                ]))
            }
            ("audit", "revoke_pid") => {
                let pid = req.arg("pid").and_then(Value::as_u64).unwrap_or(0);
                self.calls.push((
                    String::from("audit"),
                    String::from("revoke_pid"),
                    format!("{pid}"),
                ));
                ok(Value::Map(vec![
                    (String::from("pid"), Value::U64(pid)),
                    (String::from("revoked_count"), Value::U64(1)),
                ]))
            }
            ("net", "list_app_policies") => ok(Value::Map(vec![
                (String::from("total_allowed"), Value::U64(3)),
                (String::from("total_blocked"), Value::U64(2)),
                (
                    String::from("policies"),
                    Value::List(vec![Value::Map(vec![
                        (String::from("target"), Value::Str(String::from("mcp"))),
                        (String::from("kind"), Value::Str(String::from("role"))),
                        (String::from("policy"), Value::Str(String::from("deny"))),
                        (String::from("host"), Value::Str(String::new())),
                        (String::from("port"), Value::U64(0)),
                        (String::from("allowed"), Value::U64(0)),
                        (String::from("blocked"), Value::U64(2)),
                    ])]),
                ),
            ])),
            ("net", "set_app_policy") => {
                let target = req.arg("target").and_then(Value::as_str).unwrap_or("");
                let policy = req.arg("policy").and_then(Value::as_str).unwrap_or("");
                self.calls.push((
                    String::from("net"),
                    String::from("set_app_policy"),
                    format!("{target}:{policy}"),
                ));
                ok(Value::Map(vec![(String::from("ok"), Value::Bool(true))]))
            }
            _ => Err(RBusError::NotFound),
        }
    }

    fn clock_ticks(&self) -> u64 {
        1_000
    }

    fn sleep_briefly(&mut self) {}
}

fn assert_scene_valid(nodes: &[Value], cmds: &[Value], wire_bytes: usize, w: u64, h: u64) {
    assert!(!nodes.is_empty(), "scene must contain semantic nodes");
    assert_eq!(
        nodes[0].get("name").and_then(Value::as_str),
        Some("Agents"),
        "root document title must be Agents"
    );
    assert!(
        wire_bytes < 32_768,
        "set_scene wire payload {wire_bytes} exceeded CALL_IN_CAP (32768)"
    );
    assert!(
        cmds.len() < 320,
        "expected compact draw cmd count < 320, got {}",
        cmds.len()
    );
    let mut interactive: Vec<(&str, u64, u64, u64, u64)> = Vec::new();
    for node in nodes {
        let nx = node.get("x").and_then(Value::as_u64).unwrap_or(0);
        let ny = node.get("y").and_then(Value::as_u64).unwrap_or(0);
        let nw = node.get("w").and_then(Value::as_u64).unwrap_or(0);
        let nh = node.get("h").and_then(Value::as_u64).unwrap_or(0);
        let name = node.get("name").and_then(Value::as_str).unwrap_or("?");
        let role = node.get("role").and_then(Value::as_str).unwrap_or("");
        assert!(
            nx + nw <= w && ny + nh <= h,
            "node '{name}' bounds ({nx},{ny},{nw},{nh}) exceed viewport {w}x{h}"
        );
        if matches!(role, "button" | "text_input") && nw > 0 && nh > 0 {
            for &(oname, ox, oy, ow, oh) in &interactive {
                let sep_x = nx + nw <= ox || ox + ow <= nx;
                let sep_y = ny + nh <= oy || oy + oh <= ny;
                assert!(
                    sep_x || sep_y,
                    "interactive controls '{name}' ({nx},{ny},{nw},{nh}) and '{oname}' ({ox},{oy},{ow},{oh}) overlap in {w}x{h}"
                );
            }
            interactive.push((name, nx, ny, nw, nh));
        }
    }
}

#[test]
fn all_four_tabs_render_cleanly_in_dark_and_light_across_800x600_and_960x640() {
    for dark in [true, false] {
        let theme_str = if dark { "dark" } else { "light" };
        let expected_bg = if dark {
            ThemePalette::dark().bg_window
        } else {
            ThemePalette::light().bg_window
        };
        for (cw, ch) in [
            (480u64, 360u64),
            (800u64, 600u64),
            (960u64, 640u64),
            (1920u64, 1080u64),
        ] {
            let resize_arg = format!("{cw}x{ch}");
            let tab_sequences: [&[u64]; 6] = [
                &[NODE_TAB_CHANGES],
                &[NODE_TAB_CHANGES, NODE_MISSION_REQUEST_CHANGES],
                &[NODE_TAB_RUNS],
                &[NODE_TAB_PERMISSIONS],
                &[NODE_TAB_PERMISSIONS, NODE_PERM_SUB_POLICY],
                &[NODE_TAB_HISTORY, NODE_AUDIT_VERIFY],
            ];
            for seq in tab_sequences {
                let mut evs = VecDeque::new();
                evs.push_back(MockEvent::hw(0, "resize", &resize_arg));
                for &nid in seq {
                    evs.push_back(MockEvent::hw(nid, "click", ""));
                }
                evs.push_back(MockEvent::hw(0, "close", ""));
                let mut bus = MockAgentsBus::new(evs);
                bus.shell_config = Some(Value::Map(vec![
                    (String::from("theme"), Value::Str(String::from(theme_str))),
                    (String::from("accent"), Value::Str(String::from("ember"))),
                ]));
                let cfg = GuardConfig::parse("").unwrap();
                execute(&cfg, &mut bus).unwrap();
                assert_eq!(bus.opened_title, "Agents");
                assert_eq!(
                    bus.last_scene_cmds[0].get("color").and_then(Value::as_u64),
                    Some(u64::from(expected_bg))
                );
                assert_scene_valid(
                    &bus.last_scene_nodes,
                    &bus.last_scene_cmds,
                    bus.last_scene_wire_bytes,
                    cw,
                    ch,
                );
            }
        }
    }
}

#[test]
fn scrollable_diff_navigation_clamping_multi_hunk_and_wheel_keys() {
    let mut bus = MockAgentsBus::new([
        MockEvent::hw(0, "resize", "800x600"),
        MockEvent::hw(NODE_DIFF_PAGE_DOWN, "click", ""),
        MockEvent::hw(NODE_DIFF_PAGE_DOWN, "click", ""),
        MockEvent::hw(NODE_DIFF_SCROLL_DOWN, "click", ""),
        MockEvent::hw(0, "scroll", "-1"),
        MockEvent::hw(0, "key", "End"),
        MockEvent::hw(0, "close", ""),
    ]);
    let cfg = GuardConfig::parse("").unwrap();
    execute(&cfg, &mut bus).unwrap();

    // Scrolled all the way to the bottom hunk (lines 34-36 must now be rendered!).
    let text = bus.rendered_text();
    assert!(
        text.contains("new_line_35_hunk();"),
        "expected bottom diff hunk rendered after scrolling, got: {text}"
    );

    // Now test scrolling back to top and clamping at 0, then switching to file 2.
    let mut bus2 = MockAgentsBus::new([
        MockEvent::hw(0, "resize", "800x600"),
        MockEvent::hw(NODE_DIFF_PAGE_DOWN, "click", ""),
        MockEvent::hw(NODE_DIFF_SCROLL_UP, "click", ""),
        MockEvent::hw(NODE_DIFF_PAGE_UP, "click", ""),
        MockEvent::hw(NODE_DIFF_PAGE_UP, "click", ""), // clamps cleanly at 0
        MockEvent::hw(0, "scroll", "1"),               // wheel up clamps at 0
        MockEvent::hw(NODE_DIFF_NEXT_FILE, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    execute(&cfg, &mut bus2).unwrap();
    let summary = bus2.node_text("diff_view_summary");
    assert!(
        summary.contains("/work/tienda/test.js"),
        "expected switched file in diff_view_summary, got: {summary}"
    );
    assert!(
        summary.contains("(row 1/1)"),
        "expected scroll offset reset on file switch, got: {summary}"
    );
}

#[test]
fn changes_tab_request_changes_presets_refresh_merge_and_abandon() {
    let mut bus = MockAgentsBus::new([
        MockEvent::hw(NODE_MISSION_REQUEST_CHANGES, "click", ""),
        MockEvent::hw(NODE_FEEDBACK_PRESET_BASE + 1, "click", ""),
        MockEvent::hw(NODE_FEEDBACK_INPUT, "set_value", "Add negative price test"),
        MockEvent::hw(NODE_MISSION_SEND_CHANGES, "click", ""),
        MockEvent::hw(NODE_MISSION_REFRESH_ACTIVE, "click", ""),
        MockEvent::hw(NODE_MISSION_MERGE_ACTIVE, "click", ""),
        MockEvent::hw(NODE_MISSION_UNDO_ACTIVE, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    let cfg = GuardConfig::parse("").unwrap();
    let report = execute(&cfg, &mut bus).unwrap();
    assert_eq!(report.decisions, 4);
    assert_eq!(
        bus.calls,
        vec![
            (
                String::from("mission"),
                String::from("request_changes"),
                String::from("1:Add negative price test")
            ),
            (
                String::from("mission"),
                String::from("refresh"),
                String::from("1")
            ),
            (
                String::from("mission"),
                String::from("merge"),
                String::from("1:")
            ),
            (
                String::from("mission"),
                String::from("undo"),
                String::from("1")
            ),
        ]
    );

    // Abandon flow
    let mut bus2 = MockAgentsBus::new([
        MockEvent::hw(NODE_MISSION_ABANDON_ACTIVE, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    let report2 = execute(&cfg, &mut bus2).unwrap();
    assert_eq!(report2.decisions, 1);
    assert!(
        bus2.calls
            .iter()
            .any(|(s, a, _)| s == "mission" && a == "abandon")
    );
}

#[test]
fn runs_tab_loads_list_fetches_output_scrolls_cancels_and_toggles_filter() {
    let mut bus = MockAgentsBus::new([
        MockEvent::hw(NODE_TAB_RUNS, "click", ""),
        MockEvent::hw(NODE_RUN_FILTER_TOGGLE, "click", ""),
        MockEvent::hw(NODE_RUN_SELECT_BASE, "click", ""),
        MockEvent::hw(NODE_RUN_OUT_PGDN, "click", ""),
        MockEvent::hw(NODE_RUN_CANCEL_ACTIVE, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    let cfg = GuardConfig::parse("").unwrap();
    let report = execute(&cfg, &mut bus).unwrap();
    assert_eq!(report.decisions, 1);
    assert!(
        bus.run_list_filters.contains(&Some(1)) && bus.run_list_filters.contains(&None),
        "expected both mission-filtered and all-missions run.list queries, got: {:?}",
        bus.run_list_filters
    );
    assert!(
        bus.calls
            .iter()
            .any(|(s, a, arg)| s == "run" && a == "cancel" && arg == "11")
    );
    let text = bus.rendered_text();
    assert!(
        text.contains("TRUNCATED"),
        "expected TRUNCATED tag in Runs tab: {text}"
    );
    assert!(
        text.contains("test line 24: PASS") || text.contains("test line 20: PASS"),
        "expected scrolled run output lines rendered: {text}"
    );
}

#[test]
fn permissions_tab_exact_content_pending_first_paging_decisions_and_guard_subtabs() {
    let mut bus = MockAgentsBus::new([
        MockEvent::hw(0, "resize", "960x640"),
        MockEvent::hw(NODE_TAB_PERMISSIONS, "click", ""),
        MockEvent::hw(NODE_APPROVAL_NEXT, "click", ""),
        MockEvent::hw(NODE_APPROVAL_APPROVE_MISSION, "click", ""),
        MockEvent::hw(NODE_APPROVAL_APPROVE_ONCE, "click", ""),
        MockEvent::hw(NODE_PERM_SUB_POLICY, "click", ""),
        MockEvent::hw(NODE_POLICY_RELOAD, "click", ""),
        MockEvent::hw(NODE_PERM_SUB_FIREWALL, "click", ""),
        MockEvent::hw(NODE_FW_ALLOW_BASE, "click", ""),
        MockEvent::hw(NODE_PERM_SUB_GRANTS, "click", ""),
        MockEvent::hw(NODE_REVOKE_BASE, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    // 4 closed tickets BEFORE 2 pending tickets (#7 and #8) to verify pending-first sort!
    bus.approval_tickets = vec![
        MockTicket {
            id: 1,
            state: "consumed",
            short_code: "000001",
            resource: String::from("/work/old1.txt"),
            preview: String::from("old"),
            reason: None,
            precondition: None,
            mission_id: None,
        },
        MockTicket {
            id: 2,
            state: "denied",
            short_code: "000002",
            resource: String::from("/work/old2.txt"),
            preview: String::from("old"),
            reason: None,
            precondition: None,
            mission_id: None,
        },
        MockTicket {
            id: 7,
            state: "pending",
            short_code: "cafe07",
            resource: String::from("https://registry.rustic.test/pkg"),
            preview: String::from("GET https://registry.rustic.test/pkg"),
            reason: Some(String::from("Download package metadata")),
            precondition: Some(String::from("/work/tienda/pkg.json gen=2")),
            mission_id: Some(1),
        },
        MockTicket {
            id: 8,
            state: "pending",
            short_code: "beef08",
            resource: String::from("/work/release.txt"),
            preview: String::from("write /work/release.txt (120 bytes)"),
            reason: Some(String::from("Write release note")),
            precondition: Some(String::from("/work/release.txt gen=0")),
            mission_id: Some(1),
        },
    ];
    let cfg = GuardConfig::parse("").unwrap();
    let report = execute(&cfg, &mut bus).unwrap();
    assert_eq!(report.decisions, 5);
    // Paging +1 selected pending ticket #8 -> For Mission bound to mission 1 with code beef08.
    assert!(bus.calls.iter().any(|(s, a, arg)| {
        s == "approval" && a == "approve" && arg == "8:for_mission:1:beef08"
    }));
    // Next Approve Once approved pending ticket #7 with code cafe07.
    assert!(
        bus.calls
            .iter()
            .any(|(s, a, arg)| { s == "approval" && a == "approve" && arg == "7:once:0:cafe07" })
    );
    assert!(
        bus.calls
            .iter()
            .any(|(s, a, _)| s == "agent" && a == "policy_reload")
    );
    assert!(
        bus.calls
            .iter()
            .any(|(s, a, arg)| s == "net" && a == "set_app_policy" && arg == "mcp:allow_web")
    );
    assert!(
        bus.calls
            .iter()
            .any(|(s, a, arg)| s == "audit" && a == "revoke_pid" && arg == "42")
    );

    // Verify UNTRUSTED AGENT RATIONALE box and short code are rendered when viewing a pending ticket.
    let mut inspect_bus = MockAgentsBus::new([
        MockEvent::hw(0, "resize", "960x640"),
        MockEvent::hw(NODE_TAB_PERMISSIONS, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    execute(&cfg, &mut inspect_bus).unwrap();
    let rendered = inspect_bus.rendered_text();
    assert!(
        rendered.contains("UNTRUSTED AGENT RATIONALE"),
        "expected untrusted rationale warning box, got: {rendered}"
    );
    assert!(
        rendered.contains("CODE a1b2c3"),
        "expected 6-char short_code badge, got: {rendered}"
    );
    assert!(
        rendered.contains("Fetch live discount rates"),
        "expected agent rationale text, got: {rendered}"
    );
}

#[test]
fn history_tab_audit_verify_verified_vs_tampered_and_mission_undo() {
    let cfg = GuardConfig::parse("").unwrap();

    // 1. Clean verified chain + 1-click Undo on merged mission #2 + snap diff & rollback.
    let mut ok_bus = MockAgentsBus::new([
        MockEvent::hw(NODE_TAB_HISTORY, "click", ""),
        MockEvent::hw(NODE_AUDIT_VERIFY, "click", ""),
        MockEvent::hw(NODE_HISTORY_UNDO_BASE, "click", ""),
        MockEvent::hw(NODE_DIFF_BASE, "click", ""),
        MockEvent::hw(NODE_ROLLBACK_BASE, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    let report = execute(&cfg, &mut ok_bus).unwrap();
    assert_eq!(report.decisions, 2);
    assert!(
        ok_bus
            .calls
            .iter()
            .any(|(s, a, arg)| s == "mission" && a == "undo" && arg == "2")
    );
    assert!(
        ok_bus
            .calls
            .iter()
            .any(|(s, a, arg)| s == "snap" && a == "rollback" && arg == "ai-pre-1")
    );
    assert!(
        ok_bus
            .node_text("audit_verify_status")
            .contains("Chain Verified"),
        "expected Chain Verified status, got: {}",
        ok_bus.node_text("audit_verify_status")
    );

    // 2. Tampered / rollback detected chain displays crisp red alert pill.
    let mut bad_bus = MockAgentsBus::new([
        MockEvent::hw(NODE_TAB_HISTORY, "click", ""),
        MockEvent::hw(NODE_AUDIT_VERIFY, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    bad_bus.audit_verify_ok = false;
    bad_bus.audit_tampered_seq = Some(19);
    execute(&cfg, &mut bad_bus).unwrap();
    assert!(
        bad_bus
            .node_text("audit_verify_status")
            .contains("Tamper / Rollback Detected"),
        "expected Tamper / Rollback Detected status, got: {}",
        bad_bus.node_text("audit_verify_status")
    );
}

#[test]
fn session_pause_and_staged_stop_show_live_feedback_stages() {
    let cfg = GuardConfig::parse("").unwrap();

    // Pause active session -> suspends mission #1 and displays Paused badge;
    // then Stop session with a pending run -> shows TerminatingRuns stage!
    let mut bus = MockAgentsBus::new([
        MockEvent::hw(NODE_SESSION_SELECT_BASE, "click", ""),
        MockEvent::hw(NODE_SESSION_PAUSE, "click", ""),
        MockEvent::hw(NODE_SESSION_STOP, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    bus.session_pending_runs = vec![11];
    let report = execute(&cfg, &mut bus).unwrap();
    assert_eq!(report.decisions, 2);
    assert!(
        bus.calls
            .iter()
            .any(|(s, a, arg)| s == "mission" && a == "suspend" && arg == "1")
    );
    assert!(
        bus.calls
            .iter()
            .any(|(s, a, arg)| s == "agent" && a == "session_stop" && arg == "1")
    );
    assert!(
        bus.node_text("session_stop_stage")
            .contains("TerminatingRuns"),
        "expected TerminatingRuns staged-stop display, got: {}",
        bus.node_text("session_stop_stage")
    );

    // Stop with 0 pending runs reaches Stopped cleanly.
    let mut stop_bus = MockAgentsBus::new([
        MockEvent::hw(NODE_SESSION_STOP, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    execute(&cfg, &mut stop_bus).unwrap();
    assert!(
        stop_bus.node_text("session_stop_stage").contains("Stopped"),
        "expected Stopped stage display, got: {}",
        stop_bus.node_text("session_stop_stage")
    );
}

#[test]
fn strict_input_origin_rejects_synthetic_clicks_on_every_decision_button_and_accepts_hardware() {
    let cfg = GuardConfig::parse("").unwrap();
    let privileged_nodes = [
        NODE_SESSION_PAUSE,
        NODE_SESSION_STOP,
        NODE_MISSION_MERGE_ACTIVE,
        NODE_MISSION_REQUEST_CHANGES,
        NODE_MISSION_SEND_CHANGES,
        NODE_MISSION_REFRESH_ACTIVE,
        NODE_MISSION_UNDO_ACTIVE,
        NODE_MISSION_ABANDON_ACTIVE,
        NODE_MISSION_RESUME_ACTIVE,
        NODE_RUN_CANCEL_ACTIVE,
        NODE_RUN_CANCEL_BASE,
        NODE_APPROVAL_APPROVE_ONCE,
        NODE_APPROVAL_APPROVE_MISSION,
        NODE_APPROVAL_DENY,
        NODE_APPROVE_BASE,
        NODE_DENY_BASE,
        NODE_POLICY_RELOAD,
        NODE_REVOKE_BASE,
        NODE_FW_ALLOW_BASE,
        NODE_FW_DENY_BASE,
        NODE_HISTORY_UNDO_BASE,
        NODE_ROLLBACK_BASE,
    ];

    // 1. Non-admin InputOrigin::Synthetic MUST be rejected on EVERY single decision button!
    let mut events: VecDeque<MockEvent> = privileged_nodes
        .iter()
        .map(|&nid| MockEvent::syn(nid, "click", "", false))
        .collect();
    events.push_back(MockEvent::syn(
        NODE_FEEDBACK_INPUT,
        "submit",
        "spoofed",
        false,
    ));
    events.push_back(MockEvent::hw(0, "close", ""));

    let mut blocked_bus = MockAgentsBus::new(events);
    let rep_blocked = execute(&cfg, &mut blocked_bus).unwrap();
    assert_eq!(rep_blocked.decisions, 0);
    assert!(
        blocked_bus.calls.is_empty(),
        "non-admin synthetic clicks must never execute privileged RBus calls, got: {:?}",
        blocked_bus.calls
    );
    assert!(
        blocked_bus
            .node_text("status")
            .contains("Rejected non-hardware synthetic click"),
        "expected synthetic click rejection status, got: {}",
        blocked_bus.node_text("status")
    );

    // 2. Real InputOrigin::Hardware and broker-verified admin synthetic clicks succeed cleanly.
    let mut ok_bus = MockAgentsBus::new([
        MockEvent::hw(NODE_TAB_PERMISSIONS, "click", ""),
        MockEvent::hw(NODE_APPROVAL_APPROVE_ONCE, "click", ""),
        MockEvent::syn(NODE_SESSION_STOP, "click", "", true),
        MockEvent::hw(0, "close", ""),
    ]);
    let rep_ok = execute(&cfg, &mut ok_bus).unwrap();
    assert_eq!(rep_ok.decisions, 2);
    assert!(
        ok_bus
            .calls
            .iter()
            .any(|(s, a, _)| s == "approval" && a == "approve")
    );
    assert!(
        ok_bus
            .calls
            .iter()
            .any(|(s, a, _)| s == "agent" && a == "session_stop")
    );
}
