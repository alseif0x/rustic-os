// SPDX-License-Identifier: Apache-2.0
//! Unit tests for Agent Guard (`/bin/approvals.elf`) across Approvals, Missions Side-by-Side
//! Diff, Audit/Grants, and App Firewall tabs.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};

use super::*;

struct MockGuardBus {
    events: VecDeque<(u64, &'static str, &'static str)>,
    state: &'static str,
    mission_state: &'static str,
    decided: Vec<(u64, &'static str)>,
    last_scene_nodes: Vec<Value>,
    last_scene_cmds: Vec<Value>,
    shell_config: Option<Value>,
}

impl MockGuardBus {
    fn new(events: impl Into<VecDeque<(u64, &'static str, &'static str)>>) -> Self {
        Self {
            events: events.into(),
            state: "pending",
            mission_state: "open",
            decided: Vec::new(),
            last_scene_nodes: Vec::new(),
            last_scene_cmds: Vec::new(),
            shell_config: None,
        }
    }
}

impl GuardBus for MockGuardBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        match (req.service.as_str(), req.action.as_str()) {
            ("ui", "shell_config") => {
                if let Some(cfg) = self.shell_config.clone() {
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: cfg,
                        audit_seq: 1,
                    })
                } else {
                    Err(RBusError::NotFound)
                }
            }
            ("ui", "open") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![(String::from("window_id"), Value::U64(7))]),
                audit_seq: 1,
            }),
            ("ui", "set_scene") => {
                if let Some(nodes) = req.arg("nodes").and_then(Value::as_list) {
                    self.last_scene_nodes = nodes.to_vec();
                }
                if let Some(cmds) = req.arg("cmds").and_then(Value::as_list) {
                    self.last_scene_cmds = cmds.to_vec();
                }
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Null,
                    audit_seq: 2,
                })
            }
            ("ui", "close") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Null,
                audit_seq: 2,
            }),
            ("ui", "poll_event") => {
                if let Some((node_id, action, arg)) = self.events.pop_front() {
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("has_event"), Value::Bool(true)),
                            (String::from("node_id"), Value::U64(node_id)),
                            (String::from("action"), Value::Str(String::from(action))),
                            (String::from("arg"), Value::Str(String::from(arg))),
                        ]),
                        audit_seq: 3,
                    })
                } else {
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![(String::from("has_event"), Value::Bool(false))]),
                        audit_seq: 3,
                    })
                }
            }
            ("approval", "list") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![(
                    String::from("entries"),
                    Value::List(vec![Value::Map(vec![
                        (String::from("id"), Value::U64(1)),
                        (String::from("pid"), Value::U64(6)),
                        (String::from("state"), Value::Str(String::from(self.state))),
                        (String::from("service"), Value::Str(String::from("vfs"))),
                        (String::from("action"), Value::Str(String::from("write"))),
                        (
                            String::from("resource"),
                            Value::Str(String::from("/work/doc.txt")),
                        ),
                    ])]),
                )]),
                audit_seq: 4,
            }),
            ("approval", "approve") => {
                let id = req.arg("id").and_then(Value::as_u64).unwrap_or(0);
                self.state = "approved";
                self.decided.push((id, "approve"));
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(
                        String::from("state"),
                        Value::Str(String::from("approved")),
                    )]),
                    audit_seq: 5,
                })
            }
            ("mission", "list") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![(
                    String::from("missions"),
                    Value::List(vec![Value::Map(vec![
                        (String::from("mission_id"), Value::U64(1)),
                        (
                            String::from("title"),
                            Value::Str(String::from("Fix parser")),
                        ),
                        (
                            String::from("display_branch"),
                            Value::Str(String::from("mission/1")),
                        ),
                        (String::from("subject_pid"), Value::U64(22)),
                        (
                            String::from("state"),
                            Value::Str(String::from(self.mission_state)),
                        ),
                        (String::from("steps_used"), Value::U64(2)),
                        (String::from("max_steps"), Value::U64(4)),
                        (String::from("changes"), Value::U64(2)),
                        (String::from("conflicts"), Value::U64(0)),
                        (
                            String::from("egress_policy"),
                            Value::Str(String::from("deny")),
                        ),
                        (String::from("active_grants"), Value::U64(3)),
                    ])]),
                )]),
                audit_seq: 14,
            }),
            ("mission", "diff") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![
                    (String::from("mission_id"), Value::U64(1)),
                    (
                        String::from("display_branch"),
                        Value::Str(String::from("mission/1")),
                    ),
                    (
                        String::from("title"),
                        Value::Str(String::from("Fix parser")),
                    ),
                    (
                        String::from("state"),
                        Value::Str(String::from(self.mission_state)),
                    ),
                    (String::from("conflicts"), Value::U64(0)),
                    (
                        String::from("files"),
                        Value::List(vec![
                            Value::Map(vec![
                                (
                                    String::from("path"),
                                    Value::Str(String::from("/work/app.rs")),
                                ),
                                (String::from("kind"), Value::Str(String::from("modified"))),
                                (String::from("conflict"), Value::Bool(false)),
                                (String::from("added_lines"), Value::U64(1)),
                                (String::from("removed_lines"), Value::U64(1)),
                                (
                                    String::from("rows"),
                                    Value::List(vec![Value::Map(vec![
                                        (String::from("kind"), Value::Str(String::from("chg"))),
                                        (String::from("left_no"), Value::U64(2)),
                                        (
                                            String::from("left"),
                                            Value::Str(String::from("let v = 1;")),
                                        ),
                                        (String::from("right_no"), Value::U64(2)),
                                        (
                                            String::from("right"),
                                            Value::Str(String::from("let v = 2;")),
                                        ),
                                    ])]),
                                ),
                            ]),
                            Value::Map(vec![
                                (
                                    String::from("path"),
                                    Value::Str(String::from("/work/notes.txt")),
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
                                            Value::Str(String::from("verified")),
                                        ),
                                    ])]),
                                ),
                            ]),
                        ]),
                    ),
                ]),
                audit_seq: 15,
            }),
            ("mission", "merge") => {
                let mid = req.arg("mission_id").and_then(Value::as_u64).unwrap_or(0);
                self.mission_state = "merged";
                self.decided.push((mid, "mission_merge"));
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("applied"), Value::U64(2)),
                        (String::from("revoked_grants"), Value::U64(3)),
                    ]),
                    audit_seq: 16,
                })
            }
            ("mission", "rollback") => {
                let mid = req.arg("mission_id").and_then(Value::as_u64).unwrap_or(0);
                self.mission_state = "undone";
                self.decided.push((mid, "mission_rollback"));
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(
                        String::from("mode"),
                        Value::Str(String::from("branch_undo")),
                    )]),
                    audit_seq: 17,
                })
            }
            ("mission", "discard") => {
                let mid = req.arg("mission_id").and_then(Value::as_u64).unwrap_or(0);
                self.mission_state = "discarded";
                self.decided.push((mid, "mission_discard"));
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("mission_id"), Value::U64(mid)),
                        (String::from("discarded"), Value::Bool(true)),
                    ]),
                    audit_seq: 18,
                })
            }
            ("snap", "list") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![(
                    String::from("snapshots"),
                    Value::List(vec![Value::Map(vec![(
                        String::from("name"),
                        Value::Str(String::from("ai-pre-1")),
                    )])]),
                )]),
                audit_seq: 6,
            }),
            ("snap", "diff") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![(
                    String::from("entries"),
                    Value::List(vec![Value::Map(vec![
                        (String::from("kind"), Value::Str(String::from("modified"))),
                        (
                            String::from("path"),
                            Value::Str(String::from("/work/doc.txt")),
                        ),
                    ])]),
                )]),
                audit_seq: 7,
            }),
            ("snap", "rollback") => {
                self.decided.push((99, "rollback"));
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("rolled_back"), Value::Bool(true))]),
                    audit_seq: 8,
                })
            }
            ("audit", "grants") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![(
                    String::from("grants"),
                    Value::List(vec![Value::Map(vec![
                        (String::from("id"), Value::U64(1)),
                        (String::from("pid"), Value::U64(42)),
                        (String::from("scope"), Value::Str(String::from("/work"))),
                        (String::from("revoked"), Value::Bool(false)),
                    ])]),
                )]),
                audit_seq: 9,
            }),
            ("audit", "tail") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![(
                    String::from("entries"),
                    Value::List(vec![Value::Map(vec![
                        (String::from("seq"), Value::U64(10)),
                        (String::from("pid"), Value::U64(42)),
                        (String::from("outcome"), Value::Str(String::from("denied"))),
                        (String::from("service"), Value::Str(String::from("vfs"))),
                        (String::from("action"), Value::Str(String::from("read"))),
                        (String::from("resource"), Value::Str(String::from("/etc"))),
                    ])]),
                )]),
                audit_seq: 10,
            }),
            ("audit", "revoke_pid") => {
                let pid = req.arg("pid").and_then(Value::as_u64).unwrap_or(0);
                self.decided.push((pid, "revoke_pid"));
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("pid"), Value::U64(pid)),
                        (String::from("revoked_count"), Value::U64(1)),
                    ]),
                    audit_seq: 11,
                })
            }
            ("net", "list_app_policies") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![
                    (String::from("total_allowed"), Value::U64(3)),
                    (String::from("total_blocked"), Value::U64(1)),
                    (
                        String::from("policies"),
                        Value::List(vec![
                            Value::Map(vec![
                                (String::from("target"), Value::Str(String::from("browser"))),
                                (String::from("kind"), Value::Str(String::from("role"))),
                                (
                                    String::from("policy"),
                                    Value::Str(String::from("allow_web")),
                                ),
                                (String::from("host"), Value::Str(String::new())),
                                (String::from("port"), Value::U64(0)),
                                (String::from("allowed"), Value::U64(3)),
                                (String::from("blocked"), Value::U64(0)),
                            ]),
                            Value::Map(vec![
                                (String::from("target"), Value::Str(String::from("mcp"))),
                                (String::from("kind"), Value::Str(String::from("role"))),
                                (String::from("policy"), Value::Str(String::from("deny"))),
                                (String::from("host"), Value::Str(String::new())),
                                (String::from("port"), Value::U64(0)),
                                (String::from("allowed"), Value::U64(0)),
                                (String::from("blocked"), Value::U64(1)),
                            ]),
                        ]),
                    ),
                ]),
                audit_seq: 12,
            }),
            ("net", "set_app_policy") => {
                let pol = req.arg("policy").and_then(Value::as_str).unwrap_or("deny");
                self.decided
                    .push((if pol == "allow_web" { 1 } else { 0 }, "fw_policy"));
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("ok"), Value::Bool(true))]),
                    audit_seq: 13,
                })
            }
            _ => Err(RBusError::NotFound),
        }
    }

    fn clock_ticks(&self) -> u64 {
        100
    }

    fn sleep_briefly(&mut self) {}
}

#[test]
fn guard_app_lists_approves_ticket_and_exits_on_close() {
    let mut bus = MockGuardBus::new([
        (NODE_APPROVE_BASE, "click", ""),
        (NODE_DIFF_BASE, "click", ""),
        (NODE_ROLLBACK_BASE, "click", ""),
        (0, "close", ""),
    ]);
    let cfg = GuardConfig::parse("").unwrap();
    let report = execute(&cfg, &mut bus).unwrap();
    assert_eq!(report.window_id, 7);
    assert_eq!(report.decisions, 2);
    assert_eq!(bus.decided, vec![(1, "approve"), (99, "rollback")]);
}

#[test]
fn guard_app_audit_tab_lists_grants_and_revokes_pid() {
    let mut bus = MockGuardBus::new([
        (NODE_TAB_AUDIT, "click", ""),
        (NODE_REVOKE_BASE, "click", ""),
        (0, "close", ""),
    ]);
    let cfg = GuardConfig::parse("").unwrap();
    let report = execute(&cfg, &mut bus).unwrap();
    assert_eq!(report.decisions, 1);
    assert_eq!(bus.decided, vec![(42, "revoke_pid")]);
}

#[test]
fn guard_app_firewall_tab_lists_and_toggles_per_app_policies() {
    let mut bus = MockGuardBus::new([
        (NODE_TAB_FIREWALL, "click", ""),
        (NODE_FW_DENY_BASE, "click", ""),
        (NODE_FW_ALLOW_BASE + 1, "click", ""),
        (0, "close", ""),
    ]);
    let cfg = GuardConfig::parse("").unwrap();
    let report = execute(&cfg, &mut bus).unwrap();
    assert_eq!(report.decisions, 2);
    assert_eq!(bus.decided, vec![(0, "fw_policy"), (1, "fw_policy")]);
}

#[test]
fn guard_app_missions_tab_inspects_side_by_side_diff_merges_and_rolls_back() {
    let mut bus = MockGuardBus::new([
        (NODE_TAB_MISSIONS, "click", ""),
        (NODE_MISSION_DIFF_BASE, "click", ""),
        (NODE_DIFF_NEXT_FILE, "click", ""),
        (NODE_DIFF_MERGE_ACTIVE, "click", ""),
        (NODE_DIFF_ROLLBACK_ACTIVE, "click", ""),
        (0, "close", ""),
    ]);
    let cfg = GuardConfig::parse("").unwrap();
    let report = execute(&cfg, &mut bus).unwrap();
    assert_eq!(report.decisions, 2);
    assert_eq!(
        bus.decided,
        vec![(1, "mission_merge"), (1, "mission_rollback")]
    );
    let diff_label = bus
        .last_scene_nodes
        .iter()
        .find(|n| n.get("name").and_then(Value::as_str) == Some("diff_view_summary"))
        .and_then(|n| n.get("text").and_then(Value::as_str))
        .unwrap_or("");
    assert!(
        diff_label.contains("/work/notes.txt"),
        "expected switched file in diff_view_summary, got: {diff_label}"
    );
}

#[test]
fn guard_syncs_light_theme_adapts_diff_colors_resizes_and_stays_under_cmd_budget() {
    use rustic_sdk::ui_kit::ThemePalette;

    let mut bus = MockGuardBus::new([
        (NODE_TAB_MISSIONS, "click", ""),
        (NODE_MISSION_DIFF_BASE, "click", ""),
        (0, "resize", "480x360"),
        (0, "resize", "1920x1080"),
        (0, "close", ""),
    ]);
    bus.shell_config = Some(Value::Map(vec![
        (String::from("theme"), Value::Str(String::from("light"))),
        (String::from("accent"), Value::Str(String::from("emerald"))),
    ]));
    let cfg = GuardConfig::parse("").unwrap();
    execute(&cfg, &mut bus).unwrap();

    assert!(
        bus.last_scene_cmds.len() < 160,
        "expected < 160 cmds, got {}",
        bus.last_scene_cmds.len()
    );
    assert_eq!(
        bus.last_scene_cmds[0].get("color").and_then(Value::as_u64),
        Some(u64::from(ThemePalette::light().bg_window))
    );
    let (_, _, light_add_bg, _) = super::diff::diff_line_colors(&ThemePalette::light());
    assert!(
        bus.last_scene_cmds
            .iter()
            .any(|c| { c.get("color").and_then(Value::as_u64) == Some(u64::from(light_add_bg)) })
    );
}

#[test]
fn guard_prioritizes_pending_tickets_wraps_long_resources_and_pages_cleanly() {
    struct MultiTicketBus {
        events: VecDeque<(u64, &'static str, &'static str)>,
        tickets: Vec<(u64, &'static str, String)>,
        decided: Vec<(u64, &'static str)>,
        last_nodes: Vec<Value>,
        last_cmds: Vec<Value>,
    }

    impl GuardBus for MultiTicketBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            match (req.service.as_str(), req.action.as_str()) {
                ("ui", "open") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("window_id"), Value::U64(9))]),
                    audit_seq: 1,
                }),
                ("ui", "set_scene") => {
                    if let Some(nodes) = req.arg("nodes").and_then(Value::as_list) {
                        self.last_nodes = nodes.to_vec();
                    }
                    if let Some(cmds) = req.arg("cmds").and_then(Value::as_list) {
                        self.last_cmds = cmds.to_vec();
                    }
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq: 2,
                    })
                }
                ("ui", "close") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Null,
                    audit_seq: 2,
                }),
                ("ui", "poll_event") => {
                    if let Some((node_id, action, arg)) = self.events.pop_front() {
                        Ok(CallResponse {
                            status: Ok(()),
                            new_version: None,
                            payload: Value::Map(vec![
                                (String::from("has_event"), Value::Bool(true)),
                                (String::from("node_id"), Value::U64(node_id)),
                                (String::from("action"), Value::Str(String::from(action))),
                                (String::from("arg"), Value::Str(String::from(arg))),
                            ]),
                            audit_seq: 3,
                        })
                    } else {
                        Ok(CallResponse {
                            status: Ok(()),
                            new_version: None,
                            payload: Value::Map(vec![(
                                String::from("has_event"),
                                Value::Bool(false),
                            )]),
                            audit_seq: 3,
                        })
                    }
                }
                ("approval", "list") => {
                    let entries = self
                        .tickets
                        .iter()
                        .map(|(id, st, res)| {
                            Value::Map(vec![
                                (String::from("id"), Value::U64(*id)),
                                (String::from("pid"), Value::U64(42)),
                                (String::from("state"), Value::Str(String::from(*st))),
                                (String::from("service"), Value::Str(String::from("vfs"))),
                                (String::from("action"), Value::Str(String::from("write"))),
                                (String::from("resource"), Value::Str(res.clone())),
                            ])
                        })
                        .collect();
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![(String::from("entries"), Value::List(entries))]),
                        audit_seq: 4,
                    })
                }
                ("approval", "approve") => {
                    let id = req.arg("id").and_then(Value::as_u64).unwrap_or(0);
                    if let Some(t) = self.tickets.iter_mut().find(|t| t.0 == id) {
                        t.1 = "approved";
                    }
                    self.decided.push((id, "approve"));
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![(
                            String::from("state"),
                            Value::Str(String::from("approved")),
                        )]),
                        audit_seq: 5,
                    })
                }
                _ => Err(RBusError::NotFound),
            }
        }
        fn clock_ticks(&self) -> u64 {
            100
        }
        fn sleep_briefly(&mut self) {}
    }

    let long_resource = String::from(
        r#""/work/releases/v5.0/artifacts/security-manifest.json" (4096 bytes, sha256 7692c3ad3540bb80deadbeef12345678)"#,
    );
    // 6 finished tickets first, followed by 2 new pending tickets (#7 and #8).
    let mut tickets = Vec::new();
    for id in 1..=6u64 {
        tickets.push((id, "consumed", format!("/work/old-{id}.txt")));
    }
    tickets.push((7, "pending", long_resource.clone()));
    tickets.push((
        8,
        "pending",
        String::from(r#""/work/src.txt" -> "/work/dst.txt""#),
    ));

    // Inspect initial scene (via refresh click), page forward to #8, approve #8, then close.
    let mut bus = MultiTicketBus {
        events: VecDeque::from([
            (NODE_REFRESH, "click", ""),
            (NODE_APPROVAL_NEXT, "click", ""),
            (NODE_APPROVE_BASE, "click", ""),
            (0, "close", ""),
        ]),
        tickets,
        decided: Vec::new(),
        last_nodes: Vec::new(),
        last_cmds: Vec::new(),
    };
    let cfg = GuardConfig::parse("").unwrap();
    let report = execute(&cfg, &mut bus).unwrap();
    assert_eq!(report.decisions, 1);
    // Paging forward by 1 moved pending ticket #8 into slot 0, so NODE_APPROVE_BASE approved #8!
    assert_eq!(bus.decided, vec![(8, "approve")]);

    // After #8 was approved, #7 is still pending at slot 0 with its full SHA-256 wrapped across lines.
    assert!(
        bus.last_nodes
            .iter()
            .any(|n| n.get("name").and_then(Value::as_str) == Some("approve_7")),
        "pending ticket #7 must remain visible ahead of closed tickets"
    );
    let rendered_text: String = bus
        .last_cmds
        .iter()
        .filter_map(|c| c.get("text").and_then(Value::as_str))
        .collect::<Vec<&str>>()
        .join(" ");
    assert!(
        rendered_text.contains("7692c3ad3540bb80deadbeef12345678"),
        "expected full SHA-256 hash rendered across wrapped lines, got: {rendered_text}"
    );
    assert!(
        rendered_text.contains("security-manifest.json"),
        "expected full filename rendered, got: {rendered_text}"
    );
}

#[test]
fn guard_approvals_tab_active_missions_card_uses_persistent_mission_service() {
    let mut bus = MockGuardBus::new([
        (NODE_BR_DIFF_BASE, "click", ""),
        (NODE_BR_DISCARD_BASE, "click", ""),
        (0, "close", ""),
    ]);
    bus.mission_state = "submitted";
    let cfg = GuardConfig::parse("").unwrap();
    let report = execute(&cfg, &mut bus).unwrap();
    assert_eq!(report.decisions, 1);
    assert_eq!(bus.decided, vec![(1, "mission_discard")]);
    let status = bus
        .last_scene_nodes
        .iter()
        .find(|n| n.get("name").and_then(Value::as_str) == Some("status"))
        .and_then(|n| n.get("text").and_then(Value::as_str))
        .unwrap_or("");
    assert!(
        status.contains("Discarded mission Fix parser"),
        "expected mission discard status, got: {status}"
    );
}

#[test]
fn guard_rejects_non_admin_synthetic_clicks_on_decision_buttons_and_accepts_hardware_and_admin() {
    struct OriginGuardBus {
        events: VecDeque<(u64, &'static str, &'static str, &'static str, bool)>,
        decided: Vec<(u64, &'static str)>,
        last_nodes: Vec<Value>,
    }

    impl GuardBus for OriginGuardBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            match (req.service.as_str(), req.action.as_str()) {
                ("ui", "open") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("window_id"), Value::U64(9))]),
                    audit_seq: 1,
                }),
                ("ui", "set_scene") => {
                    if let Some(nodes) = req.arg("nodes").and_then(Value::as_list) {
                        self.last_nodes = nodes.to_vec();
                    }
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq: 2,
                    })
                }
                ("ui", "close") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Null,
                    audit_seq: 2,
                }),
                ("ui", "poll_event") => {
                    if let Some((node_id, action, arg, origin, synthetic_admin)) =
                        self.events.pop_front()
                    {
                        Ok(CallResponse {
                            status: Ok(()),
                            new_version: None,
                            payload: Value::Map(vec![
                                (String::from("has_event"), Value::Bool(true)),
                                (String::from("node_id"), Value::U64(node_id)),
                                (String::from("action"), Value::Str(String::from(action))),
                                (String::from("arg"), Value::Str(String::from(arg))),
                                (String::from("origin"), Value::Str(String::from(origin))),
                                (
                                    String::from("synthetic_admin"),
                                    Value::Bool(synthetic_admin),
                                ),
                            ]),
                            audit_seq: 3,
                        })
                    } else {
                        Ok(CallResponse {
                            status: Ok(()),
                            new_version: None,
                            payload: Value::Map(vec![(
                                String::from("has_event"),
                                Value::Bool(false),
                            )]),
                            audit_seq: 3,
                        })
                    }
                }
                ("approval", "list") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(
                        String::from("entries"),
                        Value::List(vec![Value::Map(vec![
                            (String::from("id"), Value::U64(1)),
                            (String::from("pid"), Value::U64(6)),
                            (String::from("state"), Value::Str(String::from("pending"))),
                            (String::from("service"), Value::Str(String::from("vfs"))),
                            (String::from("action"), Value::Str(String::from("write"))),
                            (
                                String::from("resource"),
                                Value::Str(String::from("/work/doc.txt")),
                            ),
                        ])]),
                    )]),
                    audit_seq: 4,
                }),
                ("approval", "approve") => {
                    let id = req.arg("id").and_then(Value::as_u64).unwrap_or(0);
                    self.decided.push((id, "approve"));
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq: 5,
                    })
                }
                ("approval", "deny") => {
                    let id = req.arg("id").and_then(Value::as_u64).unwrap_or(0);
                    self.decided.push((id, "deny"));
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq: 5,
                    })
                }
                _ => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(Vec::new()),
                    audit_seq: 6,
                }),
            }
        }
        fn clock_ticks(&self) -> u64 {
            100
        }
        fn sleep_briefly(&mut self) {}
    }

    // 1. Non-admin synthetic clicks on Approve and Deny MUST be strictly rejected!
    let mut blocked_bus = OriginGuardBus {
        events: VecDeque::from([
            (NODE_APPROVE_BASE, "click", "", "synthetic", false),
            (NODE_DENY_BASE, "click", "", "synthetic", false),
            (0, "close", "", "hardware", false),
        ]),
        decided: Vec::new(),
        last_nodes: Vec::new(),
    };
    let cfg = GuardConfig::parse("").unwrap();
    let rep_blocked = execute(&cfg, &mut blocked_bus).unwrap();
    assert_eq!(rep_blocked.decisions, 0);
    assert!(blocked_bus.decided.is_empty());
    let status = blocked_bus
        .last_nodes
        .iter()
        .find(|n| n.get("name").and_then(Value::as_str) == Some("status"))
        .and_then(|n| n.get("text").and_then(Value::as_str))
        .unwrap_or("");
    assert!(
        status.contains("Rejected non-hardware synthetic click"),
        "expected synthetic click rejection status, got: {status}"
    );

    // 2. Real hardware click and admin-shell synthetic click both work cleanly.
    let mut ok_bus = OriginGuardBus {
        events: VecDeque::from([
            (NODE_APPROVE_BASE, "click", "", "hardware", false),
            (NODE_DENY_BASE, "click", "", "synthetic", true),
            (0, "close", "", "hardware", false),
        ]),
        decided: Vec::new(),
        last_nodes: Vec::new(),
    };
    let rep_ok = execute(&cfg, &mut ok_bus).unwrap();
    assert_eq!(rep_ok.decisions, 2);
    assert_eq!(ok_bus.decided, vec![(1, "approve"), (1, "deny")]);
}
