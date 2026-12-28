// SPDX-License-Identifier: Apache-2.0
//! Unit tests for Live `RBus` Inspector (`/bin/rbus-inspector.elf`).

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};
use rustic_sdk::ui_kit::{AccentKind, ThemePalette, icon};

use super::{
    InspectorBus, InspectorConfig, NODE_FILTER_CLEAR, NODE_FILTER_INPUT, NODE_REVOKE_BASE,
    NODE_TAB_EVENTS, NODE_TAB_SERVICES, NODE_TAB_SUBJECTS, NODE_TAB_TREES, NODE_WF_RUN_BASE,
    NODE_WIN_SEL_BASE, execute,
};

struct MockInspectorBus {
    events: VecDeque<(u64, &'static str, &'static str)>,
    revoked_pids: Vec<u64>,
    ran_workflows: Vec<String>,
    inspected_windows: Vec<u64>,
    inspected_targets: Vec<(String, String)>,
    last_nodes: Vec<Value>,
    last_cmds: Vec<Value>,
    max_cmds_seen: usize,
    shell_config: Option<Value>,
    ui_theme: Option<&'static str>,
}

impl MockInspectorBus {
    fn new(events: Vec<(u64, &'static str, &'static str)>) -> Self {
        Self {
            events: events.into(),
            revoked_pids: Vec::new(),
            ran_workflows: Vec::new(),
            inspected_windows: Vec::new(),
            inspected_targets: Vec::new(),
            last_nodes: Vec::new(),
            last_cmds: Vec::new(),
            max_cmds_seen: 0,
            shell_config: None,
            ui_theme: None,
        }
    }
}

fn ok_resp(payload: Value) -> CallResponse {
    CallResponse {
        status: Ok(()),
        payload,
        new_version: None,
        audit_seq: 0,
    }
}

impl InspectorBus for MockInspectorBus {
    fn list_services(&mut self) -> Result<Vec<String>, RBusError> {
        Ok(vec![
            String::from("vfs"),
            String::from("snap"),
            String::from("audit"),
            String::from("mission"),
            String::from("workflow"),
            String::from("ui"),
        ])
    }

    fn clock_ticks(&self) -> u64 {
        100
    }

    fn sleep_briefly(&mut self) {}

    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        match (req.service.as_str(), req.action.as_str()) {
            ("ui", "shell_config") => {
                if let Some(cfg) = self.shell_config.clone() {
                    Ok(ok_resp(cfg))
                } else {
                    Err(RBusError::NotFound)
                }
            }
            ("ui", "theme") => {
                if let Some(theme) = self.ui_theme {
                    Ok(ok_resp(Value::Map(vec![(
                        String::from("theme"),
                        Value::Str(String::from(theme)),
                    )])))
                } else {
                    Err(RBusError::NotFound)
                }
            }
            ("ui", "open") => Ok(ok_resp(Value::Map(vec![(
                String::from("window_id"),
                Value::U64(10),
            )]))),
            ("ui", "set_scene") => {
                if let Some(Value::List(nodes)) = req.arg("nodes") {
                    self.last_nodes = nodes.clone();
                }
                if let Some(Value::List(cmds)) = req.arg("cmds") {
                    for c in cmds {
                        let kind = c.get("kind").and_then(Value::as_str).unwrap_or("");
                        assert!(
                            matches!(
                                kind,
                                "fill_rect"
                                    | "border"
                                    | "text"
                                    | "text_mono"
                                    | "text_scaled"
                                    | "image"
                                    | "rounded_rect"
                                    | "rounded_border"
                                    | "gradient"
                                    | "shadow"
                                    | "icon"
                                    | "text_px"
                            ),
                            "invalid compositor cmd kind: {kind}"
                        );
                    }
                    self.max_cmds_seen = self.max_cmds_seen.max(cmds.len());
                    self.last_cmds = cmds.clone();
                }
                Ok(ok_resp(Value::Null))
            }
            ("ui", "close") => Ok(ok_resp(Value::Null)),
            ("ui", "poll_event") => {
                if let Some((nid, act, arg)) = self.events.pop_front() {
                    Ok(ok_resp(Value::Map(vec![
                        (String::from("has_event"), Value::Bool(true)),
                        (String::from("node_id"), Value::U64(nid)),
                        (String::from("action"), Value::Str(String::from(act))),
                        (String::from("arg"), Value::Str(String::from(arg))),
                    ])))
                } else {
                    Ok(ok_resp(Value::Map(vec![
                        (String::from("has_event"), Value::Bool(true)),
                        (String::from("node_id"), Value::U64(0)),
                        (String::from("action"), Value::Str(String::from("close"))),
                        (String::from("arg"), Value::Str(String::new())),
                    ])))
                }
            }
            ("audit", "grants") => {
                let mut rows = Vec::new();
                if !self.revoked_pids.contains(&77) {
                    rows.push(Value::Map(vec![
                        (String::from("mission_id"), Value::U64(1)),
                        (String::from("pid"), Value::U64(77)),
                        (String::from("scope"), Value::Str(String::from("/work"))),
                        (String::from("actions"), Value::U64(6)),
                        (String::from("revoked"), Value::Bool(false)),
                        (String::from("expires_tick"), Value::U64(250)),
                    ]));
                }
                Ok(ok_resp(Value::Map(vec![(
                    String::from("grants"),
                    Value::List(rows),
                )])))
            }
            ("audit", "revoke_pid") => {
                let pid = req.arg("pid").and_then(Value::as_u64).unwrap_or(0);
                self.revoked_pids.push(pid);
                Ok(ok_resp(Value::Map(vec![
                    (String::from("pid"), Value::U64(pid)),
                    (String::from("revoked_count"), Value::U64(1)),
                ])))
            }
            ("audit", "tail") => Ok(ok_resp(Value::Map(vec![(
                String::from("entries"),
                Value::List(vec![
                    Value::Map(vec![
                        (String::from("seq"), Value::U64(42)),
                        (String::from("pid"), Value::U64(77)),
                        (String::from("service"), Value::Str(String::from("vfs"))),
                        (String::from("action"), Value::Str(String::from("read"))),
                        (
                            String::from("resource"),
                            Value::Str(String::from("/work/app.rs")),
                        ),
                        (String::from("outcome"), Value::Str(String::from("allowed"))),
                    ]),
                    Value::Map(vec![
                        (String::from("seq"), Value::U64(43)),
                        (String::from("pid"), Value::U64(88)),
                        (String::from("service"), Value::Str(String::from("net"))),
                        (String::from("action"), Value::Str(String::from("fetch"))),
                        (
                            String::from("resource"),
                            Value::Str(String::from("https://blocked.example")),
                        ),
                        (String::from("outcome"), Value::Str(String::from("denied"))),
                    ]),
                ]),
            )]))),
            ("mission", "list") => Ok(ok_resp(Value::Map(vec![(
                String::from("missions"),
                Value::List(vec![Value::Map(vec![
                    (String::from("mission_id"), Value::U64(1)),
                    (
                        String::from("title"),
                        Value::Str(String::from("wf:release-check")),
                    ),
                    (
                        String::from("display_branch"),
                        Value::Str(String::from("mission/1")),
                    ),
                    (String::from("state"), Value::Str(String::from("active"))),
                    (String::from("steps_used"), Value::U64(3)),
                    (String::from("max_steps"), Value::U64(4)),
                    (String::from("changes"), Value::U64(1)),
                ])]),
            )]))),
            ("workflow", "defs") => Ok(ok_resp(Value::Map(vec![(
                String::from("workflows"),
                Value::List(vec![Value::Map(vec![
                    (
                        String::from("name"),
                        Value::Str(String::from("release-check")),
                    ),
                    (
                        String::from("description"),
                        Value::Str(String::from("Offline QA")),
                    ),
                    (String::from("scope"), Value::Str(String::from("/work"))),
                    (String::from("step_count"), Value::U64(3)),
                    (String::from("run_count"), Value::U64(1)),
                ])]),
            )]))),
            ("workflow", "run") => {
                let name = req.arg("name").and_then(Value::as_str).unwrap_or("");
                self.ran_workflows.push(String::from(name));
                Ok(ok_resp(Value::Map(vec![
                    (String::from("mission_id"), Value::U64(2)),
                    (String::from("steps_executed"), Value::U64(3)),
                    (String::from("changes"), Value::U64(1)),
                ])))
            }
            ("workflow", "runs") => Ok(ok_resp(Value::Map(vec![(
                String::from("runs"),
                Value::List(vec![Value::Map(vec![
                    (String::from("run_id"), Value::U64(1)),
                    (
                        String::from("name"),
                        Value::Str(String::from("release-check")),
                    ),
                    (String::from("mission_id"), Value::U64(1)),
                    (String::from("status"), Value::Str(String::from("ok"))),
                    (String::from("steps_executed"), Value::U64(3)),
                    (String::from("changes"), Value::U64(1)),
                ])]),
            )]))),
            ("workflow", "events") => Ok(ok_resp(Value::Map(vec![(
                String::from("events"),
                Value::List(Vec::new()),
            )]))),
            ("net", "list_app_policies") => Ok(ok_resp(Value::Map(vec![
                (String::from("total_allowed"), Value::U64(3)),
                (String::from("total_blocked"), Value::U64(1)),
                (String::from("policies"), Value::List(Vec::new())),
            ]))),
            ("ui", "windows") => Ok(ok_resp(Value::Map(vec![(
                String::from("windows"),
                Value::List(vec![
                    Value::Map(vec![
                        (String::from("id"), Value::U64(5)),
                        (String::from("owner_pid"), Value::U64(20)),
                        (
                            String::from("title"),
                            Value::Str(String::from("Agent Guard")),
                        ),
                        (String::from("w"), Value::U64(740)),
                        (String::from("h"), Value::U64(470)),
                        (String::from("active"), Value::Bool(false)),
                    ]),
                    Value::Map(vec![
                        (String::from("id"), Value::U64(10)),
                        (String::from("owner_pid"), Value::U64(25)),
                        (
                            String::from("title"),
                            Value::Str(String::from("RBus Inspector")),
                        ),
                        (String::from("w"), Value::U64(760)),
                        (String::from("h"), Value::U64(480)),
                        (String::from("active"), Value::Bool(true)),
                    ]),
                ]),
            )]))),
            ("ui", "tree") => {
                let wid = req.arg("window_id").and_then(Value::as_u64).unwrap_or(0);
                self.inspected_windows.push(wid);
                Ok(ok_resp(Value::Map(vec![(
                    String::from("nodes"),
                    Value::List(vec![Value::Map(vec![
                        (String::from("id"), Value::U64(2)),
                        (String::from("role"), Value::Str(String::from("button"))),
                        (
                            String::from("name"),
                            Value::Str(String::from("tab_missions")),
                        ),
                        (String::from("text"), Value::Str(String::from("Missions"))),
                        (String::from("x"), Value::U64(100)),
                        (String::from("y"), Value::U64(5)),
                        (String::from("w"), Value::U64(80)),
                        (String::from("h"), Value::U64(24)),
                    ])]),
                )])))
            }
            ("sys", "inspect_target") => {
                let kind = req.arg("target_kind").and_then(Value::as_str).unwrap_or("");
                let id = req.arg("target_id").and_then(Value::as_str).unwrap_or("");
                self.inspected_targets
                    .push((String::from(kind), String::from(id)));
                let holders = if kind == "volume" && id == "/mnt/usb" {
                    1
                } else {
                    0
                };
                Ok(ok_resp(Value::Map(vec![
                    (String::from("read_only"), Value::Bool(true)),
                    (String::from("offline_capable"), Value::Bool(true)),
                    (String::from("causation_asserted"), Value::Bool(false)),
                    (String::from("redacted"), Value::Bool(false)),
                    (String::from("open_holders_count"), Value::U64(holders)),
                    (
                        String::from("direct_evidence"),
                        Value::List(vec![Value::Map(vec![(
                            String::from("evidence_kind"),
                            Value::Str(String::from("direct_handle")),
                        )])]),
                    ),
                    (
                        String::from("timing_proximity_events"),
                        Value::List(Vec::new()),
                    ),
                ])))
            }
            _ => Err(RBusError::NotFound),
        }
    }
}

#[test]
fn inspector_exercises_all_four_tabs_revocation_workflow_and_ui_tree() {
    let cfg = InspectorConfig::parse("win_w=760 win_h=480").unwrap();
    let mut bus = MockInspectorBus::new(vec![
        (NODE_REVOKE_BASE, "click", ""),
        (NODE_TAB_EVENTS, "click", ""),
        (NODE_TAB_SERVICES, "click", ""),
        (NODE_WF_RUN_BASE, "click", ""),
        (NODE_TAB_TREES, "click", ""),
        (NODE_WIN_SEL_BASE, "click", ""),
    ]);

    let report = execute(&cfg, &mut bus).unwrap();
    assert_eq!(report.window_id, 10);
    assert_eq!(report.actions, 3);
    assert_eq!(bus.revoked_pids, vec![77]);
    assert_eq!(bus.ran_workflows, vec![String::from("release-check")]);
    assert!(bus.inspected_windows.contains(&5));
    assert!(
        bus.last_nodes
            .iter()
            .any(|n| n.get("name").and_then(Value::as_str) == Some("tree_node_2")),
        "UI Trees tab must expose inspected window semantic nodes"
    );
    assert!(
        bus.max_cmds_seen < 160,
        "scene cmd count must stay < 160, got {}",
        bus.max_cmds_seen
    );
}

#[test]
fn inspector_syncs_light_theme_accent_sidebar_icons_filter_and_resize() {
    let cfg = InspectorConfig::parse("win_w=760 win_h=480").unwrap();
    let mut bus = MockInspectorBus::new(vec![
        (NODE_FILTER_INPUT, "set_value", "denied"),
        (NODE_TAB_EVENTS, "click", ""),
        (NODE_FILTER_CLEAR, "click", ""),
        (NODE_TAB_SUBJECTS, "click", ""),
        (0, "resize", "320x240"),
        (0, "resize", "3840x2160"),
        (NODE_TAB_EVENTS, "click", ""),
    ]);
    bus.shell_config = Some(Value::Map(vec![(
        String::from("accent"),
        Value::Str(String::from("azure")),
    )]));
    bus.ui_theme = Some("light");

    execute(&cfg, &mut bus).unwrap();

    let expected_pal = ThemePalette::for_theme(false, AccentKind::Azure);
    assert_eq!(
        bus.last_cmds[0].get("color").and_then(Value::as_u64),
        Some(u64::from(expected_pal.bg_window)),
        "window background must track Alabaster Mist Light theme via ui.theme"
    );
    assert!(
        bus.last_cmds.iter().any(|c| {
            c.get("kind").and_then(Value::as_str) == Some("icon")
                && c.get("icon_id").and_then(Value::as_u64) == Some(u64::from(icon::INSPECTOR))
        }),
        "180px sidebar must render icon::INSPECTOR"
    );
    assert!(
        bus.last_cmds.iter().any(|c| {
            c.get("kind").and_then(Value::as_str) == Some("icon")
                && c.get("icon_id").and_then(Value::as_u64) == Some(u64::from(icon::SHIELD))
        }),
        "180px sidebar must render icon::SHIELD"
    );
    assert!(
        bus.last_cmds.iter().any(|c| {
            c.get("kind").and_then(Value::as_str) == Some("icon")
                && c.get("icon_id").and_then(Value::as_u64) == Some(u64::from(icon::CODE))
        }),
        "180px sidebar must render icon::CODE"
    );
    assert!(
        bus.last_cmds.iter().any(|c| {
            c.get("kind").and_then(Value::as_str) == Some("rounded_rect")
                && c.get("color").and_then(Value::as_u64) == Some(u64::from(expected_pal.accent))
        }),
        "primary action must adopt synced Azure accent"
    );

    let filter_node = bus
        .last_nodes
        .iter()
        .find(|n| n.get("name").and_then(Value::as_str) == Some("filter_input"))
        .expect("filter_input semantic node must exist");
    assert_eq!(
        filter_node.get("role").and_then(Value::as_str),
        Some("text_input")
    );
    let has_text = |needle: &str| {
        bus.last_cmds.iter().any(|c| {
            c.get("kind").and_then(Value::as_str) == Some("text_px")
                && c.get("text").and_then(Value::as_str) == Some(needle)
        })
    };
    assert!(
        has_text("OK") && has_text("Denied"),
        "Events tab must emit OK and Denied semantic BadgeTone pills"
    );
    assert!(
        bus.max_cmds_seen < 160,
        "all frames including 320x240 and 4K must stay < 160 cmds, got {}",
        bus.max_cmds_seen
    );
}

#[test]
fn inspector_shortcuts_invoke_read_only_target_inspector_offline() {
    let req = super::state::inspect_target_request("volume", "/mnt/usb");
    assert_eq!(req.service, "sys");
    assert_eq!(req.action, "inspect_target");
    assert_eq!(
        req.arg("target_kind").and_then(Value::as_str),
        Some("volume")
    );
    assert_eq!(
        req.arg("target_id").and_then(Value::as_str),
        Some("/mnt/usb")
    );

    let cfg = InspectorConfig::parse("win_w=760 win_h=480").unwrap();
    let mut bus = MockInspectorBus::new(vec![
        (0, "key", "Super+?"),
        (NODE_FILTER_INPUT, "set_value", "/mnt/usb"),
        (NODE_FILTER_INPUT, "submit", "/mnt/usb"),
        (0, "key", "I"),
    ]);
    let report = execute(&cfg, &mut bus).unwrap();
    assert_eq!(report.actions, 0);
    assert!(bus.revoked_pids.is_empty());
    assert_eq!(
        bus.inspected_targets,
        vec![
            (String::from("pid"), String::from("77")),
            (String::from("volume"), String::from("/mnt/usb")),
        ]
    );
    let status = bus
        .last_nodes
        .iter()
        .find(|n| n.get("name").and_then(Value::as_str) == Some("inspector_status"))
        .and_then(|n| n.get("text"))
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(
        status.contains("Inspect volume:/mnt/usb")
            && status.contains("read-only")
            && status.contains("1 holder(s)"),
        "expected read-only volume inspect summary in status_line, got: {status}"
    );
}
