// SPDX-License-Identifier: Apache-2.0
//! Desktop v6 regression tests for `/bin/approvals.elf` (Agents):
//! - `window_blur` and `focus_changed` clearing `feedback_focused` and stopping focused caret
//! - Persistent `TextFieldState` in the Request Changes feedback composer (caret/clipboard)
//! - Viewport-aware dynamic visible caps at `2560x1600` (sessions, missions, runs, approvals, audit)
//! - Live-wired `Ecosystem` tab with hardware-origin enforcement

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};

use super::ecosystem_view::{NODE_ECO_MERGE, NODE_ECO_REVIEW, NODE_ECO_TREE_LABEL};
use super::model::{AgentSessionItem, AgentsTab, ApprovalItem, AuditRow, MissionItem, RunItem};
use super::state::GuardState;
use super::tests_mock::{MockAgentsBus, MockEvent, assert_scene_valid};
use super::{
    GuardBus, GuardConfig, NODE_APPROVAL_SELECT_BASE, NODE_FEEDBACK_INPUT,
    NODE_MISSION_REQUEST_CHANGES, NODE_MISSION_SELECT_BASE, NODE_RUN_SELECT_BASE,
    NODE_SESSION_SELECT_BASE, NODE_TAB_CHANGES, NODE_TAB_ECOSYSTEM, execute,
};

#[test]
fn approvals_v6_window_blur_and_focus_changed_clear_feedback_focus() {
    let mut bus = MockAgentsBus::new([
        MockEvent::hw(0, "resize", "960x640"),
        MockEvent::hw(NODE_TAB_CHANGES, "click", ""),
        MockEvent::hw(NODE_MISSION_REQUEST_CHANGES, "click", ""),
        MockEvent::hw(0, "window_blur", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    let cfg = GuardConfig::parse("").unwrap();
    execute(&cfg, &mut bus).unwrap();

    let fb = bus
        .last_scene_nodes
        .iter()
        .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_FEEDBACK_INPUT))
        .expect("feedback input node must still be present while composer is open");
    assert_eq!(
        fb.get("focused").and_then(Value::as_bool),
        Some(false),
        "window_blur must clear feedback_focused so caret stops blinking"
    );

    // focus_changed to another node ID (e.g. tab button) clears feedback_focused;
    // focus_changed back to NODE_FEEDBACK_INPUT restores it cleanly.
    let mut bus2 = MockAgentsBus::new([
        MockEvent::hw(0, "resize", "960x640"),
        MockEvent::hw(NODE_TAB_CHANGES, "click", ""),
        MockEvent::hw(NODE_MISSION_REQUEST_CHANGES, "click", ""),
        MockEvent::hw(0, "focus_changed", "2"),
        MockEvent::hw(0, "close", ""),
    ]);
    execute(&cfg, &mut bus2).unwrap();
    let fb2 = bus2
        .last_scene_nodes
        .iter()
        .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_FEEDBACK_INPUT))
        .expect("feedback input node");
    assert_eq!(
        fb2.get("focused").and_then(Value::as_bool),
        Some(false),
        "focus_changed to non-feedback node must clear feedback_focused"
    );
}

#[test]
fn approvals_v6_persistent_feedback_text_field_preserves_caret_and_clipboard() {
    struct ClipGuardBus {
        inner: MockAgentsBus,
        clipboard: String,
    }
    impl GuardBus for ClipGuardBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            match (req.service.as_str(), req.action.as_str()) {
                ("ui", "clipboard_set") => {
                    self.clipboard =
                        String::from(req.arg("text").and_then(Value::as_str).unwrap_or(""));
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Null,
                        audit_seq: 1,
                    })
                }
                ("ui", "clipboard_get") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(
                        String::from("text"),
                        Value::Str(self.clipboard.clone()),
                    )]),
                    audit_seq: 1,
                }),
                _ => self.inner.call(req),
            }
        }
        fn clock_ticks(&self) -> u64 {
            self.inner.clock_ticks()
        }
        fn sleep_briefly(&mut self) {
            self.inner.sleep_briefly();
        }
    }

    let mut bus = ClipGuardBus {
        inner: MockAgentsBus::new([
            MockEvent::hw(0, "resize", "960x640"),
            MockEvent::hw(NODE_TAB_CHANGES, "click", ""),
            MockEvent::hw(NODE_MISSION_REQUEST_CHANGES, "click", ""),
            MockEvent::hw(NODE_FEEDBACK_INPUT, "select_all", ""),
            MockEvent::hw(NODE_FEEDBACK_INPUT, "text", "Fix tests"),
            // Move caret left 5 chars (before "tests"), insert "unit " -> proves persistent caret!
            MockEvent::hw(NODE_FEEDBACK_INPUT, "key", "Left"),
            MockEvent::hw(NODE_FEEDBACK_INPUT, "key", "Left"),
            MockEvent::hw(NODE_FEEDBACK_INPUT, "key", "Left"),
            MockEvent::hw(NODE_FEEDBACK_INPUT, "key", "Left"),
            MockEvent::hw(NODE_FEEDBACK_INPUT, "key", "Left"),
            MockEvent::hw(NODE_FEEDBACK_INPUT, "text", "unit "),
            MockEvent::hw(NODE_FEEDBACK_INPUT, "select_all", ""),
            MockEvent::hw(NODE_FEEDBACK_INPUT, "clipboard_copy", ""),
            MockEvent::hw(NODE_FEEDBACK_INPUT, "clipboard_cut", ""),
            MockEvent::hw(NODE_FEEDBACK_INPUT, "clipboard_paste", ""),
            MockEvent::hw(0, "close", ""),
        ]),
        clipboard: String::new(),
    };
    let cfg = GuardConfig::parse("").unwrap();
    execute(&cfg, &mut bus).unwrap();

    assert_eq!(bus.clipboard, "Fix unit tests");
    let fb = bus
        .inner
        .last_scene_nodes
        .iter()
        .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_FEEDBACK_INPUT))
        .expect("feedback input node");
    assert_eq!(
        fb.get("value").and_then(Value::as_str),
        Some("Fix unit tests")
    );
}

#[test]
fn approvals_v6_dynamic_tall_2560x1600_caps_fill_sidebar_runs_approvals_and_audit() {
    let mut st = GuardState::new(2560, 1564);
    for i in 1..=12u64 {
        st.sessions.push(AgentSessionItem {
            id: i,
            name: format!("agent-{i:02}"),
            kind: String::from("mcp"),
            state: String::from("active"),
            subject_pid: 100 + i,
            created_tick: 10,
            expires_tick: 50_000,
            active_mission_id: Some(i),
            active_run_ids: Vec::new(),
            active_grants: 2,
            allowed_scopes: vec![String::from("/work")],
            client_name: String::from("cli"),
            stop_stage: None,
            stop_pending_runs: Vec::new(),
            stop_access_revoked: false,
            stop_missions_suspended: false,
        });
        st.missions.push(MissionItem {
            id: i,
            title: format!("Mission {i:02}"),
            scope: String::from("/work"),
            display_branch: format!("mission/{i}"),
            subject_pid: 100 + i,
            session_id: Some(i),
            state: String::from("submitted"),
            review_digest: format!("digest{i:06}"),
            comment: String::new(),
            steps_used: 1,
            max_steps: 16,
            changes: 2,
            conflicts: 0,
            egress_policy: String::from("deny"),
            active_grants: 2,
            reconcile_status: String::from("ok"),
            reconcile_note: String::new(),
            undo_available: false,
        });
        st.runs.push(RunItem {
            id: i,
            mission_id: i,
            kind: String::from("test"),
            entry: format!("cargo test #{i}"),
            state: String::from("completed"),
            done: true,
            exit_code: Some(0),
            output_bytes: 512,
            truncated: false,
            error_detail: String::new(),
            timeout_s: 30,
        });
        st.items.push(ApprovalItem {
            id: i,
            pid: 100 + i,
            session_id: Some(i),
            state: String::from("pending"),
            status: String::from("pending"),
            service: String::from("vfs"),
            action: String::from("write"),
            resource: format!("/work/file_{i}.rs"),
            short_code: format!("{i:06}"),
            request_digest: format!("reqdig{i:06}"),
            preview: format!("write file_{i}.rs"),
            full_content: String::new(),
            content_bytes: 128,
            loaded_bytes: 128,
            next_offset: 128,
            truncated: false,
            detail_loaded: true,
            agent_reason: None,
            agent_reason_untrusted: false,
            precondition_summary: String::new(),
            mission_id: Some(i),
            expires_tick: 50_000,
        });
    }
    for seq in 1..=24u64 {
        st.audit_rows.push(AuditRow {
            seq,
            pid: 101,
            outcome: String::from("allowed"),
            service: String::from("vfs"),
            action: String::from("read"),
            resource: format!("/work/audit_{seq}.rs"),
        });
    }
    st.selected_session_id = Some(1);
    st.selected_mission_id = Some(1);
    st.selected_approval_id = Some(1);

    // 1. Sidebar Sessions (>4) & Missions (>5) + Runs (>5) on Runs tab
    st.tab = AgentsTab::Runs;
    let (runs_nodes, _) = st.render_scene_mut();
    let sess_rendered = runs_nodes
        .iter()
        .filter(|n| {
            n.get("id").and_then(Value::as_u64).is_some_and(|id| {
                (NODE_SESSION_SELECT_BASE..NODE_MISSION_SELECT_BASE).contains(&id)
            })
        })
        .count();
    let miss_rendered = runs_nodes
        .iter()
        .filter(|n| {
            n.get("id")
                .and_then(Value::as_u64)
                .is_some_and(|id| (NODE_MISSION_SELECT_BASE..200).contains(&id))
        })
        .count();
    let runs_rendered = runs_nodes
        .iter()
        .filter(|n| {
            n.get("id")
                .and_then(Value::as_u64)
                .is_some_and(|id| (NODE_RUN_SELECT_BASE..NODE_RUN_SELECT_BASE + 20).contains(&id))
        })
        .count();
    assert!(
        sess_rendered >= 10,
        "expected >= 10 sidebar sessions on 2560x1600, got {sess_rendered}"
    );
    assert!(
        miss_rendered >= 10,
        "expected >= 10 sidebar missions on 2560x1600, got {miss_rendered}"
    );
    assert!(
        runs_rendered >= 10,
        "expected >= 10 runs on 2560x1600, got {runs_rendered}"
    );

    // 2. Permissions tab (>3 approvals)
    st.tab = AgentsTab::Permissions;
    let (perm_nodes, _) = st.render_scene_mut();
    let appr_rendered = perm_nodes
        .iter()
        .filter(|n| {
            n.get("id").and_then(Value::as_u64).is_some_and(|id| {
                (NODE_APPROVAL_SELECT_BASE..NODE_APPROVAL_SELECT_BASE + 20).contains(&id)
            })
        })
        .count();
    assert!(
        appr_rendered >= 10,
        "expected >= 10 approvals on 2560x1600, got {appr_rendered}"
    );

    // 3. History tab (>8 audit rows)
    st.tab = AgentsTab::History;
    let (_, hist_cmds) = st.render_scene_mut();
    let audit_drawn = hist_cmds
        .iter()
        .filter(|c| {
            c.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t.contains("/work/audit_"))
        })
        .count();
    assert!(
        audit_drawn >= 20,
        "expected >= 20 audit rows on 2560x1600, got {audit_drawn}"
    );
}

#[test]
fn approvals_v6_ecosystem_tab_is_wired_with_hardware_origin_gate() {
    let mut bus = MockAgentsBus::new(VecDeque::from([
        MockEvent::hw(0, "resize", "960x640"),
        MockEvent::hw(NODE_TAB_ECOSYSTEM, "click", ""),
        // Synthetic click on privileged NODE_ECO_MERGE must be rejected!
        MockEvent::syn(NODE_ECO_MERGE, "click", "", false),
        MockEvent::hw(0, "close", ""),
    ]));
    let cfg = GuardConfig::parse("").unwrap();
    execute(&cfg, &mut bus).unwrap();

    assert!(
        bus.last_scene_nodes
            .iter()
            .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_ECO_TREE_LABEL)),
        "Ecosystem tab must render live EcosystemOverviewModel panel"
    );
    assert!(
        bus.last_scene_nodes
            .iter()
            .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_ECO_REVIEW)),
        "Ecosystem tab must expose live WP8 control buttons"
    );
    assert!(
        bus.last_scene_nodes.iter().any(|n| {
            n.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t.contains("Rejected non-hardware synthetic click"))
        }),
        "Synthetic click on privileged NODE_ECO_MERGE must be rejected"
    );
    assert_scene_valid(
        &bus.last_scene_nodes,
        &bus.last_scene_cmds,
        bus.last_scene_wire_bytes,
        960,
        640,
    );
}

pub(super) fn decode_scene_bin(bin: &[u8]) -> Vec<Value> {
    if bin.len() < 4 {
        return Vec::new();
    }
    let count = u32::from_le_bytes([bin[0], bin[1], bin[2], bin[3]]) as usize;
    let mut pos = 4usize;
    let mut out = Vec::with_capacity(count);
    let r_u8 = |p: &mut usize| -> Option<u8> {
        let v = *bin.get(*p)?;
        *p += 1;
        Some(v)
    };
    let r_u16 = |p: &mut usize| -> Option<u16> {
        let s = bin.get(*p..*p + 2)?;
        *p += 2;
        Some(u16::from_le_bytes([s[0], s[1]]))
    };
    let r_u32 = |p: &mut usize| -> Option<u32> {
        let s = bin.get(*p..*p + 4)?;
        *p += 4;
        Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    };
    let r_str = |p: &mut usize| -> Option<String> {
        let len = r_u16(p)? as usize;
        let s = core::str::from_utf8(bin.get(*p..*p + len)?).ok()?;
        *p += len;
        Some(String::from(s))
    };
    let kvs = |k: &str, v: &str| (String::from(k), Value::Str(String::from(v)));
    let kvu = |k: &str, v: u64| (String::from(k), Value::U64(v));
    for _ in 0..count {
        let Some(tag) = r_u8(&mut pos) else { break };
        let cmd = match tag {
            1 | 2 => {
                let (Some(x), Some(y), Some(w), Some(h), Some(c)) = (
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                ) else {
                    break;
                };
                Value::Map(vec![
                    kvs("kind", if tag == 1 { "fill_rect" } else { "border" }),
                    kvu("x", u64::from(x)),
                    kvu("y", u64::from(y)),
                    kvu("w", u64::from(w)),
                    kvu("h", u64::from(h)),
                    kvu("color", u64::from(c)),
                ])
            }
            3 | 6 => {
                let (Some(x), Some(y), Some(c), Some(t)) = (
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_str(&mut pos),
                ) else {
                    break;
                };
                Value::Map(vec![
                    kvs("kind", if tag == 3 { "text" } else { "text_mono" }),
                    kvu("x", u64::from(x)),
                    kvu("y", u64::from(y)),
                    kvu("color", u64::from(c)),
                    (String::from("text"), Value::Str(t)),
                ])
            }
            5 => {
                let (Some(x), Some(y), Some(c), Some(_sc), Some(t)) = (
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u8(&mut pos),
                    r_str(&mut pos),
                ) else {
                    break;
                };
                Value::Map(vec![
                    kvs("kind", "text_scaled"),
                    kvu("x", u64::from(x)),
                    kvu("y", u64::from(y)),
                    kvu("color", u64::from(c)),
                    (String::from("text"), Value::Str(t)),
                ])
            }
            7 | 8 | 13 => {
                let (Some(x), Some(y), Some(w), Some(h), Some(rad)) = (
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u16(&mut pos),
                ) else {
                    break;
                };
                let mut m = vec![
                    kvs(
                        "kind",
                        match tag {
                            7 => "rounded_rect",
                            8 => "rounded_border",
                            _ => "push_clip",
                        },
                    ),
                    kvu("x", u64::from(x)),
                    kvu("y", u64::from(y)),
                    kvu("w", u64::from(w)),
                    kvu("h", u64::from(h)),
                    kvu("radius", u64::from(rad)),
                ];
                if tag == 8 {
                    let (Some(th), Some(c)) = (r_u8(&mut pos), r_u32(&mut pos)) else {
                        break;
                    };
                    m.push(kvu("thickness", u64::from(th)));
                    m.push(kvu("color", u64::from(c)));
                } else if tag == 7 {
                    let Some(c) = r_u32(&mut pos) else { break };
                    m.push(kvu("color", u64::from(c)));
                }
                Value::Map(m)
            }
            9 => {
                let (Some(_), Some(_), Some(_), Some(_), Some(_), Some(_), Some(_), Some(_)) = (
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u16(&mut pos),
                    r_u8(&mut pos),
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                ) else {
                    break;
                };
                Value::Map(vec![kvs("kind", "gradient")])
            }
            10 => {
                let (Some(_), Some(_), Some(_), Some(_), Some(_), Some(_)) = (
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u16(&mut pos),
                    r_u8(&mut pos),
                ) else {
                    break;
                };
                Value::Map(vec![kvs("kind", "shadow")])
            }
            11 => {
                let (Some(x), Some(y), Some(sz), Some(id), Some(c)) = (
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u16(&mut pos),
                    r_u16(&mut pos),
                    r_u32(&mut pos),
                ) else {
                    break;
                };
                Value::Map(vec![
                    kvs("kind", "icon"),
                    kvu("x", u64::from(x)),
                    kvu("y", u64::from(y)),
                    kvu("size", u64::from(sz)),
                    kvu("icon_id", u64::from(id)),
                    kvu("color", u64::from(c)),
                ])
            }
            12 => {
                let (Some(x), Some(y), Some(px), Some(_w), Some(_f), Some(c), Some(t)) = (
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u16(&mut pos),
                    r_u8(&mut pos),
                    r_u8(&mut pos),
                    r_u32(&mut pos),
                    r_str(&mut pos),
                ) else {
                    break;
                };
                Value::Map(vec![
                    kvs("kind", "text_px"),
                    kvu("x", u64::from(x)),
                    kvu("y", u64::from(y)),
                    kvu("px_size", u64::from(px)),
                    kvu("color", u64::from(c)),
                    (String::from("text"), Value::Str(t)),
                ])
            }
            14 => Value::Map(vec![kvs("kind", "pop_clip")]),
            15 | 16 => {
                let (Some(_), Some(_), Some(_)) =
                    (r_u32(&mut pos), r_u32(&mut pos), r_u16(&mut pos))
                else {
                    break;
                };
                if tag == 16 && r_u8(&mut pos).is_none() {
                    break;
                }
                let Some(c) = r_u32(&mut pos) else { break };
                Value::Map(vec![
                    kvs("kind", if tag == 15 { "circle" } else { "circle_stroke" }),
                    kvu("color", u64::from(c)),
                ])
            }
            18 => {
                let (Some(_), Some(_), Some(_), Some(_), Some(_), Some(c)) = (
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u8(&mut pos),
                    r_u32(&mut pos),
                ) else {
                    break;
                };
                Value::Map(vec![kvs("kind", "line"), kvu("color", u64::from(c))])
            }
            19 => {
                let (
                    Some(x),
                    Some(y),
                    Some(mw),
                    Some(px),
                    Some(_w),
                    Some(_f),
                    Some(_a),
                    Some(_fl),
                    Some(c),
                    Some(t),
                ) = (
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u16(&mut pos),
                    r_u16(&mut pos),
                    r_u8(&mut pos),
                    r_u8(&mut pos),
                    r_u8(&mut pos),
                    r_u8(&mut pos),
                    r_u32(&mut pos),
                    r_str(&mut pos),
                )
                else {
                    break;
                };
                Value::Map(vec![
                    kvs("kind", "text_v6"),
                    kvu("x", u64::from(x)),
                    kvu("y", u64::from(y)),
                    kvu("max_w", u64::from(mw)),
                    kvu("px_size", u64::from(px)),
                    kvu("color", u64::from(c)),
                    (String::from("text"), Value::Str(t)),
                ])
            }
            _ => break,
        };
        out.push(cmd);
    }
    out
}

#[test]
fn approvals_syncs_theme_immediately_on_shell_config_changed() {
    struct SyncCountingBus {
        inner: MockAgentsBus,
        shell_reads: usize,
        scene_pushes: usize,
    }
    impl GuardBus for SyncCountingBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            match (req.service.as_str(), req.action.as_str()) {
                ("ui", "shell_config") => {
                    self.shell_reads += 1;
                    let pack = if self.shell_reads >= 2 {
                        "alabaster"
                    } else {
                        "obsidian"
                    };
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![(
                            String::from("theme_pack"),
                            Value::Str(String::from(pack)),
                        )]),
                        audit_seq: 1,
                    })
                }
                ("ui", "set_scene") => {
                    self.scene_pushes += 1;
                    self.inner.call(req)
                }
                _ => self.inner.call(req),
            }
        }
        fn clock_ticks(&self) -> u64 {
            self.inner.clock_ticks()
        }
        fn sleep_briefly(&mut self) {
            self.inner.sleep_briefly();
        }
    }

    let mut bus = SyncCountingBus {
        inner: MockAgentsBus::new([
            MockEvent::hw(0, "shell_config_changed", ""),
            MockEvent::hw(0, "close", ""),
        ]),
        shell_reads: 0,
        scene_pushes: 0,
    };
    let cfg = GuardConfig::parse("").unwrap();
    execute(&cfg, &mut bus).unwrap();
    assert!(
        bus.shell_reads >= 2 && bus.scene_pushes >= 2,
        "shell_config_changed must immediately re-read shell_config and redraw Trust Center"
    );
}
