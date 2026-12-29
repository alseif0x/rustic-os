// SPDX-License-Identifier: Apache-2.0
//! Unit tests for the Desktop Objective View (`#358`) and Opt-in Task Resume Switcher (`#253`)
//! inside the Aurora Forge **Agents** app (`/bin/approvals.elf`).

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};

use super::continuum_view::{
    NODE_CONT_APPLY, NODE_CONT_COMPARE, NODE_CONT_DISCARD, NODE_CONT_FILTER_CYCLE,
    NODE_CONT_PREVIEW, NODE_CONT_RESUME_APPLY, NODE_CONT_RESUME_DISMISS, NODE_CONT_RESUME_REVIEW,
    NODE_CONT_STOP_OBJ, NODE_CONT_TL_NEXT, NODE_CONT_VIEW_TOGGLE,
};
use super::tests_mock::{MockAgentsBus, MockEvent, assert_scene_valid};
use super::*;

fn map(items: &[(&str, Value)]) -> Value {
    Value::Map(
        items
            .iter()
            .map(|(k, v)| (String::from(*k), v.clone()))
            .collect(),
    )
}
fn sv(s: &str) -> Value {
    Value::Str(String::from(s))
}

struct ContinuumMockBus {
    inner: MockAgentsBus,
    stale_after_preview: bool,
    redacted_mode: bool,
    ctx_calls: Vec<(String, bool)>,
    live_writes: u64,
}

impl ContinuumMockBus {
    fn new(events: impl Into<VecDeque<MockEvent>>) -> Self {
        Self {
            inner: MockAgentsBus::new(events),
            stale_after_preview: false,
            redacted_mode: false,
            ctx_calls: Vec::new(),
            live_writes: 0,
        }
    }
}

impl GuardBus for ContinuumMockBus {
    fn clock_ticks(&self) -> u64 {
        self.inner.clock_ticks()
    }
    fn sleep_briefly(&mut self) {
        self.inner.sleep_briefly();
    }
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        if req.service != "context-engine" {
            return self.inner.call(req);
        }
        self.ctx_calls.push((req.action.clone(), req.confirmed));
        let ok = |payload| {
            Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload,
                audit_seq: 1,
            })
        };
        match req.action.as_str() {
            "continuum_list" => {
                let obj = if self.redacted_mode {
                    map(&[
                        ("objective_id", sv("restricted_objective_1")),
                        ("title", sv("[UNAVAILABLE] Protected objective")),
                        ("owner", sv("[UNAVAILABLE]")),
                        ("status", sv("stopped")),
                        ("evidence_label", sv("[UNAVAILABLE]")),
                        ("redacted", Value::Bool(true)),
                    ])
                } else {
                    map(&[
                        ("objective_id", sv("intent_001")),
                        ("title", sv("Restore dep A and rebuild bundle")),
                        ("owner", sv("operator")),
                        ("status", sv("running")),
                        ("evidence_label", sv("[OBSERVED]")),
                        ("redacted", Value::Bool(false)),
                    ])
                };
                ok(map(&[
                    (
                        "space_id",
                        sv(if self.redacted_mode {
                            "space_other"
                        } else {
                            "space_fixture5"
                        }),
                    ),
                    ("objectives", Value::List(vec![obj])),
                    (
                        "processes",
                        Value::List(vec![map(&[
                            ("pid", Value::U64(42)),
                            ("name", sv("context-srv")),
                            ("state", sv("running")),
                            ("scope", sv("/workspace")),
                        ])]),
                    ),
                    (
                        "resume_cards",
                        Value::List(vec![map(&[
                            ("project_id", sv("proj_fixture5")),
                            ("title", sv("Continuum 5-Doc")),
                            ("last_activity", sv("Editing README.md")),
                            ("locked", Value::Bool(false)),
                            ("dismissed", Value::Bool(false)),
                        ])]),
                    ),
                ]))
            }
            "continuum_inspect" => {
                let tl = vec![
                    map(&[
                        ("index", Value::U64(0)),
                        ("entry_id", sv("op_001")),
                        ("evidence_label", sv("[OBSERVED]")),
                        ("explanation", sv("Selected dep B in deps.toml")),
                        ("redacted", Value::Bool(false)),
                    ]),
                    map(&[
                        ("index", Value::U64(1)),
                        ("entry_id", sv("op_003")),
                        ("evidence_label", sv("[INFERRED]")),
                        ("explanation", sv("Recomputed dist/bundle.txt")),
                        ("redacted", Value::Bool(false)),
                    ]),
                    map(&[
                        ("index", Value::U64(2)),
                        ("entry_id", sv("op_unknown")),
                        ("evidence_label", sv("[UNKNOWN]")),
                        ("explanation", sv("Uninstrumented write requires review")),
                        ("redacted", Value::Bool(false)),
                    ]),
                ];
                ok(map(&[("timeline", Value::List(tl))]))
            }
            "continuum_preview" => ok(map(&[
                ("plan_id", Value::U64(7)),
                ("phase", sv("preview_ready")),
                ("approval_digest", sv(&"a".repeat(64))),
                ("live_writes", Value::U64(0)),
                ("live_smoke_passed", Value::Bool(false)),
                ("candidate_smoke_passed", Value::Bool(true)),
                ("stale", Value::Bool(false)),
            ])),
            "continuum_compare" => ok(map(&[
                ("plan_id", Value::U64(7)),
                (
                    "phase",
                    sv(if self.stale_after_preview {
                        "stale_needs_fresh_review"
                    } else {
                        "preview_ready"
                    }),
                ),
                ("stale", Value::Bool(self.stale_after_preview)),
                (
                    "stale_reason",
                    sv(if self.stale_after_preview {
                        "docs/notes.md modified while open"
                    } else {
                        ""
                    }),
                ),
            ])),
            "continuum_discard" => ok(map(&[
                ("discarded", Value::Bool(true)),
                ("live_writes", Value::U64(0)),
            ])),
            "continuum_apply" => {
                assert!(req.confirmed, "continuum_apply must be hardware-confirmed");
                self.live_writes += 1;
                ok(map(&[
                    ("applied", Value::Bool(true)),
                    ("live_smoke_passed", Value::Bool(true)),
                ]))
            }
            "continuum_resume" => ok(map(&[
                (
                    "mode",
                    sv(req.arg("mode").and_then(Value::as_str).unwrap_or("resume")),
                ),
                ("revived_grants", Value::U64(0)),
                ("executed_commands_on_restore", Value::U64(0)),
            ])),
            _ => Err(RBusError::NotFound),
        }
    }
}

#[test]
fn objectives_tab_keyboard_workflow_preview_stale_guard_hardware_apply_and_resume() {
    // 1. Open via keyboard 'o', toggle Process/Objective mode, filter, navigate, Preview (0 writes),
    //    reject synthetic Apply/Discard/Resume, then execute hardware Apply + Resume/Review/Dismiss.
    let mut bus = ContinuumMockBus::new([
        MockEvent::hw(0, "resize", "960x640"),
        MockEvent::hw(0, "key", "o"),
        MockEvent::hw(NODE_CONT_VIEW_TOGGLE, "click", ""),
        MockEvent::hw(NODE_CONT_VIEW_TOGGLE, "click", ""),
        MockEvent::hw(NODE_CONT_FILTER_CYCLE, "click", ""),
        MockEvent::hw(NODE_CONT_TL_NEXT, "click", ""),
        MockEvent::hw(NODE_CONT_PREVIEW, "click", ""),
        // Non-hardware synthetic clicks on privileged controls MUST be rejected!
        MockEvent::syn(NODE_CONT_APPLY, "click", "", false),
        MockEvent::syn(NODE_CONT_DISCARD, "click", "", false),
        MockEvent::syn(NODE_CONT_RESUME_APPLY, "click", "", false),
        MockEvent::syn(NODE_CONT_STOP_OBJ, "click", "", false),
        MockEvent::syn(0, "key", "a", false),
        // Hardware-confirmed Apply + Task Resume Review/Resume/Dismiss + Stop Goal succeed!
        MockEvent::hw(NODE_CONT_COMPARE, "click", ""),
        MockEvent::hw(NODE_CONT_APPLY, "click", ""),
        MockEvent::hw(NODE_CONT_RESUME_REVIEW, "click", ""),
        MockEvent::hw(NODE_CONT_RESUME_APPLY, "click", ""),
        MockEvent::hw(NODE_CONT_RESUME_DISMISS, "click", ""),
        MockEvent::hw(NODE_CONT_STOP_OBJ, "click", ""),
        MockEvent::hw(0, "close", ""),
    ]);
    let cfg = GuardConfig::parse("").unwrap();
    let rep = execute(&cfg, &mut bus).unwrap();
    assert_eq!(rep.decisions, 3);
    assert_eq!(bus.live_writes, 1);

    let apply_calls: Vec<_> = bus
        .ctx_calls
        .iter()
        .filter(|(a, _)| a == "continuum_apply")
        .collect();
    assert_eq!(apply_calls.len(), 1);
    assert!(apply_calls[0].1);

    let text = bus.inner.rendered_text();
    assert!(
        text.contains("[OBSERVED]") && text.contains("[INFERRED]") && text.contains("[UNKNOWN]")
    );
    assert!(
        bus.inner
            .node_text("continuum_resume_summary")
            .contains("revived_grants=0")
    );
    assert!(
        bus.inner
            .node_text("continuum_resume_summary")
            .contains("shell_replayed=0")
    );

    // 2. Stale comparison blocks Apply fail-closed until fresh preview, and Discard leaves 0 live writes.
    let mut bus_stale = ContinuumMockBus::new([
        MockEvent::hw(0, "key", "5"),
        MockEvent::hw(0, "key", "p"),
        MockEvent::hw(0, "key", "c"),
        MockEvent::hw(0, "key", "a"),
        MockEvent::hw(0, "key", "d"),
        MockEvent::hw(0, "close", ""),
    ]);
    bus_stale.stale_after_preview = true;
    execute(&cfg, &mut bus_stale).unwrap();
    assert_eq!(bus_stale.live_writes, 0);
    assert!(
        !bus_stale
            .ctx_calls
            .iter()
            .any(|(a, _)| a == "continuum_apply")
    );
    assert!(
        bus_stale
            .ctx_calls
            .iter()
            .any(|(a, _)| a == "continuum_discard")
    );
}

#[test]
fn objectives_tab_renders_cleanly_across_all_viewports_themes_and_redacted_space() {
    for redacted in [false, true] {
        for (cw, ch) in [(480u64, 360u64), (800, 600), (960, 640), (1920, 1080)] {
            let resize_arg = format!("{cw}x{ch}");
            let mut bus = ContinuumMockBus::new([
                MockEvent::hw(0, "resize", &resize_arg),
                MockEvent::hw(NODE_TAB_OBJECTIVES, "click", ""),
                MockEvent::hw(NODE_CONT_PREVIEW, "click", ""),
                MockEvent::hw(0, "close", ""),
            ]);
            bus.redacted_mode = redacted;
            let cfg = GuardConfig::parse("").unwrap();
            execute(&cfg, &mut bus).unwrap();
            assert_scene_valid(
                &bus.inner.last_scene_nodes,
                &bus.inner.last_scene_cmds,
                bus.inner.last_scene_wire_bytes,
                cw,
                ch,
            );
            assert!(bus.inner.has_node("tab_changes"));
            assert!(bus.inner.has_node("tab_runs"));
            assert!(bus.inner.has_node("tab_permissions"));
            assert!(bus.inner.has_node("tab_history"));
            assert!(bus.inner.has_node("tab_objectives"));
            if redacted {
                assert!(
                    bus.inner
                        .node_text("continuum_summary")
                        .contains("[UNAVAILABLE]")
                );
            }
        }
    }
}
