// SPDX-License-Identifier: Apache-2.0
//! Desktop v6 regression tests for `/bin/sysmon.elf`: dynamic process table capacity on tall
//! `2560x1600` viewports and zero overlapping phantom summary nodes on compact `< 330h` windows.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};

use super::{
    NODE_AUDIO, NODE_BTN_KILL, NODE_DESKTOP, NODE_NET, NODE_PROC_ROW_BASE, NODE_UPTIME, ProcEntry,
    SysMonBus, SysMonConfig, TelemetrySnapshot, build_scene, execute,
};
use crate::scene::visible_proc_capacity;

fn sample_snapshot(proc_count: usize) -> TelemetrySnapshot {
    let mut snap = TelemetrySnapshot {
        total_frames: 64_000,
        free_frames: 32_000,
        cpu_usage_pct: 28,
        cpu_cores: 4,
        cpu_core_pcts: vec![20, 35, 25, 32],
        uptime_ticks: 9_800,
        fb_summary: String::from("Display: 2560x1600 (virtio-gpu) | wins=3"),
        net_summary: String::from("Net: 10.0.2.15 (rules=2)"),
        audio_summary: String::from("VirtIO-Snd 80%"),
        vault_summary: String::from("Vault: UNLOCKED"),
        drivers_summary: String::from("Watchdog: OK (0 rec)"),
        status_line: String::from("Refresh #2"),
        refreshes: 2,
        ..TelemetrySnapshot::default()
    };
    for i in 0..proc_count {
        let pid = 10 + i as u64;
        snap.procs.push(ProcEntry {
            pid,
            name: format!("worker-{i:02}"),
            role: String::from("User App"),
            killable: true,
            cpu_pct: (i as u64 * 3) % 40,
            stack_top: 0,
            heap_base: 0,
        });
    }
    snap
}

#[test]
fn sysmon_v6_dynamic_proc_rows_fill_2560x1600_and_scroll_matches_capacity() {
    let tall_cap = visible_proc_capacity(2562, 1635);
    assert!(
        tall_cap >= 40,
        "2560x1600 SysMon must render >= 40 process rows instead of legacy cap 7 (got {tall_cap})"
    );

    let snap = sample_snapshot(45);
    let (nodes, cmds) = build_scene(&snap, 2562, 1635);
    let proc_nodes = nodes
        .iter()
        .filter(|n| {
            n.get("id")
                .and_then(Value::as_u64)
                .is_some_and(|id| id >= NODE_PROC_ROW_BASE)
        })
        .count();
    assert_eq!(
        proc_nodes, 45,
        "all 45 processes must be rendered simultaneously on 2560x1600"
    );
    assert!(
        cmds.len() <= 2048,
        "tall 2560x1600 SysMon scene must fit within binary MAX_CMDS (got {})",
        cmds.len()
    );
    // QEMU M15 invariants intact at standard/tall heights.
    assert!(nodes.iter().any(|n| {
        n.get("text")
            .and_then(Value::as_str)
            .is_some_and(|t| t.contains("VirtIO-Snd"))
    }));
    assert!(
        nodes
            .iter()
            .any(|n| n.get("text").and_then(Value::as_str) == Some("Refresh #2"))
    );

    // Interactive click on row index 25 (past legacy 7-row cap) kills the exact corresponding PID!
    struct TallClickBus {
        events: Vec<(u64, &'static str, &'static str)>,
        killed: Vec<u64>,
    }
    impl SysMonBus for TallClickBus {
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
                ("ui", "open") => ok(Value::Map(vec![(String::from("window_id"), Value::U64(7))])),
                ("ui", "set_scene") => {
                    assert!(
                        matches!(req.arg("scene_bin"), Some(Value::Bytes(b)) if b.len() >= 4),
                        "SysMon must emit compact binary scene_bin"
                    );
                    ok(Value::Null)
                }
                ("sys", "telemetry") => {
                    let mut procs = Vec::new();
                    for i in 0..35u64 {
                        procs.push(Value::Map(vec![
                            (String::from("pid"), Value::U64(100 + i)),
                            (String::from("name"), Value::Str(format!("svc-{i}"))),
                            (String::from("role"), Value::Str(String::from("User App"))),
                            (String::from("killable"), Value::Bool(true)),
                            (String::from("cpu_pct"), Value::U64(1)),
                        ]));
                    }
                    ok(Value::Map(vec![
                        (String::from("free_frames"), Value::U64(2000)),
                        (String::from("total_frames"), Value::U64(4000)),
                        (String::from("procs"), Value::List(procs)),
                    ]))
                }
                ("sys", "kill_app") => {
                    if let Some(pid) = req.arg("pid").and_then(Value::as_u64) {
                        self.killed.push(pid);
                    }
                    ok(Value::Null)
                }
                ("ui", "poll_event") => {
                    if !self.events.is_empty() {
                        let (nid, act, arg) = self.events.remove(0);
                        ok(Value::Map(vec![
                            (String::from("has_event"), Value::Bool(true)),
                            (String::from("node_id"), Value::U64(nid)),
                            (String::from("action"), Value::Str(String::from(act))),
                            (String::from("arg"), Value::Str(String::from(arg))),
                        ]))
                    } else {
                        ok(Value::Map(vec![(
                            String::from("has_event"),
                            Value::Bool(false),
                        )]))
                    }
                }
                _ => ok(Value::Null),
            }
        }
        fn clock_ticks(&self) -> u64 {
            500
        }
        fn sleep_briefly(&mut self) {}
    }

    let mut bus = TallClickBus {
        events: vec![
            (NODE_PROC_ROW_BASE + 25, "click", ""),
            (NODE_BTN_KILL, "click", ""),
        ],
        killed: Vec::new(),
    };
    let cfg = SysMonConfig {
        w: 2562,
        h: 1635,
        max_idle_polls: 1,
        ..SysMonConfig::default()
    };
    execute(&mut bus, &cfg).unwrap();
    assert_eq!(
        bus.killed,
        vec![125],
        "clicking row slot 25 on tall SysMon must select & kill PID 125"
    );
}

#[test]
fn sysmon_v6_compact_under_330h_omits_unrendered_phantom_summary_nodes() {
    let snap = sample_snapshot(6);
    // ch = 300 (< 330)
    let (nodes, _cmds) = build_scene(&snap, 582, 335);
    for phantom_id in [NODE_UPTIME, NODE_DESKTOP, NODE_NET, NODE_AUDIO] {
        assert!(
            !nodes
                .iter()
                .any(|n| n.get("id").and_then(Value::as_u64) == Some(phantom_id)),
            "compact <330h SysMon must omit unrendered phantom node {phantom_id}"
        );
    }
    // At ch >= 330 (e.g. default 580x462 -> ch = 427), all 4 summary nodes are rendered & emitted.
    let (normal_nodes, _) = build_scene(&snap, 580, 462);
    for summary_id in [NODE_UPTIME, NODE_DESKTOP, NODE_NET, NODE_AUDIO] {
        assert!(
            normal_nodes
                .iter()
                .any(|n| n.get("id").and_then(Value::as_u64) == Some(summary_id)),
            "standard >=330h SysMon must emit summary node {summary_id}"
        );
    }
}

#[test]
fn sysmon_syncs_theme_immediately_on_shell_config_changed() {
    struct SyncBus {
        events: Vec<(u64, &'static str, &'static str)>,
        shell_reads: u32,
    }
    impl SysMonBus for SyncBus {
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
                ("ui", "open") => ok(Value::Map(vec![(String::from("window_id"), Value::U64(4))])),
                ("ui", "shell_config") => {
                    self.shell_reads += 1;
                    ok(Value::Map(vec![(
                        String::from("theme_pack"),
                        Value::Str(String::from(if self.shell_reads >= 2 {
                            "alabaster"
                        } else {
                            "obsidian"
                        })),
                    )]))
                }
                ("ui", "poll_event") => {
                    if !self.events.is_empty() {
                        let (nid, act, arg) = self.events.remove(0);
                        ok(Value::Map(vec![
                            (String::from("has_event"), Value::Bool(true)),
                            (String::from("node_id"), Value::U64(nid)),
                            (String::from("action"), Value::Str(String::from(act))),
                            (String::from("arg"), Value::Str(String::from(arg))),
                        ]))
                    } else {
                        ok(Value::Map(vec![(
                            String::from("has_event"),
                            Value::Bool(false),
                        )]))
                    }
                }
                _ => ok(Value::Null),
            }
        }
        fn clock_ticks(&self) -> u64 {
            100
        }
        fn sleep_briefly(&mut self) {}
    }

    let mut bus = SyncBus {
        events: vec![(0, "shell_config_changed", ""), (0, "close", "")],
        shell_reads: 0,
    };
    execute(&mut bus, &SysMonConfig::default()).unwrap();
    assert!(
        bus.shell_reads >= 2,
        "shell_config_changed must refresh SysMon theme immediately"
    );
}
