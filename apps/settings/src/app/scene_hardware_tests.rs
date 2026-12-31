// SPDX-License-Identifier: Apache-2.0
//! Unit tests for the Hardware & Drivers tab renderer and policy hydration.

use alloc::{string::String, vec, vec::Vec};
use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};

use super::*;
use crate::app::{NODE_BTN_CLOSE, NODE_WINDOW, SettingsConfig, SettingsTab, build_scene, execute};

struct MockHardwareBus {
    mode: String,
    effective_mode: String,
    strict_eligible: bool,
    total_ram_mib: u64,
    net_fallback: String,
    storage_fallback: String,
    audio_fallback: String,
    input_fallback: String,
    overrides: String,
    vm_running: bool,
    dd_agent_ready: bool,
    dd_kernel_ver: String,
    backend: String,
    vtx_supported: bool,
    ept_supported: bool,
    vtd_enabled: bool,
    driver_domain_pkg: bool,
    restart_count: u64,
    bios_guidance: String,
    devices: String,
    device_count: u64,
    reboot_required_on_change: bool,
    policy_calls: Vec<(String, String)>,
    restart_calls: u64,
    driver_domains_calls: u64,
    events: Vec<(u64, &'static str, &'static str)>,
    closed: bool,
}

impl Default for MockHardwareBus {
    fn default() -> Self {
        let devices = String::from(
            "00:00.0|8086:a700|Host Bridge|bridge|Intel Raptor Lake Host\n\
             00:0e.0|8086:a77f|RAID/VMD|driver-domain|Intel VMD NVMe Controller\n\
             00:14.3|8086:51f1|Wi-Fi|driver-domain|Intel AX211 Wi-Fi 6E\n\
             00:15.0|8086:51e8|I2C HID|driver-domain|LPSS I2C Touchpad\n\
             00:1f.3|8086:51ca|Audio|driver-domain|Intel SOF/HDA Audio\n\
             02:00.0|144d:a80a|NVMe|native|Samsung 980 PRO",
        );
        Self {
            mode: String::from("consolidated"),
            effective_mode: String::from("consolidated"),
            strict_eligible: true,
            total_ram_mib: 16384,
            net_fallback: String::from("auto"),
            storage_fallback: String::from("auto"),
            audio_fallback: String::from("auto"),
            input_fallback: String::from("auto"),
            overrides: String::new(),
            vm_running: true,
            dd_agent_ready: true,
            dd_kernel_ver: String::from("6.12.24-rusticos"),
            backend: String::from("vtx-driver-vm"),
            vtx_supported: true,
            ept_supported: true,
            vtd_enabled: true,
            driver_domain_pkg: true,
            restart_count: 1,
            bios_guidance: String::new(),
            devices,
            device_count: 6,
            reboot_required_on_change: true,
            policy_calls: Vec::new(),
            restart_calls: 0,
            driver_domains_calls: 0,
            events: Vec::new(),
            closed: false,
        }
    }
}

impl MockHardwareBus {
    fn driver_domains_payload(&self, include_policy_meta: bool) -> Value {
        let mut fields = vec![
            (
                String::from("config_path"),
                Value::Str(String::from("/etc/sys/driver-domains.cfg")),
            ),
            (String::from("mode"), Value::Str(self.mode.clone())),
            (
                String::from("effective_mode"),
                Value::Str(self.effective_mode.clone()),
            ),
            (
                String::from("strict_mode_eligible"),
                Value::Bool(self.strict_eligible),
            ),
            (
                String::from("total_ram_mib"),
                Value::U64(self.total_ram_mib),
            ),
            (
                String::from("net_fallback"),
                Value::Str(self.net_fallback.clone()),
            ),
            (
                String::from("storage_fallback"),
                Value::Str(self.storage_fallback.clone()),
            ),
            (
                String::from("audio_fallback"),
                Value::Str(self.audio_fallback.clone()),
            ),
            (
                String::from("input_fallback"),
                Value::Str(self.input_fallback.clone()),
            ),
            (
                String::from("overrides"),
                Value::Str(self.overrides.clone()),
            ),
            (String::from("vm_running"), Value::Bool(self.vm_running)),
            (
                String::from("dd_agent_ready"),
                Value::Bool(self.dd_agent_ready),
            ),
            (
                String::from("dd_kernel_ver"),
                Value::Str(self.dd_kernel_ver.clone()),
            ),
            (String::from("backend"), Value::Str(self.backend.clone())),
            (
                String::from("vtx_supported"),
                Value::Bool(self.vtx_supported),
            ),
            (
                String::from("ept_supported"),
                Value::Bool(self.ept_supported),
            ),
            (String::from("vtd_enabled"), Value::Bool(self.vtd_enabled)),
            (
                String::from("driver_domain_pkg"),
                Value::Bool(self.driver_domain_pkg),
            ),
            (
                String::from("restart_count"),
                Value::U64(self.restart_count),
            ),
            (
                String::from("bios_guidance"),
                Value::Str(self.bios_guidance.clone()),
            ),
            (String::from("net_pci"), Value::Str(String::from("00:14.3"))),
            (String::from("net_kind"), Value::Str(String::from("wifi"))),
            (
                String::from("storage_pci"),
                Value::Str(String::from("00:0e.0")),
            ),
            (String::from("storage_sectors"), Value::U64(2_097_152)),
            (
                String::from("storage_model"),
                Value::Str(String::from("VMD-NVMe")),
            ),
            (
                String::from("audio_pci"),
                Value::Str(String::from("00:1f.3")),
            ),
            (String::from("audio_streams"), Value::U64(2)),
            (
                String::from("input_pci"),
                Value::Str(String::from("00:15.0")),
            ),
            (String::from("input_devices"), Value::U64(1)),
            (String::from("device_count"), Value::U64(self.device_count)),
            (String::from("devices"), Value::Str(self.devices.clone())),
        ];
        if include_policy_meta {
            fields.push((String::from("ok"), Value::Bool(true)));
            fields.push((
                String::from("reboot_required"),
                Value::Bool(self.reboot_required_on_change),
            ));
        }
        Value::Map(fields)
    }
}

impl SettingsBus for MockHardwareBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        let payload = match (req.service.as_str(), req.action.as_str()) {
            ("ui", "open") => Value::Map(vec![(String::from("window_id"), Value::U64(9))]),
            ("ui", "poll_event") => {
                if let Some((node_id, action, arg)) = self.events.first().copied() {
                    self.events.remove(0);
                    Value::Map(vec![
                        (String::from("has_event"), Value::Bool(true)),
                        (String::from("node_id"), Value::U64(node_id)),
                        (String::from("action"), Value::Str(String::from(action))),
                        (String::from("arg"), Value::Str(String::from(arg))),
                    ])
                } else {
                    Value::Map(vec![(String::from("has_event"), Value::Bool(false))])
                }
            }
            ("ui", "close") => {
                self.closed = true;
                Value::Null
            }
            ("sys", "driver_domains") => {
                self.driver_domains_calls += 1;
                self.driver_domains_payload(false)
            }
            ("sys", "set_driver_domain_policy") => {
                if let Some(m) = req.arg("mode").and_then(Value::as_str) {
                    self.policy_calls
                        .push((String::from("mode"), String::from(m)));
                    self.mode = String::from(m);
                    self.effective_mode = if m == "strict" && self.strict_eligible {
                        String::from("strict")
                    } else {
                        String::from("consolidated")
                    };
                }
                if let Some(v) = req.arg("net_fallback").and_then(Value::as_str) {
                    self.policy_calls
                        .push((String::from("net_fallback"), String::from(v)));
                    self.net_fallback = String::from(v);
                }
                if let Some(v) = req.arg("storage_fallback").and_then(Value::as_str) {
                    self.policy_calls
                        .push((String::from("storage_fallback"), String::from(v)));
                    self.storage_fallback = String::from(v);
                }
                if let Some(v) = req.arg("audio_fallback").and_then(Value::as_str) {
                    self.policy_calls
                        .push((String::from("audio_fallback"), String::from(v)));
                    self.audio_fallback = String::from(v);
                }
                if let Some(v) = req.arg("input_fallback").and_then(Value::as_str) {
                    self.policy_calls
                        .push((String::from("input_fallback"), String::from(v)));
                    self.input_fallback = String::from(v);
                }
                self.driver_domains_payload(true)
            }
            ("net", "wifi_restart") => {
                self.restart_calls += 1;
                self.restart_count += 1;
                Value::Map(vec![
                    (String::from("flr_performed"), Value::Bool(true)),
                    (
                        String::from("restart_count"),
                        Value::U64(self.restart_count),
                    ),
                ])
            }
            _ => Value::Null,
        };
        Ok(CallResponse {
            status: Ok(()),
            new_version: None,
            payload,
            audit_seq: 1,
        })
    }

    fn sleep_briefly(&mut self) {}
}

fn assert_scene_clean(state: &SettingsState, w: u64, h: u64) {
    let (nodes, cmds) = build_scene(state, w, h);
    assert!(
        cmds.len() < 160,
        "Hardware scene ({w}x{h}) emitted {} cmds >= 160",
        cmds.len()
    );
    let win = nodes
        .iter()
        .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_WINDOW))
        .expect("window node");
    let win_w = win.get("w").and_then(Value::as_u64).unwrap();
    let win_h = win.get("h").and_then(Value::as_u64).unwrap();
    let mut rects = Vec::new();
    for n in &nodes {
        let id = n.get("id").and_then(Value::as_u64).unwrap();
        if id == NODE_WINDOW {
            continue;
        }
        let x = n.get("x").and_then(Value::as_u64).unwrap();
        let y = n.get("y").and_then(Value::as_u64).unwrap();
        let nw = n.get("w").and_then(Value::as_u64).unwrap();
        let nh = n.get("h").and_then(Value::as_u64).unwrap();
        assert!(
            x + nw <= win_w && y + nh <= win_h,
            "node {id} ({x},{y},{nw},{nh}) exceeds ({win_w}x{win_h})"
        );
        rects.push((id, x, y, nw, nh));
    }
    for i in 0..rects.len() {
        for j in (i + 1)..rects.len() {
            let (ia, ax, ay, aw, ah) = rects[i];
            let (ib, bx, by, bw, bh) = rects[j];
            let overlap = ax < bx + bw && bx < ax + aw && ay < by + bh && by < ay + ah;
            assert!(
                !overlap,
                "nodes {ia} ({ax},{ay},{aw},{ah}) and {ib} ({bx},{by},{bw},{bh}) overlap at {w}x{h}"
            );
        }
    }
    let text_boxes: Vec<(u64, u64, u64, &str)> = cmds
        .iter()
        .filter(|c| {
            matches!(
                c.get("kind").and_then(Value::as_str),
                Some("text" | "text_px" | "text_mono")
            )
        })
        .map(|c| {
            let x = c.get("x").and_then(Value::as_u64).unwrap();
            let y = c.get("y").and_then(Value::as_u64).unwrap();
            let s = c.get("text").and_then(Value::as_str).unwrap();
            let tw = (s.chars().count() as u64) * 8;
            (x, y, tw, s)
        })
        .collect();
    for i in 0..text_boxes.len() {
        let (ax, ay, aw, a_str) = text_boxes[i];
        assert!(
            ay + 16 <= win_h,
            "text '{a_str}' at y={ay} overflows height {win_h}"
        );
        for &(bx, by, bw, b_str) in text_boxes.iter().skip(i + 1) {
            let overlap = ax < bx + bw && bx < ax + aw && ay < by + 16 && by < ay + 16;
            assert!(
                !overlap,
                "text '{a_str}' ({ax},{ay},w={aw}) overlaps '{b_str}' ({bx},{by},w={bw}) at {w}x{h}"
            );
        }
    }
}

#[test]
fn hardware_hydration_populates_all_fields_and_tab_switch_works() {
    let mut bus = MockHardwareBus::default();
    let mut state = SettingsState::default();
    refresh_hardware(&mut bus, &mut state);
    assert!(state.hardware.loaded);
    assert_eq!(state.hardware.mode, "consolidated");
    assert_eq!(state.hardware.effective_mode, "consolidated");
    assert!(state.hardware.strict_mode_eligible);
    assert_eq!(state.hardware.total_ram_mib, 16384);
    assert!(state.hardware.vm_running);
    assert!(state.hardware.dd_agent_ready);
    assert_eq!(state.hardware.dd_kernel_ver, "6.12.24-rusticos");
    assert_eq!(state.hardware.net_pci, "00:14.3");
    assert_eq!(state.hardware.storage_sectors, 2_097_152);
    assert_eq!(state.hardware.audio_streams, 2);
    assert_eq!(state.hardware.input_devices, 1);
    assert_eq!(state.hardware.device_count, 6);
    assert_eq!(state.hardware.devices.len(), 6);
    assert_eq!(state.hardware.devices[1].owner, "driver-domain");
    assert_eq!(state.hardware.devices[5].owner, "native");

    bus.events = vec![
        (NODE_TAB_HARDWARE, "click", ""),
        (NODE_BTN_HW_REFRESH, "click", ""),
        (NODE_BTN_CLOSE, "click", ""),
    ];
    execute(&mut bus, &SettingsConfig::default()).unwrap();
    // 1 initial refresh_state + 1 tab switch + 1 Refresh button + 1 explicit call above = 4.
    assert!(bus.driver_domains_calls >= 4);
    assert!(bus.closed);
}

#[test]
fn hardware_mode_toggle_fallback_cycle_and_flr_restart_end_to_end() {
    let mut bus = MockHardwareBus {
        events: vec![
            (NODE_TAB_HARDWARE, "click", ""),
            (NODE_BTN_HW_MODE_STRICT, "click", ""),
            (NODE_BTN_HW_MODE_CONSOLIDATED, "click", ""),
            (NODE_BTN_HW_FB_NET, "click", ""),
            (NODE_BTN_HW_FB_NET, "click", ""),
            (NODE_BTN_HW_FB_NET, "click", ""),
            (NODE_BTN_HW_FB_STORAGE, "click", ""),
            (NODE_BTN_HW_FB_AUDIO, "click", ""),
            (NODE_BTN_HW_FB_INPUT, "click", ""),
            (NODE_BTN_HW_RESTART, "click", ""),
            (NODE_BTN_CLOSE, "click", ""),
        ],
        ..MockHardwareBus::default()
    };
    execute(&mut bus, &SettingsConfig::default()).unwrap();
    assert_eq!(bus.mode, "consolidated");
    assert_eq!(bus.net_fallback, "auto");
    assert_eq!(bus.storage_fallback, "always");
    assert_eq!(bus.audio_fallback, "always");
    assert_eq!(bus.input_fallback, "always");
    assert_eq!(bus.restart_calls, 1);
    assert_eq!(bus.restart_count, 2);
    assert_eq!(
        bus.policy_calls,
        vec![
            (String::from("mode"), String::from("strict")),
            (String::from("mode"), String::from("consolidated")),
            (String::from("net_fallback"), String::from("always")),
            (String::from("net_fallback"), String::from("off")),
            (String::from("net_fallback"), String::from("auto")),
            (String::from("storage_fallback"), String::from("always")),
            (String::from("audio_fallback"), String::from("always")),
            (String::from("input_fallback"), String::from("always")),
        ]
    );
    assert!(bus.closed);

    // Verify reboot_required surfaces in status_line for mode and fallback changes.
    let mut state = SettingsState {
        active_tab: SettingsTab::Hardware,
        ..SettingsState::default()
    };
    refresh_hardware(&mut bus, &mut state);
    crate::app::actions::set_hw_mode(&mut bus, &mut state, "strict");
    assert!(state.hardware.reboot_required);
    assert!(state.status_line.contains("reboot required"));
    crate::app::actions::cycle_hw_fallback(&mut bus, &mut state, "net");
    assert!(state.status_line.contains("always"));
    assert!(state.status_line.contains("reboot required"));
    crate::app::actions::hw_restart_vm(&mut bus, &mut state);
    assert!(state.status_line.contains("FLR: OK"));
    assert_eq!(state.hardware.restart_count, 3);
}

#[test]
fn hardware_bios_notice_renders_only_when_virtualization_missing_or_guidance_present() {
    let mut bus = MockHardwareBus::default();
    let mut state = SettingsState {
        active_tab: SettingsTab::Hardware,
        ..SettingsState::default()
    };
    refresh_hardware(&mut bus, &mut state);
    assert!(!state.hardware.show_bios_notice());
    let (nodes_ok, _) = build_scene(&state, 800, 588);
    assert!(
        !nodes_ok
            .iter()
            .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_HW_BIOS_NOTICE)),
        "BIOS notice should be hidden when VT-x + EPT enabled and bios_guidance empty"
    );

    // When VT-x is disabled with explicit BIOS guidance, banner renders verbatim.
    state.hardware.vtx_supported = false;
    state.hardware.bios_guidance =
        String::from("Enable Intel VT-x in BIOS Setup -> Advanced -> Virtualization");
    assert!(state.hardware.show_bios_notice());
    let (nodes_warn, cmds_warn) = build_scene(&state, 800, 588);
    let notice_node = nodes_warn
        .iter()
        .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_HW_BIOS_NOTICE))
        .expect("NODE_HW_BIOS_NOTICE must render when VT-x is off");
    assert_eq!(
        notice_node.get("text").and_then(Value::as_str),
        Some("Enable Intel VT-x in BIOS Setup -> Advanced -> Virtualization")
    );
    assert!(cmds_warn.iter().any(|c| {
        c.get("text")
            .and_then(Value::as_str)
            .is_some_and(|t| t.contains("Enable Intel VT-x"))
    }));

    // When EPT is off and bios_guidance is empty, default fallback message renders.
    state.hardware.vtx_supported = true;
    state.hardware.ept_supported = false;
    state.hardware.bios_guidance.clear();
    let (nodes_fallback, _) = build_scene(&state, 800, 588);
    let fb_node = nodes_fallback
        .iter()
        .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_HW_BIOS_NOTICE))
        .expect("fallback BIOS notice when EPT is off");
    assert!(
        fb_node
            .get("text")
            .and_then(Value::as_str)
            .is_some_and(|t| t.contains("Intel VT-x & EPT"))
    );
}

#[test]
fn hardware_pcie_inventory_pagination_and_responsive_non_overlapping_layout() {
    let mut bus = MockHardwareBus {
        vtx_supported: false,
        bios_guidance: String::from("Enable Intel Virtualization Technology in UEFI BIOS."),
        overrides: String::from("00:14.3=domain,02:00.0=native"),
        ..MockHardwareBus::default()
    };
    let mut state = SettingsState {
        active_tab: SettingsTab::Hardware,
        ..SettingsState::default()
    };
    refresh_hardware(&mut bus, &mut state);
    assert_eq!(state.hardware.total_pages(), 2);
    assert_eq!(state.hardware.pci_page, 0);

    // Page 1 shows first 4 devices and Prev/Next buttons.
    let (nodes_p1, cmds_p1) = build_scene(&state, 800, 588);
    assert!(
        nodes_p1
            .iter()
            .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_BTN_HW_PCI_PREV))
    );
    assert!(
        nodes_p1
            .iter()
            .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_BTN_HW_PCI_NEXT))
    );
    assert!(cmds_p1.iter().any(|c| {
        c.get("text")
            .and_then(Value::as_str)
            .is_some_and(|t| t.contains("00:14.3"))
    }));
    assert!(!cmds_p1.iter().any(|c| {
        c.get("text")
            .and_then(Value::as_str)
            .is_some_and(|t| t.contains("02:00.0 | NVMe"))
    }));

    // Advance to Page 2 via Next, then back via Prev.
    assert!(crate::app::actions::handle_hardware_click(
        NODE_BTN_HW_PCI_NEXT,
        &mut bus,
        &mut state
    ));
    assert_eq!(state.hardware.pci_page, 1);
    let (_, cmds_p2) = build_scene(&state, 800, 588);
    assert!(cmds_p2.iter().any(|c| {
        c.get("text")
            .and_then(Value::as_str)
            .is_some_and(|t| t.contains("02:00.0 | NVMe"))
    }));
    assert!(crate::app::actions::handle_hardware_click(
        NODE_BTN_HW_PCI_PREV,
        &mut bus,
        &mut state
    ));
    assert_eq!(state.hardware.pci_page, 0);

    // Verify zero overlaps, in-bounds, and <160 cmds across Dark/Light and 800x588 / 600x548.
    for theme in ["dark", "light"] {
        state.theme = String::from(theme);
        for (w, h) in [(800, 588), (600, 548)] {
            assert_scene_clean(&state, w, h);
        }
    }

    // With <=4 devices, pagination buttons are omitted.
    state.hardware.devices.truncate(3);
    state.hardware.device_count = 3;
    state.hardware.clamp_page();
    let (nodes_small, _) = build_scene(&state, 800, 588);
    assert!(
        !nodes_small
            .iter()
            .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_BTN_HW_PCI_NEXT))
    );
}
