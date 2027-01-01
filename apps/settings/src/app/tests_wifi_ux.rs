// SPDX-License-Identifier: Apache-2.0
//! Unit and end-to-end UX tests for non-blocking Wi-Fi, Bluetooth, and Network Settings tabs.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};

use super::*;

struct AsyncUxBus {
    events: Vec<(u64, &'static str, &'static str)>,
    call_log: Vec<(String, String)>,
    scenes_pushed: Vec<(Vec<Value>, Vec<Value>)>,
    wifi_connected: bool,
    wifi_ssid: String,
    wifi_aps: Vec<WifiApRow>,
    saved_ssids: Vec<String>,
    connect_stages: Vec<(&'static str, u64, &'static str)>,
    connect_cancelled: bool,
    connect_fail_on_start: Option<&'static str>,
    net_ip: String,
    net_gw: String,
    net_dns: String,
    net_dhcp: bool,
    net_profile: String,
    net_anchors: u64,
    net_rules: Vec<String>,
    bt_enabled: bool,
    bt_paired_addr: String,
    bt_paired_name: String,
    bt_audio_profile: String,
    bt_devices: Vec<BtDeviceRow>,
    bt_calls: u64,
    wifi_restart_calls: u64,
    wifi_restart_count: u64,
    closed: bool,
}

impl Default for AsyncUxBus {
    fn default() -> Self {
        Self {
            events: Vec::new(),
            call_log: Vec::new(),
            scenes_pushed: Vec::new(),
            wifi_connected: false,
            wifi_ssid: String::new(),
            wifi_aps: vec![
                WifiApRow {
                    ssid: String::from("WeakGuest"),
                    bssid: String::from("02:00:00:00:00:01"),
                    channel: 1,
                    rssi_dbm: String::from("-78"),
                    security: String::from("Open"),
                },
                WifiApRow {
                    ssid: String::from("HomeFiber-5G"),
                    bssid: String::from("02:00:00:00:00:02"),
                    channel: 36,
                    rssi_dbm: String::from("-42"),
                    security: String::from("WPA3-SAE"),
                },
                WifiApRow {
                    ssid: String::from("CafeFree"),
                    bssid: String::from("02:00:00:00:00:03"),
                    channel: 6,
                    rssi_dbm: String::from("-55"),
                    security: String::from("Open"),
                },
            ],
            saved_ssids: vec![String::from("HomeFiber-5G")],
            connect_stages: Vec::new(),
            connect_cancelled: false,
            connect_fail_on_start: None,
            net_ip: String::from("192.168.1.50"),
            net_gw: String::from("192.168.1.1"),
            net_dns: String::from("192.168.1.1"),
            net_dhcp: true,
            net_profile: String::from("public_web"),
            net_anchors: 120,
            net_rules: vec![
                String::from("https *:443"),
                String::from("udp 192.168.1.1:53"),
                String::from("tcp 10.0.0.5:8080"),
                String::from("https api.example.com:443"),
                String::from("udp 1.1.1.1:53"),
            ],
            bt_enabled: true,
            bt_paired_addr: String::new(),
            bt_paired_name: String::new(),
            bt_audio_profile: String::from("standby"),
            bt_devices: vec![BtDeviceRow {
                addr: String::from("AA:BB:CC:DD:EE:01"),
                name: String::from("RusticPods Pro"),
                rssi_dbm: String::from("-48"),
                class: String::from("audio-headset"),
                paired: false,
            }],
            bt_calls: 0,
            wifi_restart_calls: 0,
            wifi_restart_count: 0,
            closed: false,
        }
    }
}

impl AsyncUxBus {
    fn aps_value(&self) -> Value {
        Value::List(
            self.wifi_aps
                .iter()
                .map(|ap| {
                    Value::Map(vec![
                        (String::from("ssid"), Value::Str(ap.ssid.clone())),
                        (String::from("bssid"), Value::Str(ap.bssid.clone())),
                        (String::from("channel"), Value::U64(ap.channel)),
                        (String::from("rssi_dbm"), Value::Str(ap.rssi_dbm.clone())),
                        (String::from("security"), Value::Str(ap.security.clone())),
                    ])
                })
                .collect(),
        )
    }

    fn bt_devices_value(&self) -> Value {
        Value::List(
            self.bt_devices
                .iter()
                .map(|d| {
                    Value::Map(vec![
                        (String::from("addr"), Value::Str(d.addr.clone())),
                        (String::from("name"), Value::Str(d.name.clone())),
                        (String::from("rssi_dbm"), Value::Str(d.rssi_dbm.clone())),
                        (String::from("class"), Value::Str(d.class.clone())),
                        (
                            String::from("paired"),
                            Value::Bool(self.bt_paired_addr == d.addr),
                        ),
                    ])
                })
                .collect(),
        )
    }
}

impl SettingsBus for AsyncUxBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        self.call_log
            .push((req.service.clone(), req.action.clone()));
        let payload = match (req.service.as_str(), req.action.as_str()) {
            ("ui", "open") => Value::Map(vec![(String::from("window_id"), Value::U64(7))]),
            ("ui", "set_scene") => {
                let nodes = match req.arg("nodes") {
                    Some(Value::List(v)) => v.clone(),
                    _ => Vec::new(),
                };
                let cmds = match req.arg("scene_bin") {
                    Some(Value::Bytes(bin)) => super::tests_v6::decode_scene_bin(bin),
                    _ => match req.arg("cmds") {
                        Some(Value::List(v)) => v.clone(),
                        _ => Vec::new(),
                    },
                };
                self.scenes_pushed.push((nodes, cmds));
                Value::Null
            }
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
            ("net", "info") => Value::Map(vec![
                (String::from("ip"), Value::Str(self.net_ip.clone())),
                (
                    String::from("netmask"),
                    Value::Str(String::from("255.255.255.0")),
                ),
                (String::from("gateway"), Value::Str(self.net_gw.clone())),
                (String::from("dns"), Value::Str(self.net_dns.clone())),
                (String::from("dhcp"), Value::Bool(self.net_dhcp)),
                (
                    String::from("profile"),
                    Value::Str(self.net_profile.clone()),
                ),
                (String::from("anchors"), Value::U64(self.net_anchors)),
            ]),
            ("net", "list_egress") => Value::Map(vec![
                (
                    String::from("profile"),
                    Value::Str(self.net_profile.clone()),
                ),
                (
                    String::from("rules"),
                    Value::List(self.net_rules.iter().cloned().map(Value::Str).collect()),
                ),
            ]),
            ("net", "remove_egress") => {
                let idx = req.arg("index").and_then(Value::as_u64).unwrap_or(0) as usize;
                if idx < self.net_rules.len() {
                    self.net_rules.remove(idx);
                }
                Value::Map(vec![(String::from("removed"), Value::Bool(true))])
            }
            ("net", "wifi_status") => Value::Map(vec![
                (String::from("vm_running"), Value::Bool(true)),
                (String::from("dd_agent_ready"), Value::Bool(true)),
                (
                    String::from("dd_kernel_ver"),
                    Value::Str(String::from("6.12.24-rusticos")),
                ),
                (String::from("virtio_mmio_exits"), Value::U64(42)),
                (String::from("l2_bridged_tx"), Value::U64(120)),
                (String::from("l2_bridged_rx"), Value::U64(340)),
                (String::from("vmresume_count"), Value::U64(18)),
                (
                    String::from("restart_count"),
                    Value::U64(self.wifi_restart_count),
                ),
                (String::from("connected"), Value::Bool(self.wifi_connected)),
                (String::from("ssid"), Value::Str(self.wifi_ssid.clone())),
                (
                    String::from("security"),
                    Value::Str(String::from("WPA3-SAE")),
                ),
                (String::from("rssi_dbm"), Value::Str(String::from("-42"))),
                (
                    String::from("saved_ssids"),
                    Value::List(self.saved_ssids.iter().cloned().map(Value::Str).collect()),
                ),
            ]),
            ("net", "wifi_scan") | ("net", "wifi_scan_start") => Value::Map(vec![
                (String::from("job_id"), Value::U64(1)),
                (String::from("running"), Value::Bool(false)),
                (String::from("done"), Value::Bool(true)),
                (String::from("networks"), self.aps_value()),
            ]),
            ("net", "wifi_connect_start") => {
                let ssid = req.arg("ssid").and_then(Value::as_str).unwrap_or("").into();
                if let Some(err) = self.connect_fail_on_start {
                    Value::Map(vec![
                        (String::from("job_id"), Value::U64(10)),
                        (String::from("stage"), Value::Str(String::from("failed"))),
                        (String::from("error"), Value::Str(String::from(err))),
                    ])
                } else if !self.connect_stages.is_empty() {
                    self.wifi_ssid = ssid;
                    Value::Map(vec![
                        (String::from("job_id"), Value::U64(10)),
                        (
                            String::from("stage"),
                            Value::Str(String::from("authenticating")),
                        ),
                        (String::from("progress_pct"), Value::U64(25)),
                    ])
                } else {
                    self.wifi_connected = true;
                    self.wifi_ssid = ssid;
                    Value::Map(vec![
                        (String::from("job_id"), Value::U64(10)),
                        (String::from("stage"), Value::Str(String::from("connected"))),
                        (String::from("progress_pct"), Value::U64(100)),
                        (String::from("ip"), Value::Str(self.net_ip.clone())),
                    ])
                }
            }
            ("net", "wifi_connect_poll") => {
                let (stage, pct, err) = if !self.connect_stages.is_empty() {
                    self.connect_stages.remove(0)
                } else {
                    ("connected", 100, "")
                };
                if stage == "connected" {
                    self.wifi_connected = true;
                }
                Value::Map(vec![
                    (String::from("job_id"), Value::U64(10)),
                    (String::from("stage"), Value::Str(String::from(stage))),
                    (String::from("progress_pct"), Value::U64(pct)),
                    (String::from("ip"), Value::Str(self.net_ip.clone())),
                    (String::from("error"), Value::Str(String::from(err))),
                ])
            }
            ("net", "wifi_connect_cancel") => {
                self.connect_cancelled = true;
                Value::Map(vec![(String::from("cancelled"), Value::Bool(true))])
            }
            ("net", "wifi_disconnect") => {
                self.wifi_connected = false;
                self.wifi_ssid.clear();
                Value::Map(vec![(String::from("connected"), Value::Bool(false))])
            }
            ("net", "wifi_restart") => {
                self.wifi_restart_calls += 1;
                self.wifi_restart_count += 1;
                Value::Map(vec![
                    (String::from("flr_performed"), Value::Bool(true)),
                    (
                        String::from("restart_count"),
                        Value::U64(self.wifi_restart_count),
                    ),
                ])
            }
            ("net", "bt_status") => {
                self.bt_calls += 1;
                Value::Map(vec![
                    (String::from("enabled"), Value::Bool(self.bt_enabled)),
                    (
                        String::from("backend"),
                        Value::Str(String::from("hci-virtio-bt")),
                    ),
                    (
                        String::from("audio_profile"),
                        Value::Str(self.bt_audio_profile.clone()),
                    ),
                    (
                        String::from("paired_addr"),
                        Value::Str(self.bt_paired_addr.clone()),
                    ),
                    (
                        String::from("paired_name"),
                        Value::Str(self.bt_paired_name.clone()),
                    ),
                ])
            }
            ("net", "bt_scan") | ("net", "bt_scan_start") => {
                self.bt_calls += 1;
                Value::Map(vec![
                    (String::from("enabled"), Value::Bool(self.bt_enabled)),
                    (String::from("running"), Value::Bool(false)),
                    (String::from("done"), Value::Bool(true)),
                    (String::from("devices"), self.bt_devices_value()),
                ])
            }
            ("net", "bt_pair") => {
                self.bt_calls += 1;
                if !self.bt_enabled && self.bt_devices.is_empty() {
                    return Ok(CallResponse {
                        status: Err(RBusError::Unsupported),
                        new_version: None,
                        payload: Value::Map(vec![(
                            String::from("error"),
                            Value::Str(String::from("bt_controller_inactive")),
                        )]),
                        audit_seq: 1,
                    });
                }
                self.bt_paired_addr = req.arg("addr").and_then(Value::as_str).unwrap_or("").into();
                self.bt_paired_name = req
                    .arg("name")
                    .and_then(Value::as_str)
                    .unwrap_or("RusticPods Pro")
                    .into();
                self.bt_audio_profile = String::from("a2dp-sbc");
                Value::Map(vec![
                    (String::from("enabled"), Value::Bool(true)),
                    (
                        String::from("paired_addr"),
                        Value::Str(self.bt_paired_addr.clone()),
                    ),
                    (
                        String::from("paired_name"),
                        Value::Str(self.bt_paired_name.clone()),
                    ),
                    (
                        String::from("audio_profile"),
                        Value::Str(self.bt_audio_profile.clone()),
                    ),
                ])
            }
            ("net", "bt_disconnect") => {
                self.bt_calls += 1;
                self.bt_paired_addr.clear();
                self.bt_paired_name.clear();
                self.bt_audio_profile = String::from("standby");
                Value::Map(vec![
                    (String::from("enabled"), Value::Bool(true)),
                    (
                        String::from("audio_profile"),
                        Value::Str(String::from("standby")),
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

fn find_node(nodes: &[Value], id: u64) -> Option<&Value> {
    nodes
        .iter()
        .find(|n| n.get("id").and_then(Value::as_u64) == Some(id))
}

fn node_has_action(node: &Value, act: &str) -> bool {
    match node.get("actions") {
        Some(Value::List(list)) => list.iter().any(|v| v.as_str() == Some(act)),
        _ => false,
    }
}

fn assert_layout_clean(state: &SettingsState, w: u64, h: u64) {
    let (nodes, cmds) = build_scene(state, w, h);
    assert!(
        cmds.len() < 160,
        "tab {:?} ({}, {w}x{h}) emitted {} cmds >= 160",
        state.active_tab,
        state.theme,
        cmds.len()
    );
    let win = find_node(&nodes, NODE_WINDOW).expect("window node");
    let win_w = win.get("w").and_then(Value::as_u64).unwrap();
    let win_h = win.get("h").and_then(Value::as_u64).unwrap();
    let rects: Vec<(u64, u64, u64, u64, u64)> = nodes
        .iter()
        .filter(|n| n.get("id").and_then(Value::as_u64) != Some(NODE_WINDOW))
        .map(|n| {
            (
                n.get("id").and_then(Value::as_u64).unwrap(),
                n.get("x").and_then(Value::as_u64).unwrap(),
                n.get("y").and_then(Value::as_u64).unwrap(),
                n.get("w").and_then(Value::as_u64).unwrap(),
                n.get("h").and_then(Value::as_u64).unwrap(),
            )
        })
        .collect();
    for &(id, x, y, nw, nh) in &rects {
        assert!(
            x + nw <= win_w && y + nh <= win_h,
            "tab {:?} ({w}x{h}) node {id} ({x},{y},{nw},{nh}) exceeds ({win_w}x{win_h})",
            state.active_tab
        );
    }
    for i in 0..rects.len() {
        for j in (i + 1)..rects.len() {
            let (ia, ax, ay, aw, ah) = rects[i];
            let (ib, bx, by, bw, bh) = rects[j];
            assert!(
                !(ax < bx + bw && bx < ax + aw && ay < by + bh && by < ay + ah),
                "tab {:?} ({w}x{h}) nodes {ia} ({ax},{ay},{aw},{ah}) and {ib} ({bx},{by},{bw},{bh}) overlap",
                state.active_tab
            );
        }
    }
}

#[test]
fn wifi_passphrase_preserves_real_node_value_masks_bullets_and_show_hide_toggles() {
    let mut state = SettingsState {
        active_tab: SettingsTab::Wifi,
        wifi_ssid_input: String::from("HomeFiber-5G"),
        wifi_pass_input: String::from("MyS3cr3tPass!"),
        focused_input: NODE_WIFI_PASS_INPUT,
        ..SettingsState::default()
    };

    // Masked by default: node value MUST equal real passphrase (never ""),
    // actions include "password", and rendered text shows bullets.
    let (nodes_masked, cmds_masked) = build_scene(&state, 720, 580);
    let pass_node = find_node(&nodes_masked, NODE_WIFI_PASS_INPUT).expect("pass node");
    assert_eq!(
        pass_node.get("role").and_then(Value::as_str),
        Some("text_input")
    );
    assert_eq!(
        pass_node.get("value").and_then(Value::as_str),
        Some("MyS3cr3tPass!"),
        "passphrase node_value must never be clobbered to empty"
    );
    assert!(node_has_action(pass_node, "password"));
    let texts_masked: Vec<&str> = cmds_masked
        .iter()
        .filter_map(|c| c.get("text").and_then(Value::as_str))
        .collect();
    assert!(
        !texts_masked.iter().any(|t| t.contains("MyS3cr3tPass!")),
        "plaintext passphrase must not render when Show is OFF"
    );
    assert!(
        texts_masked.iter().any(|t| t.contains('\u{2022}')),
        "expected bullet mask glyphs in passphrase field"
    );

    // Toggling Show reveals plaintext while keeping password action metadata.
    state.wifi_flow.show_passphrase = true;
    let (_, cmds_shown) = build_scene(&state, 720, 580);
    let texts_shown: Vec<&str> = cmds_shown
        .iter()
        .filter_map(|c| c.get("text").and_then(Value::as_str))
        .collect();
    assert!(texts_shown.iter().any(|t| t.contains("MyS3cr3tPass!")));
    assert!(texts_shown.contains(&"Hide"));
}

#[test]
fn wifi_ap_click_requests_focus_preserves_pass_on_failure_and_clears_on_different_ssid() {
    // 1. Secured AP click sets focus_request on NODE_WIFI_PASS_INPUT;
    //    Open AP click sets focus_request on NODE_BTN_WIFI_CONNECT.
    let mut bus = AsyncUxBus {
        connect_fail_on_start: Some("wrong_key"),
        events: vec![
            (NODE_WIFI_ROW_BASE, "click", ""), // HomeFiber-5G (WPA3-SAE, strongest RSSI -42)
            (NODE_WIFI_PASS_INPUT, "set_value", "bad-pass"),
            (NODE_BTN_WIFI_CONNECT, "click", ""), // Fails -> must preserve "bad-pass"
            (NODE_WIFI_ROW_BASE + 1, "click", ""), // CafeFree (Open, -55 dBm) -> clears pass + focuses Connect
            (NODE_BTN_CLOSE, "click", ""),
        ],
        ..AsyncUxBus::default()
    };
    let cfg = SettingsConfig::parse("win_w=720 win_h=580 tab=wifi");
    assert_eq!(cfg.w, 720);
    assert_eq!(cfg.h, 580);
    assert_eq!(cfg.initial_tab, Some(SettingsTab::Wifi));
    execute(&mut bus, &cfg).unwrap();

    // Find the scene pushed right after clicking HomeFiber-5G: pass input must carry focus_request.
    let saw_pass_focus_req = bus.scenes_pushed.iter().any(|(nodes, _)| {
        find_node(nodes, NODE_WIFI_PASS_INPUT).is_some_and(|n| node_has_action(n, "focus_request"))
    });
    assert!(
        saw_pass_focus_req,
        "clicking secured AP must emit focus_request on NODE_WIFI_PASS_INPUT"
    );

    // After failed connect, passphrase MUST still be "bad-pass" in the pushed scene!
    let saw_preserved_pass_after_fail = bus.scenes_pushed.iter().any(|(nodes, cmds)| {
        let has_fail_banner = cmds.iter().any(|c| {
            c.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t.contains("Wrong passphrase"))
        });
        let pass_kept = find_node(nodes, NODE_WIFI_PASS_INPUT)
            .and_then(|n| n.get("value"))
            .and_then(Value::as_str)
            == Some("bad-pass");
        has_fail_banner && pass_kept
    });
    assert!(
        saw_preserved_pass_after_fail,
        "failed connect must NOT clear wifi_pass_input"
    );

    // Clicking Open AP (CafeFree) must clear passphrase and focus_request NODE_BTN_WIFI_CONNECT!
    let saw_open_connect_focus = bus.scenes_pushed.iter().any(|(nodes, _)| {
        let conn_req = find_node(nodes, NODE_BTN_WIFI_CONNECT)
            .is_some_and(|n| node_has_action(n, "focus_request"));
        let pass_cleared = find_node(nodes, NODE_WIFI_PASS_INPUT)
            .and_then(|n| n.get("value"))
            .and_then(Value::as_str)
            == Some("");
        conn_req && pass_cleared
    });
    assert!(
        saw_open_connect_focus,
        "clicking different Open AP must clear passphrase and focus_request NODE_BTN_WIFI_CONNECT"
    );
}

#[test]
fn wifi_non_blocking_four_stage_connect_pushes_scene_before_rpc_and_supports_cancel() {
    // 1. Progressive 4-stage connect completes across async poll ticks and renders instant pre-RPC banner.
    let mut bus = AsyncUxBus {
        connect_stages: vec![
            ("obtaining_ip", 50, ""),
            ("configuring_firewall", 75, ""),
            ("loading_trust", 90, ""),
            ("connected", 100, ""),
        ],
        events: vec![
            (NODE_WIFI_ROW_BASE, "click", ""),
            (NODE_WIFI_PASS_INPUT, "set_value", "RusticOS-2026"),
            (NODE_BTN_WIFI_CONNECT, "click", ""),
        ],
        ..AsyncUxBus::default()
    };
    let cfg = SettingsConfig::parse("win_w=720 win_h=580 tab=wifi max_polls=60");
    execute(&mut bus, &cfg).unwrap();
    assert!(bus.wifi_connected);
    assert_eq!(bus.wifi_ssid, "HomeFiber-5G");

    // Verify `ui.set_scene` was called BEFORE `net.wifi_connect_start` for <16ms visual feedback!
    let connect_pos = bus
        .call_log
        .iter()
        .position(|(s, a)| s == "net" && a == "wifi_connect_start")
        .expect("wifi_connect_start called");
    assert_eq!(
        bus.call_log[connect_pos - 1],
        (String::from("ui"), String::from("set_scene")),
        "push_scene must happen immediately BEFORE wifi_connect_start RPC"
    );

    let all_texts: Vec<String> = bus
        .scenes_pushed
        .iter()
        .flat_map(|(_, cmds)| cmds.iter())
        .filter_map(|c| c.get("text").and_then(Value::as_str).map(String::from))
        .collect();
    assert!(all_texts.iter().any(|t| t.contains("[1/4 Authenticating]")));
    assert!(all_texts.iter().any(|t| t.contains("[2/4 Obtaining IP]")));
    assert!(all_texts.iter().any(|t| t.contains("[3/4 Firewall & TLS]")));
    assert!(all_texts.iter().any(|t| t.contains("[4/4 Connected]")));

    // 2. Clicking Cancel mid-connect invokes wifi_connect_cancel cleanly.
    let mut cancel_bus = AsyncUxBus {
        connect_stages: vec![("authenticating", 25, ""), ("obtaining_ip", 50, "")],
        events: vec![
            (NODE_WIFI_ROW_BASE, "click", ""),
            (NODE_WIFI_PASS_INPUT, "set_value", "secret"),
            (NODE_BTN_WIFI_CONNECT, "click", ""),
            (NODE_BTN_WIFI_CANCEL, "click", ""),
            (NODE_BTN_CLOSE, "click", ""),
        ],
        ..AsyncUxBus::default()
    };
    execute(&mut cancel_bus, &SettingsConfig::parse("tab=wifi")).unwrap();
    assert!(cancel_bus.connect_cancelled);
    assert!(cancel_bus.closed);
}

#[test]
fn wifi_pagination_sorts_connected_first_then_rssi_desc_and_separates_bluetooth() {
    let mut bus = AsyncUxBus {
        wifi_aps: (0..10)
            .map(|i| WifiApRow {
                ssid: format!("Net-{i:02}"),
                bssid: format!("02:00:00:00:00:{i:02x}"),
                channel: 1 + i as u64,
                rssi_dbm: format!("{}", -80 + (i as i64) * 3),
                security: String::from("WPA2-PSK"),
            })
            .collect(),
        wifi_connected: true,
        wifi_ssid: String::from("Net-01"), // Weak RSSI (-77), but MUST sort first because Connected!
        ..AsyncUxBus::default()
    };

    let mut state = SettingsState {
        active_tab: SettingsTab::Wifi,
        ..SettingsState::default()
    };
    refresh_wifi(&mut bus, &mut state);
    assert_eq!(
        bus.bt_calls, 0,
        "refresh_wifi must NEVER invoke Bluetooth status or scan RPCs"
    );

    let sorted = sorted_wifi_aps(&state.wifi_aps, state.wifi_connected, &state.wifi_ssid);
    assert_eq!(sorted[0].ssid, "Net-01");
    assert_eq!(sorted[1].ssid, "Net-09"); // Strongest unconnected (-53 dBm)

    // Page 1 shows Prev/Next controls; Page 2 renders remaining APs.
    let (nodes_p1, cmds_p1) = build_scene(&state, 720, 580);
    assert!(find_node(&nodes_p1, NODE_BTN_WIFI_NEXT).is_some());
    assert!(cmds_p1.iter().any(|c| {
        c.get("text")
            .and_then(Value::as_str)
            .is_some_and(|t| t.contains("Page 1/2"))
    }));
    state.wifi_flow.wifi_page = 1;
    let (_, cmds_p2) = build_scene(&state, 720, 580);
    assert!(cmds_p2.iter().any(|c| {
        c.get("text")
            .and_then(Value::as_str)
            .is_some_and(|t| t.contains("Page 2/2"))
    }));

    // Dedicated Bluetooth tab handles scan, select, pair, and disconnect.
    let mut bt_bus = AsyncUxBus {
        events: vec![
            (NODE_TAB_BLUETOOTH, "click", ""),
            (NODE_BTN_BT_SCAN, "click", ""),
            (NODE_BT_ROW_BASE, "click", ""),
            (NODE_BTN_BT_PAIR, "click", ""),
            (NODE_BTN_CLOSE, "click", ""),
        ],
        ..AsyncUxBus::default()
    };
    execute(&mut bt_bus, &SettingsConfig::default()).unwrap();
    assert_eq!(bt_bus.bt_paired_addr, "AA:BB:CC:DD:EE:01");
    assert_eq!(bt_bus.bt_paired_name, "RusticPods Pro");
    assert_eq!(bt_bus.bt_audio_profile, "a2dp-sbc");
    assert!(bt_bus.closed);
}

#[test]
fn network_tab_2x2_static_grid_paginated_rule_delete_and_per_tab_status_scoping() {
    let mut bus = AsyncUxBus {
        events: vec![
            (NODE_TAB_NETWORK, "click", ""),
            (NODE_BTN_NET_RULES_NEXT, "click", ""),
            (NODE_BTN_NET_DEL_RULE_BASE, "click", ""), // Deletes rule index 3 ("https api.example.com:443")
            (NODE_BTN_CLOSE, "click", ""),
        ],
        ..AsyncUxBus::default()
    };
    execute(&mut bus, &SettingsConfig::default()).unwrap();
    assert_eq!(bus.net_rules.len(), 4);
    assert!(!bus.net_rules.iter().any(|r| r.contains("api.example.com")));

    // DHCP lease must NOT overwrite empty/user static IP inputs.
    let mut state = SettingsState {
        active_tab: SettingsTab::Network,
        ..SettingsState::default()
    };
    refresh_network(&mut bus, &mut state);
    assert!(state.net_dhcp);
    assert!(
        state.net_ip_input.is_empty(),
        "DHCP lease must not overwrite static IP input"
    );

    // Verify 2x2 static IPv4 grid layout (IP & Mask on row 1, GW & DNS on row 2, wide enough for 15 chars).
    let (nodes, _) = build_scene(&state, 600, 548);
    let ip_n = find_node(&nodes, NODE_NET_IP_INPUT).expect("ip input");
    let mask_n = find_node(&nodes, NODE_NET_MASK_INPUT).expect("mask input");
    let gw_n = find_node(&nodes, NODE_NET_GW_INPUT).expect("gw input");
    let dns_n = find_node(&nodes, NODE_NET_DNS_INPUT).expect("dns input");
    assert_eq!(ip_n.get("y"), mask_n.get("y"));
    assert_eq!(gw_n.get("y"), dns_n.get("y"));
    assert!(
        gw_n.get("y").and_then(Value::as_u64).unwrap()
            > ip_n.get("y").and_then(Value::as_u64).unwrap()
    );
    assert!(
        ip_n.get("w").and_then(Value::as_u64).unwrap() >= 180,
        "2x2 IPv4 input must easily fit full 15-char IPv4 without truncation"
    );

    // Per-tab status scoping: Network status does not leak into Wi-Fi tab!
    set_tab_status(&mut state, String::from("Network-only message"));
    switch_tab_scoped(&mut state, SettingsTab::Wifi);
    assert_eq!(state.status_line, "Ready");
    set_tab_status(&mut state, String::from("Wi-Fi-only message"));
    switch_tab_scoped(&mut state, SettingsTab::Network);
    assert_eq!(state.status_line, "Network-only message");
}

#[test]
fn all_tabs_zero_overlap_and_under_160_cmds_across_sizes_and_themes() {
    let mut bus = AsyncUxBus {
        wifi_aps: (0..10)
            .map(|i| WifiApRow {
                ssid: format!("StudioWifi-{i:02}"),
                bssid: format!("02:11:22:33:44:{i:02x}"),
                channel: 36 + i as u64,
                rssi_dbm: format!("{}", -40 - (i as i64) * 4),
                security: String::from("WPA3-SAE"),
            })
            .collect(),
        ..AsyncUxBus::default()
    };
    let mut state = SettingsState::default();
    refresh_network(&mut bus, &mut state);
    refresh_wifi(&mut bus, &mut state);
    refresh_bt(&mut bus, &mut state);
    state.wifi_flow.stage = WifiOpStage::ObtainingIp;
    state.wifi_flow.active_ssid = String::from("StudioWifi-00");

    for tab in [
        SettingsTab::Appearance,
        SettingsTab::General,
        SettingsTab::Users,
        SettingsTab::Network,
        SettingsTab::Wifi,
        SettingsTab::Bluetooth,
        SettingsTab::Hardware,
    ] {
        state.active_tab = tab;
        for theme in ["dark", "light"] {
            state.theme = String::from(theme);
            for (w, h) in [
                (560, 548),
                (600, 548),
                (680, 548),
                (682, 548),
                (720, 580),
                (800, 588),
                (1280, 800),
            ] {
                assert_layout_clean(&state, w, h);
            }
        }
    }

    // Verify Wi-Fi tab (including live banner + 10 APs + Card 3 Connect row + footer) stays
    // strictly inside v5 client bounds across the full responsive matrix 560..1280 x 460..800.
    state.active_tab = SettingsTab::Wifi;
    state.wifi_ssid_input = String::from("StudioWifi-00");
    state.wifi_pass_input = String::from("LongPassphrase123!");
    for theme in ["dark", "light"] {
        state.theme = String::from(theme);
        for (w, h) in [
            (560, 460),
            (600, 460),
            (682, 460),
            (720, 580),
            (960, 640),
            (1280, 800),
        ] {
            assert_layout_clean(&state, w, h);
            let (nodes, _) = build_scene(&state, w, h);
            let win = find_node(&nodes, NODE_WINDOW).expect("window node");
            assert_eq!(
                win.get("w").and_then(Value::as_u64),
                Some(w.saturating_sub(2).max(460))
            );
            assert_eq!(
                win.get("h").and_then(Value::as_u64),
                Some(h.saturating_sub(SETTINGS_CHROME_H).max(460))
            );
        }
    }
}
