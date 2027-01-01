// SPDX-License-Identifier: Apache-2.0
//! Host unit tests for `/bin/store.elf`.

use super::*;
use crate::scene::build_scene;
use alloc::collections::VecDeque;
use rustic_sdk::ui_kit::ThemePalette;

struct MockStoreBus {
    events: VecDeque<(u64, &'static str, &'static str)>,
    installed: bool,
    active_slot: &'static str,
    active_version: &'static str,
    esp_mounted: bool,
    health_confirmed: bool,
    shell_config: Option<Value>,
    ota_conf: Option<String>,
    calls: Vec<String>,
    allow_egress_calls: Vec<(String, String, u64, Option<String>)>,
    check_update_calls: Vec<(String, u64, String, Option<String>)>,
    power_actions: Vec<String>,
    seen_statuses: Vec<String>,
    last_cmds: Vec<Value>,
    last_nodes: Vec<Value>,
    ota_async_enabled: bool,
    ota_start_payload: Option<Value>,
    ota_poll_queue: VecDeque<Value>,
    ota_last_payload: Option<Value>,
    saw_cancel_btn: bool,
}

fn sv(k: &str, v: &str) -> (String, Value) {
    (String::from(k), Value::Str(String::from(v)))
}
fn bv(k: &str, v: bool) -> (String, Value) {
    (String::from(k), Value::Bool(v))
}
fn uv(k: &str, v: u64) -> (String, Value) {
    (String::from(k), Value::U64(v))
}

fn ok_resp(payload: Value) -> CallResponse {
    CallResponse {
        status: Ok(()),
        new_version: None,
        payload,
        audit_seq: 1,
    }
}

impl StoreBus for MockStoreBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        let key = format!("{}.{}", req.service, req.action);
        if key != "ui.poll_event" && key != "ui.set_scene" {
            self.calls.push(key);
        }
        match (req.service.as_str(), req.action.as_str()) {
            ("ui", "shell_config") => {
                if let Some(cfg) = self.shell_config.clone() {
                    Ok(ok_resp(cfg))
                } else {
                    Err(RBusError::NotFound)
                }
            }
            ("ui", "open") => Ok(ok_resp(Value::Map(vec![uv("window_id", 9)]))),
            ("ui", "set_scene") => {
                if let Some(Value::List(v)) = req.arg("cmds") {
                    assert!(!v.is_empty());
                    self.last_cmds = v.clone();
                } else {
                    panic!("missing cmds");
                }
                if let Some(Value::List(nodes)) = req.arg("nodes") {
                    self.last_nodes = nodes.clone();
                    for n in nodes {
                        if n.get("id").and_then(Value::as_u64) == Some(NODE_BTN_CANCEL_OTA) {
                            self.saw_cancel_btn = true;
                        }
                        if n.get("id").and_then(Value::as_u64) == Some(NODE_STATUS)
                            && let Some(txt) = n.get("text").and_then(Value::as_str)
                        {
                            self.seen_statuses.push(String::from(txt));
                        }
                    }
                }
                Ok(ok_resp(Value::Null))
            }
            ("vfs", "read") => {
                if req.arg("path").and_then(Value::as_str) == Some(OTA_CONF_PATH) {
                    if let Some(ref conf) = self.ota_conf {
                        return Ok(ok_resp(Value::Map(vec![sv("content", conf)])));
                    }
                    return Err(RBusError::NotFound);
                }
                Err(RBusError::NotFound)
            }
            ("net", "allow_egress") => {
                let proto = req
                    .arg("protocol")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .into();
                let host = req.arg("host").and_then(Value::as_str).unwrap_or("").into();
                let port = req.arg("port").and_then(Value::as_u64).unwrap_or(0);
                let ip = req.arg("ip").and_then(Value::as_str).map(String::from);
                self.allow_egress_calls.push((proto, host, port, ip));
                Ok(ok_resp(Value::Map(vec![
                    bv("allowed", true),
                    uv("rules", 1),
                ])))
            }
            ("sys", "power") => {
                let act = req
                    .arg("action")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .into();
                self.power_actions.push(act);
                Ok(ok_resp(Value::Map(vec![
                    bv("accepted", true),
                    sv("action", "reboot"),
                ])))
            }
            ("session", "status") => Ok(ok_resp(Value::Map(vec![sv("theme", "light")]))),
            ("pkg", "list") => {
                let pkgs = if self.installed {
                    vec![Value::Map(vec![
                        sv("name", "demo"),
                        sv("version", "1.0.0"),
                        sv("snapshot", "pkg-pre-1"),
                    ])]
                } else {
                    Vec::new()
                };
                Ok(ok_resp(Value::Map(vec![(
                    String::from("packages"),
                    Value::List(pkgs),
                )])))
            }
            ("vfs", "list") => {
                let entries =
                    if req.arg("path").and_then(Value::as_str) == Some("/apps") && self.installed {
                        vec![Value::Map(vec![sv("name", "demo.elf")])]
                    } else {
                        Vec::new()
                    };
                Ok(ok_resp(Value::Map(vec![(
                    String::from("entries"),
                    Value::List(entries),
                )])))
            }
            ("pkg", "repo_list") => Ok(ok_resp(Value::Map(vec![
                sv("channel", "stable"),
                (
                    String::from("entries"),
                    Value::List(vec![Value::Map(vec![
                        sv("name", "demo"),
                        sv("version", "1.0.0"),
                        sv("path", "/repo/demo.rpkg"),
                        uv("size", 113_598),
                    ])]),
                ),
            ]))),
            ("pkg", "fetch") => Ok(ok_resp(Value::Map(vec![sv("dest", "/packages/demo.rpkg")]))),
            ("pkg", "install") => {
                self.installed = true;
                Ok(ok_resp(Value::Map(vec![sv("version", "1.0.0")])))
            }
            ("pkg", "slots") => Ok(ok_resp(Value::Map(vec![
                sv("active_slot", self.active_slot),
                sv("active_version", self.active_version),
                bv("health_confirmed", self.health_confirmed),
                bv("esp_mounted", self.esp_mounted),
                sv("boot_active_slot", self.active_slot),
                sv("boot_healthy_slot", "A"),
                sv("os_version", self.active_version),
            ]))),
            ("pkg", "check_update") => {
                let host = req.arg("host").and_then(Value::as_str).unwrap_or("").into();
                let port = req.arg("port").and_then(Value::as_u64).unwrap_or(0);
                let index_path = req
                    .arg("index_path")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .into();
                let ip = req.arg("ip").and_then(Value::as_str).map(String::from);
                self.check_update_calls.push((host, port, index_path, ip));
                Ok(ok_resp(Value::Map(vec![
                    bv("update_available", true),
                    sv("current_version", self.active_version),
                    sv("available_version", "4.1.1"),
                    sv("pkg_name", "sys-update"),
                    sv("path", "/repo/sys-update.rpkg"),
                    uv("size_bytes", 262_144),
                    sv("sha256", "abcd1234"),
                ])))
            }
            ("pkg", "ota_start") => {
                if !self.ota_async_enabled {
                    return Err(RBusError::NotFound);
                }
                let payload = self.ota_start_payload.clone().unwrap_or_else(|| {
                    Value::Map(vec![
                        uv("job_id", 1),
                        sv("state", "downloading"),
                        bv("running", true),
                        bv("done", false),
                        sv("pkg_name", "sys-update"),
                        sv("target_version", "4.2.0"),
                        uv("downloaded_bytes", 0),
                        uv("total_bytes", 11_744_051),
                        uv("percent", 0),
                        sv("error", ""),
                    ])
                });
                self.ota_last_payload = Some(payload.clone());
                Ok(ok_resp(payload))
            }
            ("pkg", "ota_poll") => {
                if !self.ota_async_enabled {
                    return Err(RBusError::NotFound);
                }
                let payload = if self.ota_last_payload.is_some()
                    && let Some(next) = self.ota_poll_queue.pop_front()
                {
                    if next.get("state").and_then(Value::as_str) == Some("done") {
                        self.active_slot = "B";
                        self.active_version = "4.2.0";
                        self.health_confirmed = false;
                        self.esp_mounted = true;
                    }
                    self.ota_last_payload = Some(next.clone());
                    next
                } else if let Some(last) = self.ota_last_payload.clone() {
                    last
                } else {
                    Value::Map(vec![
                        uv("job_id", 0),
                        sv("state", "idle"),
                        bv("running", false),
                        bv("done", false),
                        sv("error", ""),
                    ])
                };
                Ok(ok_resp(payload))
            }
            ("pkg", "ota_cancel") => {
                if !self.ota_async_enabled {
                    return Err(RBusError::NotFound);
                }
                let payload = Value::Map(vec![
                    uv("job_id", 1),
                    sv("state", "cancelled"),
                    bv("running", false),
                    bv("done", true),
                    sv("pkg_name", "sys-update"),
                    sv("target_version", "4.2.0"),
                    uv("downloaded_bytes", 4_404_019),
                    uv("total_bytes", 11_744_051),
                    uv("percent", 37),
                    sv("error", ""),
                ]);
                self.ota_last_payload = Some(payload.clone());
                self.ota_poll_queue.clear();
                Ok(ok_resp(payload))
            }
            ("pkg", "sys_upgrade") => {
                assert_eq!(
                    req.arg("host").and_then(Value::as_str),
                    Some("ota.rustic.local")
                );
                assert_eq!(req.arg("port").and_then(Value::as_u64), Some(8443));
                assert_eq!(
                    req.arg("index_path").and_then(Value::as_str),
                    Some("/repo/index.sig")
                );
                assert_eq!(req.arg("ip").and_then(Value::as_str), Some("10.0.2.2"));
                self.active_slot = "B";
                self.active_version = "4.1.1";
                self.health_confirmed = false;
                self.esp_mounted = true;
                Ok(ok_resp(Value::Map(vec![
                    sv("active_slot", "B"),
                    sv("active_version", "4.1.1"),
                    sv("pending_slot", "B"),
                    bv("health_confirmed", false),
                    uv("upgrade_seq", 1),
                    bv("esp_mounted", true),
                    sv("boot_active_slot", "B"),
                    sv("boot_healthy_slot", "A"),
                    sv("os_version", "4.1.1"),
                    bv("esp_flashed", true),
                    bv("reboot_required", true),
                ])))
            }
            ("pkg", "upgrade") => {
                self.active_slot = "B";
                self.active_version = "0.2.0";
                self.health_confirmed = false;
                Ok(ok_resp(Value::Map(vec![
                    sv("active_slot", "B"),
                    sv("active_version", "0.2.0"),
                    bv("health_confirmed", false),
                ])))
            }
            ("pkg", "health_confirm") => {
                self.health_confirmed = true;
                Ok(ok_resp(Value::Map(vec![
                    sv("active_slot", "B"),
                    bv("health_confirmed", true),
                ])))
            }
            ("pkg", "slot_rollback") => {
                self.active_slot = "A";
                self.active_version = "0.1.0";
                self.health_confirmed = true;
                Ok(ok_resp(Value::Map(vec![
                    sv("active_slot", "A"),
                    bv("health_confirmed", true),
                ])))
            }
            ("ui", "poll_event") => match self.events.pop_front() {
                Some((_, "idle", _)) | None => {
                    Ok(ok_resp(Value::Map(vec![bv("has_event", false)])))
                }
                Some((nid, act, arg)) => Ok(ok_resp(Value::Map(vec![
                    bv("has_event", true),
                    uv("node_id", nid),
                    sv("action", act),
                    sv("arg", arg),
                ]))),
            },
            _ => Ok(ok_resp(Value::Null)),
        }
    }
    fn sleep_briefly(&mut self) {}
}

#[test]
fn store_fetches_signed_repo_installs_launches_and_drives_ab_slots() {
    assert_eq!(
        parse_https_url("https://[fec0::2]:8443/repo/index.sig"),
        Some((
            String::from("fec0::2"),
            8443,
            String::from("/repo/index.sig")
        ))
    );
    let mut bus = MockStoreBus {
        events: VecDeque::from(vec![
            (NODE_BTN_REFRESH, "click", ""),
            (NODE_ROW_ACTION_BASE, "click", ""), // Fetch + Install `demo`
            (NODE_ROW_LAUNCH_BASE, "click", ""), // Launch `/apps/demo.elf` directly!
            (NODE_BTN_TAB_INSTALLED, "click", ""),
            (NODE_BTN_TAB_REPOS, "click", ""),
            (NODE_BTN_TAB_SYSTEM, "click", ""),
            (NODE_BTN_APPLY_UPGRADE, "click", ""),
            (NODE_BTN_CONFIRM_HEALTH, "click", ""),
            (NODE_BTN_ROLLBACK_SLOT, "click", ""),
            (0, "resize", "1280x720"),
            (0, "close", ""),
        ]),
        installed: false,
        active_slot: "A",
        active_version: "0.1.0",
        esp_mounted: false,
        health_confirmed: true,
        shell_config: None,
        ota_conf: None,
        calls: Vec::new(),
        allow_egress_calls: Vec::new(),
        check_update_calls: Vec::new(),
        power_actions: Vec::new(),
        seen_statuses: Vec::new(),
        last_cmds: Vec::new(),
        last_nodes: Vec::new(),
        ota_async_enabled: false,
        ota_start_payload: None,
        ota_poll_queue: VecDeque::new(),
        ota_last_payload: None,
        saw_cancel_btn: false,
    };
    execute(&mut bus, &StoreConfig::default()).unwrap();
    assert!(bus.installed);
    assert_eq!(bus.active_slot, "A");
    assert!(bus.calls.iter().any(|c| c == "pkg.repo_list"));
    assert!(bus.calls.iter().any(|c| c == "pkg.fetch"));
    assert!(bus.calls.iter().any(|c| c == "pkg.install"));
    assert!(bus.calls.iter().any(|c| c == "sys.open_file"));
    assert!(bus.calls.iter().any(|c| c == "pkg.upgrade"));
    assert!(bus.calls.iter().any(|c| c == "pkg.health_confirm"));
    assert!(bus.calls.iter().any(|c| c == "pkg.slot_rollback"));
    assert!(
        bus.last_cmds.len() < 160,
        "expected < 160 cmds, got {}",
        bus.last_cmds.len()
    );
}

#[test]
fn store_ota_check_update_and_install_ota_drive_sys_upgrade() {
    let cfg = StoreConfig {
        repo_url: String::from("https://ota.rustic.local:8443/repo/index.sig"),
        repo_ip: String::from("10.0.2.2"),
        ..StoreConfig::default()
    };
    let mut bus = MockStoreBus {
        events: VecDeque::from(vec![
            (NODE_BTN_TAB_SYSTEM, "click", ""),
            (0, "idle", ""),
            (NODE_BTN_CHECK_OTA, "click", ""),
            (0, "idle", ""),
            (NODE_BTN_SYS_UPGRADE, "click", ""),
            (0, "idle", ""),
            (0, "close", ""),
        ]),
        installed: false,
        active_slot: "A",
        active_version: "4.1.0",
        esp_mounted: true,
        health_confirmed: true,
        shell_config: Some(Value::Map(vec![sv("theme", "dark"), sv("accent", "azure")])),
        ota_conf: None,
        calls: Vec::new(),
        allow_egress_calls: Vec::new(),
        check_update_calls: Vec::new(),
        power_actions: Vec::new(),
        seen_statuses: Vec::new(),
        last_cmds: Vec::new(),
        last_nodes: Vec::new(),
        ota_async_enabled: false,
        ota_start_payload: None,
        ota_poll_queue: VecDeque::new(),
        ota_last_payload: None,
        saw_cancel_btn: false,
    };
    execute(&mut bus, &cfg).unwrap();
    assert_eq!(bus.active_slot, "B");
    assert_eq!(bus.active_version, "4.1.1");
    assert_eq!(
        bus.check_update_calls,
        vec![(
            String::from("ota.rustic.local"),
            8443,
            String::from("/repo/index.sig"),
            Some(String::from("10.0.2.2")),
        )]
    );
    assert!(bus.calls.iter().any(|c| c == "pkg.check_update"));
    assert!(bus.calls.iter().any(|c| c == "pkg.sys_upgrade"));
    assert!(
        bus.seen_statuses
            .iter()
            .any(|s| s.contains("OTA update available: v4.1.1")),
        "missing check_update status in {:?}",
        bus.seen_statuses
    );
    assert!(
        bus.seen_statuses
            .iter()
            .any(|s| s.contains("OTA installed to Slot B") && s.contains("reboot to activate")),
        "missing install_ota status in {:?}",
        bus.seen_statuses
    );
    assert_eq!(
        bus.last_cmds[0].get("color").and_then(Value::as_u64),
        Some(u64::from(ThemePalette::dark().bg_window))
    );
}

#[test]
fn system_ab_scene_has_non_overlapping_bounds_and_esp_metadata() {
    let cfg = StoreConfig::default();
    let mut state = StoreState::new(&cfg);
    state.tab = StoreTab::SystemAb;
    state.slots.esp_mounted = true;
    state.slots.boot_active_slot = String::from("A");
    state.slots.boot_healthy_slot = String::from("A");
    state.slots.os_version = String::from("4.1.0");
    state.slots.available_version = String::from("4.1.1");
    state.slots.update_available = true;

    for (w, h) in [(680u64, 480u64), (600u64, 400u64)] {
        let (nodes, cmds) = build_scene(&state, w, h);
        let cw = w.saturating_sub(2).max(480);
        let ch = h.saturating_sub(36).max(360);
        assert!(cmds.len() < 160, "expected < 160 cmds, got {}", cmds.len());

        let mut rects = Vec::new();
        let mut has_check_ota = false;
        let mut has_install_ota = false;
        for n in &nodes {
            let id = n.get("id").and_then(Value::as_u64).unwrap();
            if id == NODE_WINDOW {
                continue;
            }
            if id == NODE_BTN_CHECK_OTA {
                assert_eq!(n.get("name").and_then(Value::as_str), Some("CheckOta"));
                has_check_ota = true;
            }
            if id == NODE_BTN_SYS_UPGRADE {
                assert_eq!(n.get("name").and_then(Value::as_str), Some("InstallOta"));
                has_install_ota = true;
            }
            let x = n.get("x").and_then(Value::as_u64).unwrap();
            let y = n.get("y").and_then(Value::as_u64).unwrap();
            let nw = n.get("w").and_then(Value::as_u64).unwrap();
            let nh = n.get("h").and_then(Value::as_u64).unwrap();
            assert!(nw > 0 && nh > 0, "empty bounds for node {id}");
            assert!(
                x + nw <= cw && y + nh <= ch,
                "node {id} ({x},{y},{nw},{nh}) overflows canvas ({cw}x{ch})"
            );
            rects.push((id, x, y, nw, nh));
        }
        assert!(has_check_ota && has_install_ota);

        for i in 0..rects.len() {
            for j in (i + 1)..rects.len() {
                let (id_a, ax, ay, aw, ah) = rects[i];
                let (id_b, bx, by, bw, bh) = rects[j];
                let overlaps = ax < bx + bw && bx < ax + aw && ay < by + bh && by < ay + ah;
                assert!(
                    !overlaps,
                    "nodes {id_a} and {id_b} overlap at {w}x{h}: {:?} vs {:?}",
                    rects[i], rects[j]
                );
            }
        }

        let texts: Vec<&str> = cmds
            .iter()
            .filter_map(|c| c.get("text").and_then(Value::as_str))
            .collect();
        assert!(
            texts
                .iter()
                .any(|t| t.contains("ESP Boot Partition: Mounted (/boot/esp)"))
        );
        assert!(
            texts
                .iter()
                .any(|t| t.contains("Boot Slot: A (Healthy: A) | OS: v4.1.0"))
        );
    }

    state.slots.esp_mounted = false;
    let (_, cmds_ram) = build_scene(&state, 680, 480);
    assert!(
        cmds_ram
            .iter()
            .filter_map(|c| c.get("text").and_then(Value::as_str))
            .any(|t| t.contains("Not mounted (Live RAM)"))
    );

    // When a reboot is pending/required, Reboot Now appears without overlapping any sibling node.
    state.slots.reboot_required = true;
    state.slots.boot_pending_slot = String::from("B");
    for (w, h) in [(680u64, 480u64), (600u64, 400u64)] {
        let (nodes, cmds) = build_scene(&state, w, h);
        let cw = w.saturating_sub(2).max(480);
        let ch = h.saturating_sub(36).max(360);
        assert!(cmds.len() < 160, "expected < 160 cmds, got {}", cmds.len());
        let mut rects = Vec::new();
        let mut has_channel = false;
        let mut has_reboot = false;
        for n in &nodes {
            let id = n.get("id").and_then(Value::as_u64).unwrap();
            if id == NODE_WINDOW {
                continue;
            }
            if id == NODE_BTN_CHANNEL_TOGGLE {
                has_channel = true;
            }
            if id == NODE_BTN_REBOOT_NOW {
                assert_eq!(n.get("name").and_then(Value::as_str), Some("RebootNow"));
                has_reboot = true;
            }
            let x = n.get("x").and_then(Value::as_u64).unwrap();
            let y = n.get("y").and_then(Value::as_u64).unwrap();
            let nw = n.get("w").and_then(Value::as_u64).unwrap();
            let nh = n.get("h").and_then(Value::as_u64).unwrap();
            assert!(x + nw <= cw && y + nh <= ch);
            rects.push((id, x, y, nw, nh));
        }
        assert!(has_channel && has_reboot);
        for i in 0..rects.len() {
            for j in (i + 1)..rects.len() {
                let (id_a, ax, ay, aw, ah) = rects[i];
                let (id_b, bx, by, bw, bh) = rects[j];
                let overlaps = ax < bx + bw && bx < ax + aw && ay < by + bh && by < ay + ah;
                assert!(
                    !overlaps,
                    "nodes {id_a} and {id_b} overlap at {w}x{h}: {:?} vs {:?}",
                    rects[i], rects[j]
                );
            }
        }
    }
}

#[test]
fn store_loads_ota_conf_toggles_public_lan_allows_custom_egress_and_reboots() {
    let default_cfg = StoreConfig::default();
    assert_eq!(
        default_cfg.repo_url,
        "https://github.com/alseif0x/rustic-os/releases/latest/download/index.sig"
    );
    let parsed_override =
        StoreConfig::parse("repo=https://custom.example/repo/index.sig ip=1.2.3.4");
    assert!(parsed_override.repo_overridden);
    assert_eq!(
        parsed_override.repo_url,
        "https://custom.example/repo/index.sig"
    );
    assert_eq!(parsed_override.repo_ip, "1.2.3.4");

    let conf_text = "\
# RusticOS OTA configuration
channel=public
repo_url=https://github.com/alseif0x/rustic-os/releases/latest/download/index.sig
lan_url=https://ota.rustic.local:8443/repo/index.sig
lan_ip=192.168.1.50
auto_check=1
auto_confirm=1
";
    let parsed_conf = ota_config::parse_ota_conf(conf_text);
    assert_eq!(parsed_conf.channel, "public");
    assert_eq!(parsed_conf.lan_repo_ip, "192.168.1.50");
    assert!(parsed_conf.auto_check);
    assert!(parsed_conf.auto_confirm);

    let mut bus = MockStoreBus {
        events: VecDeque::from(vec![
            (NODE_BTN_TAB_SYSTEM, "click", ""),
            // 1. Check OTA on Public channel (port 443, no explicit IP -> no net.allow_egress).
            (NODE_BTN_CHECK_OTA, "click", ""),
            // 2. Toggle to LAN Dev channel (:8443 + lan_ip=192.168.1.50 -> triggers net.allow_egress).
            (NODE_BTN_CHANNEL_TOGGLE, "click", ""),
            (NODE_BTN_CHECK_OTA, "click", ""),
            // 3. Toggle back to Public channel and verify repo_ip clears.
            (NODE_BTN_CHANNEL_TOGGLE, "click", ""),
            (NODE_BTN_CHECK_OTA, "click", ""),
            // 4. Click Reboot Now -> invokes sys.power(action="reboot").
            (NODE_BTN_REBOOT_NOW, "click", ""),
            (0, "idle", ""),
            (0, "close", ""),
        ]),
        installed: false,
        active_slot: "A",
        active_version: "4.1.0",
        esp_mounted: true,
        health_confirmed: true,
        shell_config: None,
        ota_conf: Some(String::from(conf_text)),
        calls: Vec::new(),
        allow_egress_calls: Vec::new(),
        check_update_calls: Vec::new(),
        power_actions: Vec::new(),
        seen_statuses: Vec::new(),
        last_cmds: Vec::new(),
        last_nodes: Vec::new(),
        ota_async_enabled: false,
        ota_start_payload: None,
        ota_poll_queue: VecDeque::new(),
        ota_last_payload: None,
        saw_cancel_btn: false,
    };

    execute(&mut bus, &StoreConfig::default()).unwrap();

    assert_eq!(bus.check_update_calls.len(), 3);
    assert_eq!(
        bus.check_update_calls[0],
        (
            String::from("github.com"),
            443,
            String::from("/alseif0x/rustic-os/releases/latest/download/index.sig"),
            None,
        )
    );
    assert_eq!(
        bus.check_update_calls[1],
        (
            String::from("ota.rustic.local"),
            8443,
            String::from("/repo/index.sig"),
            Some(String::from("192.168.1.50")),
        )
    );
    assert_eq!(
        bus.check_update_calls[2],
        (
            String::from("github.com"),
            443,
            String::from("/alseif0x/rustic-os/releases/latest/download/index.sig"),
            None,
        )
    );
    assert_eq!(
        bus.allow_egress_calls,
        vec![(
            String::from("https"),
            String::from("ota.rustic.local"),
            8443,
            Some(String::from("192.168.1.50")),
        )]
    );
    assert_eq!(bus.power_actions, vec![String::from("reboot")]);
    assert!(
        bus.seen_statuses
            .iter()
            .any(|s| s.contains("Rebooting into updated A/B slot"))
    );
}

#[test]
fn store_async_ota_polls_progress_and_highlights_reboot_now() {
    let mk_status = |state: &str, running: bool, done: bool, dl: u64, total: u64, pct: u64| {
        Value::Map(vec![
            uv("job_id", 1),
            sv("state", state),
            bv("running", running),
            bv("done", done),
            sv("pkg_name", "sys-update"),
            sv("target_version", "4.2.0"),
            uv("downloaded_bytes", dl),
            uv("total_bytes", total),
            uv("percent", pct),
            sv("error", ""),
            bv("esp_flashed", state == "done"),
            bv("reboot_required", state == "done"),
            sv("active_slot", if state == "done" { "B" } else { "A" }),
            sv("boot_active_slot", if state == "done" { "B" } else { "A" }),
            sv("boot_pending_slot", if state == "done" { "B" } else { "-" }),
            sv(
                "os_version",
                if state == "done" { "4.2.0" } else { "4.1.0" },
            ),
            sv(
                "kernel_sha256",
                if state == "done" { "deadbeef1234" } else { "" },
            ),
        ])
    };

    let cfg = StoreConfig {
        repo_url: String::from("https://ota.rustic.local:8443/repo/index.sig"),
        repo_ip: String::from("10.0.2.2"),
        ..StoreConfig::default()
    };

    // Drive enough idle ticks for 4 periodic `pkg.ota_poll` updates (interval = 6 loops).
    let mut events = VecDeque::from(vec![
        (NODE_BTN_TAB_SYSTEM, "click", ""),
        (NODE_BTN_SYS_UPGRADE, "click", ""),
    ]);
    for _ in 0..12 {
        events.push_back((0, "idle", ""));
    }
    // Window remains interactive & resizable mid-download!
    events.push_back((0, "resize", "680x480"));
    for _ in 0..20 {
        events.push_back((0, "idle", ""));
    }
    events.push_back((0, "close", ""));

    let mut bus = MockStoreBus {
        events,
        installed: false,
        active_slot: "A",
        active_version: "4.1.0",
        esp_mounted: true,
        health_confirmed: true,
        shell_config: None,
        ota_conf: None,
        calls: Vec::new(),
        allow_egress_calls: Vec::new(),
        check_update_calls: Vec::new(),
        power_actions: Vec::new(),
        seen_statuses: Vec::new(),
        last_cmds: Vec::new(),
        last_nodes: Vec::new(),
        ota_async_enabled: true,
        ota_start_payload: Some(mk_status("downloading", true, false, 0, 11_744_051, 0)),
        ota_poll_queue: VecDeque::from(vec![
            // 4.2 / 11.2 MiB (37%)
            mk_status("downloading", true, false, 4_404_019, 11_744_051, 37),
            mk_status("verifying", true, false, 11_744_051, 11_744_051, 100),
            mk_status("installing", true, false, 11_744_051, 11_744_051, 100),
            mk_status("done", false, true, 11_744_051, 11_744_051, 100),
        ]),
        ota_last_payload: None,
        saw_cancel_btn: false,
    };

    execute(&mut bus, &cfg).unwrap();

    assert!(bus.calls.iter().any(|c| c == "pkg.ota_start"));
    assert!(!bus.calls.iter().any(|c| c == "pkg.sys_upgrade"));
    assert!(
        bus.calls.iter().filter(|c| *c == "pkg.ota_poll").count() >= 4,
        "expected >= 4 ota_poll calls, got {:?}",
        bus.calls
    );
    assert!(
        bus.saw_cancel_btn,
        "expected Cancel button during active OTA"
    );
    assert!(
        bus.seen_statuses
            .iter()
            .any(|s| s.contains("Downloading 4.2 / 11.2 MiB (37%)")),
        "missing incremental download status in {:?}",
        bus.seen_statuses
    );
    assert!(
        bus.seen_statuses.iter().any(|s| s.contains("Verifying...")),
        "missing verifying status in {:?}",
        bus.seen_statuses
    );
    assert!(
        bus.seen_statuses
            .iter()
            .any(|s| s.contains("Installing...")),
        "missing installing status in {:?}",
        bus.seen_statuses
    );
    assert!(
        bus.seen_statuses
            .iter()
            .any(|s| s.contains("OTA installed to Slot B") && s.contains("Reboot Now")),
        "missing completion status in {:?}",
        bus.seen_statuses
    );
    // Final scene after completion exposes `Reboot Now` (without hijacking focus) and hides `CancelOta`.
    let reboot_node = bus
        .last_nodes
        .iter()
        .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_BTN_REBOOT_NOW))
        .expect("expected Reboot Now button after OTA completion");
    assert_eq!(
        reboot_node.get("focused").and_then(Value::as_bool),
        Some(false)
    );
    assert!(
        !bus.last_nodes
            .iter()
            .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_BTN_CANCEL_OTA))
    );
}

#[test]
fn store_async_ota_cancel_button_invokes_ota_cancel() {
    let cfg = StoreConfig {
        repo_url: String::from("https://ota.rustic.local:8443/repo/index.sig"),
        repo_ip: String::from("10.0.2.2"),
        ..StoreConfig::default()
    };
    let mut bus = MockStoreBus {
        events: VecDeque::from(vec![
            (NODE_BTN_TAB_SYSTEM, "click", ""),
            (NODE_BTN_SYS_UPGRADE, "click", ""),
            (0, "idle", ""),
            (NODE_BTN_CANCEL_OTA, "click", ""),
            (0, "idle", ""),
            (0, "close", ""),
        ]),
        installed: false,
        active_slot: "A",
        active_version: "4.1.0",
        esp_mounted: true,
        health_confirmed: true,
        shell_config: None,
        ota_conf: None,
        calls: Vec::new(),
        allow_egress_calls: Vec::new(),
        check_update_calls: Vec::new(),
        power_actions: Vec::new(),
        seen_statuses: Vec::new(),
        last_cmds: Vec::new(),
        last_nodes: Vec::new(),
        ota_async_enabled: true,
        ota_start_payload: None,
        ota_poll_queue: VecDeque::new(),
        ota_last_payload: None,
        saw_cancel_btn: false,
    };

    execute(&mut bus, &cfg).unwrap();

    assert!(bus.saw_cancel_btn);
    assert!(bus.calls.iter().any(|c| c == "pkg.ota_start"));
    assert!(bus.calls.iter().any(|c| c == "pkg.ota_cancel"));
    assert!(
        bus.seen_statuses
            .iter()
            .any(|s| s.contains("OTA update cancelled")),
        "missing cancelled status in {:?}",
        bus.seen_statuses
    );
    assert!(
        !bus.last_nodes
            .iter()
            .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_BTN_CANCEL_OTA))
    );
}

#[test]
fn system_ab_scene_active_ota_progress_and_cancel_zero_overlap() {
    let cfg = StoreConfig::default();
    let mut state = StoreState::new(&cfg);
    state.tab = StoreTab::SystemAb;
    state.ota_job = OtaJobProgress {
        active: true,
        job_id: 2,
        state: String::from("downloading"),
        downloaded_bytes: 4_404_019,
        total_bytes: 11_744_051,
        percent: 37,
        pkg_name: String::from("sys-update"),
        target_version: String::from("4.2.0"),
        error: String::new(),
    };

    for (w, h) in [(680u64, 480u64), (600u64, 400u64)] {
        let (nodes, cmds) = build_scene(&state, w, h);
        let cw = w.saturating_sub(2).max(480);
        let ch = h.saturating_sub(36).max(360);
        assert!(cmds.len() < 160, "expected < 160 cmds, got {}", cmds.len());

        let mut rects = Vec::new();
        let mut has_cancel = false;
        for n in &nodes {
            let id = n.get("id").and_then(Value::as_u64).unwrap();
            if id == NODE_WINDOW {
                continue;
            }
            if id == NODE_BTN_CANCEL_OTA {
                assert_eq!(n.get("name").and_then(Value::as_str), Some("CancelOta"));
                has_cancel = true;
            }
            let x = n.get("x").and_then(Value::as_u64).unwrap();
            let y = n.get("y").and_then(Value::as_u64).unwrap();
            let nw = n.get("w").and_then(Value::as_u64).unwrap();
            let nh = n.get("h").and_then(Value::as_u64).unwrap();
            assert!(nw > 0 && nh > 0, "empty bounds for node {id}");
            assert!(
                x + nw <= cw && y + nh <= ch,
                "node {id} ({x},{y},{nw},{nh}) overflows canvas ({cw}x{ch})"
            );
            rects.push((id, x, y, nw, nh));
        }
        assert!(has_cancel, "expected CancelOta node at {w}x{h}");

        for i in 0..rects.len() {
            for j in (i + 1)..rects.len() {
                let (id_a, ax, ay, aw, ah) = rects[i];
                let (id_b, bx, by, bw, bh) = rects[j];
                let overlaps = ax < bx + bw && bx < ax + aw && ay < by + bh && by < ay + ah;
                assert!(
                    !overlaps,
                    "nodes {id_a} and {id_b} overlap at {w}x{h}: {:?} vs {:?}",
                    rects[i], rects[j]
                );
            }
        }

        let texts: Vec<&str> = cmds
            .iter()
            .filter_map(|c| c.get("text").and_then(Value::as_str))
            .collect();
        assert!(
            texts
                .iter()
                .any(|t| t.contains("Downloading 4.2 / 11.2 MiB (37%)")),
            "missing progress text at {w}x{h}: {:?}",
            texts
        );
    }
}

#[test]
fn store_resize_uses_client_dimensions_blur_clears_focus_and_scroll_pages_items() {
    struct StoreResizeScrollBus {
        events: VecDeque<(u64, &'static str, &'static str)>,
        scene_sizes: Vec<(u64, u64)>,
        last_nodes: Vec<Value>,
        last_cmds: Vec<Value>,
    }
    impl StoreBus for StoreResizeScrollBus {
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
                ("ui", "open") => ok(Value::Map(vec![(String::from("window_id"), Value::U64(5))])),
                ("ui", "set_scene") => {
                    if let Some(Value::List(nodes)) = req.arg("nodes") {
                        if let Some(win) = nodes.first() {
                            self.scene_sizes.push((
                                win.get("w").and_then(Value::as_u64).unwrap_or(0),
                                win.get("h").and_then(Value::as_u64).unwrap_or(0),
                            ));
                        }
                        self.last_nodes = nodes.clone();
                    }
                    if let Some(Value::List(cmds)) = req.arg("cmds") {
                        self.last_cmds = cmds.clone();
                    }
                    ok(Value::Null)
                }
                ("pkg", "list") => {
                    let mut list = Vec::new();
                    for i in 0..8u64 {
                        list.push(Value::Map(vec![
                            (String::from("name"), Value::Str(alloc::format!("pkg{i}"))),
                            (String::from("version"), Value::Str(String::from("1.0.0"))),
                            (String::from("installed"), Value::Bool(true)),
                            (String::from("size"), Value::U64(2048)),
                        ]));
                    }
                    ok(Value::Map(vec![(
                        String::from("packages"),
                        Value::List(list),
                    )]))
                }
                ("ui", "poll_event") => {
                    if let Some((nid, act, arg)) = self.events.pop_front() {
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
                _ => ok(Value::Map(Vec::new())),
            }
        }
        fn sleep_briefly(&mut self) {}
    }

    let mut bus = StoreResizeScrollBus {
        events: VecDeque::from(vec![
            (NODE_INPUT_REPO_URL, "focus", ""),
            (0, "resize", "720x500"),
            (0, "scroll", "-1"),
            (0, "scroll", "-1"),
            (0, "window_blur", ""),
        ]),
        scene_sizes: Vec::new(),
        last_nodes: Vec::new(),
        last_cmds: Vec::new(),
    };
    let cfg = StoreConfig {
        w: 680,
        h: 480,
        max_idle_polls: 1,
        ..StoreConfig::default()
    };
    execute(&mut bus, &cfg).unwrap();
    // Initial open subtracts v5 chrome (2, 36) ONCE: (680-2, 480-36) = (678, 444).
    assert_eq!(bus.scene_sizes[0], (678, 444));
    // Compositor resize delivers client dimensions directly -> MUST NOT subtract (2, 36) again!
    assert_eq!(bus.scene_sizes[1], (720, 500));
    // Scrolled down twice across 8 packages: pkg7 is now visible and clickable!
    assert!(
        bus.last_nodes
            .iter()
            .any(|n| n.get("name").and_then(Value::as_str) == Some("PkgAction_pkg7")),
        "scrolling package list must reveal pkg7"
    );
    // After window_blur, zero nodes declare focused: true.
    assert!(
        bus.last_nodes
            .iter()
            .all(|n| n.get("focused").and_then(Value::as_bool) != Some(true)),
        "window_blur must clear focus on all Store nodes"
    );
}

#[test]
fn store_v6_theme_packs_text_v6_clip_and_self_caret_inputs() {
    use rustic_sdk::ui_kit::{AccentKind, ThemePack};

    let cfg = StoreConfig::default();
    let mut state = StoreState::new(&cfg);
    for i in 0..8 {
        state.items.push(StoreItem {
            name: format!("pkg-{i}"),
            version: String::from("1.2.3"),
            kind: if i % 2 == 0 {
                PkgKind::Installed
            } else {
                PkgKind::RepoAvailable
            },
            source: format!("/repo/pkg-{i}.rpkg"),
            size_bytes: 4096 * (i as u64 + 1),
            launch_exec: None,
        });
    }

    for pack in ThemePack::ALL {
        state.theme = ShellThemeSnapshot {
            dark: pack.is_dark(),
            theme_pack: pack,
            accent: AccentKind::Azure,
            ..ShellThemeSnapshot::default()
        };
        let (nodes, cmds) = build_scene(&state, 680, 480);
        let expected_pal = state.theme.palette();
        assert_eq!(
            cmds[0].get("color").and_then(Value::as_u64),
            Some(u64::from(expected_pal.bg_window)),
            "Store bg_window must match ThemePack::{pack:?}"
        );
        assert!(
            cmds.iter()
                .any(|c| c.get("kind").and_then(Value::as_str) == Some("text_v6")),
            "Store must emit text_v6 commands"
        );
        assert!(
            cmds.iter()
                .any(|c| c.get("kind").and_then(Value::as_str) == Some("push_clip"))
                && cmds
                    .iter()
                    .any(|c| c.get("kind").and_then(Value::as_str) == Some("pop_clip")),
            "Store package list must clip scrollable pane"
        );
        let repo_in = nodes
            .iter()
            .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_INPUT_REPO_URL))
            .expect("repo url input node");
        let acts = repo_in.get("actions").and_then(Value::as_list).unwrap();
        assert!(
            acts.iter().any(|a| a.as_str() == Some("self_caret")),
            "TextFieldState input must declare self_caret"
        );
        assert!(
            cmds.len() < 160,
            "Store cmd count exceeded 160: {}",
            cmds.len()
        );
    }
}
