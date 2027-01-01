// SPDX-License-Identifier: Apache-2.0
//! Phase 3A-1 Desktop v6 unit tests for Settings (`apps/settings/`):
//! - Wi-Fi auto-scan on empty AP list, RSSI `WIFI_1..4` icons, `SwitchRow` (zero `[x]`),
//!   `TextFieldState` editing/selection/clipboard, and Wi-Fi Forget profile pruning
//! - General OLED Brightness slider, UI Zoom, Power Profile, Battery/Temp readout, Suspend,
//!   Volume slider/Mute, and live Microphone Capture VU meter
//! - Appearance 5 Theme Pack cards (`Obsidian`, `Alabaster`, `Tokyo Night`, `Catppuccin`, `Nord`)
//! - System Updates / Atomic A/B OTA tab (`pkg.*` + `sys.power` reboot)
//! - `ScrollState` scrolling and clean zero-overlap `< 160` cmd rendering across all 9 tabs.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::{
    rbus::{CallRequest, CallResponse, RBusError, Value},
    ui_kit::{ThemePack, icon},
};

use super::*;

struct V6SettingsBus {
    events: Vec<(u64, &'static str, &'static str)>,
    call_log: Vec<(String, String)>,
    clipboard: String,
    brightness_pct: u64,
    ui_scale_pct: u64,
    power_mode: String,
    suspended: bool,
    last_suspend_dry_run: Option<bool>,
    open_flags: u64,
    volume: u64,
    muted: bool,
    mic_active: bool,
    mic_reads: u64,
    theme_packs_set: Vec<String>,
    accents_set: Vec<String>,
    wifi_scan_calls: u64,
    wifi_disconnected: bool,
    wifi_cfg: String,
    ota_host_checked: String,
    ota_started: bool,
    ota_polls: u64,
    ota_cancelled: bool,
    health_confirmed: bool,
    rolled_back: bool,
    rebooted: bool,
    closed: bool,
}

impl Default for V6SettingsBus {
    fn default() -> Self {
        Self {
            events: Vec::new(),
            call_log: Vec::new(),
            clipboard: String::from("ClipPass2026"),
            brightness_pct: 80,
            ui_scale_pct: 100,
            power_mode: String::from("balanced"),
            suspended: false,
            last_suspend_dry_run: None,
            open_flags: 0,
            volume: 70,
            muted: false,
            mic_active: false,
            mic_reads: 0,
            theme_packs_set: Vec::new(),
            accents_set: Vec::new(),
            wifi_scan_calls: 0,
            wifi_disconnected: false,
            wifi_cfg: String::from(
                "ssid=HomeFiber-5G\nsecurity=WPA3-SAE\nchannel=36\nauto_connect=true\nprofile=HomeFiber-5G|WPA3-SAE|36\nprofile=OfficeNet|WPA2-PSK|11\n",
            ),
            ota_host_checked: String::new(),
            ota_started: false,
            ota_polls: 0,
            ota_cancelled: false,
            health_confirmed: false,
            rolled_back: false,
            rebooted: false,
            closed: false,
        }
    }
}

impl SettingsBus for V6SettingsBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        self.call_log
            .push((req.service.clone(), req.action.clone()));
        let ok = |payload: Value| {
            Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload,
                audit_seq: 1,
            })
        };
        match (req.service.as_str(), req.action.as_str()) {
            ("ui", "open") => {
                self.open_flags = req.arg("flags").and_then(Value::as_u64).unwrap_or(0);
                ok(Value::Map(vec![(String::from("window_id"), Value::U64(9))]))
            }
            ("ui", "close") => {
                self.closed = true;
                ok(Value::Null)
            }
            ("ui", "poll_event") => {
                if let Some((nid, act, arg)) = self.events.first().copied() {
                    self.events.remove(0);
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
            ("ui", "clipboard_get") => ok(Value::Map(vec![(
                String::from("text"),
                Value::Str(self.clipboard.clone()),
            )])),
            ("ui", "clipboard_set") => {
                if let Some(t) = req.arg("text").and_then(Value::as_str) {
                    self.clipboard = String::from(t);
                }
                ok(Value::Null)
            }
            ("ui", "set_scale") => {
                if let Some(s) = req.arg("scale_pct").and_then(Value::as_u64) {
                    self.ui_scale_pct = s;
                }
                ok(Value::Map(vec![(
                    String::from("scale_pct"),
                    Value::U64(self.ui_scale_pct),
                )]))
            }
            ("ui", "a11y_status") => ok(Value::Map(vec![(
                String::from("scale_pct"),
                Value::U64(self.ui_scale_pct),
            )])),
            ("ui", "set_shell_config") => {
                if let Some(tp) = req.arg("theme_pack").and_then(Value::as_str) {
                    self.theme_packs_set.push(String::from(tp));
                }
                if let Some(ac) = req.arg("accent").and_then(Value::as_str) {
                    self.accents_set.push(String::from(ac));
                }
                ok(Value::Map(vec![(
                    String::from("theme_pack"),
                    Value::Str(
                        self.theme_packs_set
                            .last()
                            .cloned()
                            .unwrap_or_else(|| String::from("obsidian")),
                    ),
                )]))
            }
            ("sys", "power_info") => ok(Value::Map(vec![
                (String::from("ac_online"), Value::Bool(true)),
                (String::from("battery_present"), Value::Bool(true)),
                (String::from("battery_pct"), Value::U64(87)),
                (String::from("charging"), Value::Bool(true)),
                (String::from("has_backlight"), Value::Bool(true)),
                (
                    String::from("backlight_pct"),
                    Value::U64(self.brightness_pct),
                ),
                (String::from("temp_deci_c"), Value::U64(465)),
                (String::from("has_s3"), Value::Bool(true)),
                (
                    String::from("power_mode"),
                    Value::Str(self.power_mode.clone()),
                ),
            ])),
            ("sys", "backlight") => {
                if let Some(lv) = req.arg("level").and_then(Value::as_u64) {
                    self.brightness_pct = lv;
                }
                ok(Value::Map(vec![(
                    String::from("backlight_pct"),
                    Value::U64(self.brightness_pct),
                )]))
            }
            ("sys", "power_mode") => {
                if let Some(m) = req.arg("mode").and_then(Value::as_str) {
                    self.power_mode = String::from(m);
                }
                ok(Value::Map(vec![(
                    String::from("mode"),
                    Value::Str(self.power_mode.clone()),
                )]))
            }
            ("sys", "power_sleep") => {
                self.suspended = true;
                self.last_suspend_dry_run = req.arg("dry_run").and_then(Value::as_bool);
                ok(Value::Map(vec![
                    (String::from("has_s3"), Value::Bool(true)),
                    (String::from("status"), Value::Str(String::from("ready"))),
                ]))
            }
            ("sys", "power") => {
                if req.arg("action").and_then(Value::as_str) == Some("reboot") {
                    self.rebooted = true;
                }
                ok(Value::Null)
            }
            ("audio", "info") => ok(Value::Map(vec![
                (String::from("volume"), Value::U64(self.volume)),
                (String::from("tones"), Value::U64(0)),
            ])),
            ("audio", "volume") => {
                if let Some(lv) = req.arg("level").and_then(Value::as_u64) {
                    self.volume = lv;
                }
                ok(Value::Map(vec![(
                    String::from("volume"),
                    Value::U64(self.volume),
                )]))
            }
            ("audio", "mute") => {
                self.muted = req.arg("muted").and_then(Value::as_bool).unwrap_or(true);
                ok(Value::Map(vec![(
                    String::from("muted"),
                    Value::Bool(self.muted),
                )]))
            }
            ("audio", "capture_info") => ok(Value::Map(vec![
                (String::from("hw_present"), Value::Bool(true)),
                (String::from("active"), Value::Bool(self.mic_active)),
                (String::from("frames"), Value::U64(self.mic_reads * 256)),
            ])),
            ("audio", "capture_start") => {
                self.mic_active = true;
                ok(Value::Map(vec![(
                    String::from("active"),
                    Value::Bool(true),
                )]))
            }
            ("audio", "capture_read") => {
                self.mic_reads += 1;
                ok(Value::Map(vec![
                    (String::from("peak_sample"), Value::U64(19_660)),
                    (String::from("rms_level"), Value::U64(11_468)),
                    (
                        String::from("total_frames"),
                        Value::U64(self.mic_reads * 256),
                    ),
                ]))
            }
            ("audio", "capture_stop") => {
                self.mic_active = false;
                ok(Value::Map(vec![(
                    String::from("active"),
                    Value::Bool(false),
                )]))
            }
            ("net", "wifi_status") => ok(Value::Map(vec![
                (String::from("dd_agent_ready"), Value::Bool(true)),
                (String::from("connected"), Value::Bool(false)),
                (String::from("networks"), Value::List(Vec::new())),
            ])),
            ("net", "wifi_scan_start") => {
                self.wifi_scan_calls += 1;
                ok(Value::Map(vec![
                    (String::from("done"), Value::Bool(true)),
                    (
                        String::from("networks"),
                        Value::List(vec![Value::Map(vec![
                            (String::from("ssid"), Value::Str(String::from("Studio-5G"))),
                            (
                                String::from("bssid"),
                                Value::Str(String::from("02:00:00:00:00:01")),
                            ),
                            (String::from("channel"), Value::U64(36)),
                            (String::from("rssi_dbm"), Value::Str(String::from("-49"))),
                            (
                                String::from("security"),
                                Value::Str(String::from("WPA3-SAE")),
                            ),
                        ])]),
                    ),
                ]))
            }
            ("net", "wifi_disconnect") => {
                self.wifi_disconnected = true;
                ok(Value::Map(vec![(
                    String::from("connected"),
                    Value::Bool(false),
                )]))
            }
            ("vfs", "read") if req.resource.ends_with("wifi.cfg") => ok(Value::Map(vec![(
                String::from("content"),
                Value::Str(self.wifi_cfg.clone()),
            )])),
            ("vfs", "write") if req.resource.ends_with("wifi.cfg") => {
                if let Some(c) = req.arg("content").and_then(Value::as_str) {
                    self.wifi_cfg = String::from(c);
                }
                ok(Value::Null)
            }
            ("pkg", "slots") => ok(Value::Map(vec![
                (
                    String::from("os_version"),
                    Value::Str(String::from("0.6.0")),
                ),
                (String::from("active_slot"), Value::Str(String::from("A"))),
                (String::from("pending_slot"), Value::Str(String::from("-"))),
                (
                    String::from("boot_active_slot"),
                    Value::Str(String::from("A")),
                ),
                (
                    String::from("boot_pending_slot"),
                    Value::Str(String::from("-")),
                ),
                (
                    String::from("health_confirmed"),
                    Value::Bool(self.health_confirmed),
                ),
                (
                    String::from("rollback_snapshot"),
                    Value::Str(String::from("pre-ota-0.5.9")),
                ),
                (String::from("esp_mounted"), Value::Bool(true)),
            ])),
            ("pkg", "check_update") => {
                self.ota_host_checked =
                    req.arg("host").and_then(Value::as_str).unwrap_or("").into();
                ok(Value::Map(vec![
                    (String::from("update_available"), Value::Bool(true)),
                    (
                        String::from("current_version"),
                        Value::Str(String::from("0.6.0")),
                    ),
                    (
                        String::from("available_version"),
                        Value::Str(String::from("0.6.1")),
                    ),
                    (String::from("size_bytes"), Value::U64(4_194_304)),
                ]))
            }
            ("pkg", "ota_start") => {
                self.ota_started = true;
                ok(Value::Map(vec![
                    (
                        String::from("state"),
                        Value::Str(String::from("downloading")),
                    ),
                    (String::from("running"), Value::Bool(true)),
                    (String::from("percent"), Value::U64(35)),
                    (String::from("downloaded_bytes"), Value::U64(1_400_000)),
                    (String::from("total_bytes"), Value::U64(4_194_304)),
                ]))
            }
            ("pkg", "ota_poll") => {
                if self.ota_started && !self.ota_cancelled {
                    self.ota_polls += 1;
                    ok(Value::Map(vec![
                        (String::from("state"), Value::Str(String::from("done"))),
                        (String::from("running"), Value::Bool(false)),
                        (String::from("percent"), Value::U64(100)),
                        (String::from("downloaded_bytes"), Value::U64(4_194_304)),
                        (String::from("total_bytes"), Value::U64(4_194_304)),
                        (String::from("pending_slot"), Value::Str(String::from("B"))),
                        (String::from("reboot_required"), Value::Bool(true)),
                    ]))
                } else {
                    ok(Value::Map(vec![
                        (String::from("state"), Value::Str(String::from("idle"))),
                        (String::from("running"), Value::Bool(false)),
                    ]))
                }
            }
            ("pkg", "ota_cancel") => {
                self.ota_cancelled = true;
                ok(Value::Map(vec![
                    (String::from("state"), Value::Str(String::from("cancelled"))),
                    (String::from("running"), Value::Bool(false)),
                ]))
            }
            ("pkg", "health_confirm") => {
                self.health_confirmed = true;
                ok(Value::Map(vec![
                    (String::from("active_slot"), Value::Str(String::from("A"))),
                    (String::from("health_confirmed"), Value::Bool(true)),
                ]))
            }
            ("pkg", "slot_rollback") => {
                self.rolled_back = true;
                ok(Value::Map(vec![
                    (String::from("active_slot"), Value::Str(String::from("B"))),
                    (String::from("pending_slot"), Value::Str(String::from("B"))),
                ]))
            }
            _ => ok(Value::Null),
        }
    }

    fn sleep_briefly(&mut self) {}
}

#[test]
fn wifi_v6_auto_scans_uses_rssi_icons_switch_pill_text_field_and_forget() {
    // 1. Entering Wi-Fi tab with empty APs automatically triggers net.wifi_scan_start.
    let mut bus = V6SettingsBus {
        events: vec![(NODE_BTN_CLOSE, "click", "")],
        ..V6SettingsBus::default()
    };
    execute(&mut bus, &SettingsConfig::parse("tab=wifi")).unwrap();
    assert_eq!(
        bus.wifi_scan_calls, 1,
        "entering Wi-Fi tab with empty APs must auto-scan"
    );

    // 2. RSSI icons (WIFI_1..4), SwitchRow (zero [x]), Eye/EyeOff, and WPA3 · Saved subtitle.
    let mut state = SettingsState {
        active_tab: SettingsTab::Wifi,
        wifi_aps: vec![
            WifiApRow {
                ssid: String::from("StrongNet"),
                bssid: String::from("02:00:00:00:00:01"),
                channel: 36,
                rssi_dbm: String::from("-48"),
                security: String::from("WPA3-SAE"),
            },
            WifiApRow {
                ssid: String::from("GoodNet"),
                bssid: String::from("02:00:00:00:00:02"),
                channel: 44,
                rssi_dbm: String::from("-62"),
                security: String::from("WPA2"),
            },
            WifiApRow {
                ssid: String::from("MidNet"),
                bssid: String::from("02:00:00:00:00:03"),
                channel: 6,
                rssi_dbm: String::from("-73"),
                security: String::from("WPA2"),
            },
            WifiApRow {
                ssid: String::from("WeakNet"),
                bssid: String::from("02:00:00:00:00:04"),
                channel: 11,
                rssi_dbm: String::from("-84"),
                security: String::from("Open"),
            },
        ],
        ..SettingsState::default()
    };
    state.wifi_flow.saved_ssids.push(String::from("StrongNet"));
    let (_, cmds) = build_scene(&state, 800, 588);
    let icon_ids: Vec<u64> = cmds
        .iter()
        .filter(|c| c.get("kind").and_then(Value::as_str) == Some("icon"))
        .filter_map(|c| c.get("icon_id").and_then(Value::as_u64))
        .collect();
    assert!(icon_ids.contains(&u64::from(icon::WIFI_4)));
    assert!(icon_ids.contains(&u64::from(icon::WIFI_3)));
    assert!(icon_ids.contains(&u64::from(icon::WIFI_2)));
    assert!(icon_ids.contains(&u64::from(icon::WIFI_1)));
    assert!(icon_ids.contains(&u64::from(icon::EYE)));
    assert!(
        cmds.iter()
            .any(|c| c.get("kind").and_then(Value::as_str) == Some("circle")),
        "Save network SwitchRow must render a real circle knob"
    );
    let all_texts: Vec<&str> = cmds
        .iter()
        .filter_map(|c| c.get("text").and_then(Value::as_str))
        .collect();
    assert!(
        !all_texts
            .iter()
            .any(|t| t.contains("[x]") || t.contains("[ ]")),
        "v6 Settings must contain ZERO [x]/[ ] ASCII checkboxes"
    );
    assert!(all_texts.iter().any(|t| t.contains("WPA3-SAE · Saved")));

    // 3. TextFieldState editing (type, select all, paste) + Forget removes profile & disconnects.
    let mut forget_bus = V6SettingsBus::default();
    state.wifi_connected = true;
    state.wifi_ssid = String::from("HomeFiber-5G");
    state.wifi_ssid_input = String::from("HomeFiber-5G");
    state
        .wifi_flow
        .saved_ssids
        .push(String::from("HomeFiber-5G"));
    let _ = dispatch_text_field_action(
        &mut forget_bus,
        &mut state,
        NODE_WIFI_PASS_INPUT,
        "paste",
        "",
    );
    assert_eq!(state.wifi_pass_input, "ClipPass2026");

    wifi_forget(&mut forget_bus, &mut state);
    assert!(forget_bus.wifi_disconnected);
    assert!(state.wifi_pass_input.is_empty());
    assert!(!state.wifi_flow.is_saved_ssid("HomeFiber-5G"));
    assert!(!forget_bus.wifi_cfg.contains("HomeFiber-5G"));
    assert!(forget_bus.wifi_cfg.contains("OfficeNet"));
}

#[test]
fn general_v6_brightness_zoom_power_suspend_audio_mute_mic_vu_and_scroll() {
    let mut bus = V6SettingsBus {
        events: vec![
            (NODE_SLIDER_BRIGHTNESS, "set_value", "55"),
            (NODE_BTN_ZOOM_125, "click", ""),
            (NODE_BTN_POWER_PERF, "click", ""),
            (NODE_BTN_SUSPEND, "click", ""),
            (NODE_SLIDER_VOLUME, "set_value", "45"),
            (NODE_BTN_VOL_MUTE, "click", ""),
            (NODE_BTN_MIC_TEST, "click", ""),
            (NODE_BTN_CLOSE, "click", ""),
        ],
        ..V6SettingsBus::default()
    };
    execute(&mut bus, &SettingsConfig::default()).unwrap();
    assert_eq!(bus.brightness_pct, 55);
    assert_eq!(bus.ui_scale_pct, 125);
    assert_eq!(bus.power_mode, "performance");
    assert!(bus.suspended);
    assert_eq!(
        bus.last_suspend_dry_run,
        Some(false),
        "Settings Suspend must pass dry_run=false for real ACPI S3 sleep"
    );
    assert_ne!(
        bus.open_flags & rustic_sdk::ui_kit::WIN_FLAG_UNIFIED_HEADER,
        0,
        "Settings must opt into CSD WIN_FLAG_UNIFIED_HEADER"
    );
    assert!(bus.muted);
    assert!(bus.mic_active);
    assert!(bus.mic_reads >= 1);
    assert!(bus.closed);

    // Scrolling General tab smoothly advances ScrollState and brings Vault/Security rows into view.
    let mut state = SettingsState {
        active_tab: SettingsTab::General,
        ..SettingsState::default()
    };
    actions::handle_scroll_event(&mut state, "-10", 798, 552);
    let gen_idx = wifi_flow::tab_index(SettingsTab::General);
    assert!(state.scroll[gen_idx].offset_y > 0);
    let (nodes, cmds) = build_scene_client(&state, 798, 552);
    assert!(cmds.len() < 160);
    assert!(
        nodes
            .iter()
            .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_VAULT_INPUT)),
        "scrolling General down must reveal Security & Vault TextField"
    );
}

#[test]
fn appearance_v6_theme_packs_and_updates_ota_end_to_end() {
    let mut bus = V6SettingsBus {
        events: vec![
            (NODE_TAB_APPEARANCE, "click", ""),
            (NODE_BTN_PACK_TOKYO, "click", ""),
            (NODE_BTN_PACK_CATPPUCCIN, "click", ""),
            (NODE_BTN_PACK_NORD, "click", ""),
            (NODE_BTN_PACK_ALABASTER, "click", ""),
            (NODE_BTN_PACK_OBSIDIAN, "click", ""),
            (NODE_TAB_UPDATES, "click", ""),
            (NODE_OTA_HOST_INPUT, "set_value", "ota.rusticos.local"),
            (NODE_BTN_OTA_CHECK, "click", ""),
            (NODE_BTN_OTA_START, "click", ""),
            (NODE_BTN_OTA_HEALTH_CONFIRM, "click", ""),
            (NODE_BTN_OTA_ROLLBACK, "click", ""),
            (NODE_BTN_OTA_REBOOT, "click", ""),
            (NODE_BTN_OTA_CANCEL, "click", ""),
            (NODE_BTN_CLOSE, "click", ""),
        ],
        ..V6SettingsBus::default()
    };
    execute(&mut bus, &SettingsConfig::default()).unwrap();
    assert_eq!(
        bus.theme_packs_set,
        vec![
            String::from("tokyo-night"),
            String::from("catppuccin"),
            String::from("nord"),
            String::from("alabaster"),
            String::from("obsidian"),
        ]
    );
    assert_eq!(bus.ota_host_checked, "ota.rusticos.local");
    assert!(bus.ota_started);
    assert!(bus.health_confirmed);
    assert!(bus.rolled_back);
    assert!(bus.rebooted);
    assert!(bus.ota_cancelled);
    assert!(bus.closed);

    // Verify all 9 tabs (including Updates) across all 5 ThemePacks stay < 160 cmds with zero overlaps.
    let tabs = [
        SettingsTab::Appearance,
        SettingsTab::General,
        SettingsTab::Users,
        SettingsTab::Network,
        SettingsTab::Wifi,
        SettingsTab::Bluetooth,
        SettingsTab::Hardware,
        SettingsTab::Compat,
        SettingsTab::Updates,
    ];
    for pack in ThemePack::ALL {
        let mut st = SettingsState::default();
        st.shell_theme.theme_pack = pack;
        st.shell_theme.dark = pack.is_dark();
        st.theme = String::from(if pack.is_dark() { "dark" } else { "light" });
        for tab in tabs {
            st.active_tab = tab;
            for (w, h) in [(560, 548), (600, 548), (800, 588), (1280, 800)] {
                let (nodes, cmds) = build_scene(&st, w, h);
                assert!(
                    cmds.len() < 160,
                    "tab {tab:?} ({pack:?}, {w}x{h}) emitted {} >= 160 cmds",
                    cmds.len()
                );
                let win = &nodes[0];
                let win_w = win.get("w").and_then(Value::as_u64).unwrap();
                let win_h = win.get("h").and_then(Value::as_u64).unwrap();
                let rects: Vec<(u64, u64, u64, u64, u64)> = nodes
                    .iter()
                    .skip(1)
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
                for &(id, rx, ry, rw, rh) in &rects {
                    assert!(
                        rx + rw <= win_w && ry + rh <= win_h,
                        "tab {tab:?} ({pack:?}, {w}x{h}) node {id} overflows ({win_w}x{win_h})"
                    );
                }
                for i in 0..rects.len() {
                    for j in (i + 1)..rects.len() {
                        let (ia, ax, ay, aw, ah) = rects[i];
                        let (ib, bx, by, bw, bh) = rects[j];
                        assert!(
                            !(ax < bx + bw && bx < ax + aw && ay < by + bh && by < ay + ah),
                            "tab {tab:?} ({pack:?}, {w}x{h}) nodes {ia} and {ib} overlap"
                        );
                    }
                }
                for c in &cmds {
                    if let Some(txt) = c.get("text").and_then(Value::as_str) {
                        assert!(
                            !txt.contains("[x]") && !txt.contains("[ ]"),
                            "tab {tab:?} rendered forbidden ASCII checkbox text: '{txt}'"
                        );
                    }
                }
            }
        }
    }
    let _ = format!(
        "verified {} tabs x {} packs",
        tabs.len(),
        ThemePack::ALL.len()
    );
}

#[test]
fn settings_v6_partial_clipping_rollback_icon_hidpi_resolution_and_hw_compat_scroll() {
    // 1. scrolled_item_y emits partially-clipped bottom cards instead of dropping them entirely.
    let vp = rustic_sdk::ui_kit::UiRect::new(216, 46, 580, 440);
    assert_eq!(scene_v6::scrolled_item_y(398, 108, 0, vp), Some(444));
    // Partially scrolled past top within header band also stays emitted inside push_clip.
    assert_eq!(scene_v6::scrolled_item_y(2, 150, 20, vp), Some(28));
    // Completely off-screen below or above viewport returns None.
    assert_eq!(scene_v6::scrolled_item_y(450, 100, 0, vp), None);
    assert_eq!(scene_v6::scrolled_item_y(0, 40, 50, vp), None);

    // 2. Updates Rollback Slot uses refresh/undo arrow (NEVER camera icon::SNAPSHOT).
    let upd_state = SettingsState {
        active_tab: SettingsTab::Updates,
        ..SettingsState::default()
    };
    let (_, upd_cmds) = build_scene_client(&upd_state, 800, 580);
    let upd_icons: Vec<u64> = upd_cmds
        .iter()
        .filter(|c| c.get("kind").and_then(Value::as_str) == Some("icon"))
        .filter_map(|c| c.get("icon_id").and_then(Value::as_u64))
        .collect();
    assert!(
        !upd_icons.contains(&u64::from(icon::SNAPSHOT)),
        "Rollback Slot must not use camera icon::SNAPSHOT"
    );
    assert!(upd_icons.contains(&u64::from(icon::REFRESH)));

    // 3. General tab UI Zoom title is clean & 2560x1600 resolution highlights native option.
    let gen_state = SettingsState {
        active_tab: SettingsTab::General,
        display_width: 2560,
        display_height: 1600,
        ..SettingsState::default()
    };
    let (gen_nodes, gen_cmds) = build_scene_client(&gen_state, 860, 620);
    assert!(
        gen_cmds
            .iter()
            .any(|c| { c.get("text").and_then(Value::as_str) == Some("UI Zoom") })
    );
    assert!(gen_nodes.iter().any(|n| {
        n.get("id").and_then(Value::as_u64) == Some(NODE_BTN_DISP_2560)
            && n.get("value").and_then(Value::as_str) == Some("selected")
    }));
    assert!(gen_nodes.iter().any(|n| {
        n.get("id").and_then(Value::as_u64) == Some(NODE_BTN_DISP_1280)
            && n.get("value").and_then(Value::as_str) == Some("")
    }));

    // 4. Hardware & Compat tabs use ScrollState on compact viewports (no header jump).
    for tab in [SettingsTab::Hardware, SettingsTab::Compat] {
        let mut st = SettingsState {
            active_tab: tab,
            ..SettingsState::default()
        };
        let idx = wifi_flow::tab_index(tab);
        actions::handle_scroll_event(&mut st, "-3", 720, 460);
        assert!(
            st.scroll[idx].offset_y > 0,
            "{tab:?} must scroll via ScrollState on compact viewports"
        );
        let (nodes, cmds) = build_scene_client(&st, 720, 460);
        assert!(cmds.len() < 160);
        assert!(!nodes.is_empty());
    }

    // 5. Switching to TokyoNight auto-pairs cohesive Amethyst accent when not manually overridden.
    let mut bus = V6SettingsBus {
        events: vec![
            (NODE_TAB_APPEARANCE, "click", ""),
            (NODE_BTN_PACK_TOKYO, "click", ""),
            (NODE_BTN_CLOSE, "click", ""),
        ],
        ..V6SettingsBus::default()
    };
    execute(&mut bus, &SettingsConfig::default()).unwrap();
    assert!(
        bus.accents_set.iter().any(|a| a == "amethyst"),
        "TokyoNight pack switch should sync Amethyst accent: {:?}",
        bus.accents_set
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
            4 => {
                let (Some(_), Some(_), Some(_), Some(_), Some(len)) = (
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                    r_u32(&mut pos),
                ) else {
                    break;
                };
                if bin.get(pos..pos + len as usize).is_none() {
                    break;
                }
                pos += len as usize;
                Value::Map(vec![kvs("kind", "image")])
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
                if bin.get(pos..pos + 27).is_none() {
                    break;
                }
                pos += 27;
                Value::Map(vec![kvs("kind", "gradient")])
            }
            10 => {
                if bin.get(pos..pos + 19).is_none() {
                    break;
                }
                pos += 19;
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
                let skip = if tag == 15 { 14 } else { 15 };
                if bin.get(pos..pos + skip).is_none() {
                    break;
                }
                pos += skip;
                Value::Map(vec![kvs(
                    "kind",
                    if tag == 15 { "circle" } else { "circle_stroke" },
                )])
            }
            18 => {
                if bin.get(pos..pos + 21).is_none() {
                    break;
                }
                pos += 21;
                Value::Map(vec![kvs("kind", "line")])
            }
            19 => {
                let (
                    Some(x),
                    Some(y),
                    Some(max_w),
                    Some(px),
                    Some(_w),
                    Some(_f),
                    Some(_al),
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
                    kvu("max_w", u64::from(max_w)),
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
fn settings_sends_scene_bin_and_syncs_on_shell_config_changed() {
    struct SyncBus {
        events: Vec<(u64, &'static str, &'static str)>,
        shell_config_reads: u32,
        saw_scene_bin: bool,
    }
    impl SettingsBus for SyncBus {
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
                ("ui", "open") => ok(Value::Map(vec![(String::from("window_id"), Value::U64(3))])),
                ("ui", "shell_config") => {
                    self.shell_config_reads += 1;
                    let pack = if self.shell_config_reads >= 2 {
                        "alabaster"
                    } else {
                        "obsidian"
                    };
                    ok(Value::Map(vec![
                        (String::from("theme_pack"), Value::Str(String::from(pack))),
                        (
                            String::from("theme"),
                            Value::Str(String::from(if pack == "alabaster" {
                                "light"
                            } else {
                                "dark"
                            })),
                        ),
                    ]))
                }
                ("ui", "set_scene") => {
                    if let Some(Value::Bytes(bin)) = req.arg("scene_bin")
                        && !decode_scene_bin(bin).is_empty()
                    {
                        self.saw_scene_bin = true;
                    }
                    ok(Value::Null)
                }
                ("ui", "poll_event") => {
                    if let Some((nid, act, arg)) = self.events.first().copied() {
                        self.events.remove(0);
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
        fn sleep_briefly(&mut self) {}
    }

    let mut bus = SyncBus {
        events: vec![
            (0, "shell_config_changed", ""),
            (NODE_BTN_CLOSE, "click", ""),
        ],
        shell_config_reads: 0,
        saw_scene_bin: false,
    };
    execute(&mut bus, &SettingsConfig::default()).unwrap();
    assert!(bus.saw_scene_bin, "settings must send binary scene_bin");
    assert!(
        bus.shell_config_reads >= 2,
        "shell_config_changed must trigger immediate refresh_shell_config"
    );
}
