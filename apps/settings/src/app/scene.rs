// SPDX-License-Identifier: Apache-2.0
//! RusticOS Desktop v6 Settings scene coordinator and shared shell compatibility bridge.

use alloc::{string::String, vec::Vec};
use rustic_sdk::{
    rbus::Value,
    ui_kit::{ButtonStyle, SceneBuilder, ThemePalette},
};

use super::scene_appearance::build_appearance_scene;
use super::scene_bt::build_bluetooth_scene;
use super::scene_compat::build_compat_scene;
use super::scene_general_v6::build_general_scene_v6;
use super::scene_hardware::build_hardware_scene;
use super::scene_tabs::{build_network_scene, build_users_scene};
use super::scene_updates::build_updates_scene;
use super::scene_v6::{SettingsV6Layout, begin_v6_shell, finish_v6_shell};
use super::scene_wifi::build_wifi_scene;
use super::*;

pub const NODE_BTN_BROWSER_AUTO: u64 = 140;
pub const NODE_BTN_BROWSER_FIREFOX: u64 = 141;
pub const NODE_BTN_BROWSER_LITE: u64 = 142;

pub const SETTINGS_CHROME_W: u64 = 2;
pub const SETTINGS_CHROME_H: u64 = 36;

pub(super) struct SettingsLayout {
    pub(super) cw: u64,
    pub(super) ch: u64,
    #[allow(dead_code)]
    pub(super) sidebar_w: u64,
    pub(super) main_x: u64,
    pub(super) main_w: u64,
    #[allow(dead_code)]
    pub(super) footer_y: u64,
}

pub(super) fn active_palette(state: &SettingsState) -> ThemePalette {
    let mut snap = state.shell_theme.clone();
    let dark = !state.theme.eq_ignore_ascii_case("light");
    if snap.dark != dark {
        snap.dark = dark;
        snap.theme_pack = if dark {
            rustic_sdk::ui_kit::ThemePack::Obsidian
        } else {
            rustic_sdk::ui_kit::ThemePack::Alabaster
        };
    }
    snap.palette()
}

pub(super) fn choice_style(active: bool) -> ButtonStyle {
    if active {
        ButtonStyle::ActivePill
    } else {
        ButtonStyle::Secondary
    }
}

pub(super) fn fit_line(text: &str, max_px: u64) -> String {
    let max_chars = (max_px / 8) as usize;
    if text.chars().count() <= max_chars {
        return String::from(text);
    }
    if max_chars <= 3 {
        return text.chars().take(max_chars).collect();
    }
    let mut out: String = text.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

/// Renders the shared v6 Settings chrome with compact header band for Hardware & Compat tabs.
pub(super) fn begin_settings_shell(
    state: &SettingsState,
    client_w: u64,
    client_h: u64,
    section_title: &str,
) -> (SceneBuilder, ThemePalette, SettingsLayout) {
    let (sb, pal, lay) = begin_v6_shell(state, client_w, client_h, section_title, true);
    (sb, pal, lay.to_legacy())
}

pub(super) fn finish_settings_shell(
    sb: SceneBuilder,
    pal: &ThemePalette,
    lay: &SettingsLayout,
    state: &SettingsState,
) -> (Vec<Value>, Vec<Value>) {
    let v6_lay = SettingsV6Layout::from_client(lay.cw, lay.ch);
    finish_v6_shell(sb, pal, &v6_lay, state)
}

/// Builds the Settings scene from client-area dimensions `(client_w, client_h)` without
/// subtracting window chrome a second time.
pub fn build_scene_client(
    state: &SettingsState,
    client_w: u64,
    client_h: u64,
) -> (Vec<Value>, Vec<Value>) {
    match state.active_tab {
        SettingsTab::Appearance => build_appearance_scene(state, client_w, client_h),
        SettingsTab::General => build_general_scene_v6(state, client_w, client_h),
        SettingsTab::Users => build_users_scene(state, client_w, client_h),
        SettingsTab::Network => build_network_scene(state, client_w, client_h),
        SettingsTab::Wifi => build_wifi_scene(state, client_w, client_h),
        SettingsTab::Bluetooth => build_bluetooth_scene(state, client_w, client_h),
        SettingsTab::Hardware => build_hardware_scene(state, client_w, client_h),
        SettingsTab::Compat => build_compat_scene(state, client_w, client_h),
        SettingsTab::Updates => build_updates_scene(state, client_w, client_h),
    }
}

/// Builds the Settings scene from outer window dimensions `(outer_w, outer_h)`, subtracting
/// window chrome `(2, 36)` once.
pub fn build_scene(state: &SettingsState, outer_w: u64, outer_h: u64) -> (Vec<Value>, Vec<Value>) {
    build_scene_client(
        state,
        outer_w.saturating_sub(SETTINGS_CHROME_W),
        outer_h.saturating_sub(SETTINGS_CHROME_H),
    )
}

#[cfg(test)]
mod browser_tests {
    use super::*;
    use alloc::vec;

    struct MockBrowserBus {
        default_browser: String,
        firefox_available: bool,
        linux_running: bool,
        apps_status_err: Option<RBusError>,
        set_config_calls: Vec<String>,
        events: Vec<(u64, &'static str, &'static str)>,
        closed: bool,
    }

    impl Default for MockBrowserBus {
        fn default() -> Self {
            Self {
                default_browser: String::from("auto"),
                firefox_available: true,
                linux_running: true,
                apps_status_err: None,
                set_config_calls: Vec::new(),
                events: Vec::new(),
                closed: false,
            }
        }
    }

    impl MockBrowserBus {
        fn effective(&self) -> &'static str {
            if self.default_browser == "browser-tab" {
                "browser-tab"
            } else if self.linux_running && self.firefox_available {
                "firefox"
            } else {
                "browser-tab"
            }
        }
    }

    impl SettingsBus for MockBrowserBus {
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
                ("ui", "close") => {
                    self.closed = true;
                    ok(Value::Null)
                }
                ("ui", "poll_event") => {
                    if let Some((node_id, action, arg)) = self.events.first().copied() {
                        self.events.remove(0);
                        ok(Value::Map(vec![
                            (String::from("has_event"), Value::Bool(true)),
                            (String::from("node_id"), Value::U64(node_id)),
                            (String::from("action"), Value::Str(String::from(action))),
                            (String::from("arg"), Value::Str(String::from(arg))),
                        ]))
                    } else {
                        ok(Value::Map(vec![(
                            String::from("has_event"),
                            Value::Bool(false),
                        )]))
                    }
                }
                ("apps", "status") => {
                    if let Some(err) = self.apps_status_err {
                        return Err(err);
                    }
                    ok(Value::Map(vec![
                        (
                            String::from("default_browser"),
                            Value::Str(self.default_browser.clone()),
                        ),
                        (
                            String::from("effective_browser"),
                            Value::Str(String::from(self.effective())),
                        ),
                        (
                            String::from("firefox_available"),
                            Value::Bool(self.firefox_available),
                        ),
                        (
                            String::from("linux_running"),
                            Value::Bool(self.linux_running),
                        ),
                    ]))
                }
                ("apps", "set_config") => {
                    if let Some(db) = req.arg("default_browser").and_then(Value::as_str) {
                        self.default_browser = String::from(db);
                        self.set_config_calls.push(String::from(db));
                    }
                    ok(Value::Map(vec![
                        (String::from("ok"), Value::Bool(true)),
                        (
                            String::from("default_browser"),
                            Value::Str(self.default_browser.clone()),
                        ),
                    ]))
                }
                _ => ok(Value::Null),
            }
        }

        fn sleep_briefly(&mut self) {}
    }

    #[test]
    fn settings_hydrates_default_browser_and_ignores_legacy_errors() {
        let mut bus = MockBrowserBus {
            default_browser: String::from("firefox"),
            firefox_available: true,
            linux_running: true,
            ..MockBrowserBus::default()
        };
        let mut state = SettingsState::default();
        refresh_state(&mut bus, &mut state);
        assert_eq!(state.default_browser, "firefox");
        assert_eq!(state.effective_browser, "firefox");
        assert!(state.firefox_available);

        // Older mock returning NotFound keeps defaults without failing.
        let mut legacy = MockBrowserBus {
            apps_status_err: Some(RBusError::NotFound),
            ..MockBrowserBus::default()
        };
        let mut fallback_state = SettingsState::default();
        refresh_state(&mut legacy, &mut fallback_state);
        assert_eq!(fallback_state.default_browser, "auto");
        assert_eq!(fallback_state.effective_browser, "browser-tab");
        assert!(!fallback_state.firefox_available);
    }

    #[test]
    fn settings_default_browser_pills_call_apps_set_config_and_render_cleanly() {
        let mut bus = MockBrowserBus {
            events: vec![
                (NODE_BTN_BROWSER_FIREFOX, "click", ""),
                (NODE_BTN_BROWSER_LITE, "click", ""),
                (NODE_BTN_BROWSER_AUTO, "click", ""),
                (NODE_BTN_CLOSE, "click", ""),
            ],
            ..MockBrowserBus::default()
        };
        execute(&mut bus, &SettingsConfig::default()).unwrap();
        assert_eq!(
            bus.set_config_calls,
            vec![
                String::from("firefox"),
                String::from("browser-tab"),
                String::from("auto"),
            ]
        );
        assert!(bus.closed);

        // Verify General tab layout has zero node/text overlaps across 800x588 and 600x548.
        let state = SettingsState {
            active_tab: SettingsTab::General,
            default_browser: String::from("auto"),
            effective_browser: String::from("firefox"),
            firefox_available: true,
            ..SettingsState::default()
        };
        for (w, h) in [(800, 588), (600, 548)] {
            let (nodes, cmds) = build_scene(&state, w, h);
            assert!(cmds.len() < 160, "general cmds={} >= 160", cmds.len());
            assert!(
                nodes
                    .iter()
                    .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_BTN_BROWSER_AUTO))
            );
            assert!(
                nodes
                    .iter()
                    .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_BTN_BROWSER_FIREFOX))
            );
            assert!(
                nodes
                    .iter()
                    .any(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_BTN_BROWSER_LITE))
            );
            assert!(cmds.iter().any(|c| {
                c.get("text")
                    .and_then(Value::as_str)
                    .is_some_and(|t| t.contains("Default Browser (active: Firefox)"))
            }));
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
                    "node {id} ({rx},{ry},{rw},{rh}) overflows ({win_w}x{win_h})"
                );
            }
            for i in 0..rects.len() {
                for j in (i + 1)..rects.len() {
                    let (ia, ax, ay, aw, ah) = rects[i];
                    let (ib, bx, by, bw, bh) = rects[j];
                    assert!(
                        !(ax < bx + bw && bx < ax + aw && ay < by + bh && by < ay + ah),
                        "nodes {ia} and {ib} overlap at {w}x{h}"
                    );
                }
            }
        }
    }
}
