// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` RusticOS Settings GUI state machine and semantic scene renderer.
//!
//! Controls keyboard layout (`ui.keymap`), live Dark/Light theme (`ui.theme`),
//! persisted timezone (`sys.set_timezone`), VirtIO/HDA audio mixer (`audio.*`),
//! ChaCha20-Poly1305 `/vault` unlock/lock (`vfs.vault_*`), KDF account
//! management (`session.*`), and Network & Egress Firewall policies (`net.*`)
//! over scoped `RBus`.

use alloc::{format, string::String, vec, vec::Vec};
#[cfg(test)]
use rustic_sdk::rbus::{CallResponse, RBusError};
use rustic_sdk::{
    rbus::{CallRequest, Value},
    ui_kit::{
        AccentKind, ShellThemeSnapshot, TextFieldOutcome, ThemePack, WIN_FLAG_CENTERED,
        WIN_FLAG_UNIFIED_HEADER, open_window_request, parse_shell_config,
        query_shell_config_request,
    },
};

mod actions;
mod compat_model;
mod general_actions;
mod net_actions;
mod scene;
mod scene_appearance;
mod scene_bt;
mod scene_compat;
mod scene_compat_ios;
mod scene_compat_mac;
mod scene_compat_mobile;
mod scene_general_v6;
mod scene_hardware;
mod scene_tabs;
mod scene_updates;
mod scene_v6;
mod scene_wifi;
mod state;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_v6;
#[cfg(test)]
mod tests_wifi_ux;
mod updates_actions;
mod wifi_actions;
mod wifi_flow;

use actions::{
    apply_focus_event, create_user, delete_selected_user, eject_usb, handle_browser_click,
    handle_hardware_click, handle_scroll_event, lock_vault, logout_session, play_test_tone,
    refresh_apps_status, set_display_mode, set_keymap, set_shell_accent, set_shell_controls,
    set_shell_layout, set_shell_theme_pack, set_shell_topbar, set_shell_wallpaper, set_theme,
    set_timezone, set_volume, sync_tab_scroll_metrics, unlock_vault, update_password,
};
pub use general_actions::{
    dispatch_text_field_action, parse_slider_target, poll_mic_capture,
    refresh_power_and_audio_capture, set_brightness, set_power_mode, set_ui_zoom,
    toggle_audio_mute, toggle_mic_test, trigger_suspend,
};
use net_actions::{
    add_net_rule, apply_static_net, begin_dhcp_ui, clear_net_rules, remove_net_rule,
    set_net_profile, start_dhcp_rpc, sync_ntp_clock, toggle_ssh,
};
pub use net_actions::{refresh_network, refresh_ssh};
pub use scene::{
    NODE_BTN_BROWSER_AUTO, NODE_BTN_BROWSER_FIREFOX, NODE_BTN_BROWSER_LITE, SETTINGS_CHROME_H,
    SETTINGS_CHROME_W, build_scene, build_scene_client,
};
pub use scene_compat::*;
pub use scene_compat_ios::*;
pub use scene_compat_mac::*;
pub use scene_compat_mobile::*;
use scene_general_v6::general_slider_tracks;
pub use scene_hardware::*;
use scene_wifi::wifi_rows_per_page;
pub use state::*;
pub use updates_actions::{
    cancel_ota_update, check_for_updates, confirm_slot_health, poll_ota_update, reboot_to_apply,
    refresh_updates, rollback_slot, start_ota_update,
};
pub use wifi_actions::{
    apply_bt_scan_payload, apply_bt_status_payload, refresh_bt, refresh_wifi,
    refresh_wifi_status_only, wifi_forget,
};
use wifi_actions::{
    begin_wifi_connect_ui, begin_wifi_scan_ui, bt_disconnect, bt_pair, bt_scan_start,
    start_wifi_connect_rpc, start_wifi_scan_rpc, wifi_connect_cancel, wifi_disconnect,
    wifi_restart,
};
pub use wifi_flow::{
    WifiFlowState, WifiOpStage, set_tab_status, sorted_wifi_aps, switch_tab_scoped,
};

fn is_open_security(sec: &str) -> bool {
    let s = sec.trim();
    s.eq_ignore_ascii_case("open") || s.eq_ignore_ascii_case("none")
}

pub(super) fn rbus_req(
    service: &str,
    action: &str,
    resource: &str,
    args: Vec<(String, Value)>,
) -> CallRequest {
    CallRequest {
        service: String::from(service),
        action: String::from(action),
        resource: String::from(resource),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

pub fn refresh_state(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    if let Ok(resp) = bus.call(&rbus_req("ui", "keymap", "service:ui", Vec::new()))
        && resp.status.is_ok()
        && let Some(km) = resp.payload.get("keymap").and_then(Value::as_str)
    {
        state.keymap = String::from(km);
    }
    if let Ok(resp) = bus.call(&rbus_req("ui", "info", "service:ui", Vec::new()))
        && resp.status.is_ok()
    {
        if let Some(w) = resp.payload.get("width").and_then(Value::as_u64) {
            state.display_width = w;
        }
        if let Some(h) = resp.payload.get("height").and_then(Value::as_u64) {
            state.display_height = h;
        }
        if let Some(b) = resp.payload.get("backend").and_then(Value::as_str) {
            state.display_backend = String::from(b);
        }
        if let Some(v) = resp.payload.get("virgl").and_then(Value::as_bool) {
            state.display_virgl = v;
        }
        if let Some(hz) = resp.payload.get("vsync_hz").and_then(Value::as_u64) {
            state.display_vsync_hz = hz;
        }
    }
    if let Ok(resp) = bus.call(&rbus_req(
        "session",
        "status",
        "service:session",
        Vec::new(),
    )) && resp.status.is_ok()
    {
        if let Some(t) = resp.payload.get("theme").and_then(Value::as_str) {
            state.theme = String::from(t);
        }
        if let Some(tz) = resp.payload.get("timezone").and_then(Value::as_str) {
            state.timezone = String::from(tz);
        }
        if let Some(u) = resp.payload.get("user").and_then(Value::as_str) {
            state.username = String::from(u);
        }
        if let Some(r) = resp.payload.get("role").and_then(Value::as_str) {
            state.role = String::from(r);
        }
        if let Some(a) = resp.payload.get("is_admin").and_then(Value::as_bool) {
            state.is_admin = a;
        }
        if let Some(h) = resp.payload.get("home").and_then(Value::as_str) {
            state.home = String::from(h);
        }
        if let Some(u) = resp.payload.get("usb_mounted").and_then(Value::as_bool) {
            state.usb_mounted = u;
        }
    }
    refresh_shell_config(bus, state);
    refresh_users(bus, state);
    if let Ok(resp) = bus.call(&rbus_req("audio", "info", "service:audio", Vec::new()))
        && resp.status.is_ok()
    {
        state.audio_available = true;
        state.volume = resp
            .payload
            .get("volume")
            .and_then(Value::as_u64)
            .unwrap_or(80);
        state.tones = resp
            .payload
            .get("tones")
            .and_then(Value::as_u64)
            .unwrap_or(0);
    } else {
        state.audio_available = false;
    }
    if let Ok(resp) = bus.call(&rbus_req("vfs", "vault_status", "/vault", Vec::new()))
        && resp.status.is_ok()
    {
        state.vault_unlocked = resp
            .payload
            .get("unlocked")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    }
    refresh_network(bus, state);
    refresh_wifi(bus, state);
    refresh_hardware(bus, state);
    refresh_compat(bus, state);
    refresh_power_and_audio_capture(bus, state);
    refresh_updates(bus, state);
}

pub fn refresh_shell_config(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    let mut snap = ShellThemeSnapshot::default();
    let mut theme_from_shell = false;
    if let Ok(resp) = bus.call(&query_shell_config_request())
        && resp.status.is_ok()
        && resp.payload.as_map().is_some()
    {
        snap = parse_shell_config(&resp.payload);
        if resp.payload.get("theme").and_then(Value::as_str).is_some() {
            theme_from_shell = true;
        }
        if let Some(layout) = resp.payload.get("layout").and_then(Value::as_str) {
            snap.layout_mode = String::from(layout);
        }
        if let Some(topbar) = resp.payload.get("topbar").and_then(Value::as_str) {
            snap.top_bar_mode = String::from(topbar);
        }
        if let Some(ctrl) = resp.payload.get("controls").and_then(Value::as_str) {
            snap.controls_side = String::from(ctrl);
        }
    }
    if !theme_from_shell {
        if let Ok(resp) = bus.call(&rbus_req("ui", "theme", "service:ui", Vec::new()))
            && resp.status.is_ok()
            && let Some(t) = resp.payload.get("theme").and_then(Value::as_str)
        {
            state.theme = String::from(t);
            snap.dark = !t.eq_ignore_ascii_case("light");
        } else {
            snap.dark = !state.theme.eq_ignore_ascii_case("light");
        }
    } else {
        state.theme = String::from(if snap.dark { "dark" } else { "light" });
    }
    state.shell_theme = snap;
}

pub fn refresh_users(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    let Ok(resp) = bus.call(&rbus_req("session", "users", "service:session", Vec::new())) else {
        return;
    };
    if resp.status.is_err() {
        return;
    }
    let mut parsed = Vec::new();
    if let Some(Value::List(items)) = resp.payload.get("users") {
        for item in items {
            if let Some(u) = item.get("username").and_then(Value::as_str) {
                let role = item.get("role").and_then(Value::as_str).unwrap_or("admin");
                let home = item
                    .get("home")
                    .and_then(Value::as_str)
                    .unwrap_or("/home/user");
                parsed.push(UserAccount {
                    username: String::from(u),
                    role: String::from(role),
                    home: String::from(home),
                });
            }
        }
    }
    if !parsed.is_empty() {
        state.users = parsed;
        if state.selected_user.is_empty()
            || !state
                .users
                .iter()
                .any(|u| u.username == state.selected_user)
        {
            state.selected_user = state
                .users
                .iter()
                .find(|u| u.username != state.username)
                .or_else(|| state.users.first())
                .map(|u| u.username.clone())
                .unwrap_or_default();
        }
    }
}

pub fn execute(bus: &mut impl SettingsBus, cfg: &SettingsConfig) -> Result<(), &'static str> {
    let open = bus
        .call(&open_window_request(
            "RusticOS Settings",
            cfg.x,
            cfg.y,
            cfg.w,
            cfg.h,
            WIN_FLAG_CENTERED | WIN_FLAG_UNIFIED_HEADER,
        ))
        .map_err(|_| "open_failed")?;
    if open.status.is_err() {
        return Err("open_denied");
    }
    let window_id = open
        .payload
        .get("window_id")
        .and_then(Value::as_u64)
        .ok_or("missing_window_id")?;

    // Track client-area dimensions directly: subtract v5 window chrome ONCE on initial open;
    // compositor `"resize"` events already deliver client-area `WxH`.
    let mut client_w = cfg.w.saturating_sub(SETTINGS_CHROME_W).max(460);
    let mut client_h = cfg.h.saturating_sub(SETTINGS_CHROME_H).max(460);
    let mut state = SettingsState::default();
    if let Some(tab) = cfg.initial_tab {
        state.active_tab = tab;
        state.focused_input = match tab {
            SettingsTab::Wifi => NODE_WIFI_SSID_INPUT,
            SettingsTab::Network => NODE_NET_HOST_INPUT,
            SettingsTab::Users => NODE_NEW_USER_INPUT,
            SettingsTab::Updates => NODE_OTA_HOST_INPUT,
            _ => NODE_VAULT_INPUT,
        };
    }
    refresh_state(bus, &mut state);
    if state.active_tab == SettingsTab::Bluetooth {
        refresh_bt(bus, &mut state);
    }
    if state.active_tab == SettingsTab::Wifi
        && state.wifi_aps.is_empty()
        && state.wifi_flow.active_scan_job == 0
        && state.wifi_flow.stage != WifiOpStage::Scanning
    {
        state.wifi_flow.auto_scan_triggered = true;
        begin_wifi_scan_ui(&mut state);
        push_scene(bus, window_id, &mut state, client_w, client_h)?;
        start_wifi_scan_rpc(bus, &mut state);
    }
    push_scene(bus, window_id, &mut state, client_w, client_h)?;

    let mut idle_polls = 0u64;
    loop {
        let mut handled_any = false;
        let mut should_close = false;
        for _ in 0..16 {
            let poll = bus
                .call(&rbus_req(
                    "ui",
                    "poll_event",
                    "service:ui",
                    vec![(String::from("window_id"), Value::U64(window_id))],
                ))
                .map_err(|_| "poll_failed")?;
            if poll.status.is_err() {
                should_close = true;
                break;
            }
            let has_event = poll
                .payload
                .get("has_event")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !has_event {
                break;
            }
            handled_any = true;
            idle_polls = 0;

            let node_id = poll
                .payload
                .get("node_id")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let action = poll
                .payload
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("");
            let arg = poll
                .payload
                .get("arg")
                .and_then(Value::as_str)
                .unwrap_or("");

            if action == "close" || (node_id == NODE_BTN_CLOSE && action == "click") {
                let _ = bus.call(&rbus_req(
                    "ui",
                    "close",
                    "service:ui",
                    vec![(String::from("window_id"), Value::U64(window_id))],
                ));
                should_close = true;
                break;
            }

            // Rich TextFieldState editing (caret, selection, Ctrl+A/C/V/X, click/drag, set_value).
            if let Some(outcome) = dispatch_text_field_action(bus, &mut state, node_id, action, arg)
            {
                if outcome == TextFieldOutcome::Submitted {
                    match node_id {
                        NODE_VAULT_INPUT => unlock_vault(bus, &mut state),
                        NODE_OLD_PASS_INPUT => state.focused_input = NODE_NEW_PASS_INPUT,
                        NODE_NEW_PASS_INPUT => update_password(bus, &mut state),
                        NODE_NEW_USER_INPUT => state.focused_input = NODE_NEW_USER_PASS_INPUT,
                        NODE_NEW_USER_PASS_INPUT => create_user(bus, &mut state),
                        NODE_NET_HOST_INPUT => state.focused_input = NODE_NET_PORT_INPUT,
                        NODE_NET_PORT_INPUT => add_net_rule(bus, &mut state),
                        NODE_NET_IP_INPUT => state.focused_input = NODE_NET_MASK_INPUT,
                        NODE_NET_MASK_INPUT => state.focused_input = NODE_NET_GW_INPUT,
                        NODE_NET_GW_INPUT => state.focused_input = NODE_NET_DNS_INPUT,
                        NODE_NET_DNS_INPUT => apply_static_net(bus, &mut state),
                        NODE_OTA_HOST_INPUT => check_for_updates(bus, &mut state),
                        NODE_WIFI_SSID_INPUT => {
                            let is_open = state.wifi_aps.iter().any(|ap| {
                                ap.ssid == state.wifi_ssid_input.trim()
                                    && is_open_security(&ap.security)
                            });
                            if is_open {
                                if begin_wifi_connect_ui(&mut state) {
                                    push_scene(bus, window_id, &mut state, client_w, client_h)?;
                                    start_wifi_connect_rpc(bus, &mut state);
                                    break;
                                }
                            } else {
                                state.focused_input = NODE_WIFI_PASS_INPUT;
                                state.wifi_flow.request_focus(NODE_WIFI_PASS_INPUT);
                                break;
                            }
                        }
                        NODE_WIFI_PASS_INPUT if begin_wifi_connect_ui(&mut state) => {
                            push_scene(bus, window_id, &mut state, client_w, client_h)?;
                            start_wifi_connect_rpc(bus, &mut state);
                            break;
                        }
                        _ => {}
                    }
                }
                continue;
            }

            match (node_id, action) {
                (_, "resize") => {
                    if let Some((rw, rh)) = arg.split_once('x')
                        && let (Ok(nw), Ok(nh)) = (rw.parse::<u64>(), rh.parse::<u64>())
                    {
                        client_w = nw.clamp(460, 1920);
                        client_h = nh.clamp(460, 1200);
                        sync_tab_scroll_metrics(&mut state, client_w, client_h);
                    }
                }
                (_, "focus_changed" | "window_blur") => {
                    apply_focus_event(&mut state, action, arg);
                }
                (_, "scroll") => {
                    handle_scroll_event(&mut state, arg, client_w, client_h);
                }
                (NODE_TAB_APPEARANCE, "click") => {
                    switch_tab_scoped(&mut state, SettingsTab::Appearance);
                    refresh_shell_config(bus, &mut state);
                }
                (NODE_BTN_PACK_OBSIDIAN, "click") => {
                    set_shell_theme_pack(bus, &mut state, ThemePack::Obsidian);
                }
                (NODE_BTN_PACK_ALABASTER, "click") => {
                    set_shell_theme_pack(bus, &mut state, ThemePack::Alabaster);
                }
                (NODE_BTN_PACK_TOKYO, "click") => {
                    set_shell_theme_pack(bus, &mut state, ThemePack::TokyoNight);
                }
                (NODE_BTN_PACK_CATPPUCCIN, "click") => {
                    set_shell_theme_pack(bus, &mut state, ThemePack::CatppuccinMocha);
                }
                (NODE_BTN_PACK_NORD, "click") => {
                    set_shell_theme_pack(bus, &mut state, ThemePack::Nord);
                }
                (NODE_BTN_ACCENT_COPPER, "click") => {
                    set_shell_accent(bus, &mut state, AccentKind::Copper);
                }
                (NODE_BTN_ACCENT_AZURE, "click") => {
                    set_shell_accent(bus, &mut state, AccentKind::Azure);
                }
                (NODE_BTN_ACCENT_EMERALD, "click") => {
                    set_shell_accent(bus, &mut state, AccentKind::Emerald);
                }
                (NODE_BTN_ACCENT_AMETHYST, "click") => {
                    set_shell_accent(bus, &mut state, AccentKind::Amethyst);
                }
                (NODE_BTN_ACCENT_GRAPHITE, "click") => {
                    set_shell_accent(bus, &mut state, AccentKind::Graphite);
                }
                (NODE_BTN_WP_EMBER, "click") => set_shell_wallpaper(bus, &mut state, "ember"),
                (NODE_BTN_WP_FJORD, "click") => set_shell_wallpaper(bus, &mut state, "fjord"),
                (NODE_BTN_WP_ALABASTER, "click") => {
                    set_shell_wallpaper(bus, &mut state, "alabaster");
                }
                (NODE_BTN_WP_CARBON, "click") => set_shell_wallpaper(bus, &mut state, "carbon"),
                (NODE_BTN_LAYOUT_DOCK, "click") => set_shell_layout(bus, &mut state, "dock"),
                (NODE_BTN_LAYOUT_TASKBAR, "click") => set_shell_layout(bus, &mut state, "taskbar"),
                (NODE_BTN_TOPBAR_ADAPTIVE, "click") => {
                    set_shell_topbar(bus, &mut state, "adaptive");
                }
                (NODE_BTN_TOPBAR_DOCKED, "click") => set_shell_topbar(bus, &mut state, "docked"),
                (NODE_BTN_TOPBAR_FLOATING, "click") => {
                    set_shell_topbar(bus, &mut state, "floating");
                }
                (NODE_BTN_CTRL_RIGHT, "click") => set_shell_controls(bus, &mut state, "right"),
                (NODE_BTN_CTRL_LEFT, "click") => set_shell_controls(bus, &mut state, "left"),
                (NODE_BTN_US, "click") => set_keymap(bus, &mut state, "us"),
                (NODE_BTN_ES, "click") => set_keymap(bus, &mut state, "es"),
                (NODE_BTN_THEME_DARK, "click") => set_theme(bus, &mut state, "dark"),
                (NODE_BTN_THEME_LIGHT, "click") => set_theme(bus, &mut state, "light"),
                (NODE_BTN_DISP_1024, "click") => set_display_mode(bus, &mut state, 1024, 768),
                (NODE_BTN_DISP_1280, "click") => set_display_mode(bus, &mut state, 1280, 800),
                (NODE_BTN_DISP_1920, "click") => set_display_mode(bus, &mut state, 1920, 1080),
                (NODE_BTN_DISP_2560, "click") => set_display_mode(bus, &mut state, 2560, 1600),
                (NODE_BTN_TZ_UTC, "click") => set_timezone(bus, &mut state, "UTC", "0"),
                (NODE_BTN_TZ_MADRID, "click") => {
                    set_timezone(bus, &mut state, "Europe/Madrid", "60")
                }
                (NODE_BTN_TZ_NY, "click") => {
                    set_timezone(bus, &mut state, "America/New_York", "-300")
                }
                (NODE_BTN_TZ_TOKYO, "click") => set_timezone(bus, &mut state, "Asia/Tokyo", "540"),
                (NODE_BTN_VOL_DOWN, "click") => {
                    let next = state.volume.saturating_sub(10);
                    state.power.audio_muted = next == 0;
                    set_volume(bus, &mut state, next);
                }
                (NODE_BTN_VOL_UP, "click") => {
                    let next = (state.volume + 10).min(100);
                    state.power.audio_muted = false;
                    set_volume(bus, &mut state, next);
                }
                (NODE_SLIDER_BRIGHTNESS, "click" | "drag" | "set_value") => {
                    let (br_track, _) = general_slider_tracks(&state, client_w, client_h);
                    let target = parse_slider_target(
                        action,
                        arg,
                        br_track,
                        state.power.brightness_pct,
                        15,
                        100,
                        10,
                    );
                    set_brightness(bus, &mut state, target);
                }
                (NODE_SLIDER_VOLUME, "click" | "drag" | "set_value") => {
                    let (_, vol_track) = general_slider_tracks(&state, client_w, client_h);
                    let target =
                        parse_slider_target(action, arg, vol_track, state.volume, 0, 100, 10);
                    state.power.audio_muted = target == 0;
                    if target > 0 {
                        state.power.last_unmuted_volume = target;
                    }
                    set_volume(bus, &mut state, target);
                }
                (NODE_BTN_VOL_MUTE, "click") => toggle_audio_mute(bus, &mut state),
                (NODE_BTN_MIC_TEST, "click") => toggle_mic_test(bus, &mut state),
                (NODE_BTN_ZOOM_100, "click") => set_ui_zoom(bus, &mut state, 100),
                (NODE_BTN_ZOOM_125, "click") => set_ui_zoom(bus, &mut state, 125),
                (NODE_BTN_ZOOM_150, "click") => set_ui_zoom(bus, &mut state, 150),
                (NODE_BTN_POWER_SAVER, "click") => set_power_mode(bus, &mut state, "powersave"),
                (NODE_BTN_POWER_BALANCED, "click") => set_power_mode(bus, &mut state, "balanced"),
                (NODE_BTN_POWER_PERF, "click") => set_power_mode(bus, &mut state, "performance"),
                (NODE_BTN_SUSPEND, "click") => trigger_suspend(bus, &mut state),
                (NODE_BTN_TONE, "click") => play_test_tone(bus, &mut state),
                (NODE_VAULT_INPUT, "focus" | "click") => state.focused_input = NODE_VAULT_INPUT,
                (NODE_VAULT_INPUT, "set_value") => {
                    state.focused_input = NODE_VAULT_INPUT;
                    state.passphrase = String::from(arg);
                }
                (NODE_VAULT_INPUT, "submit") | (NODE_BTN_VAULT_UNLOCK, "click") => {
                    unlock_vault(bus, &mut state);
                }
                (NODE_BTN_VAULT_LOCK, "click") => lock_vault(bus, &mut state),
                (NODE_OLD_PASS_INPUT, "focus" | "click") => {
                    state.focused_input = NODE_OLD_PASS_INPUT
                }
                (NODE_OLD_PASS_INPUT, "set_value") => {
                    state.focused_input = NODE_OLD_PASS_INPUT;
                    state.old_pass = String::from(arg);
                }
                (NODE_OLD_PASS_INPUT, "submit") => state.focused_input = NODE_NEW_PASS_INPUT,
                (NODE_NEW_PASS_INPUT, "focus" | "click") => {
                    state.focused_input = NODE_NEW_PASS_INPUT
                }
                (NODE_NEW_PASS_INPUT, "set_value") => {
                    state.focused_input = NODE_NEW_PASS_INPUT;
                    state.new_pass = String::from(arg);
                }
                (NODE_NEW_PASS_INPUT, "submit") | (NODE_BTN_PASSWD, "click") => {
                    update_password(bus, &mut state);
                }
                (NODE_TAB_GENERAL, "click") => {
                    switch_tab_scoped(&mut state, SettingsTab::General);
                    refresh_apps_status(bus, &mut state);
                    refresh_power_and_audio_capture(bus, &mut state);
                }
                (NODE_TAB_USERS, "click") => {
                    switch_tab_scoped(&mut state, SettingsTab::Users);
                    state.focused_input = NODE_NEW_USER_INPUT;
                    refresh_state(bus, &mut state);
                }
                (NODE_TAB_NETWORK, "click") => {
                    switch_tab_scoped(&mut state, SettingsTab::Network);
                    state.focused_input = NODE_NET_HOST_INPUT;
                    refresh_network(bus, &mut state);
                }
                (NODE_TAB_WIFI, "click") => {
                    switch_tab_scoped(&mut state, SettingsTab::Wifi);
                    state.focused_input = NODE_WIFI_SSID_INPUT;
                    refresh_wifi(bus, &mut state);
                    if state.wifi_aps.is_empty()
                        && state.wifi_flow.active_scan_job == 0
                        && state.wifi_flow.stage != WifiOpStage::Scanning
                    {
                        state.wifi_flow.auto_scan_triggered = true;
                        begin_wifi_scan_ui(&mut state);
                        push_scene(bus, window_id, &mut state, client_w, client_h)?;
                        start_wifi_scan_rpc(bus, &mut state);
                        break;
                    }
                }
                (NODE_TAB_BLUETOOTH, "click") => {
                    switch_tab_scoped(&mut state, SettingsTab::Bluetooth);
                    refresh_bt(bus, &mut state);
                }
                (NODE_TAB_HARDWARE, "click") => {
                    switch_tab_scoped(&mut state, SettingsTab::Hardware);
                    refresh_hardware(bus, &mut state);
                }
                (NODE_TAB_COMPAT, "click") => {
                    switch_tab_scoped(&mut state, SettingsTab::Compat);
                    refresh_compat(bus, &mut state);
                }
                (NODE_TAB_UPDATES, "click") => {
                    switch_tab_scoped(&mut state, SettingsTab::Updates);
                    state.focused_input = NODE_OTA_HOST_INPUT;
                    refresh_updates(bus, &mut state);
                }
                (NODE_OTA_HOST_INPUT, "focus" | "click") => {
                    state.focused_input = NODE_OTA_HOST_INPUT;
                }
                (NODE_OTA_HOST_INPUT, "submit") | (NODE_BTN_OTA_CHECK, "click") => {
                    check_for_updates(bus, &mut state);
                }
                (NODE_BTN_OTA_START, "click") => start_ota_update(bus, &mut state),
                (NODE_BTN_OTA_CANCEL, "click") => cancel_ota_update(bus, &mut state),
                (NODE_BTN_OTA_HEALTH_CONFIRM, "click") => confirm_slot_health(bus, &mut state),
                (NODE_BTN_OTA_ROLLBACK, "click") => rollback_slot(bus, &mut state),
                (NODE_BTN_OTA_REBOOT, "click") => reboot_to_apply(bus, &mut state),
                (NODE_BTN_WIFI_FORGET, "click") => wifi_forget(bus, &mut state),
                (id, "click") if handle_browser_click(id, bus, &mut state) => {}
                (id, "click") if handle_hardware_click(id, bus, &mut state) => {}
                (id, "click") if handle_compat_click(id, bus, &mut state) => {}
                (NODE_BTN_WIFI_SCAN, "click") => {
                    begin_wifi_scan_ui(&mut state);
                    push_scene(bus, window_id, &mut state, client_w, client_h)?;
                    start_wifi_scan_rpc(bus, &mut state);
                    break;
                }
                (NODE_BTN_WIFI_DISCONNECT, "click") => {
                    set_tab_status(&mut state, String::from("Disconnecting Wi-Fi..."));
                    push_scene(bus, window_id, &mut state, client_w, client_h)?;
                    wifi_disconnect(bus, &mut state);
                    break;
                }
                (NODE_BTN_WIFI_RESTART, "click") => wifi_restart(bus, &mut state),
                (NODE_BTN_WIFI_CANCEL, "click") => wifi_connect_cancel(bus, &mut state),
                (NODE_BTN_WIFI_SHOW_PASS, "click") => {
                    state.wifi_flow.show_passphrase = !state.wifi_flow.show_passphrase;
                }
                (NODE_BTN_WIFI_SAVE_TOGGLE, "click") => {
                    state.wifi_flow.save_profile = !state.wifi_flow.save_profile;
                }
                (NODE_BTN_WIFI_PREV, "click") => {
                    state.wifi_flow.wifi_page = state.wifi_flow.wifi_page.saturating_sub(1);
                }
                (NODE_BTN_WIFI_NEXT, "click") => {
                    let per_page = wifi_rows_per_page(&state, client_w, client_h);
                    let pages = wifi_flow::total_pages(state.wifi_aps.len(), per_page);
                    if state.wifi_flow.wifi_page + 1 < pages {
                        state.wifi_flow.wifi_page += 1;
                    }
                }
                (NODE_WIFI_SSID_INPUT, "focus" | "click") => {
                    state.focused_input = NODE_WIFI_SSID_INPUT;
                }
                (NODE_WIFI_SSID_INPUT, "set_value") => {
                    state.focused_input = NODE_WIFI_SSID_INPUT;
                    state.wifi_ssid_input = String::from(arg);
                }
                (NODE_WIFI_SSID_INPUT, "submit") => {
                    let is_open = state.wifi_aps.iter().any(|ap| {
                        ap.ssid == state.wifi_ssid_input.trim() && is_open_security(&ap.security)
                    });
                    if is_open {
                        if begin_wifi_connect_ui(&mut state) {
                            push_scene(bus, window_id, &mut state, client_w, client_h)?;
                            start_wifi_connect_rpc(bus, &mut state);
                            break;
                        }
                    } else {
                        state.focused_input = NODE_WIFI_PASS_INPUT;
                        state.wifi_flow.request_focus(NODE_WIFI_PASS_INPUT);
                        break;
                    }
                }
                (NODE_WIFI_PASS_INPUT, "focus" | "click") => {
                    state.focused_input = NODE_WIFI_PASS_INPUT;
                }
                (NODE_WIFI_PASS_INPUT, "set_value") => {
                    state.focused_input = NODE_WIFI_PASS_INPUT;
                    state.wifi_pass_input = String::from(arg);
                }
                (NODE_WIFI_PASS_INPUT, "submit") | (NODE_BTN_WIFI_CONNECT, "click") => {
                    if begin_wifi_connect_ui(&mut state) {
                        push_scene(bus, window_id, &mut state, client_w, client_h)?;
                        start_wifi_connect_rpc(bus, &mut state);
                        break;
                    }
                }
                (id, "click")
                    if (NODE_WIFI_ROW_BASE..NODE_WIFI_ROW_BASE + MAX_VISIBLE_WIFI_APS as u64)
                        .contains(&id) =>
                {
                    let idx = (id - NODE_WIFI_ROW_BASE) as usize;
                    let sorted =
                        sorted_wifi_aps(&state.wifi_aps, state.wifi_connected, &state.wifi_ssid);
                    let per_page = wifi_rows_per_page(&state, client_w, client_h);
                    let pages = wifi_flow::total_pages(sorted.len(), per_page);
                    let page = state.wifi_flow.wifi_page.min(pages.saturating_sub(1));
                    if let Some(ap) = sorted.get(page * per_page + idx) {
                        if state.wifi_ssid_input != ap.ssid {
                            state.wifi_pass_input.clear();
                        }
                        state.wifi_ssid_input = ap.ssid.clone();
                        if is_open_security(&ap.security) {
                            state.focused_input = NODE_BTN_WIFI_CONNECT;
                            state.wifi_flow.request_focus(NODE_BTN_WIFI_CONNECT);
                        } else {
                            state.focused_input = NODE_WIFI_PASS_INPUT;
                            state.wifi_flow.request_focus(NODE_WIFI_PASS_INPUT);
                        }
                        set_tab_status(
                            &mut state,
                            format!(
                                "Selected Wi-Fi '{}' ({}, Ch {}, {} dBm)",
                                ap.ssid, ap.security, ap.channel, ap.rssi_dbm
                            ),
                        );
                        break;
                    }
                }
                (NODE_BTN_BT_SCAN, "click") => {
                    set_tab_status(&mut state, String::from("Scanning Bluetooth devices..."));
                    push_scene(bus, window_id, &mut state, client_w, client_h)?;
                    bt_scan_start(bus, &mut state);
                    break;
                }
                (NODE_BTN_BT_PAIR, "click") => bt_pair(bus, &mut state),
                (NODE_BTN_BT_DISCONNECT, "click") => bt_disconnect(bus, &mut state),
                (id, "click")
                    if (NODE_BT_ROW_BASE..NODE_BT_ROW_BASE + MAX_VISIBLE_BT_DEVICES as u64)
                        .contains(&id) =>
                {
                    let idx = (id - NODE_BT_ROW_BASE) as usize;
                    if let Some(dev) = state.bt_devices.get(idx).cloned() {
                        state.bt_selected_addr = dev.addr.clone();
                        set_tab_status(
                            &mut state,
                            format!(
                                "Selected Bluetooth '{}' ({}, {} dBm, {})",
                                dev.name, dev.addr, dev.rssi_dbm, dev.class
                            ),
                        );
                    }
                }
                (NODE_BTN_NET_OFFLINE, "click") => set_net_profile(bus, &mut state, "offline"),
                (NODE_BTN_NET_STRICT, "click") => set_net_profile(bus, &mut state, "strict"),
                (NODE_BTN_NET_PUBLIC, "click") => set_net_profile(bus, &mut state, "public_web"),
                (NODE_BTN_NET_REFRESH, "click") => {
                    refresh_network(bus, &mut state);
                    set_tab_status(
                        &mut state,
                        String::from("Refreshed network interface and firewall rules"),
                    );
                }
                (NODE_BTN_NET_RULES_PREV, "click") => {
                    state.wifi_flow.net_rules_page =
                        state.wifi_flow.net_rules_page.saturating_sub(1);
                }
                (NODE_BTN_NET_RULES_NEXT, "click") => {
                    let pages =
                        wifi_flow::total_pages(state.net_rules.len(), MAX_VISIBLE_NET_RULES);
                    if state.wifi_flow.net_rules_page + 1 < pages {
                        state.wifi_flow.net_rules_page += 1;
                    }
                }
                (id, "click")
                    if (NODE_BTN_NET_DEL_RULE_BASE
                        ..NODE_BTN_NET_DEL_RULE_BASE + MAX_VISIBLE_NET_RULES as u64)
                        .contains(&id) =>
                {
                    let slot = (id - NODE_BTN_NET_DEL_RULE_BASE) as usize;
                    let pages =
                        wifi_flow::total_pages(state.net_rules.len(), MAX_VISIBLE_NET_RULES);
                    let page = state.wifi_flow.net_rules_page.min(pages.saturating_sub(1));
                    remove_net_rule(bus, &mut state, page * MAX_VISIBLE_NET_RULES + slot);
                }
                (NODE_NET_HOST_INPUT, "focus" | "click") => {
                    state.focused_input = NODE_NET_HOST_INPUT;
                }
                (NODE_NET_HOST_INPUT, "set_value") => {
                    state.focused_input = NODE_NET_HOST_INPUT;
                    state.net_host_input = String::from(arg);
                }
                (NODE_NET_HOST_INPUT, "submit") => {
                    state.focused_input = NODE_NET_PORT_INPUT;
                }
                (NODE_NET_PORT_INPUT, "focus" | "click") => {
                    state.focused_input = NODE_NET_PORT_INPUT;
                }
                (NODE_NET_PORT_INPUT, "set_value") => {
                    state.focused_input = NODE_NET_PORT_INPUT;
                    state.net_port_input = String::from(arg);
                }
                (NODE_BTN_NET_PROTO, "click") => {
                    state.net_proto = match state.net_proto.as_str() {
                        "https" => String::from("tcp"),
                        "tcp" => String::from("udp"),
                        _ => String::from("https"),
                    };
                    let proto_msg = format!("Rule protocol set to {}", state.net_proto);
                    set_tab_status(&mut state, proto_msg);
                }
                (NODE_NET_PORT_INPUT, "submit") | (NODE_BTN_NET_ADD_RULE, "click") => {
                    add_net_rule(bus, &mut state);
                }
                (NODE_BTN_NET_CLEAR, "click") => {
                    clear_net_rules(bus, &mut state);
                }
                (NODE_NET_IP_INPUT, "focus" | "click") => state.focused_input = NODE_NET_IP_INPUT,
                (NODE_NET_IP_INPUT, "set_value") => {
                    state.focused_input = NODE_NET_IP_INPUT;
                    state.net_ip_input = String::from(arg);
                }
                (NODE_NET_IP_INPUT, "submit") => state.focused_input = NODE_NET_MASK_INPUT,
                (NODE_NET_MASK_INPUT, "focus" | "click") => {
                    state.focused_input = NODE_NET_MASK_INPUT
                }
                (NODE_NET_MASK_INPUT, "set_value") => {
                    state.focused_input = NODE_NET_MASK_INPUT;
                    state.net_mask_input = String::from(arg);
                }
                (NODE_NET_MASK_INPUT, "submit") => state.focused_input = NODE_NET_GW_INPUT,
                (NODE_NET_GW_INPUT, "focus" | "click") => state.focused_input = NODE_NET_GW_INPUT,
                (NODE_NET_GW_INPUT, "set_value") => {
                    state.focused_input = NODE_NET_GW_INPUT;
                    state.net_gw_input = String::from(arg);
                }
                (NODE_NET_GW_INPUT, "submit") => state.focused_input = NODE_NET_DNS_INPUT,
                (NODE_NET_DNS_INPUT, "focus" | "click") => state.focused_input = NODE_NET_DNS_INPUT,
                (NODE_NET_DNS_INPUT, "set_value") => {
                    state.focused_input = NODE_NET_DNS_INPUT;
                    state.net_dns_input = String::from(arg);
                }
                (NODE_NET_DNS_INPUT, "submit") | (NODE_BTN_NET_APPLY_STATIC, "click") => {
                    apply_static_net(bus, &mut state);
                }
                (NODE_BTN_NET_DHCP, "click") => {
                    begin_dhcp_ui(&mut state);
                    push_scene(bus, window_id, &mut state, client_w, client_h)?;
                    start_dhcp_rpc(bus, &mut state);
                    break;
                }
                (NODE_BTN_NET_SYNC_NTP, "click") => {
                    sync_ntp_clock(bus, &mut state);
                }
                (NODE_BTN_SSH_TOGGLE, "click") => {
                    toggle_ssh(bus, &mut state);
                }
                (NODE_BTN_SWITCH_USER, "click") | (NODE_BTN_LOGOUT, "click") => {
                    if logout_session(bus, &mut state) {
                        let _ = bus.call(&rbus_req(
                            "ui",
                            "close",
                            "service:ui",
                            vec![(String::from("window_id"), Value::U64(window_id))],
                        ));
                        should_close = true;
                        break;
                    }
                }
                (NODE_NEW_USER_INPUT, "focus" | "click") => {
                    state.focused_input = NODE_NEW_USER_INPUT;
                }
                (NODE_NEW_USER_INPUT, "set_value") => {
                    state.focused_input = NODE_NEW_USER_INPUT;
                    state.new_user_name = String::from(arg);
                }
                (NODE_NEW_USER_INPUT, "submit") => {
                    state.focused_input = NODE_NEW_USER_PASS_INPUT;
                }
                (NODE_NEW_USER_PASS_INPUT, "focus" | "click") => {
                    state.focused_input = NODE_NEW_USER_PASS_INPUT;
                }
                (NODE_NEW_USER_PASS_INPUT, "set_value") => {
                    state.focused_input = NODE_NEW_USER_PASS_INPUT;
                    state.new_user_pass = String::from(arg);
                }
                (NODE_BTN_ROLE_TOGGLE, "click") => {
                    state.new_user_role = if state.new_user_role == "admin" {
                        String::from("standard")
                    } else {
                        String::from("admin")
                    };
                    state.status_line = format!("New user role set to {}", state.new_user_role);
                }
                (NODE_NEW_USER_PASS_INPUT, "submit") | (NODE_BTN_CREATE_USER, "click") => {
                    create_user(bus, &mut state);
                }
                (NODE_BTN_DELETE_USER, "click") => {
                    delete_selected_user(bus, &mut state);
                }
                (NODE_BTN_REFRESH_USERS, "click") => {
                    refresh_state(bus, &mut state);
                    state.status_line = String::from("Refreshed users and device state");
                }
                (NODE_BTN_EJECT_USB, "click") => {
                    eject_usb(bus, &mut state);
                }
                (id, "click")
                    if (NODE_USER_ROW_BASE..NODE_USER_ROW_BASE + MAX_VISIBLE_USERS as u64)
                        .contains(&id) =>
                {
                    let idx = (id - NODE_USER_ROW_BASE) as usize;
                    if let Some(acct) = state.users.get(idx) {
                        state.selected_user = acct.username.clone();
                        state.status_line = format!("Selected {} ({})", acct.username, acct.role);
                    }
                }
                _ => {}
            }
        }

        if should_close {
            break;
        }
        if handled_any {
            push_scene(bus, window_id, &mut state, client_w, client_h)?;
            continue;
        }

        idle_polls += 1;
        let mut async_dirty = false;
        if state.wifi_flow.has_active_job() {
            state.wifi_flow.poll_tick_accum = state.wifi_flow.poll_tick_accum.saturating_add(1);
            if state.wifi_flow.poll_tick_accum >= wifi_flow::ASYNC_POLL_INTERVAL_TICKS {
                state.wifi_flow.poll_tick_accum = 0;
                if wifi_flow::poll_active_async_jobs(bus, &mut state) {
                    async_dirty = true;
                }
            }
        } else if cfg.max_idle_polls == 0
            && state.active_tab == SettingsTab::Wifi
            && state.wifi_dd_agent_ready
            && state.wifi_aps.is_empty()
            && !state.wifi_flow.auto_scan_triggered
        {
            state.wifi_flow.auto_scan_triggered = true;
            begin_wifi_scan_ui(&mut state);
            push_scene(bus, window_id, &mut state, client_w, client_h)?;
            start_wifi_scan_rpc(bus, &mut state);
            async_dirty = true;
        }
        if state.power.mic_capturing
            && idle_polls.is_multiple_of(4)
            && poll_mic_capture(bus, &mut state)
        {
            async_dirty = true;
        }
        if state.updates.ota_running
            && idle_polls.is_multiple_of(wifi_flow::ASYNC_POLL_INTERVAL_TICKS)
            && poll_ota_update(bus, &mut state)
        {
            async_dirty = true;
        }
        if async_dirty {
            push_scene(bus, window_id, &mut state, client_w, client_h)?;
        }
        if cfg.max_idle_polls > 0 && idle_polls >= cfg.max_idle_polls {
            let _ = bus.call(&rbus_req(
                "ui",
                "close",
                "service:ui",
                vec![(String::from("window_id"), Value::U64(window_id))],
            ));
            break;
        }
        bus.sleep_briefly();
    }

    Ok(())
}

fn push_scene(
    bus: &mut impl SettingsBus,
    window_id: u64,
    state: &mut SettingsState,
    client_w: u64,
    client_h: u64,
) -> Result<(), &'static str> {
    sync_tab_scroll_metrics(state, client_w, client_h);
    if state.active_tab == SettingsTab::General {
        let (br, vol) = general_slider_tracks(state, client_w, client_h);
        state.power.last_brightness_track = br;
        state.power.last_volume_track = vol;
    }
    let (nodes, cmds) = build_scene_client(state, client_w, client_h);
    let resp = bus
        .call(&rbus_req(
            "ui",
            "set_scene",
            "service:ui",
            vec![
                (String::from("window_id"), Value::U64(window_id)),
                (String::from("nodes"), Value::List(nodes)),
                (String::from("cmds"), Value::List(cmds)),
            ],
        ))
        .map_err(|_| "scene_failed")?;
    if resp.status.is_err() {
        return Err("scene_denied");
    }
    state.wifi_flow.clear_focus_request();
    Ok(())
}
