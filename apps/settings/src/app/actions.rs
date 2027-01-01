// SPDX-License-Identifier: Apache-2.0
//! Interactive Settings action handlers over scoped `RBus`.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::{
    rbus::Value,
    ui_kit::{AccentKind, ThemePack, parse_shell_config, set_shell_config_request},
};

use super::{
    NODE_BTN_BROWSER_AUTO, NODE_BTN_BROWSER_FIREFOX, NODE_BTN_BROWSER_LITE, NODE_BTN_HW_FB_AUDIO,
    NODE_BTN_HW_FB_INPUT, NODE_BTN_HW_FB_NET, NODE_BTN_HW_FB_STORAGE,
    NODE_BTN_HW_MODE_CONSOLIDATED, NODE_BTN_HW_MODE_STRICT, NODE_BTN_HW_PCI_NEXT,
    NODE_BTN_HW_PCI_PREV, NODE_BTN_HW_REFRESH, NODE_BTN_HW_RESTART, SettingsBus, SettingsState,
    SettingsTab, apply_hardware_payload, rbus_req, refresh_hardware, refresh_users,
};

pub(super) fn set_keymap(bus: &mut impl SettingsBus, state: &mut SettingsState, layout: &str) {
    match bus.call(&rbus_req(
        "ui",
        "keymap",
        "service:ui",
        vec![(String::from("layout"), Value::Str(String::from(layout)))],
    )) {
        Ok(resp) if resp.status.is_ok() => {
            state.keymap = String::from(layout);
            state.status_line = format!("Keymap set to {}", layout.to_ascii_uppercase());
        }
        _ => {
            state.status_line = String::from("Failed to switch keymap");
        }
    }
}

fn accent_wire_name(accent: AccentKind) -> &'static str {
    match accent {
        AccentKind::Copper => "ember",
        AccentKind::Azure => "azure",
        AccentKind::Emerald => "emerald",
        AccentKind::Amethyst => "amethyst",
        AccentKind::Graphite => "graphite",
    }
}

fn apply_shell_config_payload(state: &mut SettingsState, payload: &Value) {
    if payload.as_map().is_none() {
        return;
    }
    let dark = state.shell_theme.dark;
    let mut snap = parse_shell_config(payload);
    if payload.get("theme").and_then(Value::as_str).is_none() {
        snap.dark = dark;
    }
    if let Some(layout) = payload.get("layout").and_then(Value::as_str) {
        snap.layout_mode = String::from(layout);
    }
    if let Some(topbar) = payload.get("topbar").and_then(Value::as_str) {
        snap.top_bar_mode = String::from(topbar);
    }
    if let Some(ctrl) = payload.get("controls").and_then(Value::as_str) {
        snap.controls_side = String::from(ctrl);
    }
    state.shell_theme = snap;
}

pub(super) fn set_theme(bus: &mut impl SettingsBus, state: &mut SettingsState, mode: &str) {
    let theme_resp = bus.call(&rbus_req(
        "ui",
        "theme",
        "service:ui",
        vec![(String::from("mode"), Value::Str(String::from(mode)))],
    ));
    let shell_resp = bus.call(&set_shell_config_request(vec![(
        String::from("theme"),
        Value::Str(String::from(mode)),
    )]));
    if matches!(&theme_resp, Ok(r) if r.status.is_ok())
        || matches!(&shell_resp, Ok(r) if r.status.is_ok())
    {
        state.theme = String::from(mode);
        state.shell_theme.dark = !mode.eq_ignore_ascii_case("light");
        if let Ok(r) = &shell_resp
            && r.status.is_ok()
        {
            apply_shell_config_payload(state, &r.payload);
        }
        state.status_line = format!("Theme switched to {} & saved", mode.to_ascii_uppercase());
    } else {
        state.status_line = String::from("Failed to switch theme");
    }
}

pub(super) fn set_shell_theme_pack(
    bus: &mut impl SettingsBus,
    state: &mut SettingsState,
    pack: ThemePack,
) {
    let mode = if pack.is_dark() { "dark" } else { "light" };
    let mut cfg_args = vec![(
        String::from("theme_pack"),
        Value::Str(String::from(pack.as_str())),
    )];
    let paired_accent = if !state.accent_user_picked {
        match pack {
            ThemePack::TokyoNight => Some(AccentKind::Amethyst),
            ThemePack::Obsidian | ThemePack::Alabaster => Some(AccentKind::Azure),
            _ => None,
        }
    } else {
        None
    };
    if let Some(acc) = paired_accent {
        cfg_args.push((
            String::from("accent"),
            Value::Str(String::from(accent_wire_name(acc))),
        ));
    }
    let resp = bus.call(&set_shell_config_request(cfg_args));
    let _ = bus.call(&rbus_req(
        "ui",
        "theme",
        "service:ui",
        vec![(String::from("mode"), Value::Str(String::from(mode)))],
    ));
    match resp {
        Ok(r) if r.status.is_ok() => {
            state.shell_theme.theme_pack = pack;
            state.shell_theme.dark = pack.is_dark();
            state.theme = String::from(mode);
            apply_shell_config_payload(state, &r.payload);
            state.shell_theme.theme_pack = pack;
            state.shell_theme.dark = pack.is_dark();
            state.theme = String::from(mode);
            if let Some(acc) = paired_accent {
                state.shell_theme.accent = acc;
            }
            state.status_line = format!("Theme pack set to {}", pack.label());
        }
        _ => {
            state.shell_theme.theme_pack = pack;
            state.shell_theme.dark = pack.is_dark();
            state.theme = String::from(mode);
            if let Some(acc) = paired_accent {
                state.shell_theme.accent = acc;
            }
            state.status_line = format!("Theme pack switched to {}", pack.label());
        }
    }
}

pub(super) fn set_shell_accent(
    bus: &mut impl SettingsBus,
    state: &mut SettingsState,
    accent: AccentKind,
) {
    state.accent_user_picked = true;
    let wire = accent_wire_name(accent);
    match bus.call(&set_shell_config_request(vec![(
        String::from("accent"),
        Value::Str(String::from(wire)),
    )])) {
        Ok(resp) if resp.status.is_ok() => {
            state.shell_theme.accent = accent;
            apply_shell_config_payload(state, &resp.payload);
            state.shell_theme.accent = accent;
            state.status_line = format!("Accent set to {}", accent.label());
        }
        _ => {
            state.status_line = String::from("Failed to update accent");
        }
    }
}

pub(super) fn set_shell_wallpaper(
    bus: &mut impl SettingsBus,
    state: &mut SettingsState,
    wallpaper: &str,
) {
    match bus.call(&set_shell_config_request(vec![(
        String::from("wallpaper"),
        Value::Str(String::from(wallpaper)),
    )])) {
        Ok(resp) if resp.status.is_ok() => {
            state.shell_theme.wallpaper = String::from(wallpaper);
            apply_shell_config_payload(state, &resp.payload);
            state.shell_theme.wallpaper = String::from(wallpaper);
            state.status_line = format!("Wallpaper set to {}", wallpaper.to_ascii_uppercase());
        }
        _ => {
            state.status_line = String::from("Failed to update wallpaper");
        }
    }
}

pub(super) fn set_shell_layout(
    bus: &mut impl SettingsBus,
    state: &mut SettingsState,
    layout: &str,
) {
    match bus.call(&set_shell_config_request(vec![(
        String::from("layout"),
        Value::Str(String::from(layout)),
    )])) {
        Ok(resp) if resp.status.is_ok() => {
            state.shell_theme.layout_mode = String::from(layout);
            apply_shell_config_payload(state, &resp.payload);
            state.shell_theme.layout_mode = String::from(layout);
            state.status_line = format!(
                "Shell layout: {}",
                if layout == "taskbar" {
                    "Full Taskbar"
                } else {
                    "Floating Dock"
                }
            );
        }
        _ => {
            state.status_line = String::from("Failed to update shell layout");
        }
    }
}

pub(super) fn set_shell_topbar(
    bus: &mut impl SettingsBus,
    state: &mut SettingsState,
    topbar: &str,
) {
    match bus.call(&set_shell_config_request(vec![(
        String::from("topbar"),
        Value::Str(String::from(topbar)),
    )])) {
        Ok(resp) if resp.status.is_ok() => {
            state.shell_theme.top_bar_mode = String::from(topbar);
            apply_shell_config_payload(state, &resp.payload);
            state.shell_theme.top_bar_mode = String::from(topbar);
            state.status_line = format!("Top bar mode: {topbar}");
        }
        _ => {
            state.status_line = String::from("Failed to update top bar mode");
        }
    }
}

pub(super) fn set_shell_controls(
    bus: &mut impl SettingsBus,
    state: &mut SettingsState,
    controls: &str,
) {
    match bus.call(&set_shell_config_request(vec![(
        String::from("controls"),
        Value::Str(String::from(controls)),
    )])) {
        Ok(resp) if resp.status.is_ok() => {
            state.shell_theme.controls_side = String::from(controls);
            apply_shell_config_payload(state, &resp.payload);
            state.shell_theme.controls_side = String::from(controls);
            state.status_line = format!("Window controls: {controls}");
        }
        _ => {
            state.status_line = String::from("Failed to update window controls");
        }
    }
}

pub(super) fn set_display_mode(
    bus: &mut impl SettingsBus,
    state: &mut SettingsState,
    width: u64,
    height: u64,
) {
    match bus.call(&rbus_req(
        "ui",
        "set_display_mode",
        "service:ui",
        vec![
            (String::from("width"), Value::U64(width)),
            (String::from("height"), Value::U64(height)),
        ],
    )) {
        Ok(resp) if resp.status.is_ok() => {
            let aw = resp
                .payload
                .get("width")
                .and_then(Value::as_u64)
                .unwrap_or(width);
            let ah = resp
                .payload
                .get("height")
                .and_then(Value::as_u64)
                .unwrap_or(height);
            state.display_width = aw;
            state.display_height = ah;
            state.status_line = format!("Display resolution switched to {aw}x{ah}");
        }
        Ok(resp) => {
            let detail = resp
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("requires virtio-gpu");
            state.status_line = format!("Display mode unchanged ({detail})");
        }
        Err(_) => {
            state.status_line = String::from("Display mode IPC error");
        }
    }
}

pub(super) fn set_timezone(
    bus: &mut impl SettingsBus,
    state: &mut SettingsState,
    tz: &str,
    offset_min: &str,
) {
    match bus.call(&rbus_req(
        "sys",
        "set_timezone",
        "service:sys",
        vec![
            (String::from("timezone"), Value::Str(String::from(tz))),
            (
                String::from("tz_offset_min"),
                Value::Str(String::from(offset_min)),
            ),
        ],
    )) {
        Ok(resp) if resp.status.is_ok() => {
            state.timezone = String::from(tz);
            state.status_line = format!("Timezone set to {tz}");
        }
        _ => {
            state.status_line = String::from("Failed to update timezone");
        }
    }
}

pub(super) fn set_volume(bus: &mut impl SettingsBus, state: &mut SettingsState, level: u64) {
    match bus.call(&rbus_req(
        "audio",
        "volume",
        "service:audio",
        vec![(String::from("level"), Value::U64(level))],
    )) {
        Ok(resp) if resp.status.is_ok() => {
            state.audio_available = true;
            state.volume = resp
                .payload
                .get("volume")
                .and_then(Value::as_u64)
                .unwrap_or(level);
            state.status_line = format!("Volume set to {}%", state.volume);
        }
        _ => {
            state.status_line = String::from("Audio unavailable");
        }
    }
}

pub(super) fn play_test_tone(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    match bus.call(&rbus_req(
        "audio",
        "tone",
        "service:audio",
        vec![
            (String::from("freq_hz"), Value::U64(440)),
            (String::from("duration_ms"), Value::U64(80)),
        ],
    )) {
        Ok(resp) if resp.status.is_ok() => {
            state.audio_available = true;
            state.tones = resp
                .payload
                .get("tones")
                .and_then(Value::as_u64)
                .unwrap_or(state.tones + 1);
            state.status_line = format!("Played 440Hz tone (total={})", state.tones);
        }
        _ => {
            state.status_line = String::from("Audio tone failed");
        }
    }
}

pub(super) fn unlock_vault(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    if state.passphrase.is_empty() {
        state.status_line = String::from("Enter a passphrase first");
        return;
    }
    match bus.call(&rbus_req(
        "vfs",
        "vault_unlock",
        "/vault",
        vec![(
            String::from("passphrase"),
            Value::Str(state.passphrase.clone()),
        )],
    )) {
        Ok(resp) if resp.status.is_ok() => {
            state.vault_unlocked = true;
            state.passphrase.clear();
            state.status_line = String::from("Vault unlocked at /vault");
        }
        Ok(resp) => {
            let err = resp.status.err().map_or("failed", |e| e.as_str());
            state.status_line = format!("Vault unlock rejected: {err}");
        }
        Err(_) => {
            state.status_line = String::from("Vault unlock IPC error");
        }
    }
}

pub(super) fn lock_vault(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    match bus.call(&rbus_req("vfs", "vault_lock", "/vault", Vec::new())) {
        Ok(resp) if resp.status.is_ok() => {
            state.vault_unlocked = false;
            state.status_line = String::from("Vault locked and persisted");
        }
        _ => {
            state.status_line = String::from("Vault lock failed");
        }
    }
}

pub(super) fn update_password(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    if state.new_pass.is_empty() {
        state.status_line = String::from("Enter a new password first");
        return;
    }
    let mut args = vec![
        (String::from("username"), Value::Str(state.username.clone())),
        (
            String::from("new_password"),
            Value::Str(state.new_pass.clone()),
        ),
    ];
    if !state.old_pass.is_empty() {
        args.push((
            String::from("old_password"),
            Value::Str(state.old_pass.clone()),
        ));
    }
    let resp = bus.call(&rbus_req(
        "session",
        "set_password",
        "service:session",
        args,
    ));
    state.old_pass.clear();
    state.new_pass.clear();
    match resp {
        Ok(r) if r.status.is_ok() => {
            state.status_line =
                format!("Password updated for {} (/etc/shadow.cfg)", state.username);
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
            state.status_line = format!("Password update rejected: {detail}");
        }
        Err(_) => {
            state.status_line = String::from("Password update IPC error");
        }
    }
}

pub(super) fn create_user(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    let uname = state.new_user_name.trim();
    if uname.is_empty() || state.new_user_pass.is_empty() {
        state.status_line = String::from("Enter username and password first");
        return;
    }
    let username = String::from(uname);
    let role = state.new_user_role.clone();
    let resp = bus.call(&rbus_req(
        "session",
        "create_user",
        "service:session",
        vec![
            (String::from("username"), Value::Str(username.clone())),
            (
                String::from("password"),
                Value::Str(state.new_user_pass.clone()),
            ),
            (String::from("role"), Value::Str(role.clone())),
        ],
    ));
    state.new_user_pass.clear();
    match resp {
        Ok(r) if r.status.is_ok() => {
            state.new_user_name.clear();
            state.selected_user = username.clone();
            refresh_users(bus, state);
            state.status_line = format!("Created user {username} ({role})");
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
            state.status_line = format!("Create user rejected: {detail}");
        }
        Err(_) => {
            state.status_line = String::from("Create user IPC error");
        }
    }
}

pub(super) fn delete_selected_user(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    if state.selected_user.is_empty() {
        state.status_line = String::from("Select an account to delete first");
        return;
    }
    let target = state.selected_user.clone();
    match bus.call(&rbus_req(
        "session",
        "delete_user",
        "service:session",
        vec![(String::from("username"), Value::Str(target.clone()))],
    )) {
        Ok(r) if r.status.is_ok() => {
            refresh_users(bus, state);
            state.status_line = format!("Deleted user {target}");
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
            state.status_line = format!("Delete user rejected: {detail}");
        }
        Err(_) => {
            state.status_line = String::from("Delete user IPC error");
        }
    }
}

pub(super) fn logout_session(bus: &mut impl SettingsBus, state: &mut SettingsState) -> bool {
    match bus.call(&rbus_req(
        "session",
        "logout",
        "service:session",
        Vec::new(),
    )) {
        Ok(r) if r.status.is_ok() => {
            state.status_line = String::from("Logging out to Switch User...");
            true
        }
        _ => {
            state.status_line = String::from("Logout failed");
            false
        }
    }
}

pub(super) fn eject_usb(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    match bus.call(&rbus_req("sys", "eject_usb", "service:sys", Vec::new())) {
        Ok(r) if r.status.is_ok() => {
            state.usb_mounted = false;
            state.status_line = String::from("Requested safe unmount of /mnt/usb");
        }
        _ => {
            state.status_line = String::from("USB eject request failed");
        }
    }
}

pub(super) fn set_hw_mode(bus: &mut impl SettingsBus, state: &mut SettingsState, mode: &str) {
    match bus.call(&rbus_req(
        "sys",
        "set_driver_domain_policy",
        "service:sys",
        vec![(String::from("mode"), Value::Str(String::from(mode)))],
    )) {
        Ok(r) if r.status.is_ok() => {
            apply_hardware_payload(state, &r.payload);
            if r.payload.get("mode").and_then(Value::as_str).is_none() {
                state.hardware.mode = String::from(mode);
            }
            let reboot = r
                .payload
                .get("reboot_required")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            state.hardware.reboot_required = reboot;
            state.status_line = if reboot {
                format!(
                    "Driver-domain mode set to {} (effective: {}; reboot required)",
                    state.hardware.mode, state.hardware.effective_mode
                )
            } else {
                format!(
                    "Driver-domain mode set to {} (effective: {})",
                    state.hardware.mode, state.hardware.effective_mode
                )
            };
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
            state.status_line = format!("Driver-domain mode rejected: {detail}");
        }
        Err(_) => {
            state.status_line = String::from("Driver-domain mode IPC error");
        }
    }
}

pub(super) fn cycle_hw_fallback(
    bus: &mut impl SettingsBus,
    state: &mut SettingsState,
    subsys: &str,
) {
    let (current, arg_key, label) = match subsys {
        "net" => (state.hardware.net_fallback.as_str(), "net_fallback", "Net"),
        "storage" => (
            state.hardware.storage_fallback.as_str(),
            "storage_fallback",
            "Storage",
        ),
        "audio" => (
            state.hardware.audio_fallback.as_str(),
            "audio_fallback",
            "Audio",
        ),
        "input" => (
            state.hardware.input_fallback.as_str(),
            "input_fallback",
            "Touchpad",
        ),
        _ => return,
    };
    let next = match current {
        "auto" => "always",
        "always" => "off",
        _ => "auto",
    };
    match bus.call(&rbus_req(
        "sys",
        "set_driver_domain_policy",
        "service:sys",
        vec![(String::from(arg_key), Value::Str(String::from(next)))],
    )) {
        Ok(r) if r.status.is_ok() => {
            apply_hardware_payload(state, &r.payload);
            match subsys {
                "net" if r.payload.get("net_fallback").is_none() => {
                    state.hardware.net_fallback = String::from(next);
                }
                "storage" if r.payload.get("storage_fallback").is_none() => {
                    state.hardware.storage_fallback = String::from(next);
                }
                "audio" if r.payload.get("audio_fallback").is_none() => {
                    state.hardware.audio_fallback = String::from(next);
                }
                "input" if r.payload.get("input_fallback").is_none() => {
                    state.hardware.input_fallback = String::from(next);
                }
                _ => {}
            }
            let reboot = r
                .payload
                .get("reboot_required")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            state.hardware.reboot_required = reboot;
            state.status_line = if reboot {
                format!("{label} fallback set to {next} (reboot required)")
            } else {
                format!("{label} fallback set to {next}")
            };
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
            state.status_line = format!("{label} fallback rejected: {detail}");
        }
        Err(_) => {
            state.status_line = format!("{label} fallback IPC error");
        }
    }
}

pub(super) fn hw_restart_vm(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    match bus.call(&rbus_req("net", "wifi_restart", "service:net", Vec::new())) {
        Ok(r) if r.status.is_ok() => {
            let flr = r
                .payload
                .get("flr_performed")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let count = r
                .payload
                .get("restart_count")
                .and_then(Value::as_u64)
                .unwrap_or(state.hardware.restart_count.saturating_add(1));
            refresh_hardware(bus, state);
            state.hardware.restart_count = state.hardware.restart_count.max(count);
            state.status_line = format!(
                "Driver-domain VM restarted (FLR: {}, restarts: {})",
                if flr { "OK" } else { "skipped" },
                state.hardware.restart_count
            );
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
            state.status_line = format!("Driver-domain VM restart rejected: {detail}");
        }
        Err(_) => {
            state.status_line = String::from("Driver-domain VM restart IPC error");
        }
    }
}

pub(super) fn refresh_apps_status(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    if let Ok(resp) = bus.call(&rbus_req("apps", "status", "service:apps", Vec::new()))
        && resp.status.is_ok()
    {
        super::apply_apps_status_payload(state, &resp.payload);
    }
}

pub(super) fn set_default_browser(
    bus: &mut impl SettingsBus,
    state: &mut SettingsState,
    mode: &str,
) {
    match bus.call(&rbus_req(
        "apps",
        "set_config",
        "service:apps",
        vec![(
            String::from("default_browser"),
            Value::Str(String::from(mode)),
        )],
    )) {
        Ok(resp) if resp.status.is_ok() => {
            let saved = String::from(
                resp.payload
                    .get("default_browser")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(mode),
            );
            state.default_browser = saved.clone();
            state.compat.default_browser = saved.clone();
            refresh_apps_status(bus, state);
            state.default_browser = saved.clone();
            state.compat.default_browser = saved.clone();
            if saved == "browser-tab" {
                state.effective_browser = String::from("browser-tab");
                state.compat.effective_browser = String::from("browser-tab");
            }
            let label = match saved.as_str() {
                "firefox" => "Firefox",
                "browser-tab" => "Lite",
                _ => "Auto (Firefox)",
            };
            state.status_line = format!("Default browser set to {label}");
        }
        Ok(resp) => {
            let detail = resp
                .payload
                .get("error")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| resp.status.err().map_or("denied", |e| e.as_str()));
            state.status_line = format!("Default browser rejected: {detail}");
        }
        Err(_) => {
            state.status_line = String::from("Default browser IPC error");
        }
    }
}

pub(super) fn handle_browser_click(
    node_id: u64,
    bus: &mut impl SettingsBus,
    state: &mut SettingsState,
) -> bool {
    if state.active_tab != SettingsTab::General {
        return false;
    }
    match node_id {
        NODE_BTN_BROWSER_AUTO => set_default_browser(bus, state, "auto"),
        NODE_BTN_BROWSER_FIREFOX => set_default_browser(bus, state, "firefox"),
        NODE_BTN_BROWSER_LITE => set_default_browser(bus, state, "browser-tab"),
        _ => return false,
    }
    true
}

pub(super) fn handle_hardware_click(
    node_id: u64,
    bus: &mut impl SettingsBus,
    state: &mut SettingsState,
) -> bool {
    if state.active_tab != SettingsTab::Hardware {
        return false;
    }
    match node_id {
        NODE_BTN_HW_MODE_CONSOLIDATED => set_hw_mode(bus, state, "consolidated"),
        NODE_BTN_HW_MODE_STRICT => set_hw_mode(bus, state, "strict"),
        NODE_BTN_HW_RESTART => hw_restart_vm(bus, state),
        NODE_BTN_HW_REFRESH => {
            refresh_hardware(bus, state);
            state.status_line = String::from("Refreshed hardware & driver domains");
        }
        NODE_BTN_HW_FB_NET => cycle_hw_fallback(bus, state, "net"),
        NODE_BTN_HW_FB_STORAGE => cycle_hw_fallback(bus, state, "storage"),
        NODE_BTN_HW_FB_AUDIO => cycle_hw_fallback(bus, state, "audio"),
        NODE_BTN_HW_FB_INPUT => cycle_hw_fallback(bus, state, "input"),
        NODE_BTN_HW_PCI_PREV => {
            state.hardware.prev_page();
            state.status_line = format!(
                "PCIe inventory page {}/{}",
                state.hardware.pci_page + 1,
                state.hardware.total_pages()
            );
        }
        NODE_BTN_HW_PCI_NEXT => {
            state.hardware.next_page();
            state.status_line = format!(
                "PCIe inventory page {}/{}",
                state.hardware.pci_page + 1,
                state.hardware.total_pages()
            );
        }
        _ => return false,
    }
    true
}

/// Synchronizes `state.focused_input` with compositor `focus_changed` and `window_blur` events
/// so stale dual focus rings never remain on blurred text inputs.
pub(super) fn apply_focus_event(state: &mut SettingsState, action: &str, arg: &str) {
    if action == "window_blur" {
        state.focused_input = 0;
        state.wifi_flow.clear_focus_request();
        return;
    }
    if action != "focus_changed" {
        return;
    }
    let fid = arg.trim().parse::<u64>().unwrap_or(0);
    state.focused_input = match fid {
        super::NODE_VAULT_INPUT
        | super::NODE_OLD_PASS_INPUT
        | super::NODE_NEW_PASS_INPUT
        | super::NODE_NEW_USER_INPUT
        | super::NODE_NEW_USER_PASS_INPUT
        | super::NODE_NET_HOST_INPUT
        | super::NODE_NET_PORT_INPUT
        | super::NODE_NET_IP_INPUT
        | super::NODE_NET_MASK_INPUT
        | super::NODE_NET_GW_INPUT
        | super::NODE_NET_DNS_INPUT
        | super::NODE_WIFI_SSID_INPUT
        | super::NODE_WIFI_PASS_INPUT
        | super::NODE_BTN_WIFI_CONNECT
        | super::NODE_OTA_HOST_INPUT => fid,
        _ => 0,
    };
}

/// Synchronizes the active tab's [`ScrollState`] content/viewport metrics for `(client_w, client_h)`.
pub(super) fn sync_tab_scroll_metrics(state: &mut SettingsState, client_w: u64, client_h: u64) {
    let lay = super::scene_v6::SettingsV6Layout::from_client(client_w, client_h);
    let content_h = match state.active_tab {
        SettingsTab::General => super::scene_general_v6::GENERAL_CONTENT_H,
        SettingsTab::Appearance => super::scene_appearance::APPEARANCE_CONTENT_H,
        SettingsTab::Users => super::scene_tabs::USERS_CONTENT_H,
        SettingsTab::Network => super::scene_tabs::NETWORK_CONTENT_H,
        SettingsTab::Hardware => super::scene_hardware::HARDWARE_CONTENT_H,
        SettingsTab::Compat => super::scene_compat::COMPAT_CONTENT_H,
        SettingsTab::Updates => super::scene_updates::UPDATES_CONTENT_H,
        _ => lay.viewport.h,
    };
    let tab_idx = super::wifi_flow::tab_index(state.active_tab);
    state.scroll[tab_idx].set_metrics(lay.viewport.w, content_h, lay.viewport.w, lay.viewport.h);
}

/// Handles mouse-wheel `"scroll"` events: updates the active tab's [`ScrollState`] smoothly AND
/// maintains list pagination for Wi-Fi, Hardware, Compat, and Network rules.
/// Compositor convention: `delta > 0` scrolls up, `delta < 0` scrolls down.
pub(super) fn handle_scroll_event(
    state: &mut SettingsState,
    arg: &str,
    client_w: u64,
    client_h: u64,
) {
    let delta = arg.trim().parse::<i64>().unwrap_or(0);
    if delta == 0 {
        return;
    }
    sync_tab_scroll_metrics(state, client_w, client_h);
    let forward = delta < 0;
    let tab_idx = super::wifi_flow::tab_index(state.active_tab);
    let _ = state.scroll[tab_idx].handle_scroll_action("scroll", arg, 44);
    match state.active_tab {
        SettingsTab::Wifi => {
            let per_page = super::scene_wifi::wifi_rows_per_page(state, client_w, client_h);
            let pages = super::wifi_flow::total_pages(state.wifi_aps.len(), per_page);
            if forward && state.wifi_flow.wifi_page + 1 < pages {
                state.wifi_flow.wifi_page += 1;
            } else if !forward {
                state.wifi_flow.wifi_page = state.wifi_flow.wifi_page.saturating_sub(1);
            }
        }
        SettingsTab::Hardware => {
            if forward {
                state.hardware.next_page();
            } else {
                state.hardware.prev_page();
            }
        }
        SettingsTab::Compat => {
            if state.compat.app_total_pages() > 1 {
                state.compat.step_app_page(forward);
            } else if state.compat.prefix_total_pages() > 1 {
                state.compat.step_prefix_page(forward);
            }
        }
        SettingsTab::Network => {
            let pages =
                super::wifi_flow::total_pages(state.net_rules.len(), super::MAX_VISIBLE_NET_RULES);
            if forward && state.wifi_flow.net_rules_page + 1 < pages {
                state.wifi_flow.net_rules_page += 1;
            } else if !forward {
                state.wifi_flow.net_rules_page = state.wifi_flow.net_rules_page.saturating_sub(1);
            }
        }
        _ => {}
    }
}
