// SPDX-License-Identifier: Apache-2.0
//! Interactive Settings action handlers over scoped `RBus`.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::{
    rbus::Value,
    ui_kit::{AccentKind, parse_shell_config, set_shell_config_request},
};

use super::{
    NODE_BTN_BROWSER_AUTO, NODE_BTN_BROWSER_FIREFOX, NODE_BTN_BROWSER_LITE, NODE_BTN_HW_FB_AUDIO,
    NODE_BTN_HW_FB_INPUT, NODE_BTN_HW_FB_NET, NODE_BTN_HW_FB_STORAGE,
    NODE_BTN_HW_MODE_CONSOLIDATED, NODE_BTN_HW_MODE_STRICT, NODE_BTN_HW_PCI_NEXT,
    NODE_BTN_HW_PCI_PREV, NODE_BTN_HW_REFRESH, NODE_BTN_HW_RESTART, SettingsBus, SettingsState,
    SettingsTab, apply_bt_scan_payload, apply_bt_status_payload, apply_hardware_payload, rbus_req,
    refresh_bt, refresh_hardware, refresh_network, refresh_ssh, refresh_users, refresh_wifi,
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

pub(super) fn set_shell_accent(
    bus: &mut impl SettingsBus,
    state: &mut SettingsState,
    accent: AccentKind,
) {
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

fn is_ipv4_literal(s: &str) -> bool {
    let mut parts = s.split('.');
    for _ in 0..4 {
        let Some(p) = parts.next() else {
            return false;
        };
        if p.parse::<u8>().is_err() {
            return false;
        }
    }
    parts.next().is_none()
}

pub(super) fn set_net_profile(
    bus: &mut impl SettingsBus,
    state: &mut SettingsState,
    profile: &str,
) {
    match bus.call(&rbus_req(
        "net",
        "set_profile",
        "service:net",
        vec![(String::from("profile"), Value::Str(String::from(profile)))],
    )) {
        Ok(r) if r.status.is_ok() => {
            refresh_network(bus, state);
            state.status_line = format!("Firewall profile set to {profile}");
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
            state.status_line = format!("Profile change rejected: {detail}");
        }
        Err(_) => {
            state.status_line = String::from("Network profile IPC error");
        }
    }
}

pub(super) fn add_net_rule(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    let target = state.net_host_input.trim();
    if target.is_empty() {
        state.status_line = String::from("Enter a host, IP, or * first");
        return;
    }
    let port_raw = state.net_port_input.trim();
    let port: u16 = if port_raw.is_empty() {
        match state.net_proto.as_str() {
            "udp" => 53,
            "tcp" => 80,
            _ => 443,
        }
    } else if let Ok(p) = port_raw.parse::<u16>()
        && p > 0
    {
        p
    } else {
        state.status_line = String::from("Enter a valid port (1-65535)");
        return;
    };
    let mut args = vec![
        (
            String::from("protocol"),
            Value::Str(state.net_proto.clone()),
        ),
        (String::from("port"), Value::U64(u64::from(port))),
    ];
    if is_ipv4_literal(target) {
        args.push((String::from("ip"), Value::Str(String::from(target))));
    } else {
        args.push((String::from("host"), Value::Str(String::from(target))));
    }
    let target_owned = String::from(target);
    let proto_owned = state.net_proto.clone();
    match bus.call(&rbus_req("net", "allow_egress", "service:net", args)) {
        Ok(r) if r.status.is_ok() => {
            state.net_host_input.clear();
            refresh_network(bus, state);
            state.status_line = format!("Allowed {proto_owned} {target_owned}:{port}");
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
            state.status_line = format!("Add rule rejected: {detail}");
        }
        Err(_) => {
            state.status_line = String::from("Add rule IPC error");
        }
    }
}

pub(super) fn clear_net_rules(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    match bus.call(&rbus_req("net", "clear_egress", "service:net", Vec::new())) {
        Ok(r) if r.status.is_ok() => {
            refresh_network(bus, state);
            state.status_line = String::from("Cleared all egress rules (default-deny)");
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
            state.status_line = format!("Clear rules rejected: {detail}");
        }
        Err(_) => {
            state.status_line = String::from("Clear rules IPC error");
        }
    }
}

pub(super) fn apply_static_net(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    let ip = state.net_ip_input.trim();
    let mask = state.net_mask_input.trim();
    let gw = state.net_gw_input.trim();
    let dns = state.net_dns_input.trim();
    if !is_ipv4_literal(ip)
        || !is_ipv4_literal(mask)
        || !is_ipv4_literal(gw)
        || !is_ipv4_literal(dns)
    {
        state.status_line = String::from("Enter valid IPv4 addresses for IP, Mask, GW, DNS");
        return;
    }
    let ip_s = String::from(ip);
    let dns_s = String::from(dns);
    match bus.call(&rbus_req(
        "net",
        "set_static",
        "service:net",
        vec![
            (String::from("ip"), Value::Str(ip_s.clone())),
            (String::from("netmask"), Value::Str(String::from(mask))),
            (String::from("gateway"), Value::Str(String::from(gw))),
            (String::from("dns"), Value::Str(dns_s.clone())),
        ],
    )) {
        Ok(r) if r.status.is_ok() => {
            refresh_network(bus, state);
            state.status_line = format!("Applied static IP {ip_s} (DNS {dns_s}) & saved");
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
            state.status_line = format!("Static IP rejected: {detail}");
        }
        Err(_) => {
            state.status_line = String::from("Static IP IPC error");
        }
    }
}

pub(super) fn renew_dhcp_net(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    match bus.call(&rbus_req("net", "dhcp", "service:net", Vec::new())) {
        Ok(r) if r.status.is_ok() => {
            state.net_ip_input.clear();
            state.net_mask_input.clear();
            state.net_gw_input.clear();
            state.net_dns_input.clear();
            refresh_network(bus, state);
            state.status_line = if state.net_dhcp {
                format!("DHCP active: IP {}", state.net_ip)
            } else {
                String::from("DHCP timed out (no router lease — check Wi-Fi or set Static IP)")
            };
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
            state.status_line = format!("DHCP renew rejected: {detail}");
        }
        Err(_) => {
            state.status_line = String::from("DHCP renew IPC error");
        }
    }
}

pub(super) fn sync_ntp_clock(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    match bus.call(&rbus_req("net", "ntp", "service:net", Vec::new())) {
        Ok(r) if r.status.is_ok() => {
            let secs = r
                .payload
                .get("unix_secs")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            refresh_network(bus, state);
            state.status_line = format!("SNTP synced (epoch={secs})");
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| r.status.err().map_or("failed", |e| e.as_str()));
            state.status_line = format!("SNTP sync failed: {detail}");
        }
        Err(_) => {
            state.status_line = String::from("SNTP sync IPC error");
        }
    }
}

pub(super) fn toggle_ssh(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    if state.ssh_enabled {
        match bus.call(&rbus_req("ssh", "disable", "service:ssh", Vec::new())) {
            Ok(r) if r.status.is_ok() => {
                refresh_ssh(bus, state);
                state.status_line = String::from("SSH Remote Access disabled");
            }
            Ok(r) => {
                let detail = r
                    .payload
                    .get("error")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
                state.status_line = format!("SSH disable rejected: {detail}");
            }
            Err(_) => {
                state.status_line = String::from("SSH disable IPC error");
            }
        }
    } else {
        let fallback_port = if (1..=65535).contains(&state.ssh_port) {
            state.ssh_port
        } else {
            22
        };
        let args = if fallback_port != 22 {
            vec![(String::from("port"), Value::U64(fallback_port))]
        } else {
            Vec::new()
        };
        match bus.call(&rbus_req("ssh", "enable", "service:ssh", args)) {
            Ok(r) if r.status.is_ok() => {
                let port = r
                    .payload
                    .get("port")
                    .and_then(Value::as_u64)
                    .filter(|&p| p > 0)
                    .unwrap_or(fallback_port);
                refresh_ssh(bus, state);
                state.status_line = format!("SSH Remote Access enabled (port {port})");
            }
            Ok(r) => {
                let detail = r
                    .payload
                    .get("error")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
                state.status_line = format!("SSH enable rejected: {detail}");
            }
            Err(_) => {
                state.status_line = String::from("SSH enable IPC error");
            }
        }
    }
}

pub(super) fn wifi_scan(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    super::refresh_wifi_with_scan(bus, state, false);
    if state.wifi_aps.is_empty() {
        state.status_line = format!(
            "Wi-Fi scan complete: 0 APs (Driver VM: {})",
            state.wifi_backend
        );
    } else {
        state.status_line = format!(
            "Wi-Fi scan found {} network(s) via {}",
            state.wifi_aps.len(),
            state.wifi_backend
        );
    }
}

pub(super) fn wifi_connect(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    let ssid = state.wifi_ssid_input.trim();
    if ssid.is_empty() {
        state.status_line = String::from("Select or enter a Wi-Fi SSID first");
        return;
    }
    let ssid_owned = String::from(ssid);
    let mut args = vec![(String::from("ssid"), Value::Str(ssid_owned.clone()))];
    if !state.wifi_pass_input.is_empty() {
        args.push((
            String::from("passphrase"),
            Value::Str(state.wifi_pass_input.clone()),
        ));
    }
    let resp = bus.call(&rbus_req("net", "wifi_connect", "service:net", args));
    state.wifi_pass_input.clear();
    match resp {
        Ok(r) if r.status.is_ok() => {
            refresh_wifi(bus, state);
            state.net_ip_input.clear();
            state.net_mask_input.clear();
            state.net_gw_input.clear();
            state.net_dns_input.clear();
            refresh_network(bus, state);
            state.status_line = if state.net_dhcp {
                format!(
                    "Connected to Wi-Fi '{}' ({}) | DHCP {}",
                    state.wifi_ssid, state.wifi_security, state.net_ip
                )
            } else {
                format!(
                    "Connected to Wi-Fi '{}' ({})",
                    state.wifi_ssid, state.wifi_security
                )
            };
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| r.status.err().map_or("failed", |e| e.as_str()));
            state.status_line = format!("Wi-Fi connect rejected: {detail}");
        }
        Err(_) => {
            state.status_line = String::from("Wi-Fi connect IPC error");
        }
    }
}

pub(super) fn wifi_disconnect(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    match bus.call(&rbus_req(
        "net",
        "wifi_disconnect",
        "service:net",
        Vec::new(),
    )) {
        Ok(r) if r.status.is_ok() => {
            refresh_wifi(bus, state);
            state.status_line = String::from("Disconnected from Wi-Fi");
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
            state.status_line = format!("Wi-Fi disconnect failed: {detail}");
        }
        Err(_) => {
            state.status_line = String::from("Wi-Fi disconnect IPC error");
        }
    }
}

pub(super) fn wifi_restart(bus: &mut impl SettingsBus, state: &mut SettingsState) {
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
                .unwrap_or(state.wifi_restart_count.saturating_add(1));
            refresh_wifi(bus, state);
            state.wifi_restart_count = state.wifi_restart_count.max(count);
            state.status_line = format!(
                "Driver VM restarted (FLR: {}, restarts: {})",
                if flr { "OK" } else { "skipped" },
                state.wifi_restart_count
            );
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
            state.status_line = format!("Driver VM restart rejected: {detail}");
        }
        Err(_) => {
            state.status_line = String::from("Driver VM restart IPC error");
        }
    }
}

pub(super) fn bt_scan(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    match bus.call(&rbus_req("net", "bt_scan", "service:net", Vec::new())) {
        Ok(r) if r.status.is_ok() => {
            apply_bt_scan_payload(state, &r.payload);
            if let Ok(st) = bus.call(&rbus_req("net", "bt_status", "service:net", Vec::new()))
                && st.status.is_ok()
            {
                apply_bt_status_payload(state, &st.payload);
            }
            if state.bt_devices.is_empty() {
                state.status_line = format!("BT scan complete: 0 devices ({})", state.bt_backend);
            } else {
                state.status_line = format!(
                    "BT scan found {} device(s) via {}",
                    state.bt_devices.len(),
                    state.bt_backend
                );
            }
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| r.status.err().map_or("failed", |e| e.as_str()));
            state.status_line = format!("BT scan rejected: {detail}");
        }
        Err(_) => {
            state.status_line = String::from("BT scan IPC error");
        }
    }
}

pub(super) fn bt_pair(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    let target_addr = if !state.bt_selected_addr.trim().is_empty() {
        String::from(state.bt_selected_addr.trim())
    } else if let Some(first) = state.bt_devices.first() {
        first.addr.clone()
    } else if !state.bt_enabled {
        String::from("00:00:00:00:00:00")
    } else {
        state.status_line = String::from("Select a Bluetooth device first");
        return;
    };
    let mut args = vec![(String::from("addr"), Value::Str(target_addr.clone()))];
    if let Some(dev) = state.bt_devices.iter().find(|d| d.addr == target_addr)
        && !dev.name.is_empty()
    {
        args.push((String::from("name"), Value::Str(dev.name.clone())));
    }
    match bus.call(&rbus_req("net", "bt_pair", "service:net", args)) {
        Ok(r) if r.status.is_ok() => {
            apply_bt_status_payload(state, &r.payload);
            refresh_bt(bus, state);
            let label = if !state.bt_paired_name.is_empty() {
                state.bt_paired_name.as_str()
            } else if !state.bt_paired_addr.is_empty() {
                state.bt_paired_addr.as_str()
            } else {
                target_addr.as_str()
            };
            state.status_line =
                format!("Paired Bluetooth '{}' ({})", label, state.bt_audio_profile);
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| r.status.err().map_or("failed", |e| e.as_str()));
            state.status_line = format!("BT pair rejected: {detail}");
        }
        Err(_) => {
            state.status_line = String::from("BT pair IPC error");
        }
    }
}

pub(super) fn bt_disconnect(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    let args = if !state.bt_paired_addr.is_empty() {
        vec![(
            String::from("addr"),
            Value::Str(state.bt_paired_addr.clone()),
        )]
    } else {
        Vec::new()
    };
    match bus.call(&rbus_req("net", "bt_disconnect", "service:net", args)) {
        Ok(r) if r.status.is_ok() => {
            apply_bt_status_payload(state, &r.payload);
            refresh_bt(bus, state);
            state.status_line = String::from("Disconnected Bluetooth device");
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
            state.status_line = format!("BT disconnect failed: {detail}");
        }
        Err(_) => {
            state.status_line = String::from("BT disconnect IPC error");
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
