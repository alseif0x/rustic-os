// SPDX-License-Identifier: Apache-2.0
//! Desktop v6 General-tab RBus handlers: OLED Brightness (`sys.backlight`), UI Zoom
//! (`ui.set_scale`), Power Profile (`sys.power_mode`), live Battery/AC/Thermal (`sys.power_info`),
//! ACPI S3 Suspend (`sys.power_sleep`), Audio Mute (`audio.mute`), and live Microphone Capture
//! (`audio.capture_*`).

#![forbid(unsafe_code)]

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::{
    rbus::Value,
    ui_kit::{SliderRow, TextFieldOutcome, TextFieldState},
};

use super::wifi_flow::set_tab_status;
use super::{
    NODE_NET_DNS_INPUT, NODE_NET_GW_INPUT, NODE_NET_HOST_INPUT, NODE_NET_IP_INPUT,
    NODE_NET_MASK_INPUT, NODE_NET_PORT_INPUT, NODE_NEW_PASS_INPUT, NODE_NEW_USER_INPUT,
    NODE_NEW_USER_PASS_INPUT, NODE_OLD_PASS_INPUT, NODE_OTA_HOST_INPUT, NODE_VAULT_INPUT,
    NODE_WIFI_PASS_INPUT, NODE_WIFI_SSID_INPUT, SettingsBus, SettingsState, rbus_req,
};

/// Refreshes live power telemetry (`sys.power_info`), display brightness (`sys.backlight`),
/// HiDPI UI zoom (`ui.a11y_status`), and microphone capture status (`audio.capture_info`).
pub fn refresh_power_and_audio_capture(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    if let Ok(resp) = bus.call(&rbus_req("sys", "power_info", "service:sys", Vec::new()))
        && resp.status.is_ok()
    {
        if let Some(v) = resp.payload.get("ac_online").and_then(Value::as_bool) {
            state.power.ac_online = v;
        }
        if let Some(v) = resp.payload.get("battery_present").and_then(Value::as_bool) {
            state.power.battery_present = v;
        }
        if let Some(v) = resp.payload.get("battery_pct").and_then(Value::as_u64) {
            state.power.battery_pct = v.min(100);
        }
        if let Some(v) = resp.payload.get("charging").and_then(Value::as_bool) {
            state.power.charging = v;
        }
        if let Some(v) = resp.payload.get("discharging").and_then(Value::as_bool) {
            state.power.discharging = v;
        }
        if let Some(v) = resp.payload.get("has_backlight").and_then(Value::as_bool) {
            state.power.has_backlight = v;
        }
        if let Some(v) = resp.payload.get("backlight_pct").and_then(Value::as_u64) {
            state.power.brightness_pct = v.clamp(15, 100);
        }
        if let Some(v) = resp.payload.get("temp_deci_c").and_then(Value::as_u64) {
            state.power.temp_deci_c = v.min(2000);
        }
        if let Some(v) = resp.payload.get("has_s3").and_then(Value::as_bool) {
            state.power.has_s3 = v;
        }
        if let Some(mode) = resp.payload.get("power_mode").and_then(Value::as_str)
            && matches!(mode, "powersave" | "balanced" | "performance")
        {
            state.power.power_mode = String::from(mode);
        }
    }

    if let Ok(resp) = bus.call(&rbus_req("ui", "a11y_status", "service:ui", Vec::new()))
        && resp.status.is_ok()
        && let Some(sc) = resp.payload.get("scale_pct").and_then(Value::as_u64)
        && matches!(sc, 100 | 125 | 150 | 200)
    {
        state.power.ui_scale_pct = sc;
    }

    if let Ok(resp) = bus.call(&rbus_req(
        "audio",
        "capture_info",
        "service:audio_capture",
        Vec::new(),
    )) && resp.status.is_ok()
    {
        state.power.mic_hw_present = resp
            .payload
            .get("hw_present")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        state.power.mic_capturing = resp
            .payload
            .get("active")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        state.power.mic_frames = resp
            .payload
            .get("frames")
            .and_then(Value::as_u64)
            .unwrap_or(0);
    }
}

/// Sets OLED display brightness (`15..=100%`) via `("sys", "backlight")`.
pub fn set_brightness(bus: &mut impl SettingsBus, state: &mut SettingsState, level: u64) {
    let clamped = level.clamp(15, 100);
    match bus.call(&rbus_req(
        "sys",
        "backlight",
        "service:sys",
        vec![(String::from("level"), Value::U64(clamped))],
    )) {
        Ok(resp) if resp.status.is_ok() => {
            let applied = resp
                .payload
                .get("backlight_pct")
                .and_then(Value::as_u64)
                .unwrap_or(clamped)
                .clamp(15, 100);
            state.power.brightness_pct = applied;
            set_tab_status(state, format!("Brightness set to {applied}%"));
        }
        _ => {
            state.power.brightness_pct = clamped;
            set_tab_status(state, format!("Brightness set to {clamped}% (local)"));
        }
    }
}

/// Parses slider interaction (`"set_value"`, `"click"`, or `"drag"`) into a target level in `[min, max]`.
pub fn parse_slider_target(
    action: &str,
    arg: &str,
    track: rustic_sdk::ui_kit::UiRect,
    current: u64,
    min: u64,
    max: u64,
    step: u64,
) -> u64 {
    let trimmed = arg.trim().trim_end_matches('%');
    if let Ok(v) = trimmed.parse::<u64>() {
        return v.clamp(min, max);
    }
    if let Some((xs, _)) = trimmed.split_once(',')
        && let Ok(px) = xs.trim().parse::<u64>()
        && track.w > 0
    {
        return SliderRow::value_from_click_x(track, px, min, max);
    }
    if action == "click" {
        let next = current.saturating_add(step);
        if next > max { min } else { next }
    } else {
        current.clamp(min, max)
    }
}

/// Sets UI scaling zoom (`100 | 125 | 150`) via `ui.set_scale` (and falls back cleanly).
pub fn set_ui_zoom(bus: &mut impl SettingsBus, state: &mut SettingsState, scale_pct: u64) {
    let target = match scale_pct {
        125 => 125,
        150 => 150,
        _ => 100,
    };
    let wire_scale = if target == 125 { 125 } else { target };
    match bus.call(&rbus_req(
        "ui",
        "set_scale",
        "service:ui",
        vec![(String::from("scale_pct"), Value::U64(wire_scale))],
    )) {
        Ok(resp) if resp.status.is_ok() => {
            let applied = resp
                .payload
                .get("scale_pct")
                .and_then(Value::as_u64)
                .unwrap_or(target);
            state.power.ui_scale_pct = applied;
            set_tab_status(state, format!("UI Zoom set to {applied}%"));
        }
        _ => {
            state.power.ui_scale_pct = target;
            set_tab_status(state, format!("UI Zoom selected: {target}%"));
        }
    }
}

/// Sets system CPU power profile (`"powersave"`, `"balanced"`, `"performance"`) via `sys.power_mode`.
pub fn set_power_mode(bus: &mut impl SettingsBus, state: &mut SettingsState, mode: &str) {
    if !matches!(mode, "powersave" | "balanced" | "performance") {
        return;
    }
    match bus.call(&rbus_req(
        "sys",
        "power_mode",
        "service:sys",
        vec![(String::from("mode"), Value::Str(String::from(mode)))],
    )) {
        Ok(resp) if resp.status.is_ok() => {
            let applied = resp
                .payload
                .get("mode")
                .and_then(Value::as_str)
                .unwrap_or(mode);
            state.power.power_mode = String::from(applied);
            set_tab_status(state, format!("Power profile set to {applied}"));
        }
        _ => {
            state.power.power_mode = String::from(mode);
            set_tab_status(state, format!("Power profile change failed ({mode})"));
        }
    }
}

/// Triggers ACPI S3 suspend readiness/sleep via `("sys", "power_sleep")`.
pub fn trigger_suspend(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    match bus.call(&rbus_req(
        "sys",
        "power_sleep",
        "service:sys",
        vec![
            (String::from("mode"), Value::Str(String::from("s3"))),
            (String::from("dry_run"), Value::Bool(false)),
        ],
    )) {
        Ok(resp) if resp.status.is_ok() => {
            let status = resp
                .payload
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("checked");
            let has_s3 = resp
                .payload
                .get("has_s3")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            state.power.has_s3 = has_s3;
            let msg = if has_s3 {
                format!("ACPI S3 Suspend ready ({status})")
            } else {
                format!("Suspend unavailable on this firmware ({status})")
            };
            set_tab_status(state, msg);
        }
        _ => {
            set_tab_status(state, String::from("ACPI Suspend request failed"));
        }
    }
}

/// Toggles master audio mute via `("audio", "mute")` and `("audio", "volume")`.
pub fn toggle_audio_mute(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    let next_muted = !state.power.audio_muted && state.volume > 0;
    let resp = bus.call(&rbus_req(
        "audio",
        "mute",
        "service:audio",
        vec![(String::from("muted"), Value::Bool(next_muted))],
    ));
    if next_muted {
        if state.volume > 0 {
            state.power.last_unmuted_volume = state.volume;
        }
        state.power.audio_muted = true;
        if resp.is_err() || matches!(&resp, Ok(r) if r.status.is_err()) {
            super::actions::set_volume(bus, state, 0);
        } else {
            state.volume = 0;
            set_tab_status(state, String::from("Audio muted"));
        }
    } else {
        let restore = state.power.last_unmuted_volume.clamp(50, 100);
        state.power.audio_muted = false;
        super::actions::set_volume(bus, state, restore);
    }
}

/// Starts or stops live Microphone capture (`audio.capture_start` / `audio.capture_stop`).
pub fn toggle_mic_test(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    if state.power.mic_capturing {
        let _ = bus.call(&rbus_req(
            "audio",
            "capture_stop",
            "service:audio_capture",
            Vec::new(),
        ));
        state.power.mic_capturing = false;
        state.power.mic_peak_pct = 0;
        state.power.mic_rms_pct = 0;
        set_tab_status(state, String::from("Microphone test stopped"));
        return;
    }

    // Check hardware presence first, then start capture (falling back to loopback if no HW mic).
    let info_resp = bus.call(&rbus_req(
        "audio",
        "capture_info",
        "service:audio_capture",
        Vec::new(),
    ));
    let hw_present = info_resp
        .as_ref()
        .ok()
        .filter(|r| r.status.is_ok())
        .and_then(|r| r.payload.get("hw_present").and_then(Value::as_bool))
        .unwrap_or(false);
    state.power.mic_hw_present = hw_present;

    let args = vec![(String::from("loopback"), Value::Bool(!hw_present))];
    match bus.call(&rbus_req(
        "audio",
        "capture_start",
        "service:audio_capture",
        args,
    )) {
        Ok(resp) if resp.status.is_ok() => {
            state.power.mic_capturing = resp
                .payload
                .get("active")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let _ = poll_mic_capture(bus, state);
            set_tab_status(
                state,
                if hw_present {
                    String::from("Microphone test active (live input)")
                } else {
                    String::from("Microphone test active (loopback monitor)")
                },
            );
        }
        Ok(resp) => {
            let detail = resp
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("capture_unavailable");
            state.power.mic_capturing = false;
            set_tab_status(state, format!("Microphone test unavailable ({detail})"));
        }
        Err(_) => {
            state.power.mic_capturing = false;
            set_tab_status(state, String::from("Microphone capture IPC error"));
        }
    }
}

/// Polls one chunk of captured PCM via `("audio", "capture_read")` to update the live VU meter.
pub fn poll_mic_capture(bus: &mut impl SettingsBus, state: &mut SettingsState) -> bool {
    if !state.power.mic_capturing {
        return false;
    }
    match bus.call(&rbus_req(
        "audio",
        "capture_read",
        "service:audio_capture",
        vec![(String::from("bytes"), Value::U64(1024))],
    )) {
        Ok(resp) if resp.status.is_ok() => {
            let peak = resp
                .payload
                .get("peak_sample")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let rms = resp
                .payload
                .get("rms_level")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let frames = resp
                .payload
                .get("total_frames")
                .or_else(|| resp.payload.get("frames"))
                .and_then(Value::as_u64)
                .unwrap_or(state.power.mic_frames);
            let next_peak = ((peak.min(32_768) * 100) / 32_768).min(100);
            let next_rms = ((rms.min(32_768) * 100) / 32_768).min(100);
            let changed = next_peak != state.power.mic_peak_pct
                || next_rms != state.power.mic_rms_pct
                || frames != state.power.mic_frames;
            state.power.mic_peak_pct = next_peak;
            state.power.mic_rms_pct = next_rms;
            state.power.mic_frames = frames;
            changed
        }
        _ => false,
    }
}

/// Dispatches rich v6 `TextFieldState` editing actions (`"text"`, `"key"`, `"key_down"`,
/// `"double_click"`, `"triple_click"`, `"drag"`, `"paste"`, `"copy"`, `"cut"`, `"select_all"`,
/// `"shortcut"`, `"set_value"`) onto the corresponding field + canonical `String` in `SettingsState`.
pub fn dispatch_text_field_action(
    bus: &mut impl SettingsBus,
    state: &mut SettingsState,
    node_id: u64,
    action: &str,
    arg: &str,
) -> Option<TextFieldOutcome> {
    if !matches!(
        action,
        "text"
            | "key"
            | "key_down"
            | "double_click"
            | "triple_click"
            | "drag"
            | "paste"
            | "clipboard_paste"
            | "copy"
            | "clipboard_copy"
            | "cut"
            | "clipboard_cut"
            | "select_all"
            | "shortcut"
            | "set_value"
    ) {
        return None;
    }

    let reveal_wifi = state.wifi_flow.show_passphrase;
    let (field, raw): (&mut TextFieldState, &mut String) = match node_id {
        NODE_WIFI_SSID_INPUT => (&mut state.fields.wifi_ssid, &mut state.wifi_ssid_input),
        NODE_WIFI_PASS_INPUT => {
            state.fields.wifi_pass.reveal_password = reveal_wifi;
            (&mut state.fields.wifi_pass, &mut state.wifi_pass_input)
        }
        NODE_VAULT_INPUT => (&mut state.fields.vault_pass, &mut state.passphrase),
        NODE_OLD_PASS_INPUT => (&mut state.fields.old_pass, &mut state.old_pass),
        NODE_NEW_PASS_INPUT => (&mut state.fields.new_pass, &mut state.new_pass),
        NODE_NEW_USER_INPUT => (&mut state.fields.new_user_name, &mut state.new_user_name),
        NODE_NEW_USER_PASS_INPUT => (&mut state.fields.new_user_pass, &mut state.new_user_pass),
        NODE_NET_HOST_INPUT => (&mut state.fields.net_host, &mut state.net_host_input),
        NODE_NET_PORT_INPUT => (&mut state.fields.net_port, &mut state.net_port_input),
        NODE_NET_IP_INPUT => (&mut state.fields.net_ip, &mut state.net_ip_input),
        NODE_NET_MASK_INPUT => (&mut state.fields.net_mask, &mut state.net_mask_input),
        NODE_NET_GW_INPUT => (&mut state.fields.net_gw, &mut state.net_gw_input),
        NODE_NET_DNS_INPUT => (&mut state.fields.net_dns, &mut state.net_dns_input),
        NODE_OTA_HOST_INPUT => (&mut state.fields.ota_host, &mut state.updates.ota_host),
        _ => return None,
    };

    if field.text != *raw {
        field.set_text(raw);
    }
    field.focused = true;
    state.focused_input = node_id;

    let mut copied_clip: Option<String> = None;
    let outcome = field.handle_action(
        action,
        arg,
        || {
            bus.call(&rbus_req("ui", "clipboard_get", "service:ui", Vec::new()))
                .ok()
                .filter(|r| r.status.is_ok())
                .and_then(|r| {
                    r.payload
                        .get("text")
                        .and_then(Value::as_str)
                        .map(String::from)
                })
        },
        |text| {
            copied_clip = Some(String::from(text));
        },
    );
    if let Some(text) = copied_clip {
        let _ = bus.call(&rbus_req(
            "ui",
            "clipboard_set",
            "service:ui",
            vec![(String::from("text"), Value::Str(text))],
        ));
    }
    *raw = field.text.clone();
    Some(outcome)
}
