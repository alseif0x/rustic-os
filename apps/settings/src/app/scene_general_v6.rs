// SPDX-License-Identifier: Apache-2.0
//! RusticOS Desktop v6 General / Display, Power & Audio tab renderer.
//!
//! Uses calm zero-neon `PreferencesGroup` cards inside a scrollable `Clamp(640)` viewport
//! (`ScrollState` + `push_clip`/`pop_clip` + `draw_scrollbar`):
//! 1. Display & Power: OLED Brightness `SliderRow`, UI Zoom `SegmentedControl`, Power Profile
//!    `SegmentedControl`, live Battery/AC/Thermal readout, and ACPI S3 Suspend button.
//! 2. Audio: Volume `SliderRow`, Mute toggle, Speaker Test, and live Microphone Capture VU bar.
//! 3. System & Browser: Default Browser (`Auto`/`Firefox`/`Lite`), Keyboard (`US`/`ES`),
//!    Timezone (`UTC`/`Madrid`/`New York`/`Tokyo`), Display Resolution.
//! 4. Security & Storage: Encrypted `/vault` (`TextFieldState`), Account Shadow Password
//!    (`TextFieldState`), and USB Storage Eject.

#![forbid(unsafe_code)]

use alloc::{format, string::String, vec::Vec};
use rustic_sdk::{
    rbus::Value,
    ui_kit::{
        ButtonStyle, FAMILY_SANS, PreferencesGroup, RADIUS_SM, SceneBuilder, SegmentOption,
        SegmentedControl, SliderRow, TEXT_ALIGN_LEFT, ThemePalette, UiRect, WEIGHT_MEDIUM,
        WEIGHT_REGULAR, WEIGHT_SEMIBOLD, center_text_y, icon,
    },
};

use super::scene_v6::{
    begin_v6_shell, clamped_scroll, clip_viewport_nodes, draw_pill_btn, draw_text_field_v6,
    finish_v6_shell, scrolled_item_y, volume_icon_for_level,
};
use super::wifi_flow::tab_index;
use super::{
    NODE_AUDIO_LABEL, NODE_BTN_BROWSER_AUTO, NODE_BTN_BROWSER_FIREFOX, NODE_BTN_BROWSER_LITE,
    NODE_BTN_DISP_1024, NODE_BTN_DISP_1280, NODE_BTN_DISP_1920, NODE_BTN_DISP_2560,
    NODE_BTN_EJECT_USB, NODE_BTN_ES, NODE_BTN_MIC_TEST, NODE_BTN_PASSWD, NODE_BTN_POWER_BALANCED,
    NODE_BTN_POWER_PERF, NODE_BTN_POWER_SAVER, NODE_BTN_SUSPEND, NODE_BTN_TONE, NODE_BTN_TZ_MADRID,
    NODE_BTN_TZ_NY, NODE_BTN_TZ_TOKYO, NODE_BTN_TZ_UTC, NODE_BTN_US, NODE_BTN_VAULT_LOCK,
    NODE_BTN_VAULT_UNLOCK, NODE_BTN_VOL_MUTE, NODE_BTN_ZOOM_100, NODE_BTN_ZOOM_125,
    NODE_BTN_ZOOM_150, NODE_DISPLAY_LABEL, NODE_KEYMAP_LABEL, NODE_NEW_PASS_INPUT,
    NODE_OLD_PASS_INPUT, NODE_SLIDER_BRIGHTNESS, NODE_SLIDER_VOLUME, NODE_VAULT_INPUT,
    NODE_VAULT_LABEL, SettingsState, SettingsTab,
};

/// Total virtual height of the General tab content inside the scrollable viewport.
pub(super) const GENERAL_CONTENT_H: u64 = 800;

/// Computes the exact Brightness and Volume slider track rects for pointer hit-testing.
pub(super) fn general_slider_tracks(
    state: &SettingsState,
    client_w: u64,
    client_h: u64,
) -> (UiRect, UiRect) {
    let lay = super::scene_v6::SettingsV6Layout::from_client(client_w, client_h);
    let scroll = clamped_scroll(
        state.scroll[tab_index(SettingsTab::General)],
        GENERAL_CONTENT_H,
        lay.viewport,
    );
    let x = lay.content.x;
    let cw = lay.content.w;

    // Brightness slider is Group 1 row 0 (virt_y = 28, h = 44).
    let br_track = scrolled_item_y(28, 44, scroll.offset_y, lay.viewport)
        .map(|sy| slider_track_rect(UiRect::new(x, sy, cw, 44), true))
        .unwrap_or_else(UiRect::zero);

    // Volume slider is Group 2 row 0 (virt_y = 202, h = 44), leaving 42dp on right for Mute btn.
    let vol_track = scrolled_item_y(202, 44, scroll.offset_y, lay.viewport)
        .map(|sy| slider_track_rect(UiRect::new(x, sy, cw.saturating_sub(42), 44), true))
        .unwrap_or_else(UiRect::zero);

    (br_track, vol_track)
}

fn slider_track_rect(rect: UiRect, has_icon: bool) -> UiRect {
    let left_x = rect.x + 16 + if has_icon { 30 } else { 0 };
    let label_w = (rect.w / 3).clamp(72, 160);
    let val_x = rect.right().saturating_sub(16 + 44);
    let track_x = left_x.saturating_add(label_w).saturating_add(12);
    let track_w = val_x.saturating_sub(12).saturating_sub(track_x);
    UiRect::new(track_x, rect.center_y().saturating_sub(2), track_w, 4)
}

/// Renders the redesigned v6 General / Display, Power & Audio Settings tab.
pub(super) fn build_general_scene_v6(
    state: &SettingsState,
    w: u64,
    h: u64,
) -> (Vec<Value>, Vec<Value>) {
    let (mut sb, pal, lay) = begin_v6_shell(state, w, h, "General", false);
    let vp = lay.viewport;
    let x = lay.content.x;
    let cw = lay.content.w;
    let scroll = clamped_scroll(
        state.scroll[tab_index(SettingsTab::General)],
        GENERAL_CONTENT_H,
        vp,
    );
    let off = scroll.offset_y;

    let vp_nodes_start = sb.nodes.len();
    sb.push_clip(vp.x, vp.y, vp.w, vp.h, 0);

    // ── Group 1: Display & Power (virt y = 2..152, 3 rows × 42dp) ────────────────────────────
    draw_display_power_group(&mut sb, &pal, state, x, cw, off, vp);

    // ── Group 2: Audio & Capture (virt y = 162..270, 2 rows × 42dp) ──────────────────────────
    draw_audio_group(&mut sb, &pal, state, x, cw, off, vp);

    // ── Group 3: Default Browser & Input (virt y = 280..388, 2 rows × 42dp) ──────────────────
    // Strictly visible at offset_y=0 on 600x548 & 800x588 for browser_tests compatibility!
    draw_browser_input_group(&mut sb, &pal, state, x, cw, off, vp);

    // ── Group 4: Region & Display Mode (virt y = 398..506, 2 rows × 42dp) ────────────────────
    draw_region_display_group(&mut sb, &pal, state, x, cw, off, vp);

    // ── Group 5: Security & Storage (virt y = 516..744, 3 rows) ──────────────────────────────
    draw_security_storage_group(&mut sb, &pal, state, x, cw, off, vp);

    sb.pop_clip();
    clip_viewport_nodes(&mut sb, vp, vp_nodes_start);
    scroll.draw_scrollbar(&mut sb, vp, &pal);

    finish_v6_shell(sb, &pal, &lay, state)
}

fn draw_display_power_group(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &SettingsState,
    x: u64,
    cw: u64,
    off: u64,
    vp: UiRect,
) {
    let grp_y = 4u64;
    let grp_title = if state.power.battery_present {
        format!(
            "Display & Power  ·  Bat {}%{}  ·  {}.{}C",
            state.power.battery_pct,
            if state.power.charging { " (AC)" } else { "" },
            state.power.temp_deci_c / 10,
            state.power.temp_deci_c % 10,
        )
    } else {
        format!(
            "Display & Power  ·  AC Power  ·  {}.{}C",
            state.power.temp_deci_c / 10,
            state.power.temp_deci_c % 10,
        )
    };
    let grp = PreferencesGroup {
        title: Some(&grp_title),
        description: None,
        row_count: 3,
        row_h: 44,
    };
    let Some(sy) = scrolled_item_y(grp_y, grp.total_height(), off, vp) else {
        return;
    };
    let rows = grp.render(sb, UiRect::new(x, sy, cw, grp.total_height()), pal);

    // Row 0: OLED Brightness SliderRow (sys.backlight 15..=100).
    let br_pct = state.power.brightness_pct.clamp(15, 100);
    let br_txt = format!("{br_pct}%");
    let br_ico = if br_pct >= 55 {
        icon::BRIGHTNESS_HIGH
    } else {
        icon::BRIGHTNESS_LOW
    };
    SliderRow {
        id: NODE_SLIDER_BRIGHTNESS,
        name: "BrightnessSlider",
        icon_id: Some(br_ico),
        label: "Brightness",
        value_text: Some(&br_txt),
        value: br_pct,
        min: 15,
        max: 100,
        disabled: false,
    }
    .render(sb, rows[0], pal);

    // Row 1: UI Zoom SegmentedControl (100% / 125% / 150%) + live Power/Battery telemetry.
    let r1 = rows[1];
    let zoom_w = 186u64.min(r1.w / 2);
    let zoom_rect = UiRect::new(r1.right().saturating_sub(14 + zoom_w), r1.y + 7, zoom_w, 28);
    let zoom_idx = match state.power.ui_scale_pct {
        125 => 1,
        150 => 2,
        _ => 0,
    };
    sb.text_v6(
        r1.x + 14,
        center_text_y(r1.y, r1.h, 12),
        zoom_rect.x.saturating_sub(r1.x + 22) as u16,
        12,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        pal.text_primary,
        "UI Zoom",
    );
    let zoom_opts = [
        SegmentOption {
            id: NODE_BTN_ZOOM_100,
            name: "Zoom100",
            label: "100%",
            icon_id: None,
        },
        SegmentOption {
            id: NODE_BTN_ZOOM_125,
            name: "Zoom125",
            label: "125%",
            icon_id: None,
        },
        SegmentOption {
            id: NODE_BTN_ZOOM_150,
            name: "Zoom150",
            label: "150%",
            icon_id: None,
        },
    ];
    SegmentedControl {
        options: &zoom_opts,
        active_idx: zoom_idx,
    }
    .render(sb, zoom_rect, pal);

    // Row 2: Power Profile SegmentedControl + ACPI Suspend button.
    let r2 = rows[2];
    let susp_w = 96u64;
    let susp_rect = UiRect::new(r2.right().saturating_sub(14 + susp_w), r2.y + 7, susp_w, 28);
    let seg_w = r2.w.saturating_sub(susp_w + 108).clamp(150, 264);
    let seg_rect = UiRect::new(susp_rect.x.saturating_sub(seg_w + 8), r2.y + 7, seg_w, 28);
    sb.text_v6(
        r2.x + 14,
        center_text_y(r2.y, r2.h, 12),
        seg_rect.x.saturating_sub(r2.x + 20) as u16,
        12,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        pal.text_primary,
        "Power",
    );
    let p_idx = match state.power.power_mode.as_str() {
        "powersave" => 0,
        "performance" => 2,
        _ => 1,
    };
    let p_opts = [
        SegmentOption {
            id: NODE_BTN_POWER_SAVER,
            name: "PowerSaver",
            label: if seg_w >= 290 { "Power Saver" } else { "Saver" },
            icon_id: None,
        },
        SegmentOption {
            id: NODE_BTN_POWER_BALANCED,
            name: "PowerBalanced",
            label: "Balanced",
            icon_id: None,
        },
        SegmentOption {
            id: NODE_BTN_POWER_PERF,
            name: "PowerPerf",
            label: if seg_w >= 290 { "Performance" } else { "Perf" },
            icon_id: None,
        },
    ];
    SegmentedControl {
        options: &p_opts,
        active_idx: p_idx,
    }
    .render(sb, seg_rect, pal);
    draw_pill_btn(
        sb,
        pal,
        NODE_BTN_SUSPEND,
        "Suspend",
        "Suspend",
        Some(icon::MOON),
        ButtonStyle::Secondary,
        susp_rect,
    );
}

fn draw_audio_group(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &SettingsState,
    x: u64,
    cw: u64,
    off: u64,
    vp: UiRect,
) {
    let grp_y = 178u64;
    let grp = PreferencesGroup {
        title: Some("Audio"),
        description: None,
        row_count: 2,
        row_h: 44,
    };
    let Some(sy) = scrolled_item_y(grp_y, grp.total_height(), off, vp) else {
        return;
    };
    let rows = grp.render(sb, UiRect::new(x, sy, cw, grp.total_height()), pal);

    // Row 0: Volume SliderRow + Mute toggle button.
    let r0 = rows[0];
    let vol_val = if state.power.audio_muted {
        0
    } else {
        state.volume.min(100)
    };
    let vol_txt = if state.audio_available {
        format!("{vol_val}%")
    } else {
        String::from("Off")
    };
    let vol_ico = volume_icon_for_level(state.volume, state.power.audio_muted);
    let mute_w = 34u64;
    let slider_area = UiRect::new(r0.x, r0.y, r0.w.saturating_sub(mute_w + 8), r0.h);
    SliderRow {
        id: NODE_SLIDER_VOLUME,
        name: "VolumeSlider",
        icon_id: Some(vol_ico),
        label: "Output",
        value_text: Some(&vol_txt),
        value: vol_val,
        min: 0,
        max: 100,
        disabled: !state.audio_available,
    }
    .render(sb, slider_area, pal);
    let mute_rect = UiRect::new(r0.right().saturating_sub(14 + mute_w), r0.y + 7, mute_w, 28);
    let mute_bg = if state.power.audio_muted {
        pal.danger_soft
    } else {
        pal.bg_elevated
    };
    let mute_fg = if state.power.audio_muted {
        pal.danger
    } else {
        pal.text_primary
    };
    sb.rounded_rect(
        mute_rect.x,
        mute_rect.y,
        mute_rect.w,
        mute_rect.h,
        RADIUS_SM,
        mute_bg,
    );
    sb.icon(
        mute_rect.x + mute_rect.w.saturating_sub(15) / 2,
        mute_rect.y + mute_rect.h.saturating_sub(15) / 2,
        15,
        vol_ico,
        mute_fg,
    );
    sb.push_node(
        NODE_BTN_VOL_MUTE,
        "button",
        "VolMute",
        if state.power.audio_muted {
            "Unmute"
        } else {
            "Mute"
        },
        "",
        false,
        mute_rect.as_tuple(),
        &["click"],
    );

    // Row 1: Speaker Test + Microphone Test + Live Capture VU Meter Bar.
    let r1 = rows[1];
    let spk_w = 96u64;
    let mic_w = 92u64;
    let spk_rect = UiRect::new(r1.x + 14, r1.y + 7, spk_w, 28);
    let mic_rect = UiRect::new(spk_rect.right() + 8, r1.y + 7, mic_w, 28);
    draw_pill_btn(
        sb,
        pal,
        NODE_BTN_TONE,
        "TestTone",
        "Speaker Test",
        None,
        ButtonStyle::Secondary,
        spk_rect,
    );
    draw_pill_btn(
        sb,
        pal,
        NODE_BTN_MIC_TEST,
        "MicTest",
        if state.power.mic_capturing {
            "Stop Mic"
        } else {
            "Mic Test"
        },
        None,
        if state.power.mic_capturing {
            ButtonStyle::Primary
        } else {
            ButtonStyle::Secondary
        },
        mic_rect,
    );

    // Live Mic Capture VU meter bar + label.
    let vu_x = mic_rect.right() + 12;
    let vu_w = r1.right().saturating_sub(vu_x + 14);
    if vu_w >= 64 {
        let vu_lbl = if state.power.mic_capturing {
            format!("Input {}%", state.power.mic_peak_pct)
        } else if state.power.mic_hw_present {
            String::from("Mic Ready")
        } else {
            format!("Tones: {}", state.tones)
        };
        sb.text_v6(
            vu_x,
            r1.y + 6,
            vu_w as u16,
            10,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            TEXT_ALIGN_LEFT,
            true,
            pal.text_secondary,
            &vu_lbl,
        );
        let bar_y = r1.y + 23;
        sb.rounded_rect(vu_x, bar_y, vu_w, 6, 3, pal.bg_input);
        let level_pct = if state.power.mic_capturing {
            state.power.mic_peak_pct.max(state.power.mic_rms_pct)
        } else {
            0
        };
        let fill_w = (vu_w.saturating_mul(level_pct.min(100))) / 100;
        if fill_w > 0 {
            let col = if level_pct > 80 {
                pal.warning
            } else {
                pal.success
            };
            sb.rounded_rect(vu_x, bar_y, fill_w.max(4).min(vu_w), 6, 3, col);
        }
        sb.push_node(
            NODE_AUDIO_LABEL,
            "label",
            "AudioLabel",
            &vu_lbl,
            "",
            false,
            (vu_x, r1.y + 6, vu_w, 24),
            &[],
        );
    }
}

fn draw_browser_input_group(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &SettingsState,
    x: u64,
    cw: u64,
    off: u64,
    vp: UiRect,
) {
    let grp_y = 308u64;
    let grp = PreferencesGroup {
        title: Some("Browser & Keyboard"),
        description: None,
        row_count: 2,
        row_h: 44,
    };
    let Some(sy) = scrolled_item_y(grp_y, grp.total_height(), off, vp) else {
        return;
    };
    let rows = grp.render(sb, UiRect::new(x, sy, cw, grp.total_height()), pal);

    // Row 0: Default Browser (preserves exact "Default Browser (active: Firefox)" string!).
    let r0 = rows[0];
    let active_browser = if state.effective_browser == "firefox" {
        "Firefox"
    } else {
        "Lite"
    };
    let browser_text = format!("Default Browser (active: {active_browser})");
    let seg_w = (r0.w * 46 / 100).clamp(170, 260);
    let seg_rect = UiRect::new(r0.right().saturating_sub(14 + seg_w), r0.y + 7, seg_w, 28);
    sb.text_v6(
        r0.x + 14,
        center_text_y(r0.y, r0.h, 11),
        seg_rect.x.saturating_sub(r0.x + 20) as u16,
        11,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        pal.text_primary,
        &browser_text,
    );
    let br_idx = match state.default_browser.as_str() {
        "firefox" => 1,
        "browser-tab" => 2,
        _ => 0,
    };
    let br_opts = [
        SegmentOption {
            id: NODE_BTN_BROWSER_AUTO,
            name: "BrowserAuto",
            label: if seg_w >= 280 {
                "Auto (Firefox)"
            } else {
                "Auto"
            },
            icon_id: None,
        },
        SegmentOption {
            id: NODE_BTN_BROWSER_FIREFOX,
            name: "BrowserFirefox",
            label: "Firefox",
            icon_id: None,
        },
        SegmentOption {
            id: NODE_BTN_BROWSER_LITE,
            name: "BrowserLite",
            label: "Lite",
            icon_id: None,
        },
    ];
    SegmentedControl {
        options: &br_opts,
        active_idx: br_idx,
    }
    .render(sb, seg_rect, pal);

    // Row 1: Keyboard Layout (US / ES).
    let r1 = rows[1];
    let km_w = 186u64.min(r1.w / 2);
    let km_rect = UiRect::new(r1.right().saturating_sub(14 + km_w), r1.y + 7, km_w, 28);
    let km_lbl = format!("Keyboard ({})", state.keymap.to_ascii_uppercase());
    let lbl_w = km_rect.x.saturating_sub(r1.x + 22);
    sb.text_v6(
        r1.x + 14,
        center_text_y(r1.y, r1.h, 12),
        lbl_w as u16,
        12,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        pal.text_primary,
        &km_lbl,
    );
    sb.push_node(
        NODE_KEYMAP_LABEL,
        "label",
        "KeymapLabel",
        &km_lbl,
        "",
        false,
        (r1.x + 14, r1.y + 10, lbl_w, 22),
        &[],
    );
    let km_opts = [
        SegmentOption {
            id: NODE_BTN_US,
            name: "KeymapUS",
            label: "English (US)",
            icon_id: None,
        },
        SegmentOption {
            id: NODE_BTN_ES,
            name: "KeymapES",
            label: "Espanol (ES)",
            icon_id: None,
        },
    ];
    SegmentedControl {
        options: &km_opts,
        active_idx: usize::from(state.keymap == "es"),
    }
    .render(sb, km_rect, pal);
}

fn draw_region_display_group(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &SettingsState,
    x: u64,
    cw: u64,
    off: u64,
    vp: UiRect,
) {
    let grp_y = 438u64;
    let grp = PreferencesGroup {
        title: Some("Timezone & Display Mode"),
        description: None,
        row_count: 2,
        row_h: 44,
    };
    let Some(sy) = scrolled_item_y(grp_y, grp.total_height(), off, vp) else {
        return;
    };
    let rows = grp.render(sb, UiRect::new(x, sy, cw, grp.total_height()), pal);

    // Row 0: Timezone SegmentedControl.
    let r0 = rows[0];
    let tz_w = (r0.w * 64 / 100).clamp(220, 320);
    let tz_rect = UiRect::new(r0.right().saturating_sub(14 + tz_w), r0.y + 7, tz_w, 28);
    sb.text_v6(
        r0.x + 14,
        center_text_y(r0.y, r0.h, 12),
        tz_rect.x.saturating_sub(r0.x + 20) as u16,
        12,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        pal.text_primary,
        "Timezone",
    );
    let tz_idx = match state.timezone.as_str() {
        "Europe/Madrid" => 1,
        "America/New_York" => 2,
        "Asia/Tokyo" => 3,
        _ => 0,
    };
    let tz_opts = [
        SegmentOption {
            id: NODE_BTN_TZ_UTC,
            name: "TzUTC",
            label: "UTC",
            icon_id: None,
        },
        SegmentOption {
            id: NODE_BTN_TZ_MADRID,
            name: "TzMadrid",
            label: "Madrid",
            icon_id: None,
        },
        SegmentOption {
            id: NODE_BTN_TZ_NY,
            name: "TzNewYork",
            label: "New York",
            icon_id: None,
        },
        SegmentOption {
            id: NODE_BTN_TZ_TOKYO,
            name: "TzTokyo",
            label: "Tokyo",
            icon_id: None,
        },
    ];
    SegmentedControl {
        options: &tz_opts,
        active_idx: tz_idx,
    }
    .render(sb, tz_rect, pal);

    // Row 1: Display Resolution.
    let r1 = rows[1];
    let res_w = (r1.w * 64 / 100).clamp(220, 340);
    let res_rect = UiRect::new(r1.right().saturating_sub(14 + res_w), r1.y + 7, res_w, 28);
    let disp_lbl = format!(
        "{}x{} @ {}Hz",
        state.display_width, state.display_height, state.display_vsync_hz
    );
    let lbl_w = res_rect.x.saturating_sub(r1.x + 20);
    sb.text_v6(
        r1.x + 14,
        center_text_y(r1.y, r1.h, 11),
        lbl_w as u16,
        11,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        pal.text_primary,
        &disp_lbl,
    );
    sb.push_node(
        NODE_DISPLAY_LABEL,
        "label",
        "DisplayLabel",
        &disp_lbl,
        "",
        false,
        (r1.x + 14, r1.y + 10, lbl_w, 22),
        &[],
    );
    let d_idx = match (state.display_width, state.display_height) {
        (1024, 768) => 0,
        (1280, 800) => 1,
        (1920, 1080) => 2,
        (2560, 1600) => 3,
        _ => usize::MAX,
    };
    let wide_res = res_w >= 300;
    let d_opts = [
        SegmentOption {
            id: NODE_BTN_DISP_1024,
            name: "Disp1024",
            label: if wide_res { "1024x768" } else { "1024" },
            icon_id: None,
        },
        SegmentOption {
            id: NODE_BTN_DISP_1280,
            name: "Disp1280",
            label: if wide_res { "1280x800" } else { "1280" },
            icon_id: None,
        },
        SegmentOption {
            id: NODE_BTN_DISP_1920,
            name: "Disp1920",
            label: if wide_res { "1920x1080" } else { "1920" },
            icon_id: None,
        },
        SegmentOption {
            id: NODE_BTN_DISP_2560,
            name: "Disp2560",
            label: if wide_res { "2560x1600" } else { "2560" },
            icon_id: None,
        },
    ];
    SegmentedControl {
        options: &d_opts,
        active_idx: d_idx,
    }
    .render(sb, res_rect, pal);
}

fn draw_security_storage_group(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &SettingsState,
    x: u64,
    cw: u64,
    off: u64,
    vp: UiRect,
) {
    let grp_y = 568u64;
    let grp = PreferencesGroup {
        title: Some("Security & Storage"),
        description: None,
        row_count: 3,
        row_h: 64,
    };
    let Some(sy) = scrolled_item_y(grp_y, grp.total_height(), off, vp) else {
        return;
    };
    let rows = grp.render(sb, UiRect::new(x, sy, cw, grp.total_height()), pal);

    // Row 0: Encrypted Vault (/vault).
    let r0 = rows[0];
    if r0.bottom() > vp.y && r0.y < vp.bottom() {
        let v_lbl = if state.vault_unlocked {
            "Encrypted Vault (/vault): UNLOCKED"
        } else {
            "Encrypted Vault (/vault): LOCKED"
        };
        sb.text_v6(
            r0.x + 14,
            r0.y + 6,
            r0.w.saturating_sub(28) as u16,
            11,
            WEIGHT_SEMIBOLD,
            FAMILY_SANS,
            TEXT_ALIGN_LEFT,
            true,
            if state.vault_unlocked {
                pal.success
            } else {
                pal.text_primary
            },
            v_lbl,
        );
        sb.push_node(
            NODE_VAULT_LABEL,
            "label",
            "VaultLabel",
            v_lbl,
            "",
            false,
            (r0.x + 14, r0.y + 6, r0.w.saturating_sub(28), 16),
            &[],
        );
        let btn_w = 78u64;
        let in_w = r0.w.saturating_sub(28 + btn_w * 2 + 16).max(110);
        draw_text_field_v6(
            sb,
            pal,
            &state.fields.vault_pass,
            &state.passphrase,
            "Vault passphrase",
            NODE_VAULT_INPUT,
            "VaultPassphrase",
            state.focused_input == NODE_VAULT_INPUT,
            true,
            false,
            false,
            UiRect::new(r0.x + 14, r0.y + 28, in_w, 28),
        );
        draw_pill_btn(
            sb,
            pal,
            NODE_BTN_VAULT_UNLOCK,
            "UnlockVault",
            "Unlock",
            None,
            ButtonStyle::Success,
            UiRect::new(r0.x + 14 + in_w + 8, r0.y + 28, btn_w, 28),
        );
        draw_pill_btn(
            sb,
            pal,
            NODE_BTN_VAULT_LOCK,
            "LockVault",
            "Lock",
            None,
            ButtonStyle::Warning,
            UiRect::new(r0.x + 14 + in_w + btn_w + 16, r0.y + 28, btn_w, 28),
        );
    }

    // Row 1: Account Shadow Password.
    let r1 = rows[1];
    if r1.bottom() > vp.y && r1.y < vp.bottom() {
        let pw_hdr = format!("Password for {} ({})", state.username, state.home);
        sb.text_v6(
            r1.x + 14,
            r1.y + 6,
            r1.w.saturating_sub(28) as u16,
            11,
            WEIGHT_SEMIBOLD,
            FAMILY_SANS,
            TEXT_ALIGN_LEFT,
            true,
            pal.text_primary,
            &pw_hdr,
        );
        let save_w = 90u64;
        let pw_w = (r1.w.saturating_sub(28 + save_w + 16)) / 2;
        draw_text_field_v6(
            sb,
            pal,
            &state.fields.old_pass,
            &state.old_pass,
            "Current password",
            NODE_OLD_PASS_INPUT,
            "OldPassInput",
            state.focused_input == NODE_OLD_PASS_INPUT,
            true,
            false,
            false,
            UiRect::new(r1.x + 14, r1.y + 28, pw_w, 28),
        );
        draw_text_field_v6(
            sb,
            pal,
            &state.fields.new_pass,
            &state.new_pass,
            "New password",
            NODE_NEW_PASS_INPUT,
            "NewPassInput",
            state.focused_input == NODE_NEW_PASS_INPUT,
            true,
            false,
            false,
            UiRect::new(r1.x + 14 + pw_w + 8, r1.y + 28, pw_w, 28),
        );
        draw_pill_btn(
            sb,
            pal,
            NODE_BTN_PASSWD,
            "UpdatePassword",
            "Save Pass",
            None,
            ButtonStyle::Primary,
            UiRect::new(r1.x + 14 + 2 * pw_w + 16, r1.y + 28, save_w, 28),
        );
    }

    // Row 2: Removable USB Storage Eject.
    let r2 = rows[2];
    if r2.bottom() > vp.y && r2.y < vp.bottom() {
        let usb_lbl = if state.usb_mounted {
            "USB Drive Mounted (/mnt/usb)"
        } else {
            "Removable USB Storage (none mounted)"
        };
        let ej_w = 104u64;
        let ej_rect = UiRect::new(r2.right().saturating_sub(14 + ej_w), r2.y + 18, ej_w, 28);
        sb.text_v6(
            r2.x + 14,
            center_text_y(r2.y, r2.h, 12),
            ej_rect.x.saturating_sub(r2.x + 22) as u16,
            12,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            TEXT_ALIGN_LEFT,
            true,
            pal.text_primary,
            usb_lbl,
        );
        draw_pill_btn(
            sb,
            pal,
            NODE_BTN_EJECT_USB,
            "EjectUsb",
            "Eject USB",
            Some(icon::USB),
            if state.usb_mounted {
                ButtonStyle::Success
            } else {
                ButtonStyle::Secondary
            },
            ej_rect,
        );
    }
}
