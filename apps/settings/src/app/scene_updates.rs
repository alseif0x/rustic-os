// SPDX-License-Identifier: Apache-2.0
//! RusticOS Desktop v6 System Updates & Atomic A/B OTA tab renderer (`SettingsTab::Updates`).
//!
//! Displays current OS version, Active/Pending A/B slots, boot health status, repository host
//! (`TextFieldState`), Check for Updates, Download & Apply with live progress bar, Cancel,
//! Confirm Health, Rollback Slot, and Reboot to Apply.

#![forbid(unsafe_code)]

use alloc::{format, string::String, vec::Vec};
use rustic_sdk::{
    rbus::Value,
    ui_kit::{
        ButtonStyle, FAMILY_SANS, PreferencesGroup, RADIUS_PILL, SceneBuilder, TEXT_ALIGN_LEFT,
        ThemePalette, UiRect, WEIGHT_MEDIUM, WEIGHT_REGULAR, WEIGHT_SEMIBOLD, center_text_y, icon,
    },
};

use super::scene_v6::{
    begin_v6_shell, clamped_scroll, clip_viewport_nodes, draw_pill_btn, draw_text_field_v6,
    finish_v6_shell, scrolled_item_y,
};
use super::wifi_flow::tab_index;
use super::{
    NODE_BTN_OTA_CANCEL, NODE_BTN_OTA_CHECK, NODE_BTN_OTA_HEALTH_CONFIRM, NODE_BTN_OTA_REBOOT,
    NODE_BTN_OTA_ROLLBACK, NODE_BTN_OTA_START, NODE_OTA_HOST_INPUT, SettingsState, SettingsTab,
};

pub(super) const UPDATES_CONTENT_H: u64 = 384;

/// Renders the Desktop v6 System Updates & A/B OTA Settings tab.
pub(super) fn build_updates_scene(
    state: &SettingsState,
    w: u64,
    h: u64,
) -> (Vec<Value>, Vec<Value>) {
    let (mut sb, pal, lay) = begin_v6_shell(state, w, h, "System Updates", false);
    let vp = lay.viewport;
    let x = lay.content.x;
    let cw = lay.content.w;
    let scroll = clamped_scroll(
        state.scroll[tab_index(SettingsTab::Updates)],
        UPDATES_CONTENT_H,
        vp,
    );
    let off = scroll.offset_y;

    let vp_nodes_start = sb.nodes.len();
    sb.push_clip(vp.x, vp.y, vp.w, vp.h, 0);

    // ── Group 1: System & A/B Boot Slots (virt y = 4..116) ───────────────────────────────────
    draw_slots_group(&mut sb, &pal, state, x, cw, off, vp);

    // ── Group 2: Over-The-Air Updates (virt y = 126..290) ────────────────────────────────────
    draw_ota_group(&mut sb, &pal, state, x, cw, off, vp);

    // ── Group 3: Slot Recovery & Reboot (virt y = 300..374) ──────────────────────────────────
    draw_recovery_group(&mut sb, &pal, state, x, cw, off, vp);

    sb.pop_clip();
    clip_viewport_nodes(&mut sb, vp, vp_nodes_start);
    scroll.draw_scrollbar(&mut sb, vp, &pal);

    finish_v6_shell(sb, &pal, &lay, state)
}

fn draw_slots_group(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &SettingsState,
    x: u64,
    cw: u64,
    off: u64,
    vp: UiRect,
) {
    let grp = PreferencesGroup {
        title: Some("System & A/B Slots"),
        description: None,
        row_count: 2,
        row_h: 46,
    };
    let Some(sy) = scrolled_item_y(4, grp.total_height(), off, vp) else {
        return;
    };
    let rows = grp.render(sb, UiRect::new(x, sy, cw, grp.total_height()), pal);
    let u = &state.updates;

    // Row 0: OS Version + Health badge pill.
    let r0 = rows[0];
    sb.icon(r0.x + 14, r0.y + 14, 18, icon::SHIELD_CHECK, pal.accent);
    let health_lbl = if u.health_confirmed {
        "Healthy"
    } else {
        "Unconfirmed"
    };
    let pill_w = if u.health_confirmed { 74u64 } else { 98u64 };
    let pill_x = r0.right().saturating_sub(14 + pill_w);
    sb.rounded_rect(
        pill_x,
        r0.y + 11,
        pill_w,
        24,
        RADIUS_PILL,
        if u.health_confirmed {
            pal.success_soft
        } else {
            pal.warning_soft
        },
    );
    sb.text_v6(
        pill_x + 4,
        center_text_y(r0.y + 11, 24, 11),
        pill_w.saturating_sub(8) as u16,
        11,
        WEIGHT_SEMIBOLD,
        FAMILY_SANS,
        rustic_sdk::ui_kit::TEXT_ALIGN_CENTER,
        true,
        if u.health_confirmed {
            pal.success
        } else {
            pal.warning
        },
        health_lbl,
    );
    let title_w = pill_x.saturating_sub(r0.x + 48);
    let ver_title = format!("RusticOS v{}", u.os_version);
    sb.text_v6(
        r0.x + 42,
        r0.y + 8,
        title_w as u16,
        13,
        WEIGHT_SEMIBOLD,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        pal.text_primary,
        &ver_title,
    );
    let esp_sub = format!(
        "Active Slot {}  ·  ESP: {}",
        u.active_slot,
        if u.esp_mounted { "Mounted" } else { "Standby" }
    );
    sb.text_v6(
        r0.x + 42,
        r0.y + 26,
        title_w as u16,
        11,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        pal.text_secondary,
        &esp_sub,
    );

    // Row 1: Slot A/B & Rollback Snapshot telemetry.
    let r1 = rows[1];
    let pending_txt = if u.pending_slot == "-" || u.pending_slot.is_empty() {
        String::from("None")
    } else {
        format!("Slot {}", u.pending_slot)
    };
    let slots_line = format!(
        "Active: Slot {}  ·  Pending: {}  ·  Boot: {}/{}",
        u.active_slot, pending_txt, u.boot_active_slot, u.boot_pending_slot
    );
    sb.text_v6(
        r1.x + 14,
        r1.y + 9,
        r1.w.saturating_sub(28) as u16,
        12,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        pal.text_primary,
        &slots_line,
    );
    let snap_line = format!("Rollback Snapshot: {}", u.rollback_snapshot);
    sb.text_v6(
        r1.x + 14,
        r1.y + 27,
        r1.w.saturating_sub(28) as u16,
        11,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        pal.text_muted,
        &snap_line,
    );
}

fn draw_ota_group(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &SettingsState,
    x: u64,
    cw: u64,
    off: u64,
    vp: UiRect,
) {
    let grp = PreferencesGroup {
        title: Some("Over-The-Air Updates"),
        description: None,
        row_count: 3,
        row_h: 46,
    };
    let Some(sy) = scrolled_item_y(126, grp.total_height(), off, vp) else {
        return;
    };
    let rows = grp.render(sb, UiRect::new(x, sy, cw, grp.total_height()), pal);
    let u = &state.updates;

    // Row 0: Repository Host input + Check for Updates button.
    let r0 = rows[0];
    let chk_w = 136u64;
    let host_w = r0.w.saturating_sub(28 + chk_w + 10).max(120);
    draw_text_field_v6(
        sb,
        pal,
        &state.fields.ota_host,
        &u.ota_host,
        "OTA repository host",
        NODE_OTA_HOST_INPUT,
        "OtaHostInput",
        state.focused_input == NODE_OTA_HOST_INPUT,
        false,
        false,
        false,
        UiRect::new(r0.x + 14, r0.y + 9, host_w, 30),
    );
    draw_pill_btn(
        sb,
        pal,
        NODE_BTN_OTA_CHECK,
        "OtaCheck",
        "Check Updates",
        Some(icon::REFRESH),
        ButtonStyle::Primary,
        UiRect::new(r0.x + 14 + host_w + 10, r0.y + 9, chk_w, 30),
    );

    // Row 1: Availability summary + Download & Apply + Cancel.
    let r1 = rows[1];
    let cancel_w = 78u64;
    let apply_w = 132u64;
    let cancel_rect = UiRect::new(
        r1.right().saturating_sub(14 + cancel_w),
        r1.y + 10,
        cancel_w,
        28,
    );
    let apply_rect = UiRect::new(
        cancel_rect.x.saturating_sub(apply_w + 8),
        r1.y + 10,
        apply_w,
        28,
    );
    let avail_lbl = if u.ota_running {
        format!("OTA {} ({}%)", u.ota_state, u.ota_percent)
    } else if !u.ota_error.is_empty() {
        format!("Error: {}", u.ota_error)
    } else if u.update_available {
        format!(
            "v{} ready ({} KiB)",
            u.available_version,
            u.available_size_bytes / 1024
        )
    } else if u.checked_once {
        String::from("System is up to date")
    } else {
        String::from("Signed Ed25519 OTA channel")
    };
    sb.text_v6(
        r1.x + 14,
        center_text_y(r1.y, r1.h, 11),
        apply_rect.x.saturating_sub(r1.x + 22) as u16,
        11,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        if !u.ota_error.is_empty() {
            pal.danger
        } else if u.update_available {
            pal.success
        } else {
            pal.text_secondary
        },
        &avail_lbl,
    );
    draw_pill_btn(
        sb,
        pal,
        NODE_BTN_OTA_START,
        "OtaStart",
        if u.ota_running {
            "Downloading..."
        } else {
            "Download & Apply"
        },
        Some(icon::DOWNLOAD),
        if u.update_available || u.ota_running {
            ButtonStyle::Primary
        } else {
            ButtonStyle::Secondary
        },
        apply_rect,
    );
    draw_pill_btn(
        sb,
        pal,
        NODE_BTN_OTA_CANCEL,
        "OtaCancel",
        "Cancel",
        None,
        if u.ota_running {
            ButtonStyle::Danger
        } else {
            ButtonStyle::Ghost
        },
        cancel_rect,
    );

    // Row 2: Live OTA Progress Bar.
    let r2 = rows[2];
    let prog_lbl = if u.ota_running || u.ota_percent > 0 {
        format!(
            "Stage: {}  ·  {}%  ({} / {} KiB)",
            u.ota_state,
            u.ota_percent,
            u.ota_downloaded_bytes / 1024,
            u.ota_total_bytes / 1024
        )
    } else if u.reboot_required {
        String::from("New slot staged — reboot to activate")
    } else {
        String::from("Progress: idle (no active download)")
    };
    sb.text_v6(
        r2.x + 14,
        r2.y + 8,
        r2.w.saturating_sub(28) as u16,
        11,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        pal.text_secondary,
        &prog_lbl,
    );
    let bar_w = r2.w.saturating_sub(28);
    let bar_y = r2.y + 28;
    sb.rounded_rect(r2.x + 14, bar_y, bar_w, 8, 4, pal.bg_input);
    let pct = if u.reboot_required {
        100
    } else {
        u.ota_percent.min(100)
    };
    let fill_w = bar_w.saturating_mul(pct) / 100;
    if fill_w > 0 {
        let fill_col = if u.ota_state == "failed" {
            pal.danger
        } else if u.reboot_required || u.ota_state == "done" {
            pal.success
        } else {
            pal.accent
        };
        sb.rounded_rect(r2.x + 14, bar_y, fill_w.max(6).min(bar_w), 8, 4, fill_col);
    }
}

fn draw_recovery_group(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &SettingsState,
    x: u64,
    cw: u64,
    off: u64,
    vp: UiRect,
) {
    let grp = PreferencesGroup {
        title: Some("Slot Recovery & Activation"),
        description: None,
        row_count: 1,
        row_h: 48,
    };
    let Some(sy) = scrolled_item_y(300, grp.total_height(), off, vp) else {
        return;
    };
    let rows = grp.render(sb, UiRect::new(x, sy, cw, grp.total_height()), pal);
    let r0 = rows[0];
    let gap = 8u64;
    let btn_w = (r0.w.saturating_sub(28 + gap * 2)) / 3;
    let by = r0.y + 9;
    let bh = 30u64;
    draw_pill_btn(
        sb,
        pal,
        NODE_BTN_OTA_HEALTH_CONFIRM,
        "OtaConfirmHealth",
        "Confirm Health",
        Some(icon::CHECK_CIRCLE),
        ButtonStyle::Success,
        UiRect::new(r0.x + 14, by, btn_w, bh),
    );
    draw_pill_btn(
        sb,
        pal,
        NODE_BTN_OTA_ROLLBACK,
        "OtaRollback",
        "Rollback Slot",
        Some(icon::REFRESH),
        ButtonStyle::Warning,
        UiRect::new(r0.x + 14 + btn_w + gap, by, btn_w, bh),
    );
    draw_pill_btn(
        sb,
        pal,
        NODE_BTN_OTA_REBOOT,
        "OtaReboot",
        "Reboot to Apply",
        Some(icon::REBOOT),
        if state.updates.reboot_required {
            ButtonStyle::Primary
        } else {
            ButtonStyle::Secondary
        },
        UiRect::new(r0.x + 14 + (btn_w + gap) * 2, by, btn_w, bh),
    );
}
