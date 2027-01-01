// SPDX-License-Identifier: Apache-2.0
//! RusticOS Desktop v6 Bluetooth LE & Audio tab renderer.
//!
//! Uses calm zero-neon `PreferencesGroup` cards: controller status with scan spinner indicator,
//! Pair/Connect & Disconnect controls, and clean `44dp` device rows with class & RSSI pill badge.

#![forbid(unsafe_code)]

use alloc::{format, string::String, vec::Vec};
use rustic_sdk::{
    rbus::Value,
    ui_kit::{
        ButtonStyle, FAMILY_SANS, RADIUS_LG, RADIUS_MD, RADIUS_PILL, TEXT_ALIGN_CENTER,
        TEXT_ALIGN_LEFT, UiRect, WEIGHT_MEDIUM, WEIGHT_REGULAR, WEIGHT_SEMIBOLD, center_text_y,
        icon,
    },
};

use super::scene_v6::{begin_v6_shell, draw_pill_btn, finish_v6_shell};
use super::*;

/// Renders the Desktop v6 Bluetooth Settings tab.
pub(super) fn build_bluetooth_scene(
    state: &SettingsState,
    w: u64,
    h: u64,
) -> (Vec<Value>, Vec<Value>) {
    let (mut sb, pal, lay) = begin_v6_shell(state, w, h, "Bluetooth", false);
    let vp = lay.viewport;
    let x = lay.content.x;
    let cw = lay.content.w;
    let inner_x = x + 14;
    let inner_w = cw.saturating_sub(28);

    // ── Card 1: Bluetooth Controller & Actions ───────────────────────────────────────────────
    let c1_y = vp.y + 4;
    let c1_h = 86u64;
    sb.rounded_rect(x, c1_y, cw, c1_h, RADIUS_LG, pal.bg_surface);
    sb.rounded_border(x, c1_y, cw, c1_h, RADIUS_LG, 1, pal.border_subtle);

    sb.icon(
        inner_x,
        c1_y + 11,
        18,
        icon::BLUETOOTH,
        if state.bt_enabled {
            pal.accent
        } else {
            pal.text_muted
        },
    );
    let paired_lbl = if !state.bt_paired_name.is_empty() {
        state.bt_paired_name.as_str()
    } else if !state.bt_paired_addr.is_empty() {
        state.bt_paired_addr.as_str()
    } else {
        "None"
    };
    let bt_hdr = format!(
        "Bluetooth LE & Audio: {} ({})  ·  Paired: {}",
        if state.bt_enabled {
            "Active"
        } else {
            "Standby"
        },
        state.bt_backend,
        paired_lbl,
    );
    let bt_ctrl = format!(
        "Controller: {}  ·  Audio: {}  ·  {} discovered",
        state.bt_controller_addr,
        state.bt_audio_profile,
        state.bt_devices.len(),
    );
    let hdr_x = inner_x + 26;
    let hdr_w = inner_w.saturating_sub(26);
    sb.text_v6(
        hdr_x,
        c1_y + 9,
        hdr_w as u16,
        12,
        WEIGHT_SEMIBOLD,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        if state.bt_enabled {
            pal.text_primary
        } else {
            pal.text_secondary
        },
        &bt_hdr,
    );
    sb.text_v6(
        hdr_x,
        c1_y + 27,
        hdr_w as u16,
        11,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        pal.text_muted,
        &bt_ctrl,
    );

    let scanning = state.wifi_flow.active_bt_scan_job != 0;
    let btn_y = c1_y + 52;
    let scan_w = 104u64;
    let pair_w = 112u64;
    let disc_w = 104u64;
    draw_pill_btn(
        &mut sb,
        &pal,
        NODE_BTN_BT_SCAN,
        "BtScan",
        if scanning { "Scanning..." } else { "Scan" },
        Some(if scanning {
            icon::SPINNER
        } else {
            icon::REFRESH
        }),
        ButtonStyle::Primary,
        UiRect::new(inner_x, btn_y, scan_w, 26),
    );
    draw_pill_btn(
        &mut sb,
        &pal,
        NODE_BTN_BT_PAIR,
        "BtPair",
        "Pair / Connect",
        Some(icon::BLUETOOTH),
        if state.bt_enabled {
            ButtonStyle::Success
        } else {
            ButtonStyle::Secondary
        },
        UiRect::new(inner_x + scan_w + 8, btn_y, pair_w, 26),
    );
    draw_pill_btn(
        &mut sb,
        &pal,
        NODE_BTN_BT_DISCONNECT,
        "BtDisconnect",
        "Disconnect",
        None,
        if !state.bt_paired_addr.is_empty() {
            ButtonStyle::Danger
        } else {
            ButtonStyle::Ghost
        },
        UiRect::new(inner_x + scan_w + pair_w + 16, btn_y, disc_w, 26),
    );

    // ── Card 2: Discovered Bluetooth Devices ─────────────────────────────────────────────────
    let list_y = c1_y + c1_h + 10;
    let list_h = vp.bottom().saturating_sub(list_y + 6).max(120);
    sb.rounded_rect(x, list_y, cw, list_h, RADIUS_LG, pal.bg_surface);
    sb.rounded_border(x, list_y, cw, list_h, RADIUS_LG, 1, pal.border_subtle);

    let dev_hdr = format!("Devices ({})", state.bt_devices.len());
    sb.text_v6(
        inner_x,
        list_y + 9,
        inner_w as u16,
        12,
        WEIGHT_SEMIBOLD,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        pal.text_primary,
        &dev_hdr,
    );

    let row_h = 44u64;
    let max_rows =
        ((list_h.saturating_sub(34)) / row_h).clamp(2, MAX_VISIBLE_BT_DEVICES as u64) as usize;
    let visible_bt = state.bt_devices.len().min(max_rows);

    if visible_bt == 0 {
        let empty = if scanning {
            "Scanning for nearby Bluetooth LE and Audio devices..."
        } else {
            "No Bluetooth devices discovered yet — click Scan to search."
        };
        sb.text_v6(
            inner_x,
            list_y + 38,
            inner_w as u16,
            11,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            TEXT_ALIGN_LEFT,
            true,
            pal.text_muted,
            empty,
        );
    } else {
        for (idx, dev) in state.bt_devices.iter().take(visible_bt).enumerate() {
            let ry = list_y + 30 + (idx as u64) * row_h;
            if ry + row_h > list_y + list_h {
                break;
            }
            if idx > 0 {
                sb.fill_rect(inner_x, ry, inner_w, 1, pal.border_subtle);
            }
            let row_rect =
                UiRect::new(x + 4, ry + 1, cw.saturating_sub(8), row_h.saturating_sub(2));
            let row_id = NODE_BT_ROW_BASE + idx as u64;
            let is_paired = dev.paired
                || (!state.bt_paired_addr.is_empty() && state.bt_paired_addr == dev.addr);
            let is_sel = state.bt_selected_addr == dev.addr;

            if is_paired {
                sb.rounded_rect(
                    row_rect.x,
                    row_rect.y,
                    row_rect.w,
                    row_rect.h,
                    RADIUS_MD,
                    pal.success_soft,
                );
            } else if is_sel {
                sb.rounded_rect(
                    row_rect.x,
                    row_rect.y,
                    row_rect.w,
                    row_rect.h,
                    RADIUS_MD,
                    pal.accent_soft,
                );
            }

            sb.icon(
                row_rect.x + 12,
                row_rect.y + row_rect.h.saturating_sub(16) / 2,
                16,
                icon::BLUETOOTH,
                if is_paired {
                    pal.success
                } else if is_sel {
                    pal.accent
                } else {
                    pal.text_secondary
                },
            );

            let badge_txt = if is_paired {
                String::from("Connected")
            } else {
                format!("{} dBm", dev.rssi_dbm)
            };
            let badge_w = if is_paired { 74u64 } else { 58u64 };
            let badge_x = row_rect.right().saturating_sub(badge_w + 10);
            let badge_y = row_rect.y + row_rect.h.saturating_sub(20) / 2;
            sb.rounded_rect(
                badge_x,
                badge_y,
                badge_w,
                20,
                RADIUS_PILL,
                if is_paired {
                    pal.bg_surface
                } else {
                    pal.bg_elevated
                },
            );
            sb.text_v6(
                badge_x + 4,
                center_text_y(badge_y, 20, 10),
                badge_w.saturating_sub(8) as u16,
                10,
                WEIGHT_MEDIUM,
                FAMILY_SANS,
                TEXT_ALIGN_CENTER,
                true,
                if is_paired {
                    pal.success
                } else {
                    pal.text_secondary
                },
                &badge_txt,
            );

            let tx = row_rect.x + 36;
            let tw = badge_x.saturating_sub(tx + 8);
            let title_y = row_rect.y + row_rect.h.saturating_sub(28) / 2;
            sb.text_v6(
                tx,
                title_y,
                tw as u16,
                12,
                if is_paired || is_sel {
                    WEIGHT_SEMIBOLD
                } else {
                    WEIGHT_MEDIUM
                },
                FAMILY_SANS,
                TEXT_ALIGN_LEFT,
                true,
                if is_paired {
                    pal.success
                } else {
                    pal.text_primary
                },
                &dev.name,
            );
            let sub = format!("{}  ·  {}", dev.class, dev.addr);
            sb.text_v6(
                tx,
                title_y + 15,
                tw as u16,
                10,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                TEXT_ALIGN_LEFT,
                true,
                pal.text_muted,
                &sub,
            );

            sb.push_node(
                row_id,
                "button",
                &format!("BtRow{idx}"),
                &dev.name,
                &dev.addr,
                false,
                row_rect.as_tuple(),
                &["focus", "click"],
            );
        }
    }

    finish_v6_shell(sb, &pal, &lay, state)
}
