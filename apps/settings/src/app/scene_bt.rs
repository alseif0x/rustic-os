// SPDX-License-Identifier: Apache-2.0
//! Dedicated Aurora Forge v5 Bluetooth LE / Audio tab renderer for RusticOS Settings.

use alloc::{format, vec::Vec};
use rustic_sdk::{
    rbus::Value,
    ui_kit::{ButtonStyle, FAMILY_SANS, WEIGHT_BOLD, WEIGHT_REGULAR, center_text_y},
};

use super::scene::{begin_settings_shell, finish_settings_shell, fit_line};
use super::*;

pub(super) fn build_bluetooth_scene(
    state: &SettingsState,
    w: u64,
    h: u64,
) -> (Vec<Value>, Vec<Value>) {
    let (mut sb, pal, lay) = begin_settings_shell(state, w, h, "Bluetooth");
    let x = lay.main_x;
    let cw = lay.main_w;
    let inner_x = x + 12;
    let text_w = cw.saturating_sub(24);

    // Card 1 (y = 32..118): Bluetooth HCI Controller & Actions.
    sb.card(&pal, x, 32, cw, 86, 10);
    let bt_paired_label = if !state.bt_paired_name.is_empty() {
        state.bt_paired_name.as_str()
    } else if !state.bt_paired_addr.is_empty() {
        state.bt_paired_addr.as_str()
    } else {
        "none"
    };
    let bt_hdr = format!(
        "Bluetooth LE/Audio: {} ({}) | Paired: {}",
        if state.bt_enabled {
            "ACTIVE"
        } else {
            "STANDBY"
        },
        state.bt_backend,
        bt_paired_label,
    );
    let bt_ctrl = format!(
        "Controller: {} | Audio: {} | Devices: {}",
        state.bt_controller_addr,
        state.bt_audio_profile,
        state.bt_devices.len(),
    );
    sb.text_px(
        inner_x,
        38,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        if state.bt_enabled {
            pal.success
        } else {
            pal.text_primary
        },
        &fit_line(&bt_hdr, text_w),
    );
    sb.text_px(
        inner_x,
        56,
        11,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_muted,
        &fit_line(&bt_ctrl, text_w),
    );

    let scanning = state.wifi_flow.active_bt_scan_job != 0;
    sb.button(
        NODE_BTN_BT_SCAN,
        "BtScan",
        if scanning { "Scanning..." } else { "BT Scan" },
        ButtonStyle::Primary,
        inner_x,
        82,
        104,
        24,
        &pal,
    );
    sb.button(
        NODE_BTN_BT_PAIR,
        "BtPair",
        "BT Pair",
        if state.bt_enabled {
            ButtonStyle::Success
        } else {
            ButtonStyle::Secondary
        },
        inner_x + 112,
        82,
        92,
        24,
        &pal,
    );
    sb.button(
        NODE_BTN_BT_DISCONNECT,
        "BtDisconnect",
        "BT Disconnect",
        if !state.bt_paired_addr.is_empty() {
            ButtonStyle::Danger
        } else {
            ButtonStyle::Ghost
        },
        inner_x + 212,
        82,
        134,
        24,
        &pal,
    );

    // Card 2 (y = 124..footer-10): Discovered Bluetooth Devices.
    let list_y = 124u64;
    let list_h = lay.footer_y.saturating_sub(list_y + 10).max(160);
    sb.card(&pal, x, list_y, cw, list_h, 10);
    let dev_hdr = format!("Discovered Bluetooth Devices ({}):", state.bt_devices.len());
    sb.text_px(
        inner_x,
        list_y + 8,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &fit_line(&dev_hdr, text_w),
    );

    let max_rows =
        ((list_h.saturating_sub(36)) / 24).clamp(3, MAX_VISIBLE_BT_DEVICES as u64) as usize;
    let visible_bt = state.bt_devices.len().min(max_rows);
    if visible_bt == 0 {
        sb.text_px(
            inner_x,
            list_y + 34,
            11,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            pal.text_muted,
            &fit_line(
                "No Bluetooth HCI controller or LE devices discovered.",
                text_w,
            ),
        );
    } else {
        for (idx, dev) in state.bt_devices.iter().take(visible_bt).enumerate() {
            let row_y = list_y + 30 + (idx as u64) * 24;
            let row_id = NODE_BT_ROW_BASE + idx as u64;
            let is_paired = dev.paired
                || (!state.bt_paired_addr.is_empty() && state.bt_paired_addr == dev.addr);
            let is_sel = state.bt_selected_addr == dev.addr;
            let badge = if is_paired { "*" } else { " " };
            let label = format!(
                "[{badge}] {} | {} | {} dBm | {}",
                dev.name, dev.addr, dev.rssi_dbm, dev.class
            );
            let row_bg = if is_paired {
                pal.success_soft
            } else if is_sel {
                pal.accent_soft
            } else {
                pal.bg_elevated
            };
            sb.rounded_rect(inner_x, row_y, text_w, 21, 6, row_bg);
            if is_paired || is_sel {
                sb.rounded_border(
                    inner_x,
                    row_y,
                    text_w,
                    21,
                    6,
                    1,
                    if is_paired { pal.success } else { pal.accent },
                );
            }
            sb.text_px(
                inner_x + 8,
                center_text_y(row_y, 21, 11),
                11,
                if is_paired || is_sel {
                    WEIGHT_BOLD
                } else {
                    WEIGHT_REGULAR
                },
                FAMILY_SANS,
                if is_paired {
                    pal.success
                } else {
                    pal.text_primary
                },
                &fit_line(&label, text_w.saturating_sub(16)),
            );
            sb.push_node(
                row_id,
                "button",
                &format!("BtRow{idx}"),
                &dev.name,
                &dev.addr,
                is_sel,
                (inner_x, row_y, text_w, 21),
                &["focus", "click"],
            );
        }
    }

    finish_settings_shell(sb, &pal, &lay, state)
}
