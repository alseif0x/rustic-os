// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 Wi-Fi Data-Plane & Bluetooth LE/Audio tab renderer for RusticOS Settings.

use alloc::{format, string::String, vec::Vec};
use rustic_sdk::{
    rbus::Value,
    ui_kit::{ButtonStyle, FAMILY_SANS, WEIGHT_BOLD, WEIGHT_REGULAR, center_text_y},
};

use super::scene::{begin_settings_shell, draw_input, finish_settings_shell, fit_line};
use super::*;

pub(super) fn build_wifi_scene(state: &SettingsState, w: u64, h: u64) -> (Vec<Value>, Vec<Value>) {
    let (mut sb, pal, lay) = begin_settings_shell(state, w, h, "Wi-Fi & Bluetooth");
    let x = lay.main_x;
    let cw = lay.main_w;
    let inner_x = x + 12;
    let text_w = cw.saturating_sub(24);

    // Card 1 (y = 32..160): Driver Domain VM, DD-CTRL Agent & VirtIO-MMIO Data Plane.
    sb.card(&pal, x, 32, cw, 128, 10);
    let vm_line = format!(
        "Driver VM: {} ({}) | Exits: {}",
        if state.wifi_vm_running {
            "RUNNING"
        } else {
            "STANDBY"
        },
        state.wifi_backend,
        state.wifi_guest_exits,
    );
    let hw_line = format!(
        "VT-x:{} EPT:{} VT-d:{} | Guest: {}",
        if state.wifi_vtx { "ON" } else { "OFF" },
        if state.wifi_ept { "ON" } else { "OFF" },
        if state.wifi_vtd { "ON" } else { "OFF" },
        state.wifi_guest_kind,
    );
    let dp_line = format!(
        "Data Plane: MMIO={} TX={} RX={} VMRESUME={} MAC={}",
        state.wifi_mmio_exits,
        state.wifi_tx_frames,
        state.wifi_rx_frames,
        state.wifi_vmresume,
        state.wifi_virtio_mac,
    );
    let agent_ver = if state.wifi_dd_kernel_ver.is_empty() {
        state.wifi_net_kind.as_str()
    } else {
        state.wifi_dd_kernel_ver.as_str()
    };
    let agent_line = format!(
        "Agent: {} ({}) | L2 TX/RX: {}/{} | Restarts: {}",
        if state.wifi_dd_agent_ready {
            "READY"
        } else {
            "STANDBY"
        },
        agent_ver,
        state.wifi_l2_tx,
        state.wifi_l2_rx,
        state.wifi_restart_count,
    );
    let conn_line = if state.wifi_connected {
        format!(
            "Wi-Fi: CONNECTED to {} ({}, {} dBm)",
            state.wifi_ssid, state.wifi_security, state.wifi_rssi
        )
    } else {
        format!("Wi-Fi: Disconnected | PCI: {}", state.wifi_pci)
    };
    sb.text_px(
        inner_x,
        37,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        if state.wifi_vm_running {
            pal.success
        } else {
            pal.text_primary
        },
        &fit_line(&vm_line, text_w),
    );
    sb.text_px(
        inner_x,
        54,
        11,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_secondary,
        &fit_line(&hw_line, text_w),
    );
    sb.text_px(
        inner_x,
        71,
        11,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_muted,
        &fit_line(&dp_line, text_w),
    );
    sb.text_px(
        inner_x,
        88,
        11,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        if state.wifi_dd_agent_ready {
            pal.success
        } else {
            pal.text_secondary
        },
        &fit_line(&agent_line, text_w),
    );
    sb.text_px(
        inner_x,
        105,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        if state.wifi_connected {
            pal.success
        } else {
            pal.text_primary
        },
        &fit_line(&conn_line, text_w),
    );

    sb.button(
        NODE_BTN_WIFI_SCAN,
        "WifiScan",
        "Scan Wi-Fi",
        ButtonStyle::Primary,
        inner_x,
        128,
        110,
        24,
        &pal,
    );
    sb.button(
        NODE_BTN_WIFI_DISCONNECT,
        "WifiDisconnect",
        "Disconnect",
        if state.wifi_connected {
            ButtonStyle::Danger
        } else {
            ButtonStyle::Ghost
        },
        inner_x + 118,
        128,
        108,
        24,
        &pal,
    );
    sb.button(
        NODE_BTN_WIFI_RESTART,
        "WifiRestartVm",
        "Restart VM (FLR)",
        if state.wifi_vm_running {
            ButtonStyle::Secondary
        } else {
            ButtonStyle::Ghost
        },
        inner_x + 234,
        128,
        152,
        24,
        &pal,
    );

    // Card 2 (y = 166..314): Wi-Fi Networks & Connect.
    sb.card(&pal, x, 166, cw, 148, 10);
    let ap_hdr = format!(
        "Available Wi-Fi Networks ({}) — click a row to select:",
        state.wifi_aps.len()
    );
    sb.text_px(
        inner_x,
        172,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &fit_line(&ap_hdr, text_w),
    );
    let visible_aps = state.wifi_aps.len().min(MAX_VISIBLE_WIFI_APS);
    if visible_aps == 0 {
        sb.text_px(
            inner_x,
            196,
            11,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            pal.text_muted,
            &fit_line(
                "No Wi-Fi APs reported yet (requires Intel VT-x/EPT or Scan).",
                text_w,
            ),
        );
        if let Some(last_log) = state
            .wifi_guest_log
            .lines()
            .rev()
            .map(str::trim)
            .find(|l| !l.is_empty())
        {
            let diag = format!("VM Log: {last_log}");
            sb.text_px(
                inner_x,
                216,
                10,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                pal.text_secondary,
                &fit_line(&diag, text_w),
            );
        }
    } else {
        for (idx, ap) in state.wifi_aps.iter().take(visible_aps).enumerate() {
            let row_y = 191 + (idx as u64) * 21;
            let row_id = NODE_WIFI_ROW_BASE + idx as u64;
            let is_conn = state.wifi_connected && state.wifi_ssid == ap.ssid;
            let is_sel = state.wifi_ssid_input == ap.ssid;
            let badge = if is_conn { "*" } else { " " };
            let label = format!(
                "[{badge}] {}  |  Ch {:>2}  |  {} dBm  |  {}",
                ap.ssid, ap.channel, ap.rssi_dbm, ap.security
            );
            let row_bg = if is_conn {
                pal.success_soft
            } else if is_sel {
                pal.accent_soft
            } else {
                pal.bg_elevated
            };
            sb.rounded_rect(inner_x, row_y, text_w, 19, 6, row_bg);
            if is_conn || is_sel {
                sb.rounded_border(
                    inner_x,
                    row_y,
                    text_w,
                    19,
                    6,
                    1,
                    if is_conn { pal.success } else { pal.accent },
                );
            }
            sb.text_px(
                inner_x + 8,
                center_text_y(row_y, 19, 11),
                11,
                if is_conn || is_sel {
                    WEIGHT_BOLD
                } else {
                    WEIGHT_REGULAR
                },
                FAMILY_SANS,
                if is_conn {
                    pal.success
                } else {
                    pal.text_primary
                },
                &fit_line(&label, text_w.saturating_sub(16)),
            );
            sb.push_node(
                row_id,
                "button",
                &format!("WifiRow{idx}"),
                &ap.ssid,
                "",
                is_sel,
                (inner_x, row_y, text_w, 19),
                &["focus", "click"],
            );
        }
    }

    let btn_w = 96u64;
    let in_w = (text_w.saturating_sub(btn_w + 16)) / 2;
    let ssid_disp = if state.wifi_ssid_input.is_empty() {
        String::from("(SSID)")
    } else {
        state.wifi_ssid_input.clone()
    };
    let pass_disp = if state.wifi_pass_input.is_empty() {
        String::from("(passphrase)")
    } else {
        "*".repeat(state.wifi_pass_input.len().min(20))
    };
    draw_input(
        &mut sb,
        &pal,
        NODE_WIFI_SSID_INPUT,
        "WifiSsid",
        "textbox",
        "SSID",
        &state.wifi_ssid_input,
        &ssid_disp,
        state.wifi_ssid_input.is_empty(),
        state.focused_input == NODE_WIFI_SSID_INPUT,
        (inner_x, 258, in_w, 24),
    );
    draw_input(
        &mut sb,
        &pal,
        NODE_WIFI_PASS_INPUT,
        "WifiPassphrase",
        "textbox",
        "Passphrase",
        "",
        &pass_disp,
        state.wifi_pass_input.is_empty(),
        state.focused_input == NODE_WIFI_PASS_INPUT,
        (inner_x + in_w + 8, 258, in_w, 24),
    );
    sb.button(
        NODE_BTN_WIFI_CONNECT,
        "WifiConnect",
        "Connect",
        ButtonStyle::Success,
        inner_x + 2 * in_w + 16,
        258,
        btn_w,
        24,
        &pal,
    );
    sb.text_px(
        inner_x,
        290,
        11,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_muted,
        &fit_line(
            "Passphrases stay in RAM only; profile saved to /etc/net/wifi.cfg",
            text_w,
        ),
    );

    // Card 3 (y = 320..476): Bluetooth LE / Audio.
    sb.card(&pal, x, 320, cw, 156, 10);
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
        326,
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
        344,
        11,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_muted,
        &fit_line(&bt_ctrl, text_w),
    );

    sb.button(
        NODE_BTN_BT_SCAN,
        "BtScan",
        "BT Scan",
        ButtonStyle::Secondary,
        inner_x,
        366,
        92,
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
        inner_x + 100,
        366,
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
        inner_x + 200,
        366,
        134,
        24,
        &pal,
    );

    let visible_bt = state.bt_devices.len().min(MAX_VISIBLE_BT_DEVICES);
    if visible_bt == 0 {
        sb.text_px(
            inner_x,
            404,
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
            let row_y = 396 + (idx as u64) * 24;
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
