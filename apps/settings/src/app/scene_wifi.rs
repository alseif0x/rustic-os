// SPDX-License-Identifier: Apache-2.0
//! Wi-Fi Data-Plane & Bluetooth LE/Audio tab semantic scene renderer for RusticOS Settings (`M72`/`M80`).

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::Value;

use super::scene::{cmd_rect, cmd_text, fit_line, header_nodes_and_cmds, node, palette_for};
use super::*;

pub(super) fn build_wifi_scene(state: &SettingsState, w: u64, h: u64) -> (Vec<Value>, Vec<Value>) {
    let cw = w.saturating_sub(4).max(500);
    let ch = h.saturating_sub(28).max(420);
    let card_w = cw.saturating_sub(28);
    let pal = palette_for(&state.theme);
    let footer_y = ch.saturating_sub(40);
    let (hdr_nodes, hdr_cmds) = header_nodes_and_cmds(state, cw, &pal);

    let mut children = vec![
        NODE_HEADING,
        NODE_TAB_GENERAL,
        NODE_TAB_USERS,
        NODE_TAB_NETWORK,
        NODE_TAB_WIFI,
        NODE_BTN_SWITCH_USER,
        NODE_BTN_WIFI_SCAN,
        NODE_BTN_WIFI_DISCONNECT,
        NODE_WIFI_SSID_INPUT,
        NODE_WIFI_PASS_INPUT,
        NODE_BTN_WIFI_CONNECT,
        NODE_BTN_BT_SCAN,
        NODE_BTN_BT_PAIR,
        NODE_BTN_BT_DISCONNECT,
        NODE_STATUS,
        NODE_BTN_CLOSE,
    ];
    let visible_aps = state.wifi_aps.len().min(MAX_VISIBLE_WIFI_APS);
    for idx in 0..visible_aps {
        children.push(NODE_WIFI_ROW_BASE + idx as u64);
    }
    let visible_bt = state.bt_devices.len().min(MAX_VISIBLE_BT_DEVICES);
    for idx in 0..visible_bt {
        children.push(NODE_BT_ROW_BASE + idx as u64);
    }

    let mut nodes = vec![node(
        NODE_WINDOW,
        "window",
        "Settings",
        "",
        "",
        false,
        (0, 0, cw, ch),
        &[],
        &children,
    )];
    nodes.extend(hdr_nodes);

    let mut cmds = vec![cmd_rect("fill_rect", 0, 0, cw, ch, pal.bg)];
    cmds.extend(hdr_cmds);

    let ok_fg = if state.theme == "light" {
        pal.green
    } else {
        0xFF6E_E7B7
    };
    let text_w = card_w.saturating_sub(16);

    // Card 1 (y = 36, h = 112, bottom = 148): Driver Domain VM & VirtIO-MMIO Data Plane
    cmds.push(cmd_rect("fill_rect", 14, 36, card_w, 112, pal.card));
    cmds.push(cmd_rect("border", 14, 36, card_w, 112, pal.border));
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
    let conn_line = if state.wifi_connected {
        format!(
            "Wi-Fi: CONNECTED to {} ({}, {} dBm)",
            state.wifi_ssid, state.wifi_security, state.wifi_rssi
        )
    } else {
        format!("Wi-Fi: Disconnected | PCI: {}", state.wifi_pci)
    };
    cmds.push(cmd_text(
        22,
        42,
        if state.wifi_vm_running {
            ok_fg
        } else {
            pal.text
        },
        &fit_line(&vm_line, text_w),
    ));
    cmds.push(cmd_text(22, 59, pal.muted, &fit_line(&hw_line, text_w)));
    cmds.push(cmd_text(22, 76, pal.muted, &fit_line(&dp_line, text_w)));
    cmds.push(cmd_text(
        22,
        93,
        if state.wifi_connected {
            ok_fg
        } else {
            pal.text
        },
        &fit_line(&conn_line, text_w),
    ));

    nodes.push(node(
        NODE_BTN_WIFI_SCAN,
        "button",
        "WifiScan",
        "Scan Networks",
        "",
        false,
        (22, 114, 126, 24),
        &["focus", "click"],
        &[],
    ));
    cmds.push(cmd_rect("fill_rect", 22, 114, 126, 24, pal.accent));
    cmds.push(cmd_text(33, 118, pal.btn_text, "Scan Networks"));

    nodes.push(node(
        NODE_BTN_WIFI_DISCONNECT,
        "button",
        "WifiDisconnect",
        "Disconnect",
        "",
        false,
        (156, 114, 104, 24),
        &["focus", "click"],
        &[],
    ));
    cmds.push(cmd_rect(
        "fill_rect",
        156,
        114,
        104,
        24,
        if state.wifi_connected {
            pal.danger
        } else {
            pal.border
        },
    ));
    cmds.push(cmd_text(168, 118, pal.btn_text, "Disconnect"));

    // Card 2 (y = 154, h = 154, bottom = 308): Wi-Fi Networks & Connect
    cmds.push(cmd_rect("fill_rect", 14, 154, card_w, 154, pal.card));
    cmds.push(cmd_rect("border", 14, 154, card_w, 154, pal.border));
    let ap_hdr = format!(
        "Available Wi-Fi Networks ({}) — click a row to select:",
        state.wifi_aps.len()
    );
    cmds.push(cmd_text(22, 160, pal.text, &fit_line(&ap_hdr, text_w)));
    if visible_aps == 0 {
        cmds.push(cmd_text(
            22,
            190,
            pal.muted,
            &fit_line(
                "No Wi-Fi APs reported yet (requires Intel VT-x/EPT hardware or Scan).",
                text_w,
            ),
        ));
    } else {
        for (idx, ap) in state.wifi_aps.iter().take(visible_aps).enumerate() {
            let row_y = 179 + (idx as u64) * 24;
            let row_id = NODE_WIFI_ROW_BASE + idx as u64;
            let is_conn = state.wifi_connected && state.wifi_ssid == ap.ssid;
            let is_sel = state.wifi_ssid_input == ap.ssid;
            let badge = if is_conn { "*" } else { " " };
            let label = format!(
                "[{badge}] {}  |  Ch {:>2}  |  {} dBm  |  {}",
                ap.ssid, ap.channel, ap.rssi_dbm, ap.security
            );
            nodes.push(node(
                row_id,
                "button",
                &format!("WifiRow{idx}"),
                &ap.ssid,
                "",
                is_sel,
                (22, row_y, text_w, 21),
                &["focus", "click"],
                &[],
            ));
            let row_bg = if is_conn {
                pal.green
            } else if is_sel {
                pal.accent
            } else {
                pal.input
            };
            let row_fg = if is_conn || is_sel {
                pal.btn_text
            } else {
                pal.text
            };
            cmds.push(cmd_rect("fill_rect", 22, row_y, text_w, 21, row_bg));
            cmds.push(cmd_text(
                30,
                row_y + 3,
                row_fg,
                &fit_line(&label, card_w.saturating_sub(32)),
            ));
        }
    }

    let ssid_w = 206u64;
    let pass_x = 236u64;
    let pass_w = 186u64;
    let btn_x = 430u64;
    let btn_w = (14 + card_w).saturating_sub(btn_x + 8).clamp(84, 144);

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

    nodes.push(node(
        NODE_WIFI_SSID_INPUT,
        "textbox",
        "WifiSsid",
        "SSID",
        &state.wifi_ssid_input,
        state.focused_input == NODE_WIFI_SSID_INPUT,
        (22, 256, ssid_w, 24),
        &["focus", "click", "set_value", "submit"],
        &[],
    ));
    cmds.push(cmd_rect("fill_rect", 22, 256, ssid_w, 24, pal.input));
    cmds.push(cmd_rect(
        "border",
        22,
        256,
        ssid_w,
        24,
        if state.focused_input == NODE_WIFI_SSID_INPUT {
            pal.accent
        } else {
            pal.border
        },
    ));
    cmds.push(cmd_text(
        30,
        260,
        if state.wifi_ssid_input.is_empty() {
            pal.muted
        } else {
            pal.text
        },
        &fit_line(&ssid_disp, ssid_w.saturating_sub(14)),
    ));

    nodes.push(node(
        NODE_WIFI_PASS_INPUT,
        "textbox",
        "WifiPassphrase",
        "Passphrase",
        "",
        state.focused_input == NODE_WIFI_PASS_INPUT,
        (pass_x, 256, pass_w, 24),
        &["focus", "click", "set_value", "submit"],
        &[],
    ));
    cmds.push(cmd_rect("fill_rect", pass_x, 256, pass_w, 24, pal.input));
    cmds.push(cmd_rect(
        "border",
        pass_x,
        256,
        pass_w,
        24,
        if state.focused_input == NODE_WIFI_PASS_INPUT {
            pal.accent
        } else {
            pal.border
        },
    ));
    cmds.push(cmd_text(
        pass_x + 8,
        260,
        if state.wifi_pass_input.is_empty() {
            pal.muted
        } else {
            pal.text
        },
        &fit_line(&pass_disp, pass_w.saturating_sub(14)),
    ));

    nodes.push(node(
        NODE_BTN_WIFI_CONNECT,
        "button",
        "WifiConnect",
        "Connect",
        "",
        false,
        (btn_x, 256, btn_w, 24),
        &["focus", "click"],
        &[],
    ));
    cmds.push(cmd_rect("fill_rect", btn_x, 256, btn_w, 24, pal.green));
    cmds.push(cmd_text(
        btn_x + btn_w.saturating_sub(56) / 2,
        260,
        pal.btn_text,
        "Connect",
    ));

    cmds.push(cmd_text(
        22,
        286,
        pal.muted,
        &fit_line(
            "Passphrases stay in RAM only; profile saved to /etc/net/wifi.cfg",
            text_w,
        ),
    ));

    // Card 3 (y = 314, h = 156, bottom = 470, 10px above footer_y = 480): Bluetooth LE / Audio
    cmds.push(cmd_rect("fill_rect", 14, 314, card_w, 156, pal.card));
    cmds.push(cmd_rect("border", 14, 314, card_w, 156, pal.border));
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
    cmds.push(cmd_text(
        22,
        320,
        if state.bt_enabled { ok_fg } else { pal.text },
        &fit_line(&bt_hdr, text_w),
    ));
    cmds.push(cmd_text(22, 337, pal.muted, &fit_line(&bt_ctrl, text_w)));

    nodes.push(node(
        NODE_BTN_BT_SCAN,
        "button",
        "BtScan",
        "BT Scan",
        "",
        false,
        (22, 356, 92, 24),
        &["focus", "click"],
        &[],
    ));
    cmds.push(cmd_rect("fill_rect", 22, 356, 92, 24, pal.accent));
    cmds.push(cmd_text(40, 360, pal.btn_text, "BT Scan"));

    nodes.push(node(
        NODE_BTN_BT_PAIR,
        "button",
        "BtPair",
        "BT Pair",
        "",
        false,
        (122, 356, 92, 24),
        &["focus", "click"],
        &[],
    ));
    cmds.push(cmd_rect(
        "fill_rect",
        122,
        356,
        92,
        24,
        if state.bt_enabled {
            pal.green
        } else {
            pal.accent
        },
    ));
    cmds.push(cmd_text(140, 360, pal.btn_text, "BT Pair"));

    nodes.push(node(
        NODE_BTN_BT_DISCONNECT,
        "button",
        "BtDisconnect",
        "BT Disconnect",
        "",
        false,
        (222, 356, 122, 24),
        &["focus", "click"],
        &[],
    ));
    cmds.push(cmd_rect(
        "fill_rect",
        222,
        356,
        122,
        24,
        if !state.bt_paired_addr.is_empty() {
            pal.danger
        } else {
            pal.border
        },
    ));
    cmds.push(cmd_text(231, 360, pal.btn_text, "BT Disconnect"));

    if visible_bt == 0 {
        cmds.push(cmd_text(
            22,
            402,
            pal.muted,
            &fit_line(
                "No Bluetooth HCI controller or LE devices discovered (standby).",
                text_w,
            ),
        ));
    } else {
        for (idx, dev) in state.bt_devices.iter().take(visible_bt).enumerate() {
            let row_y = 388 + (idx as u64) * 24;
            let row_id = NODE_BT_ROW_BASE + idx as u64;
            let is_paired = dev.paired
                || (!state.bt_paired_addr.is_empty() && state.bt_paired_addr == dev.addr);
            let is_sel = state.bt_selected_addr == dev.addr;
            let badge = if is_paired { "*" } else { " " };
            let label = format!(
                "[{badge}] {} | {} | {} dBm | {}",
                dev.name, dev.addr, dev.rssi_dbm, dev.class
            );
            nodes.push(node(
                row_id,
                "button",
                &format!("BtRow{idx}"),
                &dev.name,
                &dev.addr,
                is_sel,
                (22, row_y, text_w, 21),
                &["focus", "click"],
                &[],
            ));
            let row_bg = if is_paired {
                pal.green
            } else if is_sel {
                pal.accent
            } else {
                pal.input
            };
            let row_fg = if is_paired || is_sel {
                pal.btn_text
            } else {
                pal.text
            };
            cmds.push(cmd_rect("fill_rect", 22, row_y, text_w, 21, row_bg));
            cmds.push(cmd_text(
                30,
                row_y + 3,
                row_fg,
                &fit_line(&label, card_w.saturating_sub(32)),
            ));
        }
    }

    // Footer
    nodes.push(node(
        NODE_STATUS,
        "label",
        "Status",
        &state.status_line,
        "",
        false,
        (14, footer_y + 4, card_w.saturating_sub(100), 22),
        &[],
        &[],
    ));
    nodes.push(node(
        NODE_BTN_CLOSE,
        "button",
        "Close",
        "Close",
        "",
        false,
        (cw.saturating_sub(102), footer_y, 88, 28),
        &["focus", "click"],
        &[],
    ));
    cmds.push(cmd_text(
        14,
        footer_y + 6,
        pal.muted,
        &fit_line(&state.status_line, card_w.saturating_sub(100)),
    ));
    cmds.push(cmd_rect(
        "fill_rect",
        cw.saturating_sub(102),
        footer_y,
        88,
        28,
        pal.danger,
    ));
    cmds.push(cmd_text(
        cw.saturating_sub(78),
        footer_y + 6,
        pal.btn_text,
        "Close",
    ));

    (nodes, cmds)
}
