// SPDX-License-Identifier: Apache-2.0
//! Wi-Fi & VT-d Driver Domain VM tab semantic scene renderer for RusticOS Settings (`M72`).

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
        NODE_STATUS,
        NODE_BTN_CLOSE,
    ];
    let visible_aps = state.wifi_aps.len().min(MAX_VISIBLE_WIFI_APS);
    for idx in 0..visible_aps {
        children.push(NODE_WIFI_ROW_BASE + idx as u64);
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

    // Card 1: VT-x / VT-d Driver Domain VM & Active Association
    cmds.push(cmd_rect("fill_rect", 14, 38, card_w, 110, pal.card));
    cmds.push(cmd_rect("border", 14, 38, card_w, 110, pal.border));
    let vm_line = format!(
        "Driver Domain VM: {} ({}) | Exits: {}",
        if state.wifi_vm_running {
            "RUNNING"
        } else {
            "STANDBY"
        },
        state.wifi_backend,
        state.wifi_guest_exits,
    );
    let hw_line = format!(
        "VT-x:{} EPT:{} VT-d:{} | BT:{} | PCI: {}",
        if state.wifi_vtx { "ON" } else { "OFF" },
        if state.wifi_ept { "ON" } else { "OFF" },
        if state.wifi_vtd { "ON" } else { "OFF" },
        if state.wifi_bt { "READY" } else { "OFF" },
        state.wifi_pci,
    );
    let conn_line = if state.wifi_connected {
        format!(
            "Wi-Fi: CONNECTED to {} ({}, {} dBm)",
            state.wifi_ssid, state.wifi_security, state.wifi_rssi
        )
    } else {
        String::from("Wi-Fi: Disconnected (select an access point below)")
    };
    let ok_fg = if state.theme == "light" {
        pal.green
    } else {
        0xFF6E_E7B7
    };
    cmds.push(cmd_text(
        22,
        45,
        if state.wifi_vm_running {
            ok_fg
        } else {
            pal.text
        },
        &fit_line(&vm_line, card_w.saturating_sub(16)),
    ));
    cmds.push(cmd_text(
        22,
        66,
        pal.muted,
        &fit_line(&hw_line, card_w.saturating_sub(16)),
    ));
    cmds.push(cmd_text(
        22,
        87,
        if state.wifi_connected {
            ok_fg
        } else {
            pal.text
        },
        &fit_line(&conn_line, card_w.saturating_sub(16)),
    ));

    nodes.push(node(
        NODE_BTN_WIFI_SCAN,
        "button",
        "WifiScan",
        "Scan Networks",
        "",
        false,
        (22, 112, 132, 26),
        &["focus", "click"],
        &[],
    ));
    cmds.push(cmd_rect("fill_rect", 22, 112, 132, 26, pal.accent));
    cmds.push(cmd_text(36, 118, pal.btn_text, "Scan Networks"));

    nodes.push(node(
        NODE_BTN_WIFI_DISCONNECT,
        "button",
        "WifiDisconnect",
        "Disconnect",
        "",
        false,
        (162, 112, 112, 26),
        &["focus", "click"],
        &[],
    ));
    cmds.push(cmd_rect(
        "fill_rect",
        162,
        112,
        112,
        26,
        if state.wifi_connected {
            pal.danger
        } else {
            pal.border
        },
    ));
    cmds.push(cmd_text(178, 118, pal.btn_text, "Disconnect"));

    // Card 2: Discovered 802.11 Access Points
    cmds.push(cmd_rect("fill_rect", 14, 158, card_w, 164, pal.card));
    cmds.push(cmd_rect("border", 14, 158, card_w, 164, pal.border));
    let ap_hdr = format!(
        "Available Wi-Fi Networks ({}) — click a row to select:",
        state.wifi_aps.len()
    );
    cmds.push(cmd_text(
        22,
        165,
        pal.text,
        &fit_line(&ap_hdr, card_w.saturating_sub(16)),
    ));
    if visible_aps == 0 {
        cmds.push(cmd_text(
            22,
            196,
            pal.muted,
            &fit_line(
                "No Wi-Fi APs reported yet (requires Intel VT-x/EPT hardware or Scan).",
                card_w.saturating_sub(16),
            ),
        ));
    } else {
        for (idx, ap) in state.wifi_aps.iter().take(MAX_VISIBLE_WIFI_APS).enumerate() {
            let row_y = 188 + (idx as u64) * 25;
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
                (22, row_y, card_w.saturating_sub(16), 22),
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
            cmds.push(cmd_rect(
                "fill_rect",
                22,
                row_y,
                card_w.saturating_sub(16),
                22,
                row_bg,
            ));
            cmds.push(cmd_text(
                30,
                row_y + 4,
                row_fg,
                &fit_line(&label, card_w.saturating_sub(32)),
            ));
        }
    }

    // Card 3: Join Wireless Network
    cmds.push(cmd_rect("fill_rect", 14, 332, card_w, 108, pal.card));
    cmds.push(cmd_rect("border", 14, 332, card_w, 108, pal.border));
    cmds.push(cmd_text(
        22,
        340,
        pal.text,
        "Connect to Wi-Fi Network (WPA3-SAE / WPA2-PSK / Open):",
    ));

    let ssid_w = 216u64;
    let pass_x = 22 + ssid_w + 8;
    let pass_w = 196u64;
    let btn_x = pass_x + pass_w + 8;
    let btn_w = card_w.saturating_sub(btn_x - 14 + 8).clamp(84, 124);

    let ssid_disp = if state.wifi_ssid_input.is_empty() {
        String::from("(SSID)")
    } else {
        state.wifi_ssid_input.clone()
    };
    let pass_disp = if state.wifi_pass_input.is_empty() {
        String::from("(passphrase)")
    } else {
        "*".repeat(state.wifi_pass_input.len().min(22))
    };

    nodes.push(node(
        NODE_WIFI_SSID_INPUT,
        "textbox",
        "WifiSsid",
        "SSID",
        &state.wifi_ssid_input,
        state.focused_input == NODE_WIFI_SSID_INPUT,
        (22, 366, ssid_w, 26),
        &["focus", "click", "set_value", "submit"],
        &[],
    ));
    cmds.push(cmd_rect("fill_rect", 22, 366, ssid_w, 26, pal.input));
    cmds.push(cmd_rect(
        "border",
        22,
        366,
        ssid_w,
        26,
        if state.focused_input == NODE_WIFI_SSID_INPUT {
            pal.accent
        } else {
            pal.border
        },
    ));
    cmds.push(cmd_text(
        30,
        372,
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
        (pass_x, 366, pass_w, 26),
        &["focus", "click", "set_value", "submit"],
        &[],
    ));
    cmds.push(cmd_rect("fill_rect", pass_x, 366, pass_w, 26, pal.input));
    cmds.push(cmd_rect(
        "border",
        pass_x,
        366,
        pass_w,
        26,
        if state.focused_input == NODE_WIFI_PASS_INPUT {
            pal.accent
        } else {
            pal.border
        },
    ));
    cmds.push(cmd_text(
        pass_x + 8,
        372,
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
        (btn_x, 366, btn_w, 26),
        &["focus", "click"],
        &[],
    ));
    cmds.push(cmd_rect("fill_rect", btn_x, 366, btn_w, 26, pal.green));
    cmds.push(cmd_text(btn_x + 18, 372, pal.btn_text, "Connect"));

    cmds.push(cmd_text(
        22,
        406,
        pal.muted,
        &fit_line(
            "Passphrases stay in RAM only; profile saved to /etc/net/wifi.cfg",
            card_w.saturating_sub(16),
        ),
    ));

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
