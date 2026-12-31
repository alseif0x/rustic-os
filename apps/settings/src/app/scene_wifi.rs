// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 Redesigned Wi-Fi tab renderer for RusticOS Settings.
//!
//! Layout works cleanly at both `600x548` and `720x580+`:
//! - Card 1 (~76 px): Compact connection summary + live IP/GW/DNS + Firewall badge + Scan/Disconnect
//! - Live Progress Banner (~34 px, visible during scan/connect/failure): 4-stage pipeline + Cancel
//! - Card 2: Paginated AP list (7-8 rows/page), sorted Connected-first then RSSI descending, Saved badge
//! - Card 3 (~82 px): Clean Connect footer (SSID, masked Passphrase + Show/Hide, Save toggle, Connect)

use alloc::{format, string::String, vec::Vec};
use rustic_sdk::{
    rbus::Value,
    ui_kit::{
        ButtonStyle, FAMILY_SANS, WEIGHT_BOLD, WEIGHT_MEDIUM, WEIGHT_REGULAR, center_text_y,
        text_width,
    },
};

use super::scene::{begin_settings_shell, draw_input_opts, finish_settings_shell, fit_line};
use super::wifi_flow::{WifiOpStage, sorted_wifi_aps, total_pages};
use super::*;

/// Computes how many Wi-Fi AP rows fit per page for the current window size and banner state.
pub(super) fn wifi_rows_per_page(state: &SettingsState, w: u64, h: u64) -> usize {
    let lay = super::scene::SettingsLayout::compute(w, h);
    let show_banner = state.wifi_flow.stage != WifiOpStage::Idle;
    let list_y = if show_banner { 154u64 } else { 114u64 };
    let footer_card_y = lay.footer_y.saturating_sub(88);
    let list_h = footer_card_y.saturating_sub(list_y + 6);
    ((list_h.saturating_sub(34)) / 23).clamp(5, MAX_VISIBLE_WIFI_APS as u64) as usize
}

fn masked_tail(raw: &str, max_chars: usize, reveal: bool) -> String {
    let count = raw.chars().count();
    if count == 0 {
        return String::from("(passphrase)");
    }
    let cap = max_chars.max(4);
    if reveal {
        if count <= cap {
            String::from(raw)
        } else {
            raw.chars().skip(count - cap).collect()
        }
    } else {
        "\u{2022}".repeat(count.min(cap))
    }
}

pub(super) fn build_wifi_scene(state: &SettingsState, w: u64, h: u64) -> (Vec<Value>, Vec<Value>) {
    let (mut sb, pal, lay) = begin_settings_shell(state, w, h, "Wi-Fi");
    let x = lay.main_x;
    let cw = lay.main_w;
    let inner_x = x + 12;
    let text_w = cw.saturating_sub(24);

    // Card 1 (y = 32..108, h = 76): Compact Connection Summary Bar.
    sb.card(&pal, x, 32, cw, 76, 10);
    let conn_line = if state.wifi_connected {
        format!(
            "Connected: {} ({}, {} dBm)",
            state.wifi_ssid, state.wifi_security, state.wifi_rssi
        )
    } else if state.wifi_dd_agent_ready {
        String::from("Wi-Fi: Disconnected | Driver Agent: READY")
    } else if state.wifi_vm_running {
        String::from("Wi-Fi: Disconnected | Driver VM: STARTING")
    } else {
        format!("Wi-Fi: Disconnected | Backend: {}", state.wifi_backend)
    };
    let net_line = if !state.net_available {
        format!(
            "IP: unavailable | Firewall: {}",
            state.net_profile.to_ascii_uppercase()
        )
    } else if !state.net_dhcp && (state.net_ip == "10.0.2.15" || state.net_ip == "0.0.0.0") {
        format!(
            "IP: waiting for DHCP | Firewall: {} | TLS: {} CAs",
            state.net_profile.to_ascii_uppercase(),
            state.net_anchors
        )
    } else {
        format!(
            "IP: {} | GW: {} | DNS: {} | FW: {}",
            state.net_ip,
            state.net_gateway,
            state.net_dns,
            state.net_profile.to_ascii_uppercase()
        )
    };
    sb.text_px(
        inner_x,
        37,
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
    sb.text_px(
        inner_x,
        55,
        11,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_secondary,
        &fit_line(&net_line, text_w),
    );

    let scanning =
        state.wifi_flow.active_scan_job != 0 || state.wifi_flow.stage == WifiOpStage::Scanning;
    sb.button(
        NODE_BTN_WIFI_SCAN,
        "WifiScan",
        if scanning { "Scanning..." } else { "Scan" },
        ButtonStyle::Primary,
        inner_x,
        78,
        96,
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
        inner_x + 104,
        78,
        104,
        24,
        &pal,
    );
    let badge_text = format!(
        "FW: {} | TLS: {}",
        state.net_profile.to_ascii_uppercase(),
        state.net_anchors
    );
    let badge_x = inner_x + 216;
    if text_w > 224 {
        sb.text_px(
            badge_x,
            83,
            11,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            if state.net_profile == "public_web" {
                pal.success
            } else if state.net_profile == "offline" {
                pal.warning
            } else {
                pal.text_secondary
            },
            &fit_line(&badge_text, text_w.saturating_sub(216)),
        );
    }

    // Optional Inline Live 4-Stage Progress / Failure Banner (y = 114..148, h = 34).
    let show_banner = state.wifi_flow.stage != WifiOpStage::Idle;
    if show_banner {
        let (bg, border, fg) = match state.wifi_flow.stage {
            WifiOpStage::Connected => (pal.success_soft, pal.success, pal.success),
            WifiOpStage::Failed => (pal.danger_soft, pal.danger, pal.danger),
            _ => (pal.accent_soft, pal.accent, pal.text_primary),
        };
        sb.rounded_rect(x, 114, cw, 34, 8, bg);
        sb.rounded_border(x, 114, cw, 34, 8, 1, border);
        let can_cancel = state.wifi_flow.stage.is_connect_active();
        let msg_w = if can_cancel {
            text_w.saturating_sub(82)
        } else {
            text_w
        };
        let banner = state.wifi_flow.banner_text();
        sb.text_px(
            inner_x,
            center_text_y(114, 34, 11),
            11,
            WEIGHT_BOLD,
            FAMILY_SANS,
            fg,
            &fit_line(&banner, msg_w),
        );
        if can_cancel {
            sb.button(
                NODE_BTN_WIFI_CANCEL,
                "WifiCancel",
                "Cancel",
                ButtonStyle::Danger,
                inner_x + text_w.saturating_sub(74),
                120,
                74,
                22,
                &pal,
            );
        }
    }

    // Card 2: Paginated Available Networks (7-8 rows/page, sorted Connected-first then RSSI desc).
    let list_y = if show_banner { 154u64 } else { 114u64 };
    let footer_card_y = lay.footer_y.saturating_sub(88);
    let list_h = footer_card_y.saturating_sub(list_y + 6).max(140);
    sb.card(&pal, x, list_y, cw, list_h, 10);

    let sorted = sorted_wifi_aps(&state.wifi_aps, state.wifi_connected, &state.wifi_ssid);
    let per_page = wifi_rows_per_page(state, w, h);
    let pages = total_pages(sorted.len(), per_page);
    let page = state.wifi_flow.wifi_page.min(pages.saturating_sub(1));
    let show_pager = pages > 1;
    let ap_hdr = if show_pager {
        format!(
            "Available Networks ({}) — Page {}/{}",
            sorted.len(),
            page + 1,
            pages
        )
    } else {
        format!("Available Networks ({})", sorted.len())
    };
    let hdr_max_w = if show_pager {
        text_w.saturating_sub(116)
    } else {
        text_w
    };
    sb.text_px(
        inner_x,
        list_y + 8,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &fit_line(&ap_hdr, hdr_max_w),
    );
    if show_pager {
        let prev_x = inner_x + text_w.saturating_sub(110);
        let next_x = inner_x + text_w.saturating_sub(52);
        sb.button(
            NODE_BTN_WIFI_PREV,
            "WifiPrevPage",
            "Prev",
            if page > 0 {
                ButtonStyle::Secondary
            } else {
                ButtonStyle::Ghost
            },
            prev_x,
            list_y + 5,
            52,
            20,
            &pal,
        );
        sb.button(
            NODE_BTN_WIFI_NEXT,
            "WifiNextPage",
            "Next",
            if page + 1 < pages {
                ButtonStyle::Secondary
            } else {
                ButtonStyle::Ghost
            },
            next_x,
            list_y + 5,
            52,
            20,
            &pal,
        );
    }

    let start = page * per_page;
    let slice = sorted
        .get(start..)
        .map(|s| &s[..s.len().min(per_page)])
        .unwrap_or(&[]);
    if slice.is_empty() {
        let empty_msg = if scanning {
            "Scanning wireless spectrum..."
        } else {
            "No Wi-Fi networks yet — click Scan to search nearby APs."
        };
        sb.text_px(
            inner_x,
            list_y + 34,
            11,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            pal.text_muted,
            &fit_line(empty_msg, text_w),
        );
    } else {
        for (idx, ap) in slice.iter().enumerate() {
            let row_y = list_y + 29 + (idx as u64) * 23;
            let row_id = NODE_WIFI_ROW_BASE + idx as u64;
            let is_conn = state.wifi_connected && state.wifi_ssid == ap.ssid;
            let is_sel = state.wifi_ssid_input == ap.ssid;
            let is_saved = state.wifi_flow.is_saved_ssid(&ap.ssid);
            let badge = if is_conn { "*" } else { " " };
            let saved_tag = if is_saved { " [Saved]" } else { "" };
            let label = format!(
                "[{badge}] {}  |  {} dBm  |  {}{}",
                ap.ssid, ap.rssi_dbm, ap.security, saved_tag
            );
            let row_bg = if is_conn {
                pal.success_soft
            } else if is_sel {
                pal.accent_soft
            } else if idx % 2 == 1 {
                pal.bg_row_alt
            } else {
                pal.bg_elevated
            };
            sb.rounded_rect(inner_x, row_y, text_w, 20, 5, row_bg);
            if is_conn || is_sel {
                sb.rounded_border(
                    inner_x,
                    row_y,
                    text_w,
                    20,
                    5,
                    1,
                    if is_conn { pal.success } else { pal.accent },
                );
            }
            sb.text_px(
                inner_x + 8,
                center_text_y(row_y, 20, 11),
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
                is_sel && state.focused_input == row_id,
                (inner_x, row_y, text_w, 20),
                &["focus", "click"],
            );
        }
    }

    // Card 3 (y = footer_card_y, h = 82): Clean Connect Footer.
    sb.card(&pal, x, footer_card_y, cw, 82, 10);
    let show_w = if text_w >= 420 { 56u64 } else { 52u64 };
    let conn_w = if text_w >= 420 { 84u64 } else { 78u64 };
    let rem_w = text_w.saturating_sub(show_w + conn_w + 18);
    let ssid_w = (rem_w * 46) / 100;
    let pass_w = rem_w.saturating_sub(ssid_w);
    let row1_y = footer_card_y + 10;

    let ssid_disp = if state.wifi_ssid_input.is_empty() {
        String::from("(SSID)")
    } else {
        state.wifi_ssid_input.clone()
    };
    let pass_max_chars = ((pass_w.saturating_sub(14)) / 8).max(4) as usize;
    let pass_disp = masked_tail(
        &state.wifi_pass_input,
        pass_max_chars,
        state.wifi_flow.show_passphrase,
    );

    draw_input_opts(
        &mut sb,
        &pal,
        NODE_WIFI_SSID_INPUT,
        "WifiSsid",
        "text_input",
        "SSID",
        &state.wifi_ssid_input,
        &ssid_disp,
        state.wifi_ssid_input.is_empty(),
        state.focused_input == NODE_WIFI_SSID_INPUT,
        false,
        state.wifi_flow.focus_request_node == Some(NODE_WIFI_SSID_INPUT),
        (inner_x, row1_y, ssid_w, 24),
    );
    let pass_x = inner_x + ssid_w + 6;
    draw_input_opts(
        &mut sb,
        &pal,
        NODE_WIFI_PASS_INPUT,
        "WifiPassphrase",
        "text_input",
        "Passphrase",
        &state.wifi_pass_input,
        &pass_disp,
        state.wifi_pass_input.is_empty(),
        state.focused_input == NODE_WIFI_PASS_INPUT,
        true,
        state.wifi_flow.focus_request_node == Some(NODE_WIFI_PASS_INPUT),
        (pass_x, row1_y, pass_w, 24),
    );
    let show_x = pass_x + pass_w + 6;
    sb.button(
        NODE_BTN_WIFI_SHOW_PASS,
        "WifiShowPass",
        if state.wifi_flow.show_passphrase {
            "Hide"
        } else {
            "Show"
        },
        ButtonStyle::Secondary,
        show_x,
        row1_y,
        show_w,
        24,
        &pal,
    );
    let conn_x = show_x + show_w + 6;
    let conn_focused = state.focused_input == NODE_BTN_WIFI_CONNECT;
    let conn_req_focus = state.wifi_flow.focus_request_node == Some(NODE_BTN_WIFI_CONNECT);
    sb.rounded_rect(conn_x, row1_y, conn_w, 24, 4, pal.success_soft);
    sb.rounded_border(
        conn_x,
        row1_y,
        conn_w,
        24,
        4,
        if conn_focused { 2 } else { 1 },
        if conn_focused {
            pal.accent
        } else {
            pal.success
        },
    );
    let conn_lbl_w = text_width("Connect", 12, WEIGHT_BOLD);
    let conn_tx = conn_x + conn_w.saturating_sub(conn_lbl_w) / 2;
    sb.text_px(
        conn_tx.max(conn_x + 6),
        center_text_y(row1_y, 24, 12),
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.success,
        "Connect",
    );
    let conn_actions: &[&str] = if conn_req_focus {
        &["focus", "click", "focus_request"]
    } else {
        &["focus", "click"]
    };
    sb.push_node(
        NODE_BTN_WIFI_CONNECT,
        "button",
        "WifiConnect",
        "Connect",
        "",
        conn_focused,
        (conn_x, row1_y, conn_w, 24),
        conn_actions,
    );

    // Row 2 (y = footer_card_y + 44): Save profile toggle + honest security hint.
    let row2_y = footer_card_y + 44;
    let save_w = 104u64;
    sb.button(
        NODE_BTN_WIFI_SAVE_TOGGLE,
        "WifiSaveToggle",
        if state.wifi_flow.save_profile {
            "[x] Save"
        } else {
            "[ ] Save"
        },
        if state.wifi_flow.save_profile {
            ButtonStyle::ActivePill
        } else {
            ButtonStyle::Secondary
        },
        inner_x,
        row2_y,
        save_w,
        22,
        &pal,
    );
    let hint = if state.vault_unlocked {
        "Auto-DHCP + Firewall + TLS | Key encrypted in /vault"
    } else {
        "Auto-DHCP + Firewall + TLS | Unlock /vault to save keys"
    };
    sb.text_px(
        inner_x + save_w + 10,
        center_text_y(row2_y, 22, 10),
        10,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_muted,
        &fit_line(hint, text_w.saturating_sub(save_w + 10)),
    );

    finish_settings_shell(sb, &pal, &lay, state)
}
