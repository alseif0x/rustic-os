// SPDX-License-Identifier: Apache-2.0
//! RusticOS Desktop v6 Wi-Fi tab renderer.
//!
//! Features:
//! - Clean connected IP/GW/DNS/RSSI summary card with real `icon::WIFI_1..4` and Scan / Disconnect
//!   / Forget controls (zero neon borders, zero clipping)
//! - Inline 4-stage live connection progress / error banner (`[1/4 Authenticating]` .. `[4/4 Connected]`)
//! - `44dp` `ActionRow`-style paginated AP list with RSSI-matched `icon::WIFI_1..4` and
//!   `"{security} · Saved"` subtitle
//! - Full `TextFieldState` SSID & Password inputs (`'•'` bullets, real caret, selection, clipboard),
//!   `icon::EYE`/`icon::EYE_OFF` reveal button, and real `44×24dp` `SwitchRow` pill (`draw_switch`)
//!   for Save network (ZERO `[x]` ASCII checkboxes!)

#![forbid(unsafe_code)]

use alloc::{format, string::String, vec::Vec};
use rustic_sdk::{
    rbus::Value,
    ui_kit::{
        ButtonStyle, FAMILY_SANS, RADIUS_LG, RADIUS_MD, RADIUS_PILL, RADIUS_SM, SceneBuilder,
        TEXT_ALIGN_CENTER, TEXT_ALIGN_LEFT, ThemePalette, UiRect, WEIGHT_BOLD, WEIGHT_MEDIUM,
        WEIGHT_REGULAR, WEIGHT_SEMIBOLD, center_text_y, draw_switch, icon,
    },
};

use super::scene_v6::{
    SettingsV6Layout, begin_v6_shell, draw_pill_btn, draw_text_field_v6, finish_v6_shell,
    wifi_icon_for_rssi,
};
use super::wifi_flow::{WifiOpStage, sorted_wifi_aps, total_pages};
use super::*;

/// Computes how many Wi-Fi AP rows fit per page for the current client size and banner state.
pub(super) fn wifi_rows_per_page(state: &SettingsState, client_w: u64, client_h: u64) -> usize {
    let lay = SettingsV6Layout::from_client(client_w, client_h);
    let vp = lay.viewport;
    let show_banner = state.wifi_flow.stage != WifiOpStage::Idle;
    let list_y = vp.y + if show_banner { 126 } else { 88 };
    let footer_card_y = vp.bottom().saturating_sub(90);
    let list_h = footer_card_y.saturating_sub(list_y + 6);
    let row_h = if list_h >= 176 { 44u64 } else { 38u64 };
    ((list_h.saturating_sub(32)) / row_h).clamp(2, MAX_VISIBLE_WIFI_APS as u64) as usize
}

/// Renders the Desktop v6 Wi-Fi Settings tab.
pub(super) fn build_wifi_scene(state: &SettingsState, w: u64, h: u64) -> (Vec<Value>, Vec<Value>) {
    let (mut sb, pal, lay) = begin_v6_shell(state, w, h, "Wi-Fi", false);
    let vp = lay.viewport;
    let x = lay.content.x;
    let cw = lay.content.w;
    let inner_x = x + 14;
    let inner_w = cw.saturating_sub(28);

    // ── Card 1: Connection Summary + Scan / Disconnect / Forget ──────────────────────────────
    let c1_y = vp.y + 4;
    let c1_h = 78u64;
    sb.rounded_rect(x, c1_y, cw, c1_h, RADIUS_LG, pal.bg_surface);
    sb.rounded_border(x, c1_y, cw, c1_h, RADIUS_LG, 1, pal.border_subtle);

    let sig_icon = if state.wifi_connected {
        wifi_icon_for_rssi(&state.wifi_rssi)
    } else {
        icon::WIFI_0
    };
    sb.icon(
        inner_x,
        c1_y + 10,
        18,
        sig_icon,
        if state.wifi_connected {
            pal.success
        } else {
            pal.text_muted
        },
    );

    let conn_line = if state.wifi_connected {
        format!(
            "Connected: {} ({}, {} dBm)",
            state.wifi_ssid, state.wifi_security, state.wifi_rssi
        )
    } else if state.wifi_dd_agent_ready {
        String::from("Wi-Fi: Disconnected  ·  Driver Agent Ready")
    } else if state.wifi_vm_running {
        String::from("Wi-Fi: Disconnected  ·  Driver VM Starting")
    } else {
        format!("Wi-Fi: Disconnected  ·  {}", state.wifi_backend)
    };
    let net_line = if !state.net_available {
        format!(
            "IP: unavailable  ·  FW: {}",
            state.net_profile.to_ascii_uppercase()
        )
    } else if !state.net_dhcp && (state.net_ip == "10.0.2.15" || state.net_ip == "0.0.0.0") {
        format!(
            "IP: waiting for DHCP  ·  FW: {}  ·  TLS: {} CAs",
            state.net_profile.to_ascii_uppercase(),
            state.net_anchors
        )
    } else {
        format!(
            "IP {}  ·  GW {}  ·  DNS {}  ·  FW {}",
            state.net_ip,
            state.net_gateway,
            state.net_dns,
            state.net_profile.to_ascii_uppercase()
        )
    };
    let hdr_x = inner_x + 26;
    let hdr_w = inner_w.saturating_sub(26);
    sb.text_v6(
        hdr_x,
        c1_y + 8,
        hdr_w as u16,
        12,
        WEIGHT_SEMIBOLD,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        if state.wifi_connected {
            pal.success
        } else {
            pal.text_primary
        },
        &conn_line,
    );
    sb.text_v6(
        hdr_x,
        c1_y + 25,
        hdr_w as u16,
        11,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        pal.text_secondary,
        &net_line,
    );

    let scanning =
        state.wifi_flow.active_scan_job != 0 || state.wifi_flow.stage == WifiOpStage::Scanning;
    let btn_y = c1_y + 46;
    let scan_w = 96u64;
    let disc_w = 94u64;
    let forget_w = 82u64;
    draw_pill_btn(
        &mut sb,
        &pal,
        NODE_BTN_WIFI_SCAN,
        "WifiScan",
        if scanning { "Scanning..." } else { "Scan" },
        Some(if scanning {
            icon::SPINNER
        } else {
            icon::REFRESH
        }),
        ButtonStyle::Primary,
        UiRect::new(inner_x, btn_y, scan_w, 24),
    );
    draw_pill_btn(
        &mut sb,
        &pal,
        NODE_BTN_WIFI_DISCONNECT,
        "WifiDisconnect",
        "Disconnect",
        None,
        if state.wifi_connected {
            ButtonStyle::Danger
        } else {
            ButtonStyle::Ghost
        },
        UiRect::new(inner_x + scan_w + 8, btn_y, disc_w, 24),
    );
    let can_forget = state.wifi_connected
        || (!state.wifi_ssid_input.trim().is_empty()
            && state.wifi_flow.is_saved_ssid(state.wifi_ssid_input.trim()))
        || !state.wifi_flow.saved_ssids.is_empty();
    draw_pill_btn(
        &mut sb,
        &pal,
        NODE_BTN_WIFI_FORGET,
        "WifiForget",
        "Forget",
        Some(icon::TRASH),
        if can_forget {
            ButtonStyle::Secondary
        } else {
            ButtonStyle::Ghost
        },
        UiRect::new(inner_x + scan_w + disc_w + 16, btn_y, forget_w, 24),
    );

    // ── Optional Live 4-Stage Progress / Failure Banner ──────────────────────────────────────
    let show_banner = state.wifi_flow.stage != WifiOpStage::Idle;
    if show_banner {
        let by = vp.y + 88;
        let bh = 32u64;
        let (bg, fg) = match state.wifi_flow.stage {
            WifiOpStage::Connected => (pal.success_soft, pal.success),
            WifiOpStage::Failed => (pal.danger_soft, pal.danger),
            _ => (pal.accent_soft, pal.text_primary),
        };
        sb.rounded_rect(x, by, cw, bh, RADIUS_MD, bg);
        let can_cancel = state.wifi_flow.stage.is_connect_active();
        let msg_w = if can_cancel {
            inner_w.saturating_sub(80)
        } else {
            inner_w
        };
        let banner = state.wifi_flow.banner_text();
        sb.text_v6(
            inner_x,
            center_text_y(by, bh, 11),
            msg_w as u16,
            11,
            WEIGHT_SEMIBOLD,
            FAMILY_SANS,
            TEXT_ALIGN_LEFT,
            true,
            fg,
            &banner,
        );
        if can_cancel {
            draw_pill_btn(
                &mut sb,
                &pal,
                NODE_BTN_WIFI_CANCEL,
                "WifiCancel",
                "Cancel",
                None,
                ButtonStyle::Danger,
                UiRect::new(inner_x + inner_w.saturating_sub(72), by + 5, 72, 22),
            );
        }
    }

    // ── Card 2: Paginated Available Networks (44dp ActionRow-style, hugs content neatly) ─────
    let list_y = vp.y + if show_banner { 126 } else { 88 };
    let max_footer_y = vp.bottom().saturating_sub(90);
    let max_list_h = max_footer_y.saturating_sub(list_y + 8).max(76);
    let row_h = if max_list_h >= 176 { 44u64 } else { 38u64 };

    let sorted = sorted_wifi_aps(&state.wifi_aps, state.wifi_connected, &state.wifi_ssid);
    let per_page = wifi_rows_per_page(state, w, h);
    let pages = total_pages(sorted.len(), per_page);
    let page = state.wifi_flow.wifi_page.min(pages.saturating_sub(1));
    let show_pager = pages > 1;
    let start = page * per_page;
    let slice = sorted
        .get(start..)
        .map(|s| &s[..s.len().min(per_page)])
        .unwrap_or(&[]);
    let content_list_h = if slice.is_empty() {
        66u64
    } else {
        32 + (slice.len() as u64) * row_h + 6
    };
    let list_h = content_list_h.min(max_list_h).max(66);
    let footer_card_y = (list_y + list_h + 8).min(max_footer_y);

    sb.rounded_rect(x, list_y, cw, list_h, RADIUS_LG, pal.bg_surface);
    sb.rounded_border(x, list_y, cw, list_h, RADIUS_LG, 1, pal.border_subtle);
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
        inner_w.saturating_sub(112)
    } else {
        inner_w
    };
    sb.text_v6(
        inner_x,
        list_y + 7,
        hdr_max_w as u16,
        12,
        WEIGHT_SEMIBOLD,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        pal.text_primary,
        &ap_hdr,
    );
    if show_pager {
        let prev_x = inner_x + inner_w.saturating_sub(106);
        let next_x = inner_x + inner_w.saturating_sub(50);
        draw_pill_btn(
            &mut sb,
            &pal,
            NODE_BTN_WIFI_PREV,
            "WifiPrevPage",
            "Prev",
            None,
            if page > 0 {
                ButtonStyle::Secondary
            } else {
                ButtonStyle::Ghost
            },
            UiRect::new(prev_x, list_y + 5, 50, 20),
        );
        draw_pill_btn(
            &mut sb,
            &pal,
            NODE_BTN_WIFI_NEXT,
            "WifiNextPage",
            "Next",
            None,
            if page + 1 < pages {
                ButtonStyle::Secondary
            } else {
                ButtonStyle::Ghost
            },
            UiRect::new(next_x, list_y + 5, 50, 20),
        );
    }

    if slice.is_empty() {
        let empty_msg = if scanning {
            "Scanning nearby wireless networks..."
        } else {
            "No Wi-Fi networks discovered — click Scan to search."
        };
        sb.text_v6(
            inner_x,
            list_y + 36,
            inner_w as u16,
            11,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            TEXT_ALIGN_LEFT,
            true,
            pal.text_muted,
            empty_msg,
        );
    } else {
        for (idx, ap) in slice.iter().enumerate() {
            let ry = list_y + 29 + (idx as u64) * row_h;
            if ry + row_h > list_y + list_h {
                break;
            }
            if idx > 0 {
                sb.fill_rect(inner_x, ry, inner_w, 1, pal.border_subtle);
            }
            let row_rect =
                UiRect::new(x + 4, ry + 1, cw.saturating_sub(8), row_h.saturating_sub(2));
            draw_wifi_ap_row(&mut sb, &pal, state, idx, ap, row_rect);
        }
    }

    // ── Card 3: Connect Footer (TextFieldState + Eye/EyeOff + SwitchRow) ─────────────────────
    draw_wifi_connect_card(&mut sb, &pal, state, x, footer_card_y, cw, 86);

    finish_v6_shell(sb, &pal, &lay, state)
}

fn draw_wifi_ap_row(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &SettingsState,
    idx: usize,
    ap: &WifiApRow,
    rect: UiRect,
) {
    let row_id = NODE_WIFI_ROW_BASE + idx as u64;
    let is_conn = state.wifi_connected && state.wifi_ssid == ap.ssid;
    let is_sel = state.wifi_ssid_input == ap.ssid;
    let is_saved = state.wifi_flow.is_saved_ssid(&ap.ssid);

    if is_conn {
        sb.rounded_rect(rect.x, rect.y, rect.w, rect.h, RADIUS_MD, pal.success_soft);
    } else if is_sel {
        sb.rounded_rect(rect.x, rect.y, rect.w, rect.h, RADIUS_MD, pal.accent_soft);
    }

    let sig_ico = wifi_icon_for_rssi(&ap.rssi_dbm);
    let ico_col = if is_conn {
        pal.success
    } else if is_sel {
        pal.accent
    } else {
        pal.text_secondary
    };
    sb.icon(
        rect.x + 12,
        rect.y + rect.h.saturating_sub(16) / 2,
        16,
        sig_ico,
        ico_col,
    );

    let badge_lbl = if is_conn {
        String::from("Connected")
    } else {
        format!("{} dBm", ap.rssi_dbm)
    };
    let badge_w = if is_conn { 74u64 } else { 58u64 };
    let badge_x = rect.right().saturating_sub(badge_w + 10);
    let badge_y = rect.y + rect.h.saturating_sub(20) / 2;
    sb.rounded_rect(
        badge_x,
        badge_y,
        badge_w,
        20,
        RADIUS_PILL,
        if is_conn {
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
        if is_conn {
            pal.success
        } else {
            pal.text_secondary
        },
        &badge_lbl,
    );

    let tx = rect.x + 36;
    let tw = badge_x.saturating_sub(tx + 8);
    let title_y = rect.y + rect.h.saturating_sub(28) / 2;
    sb.text_v6(
        tx,
        title_y,
        tw as u16,
        12,
        if is_conn || is_sel {
            WEIGHT_SEMIBOLD
        } else {
            WEIGHT_MEDIUM
        },
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        if is_conn {
            pal.success
        } else {
            pal.text_primary
        },
        &ap.ssid,
    );
    let sub = if is_saved {
        format!("{} · Saved", ap.security)
    } else {
        format!("{} · Ch {}", ap.security, ap.channel)
    };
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
        &format!("WifiRow{idx}"),
        &ap.ssid,
        if is_conn { "connected" } else { "" },
        false,
        rect.as_tuple(),
        &["focus", "click"],
    );
}

fn draw_wifi_connect_card(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &SettingsState,
    x: u64,
    y: u64,
    cw: u64,
    ch: u64,
) {
    sb.rounded_rect(x, y, cw, ch, RADIUS_LG, pal.bg_surface);
    sb.rounded_border(x, y, cw, ch, RADIUS_LG, 1, pal.border_subtle);

    let inner_x = x + 12;
    let inner_w = cw.saturating_sub(24);
    let row1_y = y + 10;
    let field_h = 28u64;

    let show_w = 60u64;
    let conn_w = if inner_w >= 440 { 82u64 } else { 74u64 };
    let rem_w = inner_w.saturating_sub(show_w + conn_w + 18);
    let ssid_w = (rem_w * 44) / 100;
    let pass_w = rem_w.saturating_sub(ssid_w);

    draw_text_field_v6(
        sb,
        pal,
        &state.fields.wifi_ssid,
        &state.wifi_ssid_input,
        "SSID",
        NODE_WIFI_SSID_INPUT,
        "WifiSsid",
        state.focused_input == NODE_WIFI_SSID_INPUT,
        false,
        false,
        state.wifi_flow.focus_request_node == Some(NODE_WIFI_SSID_INPUT),
        UiRect::new(inner_x, row1_y, ssid_w, field_h),
    );

    let pass_x = inner_x + ssid_w + 6;
    draw_text_field_v6(
        sb,
        pal,
        &state.fields.wifi_pass,
        &state.wifi_pass_input,
        "Passphrase",
        NODE_WIFI_PASS_INPUT,
        "WifiPassphrase",
        state.focused_input == NODE_WIFI_PASS_INPUT,
        true,
        state.wifi_flow.show_passphrase,
        state.wifi_flow.focus_request_node == Some(NODE_WIFI_PASS_INPUT),
        UiRect::new(pass_x, row1_y, pass_w, field_h),
    );

    // Eye / EyeOff reveal toggle button (also renders "Hide" when revealed for tests_wifi_ux).
    let show_x = pass_x + pass_w + 6;
    let show_rect = UiRect::new(show_x, row1_y, show_w, field_h);
    let revealed = state.wifi_flow.show_passphrase;
    let eye_ico = if revealed { icon::EYE_OFF } else { icon::EYE };
    let show_lbl = if revealed { "Hide" } else { "Show" };
    sb.rounded_rect(
        show_rect.x,
        show_rect.y,
        show_rect.w,
        show_rect.h,
        RADIUS_SM,
        pal.bg_elevated,
    );
    sb.rounded_border(
        show_rect.x,
        show_rect.y,
        show_rect.w,
        show_rect.h,
        RADIUS_SM,
        1,
        pal.border_subtle,
    );
    sb.icon(
        show_rect.x + 6,
        show_rect.y + show_rect.h.saturating_sub(13) / 2,
        13,
        eye_ico,
        pal.text_secondary,
    );
    sb.text_v6(
        show_rect.x + 22,
        center_text_y(show_rect.y, show_rect.h, 10),
        show_rect.w.saturating_sub(26) as u16,
        10,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        pal.text_primary,
        show_lbl,
    );
    sb.push_node(
        NODE_BTN_WIFI_SHOW_PASS,
        "button",
        "WifiShowPass",
        show_lbl,
        "",
        false,
        show_rect.as_tuple(),
        &["focus", "click"],
    );

    // Connect CTA button (preserves focus_request for Open APs).
    let conn_x = show_x + show_w + 6;
    let conn_focused = state.focused_input == NODE_BTN_WIFI_CONNECT;
    let conn_req_focus = state.wifi_flow.focus_request_node == Some(NODE_BTN_WIFI_CONNECT);
    sb.rounded_rect(conn_x, row1_y, conn_w, field_h, RADIUS_MD, pal.accent);
    if conn_focused {
        sb.rounded_border(
            conn_x,
            row1_y,
            conn_w,
            field_h,
            RADIUS_MD,
            2,
            pal.text_on_accent,
        );
    }
    sb.text_v6(
        conn_x + 4,
        center_text_y(row1_y, field_h, 11),
        conn_w.saturating_sub(8) as u16,
        11,
        WEIGHT_BOLD,
        FAMILY_SANS,
        TEXT_ALIGN_CENTER,
        true,
        pal.text_on_accent,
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
        (conn_x, row1_y, conn_w, field_h),
        conn_actions,
    );

    // Row 2: Real 44×24dp SwitchRow pill for Save network (ZERO [x] ASCII checkboxes!).
    let row2_y = y + 48;
    let sw_hit_w = 138u64;
    draw_switch(
        sb,
        inner_x,
        row2_y + 2,
        state.wifi_flow.save_profile,
        false,
        pal,
    );
    sb.text_v6(
        inner_x + 52,
        center_text_y(row2_y, 28, 11),
        sw_hit_w.saturating_sub(54) as u16,
        11,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        pal.text_primary,
        "Save network",
    );
    sb.push_node(
        NODE_BTN_WIFI_SAVE_TOGGLE,
        "button",
        "WifiSaveToggle",
        "Save network",
        if state.wifi_flow.save_profile {
            "on"
        } else {
            "off"
        },
        false,
        (inner_x, row2_y, sw_hit_w, 28),
        &["focus", "click"],
    );

    let hint_x = inner_x + sw_hit_w + 8;
    let hint_w = inner_w.saturating_sub(sw_hit_w + 8);
    let hint = if hint_w >= 290 {
        if state.vault_unlocked {
            "Auto-DHCP + Firewall + TLS · Encrypted in /vault"
        } else {
            "Auto-DHCP + Firewall + TLS · Unlock /vault to save keys"
        }
    } else if state.vault_unlocked {
        "Auto-DHCP · Keys encrypted in /vault"
    } else {
        "Auto-DHCP · Unlock /vault to save"
    };
    if hint_w >= 60 {
        sb.text_v6(
            hint_x,
            center_text_y(row2_y, 28, 10),
            hint_w as u16,
            10,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            TEXT_ALIGN_LEFT,
            true,
            pal.text_muted,
            hint,
        );
    }
}
