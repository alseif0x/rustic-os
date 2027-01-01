// SPDX-License-Identifier: Apache-2.0
//! RusticOS Desktop v6 Users and Network & Firewall tab renderers.
//!
//! Uses calm zero-neon `PreferencesGroup` cards, `SegmentedControl` firewall profiles,
//! `TextFieldState` inputs (2×2 Static IPv4 grid, Egress Rule inputs, Create User inputs),
//! real `44×24dp` `draw_switch` pill for SSH Remote Access, and `ScrollState` scrolling.

#![forbid(unsafe_code)]

use alloc::{format, string::String, vec::Vec};
use rustic_sdk::{
    rbus::Value,
    ui_kit::{
        ButtonStyle, FAMILY_SANS, RADIUS_LG, RADIUS_MD, RADIUS_PILL, SceneBuilder, SegmentOption,
        SegmentedControl, TEXT_ALIGN_CENTER, TEXT_ALIGN_LEFT, ThemePalette, UiRect, WEIGHT_MEDIUM,
        WEIGHT_REGULAR, WEIGHT_SEMIBOLD, center_text_y, draw_switch, icon,
    },
};

use super::scene::choice_style;
use super::scene_v6::{
    begin_v6_shell, clamped_scroll, clip_viewport_nodes, draw_pill_btn, draw_text_field_v6,
    finish_v6_shell, scrolled_item_y,
};
use super::wifi_flow::tab_index;
use super::*;

pub(super) const USERS_CONTENT_H: u64 = 416;
pub(super) const NETWORK_CONTENT_H: u64 = 432;

/// Renders the Desktop v6 Users & Security tab.
pub(super) fn build_users_scene(state: &SettingsState, w: u64, h: u64) -> (Vec<Value>, Vec<Value>) {
    let (mut sb, pal, lay) = begin_v6_shell(state, w, h, "Users & Security", false);
    let vp = lay.viewport;
    let x = lay.content.x;
    let cw = lay.content.w;
    let inner_x = x + 14;
    let inner_w = cw.saturating_sub(28);
    let scroll = clamped_scroll(
        state.scroll[tab_index(SettingsTab::Users)],
        USERS_CONTENT_H,
        vp,
    );
    let off = scroll.offset_y;

    let vp_nodes_start = sb.nodes.len();
    sb.push_clip(vp.x, vp.y, vp.w, vp.h, 0);

    // ── Card 1: Configured Accounts (virt y = 2..164, h = 162) ───────────────────────────────
    if let Some(sy) = scrolled_item_y(2, 162, off, vp) {
        sb.rounded_rect(x, sy, cw, 162, RADIUS_LG, pal.bg_surface);
        sb.rounded_border(x, sy, cw, 162, RADIUS_LG, 1, pal.border_subtle);
        let list_hdr = format!("Accounts  ·  Active: {} ({})", state.username, state.role);
        sb.text_v6(
            inner_x,
            sy + 9,
            inner_w as u16,
            12,
            WEIGHT_SEMIBOLD,
            FAMILY_SANS,
            TEXT_ALIGN_LEFT,
            true,
            pal.text_primary,
            &list_hdr,
        );
        let visible_users = state.users.len().min(MAX_VISIBLE_USERS);
        if visible_users == 0 {
            sb.text_v6(
                inner_x,
                sy + 42,
                inner_w as u16,
                11,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                TEXT_ALIGN_LEFT,
                true,
                pal.text_muted,
                "No shadow accounts loaded yet. Create one below.",
            );
        } else {
            for (idx, acct) in state.users.iter().take(visible_users).enumerate() {
                let row_y = sy + 32 + (idx as u64) * 25;
                let row_id = NODE_USER_ROW_BASE + idx as u64;
                let is_sel = acct.username == state.selected_user;
                let is_act = acct.username == state.username;
                let row_bg = if is_sel {
                    pal.accent_soft
                } else if idx % 2 == 1 {
                    pal.bg_row_alt
                } else {
                    pal.bg_elevated
                };
                sb.rounded_rect(inner_x, row_y, inner_w, 22, RADIUS_MD, row_bg);
                let marker = if is_act { "Active" } else { acct.role.as_str() };
                let badge_w = 56u64;
                let badge_x = inner_x + inner_w.saturating_sub(badge_w + 4);
                sb.rounded_rect(
                    badge_x,
                    row_y + 2,
                    badge_w,
                    18,
                    RADIUS_PILL,
                    if is_act {
                        pal.success_soft
                    } else {
                        pal.bg_surface
                    },
                );
                sb.text_v6(
                    badge_x + 4,
                    center_text_y(row_y + 2, 18, 10),
                    badge_w.saturating_sub(8) as u16,
                    10,
                    WEIGHT_MEDIUM,
                    FAMILY_SANS,
                    TEXT_ALIGN_CENTER,
                    true,
                    if is_act {
                        pal.success
                    } else {
                        pal.text_secondary
                    },
                    marker,
                );
                let label = format!("{}  ·  {}", acct.username, acct.home);
                sb.text_v6(
                    inner_x + 10,
                    center_text_y(row_y, 22, 11),
                    badge_x.saturating_sub(inner_x + 16) as u16,
                    11,
                    if is_sel {
                        WEIGHT_SEMIBOLD
                    } else {
                        WEIGHT_REGULAR
                    },
                    FAMILY_SANS,
                    TEXT_ALIGN_LEFT,
                    true,
                    pal.text_primary,
                    &label,
                );
                sb.push_node(
                    row_id,
                    "button",
                    &format!("UserRow{idx}"),
                    &label,
                    &acct.username,
                    false,
                    (inner_x, row_y, inner_w, 22),
                    &["focus", "click"],
                );
            }
        }
    }

    // ── Card 2: Create / Delete Account & Session Actions (virt y = 172..294, h = 122) ───────
    if let Some(sy) = scrolled_item_y(172, 122, off, vp) {
        sb.rounded_rect(x, sy, cw, 122, RADIUS_LG, pal.bg_surface);
        sb.rounded_border(x, sy, cw, 122, RADIUS_LG, 1, pal.border_subtle);
        let create_hdr = if state.is_admin {
            "Create Account (KDF-hashed in /etc/shadow.cfg)"
        } else {
            "Account Management (Administrator role required)"
        };
        sb.text_v6(
            inner_x,
            sy + 9,
            inner_w as u16,
            12,
            WEIGHT_SEMIBOLD,
            FAMILY_SANS,
            TEXT_ALIGN_LEFT,
            true,
            pal.text_primary,
            create_hdr,
        );
        let role_btn = if state.new_user_role == "admin" {
            "Role: Admin"
        } else {
            "Role: Std"
        };
        let role_w = 90u64;
        let create_w = 84u64;
        let in_w = (inner_w.saturating_sub(role_w + create_w + 24)) / 2;
        draw_text_field_v6(
            &mut sb,
            &pal,
            &state.fields.new_user_name,
            &state.new_user_name,
            "Username",
            NODE_NEW_USER_INPUT,
            "NewUsername",
            state.focused_input == NODE_NEW_USER_INPUT,
            false,
            false,
            false,
            UiRect::new(inner_x, sy + 32, in_w, 28),
        );
        draw_text_field_v6(
            &mut sb,
            &pal,
            &state.fields.new_user_pass,
            &state.new_user_pass,
            "Password",
            NODE_NEW_USER_PASS_INPUT,
            "NewUserPassword",
            state.focused_input == NODE_NEW_USER_PASS_INPUT,
            true,
            false,
            false,
            UiRect::new(inner_x + in_w + 8, sy + 32, in_w, 28),
        );
        draw_pill_btn(
            &mut sb,
            &pal,
            NODE_BTN_ROLE_TOGGLE,
            "ToggleRole",
            role_btn,
            None,
            ButtonStyle::Secondary,
            UiRect::new(inner_x + 2 * in_w + 16, sy + 32, role_w, 28),
        );
        draw_pill_btn(
            &mut sb,
            &pal,
            NODE_BTN_CREATE_USER,
            "CreateUser",
            "Create",
            None,
            ButtonStyle::Primary,
            UiRect::new(inner_x + 2 * in_w + role_w + 24, sy + 32, create_w, 28),
        );

        let act_w = (inner_w.saturating_sub(24)) / 4;
        let by = sy + 76;
        draw_pill_btn(
            &mut sb,
            &pal,
            NODE_BTN_DELETE_USER,
            "DeleteUser",
            "Delete",
            None,
            ButtonStyle::Danger,
            UiRect::new(inner_x, by, act_w, 28),
        );
        draw_pill_btn(
            &mut sb,
            &pal,
            NODE_BTN_REFRESH_USERS,
            "RefreshUsers",
            "Refresh",
            None,
            ButtonStyle::Secondary,
            UiRect::new(inner_x + act_w + 8, by, act_w, 28),
        );
        draw_pill_btn(
            &mut sb,
            &pal,
            NODE_BTN_LOGOUT,
            "LogoutSwitch",
            "Logout",
            None,
            ButtonStyle::Warning,
            UiRect::new(inner_x + 2 * (act_w + 8), by, act_w, 28),
        );
        draw_pill_btn(
            &mut sb,
            &pal,
            NODE_BTN_EJECT_USB,
            "EjectUsb",
            "Eject USB",
            Some(icon::USB),
            if state.usb_mounted {
                ButtonStyle::Success
            } else {
                ButtonStyle::Secondary
            },
            UiRect::new(inner_x + 3 * (act_w + 8), by, act_w, 28),
        );
    }

    // ── Card 3: Security Scope & USB Status Summary (virt y = 302..392, h = 90) ──────────────
    if let Some(sy) = scrolled_item_y(302, 90, off, vp) {
        sb.rounded_rect(x, sy, cw, 90, RADIUS_LG, pal.bg_surface);
        sb.rounded_border(x, sy, cw, 90, RADIUS_LG, 1, pal.border_subtle);
        let scope_line = if state.is_admin {
            format!(
                "Scope: Administrator ({}) — full RBus & workspace access",
                state.username
            )
        } else {
            format!(
                "Scope: Standard ({}) — confined to {} & /mnt/usb",
                state.username, state.home
            )
        };
        let usb_line = if state.usb_mounted {
            "USB Storage: Mounted at /mnt/usb (ready to eject)"
        } else {
            "USB Storage: No removable USB drive mounted"
        };
        sb.text_v6(
            inner_x,
            sy + 12,
            inner_w as u16,
            12,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            TEXT_ALIGN_LEFT,
            true,
            pal.text_primary,
            &scope_line,
        );
        sb.text_v6(
            inner_x,
            sy + 36,
            inner_w as u16,
            11,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            TEXT_ALIGN_LEFT,
            true,
            pal.text_secondary,
            usb_line,
        );
        sb.text_v6(
            inner_x,
            sy + 58,
            inner_w as u16,
            11,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            TEXT_ALIGN_LEFT,
            true,
            pal.text_muted,
            "Tip: Use 'sudo <admin_pass> <cmd>' in Terminal for admin elevation.",
        );
    }

    sb.pop_clip();
    clip_viewport_nodes(&mut sb, vp, vp_nodes_start);
    scroll.draw_scrollbar(&mut sb, vp, &pal);

    finish_v6_shell(sb, &pal, &lay, state)
}

/// Renders the Desktop v6 Network & Firewall tab.
pub(super) fn build_network_scene(
    state: &SettingsState,
    w: u64,
    h: u64,
) -> (Vec<Value>, Vec<Value>) {
    let (mut sb, pal, lay) = begin_v6_shell(state, w, h, "Network & Firewall", false);
    let vp = lay.viewport;
    let x = lay.content.x;
    let cw = lay.content.w;
    let scroll = clamped_scroll(
        state.scroll[tab_index(SettingsTab::Network)],
        NETWORK_CONTENT_H,
        vp,
    );
    let off = scroll.offset_y;

    let vp_nodes_start = sb.nodes.len();
    sb.push_clip(vp.x, vp.y, vp.w, vp.h, 0);

    draw_net_interface_card(&mut sb, &pal, state, x, cw, off, vp);
    draw_net_static_ipv4_card(&mut sb, &pal, state, x, cw, off, vp);
    draw_net_rules_card(&mut sb, &pal, state, x, cw, off, vp);
    draw_net_add_rule_card(&mut sb, &pal, state, x, cw, off, vp);
    draw_net_ssh_card(&mut sb, &pal, state, x, cw, off, vp);

    sb.pop_clip();
    clip_viewport_nodes(&mut sb, vp, vp_nodes_start);
    scroll.draw_scrollbar(&mut sb, vp, &pal);

    finish_v6_shell(sb, &pal, &lay, state)
}

fn draw_net_interface_card(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &SettingsState,
    x: u64,
    cw: u64,
    off: u64,
    vp: UiRect,
) {
    let Some(sy) = scrolled_item_y(2, 72, off, vp) else {
        return;
    };
    let inner_x = x + 12;
    let inner_w = cw.saturating_sub(24);
    sb.rounded_rect(x, sy, cw, 72, RADIUS_LG, pal.bg_surface);
    sb.rounded_border(x, sy, cw, 72, RADIUS_LG, 1, pal.border_subtle);

    let iface_line = if state.net_available {
        if state.net_dhcp {
            format!(
                "IP {}  ·  GW {}  ·  DNS {}  [DHCP]",
                state.net_ip, state.net_gateway, state.net_dns
            )
        } else if state.net_ip == "10.0.2.15" || state.net_ip == "0.0.0.0" {
            String::from("IP: Waiting for router DHCP — connect Wi-Fi or Ethernet")
        } else {
            format!(
                "IP {}  ·  GW {}  ·  DNS {}  [STATIC]",
                state.net_ip, state.net_gateway, state.net_dns
            )
        }
    } else {
        String::from("Network stack unavailable (no active NIC)")
    };
    let v6_display = if state.net_ipv6_global.is_empty() {
        state.net_ipv6.clone()
    } else {
        format!("{} (SLAAC)", state.net_ipv6_global)
    };
    let meta_line = format!(
        "IPv6: {}  ·  {}  ·  NTP:{}  ·  DNS:{}/{}",
        v6_display,
        state.net_profile.to_ascii_uppercase(),
        if state.net_ntp_synced { "SYNC" } else { "RTC" },
        state.net_dns_entries,
        state.net_dns_hits
    );
    sb.text_v6(
        inner_x,
        sy + 6,
        inner_w as u16,
        12,
        WEIGHT_SEMIBOLD,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        pal.text_primary,
        &iface_line,
    );
    sb.text_v6(
        inner_x,
        sy + 23,
        inner_w as u16,
        10,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        pal.text_muted,
        &meta_line,
    );

    let ref_w = 78u64;
    let seg_w = inner_w.saturating_sub(ref_w + 8);
    let prof_idx = match state.net_profile.as_str() {
        "offline" => 0,
        "public_web" => 2,
        _ => 1,
    };
    let prof_opts = [
        SegmentOption {
            id: NODE_BTN_NET_OFFLINE,
            name: "NetProfileOffline",
            label: "Offline",
            icon_id: None,
        },
        SegmentOption {
            id: NODE_BTN_NET_STRICT,
            name: "NetProfileStrict",
            label: "Strict",
            icon_id: None,
        },
        SegmentOption {
            id: NODE_BTN_NET_PUBLIC,
            name: "NetProfilePublic",
            label: "Public Web",
            icon_id: None,
        },
    ];
    SegmentedControl {
        options: &prof_opts,
        active_idx: prof_idx,
    }
    .render(sb, UiRect::new(inner_x, sy + 41, seg_w, 25), pal);
    draw_pill_btn(
        sb,
        pal,
        NODE_BTN_NET_REFRESH,
        "NetRefresh",
        "Refresh",
        None,
        ButtonStyle::Secondary,
        UiRect::new(inner_x + seg_w + 8, sy + 41, ref_w, 25),
    );
}

fn draw_net_static_ipv4_card(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &SettingsState,
    x: u64,
    cw: u64,
    off: u64,
    vp: UiRect,
) {
    let Some(sy) = scrolled_item_y(80, 106, off, vp) else {
        return;
    };
    let inner_x = x + 12;
    let inner_w = cw.saturating_sub(24);
    sb.rounded_rect(x, sy, cw, 106, RADIUS_LG, pal.bg_surface);
    sb.rounded_border(x, sy, cw, 106, RADIUS_LG, 1, pal.border_subtle);
    sb.text_v6(
        inner_x,
        sy + 6,
        inner_w as u16,
        12,
        WEIGHT_SEMIBOLD,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        pal.text_primary,
        "IPv4 Configuration (Static 2x2 & DHCP / NTP)",
    );

    let col2 = (inner_w.saturating_sub(8)) / 2;
    for (idx, (nid, name, field, raw, ph)) in [
        (
            NODE_NET_IP_INPUT,
            "NetStaticIp",
            &state.fields.net_ip,
            &state.net_ip_input,
            "IPv4 (192.168.1.50)",
        ),
        (
            NODE_NET_MASK_INPUT,
            "NetStaticMask",
            &state.fields.net_mask,
            &state.net_mask_input,
            "Mask (255.255.255.0)",
        ),
        (
            NODE_NET_GW_INPUT,
            "NetStaticGw",
            &state.fields.net_gw,
            &state.net_gw_input,
            "Gateway (192.168.1.1)",
        ),
        (
            NODE_NET_DNS_INPUT,
            "NetStaticDns",
            &state.fields.net_dns,
            &state.net_dns_input,
            "DNS (1.1.1.1)",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let col = (idx % 2) as u64;
        let row = (idx / 2) as u64;
        let ix = inner_x + col * (col2 + 8);
        let iy = sy + 24 + row * 26;
        draw_text_field_v6(
            sb,
            pal,
            field,
            raw,
            ph,
            nid,
            name,
            state.focused_input == nid,
            false,
            false,
            false,
            UiRect::new(ix, iy, col2, 22),
        );
    }

    let is_static_active = state.net_available
        && !state.net_dhcp
        && state.net_ip != "10.0.2.15"
        && state.net_ip != "0.0.0.0";
    let n_bw = (inner_w.saturating_sub(16)) / 3;
    let by = sy + 78;
    draw_pill_btn(
        sb,
        pal,
        NODE_BTN_NET_APPLY_STATIC,
        "NetApplyStatic",
        "Apply Static",
        None,
        choice_style(is_static_active),
        UiRect::new(inner_x, by, n_bw, 22),
    );
    draw_pill_btn(
        sb,
        pal,
        NODE_BTN_NET_DHCP,
        "NetUseDhcp",
        if state.wifi_flow.dhcp_running {
            "DHCP..."
        } else {
            "Use DHCP"
        },
        None,
        choice_style(state.net_dhcp),
        UiRect::new(inner_x + n_bw + 8, by, n_bw, 22),
    );
    draw_pill_btn(
        sb,
        pal,
        NODE_BTN_NET_SYNC_NTP,
        "NetSyncNtp",
        "Sync NTP",
        None,
        ButtonStyle::Secondary,
        UiRect::new(inner_x + 2 * (n_bw + 8), by, n_bw, 22),
    );
}

fn draw_net_rules_card(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &SettingsState,
    x: u64,
    cw: u64,
    off: u64,
    vp: UiRect,
) {
    let Some(sy) = scrolled_item_y(192, 96, off, vp) else {
        return;
    };
    let inner_x = x + 12;
    let inner_w = cw.saturating_sub(24);
    sb.rounded_rect(x, sy, cw, 96, RADIUS_LG, pal.bg_surface);
    sb.rounded_border(x, sy, cw, 96, RADIUS_LG, 1, pal.border_subtle);

    let per_page = MAX_VISIBLE_NET_RULES;
    let total_rule_pages = super::wifi_flow::total_pages(state.net_rules.len(), per_page);
    let rule_page = state
        .wifi_flow
        .net_rules_page
        .min(total_rule_pages.saturating_sub(1));
    let show_pager = total_rule_pages > 1;
    let rules_hdr = if show_pager {
        format!(
            "Egress Rules ({} · TLS {}) — P.{}/{}",
            state.net_rules.len(),
            state.net_anchors,
            rule_page + 1,
            total_rule_pages
        )
    } else {
        format!(
            "Egress Firewall Rules ({} active · TLS {} CAs)",
            state.net_rules.len(),
            state.net_anchors
        )
    };
    let hdr_w = if show_pager {
        inner_w.saturating_sub(106)
    } else {
        inner_w
    };
    sb.text_v6(
        inner_x,
        sy + 6,
        hdr_w as u16,
        12,
        WEIGHT_SEMIBOLD,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        pal.text_primary,
        &rules_hdr,
    );
    if show_pager {
        draw_pill_btn(
            sb,
            pal,
            NODE_BTN_NET_RULES_PREV,
            "NetRulesPrev",
            "Prev",
            None,
            if rule_page > 0 {
                ButtonStyle::Secondary
            } else {
                ButtonStyle::Ghost
            },
            UiRect::new(inner_x + inner_w.saturating_sub(100), sy + 4, 46, 19),
        );
        draw_pill_btn(
            sb,
            pal,
            NODE_BTN_NET_RULES_NEXT,
            "NetRulesNext",
            "Next",
            None,
            if rule_page + 1 < total_rule_pages {
                ButtonStyle::Secondary
            } else {
                ButtonStyle::Ghost
            },
            UiRect::new(inner_x + inner_w.saturating_sub(48), sy + 4, 48, 19),
        );
    }

    if state.net_rules.is_empty() {
        sb.text_v6(
            inner_x,
            sy + 36,
            inner_w as u16,
            11,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            TEXT_ALIGN_LEFT,
            true,
            pal.text_muted,
            "Default-deny active: all outbound traffic blocked.",
        );
    } else {
        let start = rule_page * per_page;
        let del_w = 46u64;
        let rule_w = inner_w.saturating_sub(del_w + 6);
        for (slot, rule) in state
            .net_rules
            .iter()
            .skip(start)
            .take(per_page)
            .enumerate()
        {
            let ry = sy + 27 + (slot as u64) * 22;
            let txt = format!("{}. {rule}", start + slot + 1);
            sb.rounded_rect(inner_x, ry, rule_w, 19, 5, pal.bg_elevated);
            sb.text_v6(
                inner_x + 8,
                center_text_y(ry, 19, 10),
                rule_w.saturating_sub(14) as u16,
                10,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                TEXT_ALIGN_LEFT,
                true,
                pal.text_primary,
                &txt,
            );
            draw_pill_btn(
                sb,
                pal,
                NODE_BTN_NET_DEL_RULE_BASE + slot as u64,
                &format!("NetDelRule{slot}"),
                "Del",
                None,
                ButtonStyle::Danger,
                UiRect::new(inner_x + rule_w + 6, ry, del_w, 19),
            );
        }
    }
}

fn draw_net_add_rule_card(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &SettingsState,
    x: u64,
    cw: u64,
    off: u64,
    vp: UiRect,
) {
    let Some(sy) = scrolled_item_y(294, 76, off, vp) else {
        return;
    };
    let inner_x = x + 12;
    let inner_w = cw.saturating_sub(24);
    sb.rounded_rect(x, sy, cw, 76, RADIUS_LG, pal.bg_surface);
    sb.rounded_border(x, sy, cw, 76, RADIUS_LG, 1, pal.border_subtle);

    let add_hdr = if state.is_admin {
        "Add Egress Rule (host / IP / * + port + protocol)"
    } else {
        "Firewall Rules (Read-Only — Administrator required)"
    };
    sb.text_v6(
        inner_x,
        sy + 6,
        inner_w as u16,
        11,
        WEIGHT_SEMIBOLD,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        pal.text_primary,
        add_hdr,
    );

    let port_w = 74u64;
    let host_w = inner_w.saturating_sub(port_w + 8);
    draw_text_field_v6(
        sb,
        pal,
        &state.fields.net_host,
        &state.net_host_input,
        "Host, IPv4, or *",
        NODE_NET_HOST_INPUT,
        "NetHostInput",
        state.focused_input == NODE_NET_HOST_INPUT,
        false,
        false,
        false,
        UiRect::new(inner_x, sy + 23, host_w, 22),
    );
    draw_text_field_v6(
        sb,
        pal,
        &state.fields.net_port,
        &state.net_port_input,
        "443",
        NODE_NET_PORT_INPUT,
        "NetPortInput",
        state.focused_input == NODE_NET_PORT_INPUT,
        false,
        false,
        false,
        UiRect::new(inner_x + host_w + 8, sy + 23, port_w, 22),
    );

    let act_bw = (inner_w.saturating_sub(16)) / 3;
    let proto_label = format!("Proto: {}", state.net_proto);
    draw_pill_btn(
        sb,
        pal,
        NODE_BTN_NET_PROTO,
        "NetProtoToggle",
        &proto_label,
        None,
        ButtonStyle::Secondary,
        UiRect::new(inner_x, sy + 49, act_bw, 22),
    );
    draw_pill_btn(
        sb,
        pal,
        NODE_BTN_NET_ADD_RULE,
        "NetAddRule",
        "+ Allow",
        None,
        ButtonStyle::Success,
        UiRect::new(inner_x + act_bw + 8, sy + 49, act_bw, 22),
    );
    draw_pill_btn(
        sb,
        pal,
        NODE_BTN_NET_CLEAR,
        "NetClearRules",
        "Clear All",
        None,
        ButtonStyle::Danger,
        UiRect::new(inner_x + 2 * (act_bw + 8), sy + 49, act_bw, 22),
    );
}

fn draw_net_ssh_card(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &SettingsState,
    x: u64,
    cw: u64,
    off: u64,
    vp: UiRect,
) {
    let Some(sy) = scrolled_item_y(376, 54, off, vp) else {
        return;
    };
    let inner_x = x + 12;
    let inner_w = cw.saturating_sub(24);
    sb.rounded_rect(x, sy, cw, 54, RADIUS_LG, pal.bg_surface);
    sb.rounded_border(x, sy, cw, 54, RADIUS_LG, 1, pal.border_subtle);

    let ssh_port = if state.ssh_port > 0 {
        state.ssh_port
    } else {
        22
    };
    let ssh_status_text = if state.ssh_running {
        if state.ssh_fp.is_empty() {
            format!("SSH: Running (:{ssh_port}) | Keys: {}", state.ssh_keys)
        } else {
            format!(
                "SSH: Running (:{ssh_port}) | Keys: {} | {}",
                state.ssh_keys, state.ssh_fp
            )
        }
    } else if state.ssh_enabled {
        if state.ssh_fp.is_empty() {
            format!("SSH: Enabled (port {ssh_port}) | Keys: {}", state.ssh_keys)
        } else {
            format!(
                "SSH: Enabled (port {ssh_port}) | Keys: {} | {}",
                state.ssh_keys, state.ssh_fp
            )
        }
    } else if state.ssh_keys > 0 {
        format!("SSH: Disabled (port {ssh_port}) | Keys: {}", state.ssh_keys)
    } else {
        format!("SSH: Disabled (port {ssh_port})")
    };
    let ssh_btn_label = if state.ssh_enabled {
        "Disable SSH"
    } else {
        "Enable SSH"
    };

    // Real 44×24dp SwitchRow-style pill toggle on right; status & hint strictly non-overlapping on left.
    let sw_w = 44u64;
    let sw_x = inner_x + inner_w.saturating_sub(sw_w);
    let sw_y = sy + 15;
    let lbl_w = sw_x.saturating_sub(inner_x + 12);

    sb.text_v6(
        inner_x,
        sy + 8,
        lbl_w as u16,
        12,
        WEIGHT_SEMIBOLD,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        if state.ssh_running {
            pal.success
        } else {
            pal.text_primary
        },
        &ssh_status_text,
    );
    sb.push_node(
        NODE_SSH_STATUS,
        "label",
        "SshStatus",
        &ssh_status_text,
        "",
        false,
        (inner_x, sy + 6, lbl_w, 20),
        &[],
    );
    sb.text_v6(
        inner_x,
        sy + 30,
        lbl_w as u16,
        10,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        TEXT_ALIGN_LEFT,
        true,
        pal.text_muted,
        "Remote Ed25519 SSH server (port 22)",
    );

    draw_switch(sb, sw_x, sw_y, state.ssh_enabled, false, pal);
    sb.push_node(
        NODE_BTN_SSH_TOGGLE,
        "button",
        "ToggleSsh",
        ssh_btn_label,
        if state.ssh_enabled { "on" } else { "off" },
        false,
        (sw_x, sw_y, sw_w, 24),
        &["click"],
    );
}
