// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 Users and Network tab semantic scene renderers for RusticOS Settings.

use alloc::{format, string::String, vec::Vec};
use rustic_sdk::{
    rbus::Value,
    ui_kit::{ButtonStyle, FAMILY_SANS, WEIGHT_BOLD, WEIGHT_MEDIUM, WEIGHT_REGULAR, center_text_y},
};

use super::scene::{
    begin_settings_shell, choice_style, draw_input, finish_settings_shell, fit_line,
};
use super::*;

pub(super) fn build_users_scene(state: &SettingsState, w: u64, h: u64) -> (Vec<Value>, Vec<Value>) {
    let (mut sb, pal, lay) = begin_settings_shell(state, w, h, "Users & Security");
    let x = lay.main_x;
    let cw = lay.main_w;
    let inner_x = x + 12;
    let inner_w = cw.saturating_sub(24);

    // Card 1: Configured accounts (y = 34..194).
    sb.card(&pal, x, 34, cw, 160, 10);
    let list_hdr = format!(
        "Accounts (active: {} [{}]) — click a row to select:",
        state.username, state.role
    );
    sb.text_px(
        inner_x,
        42,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &fit_line(&list_hdr, inner_w),
    );
    let visible_users = state.users.len().min(MAX_VISIBLE_USERS);
    if visible_users == 0 {
        sb.text_px(
            inner_x,
            72,
            12,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            pal.text_muted,
            &fit_line("No shadow accounts loaded yet. Use Create below.", inner_w),
        );
    } else {
        for (idx, acct) in state.users.iter().take(visible_users).enumerate() {
            let row_y = 66 + (idx as u64) * 24;
            let row_id = NODE_USER_ROW_BASE + idx as u64;
            let is_sel = acct.username == state.selected_user;
            let is_act = acct.username == state.username;
            let marker = if is_act { "*" } else { " " };
            let label = format!(
                "[{marker}] {} ({}) — {}",
                acct.username, acct.role, acct.home
            );
            let row_bg = if is_sel {
                pal.accent_soft
            } else if idx % 2 == 1 {
                pal.bg_row_alt
            } else {
                pal.bg_elevated
            };
            sb.rounded_rect(inner_x, row_y, inner_w, 22, 6, row_bg);
            if is_sel {
                sb.rounded_border(inner_x, row_y, inner_w, 22, 6, 1, pal.accent);
            }
            sb.text_px(
                inner_x + 8,
                center_text_y(row_y, 22, 12),
                12,
                if is_sel { WEIGHT_BOLD } else { WEIGHT_REGULAR },
                FAMILY_SANS,
                pal.text_primary,
                &fit_line(&label, inner_w.saturating_sub(16)),
            );
            sb.push_node(
                row_id,
                "button",
                &format!("UserRow{idx}"),
                &label,
                &acct.username,
                is_sel,
                (inner_x, row_y, inner_w, 22),
                &["focus", "click"],
            );
        }
    }

    // Card 2: Create / Delete Account & Session Actions (y = 202..312).
    sb.card(&pal, x, 202, cw, 110, 10);
    let create_hdr = if state.is_admin {
        "Create Account (KDF-hashed in /etc/shadow.cfg):"
    } else {
        "Account Management (Administrator role required):"
    };
    sb.text_px(
        inner_x,
        210,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &fit_line(create_hdr, inner_w),
    );

    let user_disp = if state.new_user_name.is_empty() {
        String::from("(username)")
    } else {
        state.new_user_name.clone()
    };
    let pass_disp = if state.new_user_pass.is_empty() {
        String::from("(password)")
    } else {
        "*".repeat(state.new_user_pass.len().min(18))
    };
    let role_btn = if state.new_user_role == "admin" {
        "Role: Admin"
    } else {
        "Role: Std"
    };

    let role_w = 104u64;
    let create_w = 104u64;
    let in_w = (inner_w.saturating_sub(role_w + create_w + 24)) / 2;
    draw_input(
        &mut sb,
        &pal,
        NODE_NEW_USER_INPUT,
        "NewUsername",
        "text_input",
        "",
        &state.new_user_name,
        &user_disp,
        state.new_user_name.is_empty(),
        state.focused_input == NODE_NEW_USER_INPUT,
        (inner_x, 234, in_w, 26),
    );
    draw_input(
        &mut sb,
        &pal,
        NODE_NEW_USER_PASS_INPUT,
        "NewUserPassword",
        "text_input",
        "",
        &state.new_user_pass,
        &pass_disp,
        state.new_user_pass.is_empty(),
        state.focused_input == NODE_NEW_USER_PASS_INPUT,
        (inner_x + in_w + 8, 234, in_w, 26),
    );
    sb.button(
        NODE_BTN_ROLE_TOGGLE,
        "ToggleRole",
        role_btn,
        ButtonStyle::Secondary,
        inner_x + 2 * in_w + 16,
        234,
        role_w,
        26,
        &pal,
    );
    sb.button(
        NODE_BTN_CREATE_USER,
        "CreateUser",
        "Create",
        ButtonStyle::Primary,
        inner_x + 2 * in_w + role_w + 24,
        234,
        create_w,
        26,
        &pal,
    );

    let act_w = (inner_w.saturating_sub(24)) / 4;
    sb.button(
        NODE_BTN_DELETE_USER,
        "DeleteUser",
        "Delete",
        ButtonStyle::Danger,
        inner_x,
        272,
        act_w,
        26,
        &pal,
    );
    sb.button(
        NODE_BTN_REFRESH_USERS,
        "RefreshUsers",
        "Refresh",
        ButtonStyle::Secondary,
        inner_x + act_w + 8,
        272,
        act_w,
        26,
        &pal,
    );
    sb.button(
        NODE_BTN_LOGOUT,
        "LogoutSwitch",
        "Logout",
        ButtonStyle::Warning,
        inner_x + 2 * (act_w + 8),
        272,
        act_w,
        26,
        &pal,
    );
    sb.button(
        NODE_BTN_EJECT_USB,
        "EjectUsb",
        "Eject USB",
        if state.usb_mounted {
            ButtonStyle::Success
        } else {
            ButtonStyle::Secondary
        },
        inner_x + 3 * (act_w + 8),
        272,
        act_w,
        26,
        &pal,
    );

    // Card 3: Security & USB status summary (y = 320..408).
    sb.card(&pal, x, 320, cw, 88, 10);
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
        "USB Storage: Mounted at /mnt/usb (click Eject USB)"
    } else {
        "USB Storage: No removable USB drive mounted"
    };
    sb.text_px(
        inner_x,
        332,
        12,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        pal.text_primary,
        &fit_line(&scope_line, inner_w),
    );
    sb.text_px(
        inner_x,
        354,
        12,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_secondary,
        &fit_line(usb_line, inner_w),
    );
    sb.text_px(
        inner_x,
        376,
        11,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_muted,
        &fit_line(
            "Tip: Use 'sudo <admin_pass> <cmd>' in Terminal for admin elevation.",
            inner_w,
        ),
    );

    finish_settings_shell(sb, &pal, &lay, state)
}

pub(super) fn build_network_scene(
    state: &SettingsState,
    w: u64,
    h: u64,
) -> (Vec<Value>, Vec<Value>) {
    let (mut sb, pal, lay) = begin_settings_shell(state, w, h, "Network & Firewall");
    let x = lay.main_x;
    let cw = lay.main_w;
    let inner_x = x + 12;
    let inner_w = cw.saturating_sub(24);

    // Card 1 (y = 32..106): Interface & Firewall Profile.
    sb.card(&pal, x, 32, cw, 74, 10);
    let iface_line = if state.net_available {
        if state.net_dhcp {
            format!(
                "IP: {}  GW: {}  DNS: {}  [DHCP]",
                state.net_ip, state.net_gateway, state.net_dns
            )
        } else if state.net_ip == "10.0.2.15" || state.net_ip == "0.0.0.0" {
            String::from("IP: Waiting for router DHCP (auto) — connect Wi-Fi or Ethernet")
        } else {
            format!(
                "IP: {}  GW: {}  DNS: {}  [STATIC]",
                state.net_ip, state.net_gateway, state.net_dns
            )
        }
    } else {
        String::from("Network stack unavailable (no active NIC / USB-Ethernet)")
    };
    let v6_display = if state.net_ipv6_global.is_empty() {
        state.net_ipv6.clone()
    } else {
        format!("{} (SLAAC)", state.net_ipv6_global)
    };
    let meta_line = format!(
        "IPv6: {} | {} | NTP:{} | DNS:{}/{}",
        v6_display,
        state.net_profile.to_ascii_uppercase(),
        if state.net_ntp_synced { "SYNC" } else { "RTC" },
        state.net_dns_entries,
        state.net_dns_hits
    );
    sb.text_px(
        inner_x,
        37,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &fit_line(&iface_line, inner_w),
    );
    sb.text_px(
        inner_x,
        54,
        11,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_muted,
        &fit_line(&meta_line, inner_w),
    );

    let p_bw = (inner_w.saturating_sub(24)) / 4;
    sb.button(
        NODE_BTN_NET_OFFLINE,
        "NetProfileOffline",
        "Offline",
        choice_style(state.net_profile == "offline"),
        inner_x,
        75,
        p_bw,
        24,
        &pal,
    );
    sb.button(
        NODE_BTN_NET_STRICT,
        "NetProfileStrict",
        "Strict",
        choice_style(state.net_profile == "strict"),
        inner_x + p_bw + 8,
        75,
        p_bw,
        24,
        &pal,
    );
    sb.button(
        NODE_BTN_NET_PUBLIC,
        "NetProfilePublic",
        "Public Web",
        choice_style(state.net_profile == "public_web"),
        inner_x + 2 * (p_bw + 8),
        75,
        p_bw,
        24,
        &pal,
    );
    sb.button(
        NODE_BTN_NET_REFRESH,
        "NetRefresh",
        "Refresh",
        ButtonStyle::Secondary,
        inner_x + 3 * (p_bw + 8),
        75,
        p_bw,
        24,
        &pal,
    );

    // Card 2 (y = 112..220): Static IPv4 / Mask / Gateway / DNS (2x2 Grid) & Mode.
    sb.card(&pal, x, 112, cw, 108, 10);
    sb.text_px(
        inner_x,
        117,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &fit_line("IPv4 Address (Static 2x2) & DHCP / SNTP Mode:", inner_w),
    );
    let ip_disp = if state.net_ip_input.is_empty() {
        String::from("IPv4 (e.g. 192.168.1.50)")
    } else {
        state.net_ip_input.clone()
    };
    let mask_disp = if state.net_mask_input.is_empty() {
        String::from("Mask (255.255.255.0)")
    } else {
        state.net_mask_input.clone()
    };
    let gw_disp = if state.net_gw_input.is_empty() {
        String::from("Gateway (192.168.1.1)")
    } else {
        state.net_gw_input.clone()
    };
    let dns_disp = if state.net_dns_input.is_empty() {
        String::from("DNS (1.1.1.1)")
    } else {
        state.net_dns_input.clone()
    };
    let col2 = (inner_w.saturating_sub(8)) / 2;
    for (idx, (nid, name, raw, disp)) in [
        (
            NODE_NET_IP_INPUT,
            "NetStaticIp",
            &state.net_ip_input,
            &ip_disp,
        ),
        (
            NODE_NET_MASK_INPUT,
            "NetStaticMask",
            &state.net_mask_input,
            &mask_disp,
        ),
        (
            NODE_NET_GW_INPUT,
            "NetStaticGw",
            &state.net_gw_input,
            &gw_disp,
        ),
        (
            NODE_NET_DNS_INPUT,
            "NetStaticDns",
            &state.net_dns_input,
            &dns_disp,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let col = (idx % 2) as u64;
        let row = (idx / 2) as u64;
        let ix = inner_x + col * (col2 + 8);
        let iy = 136 + row * 26;
        draw_input(
            &mut sb,
            &pal,
            nid,
            name,
            "text_input",
            "",
            raw,
            disp,
            raw.is_empty(),
            state.focused_input == nid,
            (ix, iy, col2, 22),
        );
    }

    let is_static_active = state.net_available
        && !state.net_dhcp
        && state.net_ip != "10.0.2.15"
        && state.net_ip != "0.0.0.0";
    let n_bw = (inner_w.saturating_sub(16)) / 3;
    sb.button(
        NODE_BTN_NET_APPLY_STATIC,
        "NetApplyStatic",
        "Apply Static",
        choice_style(is_static_active),
        inner_x,
        190,
        n_bw,
        24,
        &pal,
    );
    sb.button(
        NODE_BTN_NET_DHCP,
        "NetUseDhcp",
        if state.wifi_flow.dhcp_running {
            "DHCP..."
        } else {
            "Use DHCP"
        },
        choice_style(state.net_dhcp),
        inner_x + n_bw + 8,
        190,
        n_bw,
        24,
        &pal,
    );
    sb.button(
        NODE_BTN_NET_SYNC_NTP,
        "NetSyncNtp",
        "Sync NTP",
        ButtonStyle::Warning,
        inner_x + 2 * (n_bw + 8),
        190,
        n_bw,
        24,
        &pal,
    );

    // Card 3 (y = 226..328): Paginated Active Egress Firewall Rules with per-rule Delete.
    sb.card(&pal, x, 226, cw, 102, 10);
    let per_page = MAX_VISIBLE_NET_RULES;
    let total_rule_pages = super::wifi_flow::total_pages(state.net_rules.len(), per_page);
    let rule_page = state
        .wifi_flow
        .net_rules_page
        .min(total_rule_pages.saturating_sub(1));
    let show_rule_pager = total_rule_pages > 1;
    let rules_hdr = if show_rule_pager {
        format!(
            "Egress Rules ({} | TLS: {}) — P.{}/{}",
            state.net_rules.len(),
            state.net_anchors,
            rule_page + 1,
            total_rule_pages
        )
    } else {
        format!(
            "Egress Firewall Rules ({} active | TLS anchors: {}):",
            state.net_rules.len(),
            state.net_anchors
        )
    };
    let rules_hdr_w = if show_rule_pager {
        inner_w.saturating_sub(108)
    } else {
        inner_w
    };
    sb.text_px(
        inner_x,
        232,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &fit_line(&rules_hdr, rules_hdr_w),
    );
    if show_rule_pager {
        sb.button(
            NODE_BTN_NET_RULES_PREV,
            "NetRulesPrev",
            "Prev",
            if rule_page > 0 {
                ButtonStyle::Secondary
            } else {
                ButtonStyle::Ghost
            },
            inner_x + inner_w.saturating_sub(102),
            230,
            48,
            19,
            &pal,
        );
        sb.button(
            NODE_BTN_NET_RULES_NEXT,
            "NetRulesNext",
            "Next",
            if rule_page + 1 < total_rule_pages {
                ButtonStyle::Secondary
            } else {
                ButtonStyle::Ghost
            },
            inner_x + inner_w.saturating_sub(48),
            230,
            48,
            19,
            &pal,
        );
    }
    if state.net_rules.is_empty() {
        sb.text_px(
            inner_x,
            262,
            12,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            pal.text_muted,
            &fit_line(
                "Default-deny active: all outbound UDP/TCP/HTTPS traffic blocked.",
                inner_w,
            ),
        );
    } else {
        let start = rule_page * per_page;
        let del_w = 48u64;
        let rule_w = inner_w.saturating_sub(del_w + 6);
        for (slot, rule) in state
            .net_rules
            .iter()
            .skip(start)
            .take(per_page)
            .enumerate()
        {
            let row_y = 254 + (slot as u64) * 23;
            let row_text = format!("{}. {rule}", start + slot + 1);
            sb.rounded_rect(inner_x, row_y, rule_w, 20, 5, pal.bg_elevated);
            sb.text_px(
                inner_x + 8,
                row_y + 2,
                11,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                pal.text_primary,
                &fit_line(&row_text, rule_w.saturating_sub(16)),
            );
            sb.button(
                NODE_BTN_NET_DEL_RULE_BASE + slot as u64,
                &format!("NetDelRule{slot}"),
                "Del",
                ButtonStyle::Danger,
                inner_x + rule_w + 6,
                row_y,
                del_w,
                20,
                &pal,
            );
        }
    }

    // Card 4 (y = 334..410): Add Custom Egress Rule in 2 clean rows (zero right-edge overflow).
    sb.card(&pal, x, 334, cw, 76, 10);
    let add_hdr = if state.is_admin {
        "Add Egress Rule (host/IP/* + port + protocol):"
    } else {
        "Firewall Rules (Read-Only — Administrator role required):"
    };
    sb.text_px(
        inner_x,
        339,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &fit_line(add_hdr, inner_w),
    );
    let host_disp = if state.net_host_input.is_empty() {
        String::from("Host, IPv4, or * (e.g. api.example.com)")
    } else {
        state.net_host_input.clone()
    };
    let port_disp = if state.net_port_input.is_empty() {
        String::from("443")
    } else {
        state.net_port_input.clone()
    };
    let proto_label = format!("Proto:{}", state.net_proto);

    let port_w = 78u64;
    let host_w = inner_w.saturating_sub(port_w + 8);
    draw_input(
        &mut sb,
        &pal,
        NODE_NET_HOST_INPUT,
        "NetHostInput",
        "text_input",
        "",
        &state.net_host_input,
        &host_disp,
        state.net_host_input.is_empty(),
        state.focused_input == NODE_NET_HOST_INPUT,
        (inner_x, 357, host_w, 22),
    );
    draw_input(
        &mut sb,
        &pal,
        NODE_NET_PORT_INPUT,
        "NetPortInput",
        "text_input",
        "",
        &state.net_port_input,
        &port_disp,
        state.net_port_input.is_empty(),
        state.focused_input == NODE_NET_PORT_INPUT,
        (inner_x + host_w + 8, 357, port_w, 22),
    );
    let act_bw = (inner_w.saturating_sub(16)) / 3;
    sb.button(
        NODE_BTN_NET_PROTO,
        "NetProtoToggle",
        &proto_label,
        ButtonStyle::Secondary,
        inner_x,
        383,
        act_bw,
        22,
        &pal,
    );
    sb.button(
        NODE_BTN_NET_ADD_RULE,
        "NetAddRule",
        "+ Allow",
        ButtonStyle::Success,
        inner_x + act_bw + 8,
        383,
        act_bw,
        22,
        &pal,
    );
    sb.button(
        NODE_BTN_NET_CLEAR,
        "NetClearRules",
        "Clear All",
        ButtonStyle::Danger,
        inner_x + 2 * (act_bw + 8),
        383,
        act_bw,
        22,
        &pal,
    );

    // Card 5 (y = 416..472): SSH Remote Access.
    sb.card(&pal, x, 416, cw, 56, 10);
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
    let ssh_btn_style = if state.ssh_enabled {
        ButtonStyle::Danger
    } else {
        ButtonStyle::Success
    };
    sb.text_px(
        inner_x,
        421,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        if state.ssh_running {
            pal.success
        } else {
            pal.text_primary
        },
        &fit_line(&ssh_status_text, inner_w),
    );
    sb.push_node(
        NODE_SSH_STATUS,
        "label",
        "SshStatus",
        &ssh_status_text,
        "",
        false,
        (inner_x, 421, inner_w, 18),
        &[],
    );
    sb.button(
        NODE_BTN_SSH_TOGGLE,
        "ToggleSsh",
        ssh_btn_label,
        ssh_btn_style,
        inner_x,
        444,
        124,
        22,
        &pal,
    );
    sb.text_px(
        inner_x + 134,
        447,
        11,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_muted,
        &fit_line("OpenSSH Ed25519 (/etc/ssh)", inner_w.saturating_sub(136)),
    );

    finish_settings_shell(sb, &pal, &lay, state)
}
