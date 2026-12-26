// SPDX-License-Identifier: Apache-2.0
//! Users and Network tab semantic scene renderers for RusticOS Settings.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::Value;

use super::scene::{cmd_rect, cmd_text, fit_line, header_nodes_and_cmds, node, palette_for};
use super::*;

pub(super) fn build_users_scene(state: &SettingsState, w: u64, h: u64) -> (Vec<Value>, Vec<Value>) {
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
        NODE_NEW_USER_INPUT,
        NODE_NEW_USER_PASS_INPUT,
        NODE_BTN_ROLE_TOGGLE,
        NODE_BTN_CREATE_USER,
        NODE_BTN_DELETE_USER,
        NODE_BTN_REFRESH_USERS,
        NODE_BTN_LOGOUT,
        NODE_BTN_EJECT_USB,
        NODE_STATUS,
        NODE_BTN_CLOSE,
    ];
    let visible_users = state.users.len().min(MAX_VISIBLE_USERS);
    for idx in 0..visible_users {
        children.push(NODE_USER_ROW_BASE + idx as u64);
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

    // Card 1: Configured accounts
    cmds.push(cmd_rect("fill_rect", 14, 38, card_w, 152, pal.card));
    cmds.push(cmd_rect("border", 14, 38, card_w, 152, pal.border));
    let list_hdr = format!(
        "Accounts (active: {} [{}]) — click a row to select:",
        state.username, state.role
    );
    cmds.push(cmd_text(
        22,
        44,
        pal.text,
        &fit_line(&list_hdr, card_w.saturating_sub(16)),
    ));
    if visible_users == 0 {
        cmds.push(cmd_text(
            22,
            72,
            pal.muted,
            "No shadow accounts loaded yet. Use Create below.",
        ));
    } else {
        for (idx, acct) in state.users.iter().take(MAX_VISIBLE_USERS).enumerate() {
            let row_y = 66 + (idx as u64) * 24;
            let row_id = NODE_USER_ROW_BASE + idx as u64;
            let is_sel = acct.username == state.selected_user;
            let is_act = acct.username == state.username;
            let marker = if is_act { "*" } else { " " };
            let label = format!(
                "[{marker}] {} ({}) — {}",
                acct.username, acct.role, acct.home
            );
            nodes.push(node(
                row_id,
                "button",
                &format!("UserRow{idx}"),
                &label,
                &acct.username,
                false,
                (22, row_y, card_w.saturating_sub(16), 22),
                &["focus", "click"],
                &[],
            ));
            let row_bg = if is_sel { pal.accent } else { pal.input };
            let row_fg = if is_sel { pal.btn_text } else { pal.text };
            cmds.push(cmd_rect(
                "fill_rect",
                22,
                row_y,
                card_w.saturating_sub(16),
                22,
                row_bg,
            ));
            cmds.push(cmd_text(
                28,
                row_y + 4,
                row_fg,
                &fit_line(&label, card_w.saturating_sub(28)),
            ));
        }
    }

    // Card 2: Create / Delete Account & Session Actions
    cmds.push(cmd_rect("fill_rect", 14, 198, card_w, 102, pal.card));
    cmds.push(cmd_rect("border", 14, 198, card_w, 102, pal.border));
    let create_hdr = if state.is_admin {
        "Create Account (KDF-hashed in /etc/shadow.cfg):"
    } else {
        "Account Management (Administrator role required):"
    };
    cmds.push(cmd_text(
        22,
        204,
        pal.text,
        &fit_line(create_hdr, card_w.saturating_sub(16)),
    ));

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

    nodes.extend(vec![
        node(
            NODE_NEW_USER_INPUT,
            "text_input",
            "NewUsername",
            "",
            &state.new_user_name,
            state.focused_input == NODE_NEW_USER_INPUT,
            (22, 226, 152, 26),
            &["focus", "set_value", "submit"],
            &[],
        ),
        node(
            NODE_NEW_USER_PASS_INPUT,
            "text_input",
            "NewUserPassword",
            "",
            &state.new_user_pass,
            state.focused_input == NODE_NEW_USER_PASS_INPUT,
            (182, 226, 170, 26),
            &["focus", "set_value", "submit"],
            &[],
        ),
        node(
            NODE_BTN_ROLE_TOGGLE,
            "button",
            "ToggleRole",
            role_btn,
            "",
            false,
            (360, 226, 106, 26),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_CREATE_USER,
            "button",
            "CreateUser",
            "Create User",
            "",
            false,
            (474, 226, 100, 26),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_DELETE_USER,
            "button",
            "DeleteUser",
            "Delete Selected",
            "",
            false,
            (22, 264, 156, 26),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_REFRESH_USERS,
            "button",
            "RefreshUsers",
            "Refresh",
            "",
            false,
            (186, 264, 88, 26),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_LOGOUT,
            "button",
            "LogoutSwitch",
            "Logout / Switch",
            "",
            false,
            (282, 264, 154, 26),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_EJECT_USB,
            "button",
            "EjectUsb",
            "Eject USB",
            "",
            false,
            (444, 264, 130, 26),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_STATUS,
            "label",
            "Status",
            &state.status_line,
            "",
            false,
            (14, ch.saturating_sub(36), card_w.saturating_sub(100), 22),
            &[],
            &[],
        ),
        node(
            NODE_BTN_CLOSE,
            "button",
            "Close",
            "Close",
            "",
            false,
            (cw.saturating_sub(102), footer_y, 88, 28),
            &["focus", "click"],
            &[],
        ),
    ]);

    cmds.extend(vec![
        cmd_rect("fill_rect", 22, 226, 152, 26, pal.input),
        cmd_rect(
            "border",
            22,
            226,
            152,
            26,
            if state.focused_input == NODE_NEW_USER_INPUT {
                pal.accent
            } else {
                pal.border
            },
        ),
        cmd_text(
            30,
            232,
            if state.new_user_name.is_empty() {
                pal.muted
            } else {
                pal.text
            },
            &fit_line(&user_disp, 136),
        ),
        cmd_rect("fill_rect", 182, 226, 170, 26, pal.input),
        cmd_rect(
            "border",
            182,
            226,
            170,
            26,
            if state.focused_input == NODE_NEW_USER_PASS_INPUT {
                pal.accent
            } else {
                pal.border
            },
        ),
        cmd_text(
            190,
            232,
            if state.new_user_pass.is_empty() {
                pal.muted
            } else {
                pal.text
            },
            &fit_line(&pass_disp, 154),
        ),
        cmd_rect("fill_rect", 360, 226, 106, 26, pal.accent),
        cmd_text(370, 232, pal.btn_text, role_btn),
        cmd_rect("fill_rect", 474, 226, 100, 26, pal.green),
        cmd_text(482, 232, pal.btn_text, "Create User"),
        cmd_rect("fill_rect", 22, 264, 156, 26, pal.danger),
        cmd_text(34, 270, pal.btn_text, "Delete Selected"),
        cmd_rect("fill_rect", 186, 264, 88, 26, pal.accent),
        cmd_text(200, 270, pal.btn_text, "Refresh"),
        cmd_rect("fill_rect", 282, 264, 154, 26, pal.warn),
        cmd_text(294, 270, pal.btn_text, "Logout / Switch"),
        cmd_rect(
            "fill_rect",
            444,
            264,
            130,
            26,
            if state.usb_mounted {
                pal.green
            } else {
                pal.accent
            },
        ),
        cmd_text(466, 270, pal.btn_text, "Eject USB"),
    ]);

    // Card 3: Security & USB status summary
    cmds.push(cmd_rect("fill_rect", 14, 308, card_w, 82, pal.card));
    cmds.push(cmd_rect("border", 14, 308, card_w, 82, pal.border));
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
        "USB Storage: Mounted at /mnt/usb (click Eject USB or tray [USB])"
    } else {
        "USB Storage: No removable USB drive mounted"
    };
    cmds.push(cmd_text(
        22,
        320,
        pal.text,
        &fit_line(&scope_line, card_w.saturating_sub(16)),
    ));
    cmds.push(cmd_text(
        22,
        344,
        pal.muted,
        &fit_line(usb_line, card_w.saturating_sub(16)),
    ));
    cmds.push(cmd_text(
        22,
        366,
        pal.muted,
        "Tip: Use 'sudo <admin_pass> <cmd>' in Terminal for admin elevation.",
    ));

    // Footer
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

pub(super) fn build_network_scene(
    state: &SettingsState,
    w: u64,
    h: u64,
) -> (Vec<Value>, Vec<Value>) {
    let cw = w.saturating_sub(4).max(500);
    let ch = h.saturating_sub(28).max(420);
    let card_w = cw.saturating_sub(28);
    let pal = palette_for(&state.theme);
    let footer_y = ch.saturating_sub(40);
    let (hdr_nodes, hdr_cmds) = header_nodes_and_cmds(state, cw, &pal);

    let children = vec![
        NODE_HEADING,
        NODE_TAB_GENERAL,
        NODE_TAB_USERS,
        NODE_TAB_NETWORK,
        NODE_TAB_WIFI,
        NODE_BTN_SWITCH_USER,
        NODE_BTN_NET_OFFLINE,
        NODE_BTN_NET_STRICT,
        NODE_BTN_NET_PUBLIC,
        NODE_BTN_NET_REFRESH,
        NODE_NET_IP_INPUT,
        NODE_NET_MASK_INPUT,
        NODE_NET_GW_INPUT,
        NODE_NET_DNS_INPUT,
        NODE_BTN_NET_APPLY_STATIC,
        NODE_BTN_NET_DHCP,
        NODE_BTN_NET_SYNC_NTP,
        NODE_NET_HOST_INPUT,
        NODE_NET_PORT_INPUT,
        NODE_BTN_NET_PROTO,
        NODE_BTN_NET_ADD_RULE,
        NODE_BTN_NET_CLEAR,
        NODE_SSH_STATUS,
        NODE_BTN_SSH_TOGGLE,
        NODE_STATUS,
        NODE_BTN_CLOSE,
    ];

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

    // Card 1 (y = 36, h = 78, bottom = 114): Interface & Firewall Profile
    cmds.push(cmd_rect("fill_rect", 14, 36, card_w, 78, pal.card));
    cmds.push(cmd_rect("border", 14, 36, card_w, 78, pal.border));
    let iface_line = if state.net_available {
        format!(
            "IP: {}  GW: {}  DNS: {}  [{}]",
            state.net_ip,
            state.net_gateway,
            state.net_dns,
            if state.net_dhcp { "DHCP" } else { "STATIC" }
        )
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
    cmds.push(cmd_text(
        22,
        41,
        pal.text,
        &fit_line(&iface_line, card_w.saturating_sub(16)),
    ));
    cmds.push(cmd_text(
        22,
        59,
        pal.muted,
        &fit_line(&meta_line, card_w.saturating_sub(16)),
    ));

    let offline_col = if state.net_profile == "offline" {
        pal.green
    } else {
        pal.accent
    };
    let strict_col = if state.net_profile == "strict" {
        pal.green
    } else {
        pal.accent
    };
    let public_col = if state.net_profile == "public_web" {
        pal.green
    } else {
        pal.accent
    };

    nodes.extend(vec![
        node(
            NODE_BTN_NET_OFFLINE,
            "button",
            "NetProfileOffline",
            "Offline (Deny)",
            "",
            false,
            (22, 82, 136, 26),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_NET_STRICT,
            "button",
            "NetProfileStrict",
            "Strict (DNS)",
            "",
            false,
            (166, 82, 130, 26),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_NET_PUBLIC,
            "button",
            "NetProfilePublic",
            "Public Web",
            "",
            false,
            (304, 82, 118, 26),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_NET_REFRESH,
            "button",
            "NetRefresh",
            "Refresh Net",
            "",
            false,
            (430, 82, 144, 26),
            &["focus", "click"],
            &[],
        ),
    ]);
    cmds.extend(vec![
        cmd_rect("fill_rect", 22, 82, 136, 26, offline_col),
        cmd_text(34, 87, pal.btn_text, "Offline (Deny)"),
        cmd_rect("fill_rect", 166, 82, 130, 26, strict_col),
        cmd_text(182, 87, pal.btn_text, "Strict (DNS)"),
        cmd_rect("fill_rect", 304, 82, 118, 26, public_col),
        cmd_text(323, 87, pal.btn_text, "Public Web"),
        cmd_rect("fill_rect", 430, 82, 144, 26, pal.accent),
        cmd_text(458, 87, pal.btn_text, "Refresh Net"),
    ]);

    // Card 2 (y = 120, h = 82, bottom = 202): Static IPv4 / Netmask / Gateway / Custom DNS & SNTP
    cmds.push(cmd_rect("fill_rect", 14, 120, card_w, 82, pal.card));
    cmds.push(cmd_rect("border", 14, 120, card_w, 82, pal.border));
    cmds.push(cmd_text(
        22,
        125,
        pal.text,
        &fit_line(
            "Static IPv4 / Mask / Gateway / Custom DNS & SNTP Clock:",
            card_w.saturating_sub(16),
        ),
    ));
    let ip_disp = if state.net_ip_input.is_empty() {
        String::from("(IP)")
    } else {
        state.net_ip_input.clone()
    };
    let mask_disp = if state.net_mask_input.is_empty() {
        String::from("(Mask)")
    } else {
        state.net_mask_input.clone()
    };
    let gw_disp = if state.net_gw_input.is_empty() {
        String::from("(GW)")
    } else {
        state.net_gw_input.clone()
    };
    let dns_disp = if state.net_dns_input.is_empty() {
        String::from("(DNS)")
    } else {
        state.net_dns_input.clone()
    };

    nodes.extend(vec![
        node(
            NODE_NET_IP_INPUT,
            "text_input",
            "NetStaticIp",
            "",
            &state.net_ip_input,
            state.focused_input == NODE_NET_IP_INPUT,
            (22, 144, 134, 24),
            &["focus", "set_value", "submit"],
            &[],
        ),
        node(
            NODE_NET_MASK_INPUT,
            "text_input",
            "NetStaticMask",
            "",
            &state.net_mask_input,
            state.focused_input == NODE_NET_MASK_INPUT,
            (164, 144, 134, 24),
            &["focus", "set_value", "submit"],
            &[],
        ),
        node(
            NODE_NET_GW_INPUT,
            "text_input",
            "NetStaticGw",
            "",
            &state.net_gw_input,
            state.focused_input == NODE_NET_GW_INPUT,
            (306, 144, 134, 24),
            &["focus", "set_value", "submit"],
            &[],
        ),
        node(
            NODE_NET_DNS_INPUT,
            "text_input",
            "NetStaticDns",
            "",
            &state.net_dns_input,
            state.focused_input == NODE_NET_DNS_INPUT,
            (448, 144, 126, 24),
            &["focus", "set_value", "submit"],
            &[],
        ),
        node(
            NODE_BTN_NET_APPLY_STATIC,
            "button",
            "NetApplyStatic",
            "Apply Static",
            "",
            false,
            (22, 172, 134, 24),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_NET_DHCP,
            "button",
            "NetUseDhcp",
            "Use DHCP",
            "",
            false,
            (164, 172, 124, 24),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_NET_SYNC_NTP,
            "button",
            "NetSyncNtp",
            "Sync NTP",
            "",
            false,
            (296, 172, 124, 24),
            &["focus", "click"],
            &[],
        ),
    ]);
    for (x, bw, nid, disp, empty) in [
        (
            22u64,
            134u64,
            NODE_NET_IP_INPUT,
            &ip_disp,
            state.net_ip_input.is_empty(),
        ),
        (
            164,
            134,
            NODE_NET_MASK_INPUT,
            &mask_disp,
            state.net_mask_input.is_empty(),
        ),
        (
            306,
            134,
            NODE_NET_GW_INPUT,
            &gw_disp,
            state.net_gw_input.is_empty(),
        ),
        (
            448,
            126,
            NODE_NET_DNS_INPUT,
            &dns_disp,
            state.net_dns_input.is_empty(),
        ),
    ] {
        cmds.push(cmd_rect("fill_rect", x, 144, bw, 24, pal.input));
        cmds.push(cmd_rect(
            "border",
            x,
            144,
            bw,
            24,
            if state.focused_input == nid {
                pal.accent
            } else {
                pal.border
            },
        ));
        cmds.push(cmd_text(
            x + 6,
            148,
            if empty { pal.muted } else { pal.text },
            &fit_line(disp, bw.saturating_sub(12)),
        ));
    }
    cmds.extend(vec![
        cmd_rect("fill_rect", 22, 172, 134, 24, pal.green),
        cmd_text(38, 176, pal.btn_text, "Apply Static"),
        cmd_rect("fill_rect", 164, 172, 124, 24, pal.accent),
        cmd_text(192, 176, pal.btn_text, "Use DHCP"),
        cmd_rect("fill_rect", 296, 172, 124, 24, pal.warn),
        cmd_text(324, 176, pal.btn_text, "Sync NTP"),
        cmd_text(
            428,
            176,
            pal.muted,
            &fit_line(
                &format!("/{}", if state.net_dhcp { "DHCP" } else { "STATIC" }),
                card_w.saturating_sub(420),
            ),
        ),
    ]);

    // Card 3 (y = 208, h = 114, bottom = 322): Active Egress Rules
    cmds.push(cmd_rect("fill_rect", 14, 208, card_w, 114, pal.card));
    cmds.push(cmd_rect("border", 14, 208, card_w, 114, pal.border));
    let rules_hdr = format!(
        "Egress Firewall Rules ({} active | TLS anchors: {}):",
        state.net_rules.len(),
        state.net_anchors
    );
    cmds.push(cmd_text(
        22,
        213,
        pal.text,
        &fit_line(&rules_hdr, card_w.saturating_sub(16)),
    ));
    if state.net_rules.is_empty() {
        cmds.push(cmd_text(
            22,
            254,
            pal.muted,
            &fit_line(
                "Default-deny active: all outbound UDP/TCP/HTTPS traffic blocked.",
                card_w.saturating_sub(16),
            ),
        ));
    } else {
        for (idx, rule) in state
            .net_rules
            .iter()
            .take(MAX_VISIBLE_NET_RULES)
            .enumerate()
        {
            let row_y = 232 + (idx as u64) * 21;
            let row_text = format!("{}. {rule}", idx + 1);
            cmds.push(cmd_rect(
                "fill_rect",
                22,
                row_y,
                card_w.saturating_sub(16),
                19,
                pal.input,
            ));
            cmds.push(cmd_text(
                28,
                row_y + 2,
                pal.text,
                &fit_line(&row_text, card_w.saturating_sub(28)),
            ));
        }
    }

    // Card 4 (y = 328, h = 76, bottom = 404): Add Custom Egress Rule / Clear
    cmds.push(cmd_rect("fill_rect", 14, 328, card_w, 76, pal.card));
    cmds.push(cmd_rect("border", 14, 328, card_w, 76, pal.border));
    let add_hdr = if state.is_admin {
        "Add Egress Rule (host, IP, or * + port + protocol):"
    } else {
        "Firewall Rules (Read-Only — Administrator role required):"
    };
    cmds.push(cmd_text(
        22,
        333,
        pal.text,
        &fit_line(add_hdr, card_w.saturating_sub(16)),
    ));

    let host_disp = if state.net_host_input.is_empty() {
        String::from("(host or *)")
    } else {
        state.net_host_input.clone()
    };
    let port_disp = if state.net_port_input.is_empty() {
        String::from("(443)")
    } else {
        state.net_port_input.clone()
    };
    let proto_label = format!("Proto:{}", state.net_proto);

    // Card 5 (y = 410, h = 62, bottom = 472, 8px above footer_y = 480): SSH Remote Access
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
    let ssh_btn_col = if state.ssh_enabled {
        pal.danger
    } else {
        pal.green
    };
    let ssh_btn_tx = if state.ssh_enabled { 40 } else { 44 };
    let ssh_fg = if state.ssh_running { ok_fg } else { pal.text };

    nodes.extend(vec![
        node(
            NODE_NET_HOST_INPUT,
            "text_input",
            "NetHostInput",
            "",
            &state.net_host_input,
            state.focused_input == NODE_NET_HOST_INPUT,
            (22, 353, 188, 24),
            &["focus", "set_value", "submit"],
            &[],
        ),
        node(
            NODE_NET_PORT_INPUT,
            "text_input",
            "NetPortInput",
            "",
            &state.net_port_input,
            state.focused_input == NODE_NET_PORT_INPUT,
            (218, 353, 72, 24),
            &["focus", "set_value", "submit"],
            &[],
        ),
        node(
            NODE_BTN_NET_PROTO,
            "button",
            "NetProtoToggle",
            &proto_label,
            "",
            false,
            (298, 353, 96, 24),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_NET_ADD_RULE,
            "button",
            "NetAddRule",
            "+ Allow",
            "",
            false,
            (402, 353, 82, 24),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_NET_CLEAR,
            "button",
            "NetClearRules",
            "Clear All",
            "",
            false,
            (492, 353, 82, 24),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_SSH_STATUS,
            "label",
            "SshStatus",
            &ssh_status_text,
            "",
            false,
            (22, 415, card_w.saturating_sub(16), 20),
            &[],
            &[],
        ),
        node(
            NODE_BTN_SSH_TOGGLE,
            "button",
            "ToggleSsh",
            ssh_btn_label,
            "",
            false,
            (22, 440, 124, 24),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_STATUS,
            "label",
            "Status",
            &state.status_line,
            "",
            false,
            (14, ch.saturating_sub(36), card_w.saturating_sub(100), 22),
            &[],
            &[],
        ),
        node(
            NODE_BTN_CLOSE,
            "button",
            "Close",
            "Close",
            "",
            false,
            (cw.saturating_sub(102), footer_y, 88, 28),
            &["focus", "click"],
            &[],
        ),
    ]);

    cmds.extend(vec![
        cmd_rect("fill_rect", 22, 353, 188, 24, pal.input),
        cmd_rect(
            "border",
            22,
            353,
            188,
            24,
            if state.focused_input == NODE_NET_HOST_INPUT {
                pal.accent
            } else {
                pal.border
            },
        ),
        cmd_text(
            30,
            357,
            if state.net_host_input.is_empty() {
                pal.muted
            } else {
                pal.text
            },
            &fit_line(&host_disp, 172),
        ),
        cmd_rect("fill_rect", 218, 353, 72, 24, pal.input),
        cmd_rect(
            "border",
            218,
            353,
            72,
            24,
            if state.focused_input == NODE_NET_PORT_INPUT {
                pal.accent
            } else {
                pal.border
            },
        ),
        cmd_text(
            226,
            357,
            if state.net_port_input.is_empty() {
                pal.muted
            } else {
                pal.text
            },
            &fit_line(&port_disp, 56),
        ),
        cmd_rect("fill_rect", 298, 353, 96, 24, pal.accent),
        cmd_text(304, 357, pal.btn_text, &proto_label),
        cmd_rect("fill_rect", 402, 353, 82, 24, pal.green),
        cmd_text(415, 357, pal.btn_text, "+ Allow"),
        cmd_rect("fill_rect", 492, 353, 82, 24, pal.danger),
        cmd_text(497, 357, pal.btn_text, "Clear All"),
        cmd_text(
            22,
            382,
            pal.muted,
            &fit_line(
                "TLS 1.3: X25519 + secp256r1 (P-256) | RFC 1035 TTL DNS + SNTPv4",
                card_w.saturating_sub(16),
            ),
        ),
        // Card 5: SSH Remote Access
        cmd_rect("fill_rect", 14, 410, card_w, 62, pal.card),
        cmd_rect("border", 14, 410, card_w, 62, pal.border),
        cmd_text(
            22,
            416,
            ssh_fg,
            &fit_line(&ssh_status_text, card_w.saturating_sub(16)),
        ),
        cmd_rect("fill_rect", 22, 440, 124, 24, ssh_btn_col),
        cmd_text(ssh_btn_tx, 444, pal.btn_text, ssh_btn_label),
        cmd_text(
            156,
            444,
            pal.muted,
            &fit_line(
                "SSH Remote Access | OpenSSH Ed25519 (/etc/ssh)",
                card_w.saturating_sub(150),
            ),
        ),
        // Footer
        cmd_text(
            14,
            footer_y + 6,
            pal.muted,
            &fit_line(&state.status_line, card_w.saturating_sub(100)),
        ),
        cmd_rect(
            "fill_rect",
            cw.saturating_sub(102),
            footer_y,
            88,
            28,
            pal.danger,
        ),
        cmd_text(cw.saturating_sub(78), footer_y + 6, pal.btn_text, "Close"),
    ]);

    (nodes, cmds)
}
