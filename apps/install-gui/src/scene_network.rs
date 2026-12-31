// SPDX-License-Identifier: Apache-2.0
//! Step 4 (`Internet & Network`) Aurora Forge v5 renderer for the RusticOS Installer GUI.
//!
//! Provides a clean, consumer-grade connection step with three clear modes:
//! `Wi-Fi` (live scan, clickable network list, SSID + masked passphrase connect),
//! `Ethernet` (honest cable/DHCP status + optional static IPv4), and `Offline`.

use alloc::{format, string::String};
use rustic_sdk::ui_kit::{
    BadgeTone, ButtonStyle, FAMILY_SANS, SceneBuilder, ThemePalette, WEIGHT_BOLD, WEIGHT_MEDIUM,
    WEIGHT_REGULAR,
};

use crate::{
    app::{
        MAX_VISIBLE_WIFI_APS, NODE_BTN_NET_OFFLINE, NODE_BTN_NET_PUBLIC, NODE_BTN_NET_STATIC_MODE,
        NODE_BTN_NET_TAB_WIFI, NODE_BTN_NET_TEST, NODE_BTN_WIFI_CONNECT, NODE_BTN_WIFI_DISCONNECT,
        NODE_BTN_WIFI_SCAN, NODE_INPUT_NET_DNS, NODE_INPUT_NET_GW, NODE_INPUT_NET_IP,
        NODE_INPUT_NET_MASK, NODE_INPUT_WIFI_PASS, NODE_INPUT_WIFI_SSID, NODE_WIFI_ROW_BASE,
        NetTab, WizardState,
    },
    i18n::{Lang, tr},
    scene::{draw_input, fit_line},
};

fn tab_style(active: bool) -> ButtonStyle {
    if active {
        ButtonStyle::ActivePill
    } else {
        ButtonStyle::Secondary
    }
}

pub(crate) fn render_step_network(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &WizardState,
    x: u64,
    w: u64,
) {
    let lang = state.lang;
    let tab_w = (w.saturating_sub(16)) / 3;
    let tab_y = 48u64;

    // Top 3-mode connection selector: Wi-Fi | Ethernet | Offline.
    sb.button(
        NODE_BTN_NET_TAB_WIFI,
        "NetTabWifi",
        "Wi-Fi",
        tab_style(state.net_tab == NetTab::Wifi),
        x,
        tab_y,
        tab_w,
        30,
        pal,
    );
    sb.button(
        NODE_BTN_NET_PUBLIC,
        "NetTabEthernet",
        tr(lang, "Ethernet (Cable)", "Ethernet (Wired)"),
        tab_style(state.net_tab == NetTab::Ethernet),
        x + tab_w + 8,
        tab_y,
        tab_w,
        30,
        pal,
    );
    sb.button(
        NODE_BTN_NET_OFFLINE,
        "NetTabOffline",
        tr(lang, "Sin conexion", "No Internet"),
        tab_style(state.net_tab == NetTab::Offline),
        x + (tab_w + 8) * 2,
        tab_y,
        w.saturating_sub((tab_w + 8) * 2),
        30,
        pal,
    );

    // Main content card strictly within y=86..348 so zero overlap even at 700x460.
    sb.card(pal, x, 86, w, 262, 12);

    match state.net_tab {
        NetTab::Wifi => render_wifi_panel(sb, pal, state, x, w),
        NetTab::Ethernet => render_ethernet_panel(sb, pal, state, x, w),
        NetTab::Offline => render_offline_panel(sb, pal, lang, x, w),
    }
}

fn render_wifi_panel(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &WizardState,
    x: u64,
    w: u64,
) {
    let lang = state.lang;
    let inner_w = w.saturating_sub(28);

    // Header row + honest connection badge.
    let badge_w = 104u64;
    let (badge_lbl, badge_tone) = if state.wifi_connected {
        (tr(lang, "Conectado", "Connected"), BadgeTone::Success)
    } else if state.wifi_dd_agent_ready {
        (tr(lang, "Wi-Fi listo", "Wi-Fi ready"), BadgeTone::Accent)
    } else if state.wifi_vm_running {
        (tr(lang, "Iniciando...", "Starting..."), BadgeTone::Warning)
    } else {
        (tr(lang, "Sin senal", "Unavailable"), BadgeTone::Neutral)
    };
    sb.text_px(
        x + 14,
        96,
        13,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &fit_line(&state.net_status, inner_w.saturating_sub(badge_w + 10), 13),
    );
    sb.badge(
        badge_lbl,
        badge_tone,
        x + w - 14 - badge_w,
        94,
        badge_w,
        22,
        pal,
    );

    // Action row: Scan Wi-Fi + Disconnect (if connected).
    let scan_w = 166u64;
    sb.button(
        NODE_BTN_WIFI_SCAN,
        "WifiScan",
        tr(lang, "Buscar redes Wi-Fi", "Scan Wi-Fi"),
        ButtonStyle::Secondary,
        x + 14,
        122,
        scan_w,
        28,
        pal,
    );
    if state.wifi_connected {
        sb.button(
            NODE_BTN_WIFI_DISCONNECT,
            "WifiDisconnect",
            tr(lang, "Desconectar", "Disconnect"),
            ButtonStyle::Ghost,
            x + 14 + scan_w + 8,
            122,
            116,
            28,
            pal,
        );
    } else {
        let hint = if !state.wifi_pci_device.is_empty() && state.wifi_pci_device != "none" {
            state.wifi_pci_device.as_str()
        } else {
            tr(
                lang,
                "Selecciona una red o escribe el SSID abajo",
                "Select a network or enter SSID below",
            )
        };
        sb.text_px(
            x + 14 + scan_w + 12,
            129,
            11,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            pal.text_muted,
            &fit_line(hint, inner_w.saturating_sub(scan_w + 16), 11),
        );
    }

    // Nearby Wi-Fi AP list (up to 3 rows: y=158, 192, 226; bottom 256).
    if state.wifi_aps.is_empty() {
        sb.rounded_rect(x + 14, 158, inner_w, 98, 8, pal.bg_elevated);
        sb.rounded_border(x + 14, 158, inner_w, 98, 8, 1, pal.border_subtle);
        let empty_title = if state.wifi_vm_running && !state.wifi_dd_agent_ready {
            tr(
                lang,
                "Cargando driver Wi-Fi (Intel/Linux Driver-Domain)...",
                "Loading Wi-Fi driver (Linux Driver-Domain)...",
            )
        } else {
            tr(
                lang,
                "No se han listado redes Wi-Fi todavia",
                "No Wi-Fi networks listed yet",
            )
        };
        let empty_hint = tr(
            lang,
            "Pulsa \"Buscar redes Wi-Fi\" o introduce manualmente el nombre (SSID) y clave.",
            "Click \"Scan Wi-Fi\" or enter your network SSID and password below.",
        );
        sb.text_px(
            x + 26,
            182,
            12,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            pal.text_secondary,
            &fit_line(empty_title, inner_w.saturating_sub(24), 12),
        );
        sb.text_px(
            x + 26,
            208,
            11,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            pal.text_muted,
            &fit_line(empty_hint, inner_w.saturating_sub(24), 11),
        );
    } else {
        for (idx, ap) in state.wifi_aps.iter().take(MAX_VISIBLE_WIFI_APS).enumerate() {
            let ry = 158 + (idx as u64) * 34;
            let selected = state.wifi_ssid_input == ap.ssid
                || (state.wifi_connected && state.wifi_ssid == ap.ssid);
            let label = format!(
                "{}  |  {}  |  Ch {}  ({} dBm)",
                ap.ssid, ap.security, ap.channel, ap.rssi_dbm
            );
            sb.button(
                NODE_WIFI_ROW_BASE + idx as u64,
                "WifiApRow",
                &fit_line(&label, inner_w.saturating_sub(16), 12),
                tab_style(selected),
                x + 14,
                ry,
                inner_w,
                30,
                pal,
            );
        }
    }

    // Bottom connect strip (y=266 label, y=284..314 inputs + Connect button).
    sb.text_px(
        x + 14,
        266,
        11,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        pal.text_muted,
        tr(
            lang,
            "Nombre de red (SSID) y contrasena Wi-Fi:",
            "Wi-Fi network name (SSID) & password:",
        ),
    );
    let conn_w = 104u64;
    let fields_w = inner_w.saturating_sub(conn_w + 16);
    let ssid_w = fields_w / 2;
    let pass_w = fields_w.saturating_sub(ssid_w + 8);
    let ssid_disp = if state.wifi_ssid_input.is_empty() {
        tr(lang, "SSID (red Wi-Fi)", "SSID (Wi-Fi name)")
    } else {
        state.wifi_ssid_input.as_str()
    };
    draw_input(
        sb,
        pal,
        NODE_INPUT_WIFI_SSID,
        "InstallerWifiSsid",
        ssid_disp,
        &state.wifi_ssid_input,
        state.wifi_ssid_input.is_empty(),
        state.focused_input == NODE_INPUT_WIFI_SSID,
        (x + 14, 286, ssid_w, 30),
    );
    let pass_masked: String = if state.wifi_pass_input.is_empty() {
        String::from(tr(lang, "Contrasena Wi-Fi", "Wi-Fi password"))
    } else {
        "*".repeat(state.wifi_pass_input.chars().count().min(20))
    };
    draw_input(
        sb,
        pal,
        NODE_INPUT_WIFI_PASS,
        "InstallerWifiPass",
        &pass_masked,
        &state.wifi_pass_input,
        state.wifi_pass_input.is_empty(),
        state.focused_input == NODE_INPUT_WIFI_PASS,
        (x + 14 + ssid_w + 8, 286, pass_w, 30),
    );
    sb.button(
        NODE_BTN_WIFI_CONNECT,
        "WifiConnect",
        tr(lang, "Conectar", "Connect"),
        ButtonStyle::Primary,
        x + 14 + ssid_w + 8 + pass_w + 8,
        286,
        conn_w,
        30,
        pal,
    );
    sb.text_px(
        x + 14,
        324,
        11,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_muted,
        &fit_line(
            tr(
                lang,
                "Las claves Wi-Fi no se guardan en texto plano; puedes omitir este paso.",
                "Wi-Fi passphrases stay in RAM only; you may skip this step.",
            ),
            inner_w,
            11,
        ),
    );
}

fn render_ethernet_panel(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &WizardState,
    x: u64,
    w: u64,
) {
    let lang = state.lang;
    let inner_w = w.saturating_sub(28);
    let badge_w = 104u64;
    let (badge_lbl, badge_tone) = if state.net_dhcp_acquired {
        (tr(lang, "Conectado", "Connected"), BadgeTone::Success)
    } else {
        (tr(lang, "Sin cable", "No link"), BadgeTone::Neutral)
    };

    sb.text_px(
        x + 14,
        98,
        13,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        tr(
            lang,
            "Conexion por cable Ethernet",
            "Wired Ethernet connection",
        ),
    );
    sb.badge(
        badge_lbl,
        badge_tone,
        x + w - 14 - badge_w,
        95,
        badge_w,
        22,
        pal,
    );
    sb.text_px(
        x + 14,
        124,
        12,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_secondary,
        &fit_line(&state.net_status, inner_w, 12),
    );

    let test_w = (inner_w.saturating_sub(10)) / 2;
    sb.button(
        NODE_BTN_NET_TEST,
        "TestNet",
        tr(lang, "Comprobar cable / DHCP", "Check Cable / DHCP"),
        ButtonStyle::Secondary,
        x + 14,
        154,
        test_w,
        30,
        pal,
    );
    let mode_label = if state.net_mode == "static" {
        tr(lang, "IPv4: Manual (Estatica)", "IPv4: Manual (Static)")
    } else {
        tr(lang, "IPv4: Automatica (DHCP)", "IPv4: Automatic (DHCP)")
    };
    sb.button(
        NODE_BTN_NET_STATIC_MODE,
        "NetStaticToggle",
        mode_label,
        tab_style(state.net_mode == "static"),
        x + 14 + test_w + 10,
        154,
        inner_w.saturating_sub(test_w + 10),
        30,
        pal,
    );

    if state.net_mode == "static" {
        let half_w = (inner_w.saturating_sub(12)) / 2;
        sb.text_px(
            x + 14,
            196,
            11,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            pal.text_muted,
            tr(
                lang,
                "Direccion IPv4 / Mascara de subred:",
                "IPv4 address / Subnet mask:",
            ),
        );
        draw_input(
            sb,
            pal,
            NODE_INPUT_NET_IP,
            "NetWizardIp",
            &state.static_ip,
            &state.static_ip,
            state.static_ip.is_empty(),
            state.focused_input == NODE_INPUT_NET_IP,
            (x + 14, 214, half_w, 30),
        );
        draw_input(
            sb,
            pal,
            NODE_INPUT_NET_MASK,
            "NetWizardMask",
            &state.static_netmask,
            &state.static_netmask,
            state.static_netmask.is_empty(),
            state.focused_input == NODE_INPUT_NET_MASK,
            (
                x + 14 + half_w + 12,
                214,
                inner_w.saturating_sub(half_w + 12),
                30,
            ),
        );
        sb.text_px(
            x + 14,
            254,
            11,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            pal.text_muted,
            tr(
                lang,
                "Puerta de enlace (Gateway) / DNS:",
                "Gateway / DNS server:",
            ),
        );
        draw_input(
            sb,
            pal,
            NODE_INPUT_NET_GW,
            "NetWizardGw",
            &state.static_gateway,
            &state.static_gateway,
            state.static_gateway.is_empty(),
            state.focused_input == NODE_INPUT_NET_GW,
            (x + 14, 272, half_w, 30),
        );
        draw_input(
            sb,
            pal,
            NODE_INPUT_NET_DNS,
            "NetWizardDns",
            &state.static_dns,
            &state.static_dns,
            state.static_dns.is_empty(),
            state.focused_input == NODE_INPUT_NET_DNS,
            (
                x + 14 + half_w + 12,
                272,
                inner_w.saturating_sub(half_w + 12),
                30,
            ),
        );
    } else {
        sb.rounded_rect(x + 14, 198, inner_w, 118, 8, pal.bg_elevated);
        sb.rounded_border(x + 14, 198, inner_w, 118, 8, 1, pal.border_subtle);
        sb.text_px(
            x + 26,
            218,
            12,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            pal.text_secondary,
            &fit_line(
                tr(
                    lang,
                    "Conecta un cable Ethernet (RJ-45 o adaptador USB-Ethernet) para red automatica.",
                    "Plug in an Ethernet cable (RJ-45 or USB-Ethernet) for automatic DHCP.",
                ),
                inner_w.saturating_sub(24),
                12,
            ),
        );
        sb.text_px(
            x + 26,
            246,
            11,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            pal.text_muted,
            &fit_line(
                tr(
                    lang,
                    "Pulsa \"Comprobar cable / DHCP\" tras enchufarlo, o usa la pestana Wi-Fi.",
                    "Click \"Check Cable / DHCP\" after plugging in, or switch to the Wi-Fi tab.",
                ),
                inner_w.saturating_sub(24),
                11,
            ),
        );
        sb.text_px(
            x + 26,
            274,
            11,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            pal.text_muted,
            &fit_line(
                &format!(
                    "{}: {}",
                    tr(lang, "Adaptador detectado", "Detected adapter"),
                    state.net_drv
                ),
                inner_w.saturating_sub(24),
                11,
            ),
        );
    }
}

fn render_offline_panel(sb: &mut SceneBuilder, pal: &ThemePalette, lang: Lang, x: u64, w: u64) {
    let inner_w = w.saturating_sub(28);
    sb.text_px(
        x + 14,
        104,
        14,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        tr(
            lang,
            "Instalar sin conexion a Internet",
            "Install without Internet",
        ),
    );
    sb.rounded_rect(x + 14, 136, inner_w, 132, 8, pal.bg_elevated);
    sb.rounded_border(x + 14, 136, inner_w, 132, 8, 1, pal.border_subtle);
    sb.text_px(
        x + 26,
        156,
        12,
        WEIGHT_MEDIUM,
        FAMILY_SANS,
        pal.text_secondary,
        &fit_line(
            tr(
                lang,
                "RusticOS se instalara completo desde este USB Live sin descargar nada.",
                "RusticOS will install completely from this Live USB with zero downloads.",
            ),
            inner_w.saturating_sub(24),
            12,
        ),
    );
    sb.text_px(
        x + 26,
        186,
        12,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_muted,
        &fit_line(
            tr(
                lang,
                "El firewall quedara en modo offline hasta que actives una red.",
                "Firewall stays offline until you enable a network connection.",
            ),
            inner_w.saturating_sub(24),
            12,
        ),
    );
    sb.text_px(
        x + 26,
        216,
        12,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_muted,
        &fit_line(
            tr(
                lang,
                "Podras configurar Wi-Fi o Ethernet en cualquier momento desde Ajustes.",
                "You can set up Wi-Fi or Ethernet anytime later from Settings.",
            ),
            inner_w.saturating_sub(24),
            12,
        ),
    );
}
