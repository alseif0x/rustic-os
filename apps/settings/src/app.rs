// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` RusticOS Settings GUI state machine and semantic scene renderer.
//!
//! Controls keyboard layout (`ui.keymap`), live Dark/Light theme (`ui.theme`),
//! persisted timezone (`sys.set_timezone`), VirtIO/HDA audio mixer (`audio.*`),
//! ChaCha20-Poly1305 `/vault` unlock/lock (`vfs.vault_*`), KDF account
//! management (`session.*`), and Network & Egress Firewall policies (`net.*`)
//! over scoped `RBus`.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};

pub const NODE_WINDOW: u64 = 0;
pub const NODE_HEADING: u64 = 1;
pub const NODE_KEYMAP_LABEL: u64 = 2;
pub const NODE_BTN_US: u64 = 3;
pub const NODE_BTN_ES: u64 = 4;
pub const NODE_AUDIO_LABEL: u64 = 5;
pub const NODE_BTN_VOL_DOWN: u64 = 6;
pub const NODE_BTN_VOL_UP: u64 = 7;
pub const NODE_BTN_TONE: u64 = 8;
pub const NODE_VAULT_LABEL: u64 = 9;
pub const NODE_VAULT_INPUT: u64 = 10;
pub const NODE_BTN_VAULT_UNLOCK: u64 = 11;
pub const NODE_BTN_VAULT_LOCK: u64 = 12;
pub const NODE_STATUS: u64 = 13;
pub const NODE_BTN_CLOSE: u64 = 14;
pub const NODE_BTN_THEME_DARK: u64 = 15;
pub const NODE_BTN_THEME_LIGHT: u64 = 16;
pub const NODE_BTN_TZ_UTC: u64 = 17;
pub const NODE_BTN_TZ_MADRID: u64 = 18;
pub const NODE_BTN_TZ_NY: u64 = 19;
pub const NODE_BTN_TZ_TOKYO: u64 = 20;
pub const NODE_OLD_PASS_INPUT: u64 = 21;
pub const NODE_NEW_PASS_INPUT: u64 = 22;
pub const NODE_BTN_PASSWD: u64 = 23;
pub const NODE_TAB_GENERAL: u64 = 24;
pub const NODE_TAB_USERS: u64 = 25;
pub const NODE_BTN_SWITCH_USER: u64 = 26;
pub const NODE_NEW_USER_INPUT: u64 = 27;
pub const NODE_NEW_USER_PASS_INPUT: u64 = 28;
pub const NODE_BTN_ROLE_TOGGLE: u64 = 29;
pub const NODE_BTN_CREATE_USER: u64 = 30;
pub const NODE_BTN_DELETE_USER: u64 = 31;
pub const NODE_BTN_REFRESH_USERS: u64 = 32;
pub const NODE_BTN_LOGOUT: u64 = 33;
pub const NODE_BTN_EJECT_USB: u64 = 34;
pub const NODE_TAB_NETWORK: u64 = 35;
pub const NODE_USER_ROW_BASE: u64 = 40;
pub const MAX_VISIBLE_USERS: usize = 5;
pub const NODE_BTN_NET_OFFLINE: u64 = 50;
pub const NODE_BTN_NET_STRICT: u64 = 51;
pub const NODE_BTN_NET_PUBLIC: u64 = 52;
pub const NODE_BTN_NET_REFRESH: u64 = 53;
pub const NODE_NET_HOST_INPUT: u64 = 54;
pub const NODE_NET_PORT_INPUT: u64 = 55;
pub const NODE_BTN_NET_PROTO: u64 = 56;
pub const NODE_BTN_NET_ADD_RULE: u64 = 57;
pub const NODE_BTN_NET_CLEAR: u64 = 58;
pub const NODE_NET_IP_INPUT: u64 = 59;
pub const NODE_NET_MASK_INPUT: u64 = 60;
pub const NODE_NET_GW_INPUT: u64 = 61;
pub const NODE_NET_DNS_INPUT: u64 = 62;
pub const NODE_BTN_NET_APPLY_STATIC: u64 = 63;
pub const NODE_BTN_NET_DHCP: u64 = 64;
pub const NODE_BTN_NET_SYNC_NTP: u64 = 65;
pub const MAX_VISIBLE_NET_RULES: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsTab {
    General,
    Users,
    Network,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserAccount {
    pub username: String,
    pub role: String,
    pub home: String,
}

struct Palette {
    bg: u64,
    card: u64,
    border: u64,
    accent: u64,
    green: u64,
    warn: u64,
    danger: u64,
    input: u64,
    text: u64,
    muted: u64,
    btn_text: u64,
}

fn palette_for(theme: &str) -> Palette {
    if theme == "light" {
        Palette {
            bg: 0xFFF2_F5FA,
            card: 0xFFFF_FFFF,
            border: 0xFFB8_C7DC,
            accent: 0xFF2B_6CB0,
            green: 0xFF1F_8A5B,
            warn: 0xFFA6_6A1E,
            danger: 0xFFC5_3030,
            input: 0xFFF8_FAFC,
            text: 0xFF14_2030,
            muted: 0xFF4A_607A,
            btn_text: 0xFFFF_FFFF,
        }
    } else {
        Palette {
            bg: 0xFF10_1822,
            card: 0xFF17_2331,
            border: 0xFF2D_4660,
            accent: 0xFF2E_7AD1,
            green: 0xFF25_7A4F,
            warn: 0xFFA6_6A1E,
            danger: 0xFFB8_3B4A,
            input: 0xFF0C_121A,
            text: 0xFFE8_F1FA,
            muted: 0xFF8F_A9C4,
            btn_text: 0xFFFF_FFFF,
        }
    }
}

fn fit_line(text: &str, max_px: u64) -> String {
    let max_chars = (max_px / 8) as usize;
    if max_chars <= 3 || text.chars().count() <= max_chars {
        return String::from(text);
    }
    let mut out: String = text.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsConfig {
    pub x: u64,
    pub y: u64,
    pub w: u64,
    pub h: u64,
    pub max_idle_polls: u64,
}

impl Default for SettingsConfig {
    fn default() -> Self {
        Self {
            x: 112,
            y: 44,
            w: 600,
            h: 548,
            max_idle_polls: 0,
        }
    }
}

impl SettingsConfig {
    pub fn parse(raw: &str) -> Self {
        let mut cfg = Self::default();
        for tok in raw.split_whitespace() {
            if let Some((k, v)) = tok.split_once('=')
                && let Ok(n) = v.parse::<u64>()
            {
                match k {
                    "win_x" => cfg.x = n,
                    "win_y" => cfg.y = n,
                    "win_w" => cfg.w = n.clamp(500, 1024),
                    "win_h" => cfg.h = n.clamp(440, 740),
                    "max_polls" => cfg.max_idle_polls = n,
                    _ => {}
                }
            }
        }
        cfg
    }
}

pub trait SettingsBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError>;
    fn sleep_briefly(&mut self);
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsState {
    pub active_tab: SettingsTab,
    pub keymap: String,
    pub theme: String,
    pub timezone: String,
    pub username: String,
    pub role: String,
    pub is_admin: bool,
    pub home: String,
    pub usb_mounted: bool,
    pub audio_available: bool,
    pub volume: u64,
    pub tones: u64,
    pub vault_unlocked: bool,
    pub passphrase: String,
    pub old_pass: String,
    pub new_pass: String,
    pub users: Vec<UserAccount>,
    pub selected_user: String,
    pub new_user_name: String,
    pub new_user_pass: String,
    pub new_user_role: String,
    pub net_available: bool,
    pub net_ip: String,
    pub net_netmask: String,
    pub net_gateway: String,
    pub net_dns: String,
    pub net_mac: String,
    pub net_ipv6: String,
    pub net_ipv6_global: String,
    pub net_dhcp: bool,
    pub net_ntp_synced: bool,
    pub net_profile: String,
    pub net_anchors: u64,
    pub net_rules: Vec<String>,
    pub net_dns_entries: u64,
    pub net_dns_hits: u64,
    pub net_ip_input: String,
    pub net_mask_input: String,
    pub net_gw_input: String,
    pub net_dns_input: String,
    pub net_host_input: String,
    pub net_port_input: String,
    pub net_proto: String,
    pub focused_input: u64,
    pub status_line: String,
}

impl Default for SettingsState {
    fn default() -> Self {
        Self {
            active_tab: SettingsTab::General,
            keymap: String::from("us"),
            theme: String::from("dark"),
            timezone: String::from("UTC"),
            username: String::from("user"),
            role: String::from("admin"),
            is_admin: true,
            home: String::from("/home/user"),
            usb_mounted: false,
            audio_available: false,
            volume: 80,
            tones: 0,
            vault_unlocked: false,
            passphrase: String::new(),
            old_pass: String::new(),
            new_pass: String::new(),
            users: Vec::new(),
            selected_user: String::new(),
            new_user_name: String::new(),
            new_user_pass: String::new(),
            new_user_role: String::from("standard"),
            net_available: false,
            net_ip: String::from("0.0.0.0"),
            net_netmask: String::from("255.255.255.0"),
            net_gateway: String::from("0.0.0.0"),
            net_dns: String::from("0.0.0.0"),
            net_mac: String::from("00:00:00:00:00:00"),
            net_ipv6: String::from("fe80::"),
            net_ipv6_global: String::new(),
            net_dhcp: false,
            net_ntp_synced: false,
            net_profile: String::from("offline"),
            net_anchors: 0,
            net_rules: Vec::new(),
            net_dns_entries: 0,
            net_dns_hits: 0,
            net_ip_input: String::new(),
            net_mask_input: String::new(),
            net_gw_input: String::new(),
            net_dns_input: String::new(),
            net_host_input: String::new(),
            net_port_input: String::from("443"),
            net_proto: String::from("https"),
            focused_input: NODE_VAULT_INPUT,
            status_line: String::from("Ready"),
        }
    }
}

fn rbus_req(
    service: &str,
    action: &str,
    resource: &str,
    args: Vec<(String, Value)>,
) -> CallRequest {
    CallRequest {
        service: String::from(service),
        action: String::from(action),
        resource: String::from(resource),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

pub fn refresh_state(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    if let Ok(resp) = bus.call(&rbus_req("ui", "keymap", "service:ui", Vec::new()))
        && resp.status.is_ok()
        && let Some(km) = resp.payload.get("keymap").and_then(Value::as_str)
    {
        state.keymap = String::from(km);
    }
    if let Ok(resp) = bus.call(&rbus_req(
        "session",
        "status",
        "service:session",
        Vec::new(),
    )) && resp.status.is_ok()
    {
        if let Some(t) = resp.payload.get("theme").and_then(Value::as_str) {
            state.theme = String::from(t);
        }
        if let Some(tz) = resp.payload.get("timezone").and_then(Value::as_str) {
            state.timezone = String::from(tz);
        }
        if let Some(u) = resp.payload.get("user").and_then(Value::as_str) {
            state.username = String::from(u);
        }
        if let Some(r) = resp.payload.get("role").and_then(Value::as_str) {
            state.role = String::from(r);
        }
        if let Some(a) = resp.payload.get("is_admin").and_then(Value::as_bool) {
            state.is_admin = a;
        }
        if let Some(h) = resp.payload.get("home").and_then(Value::as_str) {
            state.home = String::from(h);
        }
        if let Some(u) = resp.payload.get("usb_mounted").and_then(Value::as_bool) {
            state.usb_mounted = u;
        }
    }
    refresh_users(bus, state);
    if let Ok(resp) = bus.call(&rbus_req("audio", "info", "service:audio", Vec::new()))
        && resp.status.is_ok()
    {
        state.audio_available = true;
        state.volume = resp
            .payload
            .get("volume")
            .and_then(Value::as_u64)
            .unwrap_or(80);
        state.tones = resp
            .payload
            .get("tones")
            .and_then(Value::as_u64)
            .unwrap_or(0);
    } else {
        state.audio_available = false;
    }
    if let Ok(resp) = bus.call(&rbus_req("vfs", "vault_status", "/vault", Vec::new()))
        && resp.status.is_ok()
    {
        state.vault_unlocked = resp
            .payload
            .get("unlocked")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    }
    refresh_network(bus, state);
}

pub fn refresh_network(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    if let Ok(resp) = bus.call(&rbus_req("net", "info", "service:net", Vec::new()))
        && resp.status.is_ok()
    {
        state.net_available = true;
        if let Some(ip) = resp.payload.get("ip").and_then(Value::as_str) {
            state.net_ip = String::from(ip);
            if state.net_ip_input.is_empty() {
                state.net_ip_input = String::from(ip);
            }
        }
        if let Some(mask) = resp.payload.get("netmask").and_then(Value::as_str) {
            state.net_netmask = String::from(mask);
            if state.net_mask_input.is_empty() {
                state.net_mask_input = String::from(mask);
            }
        } else if state.net_mask_input.is_empty() {
            state.net_mask_input = String::from("255.255.255.0");
        }
        if let Some(gw) = resp.payload.get("gateway").and_then(Value::as_str) {
            state.net_gateway = String::from(gw);
            if state.net_gw_input.is_empty() {
                state.net_gw_input = String::from(gw);
            }
        }
        if let Some(dns) = resp.payload.get("dns").and_then(Value::as_str) {
            state.net_dns = String::from(dns);
            if state.net_dns_input.is_empty() {
                state.net_dns_input = String::from(dns);
            }
        }
        if let Some(mac) = resp.payload.get("mac").and_then(Value::as_str) {
            state.net_mac = String::from(mac);
        }
        if let Some(ipv6) = resp.payload.get("ipv6").and_then(Value::as_str) {
            state.net_ipv6 = String::from(ipv6);
        }
        state.net_ipv6_global = resp
            .payload
            .get("ipv6_global")
            .and_then(Value::as_str)
            .map(String::from)
            .unwrap_or_default();
        state.net_dhcp = resp
            .payload
            .get("dhcp")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        state.net_ntp_synced = resp
            .payload
            .get("ntp_synced")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if let Some(p) = resp.payload.get("profile").and_then(Value::as_str) {
            state.net_profile = String::from(p);
        }
        state.net_anchors = resp
            .payload
            .get("anchors")
            .and_then(Value::as_u64)
            .unwrap_or(0);
    } else {
        state.net_available = false;
        state.net_rules.clear();
        state.net_dns_entries = 0;
        state.net_dns_hits = 0;
        return;
    }

    if let Ok(resp) = bus.call(&rbus_req("net", "list_egress", "service:net", Vec::new()))
        && resp.status.is_ok()
    {
        if let Some(p) = resp.payload.get("profile").and_then(Value::as_str) {
            state.net_profile = String::from(p);
        }
        state.net_dns_entries = resp
            .payload
            .get("dns_cache_entries")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        state.net_dns_hits = resp
            .payload
            .get("dns_cache_hits")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let mut parsed = Vec::new();
        if let Some(Value::List(items)) = resp.payload.get("rules") {
            for item in items {
                if let Some(line) = item.as_str() {
                    parsed.push(String::from(line));
                }
            }
        }
        state.net_rules = parsed;
    }
}

pub fn refresh_users(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    let Ok(resp) = bus.call(&rbus_req("session", "users", "service:session", Vec::new())) else {
        return;
    };
    if resp.status.is_err() {
        return;
    }
    let mut parsed = Vec::new();
    if let Some(Value::List(items)) = resp.payload.get("users") {
        for item in items {
            if let Some(u) = item.get("username").and_then(Value::as_str) {
                let role = item.get("role").and_then(Value::as_str).unwrap_or("admin");
                let home = item
                    .get("home")
                    .and_then(Value::as_str)
                    .unwrap_or("/home/user");
                parsed.push(UserAccount {
                    username: String::from(u),
                    role: String::from(role),
                    home: String::from(home),
                });
            }
        }
    }
    if !parsed.is_empty() {
        state.users = parsed;
        if state.selected_user.is_empty()
            || !state
                .users
                .iter()
                .any(|u| u.username == state.selected_user)
        {
            state.selected_user = state
                .users
                .iter()
                .find(|u| u.username != state.username)
                .or_else(|| state.users.first())
                .map(|u| u.username.clone())
                .unwrap_or_default();
        }
    }
}

pub fn build_scene(state: &SettingsState, w: u64, h: u64) -> (Vec<Value>, Vec<Value>) {
    match state.active_tab {
        SettingsTab::General => build_general_scene(state, w, h),
        SettingsTab::Users => build_users_scene(state, w, h),
        SettingsTab::Network => build_network_scene(state, w, h),
    }
}

fn header_nodes_and_cmds(
    state: &SettingsState,
    cw: u64,
    pal: &Palette,
) -> (Vec<Value>, Vec<Value>) {
    let gen_col = if state.active_tab == SettingsTab::General {
        pal.green
    } else {
        pal.accent
    };
    let usr_col = if state.active_tab == SettingsTab::Users {
        pal.green
    } else {
        pal.accent
    };
    let net_col = if state.active_tab == SettingsTab::Network {
        pal.green
    } else {
        pal.accent
    };
    let switch_x = cw.saturating_sub(114);
    let net_x = switch_x.saturating_sub(82);
    let users_x = net_x.saturating_sub(68);
    let gen_x = users_x.saturating_sub(80);
    let nodes = vec![
        node(
            NODE_HEADING,
            "heading",
            "Title",
            "RusticOS Settings",
            "",
            false,
            (14, 10, gen_x.saturating_sub(20), 22),
            &[],
            &[],
        ),
        node(
            NODE_TAB_GENERAL,
            "button",
            "TabGeneral",
            "General",
            "",
            false,
            (gen_x, 7, 74, 24),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_TAB_USERS,
            "button",
            "TabUsers",
            "Users",
            "",
            false,
            (users_x, 7, 62, 24),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_TAB_NETWORK,
            "button",
            "TabNetwork",
            "Network",
            "",
            false,
            (net_x, 7, 76, 24),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_SWITCH_USER,
            "button",
            "SwitchUser",
            "Switch User",
            "",
            false,
            (switch_x, 7, 100, 24),
            &["focus", "click"],
            &[],
        ),
    ];
    let cmds = vec![
        cmd_text(14, 12, pal.text, "RusticOS Settings"),
        cmd_rect("fill_rect", gen_x, 7, 74, 24, gen_col),
        cmd_text(gen_x + 9, 12, pal.btn_text, "General"),
        cmd_rect("fill_rect", users_x, 7, 62, 24, usr_col),
        cmd_text(users_x + 11, 12, pal.btn_text, "Users"),
        cmd_rect("fill_rect", net_x, 7, 76, 24, net_col),
        cmd_text(net_x + 10, 12, pal.btn_text, "Network"),
        cmd_rect("fill_rect", switch_x, 7, 100, 24, pal.warn),
        cmd_text(switch_x + 6, 12, pal.btn_text, "Switch User"),
    ];
    (nodes, cmds)
}

fn build_general_scene(state: &SettingsState, w: u64, h: u64) -> (Vec<Value>, Vec<Value>) {
    let cw = w.saturating_sub(4).max(500);
    let ch = h.saturating_sub(28).max(420);
    let card_w = cw.saturating_sub(28);
    let pal = palette_for(&state.theme);

    let keymap_text = format!(
        "Keyboard: {}   |   Theme: {}",
        state.keymap.to_ascii_uppercase(),
        state.theme.to_ascii_uppercase()
    );
    let tz_text = format!("Timezone (RTC Clock): {}", state.timezone);
    let audio_text = if state.audio_available {
        format!(
            "Audio Mixer: Volume {}% | Tones played: {}",
            state.volume, state.tones
        )
    } else {
        String::from("Audio Mixer: Audio device unavailable")
    };
    let vault_text = if state.vault_unlocked {
        String::from("Encrypted Vault (/vault): UNLOCKED")
    } else {
        String::from("Encrypted Vault (/vault): LOCKED")
    };
    let acct_text = format!(
        "Account: {} ({}) — Update Shadow Password:",
        state.username, state.home
    );

    let masked_vault = if state.passphrase.is_empty() {
        String::from("(vault passphrase)")
    } else {
        "*".repeat(state.passphrase.len().min(24))
    };
    let masked_old = if state.old_pass.is_empty() {
        String::from("(current pass)")
    } else {
        "*".repeat(state.old_pass.len().min(18))
    };
    let masked_new = if state.new_pass.is_empty() {
        String::from("(new password)")
    } else {
        "*".repeat(state.new_pass.len().min(18))
    };

    let (hdr_nodes, hdr_cmds) = header_nodes_and_cmds(state, cw, &pal);
    let mut nodes = vec![node(
        NODE_WINDOW,
        "window",
        "Settings",
        "",
        "",
        false,
        (0, 0, cw, ch),
        &[],
        &[
            NODE_HEADING,
            NODE_TAB_GENERAL,
            NODE_TAB_USERS,
            NODE_TAB_NETWORK,
            NODE_BTN_SWITCH_USER,
            NODE_KEYMAP_LABEL,
            NODE_BTN_US,
            NODE_BTN_ES,
            NODE_BTN_THEME_DARK,
            NODE_BTN_THEME_LIGHT,
            NODE_BTN_TZ_UTC,
            NODE_BTN_TZ_MADRID,
            NODE_BTN_TZ_NY,
            NODE_BTN_TZ_TOKYO,
            NODE_AUDIO_LABEL,
            NODE_BTN_VOL_DOWN,
            NODE_BTN_VOL_UP,
            NODE_BTN_TONE,
            NODE_VAULT_LABEL,
            NODE_VAULT_INPUT,
            NODE_BTN_VAULT_UNLOCK,
            NODE_BTN_VAULT_LOCK,
            NODE_OLD_PASS_INPUT,
            NODE_NEW_PASS_INPUT,
            NODE_BTN_PASSWD,
            NODE_STATUS,
            NODE_BTN_CLOSE,
        ],
    )];
    nodes.extend(hdr_nodes);
    nodes.extend(vec![
        // Card 1: Keyboard + Theme
        node(
            NODE_KEYMAP_LABEL,
            "label",
            "KeymapLabel",
            &keymap_text,
            "",
            false,
            (22, 42, card_w.saturating_sub(16), 20),
            &[],
            &[],
        ),
        node(
            NODE_BTN_US,
            "button",
            "KeymapUS",
            "US Layout",
            "",
            false,
            (22, 66, 98, 26),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_ES,
            "button",
            "KeymapES",
            "ES ISO-ES",
            "",
            false,
            (128, 66, 102, 26),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_THEME_DARK,
            "button",
            "ThemeDark",
            "Dark Theme",
            "",
            false,
            (256, 66, 104, 26),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_THEME_LIGHT,
            "button",
            "ThemeLight",
            "Light Theme",
            "",
            false,
            (368, 66, 112, 26),
            &["focus", "click"],
            &[],
        ),
        // Card 2: Timezone
        node(
            NODE_BTN_TZ_UTC,
            "button",
            "TzUTC",
            "UTC",
            "",
            false,
            (22, 136, 74, 26),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_TZ_MADRID,
            "button",
            "TzMadrid",
            "Madrid (+1)",
            "",
            false,
            (104, 136, 112, 26),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_TZ_NY,
            "button",
            "TzNewYork",
            "New York (-5)",
            "",
            false,
            (224, 136, 128, 26),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_TZ_TOKYO,
            "button",
            "TzTokyo",
            "Tokyo (+9)",
            "",
            false,
            (360, 136, 108, 26),
            &["focus", "click"],
            &[],
        ),
        // Card 3: Audio
        node(
            NODE_AUDIO_LABEL,
            "label",
            "AudioLabel",
            &audio_text,
            "",
            false,
            (22, 182, card_w.saturating_sub(16), 20),
            &[],
            &[],
        ),
        node(
            NODE_BTN_VOL_DOWN,
            "button",
            "VolDown",
            "Vol -",
            "",
            false,
            (22, 206, 76, 26),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_VOL_UP,
            "button",
            "VolUp",
            "Vol +",
            "",
            false,
            (106, 206, 76, 26),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_TONE,
            "button",
            "TestTone",
            "Test Tone",
            "",
            false,
            (190, 206, 108, 26),
            &["focus", "click"],
            &[],
        ),
        // Card 4: Vault
        node(
            NODE_VAULT_LABEL,
            "label",
            "VaultLabel",
            &vault_text,
            "",
            false,
            (22, 252, card_w.saturating_sub(16), 20),
            &[],
            &[],
        ),
        node(
            NODE_VAULT_INPUT,
            "text_input",
            "VaultPassphrase",
            "",
            &state.passphrase,
            state.focused_input == NODE_VAULT_INPUT,
            (22, 276, card_w.saturating_sub(260).max(160), 26),
            &["focus", "set_value", "submit"],
            &[],
        ),
        node(
            NODE_BTN_VAULT_UNLOCK,
            "button",
            "UnlockVault",
            "Unlock",
            "",
            false,
            (cw.saturating_sub(246), 276, 108, 26),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_VAULT_LOCK,
            "button",
            "LockVault",
            "Lock Vault",
            "",
            false,
            (cw.saturating_sub(130), 276, 106, 26),
            &["focus", "click"],
            &[],
        ),
        // Card 5: Account Password
        node(
            NODE_OLD_PASS_INPUT,
            "text_input",
            "OldPassInput",
            "",
            &state.old_pass,
            state.focused_input == NODE_OLD_PASS_INPUT,
            (22, 356, 174, 26),
            &["focus", "set_value", "submit"],
            &[],
        ),
        node(
            NODE_NEW_PASS_INPUT,
            "text_input",
            "NewPassInput",
            "",
            &state.new_pass,
            state.focused_input == NODE_NEW_PASS_INPUT,
            (204, 356, 174, 26),
            &["focus", "set_value", "submit"],
            &[],
        ),
        node(
            NODE_BTN_PASSWD,
            "button",
            "UpdatePassword",
            "Update Password",
            "",
            false,
            (386, 356, 148, 26),
            &["focus", "click"],
            &[],
        ),
        // Footer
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
            (cw.saturating_sub(102), ch.saturating_sub(40), 88, 28),
            &["focus", "click"],
            &[],
        ),
    ]);

    let us_col = if state.keymap == "us" {
        pal.green
    } else {
        pal.accent
    };
    let es_col = if state.keymap == "es" {
        pal.green
    } else {
        pal.accent
    };
    let dark_col = if state.theme == "dark" {
        pal.green
    } else {
        pal.accent
    };
    let light_col = if state.theme == "light" {
        pal.green
    } else {
        pal.accent
    };
    let tz_col = |id: &str| {
        if state.timezone == id {
            pal.green
        } else {
            pal.accent
        }
    };

    let vault_in_w = card_w.saturating_sub(260).max(160);
    let footer_y = ch.saturating_sub(40);

    let mut cmds = vec![cmd_rect("fill_rect", 0, 0, cw, ch, pal.bg)];
    cmds.extend(hdr_cmds);
    cmds.extend(vec![
        // Card 1: Keyboard + Theme
        cmd_rect("fill_rect", 14, 36, card_w, 64, pal.card),
        cmd_rect("border", 14, 36, card_w, 64, pal.border),
        cmd_text(22, 42, pal.text, &keymap_text),
        cmd_rect("fill_rect", 22, 66, 98, 26, us_col),
        cmd_text(32, 72, pal.btn_text, "US Layout"),
        cmd_rect("fill_rect", 128, 66, 102, 26, es_col),
        cmd_text(138, 72, pal.btn_text, "ES ISO-ES"),
        cmd_rect("fill_rect", 256, 66, 104, 26, dark_col),
        cmd_text(266, 72, pal.btn_text, "Dark Theme"),
        cmd_rect("fill_rect", 368, 66, 112, 26, light_col),
        cmd_text(378, 72, pal.btn_text, "Light Theme"),
        // Card 2: Timezone
        cmd_rect("fill_rect", 14, 108, card_w, 62, pal.card),
        cmd_rect("border", 14, 108, card_w, 62, pal.border),
        cmd_text(22, 114, pal.text, &tz_text),
        cmd_rect("fill_rect", 22, 136, 74, 26, tz_col("UTC")),
        cmd_text(44, 142, pal.btn_text, "UTC"),
        cmd_rect("fill_rect", 104, 136, 112, 26, tz_col("Europe/Madrid")),
        cmd_text(114, 142, pal.btn_text, "Madrid (+1)"),
        cmd_rect("fill_rect", 224, 136, 128, 26, tz_col("America/New_York")),
        cmd_text(234, 142, pal.btn_text, "New York (-5)"),
        cmd_rect("fill_rect", 360, 136, 108, 26, tz_col("Asia/Tokyo")),
        cmd_text(370, 142, pal.btn_text, "Tokyo (+9)"),
        // Card 3: Audio
        cmd_rect("fill_rect", 14, 176, card_w, 64, pal.card),
        cmd_rect("border", 14, 176, card_w, 64, pal.border),
        cmd_text(22, 182, pal.text, &audio_text),
        cmd_rect("fill_rect", 22, 206, 76, 26, pal.accent),
        cmd_text(40, 212, pal.btn_text, "Vol -"),
        cmd_rect("fill_rect", 106, 206, 76, 26, pal.accent),
        cmd_text(124, 212, pal.btn_text, "Vol +"),
        cmd_rect("fill_rect", 190, 206, 108, 26, pal.green),
        cmd_text(204, 212, pal.btn_text, "Test Tone"),
        // Card 4: Vault
        cmd_rect("fill_rect", 14, 246, card_w, 66, pal.card),
        cmd_rect("border", 14, 246, card_w, 66, pal.border),
        cmd_text(22, 252, pal.text, &vault_text),
        cmd_rect("fill_rect", 22, 276, vault_in_w, 26, pal.input),
        cmd_rect(
            "border",
            22,
            276,
            vault_in_w,
            26,
            if state.focused_input == NODE_VAULT_INPUT {
                pal.accent
            } else {
                pal.border
            },
        ),
        cmd_text(
            30,
            282,
            if state.passphrase.is_empty() {
                pal.muted
            } else {
                pal.text
            },
            &fit_line(&masked_vault, vault_in_w.saturating_sub(16)),
        ),
        cmd_rect("fill_rect", cw.saturating_sub(246), 276, 108, 26, pal.green),
        cmd_text(cw.saturating_sub(222), 282, pal.btn_text, "Unlock"),
        cmd_rect("fill_rect", cw.saturating_sub(130), 276, 106, 26, pal.warn),
        cmd_text(cw.saturating_sub(118), 282, pal.btn_text, "Lock Vault"),
        // Card 5: Account & Shadow Password
        cmd_rect("fill_rect", 14, 320, card_w, 72, pal.card),
        cmd_rect("border", 14, 320, card_w, 72, pal.border),
        cmd_text(
            22,
            330,
            pal.text,
            &fit_line(&acct_text, card_w.saturating_sub(16)),
        ),
        cmd_rect("fill_rect", 22, 356, 174, 26, pal.input),
        cmd_rect(
            "border",
            22,
            356,
            174,
            26,
            if state.focused_input == NODE_OLD_PASS_INPUT {
                pal.accent
            } else {
                pal.border
            },
        ),
        cmd_text(
            30,
            362,
            if state.old_pass.is_empty() {
                pal.muted
            } else {
                pal.text
            },
            &fit_line(&masked_old, 158),
        ),
        cmd_rect("fill_rect", 204, 356, 174, 26, pal.input),
        cmd_rect(
            "border",
            204,
            356,
            174,
            26,
            if state.focused_input == NODE_NEW_PASS_INPUT {
                pal.accent
            } else {
                pal.border
            },
        ),
        cmd_text(
            212,
            362,
            if state.new_pass.is_empty() {
                pal.muted
            } else {
                pal.text
            },
            &fit_line(&masked_new, 158),
        ),
        cmd_rect("fill_rect", 386, 356, 148, 26, pal.green),
        cmd_text(398, 362, pal.btn_text, "Update Password"),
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

fn build_users_scene(state: &SettingsState, w: u64, h: u64) -> (Vec<Value>, Vec<Value>) {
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

fn build_network_scene(state: &SettingsState, w: u64, h: u64) -> (Vec<Value>, Vec<Value>) {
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

    // Card 1: Interface & Firewall Profile
    cmds.push(cmd_rect("fill_rect", 14, 38, card_w, 96, pal.card));
    cmds.push(cmd_rect("border", 14, 38, card_w, 96, pal.border));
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
        46,
        pal.text,
        &fit_line(&iface_line, card_w.saturating_sub(16)),
    ));
    cmds.push(cmd_text(
        22,
        68,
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
            (22, 96, 136, 28),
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
            (166, 96, 130, 28),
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
            (304, 96, 118, 28),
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
            (430, 96, 144, 28),
            &["focus", "click"],
            &[],
        ),
    ]);
    cmds.extend(vec![
        cmd_rect("fill_rect", 22, 96, 136, 28, offline_col),
        cmd_text(34, 103, pal.btn_text, "Offline (Deny)"),
        cmd_rect("fill_rect", 166, 96, 130, 28, strict_col),
        cmd_text(182, 103, pal.btn_text, "Strict (DNS)"),
        cmd_rect("fill_rect", 304, 96, 118, 28, public_col),
        cmd_text(323, 103, pal.btn_text, "Public Web"),
        cmd_rect("fill_rect", 430, 96, 144, 28, pal.accent),
        cmd_text(458, 103, pal.btn_text, "Refresh Net"),
    ]);

    // Card 2: Static IPv4 / Netmask / Gateway / Custom DNS & SNTP Clock Sync
    cmds.push(cmd_rect("fill_rect", 14, 140, card_w, 94, pal.card));
    cmds.push(cmd_rect("border", 14, 140, card_w, 94, pal.border));
    cmds.push(cmd_text(
        22,
        146,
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
            (22, 168, 134, 26),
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
            (164, 168, 134, 26),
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
            (306, 168, 134, 26),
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
            (448, 168, 126, 26),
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
            (22, 200, 134, 26),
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
            (164, 200, 124, 26),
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
            (296, 200, 124, 26),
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
        cmds.push(cmd_rect("fill_rect", x, 168, bw, 26, pal.input));
        cmds.push(cmd_rect(
            "border",
            x,
            168,
            bw,
            26,
            if state.focused_input == nid {
                pal.accent
            } else {
                pal.border
            },
        ));
        cmds.push(cmd_text(
            x + 6,
            174,
            if empty { pal.muted } else { pal.text },
            &fit_line(disp, bw.saturating_sub(12)),
        ));
    }
    cmds.extend(vec![
        cmd_rect("fill_rect", 22, 200, 134, 26, pal.green),
        cmd_text(38, 206, pal.btn_text, "Apply Static"),
        cmd_rect("fill_rect", 164, 200, 124, 26, pal.accent),
        cmd_text(192, 206, pal.btn_text, "Use DHCP"),
        cmd_rect("fill_rect", 296, 200, 124, 26, pal.warn),
        cmd_text(324, 206, pal.btn_text, "Sync NTP"),
        cmd_text(
            428,
            206,
            pal.muted,
            &fit_line(
                &format!("/{}", if state.net_dhcp { "DHCP" } else { "STATIC" }),
                card_w.saturating_sub(420),
            ),
        ),
    ]);

    // Card 3: Active Egress Rules
    cmds.push(cmd_rect("fill_rect", 14, 240, card_w, 134, pal.card));
    cmds.push(cmd_rect("border", 14, 240, card_w, 134, pal.border));
    let rules_hdr = format!(
        "Egress Firewall Rules ({} active | TLS anchors: {}):",
        state.net_rules.len(),
        state.net_anchors
    );
    cmds.push(cmd_text(
        22,
        246,
        pal.text,
        &fit_line(&rules_hdr, card_w.saturating_sub(16)),
    ));
    if state.net_rules.is_empty() {
        cmds.push(cmd_text(
            22,
            278,
            pal.muted,
            "Default-deny active: all outbound UDP/TCP/HTTPS traffic blocked.",
        ));
    } else {
        for (idx, rule) in state
            .net_rules
            .iter()
            .take(MAX_VISIBLE_NET_RULES)
            .enumerate()
        {
            let row_y = 270 + (idx as u64) * 22;
            let row_text = format!("{}. {rule}", idx + 1);
            cmds.push(cmd_rect(
                "fill_rect",
                22,
                row_y,
                card_w.saturating_sub(16),
                20,
                pal.input,
            ));
            cmds.push(cmd_text(
                28,
                row_y + 3,
                pal.text,
                &fit_line(&row_text, card_w.saturating_sub(28)),
            ));
        }
    }

    // Card 4: Add Custom Egress Rule / Clear
    cmds.push(cmd_rect("fill_rect", 14, 380, card_w, 88, pal.card));
    cmds.push(cmd_rect("border", 14, 380, card_w, 88, pal.border));
    let add_hdr = if state.is_admin {
        "Add Egress Rule (host, IP, or * + port + protocol):"
    } else {
        "Firewall Rules (Read-Only — Administrator role required):"
    };
    cmds.push(cmd_text(
        22,
        386,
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

    nodes.extend(vec![
        node(
            NODE_NET_HOST_INPUT,
            "text_input",
            "NetHostInput",
            "",
            &state.net_host_input,
            state.focused_input == NODE_NET_HOST_INPUT,
            (22, 412, 188, 26),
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
            (218, 412, 72, 26),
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
            (298, 412, 96, 26),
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
            (402, 412, 82, 26),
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
            (492, 412, 82, 26),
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
        cmd_rect("fill_rect", 22, 412, 188, 26, pal.input),
        cmd_rect(
            "border",
            22,
            412,
            188,
            26,
            if state.focused_input == NODE_NET_HOST_INPUT {
                pal.accent
            } else {
                pal.border
            },
        ),
        cmd_text(
            30,
            418,
            if state.net_host_input.is_empty() {
                pal.muted
            } else {
                pal.text
            },
            &fit_line(&host_disp, 172),
        ),
        cmd_rect("fill_rect", 218, 412, 72, 26, pal.input),
        cmd_rect(
            "border",
            218,
            412,
            72,
            26,
            if state.focused_input == NODE_NET_PORT_INPUT {
                pal.accent
            } else {
                pal.border
            },
        ),
        cmd_text(
            226,
            418,
            if state.net_port_input.is_empty() {
                pal.muted
            } else {
                pal.text
            },
            &fit_line(&port_disp, 56),
        ),
        cmd_rect("fill_rect", 298, 412, 96, 26, pal.accent),
        cmd_text(304, 418, pal.btn_text, &proto_label),
        cmd_rect("fill_rect", 402, 412, 82, 26, pal.green),
        cmd_text(415, 418, pal.btn_text, "+ Allow"),
        cmd_rect("fill_rect", 492, 412, 82, 26, pal.danger),
        cmd_text(497, 418, pal.btn_text, "Clear All"),
        cmd_text(
            22,
            446,
            pal.muted,
            "TLS 1.3: X25519 + secp256r1 (P-256) | RFC 1035 TTL DNS + SNTPv4",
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

pub fn execute(bus: &mut impl SettingsBus, cfg: &SettingsConfig) -> Result<(), &'static str> {
    let open = bus
        .call(&rbus_req(
            "ui",
            "open",
            "service:ui",
            vec![
                (
                    String::from("title"),
                    Value::Str(String::from("RusticOS Settings")),
                ),
                (String::from("x"), Value::U64(cfg.x)),
                (String::from("y"), Value::U64(cfg.y)),
                (String::from("w"), Value::U64(cfg.w)),
                (String::from("h"), Value::U64(cfg.h)),
            ],
        ))
        .map_err(|_| "open_failed")?;
    if open.status.is_err() {
        return Err("open_denied");
    }
    let window_id = open
        .payload
        .get("window_id")
        .and_then(Value::as_u64)
        .ok_or("missing_window_id")?;

    let mut w = cfg.w;
    let mut h = cfg.h;
    let mut state = SettingsState::default();
    refresh_state(bus, &mut state);
    push_scene(bus, window_id, &state, w, h)?;

    let mut idle_polls = 0u64;
    loop {
        let mut handled_any = false;
        let mut should_close = false;
        for _ in 0..32 {
            let poll = bus
                .call(&rbus_req(
                    "ui",
                    "poll_event",
                    "service:ui",
                    vec![(String::from("window_id"), Value::U64(window_id))],
                ))
                .map_err(|_| "poll_failed")?;
            if poll.status.is_err() {
                should_close = true;
                break;
            }
            let has_event = poll
                .payload
                .get("has_event")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !has_event {
                break;
            }
            handled_any = true;
            idle_polls = 0;

            let node_id = poll
                .payload
                .get("node_id")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let action = poll
                .payload
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("");
            let arg = poll
                .payload
                .get("arg")
                .and_then(Value::as_str)
                .unwrap_or("");

            if action == "close" || (node_id == NODE_BTN_CLOSE && action == "click") {
                let _ = bus.call(&rbus_req(
                    "ui",
                    "close",
                    "service:ui",
                    vec![(String::from("window_id"), Value::U64(window_id))],
                ));
                should_close = true;
                break;
            }

            match (node_id, action) {
                (_, "resize") => {
                    if let Some((rw, rh)) = arg.split_once('x')
                        && let (Ok(nw), Ok(nh)) = (rw.parse::<u64>(), rh.parse::<u64>())
                    {
                        w = nw.clamp(500, 1024);
                        h = nh.clamp(440, 740);
                    }
                }
                (NODE_BTN_US, "click") => set_keymap(bus, &mut state, "us"),
                (NODE_BTN_ES, "click") => set_keymap(bus, &mut state, "es"),
                (NODE_BTN_THEME_DARK, "click") => set_theme(bus, &mut state, "dark"),
                (NODE_BTN_THEME_LIGHT, "click") => set_theme(bus, &mut state, "light"),
                (NODE_BTN_TZ_UTC, "click") => set_timezone(bus, &mut state, "UTC", "0"),
                (NODE_BTN_TZ_MADRID, "click") => {
                    set_timezone(bus, &mut state, "Europe/Madrid", "60")
                }
                (NODE_BTN_TZ_NY, "click") => {
                    set_timezone(bus, &mut state, "America/New_York", "-300")
                }
                (NODE_BTN_TZ_TOKYO, "click") => set_timezone(bus, &mut state, "Asia/Tokyo", "540"),
                (NODE_BTN_VOL_DOWN, "click") => {
                    let next = state.volume.saturating_sub(10);
                    set_volume(bus, &mut state, next);
                }
                (NODE_BTN_VOL_UP, "click") => {
                    let next = (state.volume + 10).min(100);
                    set_volume(bus, &mut state, next);
                }
                (NODE_BTN_TONE, "click") => play_test_tone(bus, &mut state),
                (NODE_VAULT_INPUT, "focus" | "click") => state.focused_input = NODE_VAULT_INPUT,
                (NODE_VAULT_INPUT, "set_value") => {
                    state.focused_input = NODE_VAULT_INPUT;
                    state.passphrase = String::from(arg);
                }
                (NODE_VAULT_INPUT, "submit") | (NODE_BTN_VAULT_UNLOCK, "click") => {
                    unlock_vault(bus, &mut state);
                }
                (NODE_BTN_VAULT_LOCK, "click") => lock_vault(bus, &mut state),
                (NODE_OLD_PASS_INPUT, "focus" | "click") => {
                    state.focused_input = NODE_OLD_PASS_INPUT
                }
                (NODE_OLD_PASS_INPUT, "set_value") => {
                    state.focused_input = NODE_OLD_PASS_INPUT;
                    state.old_pass = String::from(arg);
                }
                (NODE_OLD_PASS_INPUT, "submit") => state.focused_input = NODE_NEW_PASS_INPUT,
                (NODE_NEW_PASS_INPUT, "focus" | "click") => {
                    state.focused_input = NODE_NEW_PASS_INPUT
                }
                (NODE_NEW_PASS_INPUT, "set_value") => {
                    state.focused_input = NODE_NEW_PASS_INPUT;
                    state.new_pass = String::from(arg);
                }
                (NODE_NEW_PASS_INPUT, "submit") | (NODE_BTN_PASSWD, "click") => {
                    update_password(bus, &mut state);
                }
                (NODE_TAB_GENERAL, "click") => {
                    state.active_tab = SettingsTab::General;
                }
                (NODE_TAB_USERS, "click") => {
                    state.active_tab = SettingsTab::Users;
                    state.focused_input = NODE_NEW_USER_INPUT;
                    refresh_state(bus, &mut state);
                }
                (NODE_TAB_NETWORK, "click") => {
                    state.active_tab = SettingsTab::Network;
                    state.focused_input = NODE_NET_HOST_INPUT;
                    refresh_network(bus, &mut state);
                }
                (NODE_BTN_NET_OFFLINE, "click") => set_net_profile(bus, &mut state, "offline"),
                (NODE_BTN_NET_STRICT, "click") => set_net_profile(bus, &mut state, "strict"),
                (NODE_BTN_NET_PUBLIC, "click") => set_net_profile(bus, &mut state, "public_web"),
                (NODE_BTN_NET_REFRESH, "click") => {
                    refresh_network(bus, &mut state);
                    state.status_line =
                        String::from("Refreshed network interface and firewall rules");
                }
                (NODE_NET_HOST_INPUT, "focus" | "click") => {
                    state.focused_input = NODE_NET_HOST_INPUT;
                }
                (NODE_NET_HOST_INPUT, "set_value") => {
                    state.focused_input = NODE_NET_HOST_INPUT;
                    state.net_host_input = String::from(arg);
                }
                (NODE_NET_HOST_INPUT, "submit") => {
                    state.focused_input = NODE_NET_PORT_INPUT;
                }
                (NODE_NET_PORT_INPUT, "focus" | "click") => {
                    state.focused_input = NODE_NET_PORT_INPUT;
                }
                (NODE_NET_PORT_INPUT, "set_value") => {
                    state.focused_input = NODE_NET_PORT_INPUT;
                    state.net_port_input = String::from(arg);
                }
                (NODE_BTN_NET_PROTO, "click") => {
                    state.net_proto = match state.net_proto.as_str() {
                        "https" => String::from("tcp"),
                        "tcp" => String::from("udp"),
                        _ => String::from("https"),
                    };
                    state.status_line = format!("Rule protocol set to {}", state.net_proto);
                }
                (NODE_NET_PORT_INPUT, "submit") | (NODE_BTN_NET_ADD_RULE, "click") => {
                    add_net_rule(bus, &mut state);
                }
                (NODE_BTN_NET_CLEAR, "click") => {
                    clear_net_rules(bus, &mut state);
                }
                (NODE_NET_IP_INPUT, "focus" | "click") => state.focused_input = NODE_NET_IP_INPUT,
                (NODE_NET_IP_INPUT, "set_value") => {
                    state.focused_input = NODE_NET_IP_INPUT;
                    state.net_ip_input = String::from(arg);
                }
                (NODE_NET_IP_INPUT, "submit") => state.focused_input = NODE_NET_MASK_INPUT,
                (NODE_NET_MASK_INPUT, "focus" | "click") => {
                    state.focused_input = NODE_NET_MASK_INPUT
                }
                (NODE_NET_MASK_INPUT, "set_value") => {
                    state.focused_input = NODE_NET_MASK_INPUT;
                    state.net_mask_input = String::from(arg);
                }
                (NODE_NET_MASK_INPUT, "submit") => state.focused_input = NODE_NET_GW_INPUT,
                (NODE_NET_GW_INPUT, "focus" | "click") => state.focused_input = NODE_NET_GW_INPUT,
                (NODE_NET_GW_INPUT, "set_value") => {
                    state.focused_input = NODE_NET_GW_INPUT;
                    state.net_gw_input = String::from(arg);
                }
                (NODE_NET_GW_INPUT, "submit") => state.focused_input = NODE_NET_DNS_INPUT,
                (NODE_NET_DNS_INPUT, "focus" | "click") => state.focused_input = NODE_NET_DNS_INPUT,
                (NODE_NET_DNS_INPUT, "set_value") => {
                    state.focused_input = NODE_NET_DNS_INPUT;
                    state.net_dns_input = String::from(arg);
                }
                (NODE_NET_DNS_INPUT, "submit") | (NODE_BTN_NET_APPLY_STATIC, "click") => {
                    apply_static_net(bus, &mut state);
                }
                (NODE_BTN_NET_DHCP, "click") => {
                    renew_dhcp_net(bus, &mut state);
                }
                (NODE_BTN_NET_SYNC_NTP, "click") => {
                    sync_ntp_clock(bus, &mut state);
                }
                (NODE_BTN_SWITCH_USER, "click") | (NODE_BTN_LOGOUT, "click") => {
                    if logout_session(bus, &mut state) {
                        let _ = bus.call(&rbus_req(
                            "ui",
                            "close",
                            "service:ui",
                            vec![(String::from("window_id"), Value::U64(window_id))],
                        ));
                        should_close = true;
                        break;
                    }
                }
                (NODE_NEW_USER_INPUT, "focus" | "click") => {
                    state.focused_input = NODE_NEW_USER_INPUT;
                }
                (NODE_NEW_USER_INPUT, "set_value") => {
                    state.focused_input = NODE_NEW_USER_INPUT;
                    state.new_user_name = String::from(arg);
                }
                (NODE_NEW_USER_INPUT, "submit") => {
                    state.focused_input = NODE_NEW_USER_PASS_INPUT;
                }
                (NODE_NEW_USER_PASS_INPUT, "focus" | "click") => {
                    state.focused_input = NODE_NEW_USER_PASS_INPUT;
                }
                (NODE_NEW_USER_PASS_INPUT, "set_value") => {
                    state.focused_input = NODE_NEW_USER_PASS_INPUT;
                    state.new_user_pass = String::from(arg);
                }
                (NODE_BTN_ROLE_TOGGLE, "click") => {
                    state.new_user_role = if state.new_user_role == "admin" {
                        String::from("standard")
                    } else {
                        String::from("admin")
                    };
                    state.status_line = format!("New user role set to {}", state.new_user_role);
                }
                (NODE_NEW_USER_PASS_INPUT, "submit") | (NODE_BTN_CREATE_USER, "click") => {
                    create_user(bus, &mut state);
                }
                (NODE_BTN_DELETE_USER, "click") => {
                    delete_selected_user(bus, &mut state);
                }
                (NODE_BTN_REFRESH_USERS, "click") => {
                    refresh_state(bus, &mut state);
                    state.status_line = String::from("Refreshed users and device state");
                }
                (NODE_BTN_EJECT_USB, "click") => {
                    eject_usb(bus, &mut state);
                }
                (id, "click")
                    if (NODE_USER_ROW_BASE..NODE_USER_ROW_BASE + MAX_VISIBLE_USERS as u64)
                        .contains(&id) =>
                {
                    let idx = (id - NODE_USER_ROW_BASE) as usize;
                    if let Some(acct) = state.users.get(idx) {
                        state.selected_user = acct.username.clone();
                        state.status_line = format!("Selected {} ({})", acct.username, acct.role);
                    }
                }
                _ => {}
            }
        }

        if should_close {
            break;
        }
        if handled_any {
            push_scene(bus, window_id, &state, w, h)?;
            continue;
        }

        idle_polls += 1;
        if cfg.max_idle_polls > 0 && idle_polls >= cfg.max_idle_polls {
            let _ = bus.call(&rbus_req(
                "ui",
                "close",
                "service:ui",
                vec![(String::from("window_id"), Value::U64(window_id))],
            ));
            break;
        }
        bus.sleep_briefly();
    }

    Ok(())
}

fn set_keymap(bus: &mut impl SettingsBus, state: &mut SettingsState, layout: &str) {
    match bus.call(&rbus_req(
        "ui",
        "keymap",
        "service:ui",
        vec![(String::from("layout"), Value::Str(String::from(layout)))],
    )) {
        Ok(resp) if resp.status.is_ok() => {
            state.keymap = String::from(layout);
            state.status_line = format!("Keymap set to {}", layout.to_ascii_uppercase());
        }
        _ => {
            state.status_line = String::from("Failed to switch keymap");
        }
    }
}

fn set_theme(bus: &mut impl SettingsBus, state: &mut SettingsState, mode: &str) {
    match bus.call(&rbus_req(
        "ui",
        "theme",
        "service:ui",
        vec![(String::from("mode"), Value::Str(String::from(mode)))],
    )) {
        Ok(resp) if resp.status.is_ok() => {
            state.theme = String::from(mode);
            state.status_line = format!("Theme switched to {} & saved", mode.to_ascii_uppercase());
        }
        _ => {
            state.status_line = String::from("Failed to switch theme");
        }
    }
}

fn set_timezone(bus: &mut impl SettingsBus, state: &mut SettingsState, tz: &str, offset_min: &str) {
    match bus.call(&rbus_req(
        "sys",
        "set_timezone",
        "service:sys",
        vec![
            (String::from("timezone"), Value::Str(String::from(tz))),
            (
                String::from("tz_offset_min"),
                Value::Str(String::from(offset_min)),
            ),
        ],
    )) {
        Ok(resp) if resp.status.is_ok() => {
            state.timezone = String::from(tz);
            state.status_line = format!("Timezone set to {tz}");
        }
        _ => {
            state.status_line = String::from("Failed to update timezone");
        }
    }
}

fn set_volume(bus: &mut impl SettingsBus, state: &mut SettingsState, level: u64) {
    match bus.call(&rbus_req(
        "audio",
        "volume",
        "service:audio",
        vec![(String::from("level"), Value::U64(level))],
    )) {
        Ok(resp) if resp.status.is_ok() => {
            state.audio_available = true;
            state.volume = resp
                .payload
                .get("volume")
                .and_then(Value::as_u64)
                .unwrap_or(level);
            state.status_line = format!("Volume set to {}%", state.volume);
        }
        _ => {
            state.status_line = String::from("Audio unavailable");
        }
    }
}

fn play_test_tone(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    match bus.call(&rbus_req(
        "audio",
        "tone",
        "service:audio",
        vec![
            (String::from("freq_hz"), Value::U64(440)),
            (String::from("duration_ms"), Value::U64(80)),
        ],
    )) {
        Ok(resp) if resp.status.is_ok() => {
            state.audio_available = true;
            state.tones = resp
                .payload
                .get("tones")
                .and_then(Value::as_u64)
                .unwrap_or(state.tones + 1);
            state.status_line = format!("Played 440Hz tone (total={})", state.tones);
        }
        _ => {
            state.status_line = String::from("Audio tone failed");
        }
    }
}

fn unlock_vault(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    if state.passphrase.is_empty() {
        state.status_line = String::from("Enter a passphrase first");
        return;
    }
    match bus.call(&rbus_req(
        "vfs",
        "vault_unlock",
        "/vault",
        vec![(
            String::from("passphrase"),
            Value::Str(state.passphrase.clone()),
        )],
    )) {
        Ok(resp) if resp.status.is_ok() => {
            state.vault_unlocked = true;
            state.passphrase.clear();
            state.status_line = String::from("Vault unlocked at /vault");
        }
        Ok(resp) => {
            let err = resp.status.err().map_or("failed", |e| e.as_str());
            state.status_line = format!("Vault unlock rejected: {err}");
        }
        Err(_) => {
            state.status_line = String::from("Vault unlock IPC error");
        }
    }
}

fn lock_vault(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    match bus.call(&rbus_req("vfs", "vault_lock", "/vault", Vec::new())) {
        Ok(resp) if resp.status.is_ok() => {
            state.vault_unlocked = false;
            state.status_line = String::from("Vault locked and persisted");
        }
        _ => {
            state.status_line = String::from("Vault lock failed");
        }
    }
}

fn update_password(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    if state.new_pass.is_empty() {
        state.status_line = String::from("Enter a new password first");
        return;
    }
    let mut args = vec![
        (String::from("username"), Value::Str(state.username.clone())),
        (
            String::from("new_password"),
            Value::Str(state.new_pass.clone()),
        ),
    ];
    if !state.old_pass.is_empty() {
        args.push((
            String::from("old_password"),
            Value::Str(state.old_pass.clone()),
        ));
    }
    let resp = bus.call(&rbus_req(
        "session",
        "set_password",
        "service:session",
        args,
    ));
    state.old_pass.clear();
    state.new_pass.clear();
    match resp {
        Ok(r) if r.status.is_ok() => {
            state.status_line =
                format!("Password updated for {} (/etc/shadow.cfg)", state.username);
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
            state.status_line = format!("Password update rejected: {detail}");
        }
        Err(_) => {
            state.status_line = String::from("Password update IPC error");
        }
    }
}

fn create_user(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    let uname = state.new_user_name.trim();
    if uname.is_empty() || state.new_user_pass.is_empty() {
        state.status_line = String::from("Enter username and password first");
        return;
    }
    let username = String::from(uname);
    let role = state.new_user_role.clone();
    let resp = bus.call(&rbus_req(
        "session",
        "create_user",
        "service:session",
        vec![
            (String::from("username"), Value::Str(username.clone())),
            (
                String::from("password"),
                Value::Str(state.new_user_pass.clone()),
            ),
            (String::from("role"), Value::Str(role.clone())),
        ],
    ));
    state.new_user_pass.clear();
    match resp {
        Ok(r) if r.status.is_ok() => {
            state.new_user_name.clear();
            state.selected_user = username.clone();
            refresh_users(bus, state);
            state.status_line = format!("Created user {username} ({role})");
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
            state.status_line = format!("Create user rejected: {detail}");
        }
        Err(_) => {
            state.status_line = String::from("Create user IPC error");
        }
    }
}

fn delete_selected_user(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    if state.selected_user.is_empty() {
        state.status_line = String::from("Select an account to delete first");
        return;
    }
    let target = state.selected_user.clone();
    match bus.call(&rbus_req(
        "session",
        "delete_user",
        "service:session",
        vec![(String::from("username"), Value::Str(target.clone()))],
    )) {
        Ok(r) if r.status.is_ok() => {
            refresh_users(bus, state);
            state.status_line = format!("Deleted user {target}");
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
            state.status_line = format!("Delete user rejected: {detail}");
        }
        Err(_) => {
            state.status_line = String::from("Delete user IPC error");
        }
    }
}

fn logout_session(bus: &mut impl SettingsBus, state: &mut SettingsState) -> bool {
    match bus.call(&rbus_req(
        "session",
        "logout",
        "service:session",
        Vec::new(),
    )) {
        Ok(r) if r.status.is_ok() => {
            state.status_line = String::from("Logging out to Switch User...");
            true
        }
        _ => {
            state.status_line = String::from("Logout failed");
            false
        }
    }
}

fn eject_usb(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    match bus.call(&rbus_req("sys", "eject_usb", "service:sys", Vec::new())) {
        Ok(r) if r.status.is_ok() => {
            state.usb_mounted = false;
            state.status_line = String::from("Requested safe unmount of /mnt/usb");
        }
        _ => {
            state.status_line = String::from("USB eject request failed");
        }
    }
}

fn is_ipv4_literal(s: &str) -> bool {
    let mut parts = s.split('.');
    for _ in 0..4 {
        let Some(p) = parts.next() else {
            return false;
        };
        if p.parse::<u8>().is_err() {
            return false;
        }
    }
    parts.next().is_none()
}

fn set_net_profile(bus: &mut impl SettingsBus, state: &mut SettingsState, profile: &str) {
    match bus.call(&rbus_req(
        "net",
        "set_profile",
        "service:net",
        vec![(String::from("profile"), Value::Str(String::from(profile)))],
    )) {
        Ok(r) if r.status.is_ok() => {
            refresh_network(bus, state);
            state.status_line = format!("Firewall profile set to {profile}");
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
            state.status_line = format!("Profile change rejected: {detail}");
        }
        Err(_) => {
            state.status_line = String::from("Network profile IPC error");
        }
    }
}

fn add_net_rule(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    let target = state.net_host_input.trim();
    if target.is_empty() {
        state.status_line = String::from("Enter a host, IP, or * first");
        return;
    }
    let port_raw = state.net_port_input.trim();
    let port: u16 = if port_raw.is_empty() {
        match state.net_proto.as_str() {
            "udp" => 53,
            "tcp" => 80,
            _ => 443,
        }
    } else if let Ok(p) = port_raw.parse::<u16>()
        && p > 0
    {
        p
    } else {
        state.status_line = String::from("Enter a valid port (1-65535)");
        return;
    };
    let mut args = vec![
        (
            String::from("protocol"),
            Value::Str(state.net_proto.clone()),
        ),
        (String::from("port"), Value::U64(u64::from(port))),
    ];
    if is_ipv4_literal(target) {
        args.push((String::from("ip"), Value::Str(String::from(target))));
    } else {
        args.push((String::from("host"), Value::Str(String::from(target))));
    }
    let target_owned = String::from(target);
    let proto_owned = state.net_proto.clone();
    match bus.call(&rbus_req("net", "allow_egress", "service:net", args)) {
        Ok(r) if r.status.is_ok() => {
            state.net_host_input.clear();
            refresh_network(bus, state);
            state.status_line = format!("Allowed {proto_owned} {target_owned}:{port}");
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
            state.status_line = format!("Add rule rejected: {detail}");
        }
        Err(_) => {
            state.status_line = String::from("Add rule IPC error");
        }
    }
}

fn clear_net_rules(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    match bus.call(&rbus_req("net", "clear_egress", "service:net", Vec::new())) {
        Ok(r) if r.status.is_ok() => {
            refresh_network(bus, state);
            state.status_line = String::from("Cleared all egress rules (default-deny)");
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
            state.status_line = format!("Clear rules rejected: {detail}");
        }
        Err(_) => {
            state.status_line = String::from("Clear rules IPC error");
        }
    }
}

fn apply_static_net(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    let ip = state.net_ip_input.trim();
    let mask = state.net_mask_input.trim();
    let gw = state.net_gw_input.trim();
    let dns = state.net_dns_input.trim();
    if !is_ipv4_literal(ip)
        || !is_ipv4_literal(mask)
        || !is_ipv4_literal(gw)
        || !is_ipv4_literal(dns)
    {
        state.status_line = String::from("Enter valid IPv4 addresses for IP, Mask, GW, DNS");
        return;
    }
    let ip_s = String::from(ip);
    let dns_s = String::from(dns);
    match bus.call(&rbus_req(
        "net",
        "set_static",
        "service:net",
        vec![
            (String::from("ip"), Value::Str(ip_s.clone())),
            (String::from("netmask"), Value::Str(String::from(mask))),
            (String::from("gateway"), Value::Str(String::from(gw))),
            (String::from("dns"), Value::Str(dns_s.clone())),
        ],
    )) {
        Ok(r) if r.status.is_ok() => {
            refresh_network(bus, state);
            state.status_line = format!("Applied static IP {ip_s} (DNS {dns_s}) & saved");
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
            state.status_line = format!("Static IP rejected: {detail}");
        }
        Err(_) => {
            state.status_line = String::from("Static IP IPC error");
        }
    }
}

fn renew_dhcp_net(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    match bus.call(&rbus_req("net", "dhcp", "service:net", Vec::new())) {
        Ok(r) if r.status.is_ok() => {
            state.net_ip_input.clear();
            state.net_mask_input.clear();
            state.net_gw_input.clear();
            state.net_dns_input.clear();
            refresh_network(bus, state);
            state.status_line = format!("DHCP active: IP {}", state.net_ip);
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
            state.status_line = format!("DHCP renew rejected: {detail}");
        }
        Err(_) => {
            state.status_line = String::from("DHCP renew IPC error");
        }
    }
}

fn sync_ntp_clock(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    match bus.call(&rbus_req("net", "ntp", "service:net", Vec::new())) {
        Ok(r) if r.status.is_ok() => {
            let secs = r
                .payload
                .get("unix_secs")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            refresh_network(bus, state);
            state.status_line = format!("SNTP synced (epoch={secs})");
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| r.status.err().map_or("failed", |e| e.as_str()));
            state.status_line = format!("SNTP sync failed: {detail}");
        }
        Err(_) => {
            state.status_line = String::from("SNTP sync IPC error");
        }
    }
}

fn push_scene(
    bus: &mut impl SettingsBus,
    window_id: u64,
    state: &SettingsState,
    w: u64,
    h: u64,
) -> Result<(), &'static str> {
    let (nodes, cmds) = build_scene(state, w, h);
    let resp = bus
        .call(&rbus_req(
            "ui",
            "set_scene",
            "service:ui",
            vec![
                (String::from("window_id"), Value::U64(window_id)),
                (String::from("nodes"), Value::List(nodes)),
                (String::from("cmds"), Value::List(cmds)),
            ],
        ))
        .map_err(|_| "scene_failed")?;
    if resp.status.is_err() {
        return Err("scene_denied");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn node(
    id: u64,
    role: &str,
    name: &str,
    text: &str,
    value: &str,
    focused: bool,
    bounds: (u64, u64, u64, u64),
    actions: &[&str],
    children: &[u64],
) -> Value {
    Value::Map(vec![
        (String::from("id"), Value::U64(id)),
        (String::from("role"), Value::Str(String::from(role))),
        (String::from("name"), Value::Str(String::from(name))),
        (String::from("text"), Value::Str(String::from(text))),
        (String::from("value"), Value::Str(String::from(value))),
        (String::from("href"), Value::Str(String::new())),
        (String::from("focused"), Value::Bool(focused)),
        (String::from("x"), Value::U64(bounds.0)),
        (String::from("y"), Value::U64(bounds.1)),
        (String::from("w"), Value::U64(bounds.2)),
        (String::from("h"), Value::U64(bounds.3)),
        (
            String::from("actions"),
            Value::List(
                actions
                    .iter()
                    .map(|&a| Value::Str(String::from(a)))
                    .collect(),
            ),
        ),
        (
            String::from("children"),
            Value::List(children.iter().map(|&c| Value::U64(c)).collect()),
        ),
    ])
}

fn cmd_rect(kind: &str, x: u64, y: u64, w: u64, h: u64, color: u64) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from(kind))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("w"), Value::U64(w)),
        (String::from("h"), Value::U64(h)),
        (String::from("color"), Value::U64(color)),
    ])
}

fn cmd_text(x: u64, y: u64, color: u64, text: &str) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from("text"))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("color"), Value::U64(color)),
        (String::from("text"), Value::Str(String::from(text))),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockSettingsBus {
        keymap: String,
        theme: String,
        timezone: String,
        volume: u64,
        tones: u64,
        vault_unlocked: bool,
        passwd_updated: bool,
        users: Vec<(String, String)>,
        net_profile: String,
        net_rules: Vec<String>,
        ejected_usb: bool,
        logged_out: bool,
        events: Vec<(u64, &'static str, &'static str)>,
        closed: bool,
    }

    impl SettingsBus for MockSettingsBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            let payload = match (req.service.as_str(), req.action.as_str()) {
                ("ui", "open") => Value::Map(vec![(String::from("window_id"), Value::U64(5))]),
                ("ui", "keymap") => {
                    if let Some(l) = req.arg("layout").and_then(Value::as_str) {
                        self.keymap = String::from(l);
                    }
                    Value::Map(vec![(
                        String::from("keymap"),
                        Value::Str(self.keymap.clone()),
                    )])
                }
                ("ui", "theme") => {
                    if let Some(m) = req.arg("mode").and_then(Value::as_str) {
                        self.theme = String::from(m);
                    }
                    Value::Map(vec![(
                        String::from("theme"),
                        Value::Str(self.theme.clone()),
                    )])
                }
                ("session", "status") => Value::Map(vec![
                    (String::from("theme"), Value::Str(self.theme.clone())),
                    (String::from("timezone"), Value::Str(self.timezone.clone())),
                    (String::from("user"), Value::Str(String::from("joe"))),
                    (String::from("role"), Value::Str(String::from("admin"))),
                    (String::from("is_admin"), Value::Bool(true)),
                    (String::from("home"), Value::Str(String::from("/home/joe"))),
                    (String::from("usb_mounted"), Value::Bool(!self.ejected_usb)),
                ]),
                ("session", "users") => Value::Map(vec![
                    (String::from("count"), Value::U64(self.users.len() as u64)),
                    (String::from("active_user"), Value::Str(String::from("joe"))),
                    (
                        String::from("users"),
                        Value::List(
                            self.users
                                .iter()
                                .map(|(u, r)| {
                                    Value::Map(vec![
                                        (String::from("username"), Value::Str(u.clone())),
                                        (String::from("role"), Value::Str(r.clone())),
                                        (String::from("home"), Value::Str(format!("/home/{u}"))),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ]),
                ("session", "create_user") => {
                    let u = req
                        .arg("username")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .into();
                    let r = req
                        .arg("role")
                        .and_then(Value::as_str)
                        .unwrap_or("standard")
                        .into();
                    self.users.push((u, r));
                    Value::Map(vec![(String::from("created"), Value::Bool(true))])
                }
                ("session", "delete_user") => {
                    if let Some(u) = req.arg("username").and_then(Value::as_str) {
                        self.users.retain(|(name, _)| name != u);
                    }
                    Value::Map(vec![(String::from("deleted"), Value::Bool(true))])
                }
                ("session", "logout") => {
                    self.logged_out = true;
                    Value::Map(vec![(String::from("locked"), Value::Bool(true))])
                }
                ("session", "set_password") => {
                    self.passwd_updated = true;
                    Value::Map(vec![(String::from("updated"), Value::Bool(true))])
                }
                ("sys", "eject_usb") => {
                    self.ejected_usb = true;
                    Value::Map(vec![(String::from("accepted"), Value::Bool(true))])
                }
                ("sys", "set_timezone") => {
                    if let Some(tz) = req.arg("timezone").and_then(Value::as_str) {
                        self.timezone = String::from(tz);
                    }
                    Value::Map(vec![(
                        String::from("timezone"),
                        Value::Str(self.timezone.clone()),
                    )])
                }
                ("audio", "info") => Value::Map(vec![
                    (String::from("volume"), Value::U64(self.volume)),
                    (String::from("tones"), Value::U64(self.tones)),
                ]),
                ("audio", "volume") => {
                    if let Some(v) = req.arg("level").and_then(Value::as_u64) {
                        self.volume = v;
                    }
                    Value::Map(vec![(String::from("volume"), Value::U64(self.volume))])
                }
                ("audio", "tone") => {
                    self.tones += 1;
                    Value::Map(vec![(String::from("tones"), Value::U64(self.tones))])
                }
                ("vfs", "vault_status") => Value::Map(vec![(
                    String::from("unlocked"),
                    Value::Bool(self.vault_unlocked),
                )]),
                ("vfs", "vault_unlock") => {
                    self.vault_unlocked = true;
                    Value::Map(vec![(String::from("unlocked"), Value::Bool(true))])
                }
                ("vfs", "vault_lock") => {
                    self.vault_unlocked = false;
                    Value::Map(vec![(String::from("unlocked"), Value::Bool(false))])
                }
                ("net", "info") => Value::Map(vec![
                    (String::from("ip"), Value::Str(String::from("10.0.2.15"))),
                    (
                        String::from("netmask"),
                        Value::Str(String::from("255.255.255.0")),
                    ),
                    (
                        String::from("gateway"),
                        Value::Str(String::from("10.0.2.2")),
                    ),
                    (String::from("dns"), Value::Str(String::from("10.0.2.3"))),
                    (
                        String::from("mac"),
                        Value::Str(String::from("52:54:00:aa:bb:28")),
                    ),
                    (String::from("dhcp"), Value::Bool(true)),
                    (String::from("ntp_synced"), Value::Bool(false)),
                    (
                        String::from("profile"),
                        Value::Str(self.net_profile.clone()),
                    ),
                    (String::from("anchors"), Value::U64(1)),
                ]),
                ("net", "set_static") => Value::Map(vec![
                    (String::from("mode"), Value::Str(String::from("static"))),
                    (String::from("dhcp"), Value::Bool(false)),
                ]),
                ("net", "dhcp") => Value::Map(vec![
                    (String::from("mode"), Value::Str(String::from("dhcp"))),
                    (String::from("dhcp"), Value::Bool(true)),
                ]),
                ("net", "ntp") => Value::Map(vec![
                    (String::from("unix_secs"), Value::U64(1_780_272_000)),
                    (String::from("synced"), Value::Bool(true)),
                ]),
                ("net", "list_egress") => Value::Map(vec![
                    (
                        String::from("profile"),
                        Value::Str(self.net_profile.clone()),
                    ),
                    (
                        String::from("rules"),
                        Value::List(
                            self.net_rules
                                .iter()
                                .map(|r| Value::Str(r.clone()))
                                .collect(),
                        ),
                    ),
                    (String::from("dns_cache_entries"), Value::U64(1)),
                    (String::from("dns_cache_hits"), Value::U64(2)),
                ]),
                ("net", "set_profile") => {
                    let p = req
                        .arg("profile")
                        .and_then(Value::as_str)
                        .unwrap_or("offline");
                    self.net_profile = String::from(p);
                    self.net_rules.clear();
                    if p == "strict" || p == "public_web" {
                        self.net_rules.push(String::from("udp 10.0.2.3:53"));
                    }
                    if p == "public_web" {
                        self.net_rules.push(String::from("https *:443"));
                    }
                    Value::Map(vec![(
                        String::from("profile"),
                        Value::Str(self.net_profile.clone()),
                    )])
                }
                ("net", "allow_egress") => {
                    let proto = req
                        .arg("protocol")
                        .and_then(Value::as_str)
                        .unwrap_or("https");
                    let port = req.arg("port").and_then(Value::as_u64).unwrap_or(443);
                    let target = req
                        .arg("host")
                        .or_else(|| req.arg("ip"))
                        .and_then(Value::as_str)
                        .unwrap_or("*");
                    self.net_rules.push(format!("{proto} {target}:{port}"));
                    Value::Map(vec![(String::from("allowed"), Value::Bool(true))])
                }
                ("net", "clear_egress") => {
                    self.net_rules.clear();
                    self.net_profile = String::from("offline");
                    Value::Map(vec![(String::from("cleared"), Value::Bool(true))])
                }
                ("ui", "poll_event") => {
                    if let Some((node_id, action, arg)) = self.events.first().copied() {
                        self.events.remove(0);
                        Value::Map(vec![
                            (String::from("has_event"), Value::Bool(true)),
                            (String::from("node_id"), Value::U64(node_id)),
                            (String::from("action"), Value::Str(String::from(action))),
                            (String::from("arg"), Value::Str(String::from(arg))),
                        ])
                    } else {
                        Value::Map(vec![(String::from("has_event"), Value::Bool(false))])
                    }
                }
                ("ui", "close") => {
                    self.closed = true;
                    Value::Null
                }
                _ => Value::Null,
            };
            Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload,
                audit_seq: 1,
            })
        }

        fn sleep_briefly(&mut self) {}
    }

    #[test]
    fn settings_switches_keymap_theme_timezone_audio_vault_and_password() {
        let mut bus = MockSettingsBus {
            keymap: String::from("us"),
            theme: String::from("dark"),
            timezone: String::from("UTC"),
            volume: 80,
            tones: 0,
            vault_unlocked: false,
            passwd_updated: false,
            users: vec![(String::from("joe"), String::from("admin"))],
            net_profile: String::from("offline"),
            net_rules: Vec::new(),
            ejected_usb: false,
            logged_out: false,
            events: vec![
                (NODE_BTN_ES, "click", ""),
                (NODE_BTN_THEME_LIGHT, "click", ""),
                (NODE_BTN_TZ_TOKYO, "click", ""),
                (NODE_BTN_VOL_UP, "click", ""),
                (NODE_BTN_TONE, "click", ""),
                (NODE_VAULT_INPUT, "set_value", "secret-pass"),
                (NODE_BTN_VAULT_UNLOCK, "click", ""),
                (NODE_OLD_PASS_INPUT, "set_value", "old123"),
                (NODE_NEW_PASS_INPUT, "set_value", "new456"),
                (NODE_BTN_PASSWD, "click", ""),
                (NODE_BTN_CLOSE, "click", ""),
            ],
            closed: false,
        };
        execute(&mut bus, &SettingsConfig::default()).unwrap();
        assert_eq!(bus.keymap, "es");
        assert_eq!(bus.theme, "light");
        assert_eq!(bus.timezone, "Asia/Tokyo");
        assert_eq!(bus.volume, 90);
        assert_eq!(bus.tones, 1);
        assert!(bus.vault_unlocked);
        assert!(bus.passwd_updated);
        assert!(bus.closed);
    }

    #[test]
    fn settings_users_tab_creates_deletes_ejects_usb_and_switches_user() {
        let mut bus = MockSettingsBus {
            keymap: String::from("us"),
            theme: String::from("dark"),
            timezone: String::from("UTC"),
            volume: 80,
            tones: 0,
            vault_unlocked: true,
            passwd_updated: false,
            users: vec![(String::from("joe"), String::from("admin"))],
            net_profile: String::from("offline"),
            net_rules: Vec::new(),
            ejected_usb: false,
            logged_out: false,
            events: vec![
                (NODE_TAB_USERS, "click", ""),
                (NODE_NEW_USER_INPUT, "set_value", "alice"),
                (NODE_NEW_USER_PASS_INPUT, "set_value", "AlicePass#26"),
                (NODE_BTN_CREATE_USER, "click", ""),
                (NODE_BTN_EJECT_USB, "click", ""),
                (NODE_BTN_DELETE_USER, "click", ""),
                (NODE_BTN_LOGOUT, "click", ""),
            ],
            closed: false,
        };
        execute(&mut bus, &SettingsConfig::default()).unwrap();
        assert_eq!(bus.users.len(), 1);
        assert_eq!(bus.users[0].0, "joe");
        assert!(bus.ejected_usb);
        assert!(bus.logged_out);
        assert!(bus.closed);
    }

    #[test]
    fn settings_network_tab_switches_profiles_and_manages_egress_rules() {
        let mut bus = MockSettingsBus {
            keymap: String::from("us"),
            theme: String::from("dark"),
            timezone: String::from("UTC"),
            volume: 80,
            tones: 0,
            vault_unlocked: true,
            passwd_updated: false,
            users: vec![(String::from("joe"), String::from("admin"))],
            net_profile: String::from("offline"),
            net_rules: Vec::new(),
            ejected_usb: false,
            logged_out: false,
            events: vec![
                (NODE_TAB_NETWORK, "click", ""),
                (NODE_BTN_NET_STRICT, "click", ""),
                (NODE_NET_HOST_INPUT, "set_value", "api.rustic.test"),
                (NODE_NET_PORT_INPUT, "set_value", "8443"),
                (NODE_BTN_NET_ADD_RULE, "click", ""),
                (NODE_BTN_NET_PUBLIC, "click", ""),
                (NODE_BTN_NET_CLEAR, "click", ""),
                (NODE_BTN_CLOSE, "click", ""),
            ],
            closed: false,
        };
        execute(&mut bus, &SettingsConfig::default()).unwrap();
        assert_eq!(bus.net_profile, "offline");
        assert!(bus.net_rules.is_empty());
        assert!(bus.closed);
    }
}
