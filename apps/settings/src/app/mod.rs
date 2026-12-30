// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` RusticOS Settings GUI state machine and semantic scene renderer.
//!
//! Controls keyboard layout (`ui.keymap`), live Dark/Light theme (`ui.theme`),
//! persisted timezone (`sys.set_timezone`), VirtIO/HDA audio mixer (`audio.*`),
//! ChaCha20-Poly1305 `/vault` unlock/lock (`vfs.vault_*`), KDF account
//! management (`session.*`), and Network & Egress Firewall policies (`net.*`)
//! over scoped `RBus`.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::{
    rbus::{CallRequest, CallResponse, RBusError, Value},
    ui_kit::{
        AccentKind, ShellThemeSnapshot, WIN_FLAG_CENTERED, open_window_request, parse_shell_config,
        query_shell_config_request,
    },
};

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
pub const NODE_DISPLAY_LABEL: u64 = 66;
pub const NODE_BTN_DISP_1024: u64 = 67;
pub const NODE_BTN_DISP_1280: u64 = 68;
pub const NODE_BTN_DISP_1920: u64 = 69;
pub const NODE_TAB_WIFI: u64 = 70;
pub const NODE_BTN_WIFI_SCAN: u64 = 71;
pub const NODE_BTN_WIFI_DISCONNECT: u64 = 72;
pub const NODE_WIFI_SSID_INPUT: u64 = 73;
pub const NODE_WIFI_PASS_INPUT: u64 = 74;
pub const NODE_BTN_WIFI_CONNECT: u64 = 75;
pub const NODE_BTN_WIFI_RESTART: u64 = 76;
pub const NODE_WIFI_ROW_BASE: u64 = 80;
pub const MAX_VISIBLE_WIFI_APS: usize = 3;
pub const NODE_BTN_BT_SCAN: u64 = 90;
pub const NODE_BTN_BT_PAIR: u64 = 91;
pub const NODE_BTN_BT_DISCONNECT: u64 = 92;
pub const NODE_BT_ROW_BASE: u64 = 96;
pub const MAX_VISIBLE_BT_DEVICES: usize = 3;
pub const NODE_SSH_STATUS: u64 = 100;
pub const NODE_BTN_SSH_TOGGLE: u64 = 101;
pub const NODE_TAB_APPEARANCE: u64 = 110;
pub const NODE_BTN_ACCENT_COPPER: u64 = 111;
pub const NODE_BTN_ACCENT_AZURE: u64 = 112;
pub const NODE_BTN_ACCENT_EMERALD: u64 = 113;
pub const NODE_BTN_ACCENT_AMETHYST: u64 = 114;
pub const NODE_BTN_ACCENT_GRAPHITE: u64 = 115;
pub const NODE_BTN_WP_EMBER: u64 = 116;
pub const NODE_BTN_WP_FJORD: u64 = 117;
pub const NODE_BTN_WP_ALABASTER: u64 = 118;
pub const NODE_BTN_WP_CARBON: u64 = 119;
pub const NODE_BTN_LAYOUT_DOCK: u64 = 120;
pub const NODE_BTN_LAYOUT_TASKBAR: u64 = 121;
pub const NODE_BTN_TOPBAR_ADAPTIVE: u64 = 122;
pub const NODE_BTN_TOPBAR_DOCKED: u64 = 123;
pub const NODE_BTN_TOPBAR_FLOATING: u64 = 124;
pub const NODE_BTN_CTRL_RIGHT: u64 = 125;
pub const NODE_BTN_CTRL_LEFT: u64 = 126;
pub const MAX_VISIBLE_NET_RULES: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsTab {
    Appearance,
    General,
    Users,
    Network,
    Wifi,
    Hardware,
    Compat,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WifiApRow {
    pub ssid: String,
    pub bssid: String,
    pub channel: u64,
    pub rssi_dbm: String,
    pub security: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BtDeviceRow {
    pub addr: String,
    pub name: String,
    pub rssi_dbm: String,
    pub class: String,
    pub paired: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserAccount {
    pub username: String,
    pub role: String,
    pub home: String,
}

mod actions;
mod compat_model;
mod scene;
mod scene_appearance;
mod scene_compat;
mod scene_compat_ios;
mod scene_compat_mac;
mod scene_compat_mobile;
mod scene_hardware;
mod scene_tabs;
mod scene_wifi;
#[cfg(test)]
mod tests;

use actions::{
    add_net_rule, apply_static_net, bt_disconnect, bt_pair, bt_scan, clear_net_rules, create_user,
    delete_selected_user, eject_usb, handle_browser_click, handle_hardware_click, lock_vault,
    logout_session, play_test_tone, refresh_apps_status, renew_dhcp_net, set_display_mode,
    set_keymap, set_net_profile, set_shell_accent, set_shell_controls, set_shell_layout,
    set_shell_topbar, set_shell_wallpaper, set_theme, set_timezone, set_volume, sync_ntp_clock,
    toggle_ssh, unlock_vault, update_password, wifi_connect, wifi_disconnect, wifi_restart,
    wifi_scan,
};
pub use scene::{
    NODE_BTN_BROWSER_AUTO, NODE_BTN_BROWSER_FIREFOX, NODE_BTN_BROWSER_LITE, build_scene,
};
pub use scene_compat::*;
pub use scene_compat_ios::*;
pub use scene_compat_mac::*;
pub use scene_compat_mobile::*;
pub use scene_hardware::*;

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
            w: 800,
            h: 588,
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
                    "win_w" => cfg.w = n.clamp(560, 1920),
                    "win_h" => cfg.h = n.clamp(460, 1200),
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
    pub shell_theme: ShellThemeSnapshot,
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
    pub ssh_enabled: bool,
    pub ssh_running: bool,
    pub ssh_port: u64,
    pub ssh_keys: u64,
    pub ssh_fp: String,
    pub display_width: u64,
    pub display_height: u64,
    pub display_backend: String,
    pub display_virgl: bool,
    pub display_vsync_hz: u64,
    pub wifi_vtx: bool,
    pub wifi_ept: bool,
    pub wifi_vtd: bool,
    pub wifi_vm_running: bool,
    pub wifi_bt: bool,
    pub wifi_guest_exits: u64,
    pub wifi_backend: String,
    pub wifi_pci: String,
    pub wifi_guest_log: String,
    pub wifi_connected: bool,
    pub wifi_ssid: String,
    pub wifi_security: String,
    pub wifi_rssi: String,
    pub wifi_aps: Vec<WifiApRow>,
    pub wifi_ssid_input: String,
    pub wifi_pass_input: String,
    pub wifi_guest_kind: String,
    pub wifi_mmio_exits: u64,
    pub wifi_tx_frames: u64,
    pub wifi_rx_frames: u64,
    pub wifi_vmresume: u64,
    pub wifi_virtio_mac: String,
    pub wifi_dd_agent_ready: bool,
    pub wifi_dd_kernel_ver: String,
    pub wifi_l2_tx: u64,
    pub wifi_l2_rx: u64,
    pub wifi_restart_count: u64,
    pub wifi_net_kind: String,
    pub bt_enabled: bool,
    pub bt_backend: String,
    pub bt_controller_addr: String,
    pub bt_audio_profile: String,
    pub bt_paired_addr: String,
    pub bt_paired_name: String,
    pub bt_devices: Vec<BtDeviceRow>,
    pub bt_selected_addr: String,
    pub hardware: HardwareDomainState,
    pub compat: CompatState,
    pub default_browser: String,
    pub effective_browser: String,
    pub firefox_available: bool,
    pub focused_input: u64,
    pub status_line: String,
}

impl Default for SettingsState {
    fn default() -> Self {
        Self {
            active_tab: SettingsTab::General,
            keymap: String::from("us"),
            theme: String::from("dark"),
            shell_theme: ShellThemeSnapshot::default(),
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
            ssh_enabled: false,
            ssh_running: false,
            ssh_port: 22,
            ssh_keys: 0,
            ssh_fp: String::new(),
            display_width: 1024,
            display_height: 768,
            display_backend: String::from("gop"),
            display_virgl: false,
            display_vsync_hz: 60,
            wifi_vtx: false,
            wifi_ept: false,
            wifi_vtd: false,
            wifi_vm_running: false,
            wifi_bt: false,
            wifi_guest_exits: 0,
            wifi_backend: String::from("standby"),
            wifi_pci: String::from("none"),
            wifi_guest_log: String::new(),
            wifi_connected: false,
            wifi_ssid: String::new(),
            wifi_security: String::from("none"),
            wifi_rssi: String::from("0"),
            wifi_aps: Vec::new(),
            wifi_ssid_input: String::new(),
            wifi_pass_input: String::new(),
            wifi_guest_kind: String::from("none"),
            wifi_mmio_exits: 0,
            wifi_tx_frames: 0,
            wifi_rx_frames: 0,
            wifi_vmresume: 0,
            wifi_virtio_mac: String::from("none"),
            wifi_dd_agent_ready: false,
            wifi_dd_kernel_ver: String::new(),
            wifi_l2_tx: 0,
            wifi_l2_rx: 0,
            wifi_restart_count: 0,
            wifi_net_kind: String::from("none"),
            bt_enabled: false,
            bt_backend: String::from("hci-standby"),
            bt_controller_addr: String::from("00:00:00:00:00:00"),
            bt_audio_profile: String::from("standby"),
            bt_paired_addr: String::new(),
            bt_paired_name: String::new(),
            bt_devices: Vec::new(),
            bt_selected_addr: String::new(),
            hardware: HardwareDomainState::default(),
            compat: CompatState::default(),
            default_browser: String::from("auto"),
            effective_browser: String::from("browser-tab"),
            firefox_available: false,
            focused_input: NODE_VAULT_INPUT,
            status_line: String::from("Ready"),
        }
    }
}

pub(super) fn rbus_req(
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
    if let Ok(resp) = bus.call(&rbus_req("ui", "info", "service:ui", Vec::new()))
        && resp.status.is_ok()
    {
        if let Some(w) = resp.payload.get("width").and_then(Value::as_u64) {
            state.display_width = w;
        }
        if let Some(h) = resp.payload.get("height").and_then(Value::as_u64) {
            state.display_height = h;
        }
        if let Some(b) = resp.payload.get("backend").and_then(Value::as_str) {
            state.display_backend = String::from(b);
        }
        if let Some(v) = resp.payload.get("virgl").and_then(Value::as_bool) {
            state.display_virgl = v;
        }
        if let Some(hz) = resp.payload.get("vsync_hz").and_then(Value::as_u64) {
            state.display_vsync_hz = hz;
        }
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
    refresh_shell_config(bus, state);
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
    refresh_wifi(bus, state);
    refresh_hardware(bus, state);
    refresh_compat(bus, state);
}

pub fn refresh_wifi(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    refresh_wifi_with_scan(bus, state, true);
}

pub(super) fn refresh_wifi_with_scan(
    bus: &mut impl SettingsBus,
    state: &mut SettingsState,
    cached_scan: bool,
) {
    if let Ok(resp) = bus.call(&rbus_req("net", "wifi_status", "service:net", Vec::new()))
        && resp.status.is_ok()
    {
        state.wifi_vtx = resp
            .payload
            .get("vtx_supported")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        state.wifi_ept = resp
            .payload
            .get("ept_supported")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        state.wifi_vtd = resp
            .payload
            .get("vtd_enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        state.wifi_vm_running = resp
            .payload
            .get("vm_running")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        state.wifi_bt = resp
            .payload
            .get("bt_enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        state.wifi_guest_exits = resp
            .payload
            .get("guest_exits")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if let Some(s) = resp.payload.get("backend").and_then(Value::as_str) {
            state.wifi_backend = String::from(s);
        }
        if let Some(s) = resp.payload.get("pci_device").and_then(Value::as_str) {
            state.wifi_pci = String::from(s);
        }
        if let Some(s) = resp.payload.get("guest_log").and_then(Value::as_str) {
            state.wifi_guest_log = String::from(s);
        }
        state.wifi_connected = resp
            .payload
            .get("connected")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        state.wifi_ssid = resp
            .payload
            .get("ssid")
            .and_then(Value::as_str)
            .map(String::from)
            .unwrap_or_default();
        state.wifi_security = resp
            .payload
            .get("security")
            .and_then(Value::as_str)
            .map(String::from)
            .unwrap_or_else(|| String::from("none"));
        state.wifi_rssi = resp
            .payload
            .get("rssi_dbm")
            .and_then(Value::as_str)
            .map(String::from)
            .unwrap_or_else(|| String::from("0"));
        state.wifi_guest_kind = resp
            .payload
            .get("guest_kind")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| String::from("none"));
        state.wifi_mmio_exits = resp
            .payload
            .get("virtio_mmio_exits")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        state.wifi_tx_frames = resp
            .payload
            .get("tx_frames")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        state.wifi_rx_frames = resp
            .payload
            .get("rx_frames")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        state.wifi_vmresume = resp
            .payload
            .get("vmresume_count")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        state.wifi_virtio_mac = resp
            .payload
            .get("virtio_mac")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| String::from("none"));
        state.wifi_dd_agent_ready = resp
            .payload
            .get("dd_agent_ready")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        state.wifi_dd_kernel_ver = resp
            .payload
            .get("dd_kernel_ver")
            .and_then(Value::as_str)
            .map(String::from)
            .unwrap_or_default();
        state.wifi_l2_tx = resp
            .payload
            .get("l2_bridged_tx")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        state.wifi_l2_rx = resp
            .payload
            .get("l2_bridged_rx")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        state.wifi_restart_count = resp
            .payload
            .get("restart_count")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        state.wifi_net_kind = resp
            .payload
            .get("net_kind")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| String::from("none"));
    }
    let scan_args = if cached_scan {
        vec![(String::from("cached"), Value::Bool(true))]
    } else {
        Vec::new()
    };
    if let Ok(resp) = bus.call(&rbus_req("net", "wifi_scan", "service:net", scan_args))
        && resp.status.is_ok()
    {
        let mut aps = Vec::new();
        if let Some(Value::List(items)) = resp.payload.get("networks") {
            for item in items {
                if let Some(ssid) = item.get("ssid").and_then(Value::as_str) {
                    aps.push(WifiApRow {
                        ssid: String::from(ssid),
                        bssid: item
                            .get("bssid")
                            .and_then(Value::as_str)
                            .map(String::from)
                            .unwrap_or_default(),
                        channel: item.get("channel").and_then(Value::as_u64).unwrap_or(1),
                        rssi_dbm: item
                            .get("rssi_dbm")
                            .and_then(Value::as_str)
                            .map(String::from)
                            .unwrap_or_else(|| String::from("-60")),
                        security: item
                            .get("security")
                            .and_then(Value::as_str)
                            .map(String::from)
                            .unwrap_or_else(|| String::from("WPA3-SAE")),
                    });
                }
            }
        }
        state.wifi_aps = aps;
    }
    refresh_bt(bus, state);
}

pub(super) fn apply_bt_status_payload(state: &mut SettingsState, payload: &Value) {
    state.bt_enabled = payload
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if let Some(s) = payload
        .get("backend")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        state.bt_backend = String::from(s);
    }
    if let Some(s) = payload
        .get("controller_addr")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        state.bt_controller_addr = String::from(s);
    }
    if let Some(s) = payload
        .get("audio_profile")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        state.bt_audio_profile = String::from(s);
    }
    state.bt_paired_addr = payload
        .get("paired_addr")
        .and_then(Value::as_str)
        .map(String::from)
        .unwrap_or_default();
    state.bt_paired_name = payload
        .get("paired_name")
        .and_then(Value::as_str)
        .map(String::from)
        .unwrap_or_default();
}

pub(super) fn apply_bt_scan_payload(state: &mut SettingsState, payload: &Value) {
    if let Some(en) = payload.get("enabled").and_then(Value::as_bool) {
        state.bt_enabled = en;
    }
    if let Some(s) = payload
        .get("backend")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        state.bt_backend = String::from(s);
    }
    let mut devices = Vec::new();
    if let Some(Value::List(items)) = payload.get("devices") {
        for item in items {
            if let Some(addr) = item.get("addr").and_then(Value::as_str) {
                devices.push(BtDeviceRow {
                    addr: String::from(addr),
                    name: item
                        .get("name")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                        .unwrap_or_else(|| String::from("BT-Device")),
                    rssi_dbm: item
                        .get("rssi_dbm")
                        .and_then(Value::as_str)
                        .map(String::from)
                        .unwrap_or_else(|| String::from("-60")),
                    class: item
                        .get("class")
                        .and_then(Value::as_str)
                        .map(String::from)
                        .unwrap_or_else(|| String::from("audio")),
                    paired: item.get("paired").and_then(Value::as_bool).unwrap_or(false),
                });
            }
        }
    }
    state.bt_devices = devices;
    if !state.bt_selected_addr.is_empty()
        && !state
            .bt_devices
            .iter()
            .any(|d| d.addr == state.bt_selected_addr)
    {
        state.bt_selected_addr.clear();
    }
}

pub fn refresh_bt(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    if let Ok(resp) = bus.call(&rbus_req("net", "bt_status", "service:net", Vec::new()))
        && resp.status.is_ok()
    {
        apply_bt_status_payload(state, &resp.payload);
    }
    if let Ok(resp) = bus.call(&rbus_req("net", "bt_scan", "service:net", Vec::new()))
        && resp.status.is_ok()
    {
        apply_bt_scan_payload(state, &resp.payload);
    }
}

pub fn refresh_ssh(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    if let Ok(resp) = bus.call(&rbus_req("ssh", "status", "service:ssh", Vec::new()))
        && resp.status.is_ok()
    {
        state.ssh_enabled = resp
            .payload
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        state.ssh_running = resp
            .payload
            .get("running")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        state.ssh_port = resp
            .payload
            .get("port")
            .and_then(Value::as_u64)
            .filter(|&p| p > 0)
            .unwrap_or(22);
        state.ssh_keys = resp
            .payload
            .get("authorized_keys_count")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        state.ssh_fp = resp
            .payload
            .get("host_fingerprint")
            .and_then(Value::as_str)
            .map(String::from)
            .unwrap_or_default();
    } else {
        state.ssh_enabled = false;
        state.ssh_running = false;
        state.ssh_port = 22;
        state.ssh_keys = 0;
        state.ssh_fp.clear();
    }
}

pub fn refresh_network(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    refresh_ssh(bus, state);
    if let Ok(resp) = bus.call(&rbus_req("net", "info", "service:net", Vec::new()))
        && resp.status.is_ok()
    {
        state.net_available = true;
        state.net_dhcp = resp
            .payload
            .get("dhcp")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let ip_str = resp.payload.get("ip").and_then(Value::as_str);
        let is_unconfigured_fallback = !state.net_dhcp && ip_str == Some("10.0.2.15");
        if let Some(ip) = ip_str {
            state.net_ip = String::from(ip);
            if state.net_ip_input.is_empty() && !is_unconfigured_fallback {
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
            if state.net_gw_input.is_empty() && !is_unconfigured_fallback {
                state.net_gw_input = String::from(gw);
            }
        }
        if let Some(dns) = resp.payload.get("dns").and_then(Value::as_str) {
            state.net_dns = String::from(dns);
            if state.net_dns_input.is_empty() && !is_unconfigured_fallback {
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

pub fn refresh_shell_config(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    let mut snap = ShellThemeSnapshot::default();
    let mut theme_from_shell = false;
    if let Ok(resp) = bus.call(&query_shell_config_request())
        && resp.status.is_ok()
        && resp.payload.as_map().is_some()
    {
        snap = parse_shell_config(&resp.payload);
        if resp.payload.get("theme").and_then(Value::as_str).is_some() {
            theme_from_shell = true;
        }
        if let Some(layout) = resp.payload.get("layout").and_then(Value::as_str) {
            snap.layout_mode = String::from(layout);
        }
        if let Some(topbar) = resp.payload.get("topbar").and_then(Value::as_str) {
            snap.top_bar_mode = String::from(topbar);
        }
        if let Some(ctrl) = resp.payload.get("controls").and_then(Value::as_str) {
            snap.controls_side = String::from(ctrl);
        }
    }
    if !theme_from_shell {
        if let Ok(resp) = bus.call(&rbus_req("ui", "theme", "service:ui", Vec::new()))
            && resp.status.is_ok()
            && let Some(t) = resp.payload.get("theme").and_then(Value::as_str)
        {
            state.theme = String::from(t);
            snap.dark = !t.eq_ignore_ascii_case("light");
        } else {
            snap.dark = !state.theme.eq_ignore_ascii_case("light");
        }
    } else {
        state.theme = String::from(if snap.dark { "dark" } else { "light" });
    }
    state.shell_theme = snap;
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

pub fn execute(bus: &mut impl SettingsBus, cfg: &SettingsConfig) -> Result<(), &'static str> {
    let open = bus
        .call(&open_window_request(
            "RusticOS Settings",
            cfg.x,
            cfg.y,
            cfg.w,
            cfg.h,
            WIN_FLAG_CENTERED,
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
                        w = nw.clamp(560, 1920);
                        h = nh.clamp(460, 1200);
                    }
                }
                (NODE_TAB_APPEARANCE, "click") => {
                    state.active_tab = SettingsTab::Appearance;
                    refresh_shell_config(bus, &mut state);
                }
                (NODE_BTN_ACCENT_COPPER, "click") => {
                    set_shell_accent(bus, &mut state, AccentKind::Copper);
                }
                (NODE_BTN_ACCENT_AZURE, "click") => {
                    set_shell_accent(bus, &mut state, AccentKind::Azure);
                }
                (NODE_BTN_ACCENT_EMERALD, "click") => {
                    set_shell_accent(bus, &mut state, AccentKind::Emerald);
                }
                (NODE_BTN_ACCENT_AMETHYST, "click") => {
                    set_shell_accent(bus, &mut state, AccentKind::Amethyst);
                }
                (NODE_BTN_ACCENT_GRAPHITE, "click") => {
                    set_shell_accent(bus, &mut state, AccentKind::Graphite);
                }
                (NODE_BTN_WP_EMBER, "click") => set_shell_wallpaper(bus, &mut state, "ember"),
                (NODE_BTN_WP_FJORD, "click") => set_shell_wallpaper(bus, &mut state, "fjord"),
                (NODE_BTN_WP_ALABASTER, "click") => {
                    set_shell_wallpaper(bus, &mut state, "alabaster");
                }
                (NODE_BTN_WP_CARBON, "click") => set_shell_wallpaper(bus, &mut state, "carbon"),
                (NODE_BTN_LAYOUT_DOCK, "click") => set_shell_layout(bus, &mut state, "dock"),
                (NODE_BTN_LAYOUT_TASKBAR, "click") => set_shell_layout(bus, &mut state, "taskbar"),
                (NODE_BTN_TOPBAR_ADAPTIVE, "click") => {
                    set_shell_topbar(bus, &mut state, "adaptive");
                }
                (NODE_BTN_TOPBAR_DOCKED, "click") => set_shell_topbar(bus, &mut state, "docked"),
                (NODE_BTN_TOPBAR_FLOATING, "click") => {
                    set_shell_topbar(bus, &mut state, "floating");
                }
                (NODE_BTN_CTRL_RIGHT, "click") => set_shell_controls(bus, &mut state, "right"),
                (NODE_BTN_CTRL_LEFT, "click") => set_shell_controls(bus, &mut state, "left"),
                (NODE_BTN_US, "click") => set_keymap(bus, &mut state, "us"),
                (NODE_BTN_ES, "click") => set_keymap(bus, &mut state, "es"),
                (NODE_BTN_THEME_DARK, "click") => set_theme(bus, &mut state, "dark"),
                (NODE_BTN_THEME_LIGHT, "click") => set_theme(bus, &mut state, "light"),
                (NODE_BTN_DISP_1024, "click") => set_display_mode(bus, &mut state, 1024, 768),
                (NODE_BTN_DISP_1280, "click") => set_display_mode(bus, &mut state, 1280, 800),
                (NODE_BTN_DISP_1920, "click") => set_display_mode(bus, &mut state, 1920, 1080),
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
                    refresh_apps_status(bus, &mut state);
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
                (NODE_TAB_WIFI, "click") => {
                    state.active_tab = SettingsTab::Wifi;
                    state.focused_input = NODE_WIFI_SSID_INPUT;
                    refresh_wifi(bus, &mut state);
                }
                (NODE_TAB_HARDWARE, "click") => {
                    state.active_tab = SettingsTab::Hardware;
                    refresh_hardware(bus, &mut state);
                }
                (NODE_TAB_COMPAT, "click") => {
                    state.active_tab = SettingsTab::Compat;
                    refresh_compat(bus, &mut state);
                }
                (id, "click") if handle_browser_click(id, bus, &mut state) => {}
                (id, "click") if handle_hardware_click(id, bus, &mut state) => {}
                (id, "click") if handle_compat_click(id, bus, &mut state) => {}
                (NODE_BTN_WIFI_SCAN, "click") => wifi_scan(bus, &mut state),
                (NODE_BTN_WIFI_DISCONNECT, "click") => wifi_disconnect(bus, &mut state),
                (NODE_BTN_WIFI_RESTART, "click") => wifi_restart(bus, &mut state),
                (NODE_WIFI_SSID_INPUT, "focus" | "click") => {
                    state.focused_input = NODE_WIFI_SSID_INPUT;
                }
                (NODE_WIFI_SSID_INPUT, "set_value") => {
                    state.focused_input = NODE_WIFI_SSID_INPUT;
                    state.wifi_ssid_input = String::from(arg);
                }
                (NODE_WIFI_SSID_INPUT, "submit") => {
                    state.focused_input = NODE_WIFI_PASS_INPUT;
                }
                (NODE_WIFI_PASS_INPUT, "focus" | "click") => {
                    state.focused_input = NODE_WIFI_PASS_INPUT;
                }
                (NODE_WIFI_PASS_INPUT, "set_value") => {
                    state.focused_input = NODE_WIFI_PASS_INPUT;
                    state.wifi_pass_input = String::from(arg);
                }
                (NODE_WIFI_PASS_INPUT, "submit") | (NODE_BTN_WIFI_CONNECT, "click") => {
                    wifi_connect(bus, &mut state);
                }
                (id, "click")
                    if (NODE_WIFI_ROW_BASE..NODE_WIFI_ROW_BASE + MAX_VISIBLE_WIFI_APS as u64)
                        .contains(&id) =>
                {
                    let idx = (id - NODE_WIFI_ROW_BASE) as usize;
                    if let Some(ap) = state.wifi_aps.get(idx) {
                        state.wifi_ssid_input = ap.ssid.clone();
                        state.focused_input = NODE_WIFI_PASS_INPUT;
                        state.status_line = format!(
                            "Selected Wi-Fi '{}' ({}, Ch {}, {} dBm)",
                            ap.ssid, ap.security, ap.channel, ap.rssi_dbm
                        );
                    }
                }
                (NODE_BTN_BT_SCAN, "click") => bt_scan(bus, &mut state),
                (NODE_BTN_BT_PAIR, "click") => bt_pair(bus, &mut state),
                (NODE_BTN_BT_DISCONNECT, "click") => bt_disconnect(bus, &mut state),
                (id, "click")
                    if (NODE_BT_ROW_BASE..NODE_BT_ROW_BASE + MAX_VISIBLE_BT_DEVICES as u64)
                        .contains(&id) =>
                {
                    let idx = (id - NODE_BT_ROW_BASE) as usize;
                    if let Some(dev) = state.bt_devices.get(idx) {
                        state.bt_selected_addr = dev.addr.clone();
                        state.status_line = format!(
                            "Selected Bluetooth '{}' ({}, {} dBm, {})",
                            dev.name, dev.addr, dev.rssi_dbm, dev.class
                        );
                    }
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
                (NODE_BTN_SSH_TOGGLE, "click") => {
                    toggle_ssh(bus, &mut state);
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
        if cfg.max_idle_polls == 0
            && state.active_tab == SettingsTab::Wifi
            && (!state.wifi_dd_agent_ready || (state.wifi_aps.is_empty() && idle_polls <= 1800))
            && idle_polls.is_multiple_of(150)
        {
            refresh_wifi(bus, &mut state);
            push_scene(bus, window_id, &state, w, h)?;
        }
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
