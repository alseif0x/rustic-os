// SPDX-License-Identifier: Apache-2.0
//! Node identifiers, configuration, RBus transport trait, and state model for RusticOS Settings.

use alloc::{string::String, vec::Vec};
use rustic_sdk::{
    rbus::{CallRequest, CallResponse, RBusError},
    ui_kit::ShellThemeSnapshot,
};

use super::compat_model::CompatState;
use super::scene_hardware::HardwareDomainState;
use super::wifi_flow::WifiFlowState;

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
pub const MAX_VISIBLE_WIFI_APS: usize = 8;
pub const NODE_BTN_BT_SCAN: u64 = 90;
pub const NODE_BTN_BT_PAIR: u64 = 91;
pub const NODE_BTN_BT_DISCONNECT: u64 = 92;
pub const NODE_BT_ROW_BASE: u64 = 240;
pub const MAX_VISIBLE_BT_DEVICES: usize = 8;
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
pub const MAX_VISIBLE_NET_RULES: usize = 3;
pub const NODE_TAB_BLUETOOTH: u64 = 220;
pub const NODE_BTN_WIFI_CANCEL: u64 = 221;
pub const NODE_BTN_WIFI_SHOW_PASS: u64 = 222;
pub const NODE_BTN_WIFI_SAVE_TOGGLE: u64 = 223;
pub const NODE_BTN_WIFI_PREV: u64 = 224;
pub const NODE_BTN_WIFI_NEXT: u64 = 225;
pub const NODE_BTN_NET_RULES_PREV: u64 = 226;
pub const NODE_BTN_NET_RULES_NEXT: u64 = 227;
pub const NODE_BTN_NET_DEL_RULE_BASE: u64 = 230;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsTab {
    Appearance,
    General,
    Users,
    Network,
    Wifi,
    Bluetooth,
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsConfig {
    pub x: u64,
    pub y: u64,
    pub w: u64,
    pub h: u64,
    pub max_idle_polls: u64,
    pub initial_tab: Option<SettingsTab>,
}

impl Default for SettingsConfig {
    fn default() -> Self {
        Self {
            x: 112,
            y: 44,
            w: 800,
            h: 588,
            max_idle_polls: 0,
            initial_tab: None,
        }
    }
}

impl SettingsConfig {
    pub fn parse(raw: &str) -> Self {
        let mut cfg = Self::default();
        for tok in raw.split_whitespace() {
            if let Some((k, v)) = tok.split_once('=') {
                if k == "tab" {
                    cfg.initial_tab = match v.to_ascii_lowercase().as_str() {
                        "appearance" => Some(SettingsTab::Appearance),
                        "general" => Some(SettingsTab::General),
                        "users" => Some(SettingsTab::Users),
                        "network" | "net" => Some(SettingsTab::Network),
                        "wifi" | "wi-fi" => Some(SettingsTab::Wifi),
                        "bluetooth" | "bt" => Some(SettingsTab::Bluetooth),
                        "hardware" | "hw" => Some(SettingsTab::Hardware),
                        "compat" => Some(SettingsTab::Compat),
                        _ => None,
                    };
                } else if let Ok(n) = v.parse::<u64>() {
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
    pub wifi_flow: WifiFlowState,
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
            wifi_flow: WifiFlowState::default(),
            focused_input: NODE_VAULT_INPUT,
            status_line: String::from("Ready"),
        }
    }
}
