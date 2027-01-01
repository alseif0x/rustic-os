// SPDX-License-Identifier: Apache-2.0
//! Node identifiers, configuration, RBus transport trait, and state model for RusticOS Settings.

use alloc::{string::String, vec::Vec};
use rustic_sdk::{
    rbus::{CallRequest, CallResponse, RBusError},
    ui_kit::{ScrollState, ShellThemeSnapshot, TextFieldState, UiRect},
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

// Desktop v6 additions (strictly >= 260 to preserve all existing NODE_* contracts).
pub const NODE_TAB_UPDATES: u64 = 260;
pub const NODE_BTN_OTA_CHECK: u64 = 261;
pub const NODE_BTN_OTA_START: u64 = 262;
pub const NODE_BTN_OTA_CANCEL: u64 = 263;
pub const NODE_BTN_OTA_HEALTH_CONFIRM: u64 = 264;
pub const NODE_BTN_OTA_ROLLBACK: u64 = 265;
pub const NODE_BTN_OTA_REBOOT: u64 = 266;
pub const NODE_OTA_HOST_INPUT: u64 = 267;
pub const NODE_SLIDER_BRIGHTNESS: u64 = 270;
pub const NODE_BTN_ZOOM_100: u64 = 271;
pub const NODE_BTN_ZOOM_125: u64 = 272;
pub const NODE_BTN_ZOOM_150: u64 = 273;
pub const NODE_BTN_POWER_SAVER: u64 = 274;
pub const NODE_BTN_POWER_BALANCED: u64 = 275;
pub const NODE_BTN_POWER_PERF: u64 = 276;
pub const NODE_BTN_SUSPEND: u64 = 277;
pub const NODE_SLIDER_VOLUME: u64 = 278;
pub const NODE_BTN_VOL_MUTE: u64 = 279;
pub const NODE_BTN_MIC_TEST: u64 = 280;
pub const NODE_BTN_PACK_OBSIDIAN: u64 = 285;
pub const NODE_BTN_PACK_ALABASTER: u64 = 286;
pub const NODE_BTN_PACK_TOKYO: u64 = 287;
pub const NODE_BTN_PACK_CATPPUCCIN: u64 = 288;
pub const NODE_BTN_PACK_NORD: u64 = 289;
pub const NODE_BTN_WIFI_FORGET: u64 = 290;
pub const NODE_BTN_DISP_2560: u64 = 291;

pub const SETTINGS_TAB_COUNT: usize = 9;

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
    Updates,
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

/// Live Display Brightness, UI Zoom, ACPI Power, and Audio Capture telemetry for General tab.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PowerDomainState {
    pub brightness_pct: u64,
    pub has_backlight: bool,
    pub ui_scale_pct: u64,
    pub power_mode: String,
    pub ac_online: bool,
    pub battery_present: bool,
    pub battery_pct: u64,
    pub charging: bool,
    pub discharging: bool,
    pub temp_deci_c: u64,
    pub has_s3: bool,
    pub audio_muted: bool,
    pub last_unmuted_volume: u64,
    pub mic_hw_present: bool,
    pub mic_capturing: bool,
    pub mic_peak_pct: u64,
    pub mic_rms_pct: u64,
    pub mic_frames: u64,
    pub last_brightness_track: UiRect,
    pub last_volume_track: UiRect,
}

impl Default for PowerDomainState {
    fn default() -> Self {
        Self {
            brightness_pct: 100,
            has_backlight: true,
            ui_scale_pct: 100,
            power_mode: String::from("balanced"),
            ac_online: true,
            battery_present: false,
            battery_pct: 100,
            charging: false,
            discharging: false,
            temp_deci_c: 380,
            has_s3: false,
            audio_muted: false,
            last_unmuted_volume: 80,
            mic_hw_present: false,
            mic_capturing: false,
            mic_peak_pct: 0,
            mic_rms_pct: 0,
            mic_frames: 0,
            last_brightness_track: UiRect::zero(),
            last_volume_track: UiRect::zero(),
        }
    }
}

/// A/B slot and background OTA update state for [`SettingsTab::Updates`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdatesState {
    pub os_version: String,
    pub active_slot: String,
    pub pending_slot: String,
    pub boot_active_slot: String,
    pub boot_pending_slot: String,
    pub health_confirmed: bool,
    pub rollback_snapshot: String,
    pub esp_mounted: bool,
    pub ota_host: String,
    pub ota_state: String,
    pub ota_running: bool,
    pub ota_percent: u64,
    pub ota_downloaded_bytes: u64,
    pub ota_total_bytes: u64,
    pub ota_error: String,
    pub update_available: bool,
    pub available_version: String,
    pub available_size_bytes: u64,
    pub reboot_required: bool,
    pub checked_once: bool,
}

impl Default for UpdatesState {
    fn default() -> Self {
        Self {
            os_version: String::from("0.1.0"),
            active_slot: String::from("A"),
            pending_slot: String::from("-"),
            boot_active_slot: String::from("A"),
            boot_pending_slot: String::from("-"),
            health_confirmed: true,
            rollback_snapshot: String::from("-"),
            esp_mounted: false,
            ota_host: String::from("updates.rusticos.org"),
            ota_state: String::from("idle"),
            ota_running: false,
            ota_percent: 0,
            ota_downloaded_bytes: 0,
            ota_total_bytes: 0,
            ota_error: String::new(),
            update_available: false,
            available_version: String::new(),
            available_size_bytes: 0,
            reboot_required: false,
            checked_once: false,
        }
    }
}

/// Persistent `ui_kit` v6 [`TextFieldState`] instances for full caret/selection/clipboard editing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsInputFields {
    pub wifi_ssid: TextFieldState,
    pub wifi_pass: TextFieldState,
    pub vault_pass: TextFieldState,
    pub old_pass: TextFieldState,
    pub new_pass: TextFieldState,
    pub new_user_name: TextFieldState,
    pub new_user_pass: TextFieldState,
    pub net_host: TextFieldState,
    pub net_port: TextFieldState,
    pub net_ip: TextFieldState,
    pub net_mask: TextFieldState,
    pub net_gw: TextFieldState,
    pub net_dns: TextFieldState,
    pub ota_host: TextFieldState,
}

impl Default for SettingsInputFields {
    fn default() -> Self {
        Self {
            wifi_ssid: TextFieldState::new("Network name (SSID)"),
            wifi_pass: TextFieldState::password("Passphrase"),
            vault_pass: TextFieldState::password("Vault passphrase"),
            old_pass: TextFieldState::password("Current password"),
            new_pass: TextFieldState::password("New password"),
            new_user_name: TextFieldState::new("Username"),
            new_user_pass: TextFieldState::password("Password"),
            net_host: TextFieldState::new("Host, IPv4, or * (e.g. api.example.com)"),
            net_port: TextFieldState::with_text("443", "443"),
            net_ip: TextFieldState::new("IPv4 (e.g. 192.168.1.50)"),
            net_mask: TextFieldState::new("Mask (255.255.255.0)"),
            net_gw: TextFieldState::new("Gateway (192.168.1.1)"),
            net_dns: TextFieldState::new("DNS (1.1.1.1)"),
            ota_host: TextFieldState::with_text("updates.rusticos.org", "OTA host"),
        }
    }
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
                        "updates" | "update" | "ota" => Some(SettingsTab::Updates),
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
    pub accent_user_picked: bool,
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
    pub power: PowerDomainState,
    pub updates: UpdatesState,
    pub scroll: [ScrollState; SETTINGS_TAB_COUNT],
    pub fields: SettingsInputFields,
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
            accent_user_picked: false,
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
            power: PowerDomainState::default(),
            updates: UpdatesState::default(),
            scroll: [ScrollState::default(); SETTINGS_TAB_COUNT],
            fields: SettingsInputFields::default(),
            default_browser: String::from("auto"),
            effective_browser: String::from("browser-tab"),
            firefox_available: false,
            wifi_flow: WifiFlowState::default(),
            focused_input: NODE_VAULT_INPUT,
            status_line: String::from("Ready"),
        }
    }
}
