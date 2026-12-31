// SPDX-License-Identifier: Apache-2.0
//! Installer wizard configuration, state model, disk/GPT detection, hardware/network/theme
//! probing, and [`InstallPlan`] synthesis for `/bin/install-gui.elf`.

#![forbid(unsafe_code)]

use alloc::{format, string::String, vec, vec::Vec};
use rustic_installer::install::InstallPlan;
use rustic_sdk::{
    rbus::Value,
    ui_kit::{ShellThemeSnapshot, parse_shell_config, query_shell_config_request},
};

use crate::{
    app::{NODE_INPUT_HOST, WizardBus, rbus_req},
    i18n::{Lang, TIMEZONES, tr},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DetectedDisk {
    pub driver: String,
    pub sectors: u64,
    pub mib: u64,
    pub has_gpt: bool,
    pub has_esp: bool,
    pub part_count: u32,
    pub free_mib: u64,
    pub os_label: String,
}

impl DetectedDisk {
    /// Returns whether this disk has a valid existing GPT table with enough aligned free space
    /// for a non-destructive Dual-Boot installation (`>= 64 MiB` with existing ESP, or `>= 128 MiB` without).
    pub fn supports_dualboot(&self) -> bool {
        if !self.has_gpt || self.part_count == 0 {
            return false;
        }
        if self.has_esp {
            self.free_mib >= 64
        } else {
            self.free_mib >= 128
        }
    }
}

/// Returns `true` when `disk` is exposed via the Ring-3 VT-d Intel VMD Driver-Domain VM.
pub fn is_vmd_driver_domain_disk(disk: &DetectedDisk) -> bool {
    disk.driver == "driver-vm"
}

/// Returns `true` when touchpad input is served by the Ring-3 VT-d Driver-Domain VM.
pub fn has_driver_domain_touchpad(state: &WizardState) -> bool {
    state.input_drv.contains("driver-vm")
}

/// Formats a user-facing disk label for summaries and status lines.
pub fn disk_display_name(disk: &DetectedDisk, _lang: Lang) -> String {
    if is_vmd_driver_domain_disk(disk) {
        String::from("NVMe / RAID (Intel VMD Driver-Domain)")
    } else {
        disk.driver.to_ascii_uppercase()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WizardConfig {
    pub x: u64,
    pub y: u64,
    pub w: u64,
    pub h: u64,
    pub max_idle_polls: u64,
}

impl Default for WizardConfig {
    fn default() -> Self {
        Self {
            x: 210,
            y: 110,
            w: 860,
            h: 560,
            max_idle_polls: 0,
        }
    }
}

impl WizardConfig {
    pub fn parse(raw: &str) -> Self {
        let mut cfg = Self::default();
        for tok in raw.split_whitespace() {
            if let Some((k, v)) = tok.split_once('=')
                && let Ok(n) = v.parse::<u64>()
            {
                match k {
                    "win_x" => cfg.x = n,
                    "win_y" => cfg.y = n,
                    "win_w" => cfg.w = n.clamp(700, 1920),
                    "win_h" => cfg.h = n.clamp(460, 1200),
                    "max_polls" => cfg.max_idle_polls = n,
                    _ => {}
                }
            }
        }
        cfg
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetTab {
    Wifi,
    Ethernet,
    Offline,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallerWifiAp {
    pub ssid: String,
    pub bssid: String,
    pub channel: u64,
    pub rssi_dbm: String,
    pub security: String,
}

#[derive(Clone, Debug)]
pub struct WizardState {
    pub step: usize,
    pub lang: Lang,
    pub keymap: String,
    pub key_test: String,
    pub theme: String,
    pub shell_theme: ShellThemeSnapshot,
    pub tz_index: usize,
    pub net_tab: NetTab,
    pub net_profile: String,
    pub net_mode: String,
    pub net_online: bool,
    pub net_dhcp_acquired: bool,
    pub net_ip: String,
    pub net_gw: String,
    pub net_dns: String,
    pub wifi_vm_running: bool,
    pub wifi_dd_agent_ready: bool,
    pub wifi_pci_device: String,
    pub wifi_connected: bool,
    pub wifi_ssid: String,
    pub wifi_security: String,
    pub wifi_rssi: String,
    pub wifi_aps: Vec<InstallerWifiAp>,
    pub wifi_ssid_input: String,
    pub wifi_pass_input: String,
    pub static_ip: String,
    pub static_netmask: String,
    pub static_gateway: String,
    pub static_dns: String,
    pub net_status: String,
    pub display_info: String,
    pub net_drv: String,
    pub audio_drv: String,
    pub input_drv: String,
    pub disks: Vec<DetectedDisk>,
    /// Intel VMD/RST is hiding NVMe drives from normal PCI enumeration.
    pub vmd_active: bool,
    /// Touchpad driver exit code when it failed to start (`0` = no failure reported).
    pub touchpad_err: u64,
    pub selected_disk: usize,
    pub install_mode: String,
    pub profile: String,
    pub app_browser: bool,
    pub app_ai: bool,
    pub app_wasm: bool,
    pub app_tools: bool,
    pub ai_policy: String,
    pub hostname: String,
    pub username: String,
    pub vault_pass: String,
    pub focused_input: u64,
    pub install_state: String,
    pub install_percent: u64,
    pub install_message: String,
    /// Subtle live activity pulse (`0..4`) while installation is actively running.
    pub install_pulse: u8,
    pub status_line: String,
}

impl Default for WizardState {
    fn default() -> Self {
        Self {
            step: 0,
            lang: Lang::Es,
            keymap: String::from("es"),
            key_test: String::new(),
            theme: String::from("dark"),
            shell_theme: ShellThemeSnapshot::default(),
            tz_index: 1, // Europe/Madrid by default when Spanish is selected
            net_tab: NetTab::Wifi,
            net_profile: String::from("public_dhcp"),
            net_mode: String::from("dhcp"),
            net_online: false,
            net_dhcp_acquired: false,
            net_ip: String::new(),
            net_gw: String::new(),
            net_dns: String::new(),
            wifi_vm_running: false,
            wifi_dd_agent_ready: false,
            wifi_pci_device: String::new(),
            wifi_connected: false,
            wifi_ssid: String::new(),
            wifi_security: String::new(),
            wifi_rssi: String::new(),
            wifi_aps: Vec::new(),
            wifi_ssid_input: String::new(),
            wifi_pass_input: String::new(),
            static_ip: String::from("192.168.1.50"),
            static_netmask: String::from("255.255.255.0"),
            static_gateway: String::from("192.168.1.1"),
            static_dns: String::from("1.1.1.1"),
            net_status: String::from("Checking network..."),
            display_info: String::from("1280x800@32 GOP"),
            net_drv: String::from("none"),
            audio_drv: String::from("none"),
            input_drv: String::from("none"),
            disks: Vec::new(),
            vmd_active: false,
            touchpad_err: 0,
            selected_disk: 0,
            install_mode: String::from("erase"),
            profile: String::from("full"),
            app_browser: true,
            app_ai: true,
            app_wasm: true,
            app_tools: true,
            ai_policy: String::from("confirm"),
            hostname: String::from("rustic-pc"),
            username: String::from("joe"),
            vault_pass: String::new(),
            focused_input: NODE_INPUT_HOST,
            install_state: String::from("idle"),
            install_percent: 0,
            install_message: String::from("Listo para instalar / Ready to install"),
            install_pulse: 0,
            status_line: String::from("RusticOS Live Installer"),
        }
    }
}

impl WizardState {
    pub fn apps_summary(&self) -> String {
        let mut names = Vec::new();
        if self.app_browser {
            names.push("Browser");
        }
        if self.app_ai {
            names.push("AI");
        }
        if self.app_wasm {
            names.push("Wasm");
        }
        if self.app_tools {
            names.push("Tools");
        }
        if names.is_empty() {
            String::from("Minimal")
        } else {
            names.join("+")
        }
    }

    pub fn build_install_plan(&self) -> InstallPlan {
        let tz = TIMEZONES[self.tz_index.min(TIMEZONES.len() - 1)];
        let disk_driver = self
            .disks
            .get(self.selected_disk)
            .map(|d| d.driver.clone())
            .unwrap_or_else(|| String::from("auto"));
        let install_mode = if self.install_mode == "dualboot"
            && self
                .disks
                .get(self.selected_disk)
                .is_some_and(DetectedDisk::supports_dualboot)
        {
            String::from("dualboot")
        } else {
            String::from("erase")
        };
        let mut apps = Vec::new();
        if self.app_browser {
            apps.push(String::from("browser-tab"));
        }
        if self.app_ai {
            apps.push(String::from("assistant"));
            apps.push(String::from("approvals"));
        }
        if self.app_wasm {
            apps.push(String::from("wasm-run"));
        }
        if self.app_tools {
            apps.push(String::from("sysmon"));
            apps.push(String::from("hwdiag"));
            apps.push(String::from("edit"));
        }
        InstallPlan {
            disk_driver,
            install_mode,
            lang: String::from(self.lang.code()),
            keymap: self.keymap.clone(),
            theme: self.theme.clone(),
            timezone: String::from(tz.id),
            tz_offset_min: tz.offset_min,
            net_profile: self.net_profile.clone(),
            net_mode: self.net_mode.clone(),
            static_ip: self.static_ip.clone(),
            static_netmask: self.static_netmask.clone(),
            static_gateway: self.static_gateway.clone(),
            static_dns: self.static_dns.clone(),
            hostname: self.hostname.clone(),
            username: self.username.clone(),
            profile: self.profile.clone(),
            apps,
            ai_policy: self.ai_policy.clone(),
            vault_passphrase: self.vault_pass.clone(),
        }
    }

    pub(crate) fn sync_default_install_mode(&mut self) {
        if self
            .disks
            .get(self.selected_disk)
            .is_some_and(DetectedDisk::supports_dualboot)
        {
            self.install_mode = String::from("dualboot");
        } else {
            self.install_mode = String::from("erase");
        }
    }

    pub(crate) fn sync_profile_label(&mut self) {
        if self.app_browser && self.app_ai && self.app_wasm && self.app_tools {
            self.profile = String::from("full");
        } else if !self.app_browser && !self.app_ai && !self.app_wasm && !self.app_tools {
            self.profile = String::from("minimal");
        } else {
            self.profile = String::from("custom");
        }
    }

    /// Applies Clean Edition defaults from `/etc/sys/edition.conf` (`rustic-edition-v1`)
    /// so `profile=desktop` / `core` / `clean` or `assistant=0` leaves `app_ai = false`.
    pub fn apply_edition_defaults(&mut self, edition_conf: &str) {
        let mut parsed_profile: Option<&str> = None;
        let mut assistant_flag: Option<bool> = None;
        for line in edition_conf.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let Some((k, v)) = trimmed.split_once('=') else {
                continue;
            };
            let key = k.trim();
            let val = v.trim();
            if key == "format" && val != "rustic-edition-v1" {
                return;
            }
            if key == "profile" && !val.is_empty() {
                parsed_profile = Some(val);
            } else if key == "assistant" {
                if val == "0" || val.eq_ignore_ascii_case("false") || val.eq_ignore_ascii_case("no")
                {
                    assistant_flag = Some(false);
                } else if val == "1"
                    || val.eq_ignore_ascii_case("true")
                    || val.eq_ignore_ascii_case("yes")
                {
                    assistant_flag = Some(true);
                }
            }
        }
        let clean_profile = parsed_profile.is_some_and(|p| {
            p.eq_ignore_ascii_case("desktop")
                || p.eq_ignore_ascii_case("core")
                || p.eq_ignore_ascii_case("clean")
                || p.eq_ignore_ascii_case("developer")
        });
        if clean_profile || assistant_flag == Some(false) {
            self.app_ai = false;
            self.sync_profile_label();
        } else if parsed_profile.is_some_and(|p| p.eq_ignore_ascii_case("intelligence"))
            && assistant_flag != Some(false)
        {
            self.app_ai = true;
            self.sync_profile_label();
        }
    }

    /// Renders `/etc/sys/edition.conf` (`rustic-edition-v1`) for the installed target so
    /// Clean Edition choices are preserved across upgrades and reboots.
    pub fn render_target_edition_conf(&self) -> String {
        if self.app_ai {
            String::from(
                "format=rustic-edition-v1\n\
                 profile=intelligence\n\
                 ai_local=1\n\
                 llm_bridge=1\n\
                 mcp=1\n\
                 assistant=1\n\
                 guest_agent=1\n\
                 allow_ai_reinstall_on_upgrade=1\n",
            )
        } else {
            let profile = if !self.app_browser && !self.app_wasm && !self.app_tools {
                "core"
            } else {
                "desktop"
            };
            format!(
                "format=rustic-edition-v1\n\
                 profile={profile}\n\
                 ai_local=0\n\
                 llm_bridge=0\n\
                 mcp=0\n\
                 assistant=0\n\
                 guest_agent=0\n\
                 allow_ai_reinstall_on_upgrade=0\n"
            )
        }
    }
}

pub fn parse_hw_summary(summary: &str, state: &mut WizardState) {
    state.disks.clear();
    let mut gpt_lines: Vec<&str> = Vec::new();
    for line in summary.lines().map(str::trim) {
        if let Some(csv) = line.strip_prefix("disks=") {
            for entry in csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let mut parts = entry.split(':');
                if let (Some(drv_raw), Some(sec_s), Some(mib_s)) =
                    (parts.next(), parts.next(), parts.next())
                    && let (Ok(sectors), Ok(mib)) = (sec_s.parse::<u64>(), mib_s.parse::<u64>())
                {
                    let drv = if drv_raw == "driver-vm-srv" {
                        "driver-vm"
                    } else {
                        drv_raw
                    };
                    state.disks.push(DetectedDisk {
                        driver: String::from(drv),
                        sectors,
                        mib,
                        has_gpt: false,
                        has_esp: false,
                        part_count: 0,
                        free_mib: mib,
                        os_label: String::from("Blank"),
                    });
                }
            }
        } else if let Some(csv) = line.strip_prefix("disk_gpt=") {
            gpt_lines.push(csv);
        } else if let Some(v) = line.strip_prefix("vmd=") {
            state.vmd_active = v == "1";
        } else if let Some(v) = line.strip_prefix("touchpad_err=") {
            state.touchpad_err = v.parse().unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("net_drv=") {
            state.net_drv = String::from(v);
        } else if let Some(v) = line.strip_prefix("audio_drv=") {
            state.audio_drv = String::from(v);
        } else if let Some(v) = line.strip_prefix("input_drv=") {
            state.input_drv = String::from(v);
        }
    }
    for csv in gpt_lines {
        for entry in csv.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let mut parts = entry.split(':');
            if let (
                Some(drv),
                Some(has_gpt_s),
                Some(has_esp_s),
                Some(cnt_s),
                Some(free_s),
                Some(os_lbl),
            ) = (
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
                parts.next(),
            ) && let Some(disk) = state.disks.iter_mut().find(|d| {
                d.driver
                    == if drv == "driver-vm-srv" {
                        "driver-vm"
                    } else {
                        drv
                    }
            }) && let (Ok(cnt), Ok(free_mib)) = (cnt_s.parse::<u32>(), free_s.parse::<u64>())
            {
                disk.has_gpt = has_gpt_s == "1";
                disk.has_esp = has_esp_s == "1";
                disk.part_count = cnt;
                disk.free_mib = free_mib;
                disk.os_label = String::from(os_lbl);
            }
        }
    }
    if state.selected_disk >= state.disks.len() {
        state.selected_disk = 0;
    }
    state.sync_default_install_mode();
}

pub fn probe_hardware(bus: &mut impl WizardBus, state: &mut WizardState) {
    if let Ok(resp) = bus.call(&rbus_req("sys", "hw_info", "service:sys", Vec::new()))
        && resp.status.is_ok()
    {
        if let Some(summary) = resp.payload.get("hw_summary").and_then(Value::as_str) {
            parse_hw_summary(summary, state);
        }
        if let Some(st) = resp.payload.get("install_state").and_then(Value::as_str) {
            state.install_state = String::from(st);
        }
        if let Some(pct) = resp.payload.get("install_percent").and_then(Value::as_u64) {
            state.install_percent = pct;
        }
        if let Some(msg) = resp.payload.get("install_message").and_then(Value::as_str) {
            state.install_message = String::from(msg);
        }
    }

    if let Ok(resp) = bus.call(&rbus_req("ui", "info", "service:ui", Vec::new()))
        && resp.status.is_ok()
    {
        let w = resp
            .payload
            .get("width")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let h = resp
            .payload
            .get("height")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let gop = resp
            .payload
            .get("gop")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        state.display_info = format!("{w}x{h}@32 {}", if gop { "UEFI GOP" } else { "Offscreen" });
    }

    if let Ok(resp) = bus.call(&rbus_req(
        "vfs",
        "read",
        "/etc/sys/edition.conf",
        alloc::vec![(
            String::from("path"),
            Value::Str(String::from("/etc/sys/edition.conf")),
        )],
    )) && resp.status.is_ok()
        && let Some(content) = resp.payload.get("content").and_then(Value::as_str)
    {
        state.apply_edition_defaults(content);
    }

    refresh_net_status(bus, state);
    if state.wifi_connected
        || (!state.net_dhcp_acquired
            && ((!state.wifi_pci_device.is_empty() && state.wifi_pci_device != "none")
                || state.net_drv == "driver-vm-srv"))
    {
        state.net_tab = NetTab::Wifi;
    } else if state.net_dhcp_acquired {
        state.net_tab = NetTab::Ethernet;
    } else {
        state.net_tab = NetTab::Wifi;
    }
}

pub(crate) fn parse_wifi_aps(val: &Value) -> Vec<InstallerWifiAp> {
    let mut out = Vec::new();
    let Some(items) = val.as_list() else {
        return out;
    };
    for item in items {
        let Some(ssid) = item.get("ssid").and_then(Value::as_str) else {
            continue;
        };
        if ssid.is_empty() {
            continue;
        }
        out.push(InstallerWifiAp {
            ssid: String::from(ssid),
            bssid: String::from(item.get("bssid").and_then(Value::as_str).unwrap_or("")),
            channel: item.get("channel").and_then(Value::as_u64).unwrap_or(0),
            rssi_dbm: String::from(
                item.get("rssi_dbm")
                    .and_then(Value::as_str)
                    .unwrap_or("-60"),
            ),
            security: String::from(
                item.get("security")
                    .and_then(Value::as_str)
                    .unwrap_or("WPA2"),
            ),
        });
        if out.len() >= 8 {
            break;
        }
    }
    out
}

pub(crate) fn refresh_net_status(bus: &mut impl WizardBus, state: &mut WizardState) {
    if let Ok(wresp) = bus.call(&rbus_req("net", "wifi_status", "service:net", Vec::new()))
        && wresp.status.is_ok()
    {
        state.wifi_vm_running = wresp
            .payload
            .get("vm_running")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        state.wifi_dd_agent_ready = wresp
            .payload
            .get("dd_agent_ready")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        state.wifi_pci_device = String::from(
            wresp
                .payload
                .get("pci_device")
                .and_then(Value::as_str)
                .unwrap_or("none"),
        );
        state.wifi_connected = wresp
            .payload
            .get("connected")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        state.wifi_ssid = String::from(
            wresp
                .payload
                .get("ssid")
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        state.wifi_security = String::from(
            wresp
                .payload
                .get("security")
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        state.wifi_rssi = String::from(
            wresp
                .payload
                .get("rssi_dbm")
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
    }

    state.net_dhcp_acquired = false;
    state.net_ip.clear();
    state.net_gw.clear();
    state.net_dns.clear();
    let mut net_info_ok = false;

    if let Ok(resp) = bus.call(&rbus_req("net", "info", "service:net", Vec::new()))
        && resp.status.is_ok()
    {
        net_info_ok = true;
        let ip = resp.payload.get("ip").and_then(Value::as_str).unwrap_or("");
        let gw = resp
            .payload
            .get("gateway")
            .and_then(Value::as_str)
            .unwrap_or("");
        let dns = resp
            .payload
            .get("dns")
            .and_then(Value::as_str)
            .unwrap_or("");
        // Only treat the interface as online via DHCP when `net-srv` actually acquired a lease
        // (never misreport the internal 10.0.2.15 fallback as "Online" on bare metal).
        let dhcp = resp
            .payload
            .get("dhcp")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        state.net_dhcp_acquired = dhcp;
        if dhcp {
            state.net_ip = String::from(ip);
            state.net_gw = String::from(gw);
            state.net_dns = String::from(dns);
        }
    }

    let has_wifi_hw = !state.wifi_pci_device.is_empty() && state.wifi_pci_device != "none";
    if state.wifi_connected && !state.wifi_ssid.is_empty() {
        state.net_online = true;
        state.net_status = if state.net_dhcp_acquired && !state.net_ip.is_empty() {
            format!(
                "Wi-Fi: {} ({}, {} dBm) | IP={}",
                state.wifi_ssid, state.wifi_security, state.wifi_rssi, state.net_ip
            )
        } else {
            format!(
                "Wi-Fi: {} ({}, {} dBm) — {}",
                state.wifi_ssid,
                state.wifi_security,
                state.wifi_rssi,
                tr(state.lang, "conectado", "connected")
            )
        };
    } else if state.net_dhcp_acquired {
        state.net_online = true;
        state.net_status = format!(
            "{} ({}) IP={} GW={} DNS={}",
            tr(state.lang, "Ethernet conectado", "Ethernet online"),
            state.net_drv,
            state.net_ip,
            state.net_gw,
            state.net_dns
        );
    } else {
        state.net_online = false;
        if has_wifi_hw && state.wifi_dd_agent_ready {
            state.net_status = format!(
                "{} ({})",
                tr(
                    state.lang,
                    "Sin conexion — Wi-Fi listo para escanear",
                    "Not connected — Wi-Fi ready to scan"
                ),
                state.wifi_pci_device
            );
        } else if has_wifi_hw && state.wifi_vm_running {
            state.net_status = format!(
                "{} ({})...",
                tr(
                    state.lang,
                    "Iniciando adaptador Wi-Fi",
                    "Starting Wi-Fi adapter"
                ),
                state.wifi_pci_device
            );
        } else if net_info_ok {
            state.net_status = String::from(tr(
                state.lang,
                "Sin conexion — conecta Wi-Fi o cable Ethernet, o continua sin conexion",
                "Not connected — connect Wi-Fi or Ethernet cable, or continue offline",
            ));
        } else {
            state.net_status = String::from(tr(
                state.lang,
                "Sin adaptador de red activo (instalacion offline disponible)",
                "No active network adapter (offline install supported)",
            ));
        }
    }
}

pub(crate) fn scan_wifi_networks(bus: &mut impl WizardBus, state: &mut WizardState) {
    match bus.call(&rbus_req("net", "wifi_scan", "service:net", Vec::new())) {
        Ok(resp) if resp.status.is_ok() => {
            if let Some(list) = resp.payload.get("networks") {
                state.wifi_aps = parse_wifi_aps(list);
            }
            refresh_net_status(bus, state);
            state.status_line = if state.wifi_aps.is_empty() {
                String::from(tr(
                    state.lang,
                    "Escaneo completado: 0 redes Wi-Fi encontradas aun",
                    "Scan complete: 0 Wi-Fi networks found yet",
                ))
            } else {
                format!(
                    "{}: {}",
                    tr(
                        state.lang,
                        "Redes Wi-Fi encontradas",
                        "Wi-Fi networks found"
                    ),
                    state.wifi_aps.len()
                )
            };
        }
        _ => {
            refresh_net_status(bus, state);
            state.status_line = String::from(tr(
                state.lang,
                "No se pudo escanear Wi-Fi (Driver-Domain aun iniciando o sin tarjeta Wi-Fi)",
                "Could not scan Wi-Fi (Driver-Domain starting or no Wi-Fi card)",
            ));
        }
    }
}

pub(crate) fn connect_wifi_network(bus: &mut impl WizardBus, state: &mut WizardState) {
    let ssid = state.wifi_ssid_input.trim();
    if ssid.is_empty() {
        state.status_line = String::from(tr(
            state.lang,
            "Selecciona una red de la lista o escribe el nombre (SSID)",
            "Select a network from the list or type its name (SSID)",
        ));
        return;
    }
    let ssid_owned = String::from(ssid);
    let pass_owned = state.wifi_pass_input.clone();
    let mut args = vec![(String::from("ssid"), Value::Str(ssid_owned.clone()))];
    if !pass_owned.is_empty() {
        args.push((String::from("passphrase"), Value::Str(pass_owned)));
    }
    match bus.call(&rbus_req("net", "wifi_connect", "service:net", args)) {
        Ok(resp) if resp.status.is_ok() => {
            state.net_profile = String::from("public_dhcp");
            state.wifi_pass_input.clear();
            let _ = bus.call(&rbus_req("net", "dhcp", "service:net", Vec::new()));
            refresh_net_status(bus, state);
            state.status_line = format!(
                "{} '{ssid_owned}'",
                tr(state.lang, "Conectado a Wi-Fi", "Connected to Wi-Fi")
            );
        }
        _ => {
            refresh_net_status(bus, state);
            state.status_line = String::from(tr(
                state.lang,
                "No se pudo conectar (revisa la contrasena >= 8 caracteres o estado del Wi-Fi)",
                "Wi-Fi connect failed (check passphrase >= 8 chars or Wi-Fi status)",
            ));
        }
    }
}

pub(crate) fn disconnect_wifi_network(bus: &mut impl WizardBus, state: &mut WizardState) {
    let _ = bus.call(&rbus_req(
        "net",
        "wifi_disconnect",
        "service:net",
        Vec::new(),
    ));
    refresh_net_status(bus, state);
    state.status_line = String::from(tr(state.lang, "Wi-Fi desconectado", "Wi-Fi disconnected"));
}

pub(crate) fn sync_shell_theme(bus: &mut impl WizardBus, state: &mut WizardState) {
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
    if !theme_from_shell
        && let Ok(resp) = bus.call(&rbus_req("ui", "theme", "service:ui", Vec::new()))
        && resp.status.is_ok()
        && let Some(t) = resp.payload.get("theme").and_then(Value::as_str)
    {
        snap.dark = !t.eq_ignore_ascii_case("light");
    }
    state.theme = String::from(if snap.dark { "dark" } else { "light" });
    state.shell_theme = snap;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_edition_defaults_disable_ai_and_render_preserved_target_conf() {
        let mut desktop = WizardState::default();
        assert!(desktop.app_ai);
        desktop.apply_edition_defaults(
            "format=rustic-edition-v1\nprofile=desktop\nai_local=0\nassistant=0\n",
        );
        assert!(!desktop.app_ai);
        assert_eq!(desktop.profile, "custom");
        let rendered = desktop.render_target_edition_conf();
        assert!(rendered.contains("format=rustic-edition-v1\n"));
        assert!(rendered.contains("profile=desktop\n"));
        assert!(rendered.contains("assistant=0\n"));
        assert!(rendered.contains("allow_ai_reinstall_on_upgrade=0\n"));

        // Round-tripping rendered target conf onto a fresh wizard keeps AI disabled.
        let mut roundtrip = WizardState::default();
        roundtrip.apply_edition_defaults(&rendered);
        assert!(!roundtrip.app_ai);

        // Explicit assistant=0 disables AI even if profile is intelligence.
        let mut opt_out = WizardState::default();
        opt_out.apply_edition_defaults(
            "format=rustic-edition-v1\nprofile=intelligence\nassistant=0\n",
        );
        assert!(!opt_out.app_ai);

        // Intelligence profile with assistant enabled preserves app_ai=true.
        let mut intel = WizardState {
            app_ai: false,
            ..WizardState::default()
        };
        intel.apply_edition_defaults(
            "format=rustic-edition-v1\nprofile=intelligence\nassistant=1\n",
        );
        assert!(intel.app_ai);
        assert!(
            intel
                .render_target_edition_conf()
                .contains("profile=intelligence\n")
        );

        // Unknown edition format does not mutate existing defaults.
        let mut bad_fmt = WizardState::default();
        bad_fmt.apply_edition_defaults("format=invalid-v9\nprofile=desktop\nassistant=0\n");
        assert!(bad_fmt.app_ai);
    }
}
