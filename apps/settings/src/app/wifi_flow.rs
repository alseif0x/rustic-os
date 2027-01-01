// SPDX-License-Identifier: Apache-2.0
//! Non-blocking Wi-Fi / DHCP / Bluetooth UI state machine, AP sorting & pagination,
//! passphrase visibility toggle, per-tab status scoping, and 100 ms async poll ticker.

use alloc::{format, string::String, vec::Vec};
use rustic_sdk::rbus::Value;

use super::net_actions::refresh_network;
use super::wifi_actions::{
    apply_bt_scan_payload, apply_wifi_aps_from_value, refresh_wifi_status_only,
};
use super::{SettingsBus, SettingsState, SettingsTab, WifiApRow, rbus_req};

/// Number of `execute()` idle ticks between non-blocking `*_poll` calls (~100 ms at 100 Hz).
pub const ASYNC_POLL_INTERVAL_TICKS: u64 = 10;

/// Progressive UI state for Wi-Fi scanning and the 4-stage post-connect pipeline.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WifiOpStage {
    #[default]
    Idle,
    Scanning,
    Authenticating,
    ObtainingIp,
    ConfiguringFirewall,
    LoadingTrust,
    Connected,
    Failed,
}

impl WifiOpStage {
    pub fn from_wire(raw: &str) -> Self {
        match raw.trim() {
            "authenticating" => Self::Authenticating,
            "obtaining_ip" => Self::ObtainingIp,
            "configuring_firewall" => Self::ConfiguringFirewall,
            "loading_trust" => Self::LoadingTrust,
            "connected" => Self::Connected,
            "failed" => Self::Failed,
            _ => Self::Idle,
        }
    }

    pub const fn is_connect_active(self) -> bool {
        matches!(
            self,
            Self::Authenticating
                | Self::ObtainingIp
                | Self::ConfiguringFirewall
                | Self::LoadingTrust
        )
    }

    pub const fn step_num(self) -> u8 {
        match self {
            Self::Authenticating => 1,
            Self::ObtainingIp => 2,
            Self::ConfiguringFirewall | Self::LoadingTrust => 3,
            Self::Connected => 4,
            _ => 0,
        }
    }
}

/// Async operation tracking, pagination, passphrase visibility, focus requests,
/// and per-tab status isolation owned by [`SettingsState`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WifiFlowState {
    pub stage: WifiOpStage,
    pub progress_pct: u64,
    pub active_ssid: String,
    pub stage_error: String,
    pub active_scan_job: u64,
    pub active_connect_job: u64,
    pub active_bt_scan_job: u64,
    pub active_dhcp_job: u64,
    pub dhcp_running: bool,
    pub poll_tick_accum: u64,
    pub wifi_page: usize,
    pub net_rules_page: usize,
    pub show_passphrase: bool,
    pub save_profile: bool,
    pub auto_scan_triggered: bool,
    pub saved_ssids: Vec<String>,
    pub focus_request_node: Option<u64>,
    pub tab_status: [String; 9],
}

impl Default for WifiFlowState {
    fn default() -> Self {
        Self {
            stage: WifiOpStage::Idle,
            progress_pct: 0,
            active_ssid: String::new(),
            stage_error: String::new(),
            active_scan_job: 0,
            active_connect_job: 0,
            active_bt_scan_job: 0,
            active_dhcp_job: 0,
            dhcp_running: false,
            poll_tick_accum: 0,
            wifi_page: 0,
            net_rules_page: 0,
            show_passphrase: false,
            save_profile: true,
            auto_scan_triggered: false,
            saved_ssids: Vec::new(),
            focus_request_node: None,
            tab_status: core::array::from_fn(|_| String::from("Ready")),
        }
    }
}

impl WifiFlowState {
    pub const fn has_active_job(&self) -> bool {
        self.active_scan_job != 0
            || self.active_connect_job != 0
            || self.active_bt_scan_job != 0
            || self.active_dhcp_job != 0
    }

    pub fn is_saved_ssid(&self, ssid: &str) -> bool {
        self.saved_ssids.iter().any(|s| s == ssid)
    }

    pub fn request_focus(&mut self, node_id: u64) {
        self.focus_request_node = Some(node_id);
    }

    pub fn clear_focus_request(&mut self) {
        self.focus_request_node = None;
    }

    pub fn banner_text(&self) -> String {
        let target = if self.active_ssid.is_empty() {
            "Wi-Fi"
        } else {
            self.active_ssid.as_str()
        };
        match self.stage {
            WifiOpStage::Idle => String::new(),
            WifiOpStage::Scanning => String::from("Scanning nearby Wi-Fi networks..."),
            WifiOpStage::Authenticating => {
                format!("[1/4 Authenticating] Connecting to '{target}'...")
            }
            WifiOpStage::ObtainingIp => {
                format!("[2/4 Obtaining IP] Acquiring DHCP lease on '{target}'...")
            }
            WifiOpStage::ConfiguringFirewall => {
                String::from("[3/4 Firewall & DNS] Configuring public_web & DNS...")
            }
            WifiOpStage::LoadingTrust => {
                String::from("[3/4 Firewall & TLS] Loading TLS root CA bundle...")
            }
            WifiOpStage::Connected => {
                format!("[4/4 Connected] Connected to '{target}' — Ready")
            }
            WifiOpStage::Failed => {
                let err = humanize_wifi_error(&self.stage_error);
                format!("Connect failed ({target}): {err}")
            }
        }
    }
}

pub const fn tab_index(tab: SettingsTab) -> usize {
    match tab {
        SettingsTab::Appearance => 0,
        SettingsTab::General => 1,
        SettingsTab::Users => 2,
        SettingsTab::Network => 3,
        SettingsTab::Wifi => 4,
        SettingsTab::Bluetooth => 5,
        SettingsTab::Hardware => 6,
        SettingsTab::Compat => 7,
        SettingsTab::Updates => 8,
    }
}

/// Switches `state.active_tab` while saving the previous tab's status message and
/// restoring the destination tab's own scoped status message.
pub fn switch_tab_scoped(state: &mut SettingsState, next: SettingsTab) {
    let cur_idx = tab_index(state.active_tab);
    state.wifi_flow.tab_status[cur_idx] = state.status_line.clone();
    state.active_tab = next;
    let next_idx = tab_index(next);
    state.status_line = state.wifi_flow.tab_status[next_idx].clone();
}

/// Updates `status_line` for the currently active tab.
pub fn set_tab_status(state: &mut SettingsState, msg: String) {
    let idx = tab_index(state.active_tab);
    state.wifi_flow.tab_status[idx] = msg.clone();
    state.status_line = msg;
}

/// Translates machine-readable broker/agent error codes into clear stage-specific UX text.
pub fn humanize_wifi_error(raw: &str) -> &str {
    let s = raw.trim();
    match s {
        "" => "unknown error",
        "wrong_key" | "WRONG_KEY" | "passphrase_required" => "Wrong passphrase",
        "auth_failed" | "AUTH-REJECT" | "wifi_auth_failed" => "Authentication rejected",
        "timeout" | "dhcp_timeout" => "Router did not respond to DHCP",
        "driver_vm_rpc_timeout" => "Driver VM timed out",
        "wifi_driver_vm_inactive" => "Wi-Fi Driver VM inactive",
        _ => s,
    }
}

pub fn parse_rssi_i64(raw: &str) -> i64 {
    raw.trim().parse::<i64>().unwrap_or(-100)
}

/// Returns Wi-Fi APs sorted Connected-first, then strongest RSSI descending, then SSID.
pub fn sorted_wifi_aps(aps: &[WifiApRow], connected: bool, connected_ssid: &str) -> Vec<WifiApRow> {
    let mut out = aps.to_vec();
    out.sort_by(|a, b| {
        let a_conn = connected && !connected_ssid.is_empty() && a.ssid == connected_ssid;
        let b_conn = connected && !connected_ssid.is_empty() && b.ssid == connected_ssid;
        b_conn
            .cmp(&a_conn)
            .then_with(|| parse_rssi_i64(&b.rssi_dbm).cmp(&parse_rssi_i64(&a.rssi_dbm)))
            .then_with(|| a.ssid.cmp(&b.ssid))
    });
    out
}

pub const fn total_pages(len: usize, per_page: usize) -> usize {
    if len == 0 || per_page == 0 {
        1
    } else {
        len.div_ceil(per_page)
    }
}

/// Advances all active non-blocking async jobs (`wifi_scan_poll`, `wifi_connect_poll`,
/// `dhcp_poll`, `bt_scan_poll`) by one non-blocking poll step. Returns `true` when UI
/// state changed and needs a repaint.
pub fn poll_active_async_jobs(bus: &mut impl SettingsBus, state: &mut SettingsState) -> bool {
    let mut dirty = false;

    if state.wifi_flow.active_scan_job != 0 {
        let job_id = state.wifi_flow.active_scan_job;
        if let Ok(resp) = bus.call(&rbus_req(
            "net",
            "wifi_scan_poll",
            "service:net",
            alloc::vec![(String::from("job_id"), Value::U64(job_id))],
        )) && resp.status.is_ok()
        {
            let done = resp
                .payload
                .get("done")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let running = resp
                .payload
                .get("running")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if done || !running {
                state.wifi_flow.active_scan_job = 0;
                apply_wifi_aps_from_value(state, &resp.payload);
                state.wifi_flow.wifi_page = 0;
                let err = resp
                    .payload
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !err.is_empty() {
                    if state.wifi_flow.stage == WifiOpStage::Scanning {
                        state.wifi_flow.stage = WifiOpStage::Failed;
                        state.wifi_flow.stage_error = String::from(err);
                    }
                    set_tab_status(state, format!("Wi-Fi scan error: {err}"));
                } else {
                    if state.wifi_flow.stage == WifiOpStage::Scanning {
                        state.wifi_flow.stage = WifiOpStage::Idle;
                    }
                    set_tab_status(
                        state,
                        format!("Wi-Fi scan found {} network(s)", state.wifi_aps.len()),
                    );
                }
                dirty = true;
            }
        } else {
            state.wifi_flow.active_scan_job = 0;
            if state.wifi_flow.stage == WifiOpStage::Scanning {
                state.wifi_flow.stage = WifiOpStage::Idle;
            }
            dirty = true;
        }
    }

    if state.wifi_flow.active_connect_job != 0 {
        let job_id = state.wifi_flow.active_connect_job;
        if let Ok(resp) = bus.call(&rbus_req(
            "net",
            "wifi_connect_poll",
            "service:net",
            alloc::vec![(String::from("job_id"), Value::U64(job_id))],
        )) && resp.status.is_ok()
        {
            let stage_str = resp
                .payload
                .get("stage")
                .and_then(Value::as_str)
                .unwrap_or("idle");
            let next_stage = WifiOpStage::from_wire(stage_str);
            let pct = resp
                .payload
                .get("progress_pct")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let err = resp
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("");
            if next_stage != state.wifi_flow.stage
                || pct != state.wifi_flow.progress_pct
                || err != state.wifi_flow.stage_error
            {
                dirty = true;
            }
            state.wifi_flow.stage = next_stage;
            state.wifi_flow.progress_pct = pct;
            state.wifi_flow.stage_error = String::from(err);

            if next_stage == WifiOpStage::Connected {
                state.wifi_flow.active_connect_job = 0;
                state.wifi_pass_input.clear();
                refresh_wifi_status_only(bus, state);
                refresh_network(bus, state);
                let ip = resp
                    .payload
                    .get("ip")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty() && *s != "0.0.0.0")
                    .unwrap_or(state.net_ip.as_str());
                let ssid = state.wifi_flow.active_ssid.clone();
                set_tab_status(
                    state,
                    format!(
                        "Connected to '{}' | IP {} | FW: {}",
                        ssid, ip, state.net_profile
                    ),
                );
                dirty = true;
            } else if matches!(next_stage, WifiOpStage::Failed | WifiOpStage::Idle) {
                state.wifi_flow.active_connect_job = 0;
                // Do NOT clear `state.wifi_pass_input` on failure so the user can fix a typo!
                refresh_wifi_status_only(bus, state);
                refresh_network(bus, state);
                let msg = format!(
                    "Wi-Fi connect failed: {}",
                    humanize_wifi_error(&state.wifi_flow.stage_error)
                );
                set_tab_status(state, msg);
                dirty = true;
            }
        } else {
            state.wifi_flow.active_connect_job = 0;
            state.wifi_flow.stage = WifiOpStage::Failed;
            state.wifi_flow.stage_error = String::from("ipc_error");
            dirty = true;
        }
    }

    if state.wifi_flow.active_dhcp_job != 0 {
        let job_id = state.wifi_flow.active_dhcp_job;
        if let Ok(resp) = bus.call(&rbus_req(
            "net",
            "dhcp_poll",
            "service:net",
            alloc::vec![(String::from("job_id"), Value::U64(job_id))],
        )) && resp.status.is_ok()
        {
            let done = resp
                .payload
                .get("done")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let running = resp
                .payload
                .get("running")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if done || !running {
                state.wifi_flow.active_dhcp_job = 0;
                state.wifi_flow.dhcp_running = false;
                refresh_network(bus, state);
                let ok = resp
                    .payload
                    .get("dhcp")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if ok {
                    let ip = state.net_ip.clone();
                    set_tab_status(state, format!("DHCP active: IP {ip}"));
                } else {
                    set_tab_status(
                        state,
                        String::from(
                            "DHCP timed out (no router lease — check Wi-Fi or set Static IP)",
                        ),
                    );
                }
                dirty = true;
            }
        } else {
            state.wifi_flow.active_dhcp_job = 0;
            state.wifi_flow.dhcp_running = false;
            dirty = true;
        }
    }

    if state.wifi_flow.active_bt_scan_job != 0 {
        let job_id = state.wifi_flow.active_bt_scan_job;
        if let Ok(resp) = bus.call(&rbus_req(
            "net",
            "bt_scan_poll",
            "service:net",
            alloc::vec![(String::from("job_id"), Value::U64(job_id))],
        )) && resp.status.is_ok()
        {
            let done = resp
                .payload
                .get("done")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let running = resp
                .payload
                .get("running")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if done || !running {
                state.wifi_flow.active_bt_scan_job = 0;
                apply_bt_scan_payload(state, &resp.payload);
                set_tab_status(
                    state,
                    format!("BT scan found {} device(s)", state.bt_devices.len()),
                );
                dirty = true;
            }
        } else {
            state.wifi_flow.active_bt_scan_job = 0;
            dirty = true;
        }
    }

    dirty
}
