// SPDX-License-Identifier: Apache-2.0
//! Non-blocking Wi-Fi & Bluetooth RBus action handlers for RusticOS Settings.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{RBusError, Value};

use super::net_actions::refresh_network;
use super::wifi_flow::{WifiOpStage, set_tab_status};
use super::{BtDeviceRow, SettingsBus, SettingsState, WifiApRow, rbus_req};

pub(super) fn apply_wifi_aps_from_value(state: &mut SettingsState, payload: &Value) {
    let mut aps = Vec::new();
    if let Some(Value::List(items)) = payload.get("networks") {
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

/// Refreshes Wi-Fi link & driver-domain status ONLY (never triggers live scans or Bluetooth!).
pub fn refresh_wifi_status_only(bus: &mut impl SettingsBus, state: &mut SettingsState) {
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
        if let Some(Value::List(items)) = resp.payload.get("saved_ssids") {
            state.wifi_flow.saved_ssids = items
                .iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect();
        }
    }
}

/// Non-blocking refresh of Wi-Fi status and cached APs (NO Bluetooth scan!).
pub fn refresh_wifi(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    refresh_wifi_status_only(bus, state);
    let scan_args = vec![(String::from("cached"), Value::Bool(true))];
    if let Ok(resp) = bus.call(&rbus_req("net", "wifi_scan", "service:net", scan_args))
        && resp.status.is_ok()
    {
        apply_wifi_aps_from_value(state, &resp.payload);
    }
}

pub fn apply_bt_status_payload(state: &mut SettingsState, payload: &Value) {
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

pub fn apply_bt_scan_payload(state: &mut SettingsState, payload: &Value) {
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

/// Non-blocking refresh of Bluetooth status and cached device list (called ONLY on BT tab).
pub fn refresh_bt(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    if let Ok(resp) = bus.call(&rbus_req("net", "bt_status", "service:net", Vec::new()))
        && resp.status.is_ok()
    {
        apply_bt_status_payload(state, &resp.payload);
    }
    let args = vec![(String::from("cached"), Value::Bool(true))];
    if let Ok(resp) = bus.call(&rbus_req("net", "bt_scan", "service:net", args))
        && resp.status.is_ok()
    {
        apply_bt_scan_payload(state, &resp.payload);
    }
}

/// Updates UI stage to `Scanning` BEFORE any RPC for `< 16 ms` visual feedback.
pub fn begin_wifi_scan_ui(state: &mut SettingsState) {
    if !state.wifi_flow.stage.is_connect_active() {
        state.wifi_flow.stage = WifiOpStage::Scanning;
        state.wifi_flow.stage_error.clear();
    }
    set_tab_status(state, String::from("Scanning for Wi-Fi networks..."));
}

/// Starts a non-blocking Wi-Fi scan via `net.wifi_scan_start` (falling back to `net.wifi_scan`
/// only when a legacy mock returns `NotFound`).
pub fn start_wifi_scan_rpc(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    match bus.call(&rbus_req(
        "net",
        "wifi_scan_start",
        "service:net",
        Vec::new(),
    )) {
        Ok(r) if r.status.is_ok() => {
            let done = r
                .payload
                .get("done")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let running = r
                .payload
                .get("running")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let job_id = r.payload.get("job_id").and_then(Value::as_u64).unwrap_or(1);
            if running && !done {
                state.wifi_flow.active_scan_job = job_id;
                state.wifi_flow.poll_tick_accum = 0;
            } else {
                state.wifi_flow.active_scan_job = 0;
                apply_wifi_aps_from_value(state, &r.payload);
                state.wifi_flow.wifi_page = 0;
                if state.wifi_flow.stage == WifiOpStage::Scanning {
                    state.wifi_flow.stage = WifiOpStage::Idle;
                }
                set_tab_status(
                    state,
                    format!("Wi-Fi scan found {} network(s)", state.wifi_aps.len()),
                );
            }
        }
        Ok(r) if r.status == Err(RBusError::NotFound) => {
            // Legacy mock fallback.
            refresh_wifi_status_only(bus, state);
            if let Ok(sr) = bus.call(&rbus_req("net", "wifi_scan", "service:net", Vec::new()))
                && sr.status.is_ok()
            {
                apply_wifi_aps_from_value(state, &sr.payload);
            }
            if state.wifi_flow.stage == WifiOpStage::Scanning {
                state.wifi_flow.stage = WifiOpStage::Idle;
            }
            set_tab_status(
                state,
                format!("Wi-Fi scan found {} network(s)", state.wifi_aps.len()),
            );
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| r.status.err().map_or("failed", |e| e.as_str()));
            if state.wifi_flow.stage == WifiOpStage::Scanning {
                state.wifi_flow.stage = WifiOpStage::Failed;
                state.wifi_flow.stage_error = String::from(detail);
            }
            set_tab_status(state, format!("Wi-Fi scan rejected: {detail}"));
        }
        Err(_) => {
            if state.wifi_flow.stage == WifiOpStage::Scanning {
                state.wifi_flow.stage = WifiOpStage::Idle;
            }
            set_tab_status(state, String::from("Wi-Fi scan IPC error"));
        }
    }
}

/// Validates input and updates UI stage to `[1/4 Authenticating]` BEFORE any RPC.
pub fn begin_wifi_connect_ui(state: &mut SettingsState) -> bool {
    let ssid = state.wifi_ssid_input.trim();
    if ssid.is_empty() {
        set_tab_status(state, String::from("Select or enter a Wi-Fi SSID first"));
        return false;
    }
    state.wifi_flow.active_ssid = String::from(ssid);
    state.wifi_flow.stage = WifiOpStage::Authenticating;
    state.wifi_flow.progress_pct = 25;
    state.wifi_flow.stage_error.clear();
    let msg = format!("[1/4] Connecting to '{ssid}'...");
    set_tab_status(state, msg);
    true
}

/// Starts a non-blocking Wi-Fi connect + autoconfig job via `net.wifi_connect_start`.
/// Never clears `wifi_pass_input` on failure so the user can edit a typo!
pub fn start_wifi_connect_rpc(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    let ssid = state.wifi_ssid_input.trim();
    if ssid.is_empty() {
        return;
    }
    let ssid_owned = String::from(ssid);
    let mut args = vec![
        (String::from("ssid"), Value::Str(ssid_owned.clone())),
        (String::from("auto_dhcp"), Value::Bool(true)),
        (String::from("auto_public_web"), Value::Bool(true)),
        (
            String::from("save_profile"),
            Value::Bool(state.wifi_flow.save_profile),
        ),
    ];
    if !state.wifi_pass_input.is_empty() {
        args.push((
            String::from("passphrase"),
            Value::Str(state.wifi_pass_input.clone()),
        ));
    }
    match bus.call(&rbus_req(
        "net",
        "wifi_connect_start",
        "service:net",
        args.clone(),
    )) {
        Ok(r) if r.status.is_ok() => {
            let job_id = r.payload.get("job_id").and_then(Value::as_u64).unwrap_or(1);
            let stage = WifiOpStage::from_wire(
                r.payload
                    .get("stage")
                    .and_then(Value::as_str)
                    .unwrap_or("authenticating"),
            );
            state.wifi_flow.stage = stage;
            state.wifi_flow.progress_pct = r
                .payload
                .get("progress_pct")
                .and_then(Value::as_u64)
                .unwrap_or(25);
            if stage == WifiOpStage::Connected {
                state.wifi_flow.active_connect_job = 0;
                state.wifi_pass_input.clear();
                refresh_wifi_status_only(bus, state);
                refresh_network(bus, state);
                set_tab_status(state, format!("Connected to Wi-Fi '{ssid_owned}'"));
            } else if stage == WifiOpStage::Failed {
                state.wifi_flow.active_connect_job = 0;
                let err = r
                    .payload
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("failed");
                state.wifi_flow.stage_error = String::from(err);
                set_tab_status(state, format!("Wi-Fi connect failed: {err}"));
            } else {
                state.wifi_flow.active_connect_job = job_id;
                state.wifi_flow.poll_tick_accum = 0;
            }
        }
        Ok(r) if r.status == Err(RBusError::NotFound) => {
            // Legacy mock fallback (`net.wifi_connect`).
            let mut legacy_args = vec![(String::from("ssid"), Value::Str(ssid_owned.clone()))];
            if !state.wifi_pass_input.is_empty() {
                legacy_args.push((
                    String::from("passphrase"),
                    Value::Str(state.wifi_pass_input.clone()),
                ));
            }
            match bus.call(&rbus_req("net", "wifi_connect", "service:net", legacy_args)) {
                Ok(lr) if lr.status.is_ok() => {
                    state.wifi_pass_input.clear();
                    state.wifi_flow.stage = WifiOpStage::Connected;
                    state.wifi_flow.progress_pct = 100;
                    refresh_wifi(bus, state);
                    refresh_network(bus, state);
                    let status = format!("Connected to Wi-Fi '{}'", state.wifi_ssid);
                    set_tab_status(state, status);
                }
                Ok(lr) => {
                    let detail = lr
                        .payload
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or_else(|| lr.status.err().map_or("failed", |e| e.as_str()));
                    state.wifi_flow.stage = WifiOpStage::Failed;
                    state.wifi_flow.stage_error = String::from(detail);
                    set_tab_status(state, format!("Wi-Fi connect rejected: {detail}"));
                }
                Err(_) => {
                    state.wifi_flow.stage = WifiOpStage::Failed;
                    state.wifi_flow.stage_error = String::from("ipc_error");
                    set_tab_status(state, String::from("Wi-Fi connect IPC error"));
                }
            }
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| r.status.err().map_or("failed", |e| e.as_str()));
            state.wifi_flow.stage = WifiOpStage::Failed;
            state.wifi_flow.stage_error = String::from(detail);
            set_tab_status(state, format!("Wi-Fi connect rejected: {detail}"));
        }
        Err(_) => {
            state.wifi_flow.stage = WifiOpStage::Failed;
            state.wifi_flow.stage_error = String::from("ipc_error");
            set_tab_status(state, String::from("Wi-Fi connect IPC error"));
        }
    }
}

pub fn wifi_connect_cancel(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    let job_id = state.wifi_flow.active_connect_job;
    let _ = bus.call(&rbus_req(
        "net",
        "wifi_connect_cancel",
        "service:net",
        vec![(String::from("job_id"), Value::U64(job_id))],
    ));
    state.wifi_flow.active_connect_job = 0;
    state.wifi_flow.stage = WifiOpStage::Idle;
    state.wifi_flow.progress_pct = 0;
    state.wifi_flow.stage_error.clear();
    refresh_wifi_status_only(bus, state);
    set_tab_status(state, String::from("Wi-Fi connection cancelled"));
}

pub fn wifi_disconnect(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    state.wifi_flow.active_connect_job = 0;
    state.wifi_flow.stage = WifiOpStage::Idle;
    state.wifi_flow.stage_error.clear();
    match bus.call(&rbus_req(
        "net",
        "wifi_disconnect",
        "service:net",
        Vec::new(),
    )) {
        Ok(r) if r.status.is_ok() => {
            refresh_wifi_status_only(bus, state);
            refresh_network(bus, state);
            set_tab_status(state, String::from("Disconnected from Wi-Fi"));
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
            set_tab_status(state, format!("Wi-Fi disconnect failed: {detail}"));
        }
        Err(_) => {
            set_tab_status(state, String::from("Wi-Fi disconnect IPC error"));
        }
    }
}

/// Removes a saved Wi-Fi profile from `/etc/net/wifi.cfg` (and `/etc/sys/wifi.cfg` if present),
/// disconnecting first when forgetting the currently active SSID.
pub fn wifi_forget(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    let target = if !state.wifi_ssid_input.trim().is_empty() {
        String::from(state.wifi_ssid_input.trim())
    } else if state.wifi_connected && !state.wifi_ssid.trim().is_empty() {
        state.wifi_ssid.clone()
    } else {
        set_tab_status(state, String::from("Select a Wi-Fi network to forget"));
        return;
    };

    if state.wifi_connected && state.wifi_ssid == target {
        wifi_disconnect(bus, state);
    }

    for cfg_path in ["/etc/net/wifi.cfg", "/etc/sys/wifi.cfg"] {
        let Ok(resp) = bus.call(&rbus_req(
            "vfs",
            "read",
            cfg_path,
            vec![(String::from("path"), Value::Str(String::from(cfg_path)))],
        )) else {
            continue;
        };
        if resp.status.is_err() {
            continue;
        }
        let raw_opt = match resp.payload.get("content") {
            Some(Value::Str(s)) => Some(s.clone()),
            Some(Value::Bytes(b)) => core::str::from_utf8(b).ok().map(String::from),
            _ => None,
        };
        let Some(raw) = raw_opt else {
            continue;
        };
        let pruned = prune_wifi_cfg_ssid(&raw, &target);
        let _ = bus.call(&rbus_req(
            "vfs",
            "write",
            cfg_path,
            vec![
                (String::from("path"), Value::Str(String::from(cfg_path))),
                (String::from("content"), Value::Str(pruned)),
            ],
        ));
    }

    state.wifi_flow.saved_ssids.retain(|s| s != &target);
    if state.wifi_ssid_input.trim() == target {
        state.wifi_pass_input.clear();
        state.fields.wifi_pass.set_text("");
    }
    set_tab_status(state, format!("Forgot saved Wi-Fi profile '{target}'"));
}

/// Removes `target_ssid` from a `/etc/net/wifi.cfg` / `/etc/sys/wifi.cfg` file while preserving
/// all other saved profiles.
pub(crate) fn prune_wifi_cfg_ssid(raw: &str, target_ssid: &str) -> String {
    let mut remaining_profiles: Vec<String> = Vec::new();
    let mut header_ssid = String::new();
    let mut header_sec = String::from("WPA3-SAE");
    let mut header_ch = String::from("36");
    let mut header_auto = String::from("true");

    for line in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if let Some(v) = line.strip_prefix("ssid=") {
            header_ssid = String::from(v.trim());
        } else if let Some(v) = line.strip_prefix("security=") {
            header_sec = String::from(v.trim());
        } else if let Some(v) = line.strip_prefix("channel=") {
            header_ch = String::from(v.trim());
        } else if let Some(v) = line.strip_prefix("auto_connect=") {
            header_auto = String::from(v.trim());
        } else if let Some(v) = line.strip_prefix("profile=") {
            let ssid = v.split('|').next().map(str::trim).unwrap_or("");
            if !ssid.is_empty() && ssid != target_ssid {
                remaining_profiles.push(String::from(line));
            }
        }
    }

    if header_ssid == target_ssid {
        if let Some(first) = remaining_profiles.first()
            && let Some(rest) = first.strip_prefix("profile=")
        {
            let mut parts = rest.split('|');
            header_ssid = String::from(parts.next().unwrap_or("").trim());
            header_sec = String::from(parts.next().unwrap_or("WPA3-SAE").trim());
            header_ch = String::from(parts.next().unwrap_or("36").trim());
            header_auto = String::from(parts.next().unwrap_or("true").trim());
        } else {
            header_ssid.clear();
        }
    }

    let mut out = String::new();
    if !header_ssid.is_empty() {
        out.push_str(&format!(
            "ssid={header_ssid}\nsecurity={header_sec}\nchannel={header_ch}\nauto_connect={header_auto}\n"
        ));
    }
    for p in remaining_profiles {
        out.push_str(&p);
        out.push('\n');
    }
    out
}

pub fn wifi_restart(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    match bus.call(&rbus_req("net", "wifi_restart", "service:net", Vec::new())) {
        Ok(r) if r.status.is_ok() => {
            let flr = r
                .payload
                .get("flr_performed")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let count = r
                .payload
                .get("restart_count")
                .and_then(Value::as_u64)
                .unwrap_or(state.wifi_restart_count.saturating_add(1));
            refresh_wifi_status_only(bus, state);
            state.wifi_restart_count = state.wifi_restart_count.max(count);
            set_tab_status(
                state,
                format!(
                    "Driver VM restarted (FLR: {}, restarts: {})",
                    if flr { "OK" } else { "skipped" },
                    state.wifi_restart_count
                ),
            );
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
            set_tab_status(state, format!("Driver VM restart rejected: {detail}"));
        }
        Err(_) => {
            set_tab_status(state, String::from("Driver VM restart IPC error"));
        }
    }
}

pub fn bt_scan_start(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    match bus.call(&rbus_req("net", "bt_scan_start", "service:net", Vec::new())) {
        Ok(r) if r.status.is_ok() => {
            let running = r
                .payload
                .get("running")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let done = r
                .payload
                .get("done")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let job_id = r.payload.get("job_id").and_then(Value::as_u64).unwrap_or(1);
            if running && !done {
                state.wifi_flow.active_bt_scan_job = job_id;
                state.wifi_flow.poll_tick_accum = 0;
                set_tab_status(state, String::from("Scanning Bluetooth devices..."));
            } else {
                apply_bt_scan_payload(state, &r.payload);
                set_tab_status(
                    state,
                    format!("BT scan found {} device(s)", state.bt_devices.len()),
                );
            }
        }
        Ok(r) if r.status == Err(RBusError::NotFound) => {
            let args = vec![(String::from("cached"), Value::Bool(false))];
            if let Ok(sr) = bus.call(&rbus_req("net", "bt_scan", "service:net", args))
                && sr.status.is_ok()
            {
                apply_bt_scan_payload(state, &sr.payload);
                set_tab_status(
                    state,
                    format!("BT scan found {} device(s)", state.bt_devices.len()),
                );
            }
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| r.status.err().map_or("failed", |e| e.as_str()));
            set_tab_status(state, format!("BT scan rejected: {detail}"));
        }
        Err(_) => {
            set_tab_status(state, String::from("BT scan IPC error"));
        }
    }
}

pub fn bt_pair(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    let target_addr = if !state.bt_selected_addr.trim().is_empty() {
        String::from(state.bt_selected_addr.trim())
    } else if let Some(first) = state.bt_devices.first() {
        first.addr.clone()
    } else if !state.bt_enabled {
        String::from("00:00:00:00:00:00")
    } else {
        set_tab_status(state, String::from("Select a Bluetooth device first"));
        return;
    };
    let mut args = vec![(String::from("addr"), Value::Str(target_addr.clone()))];
    if let Some(dev) = state.bt_devices.iter().find(|d| d.addr == target_addr)
        && !dev.name.is_empty()
    {
        args.push((String::from("name"), Value::Str(dev.name.clone())));
    }
    match bus.call(&rbus_req("net", "bt_pair", "service:net", args)) {
        Ok(r) if r.status.is_ok() => {
            apply_bt_status_payload(state, &r.payload);
            refresh_bt(bus, state);
            let label = if !state.bt_paired_name.is_empty() {
                state.bt_paired_name.as_str()
            } else if !state.bt_paired_addr.is_empty() {
                state.bt_paired_addr.as_str()
            } else {
                target_addr.as_str()
            };
            let msg = format!("Paired Bluetooth '{}' ({})", label, state.bt_audio_profile);
            set_tab_status(state, msg);
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| r.status.err().map_or("failed", |e| e.as_str()));
            set_tab_status(state, format!("BT pair rejected: {detail}"));
        }
        Err(_) => {
            set_tab_status(state, String::from("BT pair IPC error"));
        }
    }
}

pub fn bt_disconnect(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    let args = if !state.bt_paired_addr.is_empty() {
        vec![(
            String::from("addr"),
            Value::Str(state.bt_paired_addr.clone()),
        )]
    } else {
        Vec::new()
    };
    match bus.call(&rbus_req("net", "bt_disconnect", "service:net", args)) {
        Ok(r) if r.status.is_ok() => {
            apply_bt_status_payload(state, &r.payload);
            refresh_bt(bus, state);
            set_tab_status(state, String::from("Disconnected Bluetooth device"));
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
            set_tab_status(state, format!("BT disconnect failed: {detail}"));
        }
        Err(_) => {
            set_tab_status(state, String::from("BT disconnect IPC error"));
        }
    }
}
