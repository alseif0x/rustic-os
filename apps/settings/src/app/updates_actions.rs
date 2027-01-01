// SPDX-License-Identifier: Apache-2.0
//! System Updates & Atomic A/B OTA RBus action handlers (`pkg.slots`, `pkg.check_update`,
//! `pkg.ota_start`, `pkg.ota_poll`, `pkg.ota_cancel`, `pkg.health_confirm`, `pkg.slot_rollback`,
//! `sys.power` reboot).

#![forbid(unsafe_code)]

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::Value;

use super::wifi_flow::set_tab_status;
use super::{SettingsBus, SettingsState, rbus_req};

fn apply_slots_payload(state: &mut SettingsState, payload: &Value) {
    if let Some(s) = payload.get("os_version").and_then(Value::as_str)
        && !s.is_empty()
    {
        state.updates.os_version = String::from(s);
    } else if let Some(s) = payload.get("active_version").and_then(Value::as_str)
        && !s.is_empty()
    {
        state.updates.os_version = String::from(s);
    }
    if let Some(s) = payload.get("active_slot").and_then(Value::as_str) {
        state.updates.active_slot = String::from(s);
    }
    if let Some(s) = payload.get("pending_slot").and_then(Value::as_str) {
        state.updates.pending_slot = String::from(s);
    }
    if let Some(s) = payload.get("boot_active_slot").and_then(Value::as_str) {
        state.updates.boot_active_slot = String::from(s);
    }
    if let Some(s) = payload.get("boot_pending_slot").and_then(Value::as_str) {
        state.updates.boot_pending_slot = String::from(s);
    }
    if let Some(b) = payload.get("health_confirmed").and_then(Value::as_bool) {
        state.updates.health_confirmed = b;
    }
    if let Some(s) = payload.get("rollback_snapshot").and_then(Value::as_str) {
        state.updates.rollback_snapshot = String::from(s);
    }
    if let Some(b) = payload.get("esp_mounted").and_then(Value::as_bool) {
        state.updates.esp_mounted = b;
    }
}

fn apply_ota_status_payload(state: &mut SettingsState, payload: &Value) -> bool {
    let prev_state = state.updates.ota_state.clone();
    let prev_pct = state.updates.ota_percent;
    let prev_run = state.updates.ota_running;

    if let Some(st) = payload.get("state").and_then(Value::as_str) {
        state.updates.ota_state = String::from(st);
    }
    if let Some(r) = payload.get("running").and_then(Value::as_bool) {
        state.updates.ota_running = r;
    }
    if let Some(p) = payload.get("percent").and_then(Value::as_u64) {
        state.updates.ota_percent = p.min(100);
    }
    if let Some(d) = payload.get("downloaded_bytes").and_then(Value::as_u64) {
        state.updates.ota_downloaded_bytes = d;
    }
    if let Some(t) = payload.get("total_bytes").and_then(Value::as_u64) {
        state.updates.ota_total_bytes = t;
    }
    if let Some(err) = payload.get("error").and_then(Value::as_str) {
        state.updates.ota_error = String::from(err);
    }
    if let Some(rb) = payload.get("reboot_required").and_then(Value::as_bool) {
        state.updates.reboot_required = rb;
    }
    apply_slots_payload(state, payload);

    prev_state != state.updates.ota_state
        || prev_pct != state.updates.ota_percent
        || prev_run != state.updates.ota_running
}

/// Refreshes A/B slot state (`pkg.slots`) and live background OTA job status (`pkg.ota_poll`).
pub fn refresh_updates(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    if let Ok(resp) = bus.call(&rbus_req("pkg", "slots", "service:pkg", Vec::new()))
        && resp.status.is_ok()
    {
        apply_slots_payload(state, &resp.payload);
    }
    if let Ok(resp) = bus.call(&rbus_req("pkg", "ota_poll", "service:pkg", Vec::new()))
        && resp.status.is_ok()
    {
        let _ = apply_ota_status_payload(state, &resp.payload);
    }
}

/// Queries the signed OTA repository index via `("pkg", "check_update")`.
pub fn check_for_updates(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    let host = state.updates.ota_host.trim();
    if host.is_empty() {
        set_tab_status(state, String::from("Enter an OTA repository host first"));
        return;
    }
    let host_owned = String::from(host);
    match bus.call(&rbus_req(
        "pkg",
        "check_update",
        "service:pkg",
        vec![(String::from("host"), Value::Str(host_owned.clone()))],
    )) {
        Ok(resp) if resp.status.is_ok() => {
            state.updates.checked_once = true;
            if let Some(cur) = resp.payload.get("current_version").and_then(Value::as_str)
                && !cur.is_empty()
            {
                state.updates.os_version = String::from(cur);
            }
            let avail = resp
                .payload
                .get("update_available")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let avail_ver = resp
                .payload
                .get("available_version")
                .and_then(Value::as_str)
                .unwrap_or("");
            let size_b = resp
                .payload
                .get("size_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            state.updates.update_available = avail;
            state.updates.available_version = String::from(avail_ver);
            state.updates.available_size_bytes = size_b;
            state.updates.ota_error.clear();
            let msg = if avail {
                format!("Update available: v{avail_ver} ({} KiB)", size_b / 1024)
            } else {
                format!("System is up to date (v{})", state.updates.os_version)
            };
            set_tab_status(state, msg);
        }
        Ok(resp) => {
            let detail = resp
                .payload
                .get("error")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| resp.status.err().map_or("denied", |e| e.as_str()));
            state.updates.ota_error = String::from(detail);
            set_tab_status(state, format!("Update check failed: {detail}"));
        }
        Err(_) => {
            set_tab_status(state, String::from("Update check IPC error"));
        }
    }
}

/// Starts a non-blocking background OTA download/verify/install job via `("pkg", "ota_start")`.
pub fn start_ota_update(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    let host = state.updates.ota_host.trim();
    if host.is_empty() {
        set_tab_status(state, String::from("Enter an OTA repository host first"));
        return;
    }
    let host_owned = String::from(host);
    match bus.call(&rbus_req(
        "pkg",
        "ota_start",
        "service:pkg",
        vec![(String::from("host"), Value::Str(host_owned))],
    )) {
        Ok(resp) if resp.status.is_ok() => {
            let _ = apply_ota_status_payload(state, &resp.payload);
            let msg = if state.updates.ota_state == "done" {
                String::from("System update staged — reboot to apply")
            } else {
                format!(
                    "OTA {} ({}%)",
                    state.updates.ota_state, state.updates.ota_percent
                )
            };
            set_tab_status(state, msg);
        }
        Ok(resp) => {
            let detail = resp
                .payload
                .get("error")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| resp.status.err().map_or("denied", |e| e.as_str()));
            state.updates.ota_error = String::from(detail);
            set_tab_status(state, format!("OTA start rejected: {detail}"));
        }
        Err(_) => {
            set_tab_status(state, String::from("OTA start IPC error"));
        }
    }
}

/// Polls an in-flight OTA job by one bounded step via `("pkg", "ota_poll")`.
pub fn poll_ota_update(bus: &mut impl SettingsBus, state: &mut SettingsState) -> bool {
    if !state.updates.ota_running {
        return false;
    }
    match bus.call(&rbus_req("pkg", "ota_poll", "service:pkg", Vec::new())) {
        Ok(resp) if resp.status.is_ok() => {
            let changed = apply_ota_status_payload(state, &resp.payload);
            if !state.updates.ota_running {
                if state.updates.ota_state == "done" {
                    set_tab_status(
                        state,
                        String::from("System update applied — reboot to boot new slot"),
                    );
                } else if state.updates.ota_state == "failed" {
                    let err = state.updates.ota_error.clone();
                    set_tab_status(state, format!("OTA failed: {err}"));
                } else if state.updates.ota_state == "cancelled" {
                    set_tab_status(state, String::from("OTA update cancelled"));
                }
                return true;
            }
            changed
        }
        _ => {
            state.updates.ota_running = false;
            true
        }
    }
}

/// Cancels an active OTA download/verification job via `("pkg", "ota_cancel")`.
pub fn cancel_ota_update(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    match bus.call(&rbus_req("pkg", "ota_cancel", "service:pkg", Vec::new())) {
        Ok(resp) if resp.status.is_ok() => {
            let _ = apply_ota_status_payload(state, &resp.payload);
            state.updates.ota_running = false;
            set_tab_status(state, String::from("OTA update cancelled"));
        }
        Ok(resp) => {
            let detail = resp
                .payload
                .get("error")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| resp.status.err().map_or("failed", |e| e.as_str()));
            set_tab_status(state, format!("OTA cancel rejected: {detail}"));
        }
        Err(_) => {
            set_tab_status(state, String::from("OTA cancel IPC error"));
        }
    }
}

/// Confirms active boot slot health via `("pkg", "health_confirm")`.
pub fn confirm_slot_health(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    match bus.call(&rbus_req(
        "pkg",
        "health_confirm",
        "service:pkg",
        Vec::new(),
    )) {
        Ok(resp) if resp.status.is_ok() => {
            apply_slots_payload(state, &resp.payload);
            state.updates.health_confirmed = true;
            set_tab_status(
                state,
                format!("Slot {} marked healthy", state.updates.active_slot),
            );
        }
        Ok(resp) => {
            let detail = resp
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("failed");
            set_tab_status(state, format!("Health confirm rejected: {detail}"));
        }
        Err(_) => {
            set_tab_status(state, String::from("Health confirm IPC error"));
        }
    }
}

/// Rolls back the A/B system slot via `("pkg", "slot_rollback")`.
pub fn rollback_slot(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    match bus.call(&rbus_req("pkg", "slot_rollback", "service:pkg", Vec::new())) {
        Ok(resp) if resp.status.is_ok() => {
            apply_slots_payload(state, &resp.payload);
            state.updates.reboot_required = true;
            set_tab_status(
                state,
                format!(
                    "Rolled back to Slot {} — reboot to complete",
                    state.updates.active_slot
                ),
            );
        }
        Ok(resp) => {
            let detail = resp
                .payload
                .get("error")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| resp.status.err().map_or("failed", |e| e.as_str()));
            set_tab_status(state, format!("Slot rollback rejected: {detail}"));
        }
        Err(_) => {
            set_tab_status(state, String::from("Slot rollback IPC error"));
        }
    }
}

/// Requests a clean ACPI system reboot via `("sys", "power")` (`action: "reboot"`).
pub fn reboot_to_apply(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    match bus.call(&rbus_req(
        "sys",
        "power",
        "service:sys",
        vec![(String::from("action"), Value::Str(String::from("reboot")))],
    )) {
        Ok(resp) if resp.status.is_ok() => {
            set_tab_status(state, String::from("Rebooting system to apply update..."));
        }
        _ => {
            set_tab_status(state, String::from("Reboot request failed"));
        }
    }
}
