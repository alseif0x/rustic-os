// SPDX-License-Identifier: Apache-2.0
//! OTA channel configuration (`/etc/pkg/ota.conf`) and custom-port egress helpers for `/bin/store.elf`.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{RBusError, Value};

use super::{
    StoreBus, StoreState, apply_slots_payload, err_detail, parse_https_url, rbus_req, refresh_slots,
};

pub const DEFAULT_PUBLIC_REPO_URL: &str =
    "https://github.com/alseif0x/rustic-os/releases/latest/download/index.sig";
pub const DEFAULT_LAN_REPO_URL: &str = "https://ota.rustic.local:8443/repo/index.sig";
pub const OTA_CONF_PATH: &str = "/etc/pkg/ota.conf";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OtaConfig {
    pub channel: String,
    pub public_repo_url: String,
    pub lan_repo_url: String,
    pub lan_repo_ip: String,
    pub auto_check: bool,
    pub auto_confirm: bool,
}

impl Default for OtaConfig {
    fn default() -> Self {
        Self {
            channel: String::from("public"),
            public_repo_url: String::from(DEFAULT_PUBLIC_REPO_URL),
            lan_repo_url: String::from(DEFAULT_LAN_REPO_URL),
            lan_repo_ip: String::new(),
            auto_check: false,
            auto_confirm: false,
        }
    }
}

fn parse_flag(raw: &str) -> bool {
    let v = raw.trim();
    v == "1" || v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("yes")
}

/// Parses `/etc/pkg/ota.conf` key=value lines into an [`OtaConfig`].
pub fn parse_ota_conf(raw: &str) -> OtaConfig {
    let mut cfg = OtaConfig::default();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "channel" => {
                cfg.channel = if val.eq_ignore_ascii_case("lan") {
                    String::from("lan")
                } else {
                    String::from("public")
                };
            }
            "repo_url" if !val.is_empty() => cfg.public_repo_url = String::from(val),
            "lan_url" if !val.is_empty() => cfg.lan_repo_url = String::from(val),
            "lan_ip" => cfg.lan_repo_ip = String::from(val),
            "auto_check" => cfg.auto_check = parse_flag(val),
            "auto_confirm" => cfg.auto_confirm = parse_flag(val),
            _ => {}
        }
    }
    cfg
}

/// Reads and parses `/etc/pkg/ota.conf` via `vfs.read` (read-only grant on `/etc/pkg`).
pub fn load_ota_conf(bus: &mut impl StoreBus) -> Option<OtaConfig> {
    let resp = bus
        .call(&rbus_req(
            "vfs",
            "read",
            OTA_CONF_PATH,
            vec![(
                String::from("path"),
                Value::Str(String::from(OTA_CONF_PATH)),
            )],
        ))
        .ok()?;
    if resp.status.is_err() {
        return None;
    }
    let content = resp.payload.get("content").and_then(Value::as_str)?;
    Some(parse_ota_conf(content))
}

/// Infers `"lan"` vs `"public"` when a caller passes an explicit `repo=` / `ip=` override.
pub fn infer_channel_for_explicit_repo(repo_url: &str, repo_ip: &str) -> &'static str {
    if !repo_ip.is_empty() {
        return "lan";
    }
    if let Some((host, port, _)) = parse_https_url(repo_url)
        && (port != 443
            || host.ends_with(".local")
            || host.eq_ignore_ascii_case("localhost")
            || host == "127.0.0.1")
    {
        return "lan";
    }
    "public"
}

/// Issues a best-effort `net.allow_egress` rule before contacting a non-443 or IP-pinned OTA server.
pub fn ensure_custom_ota_egress(bus: &mut impl StoreBus, repo_url: &str, repo_ip: &str) {
    let Some((host, port, _)) = parse_https_url(repo_url) else {
        return;
    };
    if port == 443 && repo_ip.is_empty() {
        return;
    }
    let mut args = vec![
        (String::from("protocol"), Value::Str(String::from("https"))),
        (String::from("host"), Value::Str(host)),
        (String::from("port"), Value::U64(port)),
    ];
    if !repo_ip.is_empty() {
        args.push((String::from("ip"), Value::Str(String::from(repo_ip))));
    }
    let _ = bus.call(&rbus_req("net", "allow_egress", "service:net", args));
}

/// Live progress snapshot for an asynchronous background OTA job (`pkg.ota_start` / `pkg.ota_poll`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OtaJobProgress {
    pub active: bool,
    pub job_id: u64,
    pub state: String,
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub percent: u64,
    pub pkg_name: String,
    pub target_version: String,
    pub error: String,
}

fn fmt_mib_tenths(bytes: u64) -> String {
    let tenths = (bytes.saturating_mul(10).saturating_add(1_048_576 / 2)) / 1_048_576;
    format!("{}.{}", tenths / 10, tenths % 10)
}

impl OtaJobProgress {
    /// Updates progress fields from a `pkg.ota_start` / `pkg.ota_poll` / `pkg.ota_cancel` payload.
    /// Returns `false` if the payload does not contain a `"state"` string.
    pub fn apply_payload(&mut self, payload: &Value) -> bool {
        let Some(state) = payload.get("state").and_then(Value::as_str) else {
            return false;
        };
        self.state = String::from(state);
        if let Some(id) = payload.get("job_id").and_then(Value::as_u64) {
            self.job_id = id;
        }
        if let Some(dl) = payload.get("downloaded_bytes").and_then(Value::as_u64) {
            self.downloaded_bytes = dl;
        }
        if let Some(total) = payload.get("total_bytes").and_then(Value::as_u64) {
            self.total_bytes = total;
        }
        if let Some(pct) = payload.get("percent").and_then(Value::as_u64) {
            self.percent = pct.min(100);
        } else if self.total_bytes > 0 {
            self.percent = self
                .downloaded_bytes
                .saturating_mul(100)
                .checked_div(self.total_bytes)
                .unwrap_or(0)
                .min(100);
        }
        if let Some(pkg) = payload.get("pkg_name").and_then(Value::as_str) {
            self.pkg_name = String::from(pkg);
        }
        if let Some(ver) = payload
            .get("target_version")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                payload
                    .get("os_version")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
            })
        {
            self.target_version = String::from(ver);
        }
        self.error = payload
            .get("error")
            .and_then(Value::as_str)
            .map(String::from)
            .unwrap_or_default();

        let done = payload
            .get("done")
            .and_then(Value::as_bool)
            .unwrap_or(matches!(state, "done" | "failed" | "cancelled"));
        let running = payload
            .get("running")
            .and_then(Value::as_bool)
            .unwrap_or(!done && matches!(state, "downloading" | "verifying" | "installing"));
        self.active =
            running && !done && !matches!(state, "idle" | "done" | "failed" | "cancelled");
        true
    }

    /// Formats a compact human-readable progress label for the status bar and progress header.
    pub fn format_progress_label(&self) -> String {
        let pct = self.percent.min(100);
        match self.state.as_str() {
            "downloading" => {
                if self.total_bytes >= 1_048_576 || self.downloaded_bytes >= 1_048_576 {
                    if self.total_bytes > 0 {
                        format!(
                            "Downloading {} / {} MiB ({pct}%)",
                            fmt_mib_tenths(self.downloaded_bytes),
                            fmt_mib_tenths(self.total_bytes),
                        )
                    } else {
                        format!(
                            "Downloading {} MiB...",
                            fmt_mib_tenths(self.downloaded_bytes),
                        )
                    }
                } else if self.total_bytes >= 1024 || self.downloaded_bytes >= 1024 {
                    if self.total_bytes > 0 {
                        format!(
                            "Downloading {} / {} KiB ({pct}%)",
                            self.downloaded_bytes / 1024,
                            self.total_bytes.div_ceil(1024),
                        )
                    } else {
                        format!("Downloading {} KiB...", self.downloaded_bytes / 1024)
                    }
                } else if self.total_bytes > 0 {
                    format!(
                        "Downloading {} / {} B ({pct}%)",
                        self.downloaded_bytes, self.total_bytes
                    )
                } else {
                    format!("Downloading... ({pct}%)")
                }
            }
            "verifying" => String::from("Verifying..."),
            "installing" => String::from("Installing..."),
            "done" => String::from("OTA installed — Reboot Now"),
            "cancelled" => String::from("OTA update cancelled"),
            "failed" => {
                if self.error.is_empty() {
                    String::from("OTA install failed")
                } else {
                    format!("OTA install failed: {}", self.error)
                }
            }
            other => format!("OTA {other} ({pct}%)"),
        }
    }

    /// Returns a clamped `0..=100` visual progress bar percentage.
    pub fn bar_percent(&self) -> u8 {
        match self.state.as_str() {
            "verifying" if self.percent == 0 => 92,
            "installing" if self.percent == 0 => 96,
            "done" => 100,
            _ => self.percent.min(100) as u8,
        }
    }
}

/// Outcome of attempting to start an asynchronous background OTA job via `pkg.ota_start`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AsyncOtaStart {
    Started,
    Unsupported,
    Failed,
}

fn finalize_ota_success(bus: &mut impl StoreBus, state: &mut StoreState, payload: &Value) {
    apply_slots_payload(payload, &mut state.slots);
    let reboot_required = payload
        .get("reboot_required")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let esp_flashed = payload
        .get("esp_flashed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let target_slot = payload
        .get("boot_pending_slot")
        .and_then(Value::as_str)
        .filter(|s| matches!(*s, "A" | "B"))
        .or_else(|| {
            payload
                .get("boot_active_slot")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            payload
                .get("active_slot")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        })
        .map(String::from)
        .unwrap_or_else(|| state.slots.active_slot.clone());
    refresh_slots(bus, state);
    if reboot_required || esp_flashed {
        state.slots.reboot_required = true;
    }
    state.slots.update_available = false;
    state.ota_job.active = false;
    state.status_is_error = false;
    if reboot_required || esp_flashed {
        state.status_line = format!("OTA installed to Slot {target_slot} — Reboot Now");
    } else {
        state.status_line = format!(
            "OTA installed to Slot {target_slot} (v{}) — confirm health or rollback!",
            state.slots.active_version
        );
    }
}

fn apply_ota_job_status(bus: &mut impl StoreBus, state: &mut StoreState, payload: &Value) -> bool {
    if !state.ota_job.apply_payload(payload) {
        return false;
    }
    if state.ota_job.active {
        state.status_is_error = false;
        state.status_line = state.ota_job.format_progress_label();
        return true;
    }
    match state.ota_job.state.as_str() {
        "done" => finalize_ota_success(bus, state, payload),
        "failed" => {
            state.status_is_error = true;
            state.status_line = state.ota_job.format_progress_label();
        }
        "cancelled" => {
            state.status_is_error = false;
            state.status_line = String::from("OTA update cancelled");
        }
        _ => {}
    }
    true
}

/// Attempts `pkg.ota_start` for an HTTPS or local `.rpkg` upgrade, returning [`AsyncOtaStart::Unsupported`]
/// when the broker does not implement async OTA jobs so callers can fall back transparently.
pub(super) fn try_start_async_ota(
    bus: &mut impl StoreBus,
    state: &mut StoreState,
    args: Vec<(String, Value)>,
) -> AsyncOtaStart {
    match bus.call(&rbus_req("pkg", "ota_start", "service:pkg", args)) {
        Ok(resp) if resp.status.is_ok() => {
            if apply_ota_job_status(bus, state, &resp.payload) {
                AsyncOtaStart::Started
            } else {
                AsyncOtaStart::Unsupported
            }
        }
        Ok(resp)
            if matches!(
                resp.status,
                Err(RBusError::NotFound | RBusError::Unsupported)
            ) =>
        {
            AsyncOtaStart::Unsupported
        }
        Ok(resp) => {
            state.ota_job.active = false;
            state.status_is_error = true;
            state.status_line = format!(
                "OTA install failed: {}",
                err_detail(&resp, resp.status.err().unwrap_or(RBusError::Invalid))
            );
            AsyncOtaStart::Failed
        }
        Err(RBusError::NotFound | RBusError::Unsupported) => AsyncOtaStart::Unsupported,
        Err(_) => {
            state.ota_job.active = false;
            state.status_is_error = true;
            state.status_line = String::from("OTA install IPC error");
            AsyncOtaStart::Failed
        }
    }
}

/// Polls `pkg.ota_poll` for an active background OTA job and returns `true` when UI state changed.
pub(super) fn poll_active_ota_job(bus: &mut impl StoreBus, state: &mut StoreState) -> bool {
    if !state.ota_job.active {
        return false;
    }
    let prev_job = state.ota_job.clone();
    let prev_status = state.status_line.clone();
    match bus.call(&rbus_req("pkg", "ota_poll", "service:pkg", Vec::new())) {
        Ok(resp) if resp.status.is_ok() => {
            if !apply_ota_job_status(bus, state, &resp.payload) {
                state.ota_job.active = false;
            }
        }
        Ok(resp) => {
            state.ota_job.active = false;
            state.status_is_error = true;
            state.status_line = format!(
                "OTA poll failed: {}",
                err_detail(&resp, resp.status.err().unwrap_or(RBusError::Invalid))
            );
        }
        Err(_) => {
            state.ota_job.active = false;
            state.status_is_error = true;
            state.status_line = String::from("OTA poll IPC error");
        }
    }
    state.ota_job != prev_job || state.status_line != prev_status
}

/// Attaches to an already-running background OTA job on App Store startup (best-effort).
pub(super) fn sync_existing_ota_job(bus: &mut impl StoreBus, state: &mut StoreState) {
    if let Ok(resp) = bus.call(&rbus_req("pkg", "ota_poll", "service:pkg", Vec::new()))
        && resp.status.is_ok()
        && resp.payload.get("running").and_then(Value::as_bool) == Some(true)
    {
        let _ = apply_ota_job_status(bus, state, &resp.payload);
    }
}

/// Invokes `pkg.ota_cancel` when the user clicks the Cancel button during an active OTA job.
pub(super) fn cancel_ota_upgrade(bus: &mut impl StoreBus, state: &mut StoreState) {
    match bus.call(&rbus_req("pkg", "ota_cancel", "service:pkg", Vec::new())) {
        Ok(resp) if resp.status.is_ok() => {
            let _ = state.ota_job.apply_payload(&resp.payload);
            state.ota_job.active = false;
            state.status_is_error = false;
            state.status_line = String::from("OTA update cancelled");
        }
        Ok(resp) => {
            state.status_is_error = true;
            state.status_line = format!(
                "OTA cancel failed: {}",
                err_detail(&resp, resp.status.err().unwrap_or(RBusError::Invalid))
            );
        }
        Err(_) => {
            state.status_is_error = true;
            state.status_line = String::from("OTA cancel IPC error");
        }
    }
}
