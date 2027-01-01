// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Hardware Diagnostics state machine and semantic scene renderer.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};
use rustic_sdk::ui_kit::{
    ShellThemeSnapshot, parse_shell_config, query_shell_config_request, query_theme_request,
};

pub use crate::scene::build_scene;

pub const NODE_WINDOW: u64 = 0;
pub const NODE_HEADING: u64 = 1;
pub const NODE_DISPLAY: u64 = 2;
pub const NODE_INPUT: u64 = 3;
pub const NODE_AUDIO: u64 = 4;
pub const NODE_NET: u64 = 5;
pub const NODE_STORAGE: u64 = 6;
pub const NODE_SELFTEST_STATUS: u64 = 7;
pub const NODE_BTN_SELFTEST: u64 = 8;
pub const NODE_BTN_CLOSE: u64 = 9;
pub const NODE_CPU: u64 = 10;
pub const NODE_POWER: u64 = 11;
pub const NODE_BTN_EXPORT_USB: u64 = 12;
pub const NODE_WIFI: u64 = 13;
pub const NODE_TPM: u64 = 14;
pub const NODE_BTN_REFRESH: u64 = 15;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HwDiagConfig {
    pub x: u64,
    pub y: u64,
    pub w: u64,
    pub h: u64,
    pub max_idle_polls: u64,
}

impl Default for HwDiagConfig {
    fn default() -> Self {
        Self {
            x: 96,
            y: 56,
            w: 600,
            h: 460,
            max_idle_polls: 0,
        }
    }
}

impl HwDiagConfig {
    pub fn parse(raw: &str) -> Self {
        let mut cfg = Self::default();
        for tok in raw.split_whitespace() {
            if let Some((k, v)) = tok.split_once('=')
                && let Ok(n) = v.parse::<u64>()
            {
                match k {
                    "win_x" => cfg.x = n,
                    "win_y" => cfg.y = n,
                    "win_w" => cfg.w = n.clamp(322, 3842),
                    "win_h" => cfg.h = n.clamp(275, 2195),
                    "max_polls" => cfg.max_idle_polls = n,
                    _ => {}
                }
            }
        }
        cfg
    }
}

pub trait HwDiagBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError>;
    fn clock_ticks(&self) -> u64;
    fn sleep_briefly(&mut self);
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiagReport {
    pub shell_theme: ShellThemeSnapshot,
    pub cpu_line: String,
    pub display_line: String,
    pub input_line: String,
    pub audio_line: String,
    pub net_line: String,
    pub storage_line: String,
    pub power_line: String,
    pub wifi_line: String,
    pub tpm_line: String,
    pub status_line: String,
    pub passed_count: u32,
}

impl DiagReport {
    /// Updates the live Aurora Forge Dark/Light + Accent snapshot.
    pub fn set_shell_theme(&mut self, snap: ShellThemeSnapshot) {
        self.shell_theme = snap;
    }

    /// Returns the active [`ShellThemeSnapshot`].
    pub fn effective_shell_theme(&self) -> ShellThemeSnapshot {
        self.shell_theme.clone()
    }
}

fn query_live_theme(bus: &mut impl HwDiagBus) -> ShellThemeSnapshot {
    let mut snap = ShellThemeSnapshot::default();
    let mut got_theme = false;
    if let Ok(resp) = bus.call(&query_shell_config_request())
        && resp.status.is_ok()
        && resp.payload.as_map().is_some()
    {
        got_theme = resp.payload.get("theme").and_then(Value::as_str).is_some();
        snap = parse_shell_config(&resp.payload);
    }
    if !got_theme
        && let Ok(resp) = bus.call(&query_theme_request())
        && resp.status.is_ok()
        && let Some(t) = resp.payload.get("theme").and_then(Value::as_str)
    {
        snap.dark = !t.eq_ignore_ascii_case("light");
        got_theme = true;
    }
    if !got_theme
        && let Ok(resp) = bus.call(&rbus_req(
            "session",
            "status",
            "service:session",
            Vec::new(),
        ))
        && resp.status.is_ok()
        && let Some(t) = resp.payload.get("theme").and_then(Value::as_str)
    {
        snap.dark = !t.eq_ignore_ascii_case("light");
    }
    snap
}

fn sync_live_theme(bus: &mut impl HwDiagBus, rep: &mut DiagReport) -> bool {
    let next = query_live_theme(bus);
    let changed = next != rep.shell_theme;
    rep.set_shell_theme(next);
    changed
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

pub fn probe_all(bus: &mut impl HwDiagBus, run_tone: bool) -> DiagReport {
    let mut passed = 0u32;

    let cpu_id = rustic_sdk::cpuid::detect();
    let cpu_line = {
        passed += 1;
        format!("[OK] CPU: {}", cpu_id.summary_line())
    };

    let display_line = match bus.call(&rbus_req("ui", "info", "service:ui", Vec::new())) {
        Ok(r) if r.status.is_ok() => {
            passed += 1;
            let w = r.payload.get("width").and_then(Value::as_u64).unwrap_or(0);
            let h = r.payload.get("height").and_then(Value::as_u64).unwrap_or(0);
            let gop = r
                .payload
                .get("gop")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let backend = r
                .payload
                .get("backend")
                .and_then(Value::as_str)
                .unwrap_or(if gop { "UEFI GOP" } else { "Headless" });
            let hz = r
                .payload
                .get("vsync_hz")
                .and_then(Value::as_u64)
                .unwrap_or(60);
            format!("[OK] Display: {w}x{h}@32 {backend} ({hz}Hz)")
        }
        _ => String::from("[FAIL] Display: ui.info unavailable"),
    };

    let input_line = match bus.call(&rbus_req("ui", "cursor", "service:ui", Vec::new())) {
        Ok(r) if r.status.is_ok() => {
            passed += 1;
            let devs = r
                .payload
                .get("input_devices")
                .or_else(|| r.payload.get("devices"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let evs = r
                .payload
                .get("events_received")
                .or_else(|| r.payload.get("events"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            format!("[OK] Input: {devs} HID/VirtIO device(s), {evs} events")
        }
        _ => String::from("[FAIL] Input: ui.cursor unavailable"),
    };

    let audio_line = {
        let tone_ok = if run_tone {
            bus.call(&rbus_req(
                "audio",
                "tone",
                "service:audio",
                vec![
                    (String::from("freq_hz"), Value::U64(523)),
                    (String::from("duration_ms"), Value::U64(30)),
                ],
            ))
            .is_ok_and(|r| r.status.is_ok())
        } else {
            true
        };
        match bus.call(&rbus_req("audio", "info", "service:audio", Vec::new())) {
            Ok(r) if r.status.is_ok() && tone_ok => {
                passed += 1;
                let streams = r
                    .payload
                    .get("streams")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let rate = r
                    .payload
                    .get("sample_rate")
                    .and_then(Value::as_u64)
                    .unwrap_or(48_000);
                let tones = r.payload.get("tones").and_then(Value::as_u64).unwrap_or(0);
                format!("[OK] Audio: VirtIO-Snd {streams} streams @ {rate}Hz (tones={tones})")
            }
            _ => String::from("[WARN] Audio: no VirtIO Sound device attached"),
        }
    };

    let power_resp = bus.call(&rbus_req("sys", "power_info", "service:sys", Vec::new()));
    let nic_drv = power_resp
        .as_ref()
        .ok()
        .filter(|r| r.status.is_ok())
        .and_then(|r| r.payload.get("nic_driver").and_then(Value::as_str))
        .filter(|s| !s.is_empty() && *s != "none")
        .map(String::from);

    let net_line = match bus.call(&rbus_req("net", "info", "service:net", Vec::new())) {
        Ok(r) if r.status.is_ok() => {
            passed += 1;
            let ip = r
                .payload
                .get("ip")
                .and_then(Value::as_str)
                .unwrap_or("none");
            let mac = r
                .payload
                .get("mac")
                .and_then(Value::as_str)
                .unwrap_or("n/a");
            match nic_drv {
                Some(drv) => format!("[OK] Network: {drv} IP={ip} MAC={mac}"),
                None => format!("[OK] Network: IP={ip} MAC={mac}"),
            }
        }
        _ => String::from("[WARN] Network: net-srv offline"),
    };

    let storage_line = match bus.call(&rbus_req("vfs", "vault_status", "/vault", Vec::new())) {
        Ok(r) if r.status.is_ok() => {
            passed += 1;
            let unlocked = r
                .payload
                .get("unlocked")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let exists = r
                .payload
                .get("exists")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            format!(
                "[OK] Storage: RusticFS online | Vault={} (img={})",
                if unlocked { "UNLOCKED" } else { "LOCKED" },
                u8::from(exists)
            )
        }
        _ => String::from("[WARN] Storage: VFS vault probe denied"),
    };

    let power_line = match power_resp {
        Ok(r) if r.status.is_ok() => {
            passed += 1;
            let ac = r
                .payload
                .get("ac_online")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let bat = r
                .payload
                .get("battery_present")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let pct = r
                .payload
                .get("battery_pct")
                .and_then(Value::as_u64)
                .unwrap_or(100);
            let temp = r
                .payload
                .get("temp_deci_c")
                .and_then(Value::as_u64)
                .unwrap_or(380);
            let prof = r
                .payload
                .get("pm_profile")
                .and_then(Value::as_str)
                .unwrap_or("Desktop");
            let s5 = u8::from(
                r.payload
                    .get("has_s5")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            );
            let ec_live = u8::from(
                r.payload
                    .get("ec_live")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            );
            let pwr_src = if bat && !ac {
                format!("BAT {pct}%")
            } else if bat {
                format!("AC+BAT {pct}%")
            } else {
                String::from("AC 100%")
            };
            format!(
                "[OK] Power: {pwr_src} | {}.{}C | {prof} | S5={s5} EC={ec_live}",
                temp / 10,
                temp % 10
            )
        }
        _ => String::from("[WARN] Power: ACPI telemetry unavailable"),
    };

    let wifi_line = match bus.call(&rbus_req("net", "wifi_status", "service:net", Vec::new())) {
        Ok(r) if r.status.is_ok() => {
            passed += 1;
            let vtx = u8::from(
                r.payload
                    .get("vtx_supported")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            );
            let vtd = u8::from(
                r.payload
                    .get("vtd_enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            );
            let vm_run = r
                .payload
                .get("vm_running")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let exits = r
                .payload
                .get("guest_exits")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let backend = r
                .payload
                .get("backend")
                .and_then(Value::as_str)
                .unwrap_or("standby");
            let connected = r
                .payload
                .get("connected")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let ssid = r.payload.get("ssid").and_then(Value::as_str).unwrap_or("");
            let kind = r
                .payload
                .get("guest_kind")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("none");
            let mmio = r
                .payload
                .get("virtio_mmio_exits")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let tx = r
                .payload
                .get("tx_frames")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let rx = r
                .payload
                .get("rx_frames")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if vm_run {
                if kind != "none" {
                    format!(
                        "[OK] DriverVM: {backend} [{kind}] VT-x={vtx} VT-d={vtd} mmio={mmio} tx/rx={tx}/{rx}"
                    )
                } else {
                    let link = if connected && !ssid.is_empty() {
                        ssid
                    } else {
                        "ready"
                    };
                    format!(
                        "[OK] DriverVM: {backend} VT-x={vtx} VT-d={vtd} exits={exits} Wi-Fi={link}"
                    )
                }
            } else {
                format!("[OK] DriverVM: {backend} VT-x={vtx} VT-d={vtd} (standby)")
            }
        }
        _ => String::from("[WARN] DriverVM: net.wifi_status unavailable"),
    };

    let tpm_line = match bus.call(&rbus_req("sys", "tpm_info", "service:sys", Vec::new())) {
        Ok(r) if r.status.is_ok() => {
            passed += 1;
            let hw_present = r
                .payload
                .get("hw_present")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let iface = r
                .payload
                .get("interface")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("none");
            let vendor = r
                .payload
                .get("vendor_id")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let startup = u8::from(
                r.payload
                    .get("startup_ok")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            );
            let pcr0 = r
                .payload
                .get("pcr0_hex")
                .and_then(Value::as_str)
                .unwrap_or("000000000000");
            let pcr0_prefix: String = pcr0.chars().take(12).collect();
            if hw_present {
                format!(
                    "[OK] TPM 2.0: {iface} vendor=0x{vendor:04x} startup={startup} PCR0={pcr0_prefix}..."
                )
            } else {
                format!("[INFO] TPM 2.0: absent (no hw/swtpm) | SW boot-hash={pcr0_prefix}...")
            }
        }
        _ => String::from("[WARN] TPM 2.0: sys.tpm_info unavailable"),
    };

    let ticks = bus.clock_ticks();
    let shell_theme = query_live_theme(bus);
    let status_line = if run_tone {
        format!("Self-Test PASS ({passed}/9 subsystems) @ tick={ticks}")
    } else {
        format!("Diagnostics ready ({passed}/9 subsystems online) @ tick={ticks}")
    };

    DiagReport {
        shell_theme,
        cpu_line,
        display_line,
        input_line,
        audio_line,
        net_line,
        storage_line,
        power_line,
        wifi_line,
        tpm_line,
        status_line,
        passed_count: passed,
    }
}

/// Formats a complete bare-metal hardware diagnostic report for offline inspection
/// and writes it to `/mnt/usb/rustic-hw-report.txt` (falling back to `/tmp/rustic-hw-report.txt`
/// when no FAT32 USB drive is mounted).
pub fn export_diagnostic_report(bus: &mut impl HwDiagBus, rep: &DiagReport) -> String {
    let hw_summary = bus
        .call(&rbus_req("sys", "hw_info", "service:sys", Vec::new()))
        .ok()
        .filter(|r| r.status.is_ok())
        .and_then(|r| {
            r.payload
                .get("hw_summary")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .or_else(|| r.payload.get("summary").and_then(Value::as_str))
                .filter(|s| !s.is_empty())
                .map(String::from)
        })
        .unwrap_or_else(|| String::from("(sys.hw_info unavailable)"));

    let lspci_text = bus
        .call(&rbus_req("sys", "lspci", "service:sys", Vec::new()))
        .ok()
        .filter(|r| r.status.is_ok())
        .and_then(|r| {
            r.payload
                .get("text")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(String::from)
        })
        .unwrap_or_else(|| String::from("(sys.lspci unavailable)"));

    let dmesg_text = bus
        .call(&rbus_req(
            "sys",
            "dmesg",
            "service:sys",
            vec![(String::from("lines"), Value::U64(80))],
        ))
        .ok()
        .filter(|r| r.status.is_ok())
        .and_then(|r| {
            r.payload
                .get("text")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(String::from)
        })
        .unwrap_or_else(|| String::from("(sys.dmesg unavailable)"));

    let ticks = bus.clock_ticks();
    let content = format!(
        "=== RusticOS Bare-Metal Hardware Diagnostic Report ===\n\
         tick={ticks}\n\
         passed={}/9\n\
         {}\n\
         {}\n\
         {}\n\
         {}\n\
         {}\n\
         {}\n\
         {}\n\
         {}\n\
         {}\n\
         --- Hardware Inventory (sys.hw_info) ---\n\
         {}\n\
         --- PCIe Bus Inventory (lspci) ---\n\
         {}\n\
         --- Kernel Boot Log (dmesg) ---\n\
         {}\n",
        rep.passed_count,
        rep.cpu_line,
        rep.display_line,
        rep.input_line,
        rep.audio_line,
        rep.net_line,
        rep.storage_line,
        rep.power_line,
        rep.wifi_line,
        rep.tpm_line,
        hw_summary.trim_end_matches('\n'),
        lspci_text.trim_end_matches('\n'),
        dmesg_text.trim_end_matches('\n'),
    );
    let byte_len = content.len();

    for path in ["/mnt/usb/rustic-hw-report.txt", "/tmp/rustic-hw-report.txt"] {
        let req = rbus_req(
            "vfs",
            "write",
            path,
            vec![(String::from("content"), Value::Str(content.clone()))],
        );
        if let Ok(resp) = bus.call(&req)
            && resp.status.is_ok()
        {
            return format!("Exported report to {path} ({byte_len} bytes)");
        }
    }
    String::from("Export failed: /mnt/usb and /tmp write unavailable")
}

pub fn execute(bus: &mut impl HwDiagBus, cfg: &HwDiagConfig) -> Result<(), &'static str> {
    let open = bus
        .call(&rbus_req(
            "ui",
            "open",
            "service:ui",
            vec![
                (
                    String::from("title"),
                    Value::Str(String::from("Hardware Diagnostics")),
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
    let mut rep = probe_all(bus, false);
    push_scene(bus, window_id, &rep, w, h)?;

    let mut idle_polls = 0u64;
    loop {
        let poll = bus
            .call(&rbus_req(
                "ui",
                "poll_event",
                "service:ui",
                vec![(String::from("window_id"), Value::U64(window_id))],
            ))
            .map_err(|_| "poll_failed")?;
        if poll.status.is_err() {
            break;
        }
        let has_event = poll
            .payload
            .get("has_event")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !has_event {
            idle_polls += 1;
            if idle_polls.is_multiple_of(24) && sync_live_theme(bus, &mut rep) {
                push_scene(bus, window_id, &rep, w, h)?;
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
            continue;
        }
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
            break;
        } else if action == "shell_config_changed" {
            let _ = sync_live_theme(bus, &mut rep);
            push_scene(bus, window_id, &rep, w, h)?;
        } else if action == "resize" {
            if let Some((rw, rh)) = arg.split_once('x')
                && let (Ok(nw), Ok(nh)) = (rw.parse::<u64>(), rh.parse::<u64>())
            {
                w = nw.clamp(320, 3840).saturating_add(2);
                h = nh.clamp(240, 2160).saturating_add(35);
            }
            push_scene(bus, window_id, &rep, w, h)?;
        } else if node_id == NODE_BTN_REFRESH && action == "click" {
            rep = probe_all(bus, false);
            push_scene(bus, window_id, &rep, w, h)?;
        } else if node_id == NODE_BTN_SELFTEST && action == "click" {
            rep = probe_all(bus, true);
            push_scene(bus, window_id, &rep, w, h)?;
        } else if node_id == NODE_BTN_EXPORT_USB && action == "click" {
            rep.status_line = export_diagnostic_report(bus, &rep);
            push_scene(bus, window_id, &rep, w, h)?;
        }
    }
    Ok(())
}

fn push_scene(
    bus: &mut impl HwDiagBus,
    window_id: u64,
    rep: &DiagReport,
    w: u64,
    h: u64,
) -> Result<(), &'static str> {
    let (nodes, cmds) = build_scene(rep, w, h);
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

#[cfg(test)]
#[path = "app_tests.rs"]
mod tests;
