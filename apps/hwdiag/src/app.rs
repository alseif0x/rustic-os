// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Hardware Diagnostics state machine and semantic scene renderer.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};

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

const COLOR_BG: u64 = 0xFF0E_1620;
const COLOR_CARD: u64 = 0xFF16_2230;
const COLOR_BORDER: u64 = 0xFF2D_4660;
const COLOR_ACCENT: u64 = 0xFF2E_7AD1;
const COLOR_GREEN: u64 = 0xFF25_7A4F;
const COLOR_DANGER: u64 = 0xFFB8_3B4A;
const COLOR_TEXT: u64 = 0xFFE8_F1FA;
const COLOR_OK_TEXT: u64 = 0xFF6E_E7B7;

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
                    "win_w" => cfg.w = n.clamp(400, 1024),
                    "win_h" => cfg.h = n.clamp(300, 720),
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
    let status_line = if run_tone {
        format!("Self-Test PASS ({passed}/9 subsystems) @ tick={ticks}")
    } else {
        format!("Diagnostics ready ({passed}/9 subsystems online) @ tick={ticks}")
    };

    DiagReport {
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

pub fn build_scene(rep: &DiagReport, w: u64, h: u64) -> (Vec<Value>, Vec<Value>) {
    let cw = w.saturating_sub(4);
    let ch = h.saturating_sub(28);
    let card_w = cw.saturating_sub(28);

    let nodes = vec![
        node(
            NODE_WINDOW,
            "window",
            "HardwareDiagnostics",
            "",
            "",
            false,
            (0, 0, cw, ch),
            &[],
            &[
                NODE_HEADING,
                NODE_CPU,
                NODE_DISPLAY,
                NODE_INPUT,
                NODE_AUDIO,
                NODE_NET,
                NODE_STORAGE,
                NODE_POWER,
                NODE_WIFI,
                NODE_TPM,
                NODE_SELFTEST_STATUS,
                NODE_BTN_SELFTEST,
                NODE_BTN_EXPORT_USB,
                NODE_BTN_CLOSE,
            ],
        ),
        node(
            NODE_HEADING,
            "heading",
            "Title",
            "RusticOS Hardware Diagnostics",
            "",
            false,
            (14, 10, card_w, 22),
            &[],
            &[],
        ),
        node(
            NODE_CPU,
            "label",
            "CpuDiag",
            &rep.cpu_line,
            "",
            false,
            (22, 46, card_w.saturating_sub(16), 22),
            &[],
            &[],
        ),
        node(
            NODE_DISPLAY,
            "label",
            "DisplayDiag",
            &rep.display_line,
            "",
            false,
            (22, 76, card_w.saturating_sub(16), 22),
            &[],
            &[],
        ),
        node(
            NODE_INPUT,
            "label",
            "InputDiag",
            &rep.input_line,
            "",
            false,
            (22, 106, card_w.saturating_sub(16), 22),
            &[],
            &[],
        ),
        node(
            NODE_AUDIO,
            "label",
            "AudioDiag",
            &rep.audio_line,
            "",
            false,
            (22, 136, card_w.saturating_sub(16), 22),
            &[],
            &[],
        ),
        node(
            NODE_NET,
            "label",
            "NetDiag",
            &rep.net_line,
            "",
            false,
            (22, 166, card_w.saturating_sub(16), 22),
            &[],
            &[],
        ),
        node(
            NODE_STORAGE,
            "label",
            "StorageDiag",
            &rep.storage_line,
            "",
            false,
            (22, 196, card_w.saturating_sub(16), 22),
            &[],
            &[],
        ),
        node(
            NODE_POWER,
            "label",
            "PowerDiag",
            &rep.power_line,
            "",
            false,
            (22, 226, card_w.saturating_sub(16), 22),
            &[],
            &[],
        ),
        node(
            NODE_WIFI,
            "label",
            "DriverVmDiag",
            &rep.wifi_line,
            "",
            false,
            (22, 256, card_w.saturating_sub(16), 22),
            &[],
            &[],
        ),
        node(
            NODE_TPM,
            "label",
            "TpmDiag",
            &rep.tpm_line,
            "",
            false,
            (22, 286, card_w.saturating_sub(16), 22),
            &[],
            &[],
        ),
        node(
            NODE_SELFTEST_STATUS,
            "label",
            "DiagStatus",
            &rep.status_line,
            "",
            false,
            (14, 330, card_w, 22),
            &[],
            &[],
        ),
        node(
            NODE_BTN_SELFTEST,
            "button",
            "RunSelfTest",
            "Run Self-Test",
            "",
            false,
            (14, 366, 136, 32),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_EXPORT_USB,
            "button",
            "ExportUsbReport",
            "Export USB Report",
            "",
            false,
            (158, 366, 166, 32),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_CLOSE,
            "button",
            "Close",
            "Close",
            "",
            false,
            (332, 366, 96, 32),
            &["focus", "click"],
            &[],
        ),
    ];

    let max_chars = ((card_w.saturating_sub(16)) / 8).max(20) as usize;
    let fit = |s: &str| -> String {
        if s.chars().count() <= max_chars {
            String::from(s)
        } else {
            let mut o: String = s.chars().take(max_chars.saturating_sub(3)).collect();
            o.push_str("...");
            o
        }
    };

    let tpm_color = if rep.tpm_line.starts_with("[OK]") {
        COLOR_OK_TEXT
    } else {
        COLOR_TEXT
    };
    let cmds = vec![
        cmd_rect("fill_rect", 0, 0, cw, ch, COLOR_BG),
        cmd_text(14, 12, COLOR_TEXT, "RusticOS Hardware Diagnostics"),
        cmd_rect("fill_rect", 14, 40, card_w, 278, COLOR_CARD),
        cmd_rect("border", 14, 40, card_w, 278, COLOR_BORDER),
        cmd_text(22, 48, COLOR_OK_TEXT, &fit(&rep.cpu_line)),
        cmd_text(22, 78, COLOR_TEXT, &fit(&rep.display_line)),
        cmd_text(22, 108, COLOR_TEXT, &fit(&rep.input_line)),
        cmd_text(22, 138, COLOR_TEXT, &fit(&rep.audio_line)),
        cmd_text(22, 168, COLOR_TEXT, &fit(&rep.net_line)),
        cmd_text(22, 198, COLOR_TEXT, &fit(&rep.storage_line)),
        cmd_text(22, 228, COLOR_OK_TEXT, &fit(&rep.power_line)),
        cmd_text(22, 258, COLOR_OK_TEXT, &fit(&rep.wifi_line)),
        cmd_text(22, 288, tpm_color, &fit(&rep.tpm_line)),
        cmd_text(14, 332, COLOR_OK_TEXT, &rep.status_line),
        cmd_rect("fill_rect", 14, 366, 136, 32, COLOR_GREEN),
        cmd_text(28, 375, COLOR_TEXT, "Run Self-Test"),
        cmd_rect("fill_rect", 158, 366, 166, 32, COLOR_ACCENT),
        cmd_text(172, 375, COLOR_TEXT, "Export USB Report"),
        cmd_rect("fill_rect", 332, 366, 96, 32, COLOR_DANGER),
        cmd_text(358, 375, COLOR_TEXT, "Close"),
    ];

    (nodes, cmds)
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
        } else if action == "resize" {
            if let Some((rw, rh)) = arg.split_once('x')
                && let (Ok(nw), Ok(nh)) = (rw.parse::<u64>(), rh.parse::<u64>())
            {
                w = nw.clamp(400, 1024);
                h = nh.clamp(300, 720);
            }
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

    struct MockDiagBus {
        events: Vec<(u64, &'static str, &'static str)>,
        tones: u64,
        usb_mounted: bool,
        tpm_hw_present: bool,
        guest_kind: &'static str,
        virtio_mmio_exits: u64,
        tx_frames: u64,
        rx_frames: u64,
        vmresume_count: u64,
        virtio_mac: &'static str,
        exported_path: String,
        exported_body: String,
        use_legacy_summary_key: bool,
        last_dmesg_lines: Option<u64>,
        closed: bool,
    }

    impl HwDiagBus for MockDiagBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            let mut status = Ok(());
            let payload = match (req.service.as_str(), req.action.as_str()) {
                ("ui", "open") => Value::Map(vec![(String::from("window_id"), Value::U64(8))]),
                ("ui", "info") => Value::Map(vec![
                    (String::from("width"), Value::U64(1280)),
                    (String::from("height"), Value::U64(800)),
                    (String::from("gop"), Value::Bool(true)),
                    (
                        String::from("backend"),
                        Value::Str(String::from("virtio-gpu")),
                    ),
                    (String::from("vsync_hz"), Value::U64(60)),
                ]),
                ("ui", "cursor") => Value::Map(vec![
                    (String::from("devices"), Value::U64(2)),
                    (String::from("events"), Value::U64(12)),
                ]),
                ("audio", "tone") => {
                    self.tones += 1;
                    Value::Map(vec![(String::from("tones"), Value::U64(self.tones))])
                }
                ("audio", "info") => Value::Map(vec![
                    (String::from("streams"), Value::U64(2)),
                    (String::from("sample_rate"), Value::U64(48_000)),
                    (String::from("tones"), Value::U64(self.tones)),
                ]),
                ("net", "info") => Value::Map(vec![
                    (String::from("ip"), Value::Str(String::from("10.0.2.15"))),
                    (
                        String::from("mac"),
                        Value::Str(String::from("52:54:00:12:34:56")),
                    ),
                ]),
                ("net", "wifi_status") => Value::Map(vec![
                    (String::from("vtx_supported"), Value::Bool(true)),
                    (String::from("vtd_enabled"), Value::Bool(true)),
                    (String::from("vm_running"), Value::Bool(true)),
                    (String::from("guest_exits"), Value::U64(12)),
                    (
                        String::from("backend"),
                        Value::Str(String::from("vtx-driver-vm")),
                    ),
                    (String::from("connected"), Value::Bool(false)),
                    (String::from("ssid"), Value::Str(String::new())),
                    (
                        String::from("guest_kind"),
                        Value::Str(String::from(self.guest_kind)),
                    ),
                    (
                        String::from("virtio_mmio_exits"),
                        Value::U64(self.virtio_mmio_exits),
                    ),
                    (String::from("tx_frames"), Value::U64(self.tx_frames)),
                    (String::from("rx_frames"), Value::U64(self.rx_frames)),
                    (
                        String::from("vmresume_count"),
                        Value::U64(self.vmresume_count),
                    ),
                    (
                        String::from("virtio_mac"),
                        Value::Str(String::from(self.virtio_mac)),
                    ),
                ]),
                ("vfs", "vault_status") => Value::Map(vec![
                    (String::from("unlocked"), Value::Bool(false)),
                    (String::from("exists"), Value::Bool(true)),
                ]),
                ("vfs", "write") => {
                    if req.resource.starts_with("/mnt/usb/") && !self.usb_mounted {
                        status = Err(RBusError::NotFound);
                        Value::Null
                    } else {
                        self.exported_path = req.resource.clone();
                        if let Some(Value::Str(s)) = req.arg("content") {
                            self.exported_body = s.clone();
                        } else if let Some(Value::Bytes(raw)) = req.arg("content") {
                            self.exported_body = String::from_utf8_lossy(raw).into_owned();
                        }
                        Value::Map(vec![(String::from("written"), Value::Bool(true))])
                    }
                }
                ("sys", "hw_info") => {
                    let key = if self.use_legacy_summary_key {
                        "summary"
                    } else {
                        "hw_summary"
                    };
                    Value::Map(vec![(
                        String::from(key),
                        Value::Str(String::from("disk=nvme 512MiB\nnic=rtl8125")),
                    )])
                }
                ("sys", "lspci") => Value::Map(vec![
                    (String::from("count"), Value::U64(2)),
                    (
                        String::from("text"),
                        Value::Str(String::from(
                            "00:00.0 8086:29c0 class=06:00:00 [Host Bridge] bar0=none@0x0(0) free\n\
                             00:04.0 144d:a808 class=01:08:02 [NVMe Controller] bar0=mem64@0xfe020000(16K) claimed\n",
                        )),
                    ),
                ]),
                ("sys", "dmesg") => {
                    self.last_dmesg_lines = req.arg("lines").and_then(Value::as_u64);
                    Value::Map(vec![
                        (
                            String::from("text"),
                            Value::Str(String::from(
                                "[boot] RUSTIC SMP 4 CPUs online\n[pcie] enumerated 2 devices\n",
                            )),
                        ),
                        (String::from("bytes"), Value::U64(60)),
                        (String::from("lines"), Value::U64(2)),
                    ])
                }
                ("sys", "power_info") => Value::Map(vec![
                    (String::from("ac_online"), Value::Bool(true)),
                    (String::from("battery_present"), Value::Bool(false)),
                    (String::from("battery_pct"), Value::U64(100)),
                    (String::from("temp_deci_c"), Value::U64(380)),
                    (
                        String::from("pm_profile"),
                        Value::Str(String::from("Desktop")),
                    ),
                    (String::from("has_s5"), Value::Bool(true)),
                    (String::from("ec_live"), Value::Bool(false)),
                    (
                        String::from("nic_driver"),
                        Value::Str(String::from("usb-cdc-ecm")),
                    ),
                ]),
                ("sys", "tpm_info") => Value::Map(vec![
                    (
                        String::from("acpi_present"),
                        Value::Bool(self.tpm_hw_present),
                    ),
                    (String::from("hw_present"), Value::Bool(self.tpm_hw_present)),
                    (
                        String::from("interface"),
                        Value::Str(String::from(if self.tpm_hw_present {
                            "crb"
                        } else {
                            "none"
                        })),
                    ),
                    (
                        String::from("vendor_id"),
                        Value::U64(if self.tpm_hw_present { 0x1014 } else { 0 }),
                    ),
                    (String::from("startup_ok"), Value::Bool(self.tpm_hw_present)),
                    (String::from("pcr0_hw"), Value::Bool(self.tpm_hw_present)),
                    (
                        String::from("pcr0_hex"),
                        Value::Str(String::from(
                            "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
                        )),
                    ),
                ]),
                ("ui", "poll_event") => {
                    if let Some((nid, act, arg)) = self.events.first().copied() {
                        self.events.remove(0);
                        Value::Map(vec![
                            (String::from("has_event"), Value::Bool(true)),
                            (String::from("node_id"), Value::U64(nid)),
                            (String::from("action"), Value::Str(String::from(act))),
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
                status,
                new_version: None,
                payload,
                audit_seq: 1,
            })
        }

        fn clock_ticks(&self) -> u64 {
            500
        }

        fn sleep_briefly(&mut self) {}
    }

    #[test]
    fn hwdiag_probes_all_subsystems_runs_selftest_and_exports_usb_report() {
        let mut bus = MockDiagBus {
            events: vec![
                (NODE_BTN_SELFTEST, "click", ""),
                (NODE_BTN_EXPORT_USB, "click", ""),
                (NODE_BTN_CLOSE, "click", ""),
            ],
            tones: 0,
            usb_mounted: true,
            tpm_hw_present: true,
            guest_kind: "linux-bzimage",
            virtio_mmio_exits: 42,
            tx_frames: 3,
            rx_frames: 5,
            vmresume_count: 18,
            virtio_mac: "52:54:00:79:01:02",
            exported_path: String::new(),
            exported_body: String::new(),
            use_legacy_summary_key: false,
            last_dmesg_lines: None,
            closed: false,
        };
        execute(&mut bus, &HwDiagConfig::default()).unwrap();
        assert_eq!(bus.tones, 1);
        assert!(bus.closed);
        assert_eq!(bus.exported_path, "/mnt/usb/rustic-hw-report.txt");
        assert_eq!(bus.last_dmesg_lines, Some(80));
        assert!(
            bus.exported_body
                .contains("Bare-Metal Hardware Diagnostic Report")
        );
        assert!(bus.exported_body.contains("usb-cdc-ecm"));
        assert!(bus.exported_body.contains("disk=nvme 512MiB"));
        assert!(
            bus.exported_body
                .contains("--- PCIe Bus Inventory (lspci) ---")
        );
        assert!(
            bus.exported_body
                .contains("00:04.0 144d:a808 class=01:08:02 [NVMe Controller]")
        );
        assert!(
            bus.exported_body
                .contains("--- Kernel Boot Log (dmesg) ---")
        );
        assert!(
            bus.exported_body
                .contains("[boot] RUSTIC SMP 4 CPUs online")
        );
        assert!(bus.exported_body.contains(
            "[OK] DriverVM: vtx-driver-vm [linux-bzimage] VT-x=1 VT-d=1 mmio=42 tx/rx=3/5"
        ));
        assert!(
            bus.exported_body
                .contains("[OK] TPM 2.0: crb vendor=0x1014")
        );

        // Legacy fallback: when `sys.hw_info` uses `summary` instead of `hw_summary`, export still succeeds.
        bus.use_legacy_summary_key = true;
        bus.exported_body.clear();
        let legacy_rep = probe_all(&mut bus, false);
        let _ = export_diagnostic_report(&mut bus, &legacy_rep);
        assert!(bus.exported_body.contains("disk=nvme 512MiB"));
        bus.use_legacy_summary_key = false;

        // Without USB mounted, export cleanly falls back to `/tmp/rustic-hw-report.txt`.
        bus.usb_mounted = false;
        bus.exported_path.clear();
        let rep = probe_all(&mut bus, false);
        assert_eq!(rep.passed_count, 9);
        assert!(rep.net_line.contains("usb-cdc-ecm"));
        assert_eq!(
            rep.wifi_line,
            "[OK] DriverVM: vtx-driver-vm [linux-bzimage] VT-x=1 VT-d=1 mmio=42 tx/rx=3/5"
        );
        assert!(rep.power_line.contains("AC 100%") && rep.power_line.contains("38.0C"));
        assert!(
            rep.tpm_line
                .contains("[OK] TPM 2.0: crb vendor=0x1014 startup=1 PCR0=abcdef012345...")
        );
        let (nodes, _) = build_scene(&rep, 600, 460);
        assert!(
            nodes
                .iter()
                .any(|n| n.get("id") == Some(&Value::U64(NODE_TPM)))
        );
        let msg = export_diagnostic_report(&mut bus, &rep);
        assert_eq!(bus.exported_path, "/tmp/rustic-hw-report.txt");
        assert!(msg.contains("/tmp/rustic-hw-report.txt"));

        // Honest degradation when no hardware/swtpm TPM 2.0 is attached and legacy DriverVM kind="none".
        bus.tpm_hw_present = false;
        bus.guest_kind = "none";
        let rep_no_tpm = probe_all(&mut bus, false);
        assert_eq!(rep_no_tpm.passed_count, 9);
        assert_eq!(
            rep_no_tpm.wifi_line,
            "[OK] DriverVM: vtx-driver-vm VT-x=1 VT-d=1 exits=12 Wi-Fi=ready"
        );
        assert!(
            rep_no_tpm
                .tpm_line
                .contains("[INFO] TPM 2.0: absent (no hw/swtpm) | SW boot-hash=abcdef012345...")
        );
    }
}
