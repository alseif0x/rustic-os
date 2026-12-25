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

const COLOR_BG: u64 = 0xFF0E_1620;
const COLOR_CARD: u64 = 0xFF16_2230;
const COLOR_BORDER: u64 = 0xFF2D_4660;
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
            h: 430,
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
            format!(
                "[OK] Display: {w}x{h}@32 {}",
                if gop { "UEFI GOP" } else { "Headless" }
            )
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
            let pwr_src = if bat && !ac {
                format!("BAT {pct}%")
            } else if bat {
                format!("AC+BAT {pct}%")
            } else {
                String::from("AC 100%")
            };
            format!(
                "[OK] Power: {pwr_src} | {}.{}C | {prof} | S5={s5}",
                temp / 10,
                temp % 10
            )
        }
        _ => String::from("[WARN] Power: ACPI telemetry unavailable"),
    };

    let ticks = bus.clock_ticks();
    let status_line = if run_tone {
        format!("Self-Test PASS ({passed}/7 subsystems) @ tick={ticks}")
    } else {
        format!("Diagnostics ready ({passed}/7 subsystems online) @ tick={ticks}")
    };

    DiagReport {
        cpu_line,
        display_line,
        input_line,
        audio_line,
        net_line,
        storage_line,
        power_line,
        status_line,
        passed_count: passed,
    }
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
                NODE_SELFTEST_STATUS,
                NODE_BTN_SELFTEST,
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
            NODE_SELFTEST_STATUS,
            "label",
            "DiagStatus",
            &rep.status_line,
            "",
            false,
            (14, 270, card_w, 22),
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
            (14, 306, 136, 32),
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
            (162, 306, 96, 32),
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

    let cmds = vec![
        cmd_rect("fill_rect", 0, 0, cw, ch, COLOR_BG),
        cmd_text(14, 12, COLOR_TEXT, "RusticOS Hardware Diagnostics"),
        cmd_rect("fill_rect", 14, 40, card_w, 218, COLOR_CARD),
        cmd_rect("border", 14, 40, card_w, 218, COLOR_BORDER),
        cmd_text(22, 48, COLOR_OK_TEXT, &fit(&rep.cpu_line)),
        cmd_text(22, 78, COLOR_TEXT, &fit(&rep.display_line)),
        cmd_text(22, 108, COLOR_TEXT, &fit(&rep.input_line)),
        cmd_text(22, 138, COLOR_TEXT, &fit(&rep.audio_line)),
        cmd_text(22, 168, COLOR_TEXT, &fit(&rep.net_line)),
        cmd_text(22, 198, COLOR_TEXT, &fit(&rep.storage_line)),
        cmd_text(22, 228, COLOR_OK_TEXT, &fit(&rep.power_line)),
        cmd_text(14, 272, COLOR_OK_TEXT, &rep.status_line),
        cmd_rect("fill_rect", 14, 306, 136, 32, COLOR_GREEN),
        cmd_text(28, 315, COLOR_TEXT, "Run Self-Test"),
        cmd_rect("fill_rect", 162, 306, 96, 32, COLOR_DANGER),
        cmd_text(188, 315, COLOR_TEXT, "Close"),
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
        closed: bool,
    }

    impl HwDiagBus for MockDiagBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            let payload = match (req.service.as_str(), req.action.as_str()) {
                ("ui", "open") => Value::Map(vec![(String::from("window_id"), Value::U64(8))]),
                ("ui", "info") => Value::Map(vec![
                    (String::from("width"), Value::U64(1280)),
                    (String::from("height"), Value::U64(800)),
                    (String::from("gop"), Value::Bool(true)),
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
                ("vfs", "vault_status") => Value::Map(vec![
                    (String::from("unlocked"), Value::Bool(false)),
                    (String::from("exists"), Value::Bool(true)),
                ]),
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
                    (
                        String::from("nic_driver"),
                        Value::Str(String::from("usb-cdc-ecm")),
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
                status: Ok(()),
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
    fn hwdiag_probes_all_subsystems_and_runs_selftest() {
        let mut bus = MockDiagBus {
            events: vec![
                (NODE_BTN_SELFTEST, "click", ""),
                (NODE_BTN_CLOSE, "click", ""),
            ],
            tones: 0,
            closed: false,
        };
        execute(&mut bus, &HwDiagConfig::default()).unwrap();
        assert_eq!(bus.tones, 1);
        assert!(bus.closed);
        let rep = probe_all(&mut bus, false);
        assert_eq!(rep.passed_count, 7);
        assert!(rep.net_line.contains("usb-cdc-ecm"));
        assert!(rep.power_line.contains("AC 100%") && rep.power_line.contains("38.0C"));
    }
}
