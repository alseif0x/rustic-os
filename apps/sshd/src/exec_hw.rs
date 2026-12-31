// SPDX-License-Identifier: Apache-2.0
//! Hardware diagnostic and control commands for `sshd`: Bluetooth (`bt`),
//! Audio playback/capture (`audio`), and ACPI/HWP/OLED power & brightness (`power`).
//!
//! All RBus requests obey `sshd`'s `ADR-0002` least-privilege capability grants.
#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{RBusError, Value};

use crate::daemon::SshBus;
use crate::exec::{
    ExecOutput, b_flag, err_out, kv, ok_out, rbus_call, rbus_call_typed, s_or, u_or,
};

const MAX_BT_SCAN_POLLS: usize = 160;
const CAPTURE_RESOURCE: &str = "service:audio_capture";

fn format_bt_rssi(dev: &Value) -> String {
    for key in ["rssi_dbm", "rssi"] {
        match dev.get(key) {
            Some(Value::Str(s)) if !s.trim().is_empty() => return String::from(s.trim()),
            Some(Value::U64(n)) => return format!("{n}"),
            _ => {}
        }
    }
    String::from("0")
}

fn format_bt_scan_devices(p: &Value) -> ExecOutput {
    let items = match p.get("devices") {
        Some(Value::List(list)) => list.as_slice(),
        _ => &[],
    };
    let count = p
        .get("count")
        .and_then(Value::as_u64)
        .unwrap_or(items.len() as u64);
    let mut out = format!("bt scan count={count}\n");
    if items.is_empty() {
        out.push_str("  (no Bluetooth devices found)\n");
    } else {
        for d in items {
            let rssi = format_bt_rssi(d);
            let cls = s_or(d, "class", "");
            if cls.is_empty() {
                out.push_str(&format!(
                    "  {} name={} rssi={rssi}dBm paired={}\n",
                    s_or(d, "addr", "00:00:00:00:00:00"),
                    s_or(d, "name", "unknown"),
                    b_flag(d, "paired"),
                ));
            } else {
                out.push_str(&format!(
                    "  {} name={} class={cls} rssi={rssi}dBm paired={}\n",
                    s_or(d, "addr", "00:00:00:00:00:00"),
                    s_or(d, "name", "unknown"),
                    b_flag(d, "paired"),
                ));
            }
        }
    }
    ok_out(out)
}

fn run_bt_scan_fallback(bus: &mut impl SshBus) -> ExecOutput {
    let args = vec![kv("cached", Value::Bool(false))];
    match rbus_call(bus, "net", "bt_scan", "service:net", args) {
        Ok(p) => format_bt_scan_devices(&p),
        Err(err) => err_out(format!("bt scan: {err}\n"), 1),
    }
}

fn cmd_bt_scan(bus: &mut impl SshBus) -> ExecOutput {
    let mut payload = match rbus_call_typed(bus, "net", "bt_scan_start", "service:net", Vec::new())
    {
        Ok(p) => p,
        Err((RBusError::NotFound | RBusError::Unsupported, _)) => {
            return run_bt_scan_fallback(bus);
        }
        Err((_, msg)) => return err_out(format!("bt scan: {msg}\n"), 1),
    };

    let mut done = payload
        .get("done")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let running = payload
        .get("running")
        .and_then(Value::as_bool)
        .unwrap_or(!done);
    if !done && running {
        for _ in 0..MAX_BT_SCAN_POLLS {
            bus.sleep_tick();
            match rbus_call_typed(bus, "net", "bt_scan_poll", "service:net", Vec::new()) {
                Ok(p) => {
                    let poll_done = p.get("done").and_then(Value::as_bool).unwrap_or(false);
                    let poll_running = p
                        .get("running")
                        .and_then(Value::as_bool)
                        .unwrap_or(!poll_done);
                    payload = p;
                    if poll_done || !poll_running {
                        done = true;
                        break;
                    }
                }
                Err((RBusError::NotFound | RBusError::Unsupported, _)) => {
                    return run_bt_scan_fallback(bus);
                }
                Err((_, msg)) => return err_out(format!("bt scan: {msg}\n"), 1),
            }
        }
    } else {
        done = true;
    }

    let err_detail = s_or(&payload, "error", "");
    if !err_detail.is_empty() {
        return err_out(format!("bt scan: {err_detail}\n"), 1);
    }
    if !done {
        return err_out(String::from("bt scan: timed out\n"), 1);
    }
    format_bt_scan_devices(&payload)
}

pub(crate) fn cmd_bt(args: &[String], bus: &mut impl SshBus) -> ExecOutput {
    let sub = args.first().map(String::as_str).unwrap_or("status");
    match sub {
        "status" if args.len() <= 1 => {
            match rbus_call(bus, "net", "bt_status", "service:net", Vec::new()) {
                Ok(p) => ok_out(format!(
                    "bt={} backend={} addr={} audio={} paired={} name={} devices={}\n",
                    b_flag(&p, "enabled"),
                    s_or(&p, "backend", "hci-standby"),
                    s_or(&p, "controller_addr", "00:00:00:00:00:00"),
                    s_or(&p, "audio_profile", "standby"),
                    s_or(&p, "paired_addr", "none"),
                    s_or(&p, "paired_name", "none"),
                    u_or(&p, "devices_count"),
                )),
                Err(err) => err_out(format!("bt: {err}\n"), 1),
            }
        }
        "scan" if args.len() == 1 => cmd_bt_scan(bus),
        "pair" if args.len() >= 2 => {
            let mut req_args = vec![kv("addr", Value::Str(args[1].clone()))];
            if args.len() >= 3 {
                req_args.push(kv("name", Value::Str(args[2..].join(" "))));
            }
            match rbus_call(bus, "net", "bt_pair", "service:net", req_args) {
                Ok(p) => ok_out(format!(
                    "bt paired={} name={} audio={}\n",
                    s_or(&p, "paired_addr", "none"),
                    s_or(&p, "paired_name", "none"),
                    s_or(&p, "audio_profile", "standby"),
                )),
                Err(err) => err_out(format!("bt pair: {err}\n"), 1),
            }
        }
        "disconnect" if args.len() <= 2 => {
            let mut req_args = Vec::new();
            if let Some(addr) = args.get(1) {
                req_args.push(kv("addr", Value::Str(addr.clone())));
            }
            match rbus_call(bus, "net", "bt_disconnect", "service:net", req_args) {
                Ok(p) => ok_out(format!(
                    "bt paired={} audio={}\n",
                    s_or(&p, "paired_addr", "none"),
                    s_or(&p, "audio_profile", "standby"),
                )),
                Err(err) => err_out(format!("bt disconnect: {err}\n"), 1),
            }
        }
        _ => err_out(
            String::from("usage: bt [status|scan|pair <addr> [name]|disconnect [addr]]\n"),
            2,
        ),
    }
}

fn format_capture_line(cap: &Value) -> String {
    let active = u8::from(
        cap.get("active")
            .and_then(Value::as_bool)
            .or_else(|| cap.get("capturing").and_then(Value::as_bool))
            .unwrap_or(false),
    );
    let frames = cap
        .get("frames")
        .and_then(Value::as_u64)
        .or_else(|| cap.get("captured_frames").and_then(Value::as_u64))
        .unwrap_or(0);
    format!(
        "capture hw={} active={active} loopback={} rate={}Hz ch={} avail={}B frames={frames}\n",
        b_flag(cap, "hw_present"),
        b_flag(cap, "loopback"),
        u_or(cap, "sample_rate"),
        u_or(cap, "channels"),
        u_or(cap, "available_bytes"),
    )
}

fn cmd_audio_capture(args: &[String], bus: &mut impl SshBus) -> ExecOutput {
    let sub = args.first().map(String::as_str).unwrap_or("info");
    match sub {
        "info" if args.len() <= 1 => {
            match rbus_call(bus, "audio", "capture_info", CAPTURE_RESOURCE, Vec::new()) {
                Ok(cap) => ok_out(format_capture_line(&cap)),
                Err(err) => err_out(format!("audio capture: {err}\n"), 1),
            }
        }
        "test" if args.len() <= 2 => {
            let mode = args.get(1).map(String::as_str).unwrap_or("mic");
            let loopback = match mode {
                "mic" | "hw" => false,
                "loopback" | "loop" => true,
                _ => {
                    return err_out(
                        String::from("usage: audio capture [info|test [mic|loopback]]\n"),
                        2,
                    );
                }
            };
            let start = match rbus_call(
                bus,
                "audio",
                "capture_start",
                CAPTURE_RESOURCE,
                vec![kv("loopback", Value::Bool(loopback))],
            ) {
                Ok(p) => p,
                Err(err) => return err_out(format!("audio capture start: {err}\n"), 1),
            };
            if loopback {
                let _ = rbus_call(
                    bus,
                    "audio",
                    "tone",
                    "service:audio",
                    vec![
                        kv("freq_hz", Value::U64(440)),
                        kv("duration_ms", Value::U64(40)),
                    ],
                );
            } else {
                for _ in 0..8 {
                    bus.sleep_tick();
                }
            }
            let read_res = rbus_call(
                bus,
                "audio",
                "capture_read",
                CAPTURE_RESOURCE,
                vec![kv("bytes", Value::U64(4096))],
            );
            let _ = rbus_call(bus, "audio", "capture_stop", CAPTURE_RESOURCE, Vec::new());
            match read_res {
                Ok(p) => ok_out(format!(
                    "audio capture test mode={} hw={} bytes={} frames={} peak={} rms={} nonzero={}\n",
                    if loopback { "loopback" } else { "mic" },
                    b_flag(&start, "hw_present"),
                    u_or(&p, "bytes"),
                    u_or(&p, "frames"),
                    u_or(&p, "peak_sample"),
                    u_or(&p, "rms_level"),
                    u_or(&p, "nonzero_samples"),
                )),
                Err(err) => err_out(format!("audio capture read: {err}\n"), 1),
            }
        }
        _ => err_out(
            String::from("usage: audio capture [info|test [mic|loopback]]\n"),
            2,
        ),
    }
}

pub(crate) fn cmd_audio(args: &[String], bus: &mut impl SshBus) -> ExecOutput {
    let sub = args.first().map(String::as_str).unwrap_or("info");
    match sub {
        "info" if args.len() <= 1 => {
            match rbus_call(bus, "audio", "info", "service:audio", Vec::new()) {
                Ok(p) => {
                    let mut out = format!(
                        "audio streams={} out={} vol={}% muted={} rate={}Hz ch={} tones={} frames={}\n",
                        u_or(&p, "streams"),
                        u_or(&p, "output_stream"),
                        u_or(&p, "volume"),
                        b_flag(&p, "muted"),
                        u_or(&p, "sample_rate"),
                        u_or(&p, "channels"),
                        u_or(&p, "tones"),
                        u_or(&p, "frames"),
                    );
                    if let Ok(cap) =
                        rbus_call(bus, "audio", "capture_info", CAPTURE_RESOURCE, Vec::new())
                    {
                        out.push_str(&format_capture_line(&cap));
                    }
                    ok_out(out)
                }
                Err(err) => err_out(format!("audio: {err}\n"), 1),
            }
        }
        "capture" => cmd_audio_capture(&args[1..], bus),
        "vol" | "volume" if args.len() <= 2 => {
            let req_args = match args.get(1) {
                None => Vec::new(),
                Some(raw) => match raw.trim().parse::<u64>() {
                    Ok(v) if v <= 100 => vec![kv("level", Value::U64(v))],
                    _ => return err_out(String::from("usage: audio vol [0..100]\n"), 2),
                },
            };
            match rbus_call(bus, "audio", "volume", "service:audio", req_args) {
                Ok(p) => ok_out(format!("audio vol={}%\n", u_or(&p, "volume"))),
                Err(err) => err_out(format!("audio vol: {err}\n"), 1),
            }
        }
        "mute" if args.len() <= 2 => {
            let req_args = match args.get(1).map(|s| s.trim()) {
                None => Vec::new(),
                Some("on" | "1" | "true") => vec![kv("muted", Value::Bool(true))],
                Some("off" | "0" | "false") => vec![kv("muted", Value::Bool(false))],
                Some(_) => return err_out(String::from("usage: audio mute [on|off]\n"), 2),
            };
            match rbus_call(bus, "audio", "mute", "service:audio", req_args) {
                Ok(p) => ok_out(format!(
                    "audio muted={} vol={}%\n",
                    b_flag(&p, "muted"),
                    u_or(&p, "volume"),
                )),
                Err(err) => err_out(format!("audio mute: {err}\n"), 1),
            }
        }
        "beep" | "tone" if args.len() <= 3 => {
            let mut req_args = Vec::new();
            if let Some(raw_hz) = args.get(1) {
                match raw_hz.trim().parse::<u64>() {
                    Ok(hz) if (60..=8000).contains(&hz) => {
                        req_args.push(kv("freq_hz", Value::U64(hz)))
                    }
                    _ => {
                        return err_out(
                            String::from("usage: audio beep [60..8000] [10..2000]\n"),
                            2,
                        );
                    }
                }
            }
            if let Some(raw_ms) = args.get(2) {
                match raw_ms.trim().parse::<u64>() {
                    Ok(ms) if (10..=2000).contains(&ms) => {
                        req_args.push(kv("duration_ms", Value::U64(ms)))
                    }
                    _ => {
                        return err_out(
                            String::from("usage: audio beep [60..8000] [10..2000]\n"),
                            2,
                        );
                    }
                }
            }
            match rbus_call(bus, "audio", "tone", "service:audio", req_args) {
                Ok(p) => ok_out(format!(
                    "audio tone freq={}Hz duration={}ms frames={} tones={}\n",
                    u_or(&p, "freq_hz"),
                    u_or(&p, "duration_ms"),
                    u_or(&p, "frames"),
                    u_or(&p, "tones"),
                )),
                Err(err) => err_out(format!("audio beep: {err}\n"), 1),
            }
        }
        _ => err_out(
            String::from(
                "usage: audio [info|vol [0..100]|mute [on|off]|beep [hz] [ms]|capture [info|test [mic|loopback]]]\n",
            ),
            2,
        ),
    }
}

pub(crate) fn cmd_power(args: &[String], bus: &mut impl SshBus) -> ExecOutput {
    let sub = args.first().map(String::as_str).unwrap_or("status");
    match sub {
        "status" if args.len() <= 1 => {
            match rbus_call(bus, "sys", "power_info", "service:sys", Vec::new()) {
                Ok(p) => {
                    let deci = u_or(&p, "temp_deci_c");
                    ok_out(format!(
                        "power mode={} ac={} battery={} pct={}% chg={} dis={} temp={}.{}C({}) profile={} nic={} ec={}/{} backlight={}/{}% s3={} hwp={} aml={}\n",
                        s_or(&p, "power_mode", "balanced"),
                        b_flag(&p, "ac_online"),
                        b_flag(&p, "battery_present"),
                        u_or(&p, "battery_pct"),
                        b_flag(&p, "charging"),
                        b_flag(&p, "discharging"),
                        deci / 10,
                        deci % 10,
                        s_or(&p, "temp_source", "acpi-nominal"),
                        s_or(&p, "pm_profile", "Unspecified"),
                        s_or(&p, "nic_driver", "none"),
                        b_flag(&p, "has_ec"),
                        b_flag(&p, "ec_live"),
                        b_flag(&p, "has_backlight"),
                        u_or(&p, "backlight_pct"),
                        b_flag(&p, "has_s3"),
                        b_flag(&p, "hwp_supported"),
                        u_or(&p, "aml_objects"),
                    ))
                }
                Err(err) => err_out(format!("power: {err}\n"), 1),
            }
        }
        "mode" if args.len() <= 2 => {
            let req_args = match args.get(1).map(|s| s.trim()) {
                None => Vec::new(),
                Some(m @ ("powersave" | "balanced" | "performance")) => {
                    vec![kv("mode", Value::Str(String::from(m)))]
                }
                Some(_) => {
                    return err_out(
                        String::from("usage: power mode [powersave|balanced|performance]\n"),
                        2,
                    );
                }
            };
            match rbus_call(bus, "sys", "power_mode", "service:sys", req_args) {
                Ok(p) => ok_out(format!(
                    "power mode={} hwp={}\n",
                    s_or(&p, "mode", "balanced"),
                    b_flag(&p, "hwp_supported"),
                )),
                Err(err) => err_out(format!("power mode: {err}\n"), 1),
            }
        }
        "brightness" | "backlight" if args.len() <= 2 => {
            let req_args = match args.get(1) {
                None => Vec::new(),
                Some(raw) => match raw.trim().parse::<u64>() {
                    Ok(pct) if (15..=100).contains(&pct) => vec![kv("level", Value::U64(pct))],
                    _ => return err_out(String::from("usage: power brightness [15..100]\n"), 2),
                },
            };
            match rbus_call(bus, "sys", "backlight", "service:sys", req_args) {
                Ok(p) => ok_out(format!(
                    "brightness={}% acpi_bl={} compositor_dim={}\n",
                    u_or(&p, "backlight_pct"),
                    b_flag(&p, "has_backlight"),
                    b_flag(&p, "compositor_dimming"),
                )),
                Err(err) => err_out(format!("power brightness: {err}\n"), 1),
            }
        }
        "sleep" if args.len() == 1 => {
            match rbus_call(bus, "sys", "power_sleep", "service:sys", Vec::new()) {
                Ok(p) => ok_out(format!(
                    "sleep mode={} status={} has_s3={} pm1a=0x{:x} dry_run={}\n",
                    s_or(&p, "mode", "s3"),
                    s_or(&p, "status", "unsupported_no_s3"),
                    b_flag(&p, "has_s3"),
                    u_or(&p, "pm1a_port"),
                    b_flag(&p, "dry_run"),
                )),
                Err(err) => err_out(format!("power sleep: {err}\n"), 1),
            }
        }
        _ => err_out(
            String::from(
                "usage: power [status|mode [powersave|balanced|performance]|brightness [15..100]|sleep]\n",
            ),
            2,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::{ExecContext, execute_command_line};
    use rustic_sdk::rbus::{CallRequest, CallResponse};

    struct MockHwBus {
        last_capture_resource: String,
        backlight: u64,
        mode: String,
        paired_addr: String,
    }

    impl MockHwBus {
        fn new() -> Self {
            Self {
                last_capture_resource: String::new(),
                backlight: 100,
                mode: String::from("balanced"),
                paired_addr: String::new(),
            }
        }
    }

    impl SshBus for MockHwBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            let ok = |payload| {
                Ok(CallResponse {
                    status: Ok(()),
                    payload,
                    new_version: None,
                    audit_seq: 1,
                })
            };
            match (req.service.as_str(), req.action.as_str()) {
                ("audio", "info") => ok(Value::Map(vec![
                    kv("streams", Value::U64(1)),
                    kv("output_stream", Value::U64(0)),
                    kv("volume", Value::U64(80)),
                    kv("muted", Value::Bool(false)),
                    kv("sample_rate", Value::U64(48_000)),
                    kv("channels", Value::U64(2)),
                    kv("tones", Value::U64(1)),
                    kv("frames", Value::U64(4_800)),
                ])),
                ("audio", "capture_info") => {
                    self.last_capture_resource = req.resource.clone();
                    ok(Value::Map(vec![
                        kv("hw_present", Value::Bool(true)),
                        kv("active", Value::Bool(false)),
                        kv("loopback", Value::Bool(false)),
                        kv("sample_rate", Value::U64(48_000)),
                        kv("channels", Value::U64(2)),
                        kv("available_bytes", Value::U64(0)),
                        kv("frames", Value::U64(0)),
                    ]))
                }
                ("audio", "capture_start") => {
                    self.last_capture_resource = req.resource.clone();
                    ok(Value::Map(vec![
                        kv("hw_present", Value::Bool(true)),
                        kv("active", Value::Bool(true)),
                    ]))
                }
                ("audio", "capture_read") => ok(Value::Map(vec![
                    kv("bytes", Value::U64(1024)),
                    kv("frames", Value::U64(256)),
                    kv("peak_sample", Value::U64(9000)),
                    kv("rms_level", Value::U64(4200)),
                    kv("nonzero_samples", Value::U64(512)),
                ])),
                ("audio", "capture_stop") | ("audio", "tone") => ok(Value::Map(Vec::new())),
                ("net", "bt_pair") => {
                    self.paired_addr =
                        String::from(req.arg("addr").and_then(Value::as_str).unwrap_or(""));
                    ok(Value::Map(vec![
                        kv("paired_addr", Value::Str(self.paired_addr.clone())),
                        kv("paired_name", Value::Str(String::from("Sony XM5"))),
                        kv("audio_profile", Value::Str(String::from("A2DP/HFP"))),
                    ]))
                }
                ("net", "bt_disconnect") => {
                    self.paired_addr.clear();
                    ok(Value::Map(vec![
                        kv("paired_addr", Value::Str(String::new())),
                        kv("audio_profile", Value::Str(String::from("standby"))),
                    ]))
                }
                ("sys", "power_info") => ok(Value::Map(vec![
                    kv("power_mode", Value::Str(self.mode.clone())),
                    kv("ac_online", Value::Bool(true)),
                    kv("battery_present", Value::Bool(true)),
                    kv("battery_pct", Value::U64(98)),
                    kv("charging", Value::Bool(true)),
                    kv("discharging", Value::Bool(false)),
                    kv("temp_deci_c", Value::U64(475)),
                    kv("temp_source", Value::Str(String::from("cpu-dts"))),
                    kv("pm_profile", Value::Str(String::from("Mobile"))),
                    kv("nic_driver", Value::Str(String::from("driver-vm-wifi"))),
                    kv("has_ec", Value::Bool(true)),
                    kv("ec_live", Value::Bool(true)),
                    kv("has_backlight", Value::Bool(false)),
                    kv("backlight_pct", Value::U64(self.backlight)),
                    kv("has_s3", Value::Bool(true)),
                    kv("hwp_supported", Value::Bool(true)),
                    kv("aml_objects", Value::U64(240)),
                ])),
                ("sys", "power_mode") => {
                    if let Some(m) = req.arg("mode").and_then(Value::as_str) {
                        self.mode = String::from(m);
                    }
                    ok(Value::Map(vec![
                        kv("mode", Value::Str(self.mode.clone())),
                        kv("hwp_supported", Value::Bool(true)),
                    ]))
                }
                ("sys", "backlight") => {
                    if let Some(lvl) = req.arg("level").and_then(Value::as_u64) {
                        self.backlight = lvl;
                    }
                    ok(Value::Map(vec![
                        kv("backlight_pct", Value::U64(self.backlight)),
                        kv("has_backlight", Value::Bool(false)),
                        kv("compositor_dimming", Value::Bool(true)),
                    ]))
                }
                ("sys", "power_sleep") => ok(Value::Map(vec![
                    kv("mode", Value::Str(String::from("s3"))),
                    kv("status", Value::Str(String::from("ready_dry_run"))),
                    kv("has_s3", Value::Bool(true)),
                    kv("pm1a_port", Value::U64(0x1804)),
                    kv("dry_run", Value::Bool(true)),
                ])),
                _ => Ok(CallResponse {
                    status: Err(RBusError::Unsupported),
                    payload: Value::Null,
                    new_version: None,
                    audit_seq: 1,
                }),
            }
        }
        fn is_closed(&self) -> bool {
            false
        }
        fn clock_ticks(&self) -> u64 {
            100
        }
        fn my_pid(&self) -> u64 {
            27
        }
        fn entropy_hint(&self) -> u64 {
            0x42
        }
        fn sleep_tick(&mut self) {}
    }

    #[test]
    fn ssh_hw_audio_capture_bt_pair_and_power_brightness_contracts() {
        let mut bus = MockHwBus::new();
        let mut ctx = ExecContext::new("joe");

        let ai = execute_command_line("audio info", &mut ctx, &mut bus);
        assert_eq!(ai.exit_code, 0);
        assert_eq!(bus.last_capture_resource, "service:audio_capture");
        assert!(ai.stdout.contains("capture hw=1 active=0 loopback=0"));

        let cap = execute_command_line("audio capture test loopback", &mut ctx, &mut bus);
        assert_eq!(cap.exit_code, 0);
        assert!(
            cap.stdout
                .contains("audio capture test mode=loopback hw=1 bytes=1024 frames=256 peak=9000")
        );

        let pair = execute_command_line("bt pair AA:BB:CC:DD:EE:FF Sony XM5", &mut ctx, &mut bus);
        assert_eq!(pair.exit_code, 0);
        assert!(
            pair.stdout
                .contains("bt paired=AA:BB:CC:DD:EE:FF name=Sony XM5 audio=A2DP/HFP")
        );
        let disc = execute_command_line("bt disconnect", &mut ctx, &mut bus);
        assert_eq!(disc.exit_code, 0);
        assert!(disc.stdout.contains("bt paired=none audio=standby"));

        let pw = execute_command_line("power", &mut ctx, &mut bus);
        assert_eq!(pw.exit_code, 0);
        assert!(
            pw.stdout
                .contains("ec=1/1 backlight=0/100% s3=1 hwp=1 aml=240")
        );

        let br = execute_command_line("power brightness 65", &mut ctx, &mut bus);
        assert_eq!(br.exit_code, 0);
        assert_eq!(br.stdout, "brightness=65% acpi_bl=0 compositor_dim=1\n");
        assert_eq!(
            execute_command_line("power brightness 5", &mut ctx, &mut bus).exit_code,
            2
        );

        let pm = execute_command_line("power mode powersave", &mut ctx, &mut bus);
        assert_eq!(pm.stdout, "power mode=powersave hwp=1\n");

        let sl = execute_command_line("power sleep", &mut ctx, &mut bus);
        assert!(
            sl.stdout
                .contains("status=ready_dry_run has_s3=1 pm1a=0x1804")
        );
    }
}
