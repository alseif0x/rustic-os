// SPDX-License-Identifier: Apache-2.0
//! Network, Wi-Fi/BT, and live process/telemetry diagnostic commands for `sshd`.
//!
//! Every `RBus` request remains strictly bounded by `sshd`'s `ADR-0002` read-only
//! `service:net` and `service:sys` capability grants.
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

const DEFAULT_WIFI_LOG_LINES: usize = 40;
const MAX_WIFI_LOG_LINES: usize = 500;
const DEFAULT_PING_COUNT: usize = 4;
const MAX_PING_COUNT: usize = 8;
const MAX_HTTPS_PREVIEW_BYTES: usize = 512;
const MAX_HTTPS_STREAM_BYTES: u64 = 4 * 1024 * 1024;
const MAX_HTTPS_STREAM_POLLS: usize = 256;
const MAX_BT_SCAN_POLLS: usize = 120;

/// Parsed target tuple for `https <url>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParsedHttpsUrl {
    pub host: String,
    pub port: u16,
    pub path: String,
}

/// Parses an `https://host[:port][/path]` (or bare `host[:port][/path]`) URL cleanly.
pub(crate) fn parse_https_url(raw: &str) -> Result<ParsedHttpsUrl, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("invalid URL");
    }
    let rest = if let Some(after) = trimmed.strip_prefix("https://") {
        after
    } else if trimmed.contains("://") {
        return Err("only https:// URLs are supported");
    } else {
        trimmed
    };

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err("missing host");
    }

    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some(end) = bracketed.find(']') else {
            return Err("invalid IPv6 host");
        };
        let addr = &bracketed[..end];
        if addr.is_empty() {
            return Err("missing host");
        }
        let suffix = &bracketed[end + 1..];
        let port = if suffix.is_empty() {
            443u16
        } else if let Some(p_raw) = suffix.strip_prefix(':') {
            p_raw
                .parse::<u16>()
                .ok()
                .filter(|&p| p != 0)
                .ok_or("invalid port")?
        } else {
            return Err("invalid host authority");
        };
        (addr, port)
    } else if let Some((h, p_raw)) = authority.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return Err("invalid host");
        }
        let port = p_raw
            .parse::<u16>()
            .ok()
            .filter(|&p| p != 0)
            .ok_or("invalid port")?;
        (h, port)
    } else {
        (authority, 443u16)
    };

    if host.is_empty() || host.len() > 253 {
        return Err("invalid host");
    }
    Ok(ParsedHttpsUrl {
        host: String::from(host),
        port,
        path: String::from(path),
    })
}

fn tail_lines(text: &str, max_lines: usize) -> &str {
    if max_lines == 0 || text.is_empty() {
        return text;
    }
    let body = text.strip_suffix('\n').unwrap_or(text);
    if body.is_empty() {
        return text;
    }
    let mut remaining = max_lines;
    for (idx, b) in body.bytes().enumerate().rev() {
        if b == b'\n' {
            remaining -= 1;
            if remaining == 0 {
                return &text[idx + 1..];
            }
        }
    }
    text
}

fn format_safe_preview(bytes: &[u8], max_bytes: usize) -> (String, bool) {
    let truncated = bytes.len() > max_bytes;
    let slice = &bytes[..bytes.len().min(max_bytes)];
    let lossy = String::from_utf8_lossy(slice);
    let mut out = String::with_capacity(lossy.len());
    for ch in lossy.chars() {
        if ch == '\n' || ch == '\t' || (!ch.is_control() && ch != '\u{7f}') {
            out.push(ch);
        } else if ch != '\r' {
            out.push('.');
        }
    }
    (out, truncated)
}

fn is_ipv4_literal(raw: &str) -> bool {
    let mut count = 0usize;
    for part in raw.split('.') {
        if part.is_empty() || part.parse::<u8>().is_err() {
            return false;
        }
        count += 1;
    }
    count == 4
}

fn format_signed_or_str(v: &Value, key: &str, fallback: &str) -> String {
    match v.get(key) {
        Some(Value::Str(s)) if !s.trim().is_empty() => String::from(s.trim()),
        Some(Value::U64(n)) => format!("{n}"),
        _ => String::from(fallback),
    }
}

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

pub(crate) fn cmd_net(args: &[String], bus: &mut impl SshBus) -> ExecOutput {
    let sub = args.first().map(String::as_str).unwrap_or("info");
    match sub {
        "info" if args.len() <= 1 => match rbus_call(bus, "net", "info", "service:net", Vec::new())
        {
            Ok(p) => ok_out(format!(
                "net ip={} mask={} gw={} dns={} mac={} dhcp={} profile={} rules={} anchors={}\n",
                s_or(&p, "ip", "0.0.0.0"),
                s_or(&p, "netmask", "0.0.0.0"),
                s_or(&p, "gateway", "0.0.0.0"),
                s_or(&p, "dns", "0.0.0.0"),
                s_or(&p, "mac", "00:00:00:00:00:00"),
                b_flag(&p, "dhcp"),
                s_or(&p, "profile", "offline"),
                u_or(&p, "rules"),
                u_or(&p, "anchors"),
            )),
            Err(err) => err_out(format!("net: {err}\n"), 1),
        },
        "rules" if args.len() == 1 => {
            match rbus_call(bus, "net", "list_egress", "service:net", Vec::new()) {
                Ok(p) => {
                    let mut out = format!(
                        "net rules profile={} count={} dns_cache={}/{}\n",
                        s_or(&p, "profile", "offline"),
                        u_or(&p, "count"),
                        u_or(&p, "dns_cache_entries"),
                        u_or(&p, "dns_cache_hits"),
                    );
                    match p.get("rules") {
                        Some(Value::List(items)) if !items.is_empty() => {
                            for item in items {
                                if let Some(rule) = item.as_str() {
                                    out.push_str(&format!("  {rule}\n"));
                                }
                            }
                        }
                        _ => out.push_str("  (no egress rules)\n"),
                    }
                    ok_out(out)
                }
                Err(err) => err_out(format!("net rules: {err}\n"), 1),
            }
        }
        "ntp" if args.len() <= 2 => {
            let req_args = match args.get(1) {
                None => Vec::new(),
                Some(raw) => {
                    let target = raw.trim();
                    if target.is_empty()
                        || target.len() > 253
                        || target.bytes().any(|b| b <= 0x20 || b == 0x7f)
                    {
                        return err_out(
                            String::from("usage: net ntp [server_ip|server_host]\n"),
                            2,
                        );
                    }
                    let key = if is_ipv4_literal(target) {
                        "server_ip"
                    } else {
                        "server_host"
                    };
                    vec![kv(key, Value::Str(String::from(target)))]
                }
            };
            match rbus_call(bus, "net", "ntp", "service:net", req_args) {
                Ok(p) => {
                    let offset = format_signed_or_str(&p, "ntp_offset_secs", "0");
                    let fallback_srv = args.get(1).map(String::as_str).unwrap_or("auto");
                    let server = s_or(&p, "server_ip", fallback_srv);
                    ok_out(format!(
                        "ntp synced={} unix_secs={} offset_secs={offset} stratum={} server={server}\n",
                        b_flag(&p, "synced"),
                        u_or(&p, "unix_secs"),
                        u_or(&p, "stratum"),
                    ))
                }
                Err(err) => err_out(format!("net ntp: {err}\n"), 1),
            }
        }
        _ => err_out(String::from("usage: net [info|rules|ntp [server]]\n"), 2),
    }
}

pub(crate) fn cmd_wifi(args: &[String], bus: &mut impl SshBus) -> ExecOutput {
    let sub = args.first().map(String::as_str).unwrap_or("status");
    match sub {
        "status" if args.len() <= 1 => {
            match rbus_call(bus, "net", "wifi_status", "service:net", Vec::new()) {
                Ok(p) => ok_out(format!(
                    "wifi vm={} backend={} connected={} ssid={} security={} pci={} networks={}\n",
                    b_flag(&p, "vm_running"),
                    s_or(&p, "backend", "standby"),
                    b_flag(&p, "connected"),
                    s_or(&p, "ssid", "none"),
                    s_or(&p, "security", "none"),
                    s_or(&p, "pci_device", "none"),
                    u_or(&p, "networks_count"),
                )),
                Err(err) => err_out(format!("wifi: {err}\n"), 1),
            }
        }
        "log" if args.len() <= 2 => {
            let max_lines = match args.get(1) {
                None => DEFAULT_WIFI_LOG_LINES,
                Some(raw) => match raw.parse::<usize>().ok().filter(|&n| n > 0) {
                    Some(n) => n.min(MAX_WIFI_LOG_LINES),
                    None => return err_out(String::from("usage: wifi log [lines]\n"), 2),
                },
            };
            match rbus_call(bus, "net", "wifi_status", "service:net", Vec::new()) {
                Ok(p) => {
                    let log = p.get("guest_log").and_then(Value::as_str).unwrap_or("");
                    if log.trim().is_empty() {
                        ok_out(String::from("(guest log empty)\n"))
                    } else {
                        let tail = tail_lines(log, max_lines);
                        if tail.ends_with('\n') {
                            ok_out(String::from(tail))
                        } else {
                            ok_out(format!("{tail}\n"))
                        }
                    }
                }
                Err(err) => err_out(format!("wifi log: {err}\n"), 1),
            }
        }
        "scan" if args.len() == 1 => {
            let req_args = vec![kv("cached", Value::Bool(true))];
            match rbus_call(bus, "net", "wifi_scan", "service:net", req_args) {
                Ok(p) => {
                    let mut out = format!(
                        "wifi scan vm={} backend={} count={}\n",
                        b_flag(&p, "vm_running"),
                        s_or(&p, "backend", "standby"),
                        u_or(&p, "count"),
                    );
                    match p.get("networks") {
                        Some(Value::List(aps)) if !aps.is_empty() => {
                            for ap in aps {
                                out.push_str(&format!(
                                    "  {:<24} {:<17} ch={:<3} rssi={}dBm sec={}\n",
                                    s_or(ap, "ssid", "<hidden>"),
                                    s_or(ap, "bssid", "00:00:00:00:00:00"),
                                    u_or(ap, "channel"),
                                    s_or(ap, "rssi_dbm", "0"),
                                    s_or(ap, "security", "unknown"),
                                ));
                            }
                        }
                        _ => out.push_str("  (no Wi-Fi networks cached)\n"),
                    }
                    ok_out(out)
                }
                Err(err) => err_out(format!("wifi scan: {err}\n"), 1),
            }
        }
        _ => err_out(String::from("usage: wifi [status|scan|log [N]]\n"), 2),
    }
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
            out.push_str(&format!(
                "  {} name={} rssi={rssi}dBm paired={}\n",
                s_or(d, "addr", "00:00:00:00:00:00"),
                s_or(d, "name", "unknown"),
                b_flag(d, "paired"),
            ));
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
            // Bluetooth HCI is served by `net.bt_status` on `service:net` in `rbus-broker`.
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
        _ => err_out(String::from("usage: bt [status|scan]\n"), 2),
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
                        rbus_call(bus, "audio", "capture_info", "service:audio", Vec::new())
                    {
                        out.push_str(&format!(
                            "capture active={} rate={}Hz ch={} frames={}\n",
                            b_flag(&cap, "capturing"),
                            u_or(&cap, "sample_rate"),
                            u_or(&cap, "channels"),
                            u_or(&cap, "captured_frames"),
                        ));
                    }
                    ok_out(out)
                }
                Err(err) => err_out(format!("audio: {err}\n"), 1),
            }
        }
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
            String::from("usage: audio [info|vol [0..100]|mute [on|off]|beep [hz] [ms]]\n"),
            2,
        ),
    }
}

pub(crate) fn cmd_ping(args: &[String], bus: &mut impl SshBus) -> ExecOutput {
    let (target, count) = match args {
        [t] if !t.trim().is_empty() => (t.trim(), DEFAULT_PING_COUNT),
        [t, raw_n] if !t.trim().is_empty() => {
            match raw_n.parse::<usize>().ok().filter(|&n| n > 0) {
                Some(n) => (t.trim(), n.min(MAX_PING_COUNT)),
                None => return err_out(String::from("usage: ping <host|ip> [count]\n"), 2),
            }
        }
        _ => return err_out(String::from("usage: ping <host|ip> [count]\n"), 2),
    };

    let mut out = String::new();
    let mut received = 0usize;
    let mut min_rtt = u64::MAX;
    let mut max_rtt = 0u64;
    let mut sum_rtt = 0u64;

    for seq in 1..=count {
        match rbus_call(
            bus,
            "net",
            "ping",
            "service:net",
            vec![kv("target", Value::Str(String::from(target)))],
        ) {
            Ok(p) => {
                let rtt = u_or(&p, "rtt_ticks");
                received += 1;
                min_rtt = min_rtt.min(rtt);
                max_rtt = max_rtt.max(rtt);
                sum_rtt = sum_rtt.saturating_add(rtt);
                out.push_str(&format!(
                    "seq={seq} ip={} bytes={} ttl={} rtt_ticks={rtt}\n",
                    s_or(&p, "ip", target),
                    u_or(&p, "bytes"),
                    u_or(&p, "ttl"),
                ));
            }
            Err(err) => {
                out.push_str(&format!("seq={seq} target={target} error={err}\n"));
            }
        }
    }

    let loss_pct = ((count - received) * 100) / count;
    if received > 0 {
        let avg_rtt = sum_rtt / (received as u64);
        out.push_str(&format!(
            "ping {target}: tx={count} rx={received} loss={loss_pct}% rtt_ticks min={min_rtt} avg={avg_rtt} max={max_rtt}\n"
        ));
        ok_out(out)
    } else {
        out.push_str(&format!("ping {target}: tx={count} rx=0 loss=100%\n"));
        err_out(out, 1)
    }
}

fn cmd_https_stream(parsed: &ParsedHttpsUrl, bus: &mut impl SshBus) -> ExecOutput {
    let start_args = vec![
        kv("method", Value::Str(String::from("GET"))),
        kv("host", Value::Str(parsed.host.clone())),
        kv("port", Value::U64(u64::from(parsed.port))),
        kv("path", Value::Str(parsed.path.clone())),
    ];
    let start = match rbus_call(bus, "net", "https_stream_start", "service:net", start_args) {
        Ok(p) => p,
        Err(err) => return err_out(format!("https: {err}\n"), 1),
    };
    let stream_id = u_or(&start, "stream_id");
    if stream_id == 0 {
        return err_out(String::from("https: missing stream_id\n"), 1);
    }
    let mut status = u_or(&start, "status");
    let mut proto = String::from(s_or(&start, "proto", ""));
    let mut total_bytes = 0u64;
    let mut preview_buf: Vec<u8> = Vec::new();
    let mut done = false;
    let mut capped = false;

    for _ in 0..MAX_HTTPS_STREAM_POLLS {
        let poll_args = vec![kv("stream_id", Value::U64(stream_id))];
        let p = match rbus_call(bus, "net", "https_stream_poll", "service:net", poll_args) {
            Ok(p) => p,
            Err(err) => return err_out(format!("https: {err}\n"), 1),
        };
        let poll_status = u_or(&p, "status");
        if poll_status != 0 {
            status = poll_status;
        }
        let poll_proto = s_or(&p, "proto", "");
        if !poll_proto.is_empty() && poll_proto != "pending" {
            proto.clear();
            proto.push_str(poll_proto);
        }
        let chunk_bytes: &[u8] = match p.get("chunk") {
            Some(Value::Str(s)) => s.as_bytes(),
            Some(Value::Bytes(b)) => b.as_slice(),
            _ => b"",
        };
        if preview_buf.len() < MAX_HTTPS_PREVIEW_BYTES && !chunk_bytes.is_empty() {
            let take = (MAX_HTTPS_PREVIEW_BYTES - preview_buf.len()).min(chunk_bytes.len());
            preview_buf.extend_from_slice(&chunk_bytes[..take]);
        }
        let chunk_len = p
            .get("bytes")
            .and_then(Value::as_u64)
            .filter(|&n| n > 0 || chunk_bytes.is_empty())
            .unwrap_or(chunk_bytes.len() as u64);
        total_bytes = total_bytes.saturating_add(chunk_len);

        if p.get("done").and_then(Value::as_bool).unwrap_or(false) {
            done = true;
            break;
        }
        if total_bytes >= MAX_HTTPS_STREAM_BYTES {
            capped = true;
            break;
        }
        if chunk_len == 0 {
            bus.sleep_tick();
        }
    }

    if !done && !capped && status == 0 && total_bytes == 0 {
        return err_out(String::from("https: stream timed out\n"), 1);
    }

    let proto_label = if proto.is_empty() || proto == "pending" {
        "http/1.1"
    } else {
        proto.as_str()
    };
    let (preview, _) = format_safe_preview(&preview_buf, MAX_HTTPS_PREVIEW_BYTES);
    let mut out =
        format!("https status={status} proto={proto_label} transport=stream bytes={total_bytes}\n");
    if !preview.is_empty() {
        out.push_str(&preview);
        if !preview.ends_with('\n') {
            out.push('\n');
        }
    }
    if total_bytes > MAX_HTTPS_PREVIEW_BYTES as u64 {
        out.push_str("... (truncated to 512 bytes)\n");
    }
    ok_out(out)
}

pub(crate) fn cmd_https(args: &[String], bus: &mut impl SshBus) -> ExecOutput {
    let [raw_url] = args else {
        return err_out(String::from("usage: https <url>\n"), 2);
    };
    let parsed = match parse_https_url(raw_url) {
        Ok(u) => u,
        Err(msg) => return err_out(format!("https: {msg}\n"), 2),
    };
    let req_args = vec![
        kv("host", Value::Str(parsed.host.clone())),
        kv("port", Value::U64(u64::from(parsed.port))),
        kv("path", Value::Str(parsed.path.clone())),
    ];
    match rbus_call_typed(bus, "net", "https_get", "service:net", req_args) {
        Ok(p) => {
            let status = u_or(&p, "status");
            let proto = s_or(&p, "proto", "http/1.1");
            let transport = s_or(&p, "transport", "");
            let raw_bytes: &[u8] = match p.get("body") {
                Some(Value::Str(s)) => s.as_bytes(),
                Some(Value::Bytes(b)) => b.as_slice(),
                _ => b"",
            };
            let (preview, truncated) = format_safe_preview(raw_bytes, MAX_HTTPS_PREVIEW_BYTES);
            let mut out = if transport.is_empty() {
                format!(
                    "https status={status} proto={proto} bytes={}\n",
                    raw_bytes.len()
                )
            } else {
                format!(
                    "https status={status} proto={proto} transport={transport} bytes={}\n",
                    raw_bytes.len()
                )
            };
            if !preview.is_empty() {
                out.push_str(&preview);
                if !preview.ends_with('\n') {
                    out.push('\n');
                }
            }
            if truncated {
                out.push_str("... (truncated to 512 bytes)\n");
            }
            ok_out(out)
        }
        Err((RBusError::TooLarge, _)) => cmd_https_stream(&parsed, bus),
        Err((_, err)) => err_out(format!("https: {err}\n"), 1),
    }
}

pub(crate) fn cmd_ps(args: &[String], bus: &mut impl SshBus) -> ExecOutput {
    if !args.is_empty() {
        return err_out(String::from("usage: ps\n"), 2);
    }
    let tel = match rbus_call(bus, "sys", "telemetry", "service:sys", Vec::new()) {
        Ok(p) => p,
        Err(err) => return err_out(format!("ps: {err}\n"), 1),
    };
    let hw_info = rbus_call(bus, "sys", "hw_info", "service:sys", Vec::new()).ok();
    let lspci = rbus_call(bus, "sys", "lspci", "service:sys", Vec::new()).ok();

    let free_frames = u_or(&tel, "free_frames");
    let total_frames = u_or(&tel, "total_frames");
    let used_frames = total_frames.saturating_sub(free_frames);
    let total_mib = total_frames.saturating_mul(4) / 1024;
    let used_mib = used_frames.saturating_mul(4) / 1024;
    let heap_pages = u_or(&tel, "heap_pages");
    let ipc_channels = u_or(&tel, "ipc_channels");
    let cpu_pct = u_or(&tel, "cpu_usage_pct");
    let cpu_cores = u_or(&tel, "cpu_cores").max(1);
    let recoveries = u_or(&tel, "driver_recoveries");
    let smp_migrations = u_or(&tel, "smp_migrations");
    let aslr = s_or(&tel, "aslr_source", "none");

    let mut rows: Vec<(u64, u64, bool, String, String)> = match tel.get("procs") {
        Some(Value::List(items)) => items
            .iter()
            .map(|p| {
                (
                    u_or(p, "pid"),
                    u_or(p, "cpu_pct"),
                    p.get("killable").and_then(Value::as_bool).unwrap_or(false),
                    String::from(s_or(p, "role", "-")),
                    String::from(s_or(p, "name", "?")),
                )
            })
            .collect(),
        _ => Vec::new(),
    };
    rows.sort_by_key(|r| r.0);

    let mut out = format!(
        "cpu={cpu_pct}% cores={cpu_cores} mem={used_mib}/{total_mib}MiB free_frames={free_frames}/{total_frames} heap_pages={heap_pages} ipc={ipc_channels} procs={}\n",
        rows.len()
    );
    let pci_count = lspci.as_ref().map_or(0, |p| u_or(p, "count"));
    let edition = hw_info
        .as_ref()
        .map_or("", |p| s_or(p, "edition_profile", ""));
    out.push_str(&format!(
        "diag aslr={aslr} smp_migrations={smp_migrations} recoveries={recoveries} pci={pci_count}{}\n",
        if edition.is_empty() {
            String::new()
        } else {
            format!(" edition={edition}")
        }
    ));

    let hw_raw = {
        let from_tel = s_or(&tel, "hw_summary", "");
        if !from_tel.is_empty() {
            from_tel
        } else {
            hw_info.as_ref().map_or("", |p| s_or(p, "hw_summary", ""))
        }
    };
    if !hw_raw.is_empty() {
        let compact: Vec<&str> = hw_raw
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        if !compact.is_empty() {
            out.push_str(&format!("hw: {}\n", compact.join(" | ")));
        }
    }

    if rows.is_empty() {
        out.push_str("(no active processes reported)\n");
    } else {
        out.push_str("PID    CPU%  KILL  ROLE              NAME\n");
        for (pid, pcpu, killable, role, name) in rows {
            out.push_str(&format!(
                "{pid:<6} {pcpu:>3}%  {:<4}  {role:<16}  {name}\n",
                if killable { "yes" } else { "no" },
            ));
        }
    }
    ok_out(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::{ExecContext, execute_command_line};
    use alloc::collections::VecDeque;
    use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError};

    struct MockNetDiagBus {
        ping_calls: usize,
        fail_ping: bool,
        last_https: Option<(String, u64, String)>,
        last_stream_start: Option<(String, String, u64, String)>,
        stream_polls: VecDeque<Value>,
        last_ntp_args: Vec<(String, String)>,
        bt_async_unsupported: bool,
        bt_scan_polls: VecDeque<Value>,
        bt_fallback_calls: usize,
        sleeps: usize,
        last_wifi_scan_cached: Option<bool>,
    }

    impl MockNetDiagBus {
        fn new() -> Self {
            Self {
                ping_calls: 0,
                fail_ping: false,
                last_https: None,
                last_stream_start: None,
                stream_polls: VecDeque::new(),
                last_ntp_args: Vec::new(),
                bt_async_unsupported: false,
                bt_scan_polls: VecDeque::new(),
                bt_fallback_calls: 0,
                sleeps: 0,
                last_wifi_scan_cached: None,
            }
        }
    }

    impl SshBus for MockNetDiagBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            let ok = |payload| {
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload,
                    audit_seq: 1,
                })
            };
            let err = |e: RBusError, detail: &str| {
                Ok(CallResponse {
                    status: Err(e),
                    new_version: None,
                    payload: Value::Map(vec![kv("error", Value::Str(String::from(detail)))]),
                    audit_seq: 1,
                })
            };

            match (req.service.as_str(), req.action.as_str()) {
                ("net", "wifi_status") => ok(Value::Map(vec![
                    kv("vm_running", Value::Bool(true)),
                    kv("backend", Value::Str(String::from("vtd-bzimage:iwlwifi"))),
                    kv("connected", Value::Bool(true)),
                    kv("ssid", Value::Str(String::from("HEMMET_AJ"))),
                    kv("security", Value::Str(String::from("WPA3-SAE"))),
                    kv("pci_device", Value::Str(String::from("AX211"))),
                    kv("networks_count", Value::U64(2)),
                    kv(
                        "guest_log",
                        Value::Str(String::from(
                            "boot line 1\niwlwifi loaded\nRUSTIC-DD:READY kernel=6.12\nRUSTIC-DD:BT-READY dev=hci0 addr=40:EC:99:11:22:33\n",
                        )),
                    ),
                ])),
                ("net", "wifi_scan") => {
                    self.last_wifi_scan_cached = req.arg("cached").and_then(Value::as_bool);
                    ok(Value::Map(vec![
                        kv("vm_running", Value::Bool(true)),
                        kv("backend", Value::Str(String::from("vtd-bzimage:iwlwifi"))),
                        kv("count", Value::U64(2)),
                        kv(
                            "networks",
                            Value::List(vec![
                                Value::Map(vec![
                                    kv("ssid", Value::Str(String::from("HEMMET_AJ"))),
                                    kv("bssid", Value::Str(String::from("aa:bb:cc:dd:ee:01"))),
                                    kv("channel", Value::U64(36)),
                                    kv("rssi_dbm", Value::Str(String::from("-51"))),
                                    kv("security", Value::Str(String::from("WPA3-SAE"))),
                                ]),
                                Value::Map(vec![
                                    kv("ssid", Value::Str(String::from("GuestNet"))),
                                    kv("bssid", Value::Str(String::from("aa:bb:cc:dd:ee:02"))),
                                    kv("channel", Value::U64(6)),
                                    kv("rssi_dbm", Value::Str(String::from("-72"))),
                                    kv("security", Value::Str(String::from("Open"))),
                                ]),
                            ]),
                        ),
                    ]))
                }
                ("net", "list_egress") => ok(Value::Map(vec![
                    kv("profile", Value::Str(String::from("public_web"))),
                    kv("count", Value::U64(3)),
                    kv(
                        "rules",
                        Value::List(vec![
                            Value::Str(String::from("udp 80.58.61.250:53")),
                            Value::Str(String::from("https *:443")),
                            Value::Str(String::from("udp *:123")),
                        ]),
                    ),
                    kv("dns_cache_entries", Value::U64(4)),
                    kv("dns_cache_hits", Value::U64(19)),
                ])),
                ("net", "ping") => {
                    self.ping_calls += 1;
                    if self.fail_ping {
                        return err(RBusError::Io, "icmp_timeout");
                    }
                    let target = req.arg("target").and_then(Value::as_str).unwrap_or("?");
                    ok(Value::Map(vec![
                        kv("target", Value::Str(String::from(target))),
                        kv("ip", Value::Str(String::from("142.250.184.3"))),
                        kv("rtt_ticks", Value::U64(self.ping_calls as u64)),
                        kv("bytes", Value::U64(32)),
                        kv("ttl", Value::U64(57)),
                    ]))
                }
                ("net", "https_get") => {
                    let host = String::from(req.arg("host").and_then(Value::as_str).unwrap_or(""));
                    let port = req.arg("port").and_then(Value::as_u64).unwrap_or(0);
                    let path = String::from(req.arg("path").and_then(Value::as_str).unwrap_or(""));
                    self.last_https = Some((host, port, path.clone()));
                    if path == "/stream" {
                        return err(RBusError::TooLarge, "body_too_large");
                    }
                    let body = if path == "/big" {
                        format!("HEAD\x01{}", "A".repeat(600))
                    } else {
                        String::from("<html>ok</html>\n")
                    };
                    ok(Value::Map(vec![
                        kv("status", Value::U64(200)),
                        kv("proto", Value::Str(String::from("http/1.1"))),
                        kv("transport", Value::Str(String::from("ipv4"))),
                        kv("body", Value::Str(body)),
                    ]))
                }
                ("net", "https_stream_start") => {
                    self.last_stream_start = Some((
                        String::from(req.arg("method").and_then(Value::as_str).unwrap_or("")),
                        String::from(req.arg("host").and_then(Value::as_str).unwrap_or("")),
                        req.arg("port").and_then(Value::as_u64).unwrap_or(0),
                        String::from(req.arg("path").and_then(Value::as_str).unwrap_or("")),
                    ));
                    ok(Value::Map(vec![
                        kv("stream_id", Value::U64(42)),
                        kv("status", Value::U64(0)),
                        kv("headers_ready", Value::Bool(false)),
                        kv("proto", Value::Str(String::from("pending"))),
                    ]))
                }
                ("net", "https_stream_poll") => {
                    assert_eq!(req.arg("stream_id").and_then(Value::as_u64), Some(42));
                    let payload = self.stream_polls.pop_front().unwrap_or_else(|| {
                        Value::Map(vec![
                            kv("status", Value::U64(200)),
                            kv("headers_ready", Value::Bool(true)),
                            kv("proto", Value::Str(String::from("h2"))),
                            kv("bytes", Value::U64(0)),
                            kv("chunk", Value::Str(String::new())),
                            kv("done", Value::Bool(true)),
                        ])
                    });
                    ok(payload)
                }
                ("net", "ntp") => {
                    self.last_ntp_args = req
                        .args
                        .iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), String::from(s))))
                        .collect();
                    let srv = req
                        .arg("server_ip")
                        .and_then(Value::as_str)
                        .unwrap_or("162.159.200.1");
                    ok(Value::Map(vec![
                        kv("synced", Value::Bool(true)),
                        kv("unix_secs", Value::U64(1_798_723_200)),
                        kv("ntp_offset_secs", Value::Str(String::from("-2"))),
                        kv("stratum", Value::U64(3)),
                        kv("server_ip", Value::Str(String::from(srv))),
                    ]))
                }
                ("net", "bt_scan_start") => {
                    if self.bt_async_unsupported {
                        return err(RBusError::Unsupported, "bt_scan_async_unsupported");
                    }
                    ok(Value::Map(vec![
                        kv("running", Value::Bool(true)),
                        kv("done", Value::Bool(false)),
                        kv("error", Value::Str(String::new())),
                        kv("devices", Value::List(Vec::new())),
                    ]))
                }
                ("net", "bt_scan_poll") => {
                    let payload = self.bt_scan_polls.pop_front().unwrap_or_else(|| {
                        Value::Map(vec![
                            kv("running", Value::Bool(false)),
                            kv("done", Value::Bool(true)),
                            kv("error", Value::Str(String::new())),
                            kv("devices", Value::List(Vec::new())),
                        ])
                    });
                    ok(payload)
                }
                ("net", "bt_scan") => {
                    self.bt_fallback_calls += 1;
                    ok(Value::Map(vec![
                        kv("count", Value::U64(1)),
                        kv(
                            "devices",
                            Value::List(vec![Value::Map(vec![
                                kv("addr", Value::Str(String::from("AA:BB:CC:DD:EE:FF"))),
                                kv("name", Value::Str(String::from("LegacyHeadset"))),
                                kv("rssi_dbm", Value::Str(String::from("-61"))),
                                kv("paired", Value::Bool(true)),
                            ])]),
                        ),
                    ]))
                }
                ("audio", "info") => ok(Value::Map(vec![
                    kv("streams", Value::U64(1)),
                    kv("output_stream", Value::U64(0)),
                    kv("volume", Value::U64(75)),
                    kv("muted", Value::Bool(false)),
                    kv("sample_rate", Value::U64(48_000)),
                    kv("channels", Value::U64(2)),
                    kv("tones", Value::U64(1)),
                    kv("frames", Value::U64(5_760)),
                ])),
                ("audio", "capture_info") => ok(Value::Map(vec![
                    kv("capturing", Value::Bool(false)),
                    kv("sample_rate", Value::U64(48_000)),
                    kv("channels", Value::U64(2)),
                    kv("captured_frames", Value::U64(0)),
                ])),
                ("audio", "volume") => {
                    let level = req.arg("level").and_then(Value::as_u64).unwrap_or(75);
                    ok(Value::Map(vec![kv("volume", Value::U64(level))]))
                }
                ("audio", "mute") => {
                    let muted = req.arg("muted").and_then(Value::as_bool).unwrap_or(true);
                    ok(Value::Map(vec![
                        kv("muted", Value::Bool(muted)),
                        kv("volume", Value::U64(75)),
                    ]))
                }
                ("audio", "tone") => ok(Value::Map(vec![
                    kv(
                        "freq_hz",
                        Value::U64(req.arg("freq_hz").and_then(Value::as_u64).unwrap_or(440)),
                    ),
                    kv(
                        "duration_ms",
                        Value::U64(
                            req.arg("duration_ms")
                                .and_then(Value::as_u64)
                                .unwrap_or(120),
                        ),
                    ),
                    kv("frames", Value::U64(5_760)),
                    kv("tones", Value::U64(2)),
                ])),
                ("sys", "telemetry") => ok(Value::Map(vec![
                    kv("free_frames", Value::U64(3_800_000)),
                    kv("total_frames", Value::U64(4_000_000)),
                    kv("heap_pages", Value::U64(512)),
                    kv("ipc_channels", Value::U64(28)),
                    kv("cpu_usage_pct", Value::U64(14)),
                    kv("cpu_cores", Value::U64(12)),
                    kv("aslr_source", Value::Str(String::from("RDRAND"))),
                    kv("smp_migrations", Value::U64(42)),
                    kv("driver_recoveries", Value::U64(0)),
                    kv(
                        "hw_summary",
                        Value::Str(String::from(
                            "net_drv=driver-vm-wifi\ndisks=nvme:1000:500\n",
                        )),
                    ),
                    kv(
                        "procs",
                        Value::List(vec![
                            Value::Map(vec![
                                kv("pid", Value::U64(12)),
                                kv("name", Value::Str(String::from("sshd"))),
                                kv("role", Value::Str(String::from("Network"))),
                                kv("killable", Value::Bool(true)),
                                kv("cpu_pct", Value::U64(2)),
                            ]),
                            Value::Map(vec![
                                kv("pid", Value::U64(1)),
                                kv("name", Value::Str(String::from("supervisor"))),
                                kv("role", Value::Str(String::from("System"))),
                                kv("killable", Value::Bool(false)),
                                kv("cpu_pct", Value::U64(1)),
                            ]),
                        ]),
                    ),
                ])),
                ("sys", "hw_info") => ok(Value::Map(vec![kv(
                    "edition_profile",
                    Value::Str(String::from("desktop")),
                )])),
                ("sys", "lspci") => ok(Value::Map(vec![kv("count", Value::U64(16))])),
                _ => err(RBusError::NotFound, "unknown"),
            }
        }

        fn clock_ticks(&self) -> u64 {
            1000
        }

        fn my_pid(&self) -> u64 {
            12
        }

        fn sleep_tick(&mut self) {
            self.sleeps += 1;
        }
    }

    #[test]
    fn parses_https_urls_and_rejects_insecure_or_malformed_inputs() {
        assert_eq!(
            parse_https_url("https://example.com/hello?a=1"),
            Ok(ParsedHttpsUrl {
                host: String::from("example.com"),
                port: 443,
                path: String::from("/hello?a=1"),
            })
        );
        assert_eq!(
            parse_https_url("rustic.local:8443"),
            Ok(ParsedHttpsUrl {
                host: String::from("rustic.local"),
                port: 8443,
                path: String::from("/"),
            })
        );
        assert_eq!(
            parse_https_url("https://[::1]:9443/v1"),
            Ok(ParsedHttpsUrl {
                host: String::from("::1"),
                port: 9443,
                path: String::from("/v1"),
            })
        );
        assert!(parse_https_url("http://example.com/").is_err());
        assert!(parse_https_url("https://example.com:0/").is_err());
        assert!(parse_https_url("").is_err());
    }

    #[test]
    fn executes_all_six_new_remote_diagnostic_commands_cleanly() {
        let mut bus = MockNetDiagBus::new();
        let mut ctx = ExecContext::new("joe");

        // 1. `wifi log [N]`
        let log2 = execute_command_line("wifi log 2", &mut ctx, &mut bus);
        assert_eq!(log2.exit_code, 0);
        assert!(!log2.stdout.contains("boot line 1"));
        assert!(log2.stdout.contains("RUSTIC-DD:READY"));
        assert!(log2.stdout.contains("RUSTIC-DD:BT-READY dev=hci0"));
        assert_eq!(
            execute_command_line("wifi log 0", &mut ctx, &mut bus).exit_code,
            2
        );

        // 2. `wifi scan`
        let scan = execute_command_line("wifi scan", &mut ctx, &mut bus);
        assert_eq!(scan.exit_code, 0);
        assert_eq!(bus.last_wifi_scan_cached, Some(true));
        assert!(scan.stdout.contains("HEMMET_AJ"));
        assert!(scan.stdout.contains("WPA3-SAE"));
        assert!(scan.stdout.contains("GuestNet"));

        // 3. `net rules`
        let rules = execute_command_line("net rules", &mut ctx, &mut bus);
        assert_eq!(rules.exit_code, 0);
        assert!(rules.stdout.contains("profile=public_web count=3"));
        assert!(rules.stdout.contains("https *:443"));
        assert!(rules.stdout.contains("udp 80.58.61.250:53"));

        // 4. `ping <host|ip> [count]` (default 4, capped at max 8)
        let ping_def = execute_command_line("ping google.es", &mut ctx, &mut bus);
        assert_eq!(ping_def.exit_code, 0);
        assert_eq!(bus.ping_calls, 4);
        assert!(ping_def.stdout.contains("tx=4 rx=4 loss=0%"));

        bus.ping_calls = 0;
        let ping_cap = execute_command_line("ping 1.1.1.1 20", &mut ctx, &mut bus);
        assert_eq!(ping_cap.exit_code, 0);
        assert_eq!(bus.ping_calls, 8);
        assert!(ping_cap.stdout.contains("tx=8 rx=8 loss=0%"));

        bus.fail_ping = true;
        let ping_fail = execute_command_line("ping 1.1.1.1 2", &mut ctx, &mut bus);
        assert_eq!(ping_fail.exit_code, 1);
        assert!(ping_fail.stdout.contains("loss=100%"));
        bus.fail_ping = false;

        // 5. `https <url>` (normal + 512-byte safe truncation preview)
        let https_ok = execute_command_line("https https://example.com/status", &mut ctx, &mut bus);
        assert_eq!(https_ok.exit_code, 0);
        assert_eq!(
            bus.last_https,
            Some((String::from("example.com"), 443, String::from("/status")))
        );
        assert!(https_ok.stdout.contains("status=200"));
        assert!(https_ok.stdout.contains("<html>ok</html>"));

        let https_big = execute_command_line("https https://example.com/big", &mut ctx, &mut bus);
        assert_eq!(https_big.exit_code, 0);
        assert!(https_big.stdout.contains("bytes=605"));
        assert!(https_big.stdout.contains("HEAD.AAA"));
        assert!(https_big.stdout.contains("truncated to 512 bytes"));
        assert_eq!(
            execute_command_line("https http://insecure.test/", &mut ctx, &mut bus).exit_code,
            2
        );

        // 6. `ps`
        let ps = execute_command_line("ps", &mut ctx, &mut bus);
        assert_eq!(ps.exit_code, 0);
        assert!(ps.stdout.contains("cpu=14% cores=12"));
        assert!(ps.stdout.contains("procs=2"));
        assert!(ps.stdout.contains("aslr=RDRAND"));
        assert!(ps.stdout.contains("edition=desktop"));
        assert!(ps.stdout.contains("pci=16"));
        let sup_pos = ps.stdout.find("supervisor").unwrap();
        let sshd_pos = ps.stdout.find("sshd").unwrap();
        assert!(sup_pos < sshd_pos, "ps rows should be sorted by PID");

        // 7. `help` documents all new diagnostic commands.
        let help = execute_command_line("help", &mut ctx, &mut bus);
        assert_eq!(help.exit_code, 0);
        for needle in [
            "wifi [status|scan|log",
            "net [info|rules|ntp]",
            "bt [status|scan]",
            "ui [info|windows]",
            "ping ",
            "https ",
            "ps ",
        ] {
            assert!(help.stdout.contains(needle), "help missing {needle}");
        }
    }

    #[test]
    fn https_too_large_streams_chunks_counts_exact_bytes_and_previews_first_512() {
        let mut bus = MockNetDiagBus::new();
        let mut ctx = ExecContext::new("joe");

        let chunk1 = format!("<!doctype html>{}", "X".repeat(300));
        let chunk2 = "Y".repeat(400);
        let chunk3 = "Z".repeat(300_000);
        let total = (chunk1.len() + chunk2.len() + chunk3.len()) as u64;

        bus.stream_polls.push_back(Value::Map(vec![
            kv("status", Value::U64(0)),
            kv("headers_ready", Value::Bool(false)),
            kv("proto", Value::Str(String::from("pending"))),
            kv("bytes", Value::U64(0)),
            kv("chunk", Value::Str(String::new())),
            kv("done", Value::Bool(false)),
        ]));
        bus.stream_polls.push_back(Value::Map(vec![
            kv("status", Value::U64(200)),
            kv("headers_ready", Value::Bool(true)),
            kv("proto", Value::Str(String::from("h2"))),
            kv("bytes", Value::U64(chunk1.len() as u64)),
            kv("chunk", Value::Str(chunk1)),
            kv("done", Value::Bool(false)),
        ]));
        bus.stream_polls.push_back(Value::Map(vec![
            kv("status", Value::U64(200)),
            kv("headers_ready", Value::Bool(true)),
            kv("proto", Value::Str(String::from("h2"))),
            kv("bytes", Value::U64(chunk2.len() as u64)),
            kv("chunk", Value::Str(chunk2)),
            kv("done", Value::Bool(false)),
        ]));
        bus.stream_polls.push_back(Value::Map(vec![
            kv("status", Value::U64(200)),
            kv("headers_ready", Value::Bool(true)),
            kv("proto", Value::Str(String::from("h2"))),
            kv("bytes", Value::U64(chunk3.len() as u64)),
            kv("chunk", Value::Str(chunk3)),
            kv("done", Value::Bool(true)),
        ]));

        let out = execute_command_line("https https://github.com/stream", &mut ctx, &mut bus);
        assert_eq!(out.exit_code, 0);
        assert_eq!(
            bus.last_stream_start,
            Some((
                String::from("GET"),
                String::from("github.com"),
                443,
                String::from("/stream"),
            ))
        );
        assert!(
            out.stdout.starts_with(&format!(
                "https status=200 proto=h2 transport=stream bytes={total}\n"
            )),
            "stdout={}",
            out.stdout
        );
        assert!(out.stdout.contains("<!doctype html>XXX"));
        assert!(out.stdout.contains("YYY"));
        assert!(
            !out.stdout.contains('Z'),
            "preview must stay capped at 512B"
        );
        assert!(out.stdout.contains("truncated to 512 bytes"));
        assert_eq!(bus.sleeps, 1);
    }

    #[test]
    fn net_ntp_and_bt_scan_drive_contracts_and_fallback_cleanly() {
        let mut bus = MockNetDiagBus::new();
        let mut ctx = ExecContext::new("joe");

        // 1. `net ntp` with no args (auto), explicit IPv4 (`server_ip`), and hostname (`server_host`).
        let ntp_auto = execute_command_line("net ntp", &mut ctx, &mut bus);
        assert_eq!(ntp_auto.exit_code, 0);
        assert!(bus.last_ntp_args.is_empty());
        assert_eq!(
            ntp_auto.stdout,
            "ntp synced=1 unix_secs=1798723200 offset_secs=-2 stratum=3 server=162.159.200.1\n"
        );

        let ntp_ip = execute_command_line("net ntp 192.168.1.1", &mut ctx, &mut bus);
        assert_eq!(ntp_ip.exit_code, 0);
        assert_eq!(
            bus.last_ntp_args,
            vec![(String::from("server_ip"), String::from("192.168.1.1"))]
        );
        assert!(ntp_ip.stdout.contains("server=192.168.1.1"));

        let ntp_host = execute_command_line("net ntp time.cloudflare.com", &mut ctx, &mut bus);
        assert_eq!(ntp_host.exit_code, 0);
        assert_eq!(
            bus.last_ntp_args,
            vec![(
                String::from("server_host"),
                String::from("time.cloudflare.com")
            )]
        );
        assert_eq!(
            execute_command_line("net ntp a b", &mut ctx, &mut bus).exit_code,
            2
        );

        // 2. `bt scan` via async `bt_scan_start` + `bt_scan_poll` with `sleep_tick()`.
        bus.bt_scan_polls.push_back(Value::Map(vec![
            kv("running", Value::Bool(true)),
            kv("done", Value::Bool(false)),
            kv("error", Value::Str(String::new())),
            kv("devices", Value::List(Vec::new())),
        ]));
        bus.bt_scan_polls.push_back(Value::Map(vec![
            kv("running", Value::Bool(false)),
            kv("done", Value::Bool(true)),
            kv("error", Value::Str(String::new())),
            kv("count", Value::U64(2)),
            kv(
                "devices",
                Value::List(vec![
                    Value::Map(vec![
                        kv("addr", Value::Str(String::from("11:22:33:44:55:66"))),
                        kv("name", Value::Str(String::from("RusticPods"))),
                        kv("rssi", Value::Str(String::from("-48"))),
                        kv("paired", Value::Bool(true)),
                    ]),
                    Value::Map(vec![
                        kv("addr", Value::Str(String::from("77:88:99:AA:BB:CC"))),
                        kv("name", Value::Str(String::from("Keychron"))),
                        kv("rssi_dbm", Value::Str(String::from("-70"))),
                        kv("paired", Value::Bool(false)),
                    ]),
                ]),
            ),
        ]));
        let bt_async = execute_command_line("bt scan", &mut ctx, &mut bus);
        assert_eq!(bt_async.exit_code, 0);
        assert_eq!(bus.sleeps, 2);
        assert!(bt_async.stdout.contains("bt scan count=2"));
        assert!(
            bt_async
                .stdout
                .contains("11:22:33:44:55:66 name=RusticPods rssi=-48dBm paired=1")
        );
        assert!(
            bt_async
                .stdout
                .contains("77:88:99:AA:BB:CC name=Keychron rssi=-70dBm paired=0")
        );

        // 3. `bt scan` falls back cleanly to `net.bt_scan` if async start is unsupported.
        bus.bt_async_unsupported = true;
        let bt_fb = execute_command_line("bt scan", &mut ctx, &mut bus);
        assert_eq!(bt_fb.exit_code, 0);
        assert_eq!(bus.bt_fallback_calls, 1);
        assert!(
            bt_fb
                .stdout
                .contains("AA:BB:CC:DD:EE:FF name=LegacyHeadset rssi=-61dBm paired=1")
        );

        // 4. `audio` remote diagnostics: info, volume, mute, beep, and invalid bounds rejection.
        let a_info = execute_command_line("audio info", &mut ctx, &mut bus);
        assert_eq!(a_info.exit_code, 0);
        assert!(
            a_info
                .stdout
                .contains("audio streams=1 out=0 vol=75% muted=0 rate=48000Hz ch=2")
        );
        assert!(a_info.stdout.contains("capture active=0 rate=48000Hz ch=2"));
        let a_vol = execute_command_line("audio vol 60", &mut ctx, &mut bus);
        assert_eq!(a_vol.stdout, "audio vol=60%\n");
        let a_mute = execute_command_line("audio mute on", &mut ctx, &mut bus);
        assert_eq!(a_mute.stdout, "audio muted=1 vol=75%\n");
        let a_beep = execute_command_line("audio beep 880 80", &mut ctx, &mut bus);
        assert!(
            a_beep
                .stdout
                .contains("audio tone freq=880Hz duration=80ms")
        );
        let a_bad = execute_command_line("audio vol 150", &mut ctx, &mut bus);
        assert_eq!(a_bad.exit_code, 2);
    }
}
