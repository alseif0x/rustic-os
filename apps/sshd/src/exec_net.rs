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

use rustic_sdk::rbus::Value;

use crate::daemon::SshBus;
use crate::exec::{ExecOutput, b_flag, err_out, kv, ok_out, rbus_call, s_or, u_or};

const DEFAULT_WIFI_LOG_LINES: usize = 40;
const MAX_WIFI_LOG_LINES: usize = 500;
const DEFAULT_PING_COUNT: usize = 4;
const MAX_PING_COUNT: usize = 8;
const MAX_HTTPS_PREVIEW_BYTES: usize = 512;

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
        _ => err_out(String::from("usage: net [info|rules]\n"), 2),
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

pub(crate) fn cmd_bt(args: &[String], bus: &mut impl SshBus) -> ExecOutput {
    let sub = args.first().map(String::as_str).unwrap_or("status");
    if sub != "status" || args.len() > 1 {
        return err_out(String::from("usage: bt [status]\n"), 2);
    }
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
    match rbus_call(bus, "net", "https_get", "service:net", req_args) {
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
        Err(err) => err_out(format!("https: {err}\n"), 1),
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
    use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError};

    struct MockNetDiagBus {
        ping_calls: usize,
        fail_ping: bool,
        last_https: Option<(String, u64, String)>,
        last_wifi_scan_cached: Option<bool>,
    }

    impl MockNetDiagBus {
        fn new() -> Self {
            Self {
                ping_calls: 0,
                fail_ping: false,
                last_https: None,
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

        fn sleep_tick(&mut self) {}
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
            "net [info|rules]",
            "ping ",
            "https ",
            "ps ",
        ] {
            assert!(help.stdout.contains(needle), "help missing {needle}");
        }
    }
}
