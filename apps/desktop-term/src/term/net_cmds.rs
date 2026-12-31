// SPDX-License-Identifier: Apache-2.0
//! Network terminal commands (`ping`, `ping6`, `ip`/`ifconfig`, `nslookup`/`dig`,
//! `curl`/`wget`, `wifi`, `dhcp`, `ntp`) backed by `service:net` over `RBus`.

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, Value};

use super::{TermBus, TermState, call_error_detail, fs_cmds};

fn net_req(action: &str, args: Vec<(String, Value)>) -> CallRequest {
    CallRequest {
        service: String::from("net"),
        action: String::from(action),
        resource: String::from("service:net"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

pub(super) fn exec_ping(state: &mut TermState, args: &[String], bus: &mut impl TermBus) {
    let mut count = 4u32;
    let mut target: Option<&str> = None;
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == "-c" && i + 1 < args.len() {
            match args[i + 1].parse::<u32>() {
                Ok(n) if (1..=10).contains(&n) => count = n,
                _ => {
                    state.push_line("ping: -c count must be between 1 and 10");
                    return;
                }
            }
            i += 2;
        } else if !args[i].starts_with('-') && target.is_none() {
            target = Some(args[i].as_str());
            i += 1;
        } else {
            state.push_line("usage: ping [-c count] <ip|hostname>");
            return;
        }
    }
    let Some(target) = target else {
        state.push_line("usage: ping [-c count] <ip|hostname>");
        return;
    };

    state.push_ansi_line(format!("\x1b[1;36mPING {target}\x1b[0m: 32 data bytes"));
    let mut received = 0u32;
    let mut rtt_min = u64::MAX;
    let mut rtt_max = 0u64;
    let mut rtt_sum = 0u64;

    for seq in 1..=count {
        let req = net_req(
            "ping",
            vec![(String::from("target"), Value::Str(String::from(target)))],
        );
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                let ip = resp
                    .payload
                    .get("ip")
                    .and_then(Value::as_str)
                    .unwrap_or(target);
                let rtt_ticks = resp
                    .payload
                    .get("rtt_ticks")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let bytes = resp
                    .payload
                    .get("bytes")
                    .and_then(Value::as_u64)
                    .unwrap_or(32);
                let ttl = resp
                    .payload
                    .get("ttl")
                    .and_then(Value::as_u64)
                    .unwrap_or(64);
                let rtt_ms = rtt_ticks.saturating_mul(10);
                rtt_min = rtt_min.min(rtt_ms);
                rtt_max = rtt_max.max(rtt_ms);
                rtt_sum = rtt_sum.saturating_add(rtt_ms);
                received += 1;
                state.push_ansi_line(format!(
                    "\x1b[92m{bytes} bytes from {ip}\x1b[0m: icmp_seq={seq} ttl={ttl} time={rtt_ms} ms"
                ));
            }
            Ok(resp) => {
                let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
                let detail = call_error_detail(&resp, err);
                state.push_ansi_line(format!(
                    "\x1b[93mRequest failed for icmp_seq={seq}\x1b[0m ({detail})"
                ));
                if matches!(
                    detail,
                    "net_unavailable" | "denied" | "egress_denied" | "dns_nxdomain"
                ) {
                    break;
                }
            }
            Err(err) => {
                state.push_ansi_line(format!("\x1b[91mping: {target}: {err}\x1b[0m"));
                return;
            }
        }
    }

    let loss = ((count - received) * 100) / count;
    state.push_line(&format!("--- {target} ping statistics ---"));
    if received > 0 {
        let avg = rtt_sum / u64::from(received);
        state.push_line(&format!(
            "{count} packets transmitted, {received} received, {loss}% loss, rtt min/avg/max = {rtt_min}/{avg}/{rtt_max} ms"
        ));
    } else {
        state.push_line(&format!(
            "{count} packets transmitted, 0 received, 100% packet loss"
        ));
    }
}

pub(super) fn exec_ping6(state: &mut TermState, args: &[String], bus: &mut impl TermBus) {
    let Some(target) = args.iter().find(|a| !a.starts_with('-')) else {
        state.push_line("usage: ping6 <ipv6>");
        return;
    };
    let req = net_req(
        "ping6",
        vec![(String::from("ip"), Value::Str(target.clone()))],
    );
    match bus.call(&req) {
        Ok(resp) if resp.status.is_ok() => {
            let ip = resp
                .payload
                .get("ip")
                .and_then(Value::as_str)
                .unwrap_or(target);
            let rtt_ms = resp
                .payload
                .get("rtt_ticks")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                .saturating_mul(10);
            let bytes = resp
                .payload
                .get("bytes")
                .and_then(Value::as_u64)
                .unwrap_or(12);
            state.push_ansi_line(format!(
                "\x1b[92m{bytes} bytes from {ip}\x1b[0m: icmp6_seq=1 time={rtt_ms} ms"
            ));
        }
        Ok(resp) => {
            let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
            state.push_line(&format!(
                "ping6: {target}: {}",
                call_error_detail(&resp, err)
            ));
        }
        Err(err) => state.push_line(&format!("ping6: {target}: {err}")),
    }
}

pub(super) fn exec_ip_info(state: &mut TermState, args: &[String], bus: &mut impl TermBus) {
    let sub = args.first().map(String::as_str).unwrap_or("info");
    if sub == "dhcp" {
        exec_dhcp(state, bus);
        return;
    }
    if sub == "ntp" {
        exec_ntp(state, bus);
        return;
    }
    if sub == "ping" && args.len() > 1 {
        exec_ping(state, &args[1..], bus);
        return;
    }

    match bus.call(&net_req("info", Vec::new())) {
        Ok(resp) if resp.status.is_ok() => {
            let p = &resp.payload;
            let ip = p.get("ip").and_then(Value::as_str).unwrap_or("0.0.0.0");
            let mask = p
                .get("netmask")
                .and_then(Value::as_str)
                .unwrap_or("255.255.255.0");
            let gw = p
                .get("gateway")
                .and_then(Value::as_str)
                .unwrap_or("0.0.0.0");
            let dns = p.get("dns").and_then(Value::as_str).unwrap_or("0.0.0.0");
            let mac = p
                .get("mac")
                .and_then(Value::as_str)
                .unwrap_or("00:00:00:00:00:00");
            let dhcp = p.get("dhcp").and_then(Value::as_bool).unwrap_or(false);
            let ipv6 = p.get("ipv6").and_then(Value::as_str).unwrap_or("fe80::");
            let ipv6_g = p.get("ipv6_global").and_then(Value::as_str).unwrap_or("");
            let prof = p.get("profile").and_then(Value::as_str).unwrap_or("online");

            state.push_ansi_line(format!(
                "\x1b[1;36meth0\x1b[0m: mac={mac} profile={prof} dhcp={}",
                if dhcp { "yes" } else { "static" }
            ));
            state.push_line(&format!("  inet  {ip}  netmask {mask}  gw {gw}"));
            state.push_line(&format!("  dns   {dns}"));
            if ipv6_g.is_empty() {
                state.push_line(&format!("  inet6 {ipv6} (link-local)"));
            } else {
                state.push_line(&format!("  inet6 {ipv6_g}  link-local {ipv6}"));
            }
        }
        Ok(resp) => {
            let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
            state.push_line(&format!("ip: {}", call_error_detail(&resp, err)));
            return;
        }
        Err(err) => {
            state.push_line(&format!("ip: {err}"));
            return;
        }
    }

    if let Ok(resp) = bus.call(&net_req("stats", Vec::new()))
        && resp.status.is_ok()
    {
        let p = &resp.payload;
        let h1 = p.get("h1_requests").and_then(Value::as_u64).unwrap_or(0);
        let h2 = p.get("h2_requests").and_then(Value::as_u64).unwrap_or(0);
        let dns_c = p
            .get("dns_cache_entries")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let doh = p
            .get("doh_enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        state.push_line(&format!(
            "  stats http1={h1} http2={h2} dns_cache={dns_c} doh={}",
            if doh { "on" } else { "off" }
        ));
    }
}

pub(super) fn exec_nslookup(state: &mut TermState, args: &[String], bus: &mut impl TermBus) {
    let Some(host) = args.first() else {
        state.push_line("usage: nslookup <hostname>");
        return;
    };
    let req = net_req(
        "dns",
        vec![(String::from("host"), Value::Str(host.clone()))],
    );
    match bus.call(&req) {
        Ok(resp) if resp.status.is_ok() => {
            let ip = resp
                .payload
                .get("ip")
                .and_then(Value::as_str)
                .unwrap_or("?");
            state.push_ansi_line(format!("Name:    \x1b[1;96m{host}\x1b[0m"));
            state.push_line(&format!("Address: {ip}"));
        }
        Ok(resp) => {
            let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
            state.push_line(&format!(
                "nslookup: {host}: {}",
                call_error_detail(&resp, err)
            ));
        }
        Err(err) => state.push_line(&format!("nslookup: {host}: {err}")),
    }

    let req6 = net_req(
        "dns_aaaa",
        vec![(String::from("host"), Value::Str(host.clone()))],
    );
    if let Ok(resp) = bus.call(&req6)
        && resp.status.is_ok()
        && let Some(ip6) = resp.payload.get("ipv6").and_then(Value::as_str)
    {
        state.push_line(&format!("AAAA:    {ip6}"));
    }
}

fn split_https_url(raw: &str) -> (String, u16, String) {
    let stripped = raw
        .strip_prefix("https://")
        .or_else(|| raw.strip_prefix("http://"))
        .unwrap_or(raw);
    let (host_port, path) = match stripped.find('/') {
        Some(idx) => (&stripped[..idx], &stripped[idx..]),
        None => (stripped, "/"),
    };
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(port) if port > 0 => (h, port),
            _ => (host_port, 443),
        },
        None => (host_port, 443),
    };
    (String::from(host), port, String::from(path))
}

pub(super) fn exec_curl(state: &mut TermState, args: &[String], bus: &mut impl TermBus) {
    let mut out_path: Option<String> = None;
    let mut url: Option<&str> = None;
    let mut i = 0usize;
    while i < args.len() {
        if (args[i] == "-o" || args[i] == "-O") && i + 1 < args.len() {
            out_path = Some(fs_cmds::resolve_path(
                &state.cwd,
                &args[i + 1],
                &state.user_home,
            ));
            i += 2;
        } else if !args[i].starts_with('-') && url.is_none() {
            url = Some(args[i].as_str());
            i += 1;
        } else {
            i += 1;
        }
    }
    let Some(raw_url) = url else {
        state.push_line("usage: curl [-o file] <https://host[:port]/path>");
        return;
    };
    let (host, port, path) = split_https_url(raw_url);
    if host.is_empty() {
        state.push_line("curl: invalid URL");
        return;
    }
    let req = net_req(
        "https_get",
        vec![
            (String::from("host"), Value::Str(host.clone())),
            (String::from("port"), Value::U64(u64::from(port))),
            (String::from("path"), Value::Str(path.clone())),
        ],
    );
    match bus.call(&req) {
        Ok(resp) if resp.status.is_ok() => {
            let status = resp
                .payload
                .get("status")
                .and_then(Value::as_u64)
                .unwrap_or(200);
            let body = resp
                .payload
                .get("body")
                .and_then(Value::as_str)
                .unwrap_or("");
            if let Some(save_to) = out_path {
                if fs_cmds::write_vfs_file(&save_to, body, bus, state) {
                    state.push_ansi_line(format!(
                        "\x1b[92mHTTP {status}\x1b[0m saved {} bytes -> {save_to}",
                        body.len()
                    ));
                }
                return;
            }
            state.push_ansi_line(format!(
                "\x1b[1;92mHTTP {status}\x1b[0m https://{host}:{port}{path} ({} bytes)",
                body.len()
            ));
            for (idx, line) in body.lines().enumerate() {
                if idx >= 48 {
                    state.push_line("... (truncated, use curl -o <file> to save full response)");
                    break;
                }
                state.push_line(line);
            }
        }
        Ok(resp) => {
            let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
            state.push_line(&format!("curl: {host}: {}", call_error_detail(&resp, err)));
        }
        Err(err) => state.push_line(&format!("curl: {host}: {err}")),
    }
}

pub(super) fn exec_wifi(state: &mut TermState, args: &[String], bus: &mut impl TermBus) {
    let sub = args.first().map(String::as_str).unwrap_or("status");
    match sub {
        "status" => match bus.call(&net_req("wifi_status", Vec::new())) {
            Ok(resp) if resp.status.is_ok() => {
                let p = &resp.payload;
                let vm = p
                    .get("vm_running")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let agent = p
                    .get("dd_agent_ready")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let connected = p.get("connected").and_then(Value::as_bool).unwrap_or(false);
                let ssid = p.get("ssid").and_then(Value::as_str).unwrap_or("");
                let kver = p
                    .get("dd_kernel_ver")
                    .and_then(Value::as_str)
                    .unwrap_or("none");
                let pci = p
                    .get("pci_device")
                    .and_then(Value::as_str)
                    .unwrap_or("none");
                let l2_tx = p.get("l2_bridged_tx").and_then(Value::as_u64).unwrap_or(0);
                let l2_rx = p.get("l2_bridged_rx").and_then(Value::as_u64).unwrap_or(0);
                state.push_ansi_line(format!(
                    "\x1b[1;36mWi-Fi\x1b[0m: vm={} agent={} kernel={kver} l2={l2_tx}/{l2_rx}",
                    if vm { "running" } else { "stopped" },
                    if agent { "ready" } else { "starting" }
                ));
                state.push_line(&format!("  pci: {pci}"));
                if connected {
                    state.push_ansi_line(format!("  state: \x1b[92mconnected\x1b[0m ssid={ssid}"));
                } else {
                    state.push_line(
                        "  state: disconnected (run 'wifi scan', 'wifi connect <ssid> <pass>', or 'wifi log')",
                    );
                }
                if let Some(last_log) = p
                    .get("guest_log")
                    .and_then(Value::as_str)
                    .and_then(|g| g.lines().rev().map(str::trim).find(|l| !l.is_empty()))
                {
                    state.push_line(&format!("  log: {last_log}"));
                }
            }
            Ok(resp) => {
                let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
                state.push_line(&format!("wifi: {}", call_error_detail(&resp, err)));
            }
            Err(err) => state.push_line(&format!("wifi: {err}")),
        },
        "log" => match bus.call(&net_req("wifi_status", Vec::new())) {
            Ok(resp) if resp.status.is_ok() => {
                let log = resp
                    .payload
                    .get("guest_log")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let lines: Vec<&str> = log
                    .lines()
                    .map(str::trim_end)
                    .filter(|l| !l.is_empty())
                    .collect();
                if lines.is_empty() {
                    state.push_line("wifi log: (no Driver-Domain VM serial output yet)");
                } else {
                    let start = lines.len().saturating_sub(32);
                    for l in &lines[start..] {
                        state.push_line(l);
                    }
                }
            }
            Ok(resp) => {
                let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
                state.push_line(&format!("wifi log: {}", call_error_detail(&resp, err)));
            }
            Err(err) => state.push_line(&format!("wifi log: {err}")),
        },
        "scan" => match bus.call(&net_req("wifi_scan", Vec::new())) {
            Ok(resp) if resp.status.is_ok() => {
                let nets = resp
                    .payload
                    .get("networks")
                    .and_then(Value::as_list)
                    .unwrap_or(&[]);
                if nets.is_empty() {
                    state.push_line(
                        "wifi scan: no access points found (run 'wifi log' for details)",
                    );
                    return;
                }
                state.push_ansi_line(format!(
                    "\x1b[1;36mFound {} Wi-Fi network(s):\x1b[0m",
                    nets.len()
                ));
                for ap in nets.iter().take(20) {
                    let ssid = ap.get("ssid").and_then(Value::as_str).unwrap_or("<hidden>");
                    let ch = ap.get("channel").and_then(Value::as_u64).unwrap_or(0);
                    let rssi = ap.get("rssi_dbm").and_then(Value::as_str).unwrap_or("0");
                    let sec = ap.get("security").and_then(Value::as_str).unwrap_or("WPA2");
                    state.push_line(&format!("  {ssid:<24} ch={ch:<3} {rssi:>4} dBm  {sec}"));
                }
            }
            Ok(resp) => {
                let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
                state.push_line(&format!("wifi scan: {}", call_error_detail(&resp, err)));
            }
            Err(err) => state.push_line(&format!("wifi scan: {err}")),
        },
        "connect" => {
            let Some(ssid) = args.get(1) else {
                state.push_line("usage: wifi connect <ssid> [passphrase]");
                return;
            };
            let pass = args.get(2).cloned().unwrap_or_default();
            let req = net_req(
                "wifi_connect",
                vec![
                    (String::from("ssid"), Value::Str(ssid.clone())),
                    (String::from("passphrase"), Value::Str(pass)),
                ],
            );
            match bus.call(&req) {
                Ok(resp) if resp.status.is_ok() => {
                    state.push_ansi_line(format!("\x1b[92mwifi connected to {ssid}\x1b[0m"));
                }
                Ok(resp) => {
                    let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
                    state.push_line(&format!("wifi connect: {}", call_error_detail(&resp, err)));
                }
                Err(err) => state.push_line(&format!("wifi connect: {err}")),
            }
        }
        "disconnect" => match bus.call(&net_req("wifi_disconnect", Vec::new())) {
            Ok(resp) if resp.status.is_ok() => state.push_line("wifi disconnected"),
            Ok(resp) => {
                let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
                state.push_line(&format!(
                    "wifi disconnect: {}",
                    call_error_detail(&resp, err)
                ));
            }
            Err(err) => state.push_line(&format!("wifi disconnect: {err}")),
        },
        _ => state.push_line("usage: wifi <status|log|scan|connect <ssid> [pass]|disconnect>"),
    }
}

pub(super) fn exec_dhcp(state: &mut TermState, bus: &mut impl TermBus) {
    match bus.call(&net_req("dhcp", Vec::new())) {
        Ok(resp) if resp.status.is_ok() => {
            let ip = resp
                .payload
                .get("ip")
                .and_then(Value::as_str)
                .unwrap_or("0.0.0.0");
            let gw = resp
                .payload
                .get("gateway")
                .and_then(Value::as_str)
                .unwrap_or("0.0.0.0");
            let dns = resp
                .payload
                .get("dns")
                .and_then(Value::as_str)
                .unwrap_or("0.0.0.0");
            state.push_ansi_line(format!("\x1b[92mdhcp\x1b[0m: ip={ip} gw={gw} dns={dns}"));
        }
        Ok(resp) => {
            let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
            state.push_line(&format!("dhcp: {}", call_error_detail(&resp, err)));
        }
        Err(err) => state.push_line(&format!("dhcp: {err}")),
    }
}

pub(super) fn exec_ntp(state: &mut TermState, bus: &mut impl TermBus) {
    match bus.call(&net_req("ntp", Vec::new())) {
        Ok(resp) if resp.status.is_ok() => {
            let unix = resp
                .payload
                .get("unix_secs")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let stratum = resp
                .payload
                .get("stratum")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let iso = rustic_sdk::time::format_utc_iso8601(unix);
            state.push_line(&format!("ntp: {iso} (epoch={unix}, stratum={stratum})"));
        }
        Ok(resp) => {
            let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
            state.push_line(&format!("ntp: {}", call_error_detail(&resp, err)));
        }
        Err(err) => state.push_line(&format!("ntp: {err}")),
    }
}
