// SPDX-License-Identifier: Apache-2.0
//! M4.2 shell commands for capability-scoped networking (`net`), Ed25519-signed
//! atomic package management (`pkg`), and zero-race guest-native agents
//! (`agent` / `agent-run`), pure and host unit-tested over [`ShellRBus`].

use alloc::{format, string::String, vec, vec::Vec};
use core::fmt::Write;
use rustic_sdk::{
    abi::supervisor,
    rbus::{
        ActionMask, AutonomyMode, CallRequest, CallResponse, ConfirmationPolicy, DEFAULT_BOOT_GEN,
        GrantIssuePayload, RBusError, ResourceScope, SubjectId, Value,
    },
};

use crate::{
    commands::SupervisorClient,
    fs_cmds::{ShellVfs, resolve_path},
    jobs::format_exit,
    rbus_cmds::ShellRBus,
};

const AGENT_GRANT_TTL_TICKS: u64 = 60_000;

fn require_rbus(rbus: &impl ShellRBus) -> Result<(), String> {
    if rbus.available() {
        Ok(())
    } else {
        Err(String::from("error: rbus service unavailable"))
    }
}

/// Extracts the canonical error string from a failed [`CallResponse`] (preferring
/// `payload["error"]` so `egress_denied`, `dns_nxdomain`, `cert_expired`,
/// `hostname_mismatch`, `untrusted_ca`, `redirect_blocked`, `invalid_signature`,
/// etc. surface verbatim).
pub fn call_error_detail(resp: &CallResponse, fallback: RBusError) -> &str {
    resp.payload
        .get("error")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback.as_str())
}

fn parse_port(raw: &str, label: &str) -> Result<u16, String> {
    raw.parse::<u16>()
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| format!("{label}: invalid port '{raw}'"))
}

/// Executes `net <info|rules|profile|static|dhcp|load-trust|allow|clear|dns|ntp|get|post> ...` over `RBus`.
pub fn cmd_net(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    require_rbus(rbus)?;
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(String::from(
            "usage: net <info|rules|profile|static|dhcp|load-trust|allow|clear|dns|ntp|get|post> ...",
        ));
    };
    let rest = &args[1..];
    match sub {
        "info" => {
            if !rest.is_empty() {
                return Err(String::from("usage: net info"));
            }
            let req = CallRequest {
                service: String::from("net"),
                action: String::from("info"),
                resource: String::from("service:net"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("net info: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("net info: {}", call_error_detail(&resp, err)));
            }
            let ip = resp
                .payload
                .get("ip")
                .and_then(Value::as_str)
                .unwrap_or("0.0.0.0");
            let netmask = resp
                .payload
                .get("netmask")
                .and_then(Value::as_str)
                .unwrap_or("255.255.255.0");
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
            let mac = resp
                .payload
                .get("mac")
                .and_then(Value::as_str)
                .unwrap_or("00:00:00:00:00:00");
            let dhcp = u8::from(
                resp.payload
                    .get("dhcp")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            );
            let rules = resp
                .payload
                .get("rules")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let anchors = resp
                .payload
                .get("anchors")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let ntp_synced = u8::from(
                resp.payload
                    .get("ntp_synced")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            );
            let ipv6 = resp
                .payload
                .get("ipv6")
                .and_then(Value::as_str)
                .unwrap_or("fe80::");
            let line = format!(
                "net ip={ip} gw={gw} dns={dns} mac={mac} dhcp={dhcp} rules={rules} anchors={anchors} mask={netmask} ntp={ntp_synced} ipv6={ipv6}\n"
            );
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "ipv6" => {
            if !rest.is_empty() {
                return Err(String::from("usage: net ipv6"));
            }
            let req = CallRequest {
                service: String::from("net"),
                action: String::from("info"),
                resource: String::from("service:net"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("net ipv6: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("net ipv6: {}", call_error_detail(&resp, err)));
            }
            let ipv6 = resp
                .payload
                .get("ipv6")
                .and_then(Value::as_str)
                .unwrap_or("fe80::");
            let ipv6_global = resp
                .payload
                .get("ipv6_global")
                .and_then(Value::as_str)
                .unwrap_or("");
            let ipv6_gw = resp
                .payload
                .get("ipv6_gateway")
                .and_then(Value::as_str)
                .unwrap_or("");
            let mac = resp
                .payload
                .get("mac")
                .and_then(Value::as_str)
                .unwrap_or("00:00:00:00:00:00");
            let line = format!(
                "ipv6 link_local={ipv6} global={} gw={} mac={mac}\n",
                if ipv6_global.is_empty() {
                    "none"
                } else {
                    ipv6_global
                },
                if ipv6_gw.is_empty() { "none" } else { ipv6_gw },
            );
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "ping6" => {
            if rest.len() != 1 {
                return Err(String::from("usage: net ping6 <ipv6>"));
            }
            let target = rest[0].as_str();
            let req = CallRequest {
                service: String::from("net"),
                action: String::from("ping6"),
                resource: String::from("service:net"),
                args: vec![(String::from("ip"), Value::Str(String::from(target)))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus
                .call(&req)
                .map_err(|e| format!("net ping6: {target}: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!(
                    "net ping6: {target}: {}",
                    call_error_detail(&resp, err)
                ));
            }
            let ip = resp
                .payload
                .get("ip")
                .and_then(Value::as_str)
                .unwrap_or(target);
            let rtt = resp
                .payload
                .get("rtt_ticks")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let bytes = resp
                .payload
                .get("bytes")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let line = format!("pong6 from {ip} bytes={bytes} rtt_ticks={rtt}\n");
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "https6" => {
            if rest.len() != 4 {
                return Err(String::from(
                    "usage: net https6 <host> <port> <path> <ipv6>",
                ));
            }
            let host = rest[0].as_str();
            let port = parse_port(&rest[1], "net https6")?;
            let path = rest[2].as_str();
            let ip6 = rest[3].as_str();
            let req = CallRequest {
                service: String::from("net"),
                action: String::from("https6"),
                resource: String::from("service:net"),
                args: vec![
                    (String::from("host"), Value::Str(String::from(host))),
                    (String::from("port"), Value::U64(u64::from(port))),
                    (String::from("path"), Value::Str(String::from(path))),
                    (String::from("ip6"), Value::Str(String::from(ip6))),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus
                .call(&req)
                .map_err(|e| format!("net https6: {host}: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!(
                    "net https6: {host}: {}",
                    call_error_detail(&resp, err)
                ));
            }
            let status = resp
                .payload
                .get("status")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let body = resp
                .payload
                .get("body")
                .and_then(Value::as_str)
                .unwrap_or("");
            let line = format!("https6 {status} ({}B): {body}\n", body.len());
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "rules" => {
            if !rest.is_empty() {
                return Err(String::from("usage: net rules"));
            }
            let req = CallRequest {
                service: String::from("net"),
                action: String::from("list_egress"),
                resource: String::from("service:net"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("net rules: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("net rules: {}", call_error_detail(&resp, err)));
            }
            let profile = resp
                .payload
                .get("profile")
                .and_then(Value::as_str)
                .unwrap_or("offline");
            let count = resp
                .payload
                .get("count")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let dns_entries = resp
                .payload
                .get("dns_cache_entries")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let dns_hits = resp
                .payload
                .get("dns_cache_hits")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let hdr = format!(
                "net profile={profile} rules={count} dns_cache={dns_entries} dns_hits={dns_hits}\n"
            );
            out.extend_from_slice(hdr.as_bytes());
            if let Some(Value::List(items)) = resp.payload.get("rules") {
                for item in items {
                    if let Some(rule) = item.as_str() {
                        out.extend_from_slice(b"  ");
                        out.extend_from_slice(rule.as_bytes());
                        out.push(b'\n');
                    }
                }
            }
            Ok(())
        }
        "profile" => {
            if rest.len() != 1 {
                return Err(String::from(
                    "usage: net profile <offline|strict|public_web>",
                ));
            }
            let profile = rest[0].as_str();
            let req = CallRequest {
                service: String::from("net"),
                action: String::from("set_profile"),
                resource: String::from("service:net"),
                args: vec![(String::from("profile"), Value::Str(String::from(profile)))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("net profile: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("net profile: {}", call_error_detail(&resp, err)));
            }
            let rules = resp
                .payload
                .get("rules")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let line = format!("net profile set to {profile} (rules={rules})\n");
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "static" => {
            if rest.len() < 4 || rest.len() > 5 {
                return Err(String::from(
                    "usage: net static <ip> <netmask> <gateway> <dns> [ntp_server]",
                ));
            }
            let mut call_args = vec![
                (String::from("ip"), Value::Str(rest[0].clone())),
                (String::from("netmask"), Value::Str(rest[1].clone())),
                (String::from("gateway"), Value::Str(rest[2].clone())),
                (String::from("dns"), Value::Str(rest[3].clone())),
            ];
            if let Some(ntp) = rest.get(4) {
                call_args.push((String::from("ntp_server"), Value::Str(ntp.clone())));
            }
            let req = CallRequest {
                service: String::from("net"),
                action: String::from("set_static"),
                resource: String::from("service:net"),
                args: call_args,
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("net static: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("net static: {}", call_error_detail(&resp, err)));
            }
            let ip = resp
                .payload
                .get("ip")
                .and_then(Value::as_str)
                .unwrap_or(&rest[0]);
            let mask = resp
                .payload
                .get("netmask")
                .and_then(Value::as_str)
                .unwrap_or(&rest[1]);
            let gw = resp
                .payload
                .get("gateway")
                .and_then(Value::as_str)
                .unwrap_or(&rest[2]);
            let dns = resp
                .payload
                .get("dns")
                .and_then(Value::as_str)
                .unwrap_or(&rest[3]);
            let line = format!("net static ip={ip} mask={mask} gw={gw} dns={dns} ok\n");
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "dhcp" => {
            if !rest.is_empty() {
                return Err(String::from("usage: net dhcp"));
            }
            let req = CallRequest {
                service: String::from("net"),
                action: String::from("dhcp"),
                resource: String::from("service:net"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("net dhcp: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("net dhcp: {}", call_error_detail(&resp, err)));
            }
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
            let dhcp = u8::from(
                resp.payload
                    .get("dhcp")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            );
            let line = format!("net dhcp ip={ip} gw={gw} dns={dns} dhcp={dhcp}\n");
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "load-trust" => {
            if rest.len() > 2 {
                return Err(String::from(
                    "usage: net load-trust [ca_path] [epoch_path|rtc]",
                ));
            }
            let mut call_args = Vec::new();
            if let Some(first) = rest.first() {
                if first == "rtc" && rest.len() == 1 {
                    call_args.push((String::from("epoch_path"), Value::Str(String::from("rtc"))));
                } else {
                    call_args.push((String::from("ca_path"), Value::Str(first.clone())));
                    if let Some(second) = rest.get(1) {
                        call_args.push((String::from("epoch_path"), Value::Str(second.clone())));
                    }
                }
            }
            let req = CallRequest {
                service: String::from("net"),
                action: String::from("load_trust"),
                resource: String::from("service:net"),
                args: call_args,
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus
                .call(&req)
                .map_err(|e| format!("net load-trust: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("net load-trust: {}", call_error_detail(&resp, err)));
            }
            let epoch = resp
                .payload
                .get("epoch")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let ca_bytes = resp
                .payload
                .get("ca_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let rtc = u8::from(
                resp.payload
                    .get("rtc")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            );
            let line = if rtc == 1 {
                format!("trust loaded epoch={epoch} ca_bytes={ca_bytes} rtc=1\n")
            } else {
                format!("trust loaded epoch={epoch} ca_bytes={ca_bytes}\n")
            };
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "allow" => {
            if rest.len() < 3 || rest.len() > 4 {
                return Err(String::from(
                    "usage: net allow <host> <udp|tcp|https> <port> [ip]",
                ));
            }
            let host = rest[0].as_str();
            let proto = rest[1].as_str();
            if !matches!(proto, "udp" | "tcp" | "https") {
                return Err(format!(
                    "net allow: invalid protocol '{proto}' (use udp|tcp|https)"
                ));
            }
            let port = parse_port(&rest[2], "net allow")?;
            let mut call_args = vec![
                (String::from("host"), Value::Str(String::from(host))),
                (String::from("protocol"), Value::Str(String::from(proto))),
                (String::from("port"), Value::U64(u64::from(port))),
            ];
            if let Some(ip) = rest.get(3) {
                call_args.push((String::from("ip"), Value::Str(ip.clone())));
            }
            let req = CallRequest {
                service: String::from("net"),
                action: String::from("allow_egress"),
                resource: String::from("service:net"),
                args: call_args,
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("net allow: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("net allow: {}", call_error_detail(&resp, err)));
            }
            let line = match rest.get(3) {
                Some(ip) => format!("egress allowed {host} {proto}:{port} ip={ip}\n"),
                None => format!("egress allowed {host} {proto}:{port}\n"),
            };
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "clear" => {
            if !rest.is_empty() {
                return Err(String::from("usage: net clear"));
            }
            let req = CallRequest {
                service: String::from("net"),
                action: String::from("clear_egress"),
                resource: String::from("service:net"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("net clear: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("net clear: {}", call_error_detail(&resp, err)));
            }
            out.extend_from_slice(b"egress cleared\n");
            Ok(())
        }
        "dns" => {
            if rest.is_empty() || rest.len() > 2 {
                return Err(String::from("usage: net dns <host> [dns_port]"));
            }
            let host = rest[0].as_str();
            let dns_port = match rest.get(1) {
                Some(raw) => parse_port(raw, "net dns")?,
                None => 53,
            };
            let req = CallRequest {
                service: String::from("net"),
                action: String::from("dns"),
                resource: String::from("service:net"),
                args: vec![
                    (String::from("host"), Value::Str(String::from(host))),
                    (String::from("server_port"), Value::U64(u64::from(dns_port))),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus
                .call(&req)
                .map_err(|e| format!("net dns: {host}: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!(
                    "net dns: {host}: {}",
                    call_error_detail(&resp, err)
                ));
            }
            let ip = resp
                .payload
                .get("ip")
                .and_then(Value::as_str)
                .unwrap_or("0.0.0.0");
            let line = format!("{host} -> {ip}\n");
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "dns6" => {
            if rest.is_empty() || rest.len() > 2 {
                return Err(String::from("usage: net dns6 <host> [dns_port]"));
            }
            let host = rest[0].as_str();
            let dns_port = match rest.get(1) {
                Some(raw) => parse_port(raw, "net dns6")?,
                None => 53,
            };
            let req = CallRequest {
                service: String::from("net"),
                action: String::from("dns_aaaa"),
                resource: String::from("service:net"),
                args: vec![
                    (String::from("host"), Value::Str(String::from(host))),
                    (String::from("server_port"), Value::U64(u64::from(dns_port))),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus
                .call(&req)
                .map_err(|e| format!("net dns6: {host}: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!(
                    "net dns6: {host}: {}",
                    call_error_detail(&resp, err)
                ));
            }
            let ipv6 = resp
                .payload
                .get("ipv6")
                .and_then(Value::as_str)
                .unwrap_or("::");
            let line = format!("{host} -> {ipv6}\n");
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "ws" => {
            if rest.len() < 4 || rest.len() > 5 {
                return Err(String::from(
                    "usage: net ws <host> <port> <path> <message> [ip]",
                ));
            }
            let host = rest[0].as_str();
            let port = parse_port(&rest[1], "net ws")?;
            let path = rest[2].as_str();
            let message = rest[3].as_str();
            let mut call_args = vec![
                (String::from("host"), Value::Str(String::from(host))),
                (String::from("port"), Value::U64(u64::from(port))),
                (String::from("path"), Value::Str(String::from(path))),
                (String::from("message"), Value::Str(String::from(message))),
            ];
            if let Some(ip) = rest.get(4) {
                call_args.push((String::from("ip"), Value::Str(ip.clone())));
            }
            let req = CallRequest {
                service: String::from("net"),
                action: String::from("ws_send"),
                resource: String::from("service:net"),
                args: call_args,
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus
                .call(&req)
                .map_err(|e| format!("net ws: {host}: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("net ws: {host}: {}", call_error_detail(&resp, err)));
            }
            let reply = resp
                .payload
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("");
            let line = format!("ws reply ({}B): {reply}\n", reply.len());
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "ntp" => {
            if rest.is_empty() || rest.len() > 2 {
                return Err(String::from("usage: net ntp <server_ip> [port]"));
            }
            let server_ip = rest[0].as_str();
            let port = match rest.get(1) {
                Some(raw) => parse_port(raw, "net ntp")?,
                None => 123,
            };
            let req = CallRequest {
                service: String::from("net"),
                action: String::from("ntp"),
                resource: String::from("service:net"),
                args: vec![
                    (
                        String::from("server_ip"),
                        Value::Str(String::from(server_ip)),
                    ),
                    (String::from("server_port"), Value::U64(u64::from(port))),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus
                .call(&req)
                .map_err(|e| format!("net ntp: {server_ip}: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!(
                    "net ntp: {server_ip}: {}",
                    call_error_detail(&resp, err)
                ));
            }
            let unix_secs = resp
                .payload
                .get("unix_secs")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let unix_nanos = resp
                .payload
                .get("unix_nanos")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let stratum = resp
                .payload
                .get("stratum")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let line = format!("ntp unix={unix_secs}.{unix_nanos:09} stratum={stratum}\n");
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "get" => {
            if rest.len() < 3 || rest.len() > 4 {
                return Err(String::from("usage: net get <host> <port> <path> [ip]"));
            }
            let host = rest[0].as_str();
            let port = parse_port(&rest[1], "net get")?;
            let path = rest[2].as_str();
            let mut call_args = vec![
                (String::from("host"), Value::Str(String::from(host))),
                (String::from("port"), Value::U64(u64::from(port))),
                (String::from("path"), Value::Str(String::from(path))),
            ];
            if let Some(ip) = rest.get(3) {
                call_args.push((String::from("ip"), Value::Str(ip.clone())));
            }
            let req = CallRequest {
                service: String::from("net"),
                action: String::from("https_get"),
                resource: String::from("service:net"),
                args: call_args,
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus
                .call(&req)
                .map_err(|e| format!("net get: {host}: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!(
                    "net get: {host}: {}",
                    call_error_detail(&resp, err)
                ));
            }
            write_http_response(&resp, out);
            Ok(())
        }
        "post" => {
            if rest.len() < 4 || rest.len() > 5 {
                return Err(String::from(
                    "usage: net post <host> <port> <path> <body> [ip]",
                ));
            }
            let host = rest[0].as_str();
            let port = parse_port(&rest[1], "net post")?;
            let path = rest[2].as_str();
            let body = rest[3].as_str();
            let mut call_args = vec![
                (String::from("host"), Value::Str(String::from(host))),
                (String::from("port"), Value::U64(u64::from(port))),
                (String::from("path"), Value::Str(String::from(path))),
                (String::from("body"), Value::Str(String::from(body))),
            ];
            if let Some(ip) = rest.get(4) {
                call_args.push((String::from("ip"), Value::Str(ip.clone())));
            }
            let req = CallRequest {
                service: String::from("net"),
                action: String::from("https_post"),
                resource: String::from("service:net"),
                args: call_args,
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus
                .call(&req)
                .map_err(|e| format!("net post: {host}: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!(
                    "net post: {host}: {}",
                    call_error_detail(&resp, err)
                ));
            }
            write_http_response(&resp, out);
            Ok(())
        }
        "app-policy" => {
            let Some(act) = rest.first().map(String::as_str) else {
                return Err(String::from(
                    "usage: net app-policy <list|set <pid|role> <deny|allow_web|allow_host|clear> [host] [port]|bind <pid> <role>>",
                ));
            };
            match act {
                "list" => {
                    if rest.len() != 1 {
                        return Err(String::from("usage: net app-policy list"));
                    }
                    let req = CallRequest {
                        service: String::from("net"),
                        action: String::from("list_app_policies"),
                        resource: String::from("service:net"),
                        args: Vec::new(),
                        expected_version: None,
                        idempotency_key: None,
                        confirmed: false,
                    };
                    let resp = rbus
                        .call(&req)
                        .map_err(|e| format!("net app-policy list: {e}"))?;
                    if let Err(err) = resp.status {
                        return Err(format!(
                            "net app-policy list: {}",
                            call_error_detail(&resp, err)
                        ));
                    }
                    let count = resp
                        .payload
                        .get("count")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let allowed = resp
                        .payload
                        .get("total_allowed")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let blocked = resp
                        .payload
                        .get("total_blocked")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let hdr = format!(
                        "net app-policy count={count} allowed={allowed} blocked={blocked}\n"
                    );
                    out.extend_from_slice(hdr.as_bytes());
                    if let Some(Value::List(items)) = resp.payload.get("policies") {
                        for item in items {
                            let kind = item.get("kind").and_then(Value::as_str).unwrap_or("role");
                            let target = item.get("target").and_then(Value::as_str).unwrap_or("?");
                            let policy = item.get("policy").and_then(Value::as_str).unwrap_or("?");
                            let host = item.get("host").and_then(Value::as_str).unwrap_or("");
                            let port = item.get("port").and_then(Value::as_u64).unwrap_or(0);
                            let ok = item.get("allowed").and_then(Value::as_u64).unwrap_or(0);
                            let blk = item.get("blocked").and_then(Value::as_u64).unwrap_or(0);
                            let line = if host.is_empty() {
                                format!(
                                    "  [{kind}] {target} policy={policy} allowed={ok} blocked={blk}\n"
                                )
                            } else {
                                format!(
                                    "  [{kind}] {target} policy={policy} host={host}:{port} allowed={ok} blocked={blk}\n"
                                )
                            };
                            out.extend_from_slice(line.as_bytes());
                        }
                    }
                    Ok(())
                }
                "set" => {
                    if rest.len() < 3 || rest.len() > 5 {
                        return Err(String::from(
                            "usage: net app-policy set <pid|role> <deny|allow_web|allow_host|clear> [host] [port]",
                        ));
                    }
                    let target = rest[1].as_str();
                    let policy = rest[2].as_str();
                    let mut call_args = vec![
                        (String::from("target"), Value::Str(String::from(target))),
                        (String::from("policy"), Value::Str(String::from(policy))),
                    ];
                    if let Some(host) = rest.get(3) {
                        call_args.push((String::from("host"), Value::Str(host.clone())));
                    }
                    if let Some(port_s) = rest.get(4) {
                        let port = parse_port(port_s, "net app-policy set")?;
                        call_args.push((String::from("port"), Value::U64(u64::from(port))));
                    }
                    let req = CallRequest {
                        service: String::from("net"),
                        action: String::from("set_app_policy"),
                        resource: String::from("service:net"),
                        args: call_args,
                        expected_version: None,
                        idempotency_key: None,
                        confirmed: false,
                    };
                    let resp = rbus
                        .call(&req)
                        .map_err(|e| format!("net app-policy set: {e}"))?;
                    if let Err(err) = resp.status {
                        return Err(format!(
                            "net app-policy set: {}",
                            call_error_detail(&resp, err)
                        ));
                    }
                    let line = format!("app-policy set target={target} policy={policy}\n");
                    out.extend_from_slice(line.as_bytes());
                    Ok(())
                }
                "bind" => {
                    if rest.len() != 3 {
                        return Err(String::from("usage: net app-policy bind <pid> <role>"));
                    }
                    let pid = rest[1].as_str();
                    let role = rest[2].as_str();
                    let req = CallRequest {
                        service: String::from("net"),
                        action: String::from("set_app_policy"),
                        resource: String::from("service:net"),
                        args: vec![
                            (String::from("target"), Value::Str(String::from(pid))),
                            (
                                String::from("policy"),
                                Value::Str(String::from("bind_role")),
                            ),
                            (String::from("role"), Value::Str(String::from(role))),
                        ],
                        expected_version: None,
                        idempotency_key: None,
                        confirmed: false,
                    };
                    let resp = rbus
                        .call(&req)
                        .map_err(|e| format!("net app-policy bind: {e}"))?;
                    if let Err(err) = resp.status {
                        return Err(format!(
                            "net app-policy bind: {}",
                            call_error_detail(&resp, err)
                        ));
                    }
                    let line = format!("app-policy bound pid={pid} role={role}\n");
                    out.extend_from_slice(line.as_bytes());
                    Ok(())
                }
                _ => Err(String::from(
                    "usage: net app-policy <list|set <pid|role> <deny|allow_web|allow_host|clear> [host] [port]|bind <pid> <role>>",
                )),
            }
        }
        "stats" => crate::m58_cmds::cmd_net_stats(rest, rbus, out),
        "doh" => crate::m58_cmds::cmd_net_doh(rest, rbus, out),
        _ => Err(format!("net: unknown subcommand '{sub}'")),
    }
}

fn write_http_response(resp: &CallResponse, out: &mut Vec<u8>) {
    let status = resp
        .payload
        .get("status")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let header = format!("status={status}\n");
    out.extend_from_slice(header.as_bytes());
    match resp.payload.get("body") {
        Some(Value::Str(s)) => {
            out.extend_from_slice(s.as_bytes());
            if !s.is_empty() && !s.ends_with('\n') {
                out.push(b'\n');
            }
        }
        Some(Value::Bytes(b)) => {
            out.extend_from_slice(b);
            if !b.is_empty() && !b.ends_with(b"\n") {
                out.push(b'\n');
            }
        }
        _ => {}
    }
}

/// Executes `pkg <install|rollback|list|repo-list|fetch|slots|upgrade|health-confirm|slot-rollback> ...` over `RBus`.
pub fn cmd_pkg(
    cwd: &str,
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    require_rbus(rbus)?;
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(String::from(
            "usage: pkg <install|rollback|list|repo-list|fetch|slots|upgrade|health-confirm|slot-rollback> ...",
        ));
    };
    let rest = &args[1..];
    match sub {
        "install" => {
            if rest.len() != 1 {
                return Err(String::from("usage: pkg install <rpkg_path>"));
            }
            let target = resolve_path(cwd, &rest[0])
                .map_err(|e| format!("pkg install: {}: {e}", rest[0]))?;
            let req = CallRequest {
                service: String::from("pkg"),
                action: String::from("install"),
                resource: String::from("service:pkg"),
                args: vec![(String::from("path"), Value::Str(target.clone()))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus
                .call(&req)
                .map_err(|e| format!("pkg install: {target}: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!(
                    "pkg install: {target}: {}",
                    call_error_detail(&resp, err)
                ));
            }
            let name = resp
                .payload
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let version = resp
                .payload
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or("0");
            let snapshot = resp
                .payload
                .get("snapshot")
                .and_then(Value::as_str)
                .unwrap_or("-");
            let files = resp
                .payload
                .get("files_installed")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let line = format!("installed {name} {version} snapshot={snapshot} files={files}\n");
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "rollback" => {
            if rest.len() != 1 {
                return Err(String::from("usage: pkg rollback <snapshot>"));
            }
            let snap = rest[0].as_str();
            let req = CallRequest {
                service: String::from("pkg"),
                action: String::from("rollback"),
                resource: String::from("service:pkg"),
                args: vec![(String::from("snapshot"), Value::Str(String::from(snap)))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus
                .call(&req)
                .map_err(|e| format!("pkg rollback: {snap}: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!(
                    "pkg rollback: {snap}: {}",
                    call_error_detail(&resp, err)
                ));
            }
            let line = format!("rolled back package snapshot '{snap}'\n");
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "list" => {
            if !rest.is_empty() {
                return Err(String::from("usage: pkg list"));
            }
            let req = CallRequest {
                service: String::from("pkg"),
                action: String::from("list"),
                resource: String::from("service:pkg"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("pkg list: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("pkg list: {}", call_error_detail(&resp, err)));
            }
            let mut text = String::new();
            let packages = match resp.payload.get("packages") {
                Some(Value::List(items)) => items.as_slice(),
                _ => &[],
            };
            if packages.is_empty() {
                let _ = writeln!(text, "(no packages)");
            } else {
                let _ = writeln!(
                    text,
                    "NAME             VERSION  SNAPSHOT                 FILES"
                );
                for item in packages {
                    let name = item.get("name").and_then(Value::as_str).unwrap_or("-");
                    let version = item.get("version").and_then(Value::as_str).unwrap_or("-");
                    let snapshot = item.get("snapshot").and_then(Value::as_str).unwrap_or("-");
                    let files = item
                        .get("files_installed")
                        .and_then(Value::as_u64)
                        .or_else(|| match item.get("files") {
                            Some(Value::List(list)) => Some(list.len() as u64),
                            _ => None,
                        })
                        .unwrap_or(0);
                    let _ = writeln!(text, "{name:<16} {version:<8} {snapshot:<24} {files}");
                }
            }
            out.extend_from_slice(text.as_bytes());
            Ok(())
        }
        "repo-list" => {
            if rest.len() < 3 || rest.len() > 4 {
                return Err(String::from(
                    "usage: pkg repo-list <host> <port> <index_path> [ip]",
                ));
            }
            let port = parse_port(&rest[1], "pkg repo-list")?;
            let mut call_args = vec![
                (String::from("host"), Value::Str(rest[0].clone())),
                (String::from("port"), Value::U64(u64::from(port))),
                (String::from("path"), Value::Str(rest[2].clone())),
            ];
            if let Some(ip) = rest.get(3) {
                call_args.push((String::from("ip"), Value::Str(ip.clone())));
            }
            let req = CallRequest {
                service: String::from("pkg"),
                action: String::from("repo_list"),
                resource: String::from("service:pkg"),
                args: call_args,
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("pkg repo-list: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("pkg repo-list: {}", call_error_detail(&resp, err)));
            }
            let channel = resp
                .payload
                .get("channel")
                .and_then(Value::as_str)
                .unwrap_or("-");
            let mut text = format!("repo channel={channel}\n");
            if let Some(Value::List(items)) = resp.payload.get("entries") {
                for item in items {
                    let name = item.get("name").and_then(Value::as_str).unwrap_or("-");
                    let version = item.get("version").and_then(Value::as_str).unwrap_or("-");
                    let path = item.get("path").and_then(Value::as_str).unwrap_or("-");
                    let size = item.get("size").and_then(Value::as_u64).unwrap_or(0);
                    let _ = writeln!(text, "  {name} {version} {path} ({size} B)");
                }
            }
            out.extend_from_slice(text.as_bytes());
            Ok(())
        }
        "fetch" => {
            if rest.len() < 4 || rest.len() > 5 {
                return Err(String::from(
                    "usage: pkg fetch <host> <port> <index_path> <name> [ip]",
                ));
            }
            let port = parse_port(&rest[1], "pkg fetch")?;
            let mut call_args = vec![
                (String::from("host"), Value::Str(rest[0].clone())),
                (String::from("port"), Value::U64(u64::from(port))),
                (String::from("index_path"), Value::Str(rest[2].clone())),
                (String::from("name"), Value::Str(rest[3].clone())),
            ];
            if let Some(ip) = rest.get(4) {
                call_args.push((String::from("ip"), Value::Str(ip.clone())));
            }
            let req = CallRequest {
                service: String::from("pkg"),
                action: String::from("fetch"),
                resource: String::from("service:pkg"),
                args: call_args,
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("pkg fetch: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("pkg fetch: {}", call_error_detail(&resp, err)));
            }
            let name = resp
                .payload
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("-");
            let version = resp
                .payload
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or("-");
            let dest = resp
                .payload
                .get("dest")
                .and_then(Value::as_str)
                .unwrap_or("-");
            let bytes = resp
                .payload
                .get("bytes")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let line = format!("fetched {name} {version} -> {dest} ({bytes} B)\n");
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "slots" => {
            if !rest.is_empty() {
                return Err(String::from("usage: pkg slots"));
            }
            let req = CallRequest {
                service: String::from("pkg"),
                action: String::from("slots"),
                resource: String::from("service:pkg"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("pkg slots: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("pkg slots: {}", call_error_detail(&resp, err)));
            }
            let active = resp
                .payload
                .get("active_slot")
                .and_then(Value::as_str)
                .unwrap_or("?");
            let version = resp
                .payload
                .get("active_version")
                .and_then(Value::as_str)
                .unwrap_or("?");
            let pending = resp
                .payload
                .get("pending_slot")
                .and_then(Value::as_str)
                .unwrap_or("-");
            let snap = resp
                .payload
                .get("rollback_snapshot")
                .and_then(Value::as_str)
                .unwrap_or("-");
            let healthy = resp
                .payload
                .get("health_confirmed")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let health = if healthy { "confirmed" } else { "pending" };
            let line = format!(
                "slots active={active} version={version} health={health} pending={pending} rollback={snap}\n"
            );
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "upgrade" => {
            if rest.len() != 1 {
                return Err(String::from("usage: pkg upgrade <rpkg_path>"));
            }
            let target = resolve_path(cwd, &rest[0])
                .map_err(|e| format!("pkg upgrade: {}: {e}", rest[0]))?;
            let req = CallRequest {
                service: String::from("pkg"),
                action: String::from("upgrade"),
                resource: String::from("service:pkg"),
                args: vec![(String::from("path"), Value::Str(target.clone()))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus
                .call(&req)
                .map_err(|e| format!("pkg upgrade: {target}: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!(
                    "pkg upgrade: {target}: {}",
                    call_error_detail(&resp, err)
                ));
            }
            let active = resp
                .payload
                .get("active_slot")
                .and_then(Value::as_str)
                .unwrap_or("?");
            let version = resp
                .payload
                .get("active_version")
                .and_then(Value::as_str)
                .unwrap_or("?");
            let snap = resp
                .payload
                .get("rollback_snapshot")
                .and_then(Value::as_str)
                .unwrap_or("-");
            let line = format!(
                "upgraded slot={active} version={version} health=pending rollback={snap}\n"
            );
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "health-confirm" => {
            if !rest.is_empty() {
                return Err(String::from("usage: pkg health-confirm"));
            }
            let req = CallRequest {
                service: String::from("pkg"),
                action: String::from("health_confirm"),
                resource: String::from("service:pkg"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus
                .call(&req)
                .map_err(|e| format!("pkg health-confirm: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!(
                    "pkg health-confirm: {}",
                    call_error_detail(&resp, err)
                ));
            }
            let active = resp
                .payload
                .get("active_slot")
                .and_then(Value::as_str)
                .unwrap_or("?");
            let version = resp
                .payload
                .get("active_version")
                .and_then(Value::as_str)
                .unwrap_or("?");
            let line = format!("health confirmed slot={active} version={version}\n");
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "slot-rollback" => {
            if !rest.is_empty() {
                return Err(String::from("usage: pkg slot-rollback"));
            }
            let req = CallRequest {
                service: String::from("pkg"),
                action: String::from("slot_rollback"),
                resource: String::from("service:pkg"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus
                .call(&req)
                .map_err(|e| format!("pkg slot-rollback: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!(
                    "pkg slot-rollback: {}",
                    call_error_detail(&resp, err)
                ));
            }
            let active = resp
                .payload
                .get("active_slot")
                .and_then(Value::as_str)
                .unwrap_or("?");
            let version = resp
                .payload
                .get("active_version")
                .and_then(Value::as_str)
                .unwrap_or("?");
            let snap = resp
                .payload
                .get("rolled_snapshot")
                .and_then(Value::as_str)
                .unwrap_or("-");
            let line =
                format!("slot rolled back active={active} version={version} snapshot={snap}\n");
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        _ => Err(format!(
            "pkg: unknown subcommand '{sub}' (use install|rollback|list|repo-list|fetch|slots|upgrade|health-confirm|slot-rollback)"
        )),
    }
}

/// Launches a standalone disk-resident `RBus` agent (`agent <elf_path> <args...>` or
/// `agent-run <workspace> <elf_path> <args...>`) using the zero-race `SPAWN_RBUS` ->
/// explicit scoped `ADR-0002` grant -> `START_WAIT` lifecycle.
#[allow(clippy::too_many_arguments)]
pub fn cmd_agent(
    cwd: &str,
    explicit_workspace: bool,
    args: &[String],
    sup: &mut impl SupervisorClient,
    vfs: &mut impl ShellVfs,
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !vfs.available() {
        return Err(String::from("agent: filesystem unavailable"));
    }
    require_rbus(rbus)?;

    let (workspace_opt, elf_raw, agent_args) = if explicit_workspace {
        if args.len() < 2 {
            return Err(String::from(
                "usage: agent-run <workspace> <elf_path> [args...]",
            ));
        }
        let ws = resolve_path(cwd, &args[0]).map_err(|e| format!("agent-run: {}: {e}", args[0]))?;
        (Some(ws), args[1].as_str(), &args[2..])
    } else {
        if args.is_empty() {
            return Err(String::from("usage: agent <elf_path> [args...]"));
        }
        let detected_ws = args[1..]
            .iter()
            .find_map(|tok| tok.strip_prefix("workspace="))
            .map(|raw| resolve_path(cwd, raw).map_err(|e| format!("agent: {raw}: {e}")))
            .transpose()?;
        (detected_ws, args[0].as_str(), &args[1..])
    };

    let elf_path = resolve_path(cwd, elf_raw).map_err(|e| format!("agent: {elf_raw}: {e}"))?;
    let mut fw_policy_opt: Option<&str> = None;
    let mut forwarded_args: Vec<&str> = Vec::with_capacity(agent_args.len());
    for tok in agent_args {
        if let Some(pol) = tok.strip_prefix("fw_policy=") {
            fw_policy_opt = Some(pol);
        } else {
            forwarded_args.push(tok.as_str());
        }
    }
    let arg_str = forwarded_args.join(" ");
    let arg_bytes = (!arg_str.is_empty()).then_some(arg_str.as_bytes());
    let bundle = vfs
        .prepare_exec_vmos(&elf_path, arg_bytes)
        .map_err(|e| format!("agent: {elf_path}: {e}"))?;

    // 1. Spawn dormant unprivileged RBus child to obtain its kernel-authenticated live PID.
    let child_pid = sup
        .spawn_rbus(bundle)
        .map_err(|_| format!("agent: supervisor refused to spawn {elf_path}"))?;
    let subject = SubjectId::new(DEFAULT_BOOT_GEN, child_pid);

    // 2. Issue explicit scoped ADR-0002 grants BEFORE the child executes its first instruction.
    if let Some(ref ws) = workspace_opt {
        let expires = Some(rbus.clock_ticks().saturating_add(AGENT_GRANT_TTL_TICKS));
        let ws_scope = match ResourceScope::workspace(ws) {
            Ok(scope) => scope,
            Err(e) => {
                let _ = sup.kill_child(child_pid);
                return Err(format!("agent: invalid workspace scope '{ws}': {e}"));
            }
        };
        let net_scope = ResourceScope::service("net").expect("valid net service scope");

        let ws_grant = GrantIssuePayload {
            subject,
            scope: ws_scope,
            actions: ActionMask::READ | ActionMask::WRITE,
            autonomy: AutonomyMode::Delegated,
            confirmation: ConfirmationPolicy::None,
            expires_tick: expires,
            snapshot_name: None,
        };
        let net_grant = GrantIssuePayload {
            subject,
            scope: net_scope,
            actions: ActionMask::READ | ActionMask::WRITE,
            autonomy: AutonomyMode::Delegated,
            confirmation: ConfirmationPolicy::None,
            expires_tick: expires,
            snapshot_name: None,
        };
        if let Err(err) = rbus
            .grant_issue(&ws_grant)
            .and_then(|_| rbus.grant_issue(&net_grant))
        {
            let _ = rbus.revoke_subject(subject);
            let _ = sup.kill_child(child_pid);
            return Err(format!("agent: failed to issue scoped grants: {err}"));
        }
    }

    // Optional zero-race per-app network egress firewall profile before starting the child.
    if let Some(pol) = fw_policy_opt {
        let fw_req = CallRequest {
            service: String::from("net"),
            action: String::from("set_app_policy"),
            resource: String::from("service:net"),
            args: vec![
                (String::from("target"), Value::Str(format!("{child_pid}"))),
                (String::from("policy"), Value::Str(String::from(pol))),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        if let Ok(resp) = rbus.call(&fw_req)
            && resp.status.is_err()
        {
            let _ = rbus.revoke_subject(subject);
            let _ = sup.kill_child(child_pid);
            return Err(format!("agent: invalid fw_policy '{pol}'"));
        }
    }

    // 3. Start the granted child in the foreground with console ownership and wait for exit.
    let flags = supervisor::EXEC_FLAG_FOREGROUND | supervisor::EXEC_FLAG_CONSOLE;
    let outcome = match sup.start_wait(child_pid, flags) {
        Ok(outcome) => outcome,
        Err(_) => {
            let _ = rbus.revoke_subject(subject);
            let _ = sup.kill_child(child_pid);
            return Err(format!("agent: failed to start pid={child_pid}"));
        }
    };

    // 4. Revoke subject grants immediately on completion so zero standing grants linger.
    let _ = rbus.revoke_subject(subject);

    let line = format!(
        "agent pid={} exited ({})\n",
        outcome.pid,
        format_exit(outcome.exit_kind, outcome.exit_code)
    );
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use rustic_sdk::{
        rbus::{AuditEntry, GrantId, GrantRecord, ServiceDesc},
        vfs::{DiffEntry, DirEntry, FsStats, SnapshotInfo, Stat, VfsError},
    };

    use crate::{
        commands::{ChildStatus, ClientError, ExecOutcome, ServiceInfo},
        fs_cmds::ExecVmoBundle,
    };

    struct MockSup {
        spawned_bundles: Vec<ExecVmoBundle>,
        started: Vec<(u64, u64)>,
        killed: Vec<u64>,
        next_pid: u64,
        exit_code: u64,
    }

    impl MockSup {
        fn new() -> Self {
            Self {
                spawned_bundles: Vec::new(),
                started: Vec::new(),
                killed: Vec::new(),
                next_pid: 20,
                exit_code: 0,
            }
        }
    }

    impl SupervisorClient for MockSup {
        fn info(&mut self) -> Result<[u64; 8], ClientError> {
            Err(ClientError)
        }
        fn process(&mut self, _: u64) -> Result<[u64; 8], ClientError> {
            Err(ClientError)
        }
        fn request_exit(&mut self) -> Result<(), ClientError> {
            Ok(())
        }
        fn exec_vmo(&mut self, _: ExecVmoBundle, _: u64) -> Result<ExecOutcome, ClientError> {
            Err(ClientError)
        }
        fn spawn_rbus(&mut self, bundle: ExecVmoBundle) -> Result<u64, ClientError> {
            self.spawned_bundles.push(bundle);
            let pid = self.next_pid;
            self.next_pid += 1;
            Ok(pid)
        }
        fn start_wait(&mut self, pid: u64, flags: u64) -> Result<ExecOutcome, ClientError> {
            self.started.push((pid, flags));
            Ok(ExecOutcome {
                pid,
                exit_kind: supervisor::EXIT_CODE,
                exit_code: self.exit_code,
            })
        }
        fn kill_child(&mut self, pid: u64) -> Result<(), ClientError> {
            self.killed.push(pid);
            Ok(())
        }
        fn poll_child(&mut self, _: u64) -> Result<ChildStatus, ClientError> {
            Err(ClientError)
        }
        fn wait_child(&mut self, _: u64) -> Result<(u64, u64), ClientError> {
            Ok((supervisor::EXIT_CODE, self.exit_code))
        }
        fn services(&mut self) -> Result<ServiceInfo, ClientError> {
            Ok(ServiceInfo::default())
        }
    }

    struct MinimalVfs {
        last_elf: Option<String>,
        last_arg: Option<Vec<u8>>,
    }

    impl MinimalVfs {
        fn new() -> Self {
            Self {
                last_elf: None,
                last_arg: None,
            }
        }
    }

    impl ShellVfs for MinimalVfs {
        fn available(&self) -> bool {
            true
        }
        fn read_to_vec(&mut self, _: &str) -> Result<Vec<u8>, VfsError> {
            Err(VfsError::Unsupported)
        }
        fn write_all(&mut self, _: &str, _: &[u8], _: bool) -> Result<(), VfsError> {
            Err(VfsError::Unsupported)
        }
        fn stat(&mut self, _: &str) -> Result<Stat, VfsError> {
            Err(VfsError::Unsupported)
        }
        fn readdir(&mut self, _: &str) -> Result<Vec<DirEntry>, VfsError> {
            Err(VfsError::Unsupported)
        }
        fn mkdir(&mut self, _: &str) -> Result<u64, VfsError> {
            Err(VfsError::Unsupported)
        }
        fn unlink(&mut self, _: &str) -> Result<(), VfsError> {
            Err(VfsError::Unsupported)
        }
        fn rmdir(&mut self, _: &str) -> Result<(), VfsError> {
            Err(VfsError::Unsupported)
        }
        fn rename(&mut self, _: &str, _: &str) -> Result<(), VfsError> {
            Err(VfsError::Unsupported)
        }
        fn sync_path(&mut self, _: &str) -> Result<(), VfsError> {
            Err(VfsError::Unsupported)
        }
        fn statfs(&mut self, _: &str) -> Result<FsStats, VfsError> {
            Err(VfsError::Unsupported)
        }
        fn snap_create(&mut self, _: &str, _: &str) -> Result<(u64, u64), VfsError> {
            Err(VfsError::Unsupported)
        }
        fn snap_list(&mut self, _: &str) -> Result<Vec<SnapshotInfo>, VfsError> {
            Err(VfsError::Unsupported)
        }
        fn snap_rollback(&mut self, _: &str, _: &str) -> Result<(), VfsError> {
            Err(VfsError::Unsupported)
        }
        fn snap_delete(&mut self, _: &str, _: &str) -> Result<(), VfsError> {
            Err(VfsError::Unsupported)
        }
        fn snap_diff(
            &mut self,
            _: &str,
            _: Option<&str>,
            _: Option<&str>,
        ) -> Result<Vec<DiffEntry>, VfsError> {
            Err(VfsError::Unsupported)
        }
        fn prepare_exec_vmos(
            &mut self,
            elf_path: &str,
            arg: Option<&[u8]>,
        ) -> Result<ExecVmoBundle, VfsError> {
            self.last_elf = Some(elf_path.to_string());
            self.last_arg = arg.map(|b| b.to_vec());
            Ok(ExecVmoBundle {
                elf_vmo: 50,
                elf_len: 4096,
                arg_vmo: if arg.is_some() { 51 } else { 0 },
                arg_len: arg.map_or(0, |b| b.len()),
            })
        }
    }

    struct MockM4RBus {
        calls: Vec<CallRequest>,
        issued: Vec<GrantIssuePayload>,
        revoked: Vec<SubjectId>,
    }

    impl MockM4RBus {
        fn new() -> Self {
            Self {
                calls: Vec::new(),
                issued: Vec::new(),
                revoked: Vec::new(),
            }
        }
    }

    impl ShellRBus for MockM4RBus {
        fn available(&self) -> bool {
            true
        }
        fn mcp_pid(&self) -> u64 {
            0
        }
        fn clock_ticks(&self) -> u64 {
            500
        }
        fn list(&mut self) -> Result<Vec<String>, RBusError> {
            Ok(vec![String::from("net"), String::from("pkg")])
        }
        fn describe(&mut self, _: &str) -> Result<ServiceDesc, RBusError> {
            Err(RBusError::NotFound)
        }
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            self.calls.push(req.clone());
            match (req.service.as_str(), req.action.as_str()) {
                ("net", "info") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("ip"), Value::Str(String::from("10.0.2.15"))),
                        (
                            String::from("gateway"),
                            Value::Str(String::from("10.0.2.2")),
                        ),
                        (String::from("dns"), Value::Str(String::from("10.0.2.3"))),
                        (
                            String::from("mac"),
                            Value::Str(String::from("52:54:00:12:34:56")),
                        ),
                        (String::from("dhcp"), Value::Bool(true)),
                        (String::from("rules"), Value::U64(2)),
                        (String::from("anchors"), Value::U64(3)),
                    ]),
                    audit_seq: 1,
                }),
                ("net", "load_trust") => {
                    let is_rtc = req.arg("epoch_path").and_then(Value::as_str) == Some("rtc");
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (
                                String::from("epoch"),
                                Value::U64(if is_rtc { 0 } else { 1_770_000_000 }),
                            ),
                            (
                                String::from("ca_bytes"),
                                Value::U64(if is_rtc { 3200 } else { 420 }),
                            ),
                            (String::from("rtc"), Value::Bool(is_rtc)),
                        ]),
                        audit_seq: 1,
                    })
                }
                ("net", "allow_egress") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("allowed"), Value::Bool(true))]),
                    audit_seq: 2,
                }),
                ("net", "clear_egress") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("cleared"), Value::Bool(true))]),
                    audit_seq: 3,
                }),
                ("net", "dns") => {
                    let host = req.arg("host").and_then(Value::as_str).unwrap_or("");
                    if host == "nxdomain.rustic.test" {
                        Ok(CallResponse {
                            status: Err(RBusError::NotFound),
                            new_version: None,
                            payload: Value::Map(vec![(
                                String::from("error"),
                                Value::Str(String::from("dns_nxdomain")),
                            )]),
                            audit_seq: 4,
                        })
                    } else {
                        Ok(CallResponse {
                            status: Ok(()),
                            new_version: None,
                            payload: Value::Map(vec![
                                (String::from("host"), Value::Str(host.to_string())),
                                (String::from("ip"), Value::Str(String::from("10.0.2.2"))),
                            ]),
                            audit_seq: 4,
                        })
                    }
                }
                ("net", "https_get") => {
                    let host = req.arg("host").and_then(Value::as_str).unwrap_or("");
                    if host == "expired.rustic.test" {
                        Ok(CallResponse {
                            status: Err(RBusError::Denied),
                            new_version: None,
                            payload: Value::Map(vec![(
                                String::from("error"),
                                Value::Str(String::from("cert_expired")),
                            )]),
                            audit_seq: 5,
                        })
                    } else {
                        Ok(CallResponse {
                            status: Ok(()),
                            new_version: None,
                            payload: Value::Map(vec![
                                (String::from("status"), Value::U64(200)),
                                (
                                    String::from("body"),
                                    Value::Str(String::from("hello tls\n")),
                                ),
                            ]),
                            audit_seq: 5,
                        })
                    }
                }
                ("pkg", "install") => {
                    let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                    if path.contains("tampered") {
                        Ok(CallResponse {
                            status: Err(RBusError::Denied),
                            new_version: None,
                            payload: Value::Map(vec![(
                                String::from("error"),
                                Value::Str(String::from("invalid_signature")),
                            )]),
                            audit_seq: 6,
                        })
                    } else {
                        Ok(CallResponse {
                            status: Ok(()),
                            new_version: None,
                            payload: Value::Map(vec![
                                (String::from("name"), Value::Str(String::from("demo"))),
                                (String::from("version"), Value::Str(String::from("2.0"))),
                                (
                                    String::from("snapshot"),
                                    Value::Str(String::from("pkg-pre-demo-1")),
                                ),
                                (String::from("files_installed"), Value::U64(1)),
                            ]),
                            audit_seq: 6,
                        })
                    }
                }
                ("pkg", "rollback") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("rolled_back"), Value::Bool(true))]),
                    audit_seq: 7,
                }),
                ("pkg", "list") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(
                        String::from("packages"),
                        Value::List(vec![Value::Map(vec![
                            (String::from("name"), Value::Str(String::from("demo"))),
                            (String::from("version"), Value::Str(String::from("2.0"))),
                            (
                                String::from("snapshot"),
                                Value::Str(String::from("pkg-pre-demo-1")),
                            ),
                            (String::from("files_installed"), Value::U64(1)),
                        ])]),
                    )]),
                    audit_seq: 8,
                }),
                _ => Err(RBusError::NotFound),
            }
        }
        fn grant_issue(&mut self, payload: &GrantIssuePayload) -> Result<GrantId, RBusError> {
            self.issued.push(payload.clone());
            Ok(GrantId(self.issued.len() as u64))
        }
        fn grant_revoke(&mut self, _: GrantId) -> Result<(), RBusError> {
            Ok(())
        }
        fn revoke_subject(&mut self, subject: SubjectId) -> Result<u64, RBusError> {
            self.revoked.push(subject);
            Ok(self.issued.len() as u64)
        }
        fn grant_list(&mut self) -> Result<Vec<GrantRecord>, RBusError> {
            Ok(Vec::new())
        }
        fn audit_tail(&mut self, _: usize) -> Result<Vec<AuditEntry>, RBusError> {
            Ok(Vec::new())
        }
    }

    fn s(v: &str) -> String {
        v.to_string()
    }

    #[test]
    fn net_and_pkg_commands_surface_exact_results_and_errors() {
        let mut rbus = MockM4RBus::new();

        let mut out = Vec::new();
        cmd_net(&[s("info")], &mut rbus, &mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "net ip=10.0.2.15 gw=10.0.2.2 dns=10.0.2.3 mac=52:54:00:12:34:56 dhcp=1 rules=2 anchors=3 mask=255.255.255.0 ntp=0 ipv6=fe80::\n"
        );

        let mut out = Vec::new();
        cmd_net(&[s("load-trust")], &mut rbus, &mut out).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "trust loaded epoch=1770000000 ca_bytes=420\n"
        );

        let mut out = Vec::new();
        cmd_net(
            &[s("load-trust"), s("/etc/ssl/ca-bundle.pem"), s("rtc")],
            &mut rbus,
            &mut out,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "trust loaded epoch=0 ca_bytes=3200 rtc=1\n"
        );

        let mut out = Vec::new();
        cmd_net(
            &[s("allow"), s("fixture.rustic.test"), s("https"), s("8443")],
            &mut rbus,
            &mut out,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "egress allowed fixture.rustic.test https:8443\n"
        );

        let mut out = Vec::new();
        cmd_net(
            &[s("dns"), s("fixture.rustic.test"), s("5353")],
            &mut rbus,
            &mut out,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "fixture.rustic.test -> 10.0.2.2\n"
        );

        let mut out = Vec::new();
        let nx_err = cmd_net(
            &[s("dns"), s("nxdomain.rustic.test"), s("5353")],
            &mut rbus,
            &mut out,
        )
        .unwrap_err();
        assert!(
            nx_err.contains("dns_nxdomain"),
            "unexpected error: {nx_err}"
        );

        let mut out = Vec::new();
        cmd_net(
            &[s("get"), s("fixture.rustic.test"), s("8443"), s("/hello")],
            &mut rbus,
            &mut out,
        )
        .unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "status=200\nhello tls\n");

        let mut out = Vec::new();
        let exp_err = cmd_net(
            &[s("get"), s("expired.rustic.test"), s("8444"), s("/hello")],
            &mut rbus,
            &mut out,
        )
        .unwrap_err();
        assert!(
            exp_err.contains("cert_expired"),
            "unexpected error: {exp_err}"
        );

        let mut out = Vec::new();
        cmd_net(&[s("clear")], &mut rbus, &mut out).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "egress cleared\n");

        let mut out = Vec::new();
        let bad_pkg = cmd_pkg(
            "/",
            &[s("install"), s("/packages/tampered.rpkg")],
            &mut rbus,
            &mut out,
        )
        .unwrap_err();
        assert!(
            bad_pkg.contains("invalid_signature"),
            "unexpected error: {bad_pkg}"
        );

        let mut out = Vec::new();
        cmd_pkg(
            "/",
            &[s("install"), s("/packages/demo.rpkg")],
            &mut rbus,
            &mut out,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "installed demo 2.0 snapshot=pkg-pre-demo-1 files=1\n"
        );

        let mut out = Vec::new();
        cmd_pkg("/", &[s("list")], &mut rbus, &mut out).unwrap();
        let list_out = String::from_utf8(out).unwrap();
        assert!(list_out.contains("demo") && list_out.contains("pkg-pre-demo-1"));

        let mut out = Vec::new();
        cmd_pkg(
            "/",
            &[s("rollback"), s("pkg-pre-demo-1")],
            &mut rbus,
            &mut out,
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "rolled back package snapshot 'pkg-pre-demo-1'\n"
        );
    }

    #[test]
    fn agent_uses_zero_race_spawn_grant_start_and_revoke_lifecycle() {
        let mut sup = MockSup::new();
        let mut vfs = MinimalVfs::new();
        let mut rbus = MockM4RBus::new();
        let mut out = Vec::new();

        cmd_agent(
            "/",
            false,
            &[
                s("/bin/guest-agent.elf"),
                s("provider_host=model.rustic.test"),
                s("port=8443"),
                s("workspace=/work/agent"),
                s("file=/work/agent/task.txt"),
                s("max_steps=2"),
            ],
            &mut sup,
            &mut vfs,
            &mut rbus,
            &mut out,
        )
        .unwrap();

        assert_eq!(vfs.last_elf.as_deref(), Some("/bin/guest-agent.elf"));
        assert_eq!(
            vfs.last_arg.as_deref(),
            Some(
                b"provider_host=model.rustic.test port=8443 workspace=/work/agent file=/work/agent/task.txt max_steps=2"
                    .as_slice()
            )
        );
        assert_eq!(sup.spawned_bundles.len(), 1);
        assert_eq!(rbus.issued.len(), 2);
        assert_eq!(rbus.issued[0].subject, SubjectId::new(DEFAULT_BOOT_GEN, 20));
        assert_eq!(
            rbus.issued[0].scope,
            ResourceScope::Workspace(String::from("/work/agent"))
        );
        assert_eq!(rbus.issued[0].actions, ActionMask::READ | ActionMask::WRITE);
        assert_eq!(
            rbus.issued[1].scope,
            ResourceScope::Service(String::from("net"))
        );
        assert_eq!(rbus.issued[1].actions, ActionMask::READ | ActionMask::WRITE);
        assert_eq!(
            sup.started,
            vec![(
                20,
                supervisor::EXEC_FLAG_FOREGROUND | supervisor::EXEC_FLAG_CONSOLE
            )]
        );
        assert_eq!(rbus.revoked, vec![SubjectId::new(DEFAULT_BOOT_GEN, 20)]);
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "agent pid=20 exited (code=0)\n"
        );
    }
}
