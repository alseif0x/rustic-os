// SPDX-License-Identifier: Apache-2.0
//! Standalone `ping` shell command over `RBus` `net.ping` (ICMPv4/ICMPv6 Echo).

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{CallRequest, Value};

use crate::{m4_cmds::call_error_detail, rbus_cmds::ShellRBus};

/// Sends one or more ICMP Echo requests (`ping [-c N] <ip|host>`) over `RBus` `net.ping`.
pub fn cmd_ping(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !rbus.available() {
        return Err(String::from("error: rbus service unavailable"));
    }
    let mut count = 3u32;
    let mut target: Option<&str> = None;
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == "-c" && i + 1 < args.len() {
            count = args[i + 1]
                .parse::<u32>()
                .ok()
                .filter(|&n| (1..=10).contains(&n))
                .ok_or_else(|| String::from("ping: -c count must be 1..=10"))?;
            i += 2;
        } else if target.is_none() && !args[i].starts_with('-') {
            target = Some(args[i].as_str());
            i += 1;
        } else {
            return Err(String::from("usage: ping [-c count] <ip|host>"));
        }
    }
    let Some(target) = target else {
        return Err(String::from("usage: ping [-c count] <ip|host>"));
    };
    let mut ok_count = 0u32;
    for seq in 1..=count {
        let req = CallRequest {
            service: String::from("net"),
            action: String::from("ping"),
            resource: String::from("service:net"),
            args: vec![(String::from("target"), Value::Str(String::from(target)))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = rbus
            .call(&req)
            .map_err(|e| format!("ping: {target}: {e}"))?;
        if let Err(err) = resp.status {
            let line = format!(
                "Request timeout for icmp_seq {seq} ({})\n",
                call_error_detail(&resp, err)
            );
            out.extend_from_slice(line.as_bytes());
            continue;
        }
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
        let line = format!("{bytes} bytes from {ip}: icmp_seq={seq} ttl={ttl} time={rtt_ms}ms\n");
        out.extend_from_slice(line.as_bytes());
        ok_count += 1;
    }
    let loss = ((count - ok_count) * 100) / count;
    let summary = format!(
        "--- {target} ping statistics ---\n{count} packets transmitted, {ok_count} received, {loss}% packet loss\n"
    );
    out.extend_from_slice(summary.as_bytes());
    Ok(())
}
