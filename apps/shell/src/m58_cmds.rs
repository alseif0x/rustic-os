// SPDX-License-Identifier: Apache-2.0
//! M58 shell commands for HTTP/2, TLS connection pool statistics (`net stats`),
//! and RFC 8484 DNS-over-HTTPS resolver configuration (`net doh`).

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{CallRequest, Value};

use crate::{m4_cmds::call_error_detail, rbus_cmds::ShellRBus};

pub(crate) fn cmd_net_stats(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !rest.is_empty() {
        return Err(String::from("usage: net stats"));
    }
    let req = CallRequest {
        service: String::from("net"),
        action: String::from("stats"),
        resource: String::from("service:net"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = rbus.call(&req).map_err(|e| format!("net stats: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("net stats: {}", call_error_detail(&resp, err)));
    }
    let u = |k: &str| resp.payload.get(k).and_then(Value::as_u64).unwrap_or(0);
    let doh_on = u8::from(
        resp.payload
            .get("doh_enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    );
    let doh_srv = resp
        .payload
        .get("doh_server")
        .and_then(Value::as_str)
        .unwrap_or("");
    let line = format!(
        "h2={} h1={} pool_hits={} pool_misses={} pool_active={} dns_cache={} dns_hits={} doh={} doh_queries={} doh_server={}\n",
        u("h2_requests"),
        u("h1_requests"),
        u("pool_hits"),
        u("pool_misses"),
        u("pool_active"),
        u("dns_cache_entries"),
        u("dns_cache_hits"),
        doh_on,
        u("doh_queries"),
        if doh_srv.is_empty() { "none" } else { doh_srv },
    );
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

pub(crate) fn cmd_net_doh(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let usage = "usage: net doh <off | set <host> <port> <path> [ip]>";
    let Some(sub) = rest.first().map(String::as_str) else {
        return Err(String::from(usage));
    };
    let args = match sub {
        "off" => {
            if rest.len() != 1 {
                return Err(String::from(usage));
            }
            vec![(String::from("enabled"), Value::Bool(false))]
        }
        "set" => {
            if rest.len() != 4 && rest.len() != 5 {
                return Err(String::from(usage));
            }
            let port = rest[2]
                .parse::<u16>()
                .ok()
                .filter(|&p| p > 0)
                .ok_or_else(|| format!("net doh: invalid port '{}'", rest[2]))?;
            let mut a = vec![
                (String::from("enabled"), Value::Bool(true)),
                (String::from("host"), Value::Str(rest[1].clone())),
                (String::from("port"), Value::U64(u64::from(port))),
                (String::from("path"), Value::Str(rest[3].clone())),
            ];
            if let Some(ip) = rest.get(4) {
                a.push((String::from("ip"), Value::Str(ip.clone())));
            }
            a
        }
        _ => return Err(String::from(usage)),
    };
    let req = CallRequest {
        service: String::from("net"),
        action: String::from("set_doh"),
        resource: String::from("service:net"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = rbus.call(&req).map_err(|e| format!("net doh: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("net doh: {}", call_error_detail(&resp, err)));
    }
    let enabled = resp
        .payload
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let srv = resp
        .payload
        .get("server")
        .and_then(Value::as_str)
        .unwrap_or("");
    let line = if enabled {
        format!("doh enabled server={srv}\n")
    } else {
        String::from("doh disabled\n")
    };
    out.extend_from_slice(line.as_bytes());
    Ok(())
}
