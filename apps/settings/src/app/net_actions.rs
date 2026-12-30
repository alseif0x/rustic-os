// SPDX-License-Identifier: Apache-2.0
//! Network, Egress Firewall, Static IPv4 / non-blocking DHCP, SNTP, and SSH handlers
//! for RusticOS Settings.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{RBusError, Value};

use super::wifi_flow::{set_tab_status, total_pages};
use super::{SettingsBus, SettingsState, rbus_req};

fn is_ipv4_literal(s: &str) -> bool {
    let mut count = 0usize;
    for part in s.split('.') {
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        if part.parse::<u8>().is_err() {
            return false;
        }
        count += 1;
    }
    count == 4
}

pub fn refresh_ssh(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    if let Ok(resp) = bus.call(&rbus_req("ssh", "status", "service:ssh", Vec::new()))
        && resp.status.is_ok()
    {
        state.ssh_enabled = resp
            .payload
            .get("enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        state.ssh_running = resp
            .payload
            .get("running")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        state.ssh_port = resp
            .payload
            .get("port")
            .and_then(Value::as_u64)
            .filter(|&p| p > 0)
            .unwrap_or(22);
        state.ssh_keys = resp
            .payload
            .get("authorized_keys_count")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        state.ssh_fp = resp
            .payload
            .get("host_fingerprint")
            .and_then(Value::as_str)
            .map(String::from)
            .unwrap_or_default();
    } else {
        state.ssh_enabled = false;
        state.ssh_running = false;
        state.ssh_port = 22;
        state.ssh_keys = 0;
        state.ssh_fp.clear();
    }
}

/// Refreshes active interface status, egress firewall rules, and SSH status.
/// Never overwrites user static IP inputs with DHCP lease values!
pub fn refresh_network(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    refresh_ssh(bus, state);
    if let Ok(resp) = bus.call(&rbus_req("net", "info", "service:net", Vec::new()))
        && resp.status.is_ok()
    {
        state.net_available = true;
        state.net_dhcp = resp
            .payload
            .get("dhcp")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let ip_str = resp.payload.get("ip").and_then(Value::as_str);
        let is_unconfigured_fallback = !state.net_dhcp && ip_str == Some("10.0.2.15");
        let seed_static_inputs = !state.net_dhcp && !is_unconfigured_fallback;

        if let Some(ip) = ip_str {
            state.net_ip = String::from(ip);
            if seed_static_inputs && state.net_ip_input.is_empty() && ip != "0.0.0.0" {
                state.net_ip_input = String::from(ip);
            }
        }
        if let Some(mask) = resp.payload.get("netmask").and_then(Value::as_str) {
            state.net_netmask = String::from(mask);
            if state.net_mask_input.is_empty() {
                state.net_mask_input = String::from(mask);
            }
        } else if state.net_mask_input.is_empty() {
            state.net_mask_input = String::from("255.255.255.0");
        }
        if let Some(gw) = resp.payload.get("gateway").and_then(Value::as_str) {
            state.net_gateway = String::from(gw);
            if seed_static_inputs && state.net_gw_input.is_empty() && gw != "0.0.0.0" {
                state.net_gw_input = String::from(gw);
            }
        }
        if let Some(dns) = resp.payload.get("dns").and_then(Value::as_str) {
            state.net_dns = String::from(dns);
            if seed_static_inputs && state.net_dns_input.is_empty() && dns != "0.0.0.0" {
                state.net_dns_input = String::from(dns);
            }
        }
        if let Some(mac) = resp.payload.get("mac").and_then(Value::as_str) {
            state.net_mac = String::from(mac);
        }
        if let Some(ipv6) = resp.payload.get("ipv6").and_then(Value::as_str) {
            state.net_ipv6 = String::from(ipv6);
        }
        state.net_ipv6_global = resp
            .payload
            .get("ipv6_global")
            .and_then(Value::as_str)
            .map(String::from)
            .unwrap_or_default();
        state.net_ntp_synced = resp
            .payload
            .get("ntp_synced")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if let Some(p) = resp.payload.get("profile").and_then(Value::as_str) {
            state.net_profile = String::from(p);
        }
        state.net_anchors = resp
            .payload
            .get("anchors")
            .and_then(Value::as_u64)
            .unwrap_or(0);
    } else {
        state.net_available = false;
        state.net_rules.clear();
        state.net_dns_entries = 0;
        state.net_dns_hits = 0;
        return;
    }

    if let Ok(resp) = bus.call(&rbus_req("net", "list_egress", "service:net", Vec::new()))
        && resp.status.is_ok()
    {
        if let Some(p) = resp.payload.get("profile").and_then(Value::as_str) {
            state.net_profile = String::from(p);
        }
        state.net_dns_entries = resp
            .payload
            .get("dns_cache_entries")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        state.net_dns_hits = resp
            .payload
            .get("dns_cache_hits")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let mut parsed = Vec::new();
        if let Some(Value::List(items)) = resp.payload.get("rules") {
            for item in items {
                if let Some(line) = item.as_str() {
                    parsed.push(String::from(line));
                }
            }
        }
        state.net_rules = parsed;
        let max_page = total_pages(state.net_rules.len(), 3).saturating_sub(1);
        if state.wifi_flow.net_rules_page > max_page {
            state.wifi_flow.net_rules_page = max_page;
        }
    }
}

pub fn set_net_profile(bus: &mut impl SettingsBus, state: &mut SettingsState, profile: &str) {
    match bus.call(&rbus_req(
        "net",
        "set_profile",
        "service:net",
        vec![(String::from("profile"), Value::Str(String::from(profile)))],
    )) {
        Ok(r) if r.status.is_ok() => {
            refresh_network(bus, state);
            set_tab_status(
                state,
                format!(
                    "Applied firewall profile '{}' ({} rules)",
                    profile,
                    state.net_rules.len()
                ),
            );
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
            set_tab_status(state, format!("Profile change rejected: {detail}"));
        }
        Err(_) => {
            set_tab_status(state, String::from("Profile change IPC error"));
        }
    }
}

pub fn add_net_rule(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    let target = state.net_host_input.trim();
    if target.is_empty() {
        set_tab_status(
            state,
            String::from("Enter a host, IPv4, or * before adding rule"),
        );
        return;
    }
    let port_raw = state.net_port_input.trim();
    let Ok(port) = port_raw.parse::<u64>() else {
        set_tab_status(state, String::from("Enter a valid port (1..65535)"));
        return;
    };
    if port == 0 || port > 65535 {
        set_tab_status(state, String::from("Port must be between 1 and 65535"));
        return;
    }
    let mut args = vec![
        (
            String::from("protocol"),
            Value::Str(state.net_proto.clone()),
        ),
        (String::from("port"), Value::U64(port)),
    ];
    if is_ipv4_literal(target) {
        args.push((String::from("ip"), Value::Str(String::from(target))));
    } else {
        args.push((String::from("host"), Value::Str(String::from(target))));
    }
    let target_owned = String::from(target);
    let proto_owned = state.net_proto.clone();
    match bus.call(&rbus_req("net", "allow_egress", "service:net", args)) {
        Ok(r) if r.status.is_ok() => {
            state.net_host_input.clear();
            refresh_network(bus, state);
            set_tab_status(
                state,
                format!("Allowed {proto_owned} {target_owned}:{port}"),
            );
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
            set_tab_status(state, format!("Add rule rejected: {detail}"));
        }
        Err(_) => {
            set_tab_status(state, String::from("Add rule IPC error"));
        }
    }
}

pub fn remove_net_rule(bus: &mut impl SettingsBus, state: &mut SettingsState, abs_idx: usize) {
    let Some(rule) = state.net_rules.get(abs_idx).cloned() else {
        return;
    };
    match bus.call(&rbus_req(
        "net",
        "remove_egress",
        "service:net",
        vec![
            (String::from("rule"), Value::Str(rule.clone())),
            (String::from("index"), Value::U64(abs_idx as u64)),
        ],
    )) {
        Ok(r) if r.status.is_ok() => {
            refresh_network(bus, state);
            set_tab_status(state, format!("Removed egress rule '{rule}'"));
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
            set_tab_status(state, format!("Remove rule rejected: {detail}"));
        }
        Err(_) => {
            set_tab_status(state, String::from("Remove rule IPC error"));
        }
    }
}

pub fn clear_net_rules(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    match bus.call(&rbus_req("net", "clear_egress", "service:net", Vec::new())) {
        Ok(r) if r.status.is_ok() => {
            state.wifi_flow.net_rules_page = 0;
            refresh_network(bus, state);
            set_tab_status(
                state,
                String::from("Cleared all egress rules (default-deny)"),
            );
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
            set_tab_status(state, format!("Clear rules rejected: {detail}"));
        }
        Err(_) => {
            set_tab_status(state, String::from("Clear rules IPC error"));
        }
    }
}

pub fn apply_static_net(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    let ip = state.net_ip_input.trim();
    let mask = state.net_mask_input.trim();
    let gw = state.net_gw_input.trim();
    let dns = state.net_dns_input.trim();
    if !is_ipv4_literal(ip)
        || !is_ipv4_literal(mask)
        || !is_ipv4_literal(gw)
        || !is_ipv4_literal(dns)
    {
        set_tab_status(
            state,
            String::from("Enter valid IPv4 addresses for IP, Mask, GW, DNS"),
        );
        return;
    }
    let ip_s = String::from(ip);
    let dns_s = String::from(dns);
    match bus.call(&rbus_req(
        "net",
        "set_static",
        "service:net",
        vec![
            (String::from("ip"), Value::Str(ip_s.clone())),
            (String::from("netmask"), Value::Str(String::from(mask))),
            (String::from("gateway"), Value::Str(String::from(gw))),
            (String::from("dns"), Value::Str(dns_s.clone())),
        ],
    )) {
        Ok(r) if r.status.is_ok() => {
            refresh_network(bus, state);
            set_tab_status(
                state,
                format!("Applied static IP {ip_s} (DNS {dns_s}) & saved"),
            );
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
            set_tab_status(state, format!("Static IP rejected: {detail}"));
        }
        Err(_) => {
            set_tab_status(state, String::from("Static IP IPC error"));
        }
    }
}

/// Immediate UI update before calling `net.dhcp_start`.
pub fn begin_dhcp_ui(state: &mut SettingsState) {
    state.wifi_flow.dhcp_running = true;
    set_tab_status(state, String::from("Requesting DHCPv4 lease..."));
}

/// Starts non-blocking DHCP renewal (`net.dhcp_start`), preserving static IP input boxes!
pub fn start_dhcp_rpc(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    match bus.call(&rbus_req("net", "dhcp_start", "service:net", Vec::new())) {
        Ok(r) if r.status.is_ok() => {
            let running = r
                .payload
                .get("running")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let done = r
                .payload
                .get("done")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let job_id = r.payload.get("job_id").and_then(Value::as_u64).unwrap_or(1);
            if running && !done {
                state.wifi_flow.active_dhcp_job = job_id;
                state.wifi_flow.poll_tick_accum = 0;
            } else {
                state.wifi_flow.active_dhcp_job = 0;
                state.wifi_flow.dhcp_running = false;
                refresh_network(bus, state);
                let msg = if state.net_dhcp {
                    format!("DHCP active: IP {}", state.net_ip)
                } else {
                    String::from("DHCP timed out (no router lease — check Wi-Fi or set Static IP)")
                };
                set_tab_status(state, msg);
            }
        }
        Ok(r) if r.status == Err(RBusError::NotFound) => {
            // Legacy mock fallback (`net.dhcp`).
            state.wifi_flow.dhcp_running = false;
            match bus.call(&rbus_req("net", "dhcp", "service:net", Vec::new())) {
                Ok(dr) if dr.status.is_ok() => {
                    refresh_network(bus, state);
                    let msg = if state.net_dhcp {
                        format!("DHCP active: IP {}", state.net_ip)
                    } else {
                        String::from(
                            "DHCP timed out (no router lease — check Wi-Fi or set Static IP)",
                        )
                    };
                    set_tab_status(state, msg);
                }
                Ok(dr) => {
                    let detail = dr
                        .payload
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or_else(|| dr.status.err().map_or("denied", |e| e.as_str()));
                    set_tab_status(state, format!("DHCP renew rejected: {detail}"));
                }
                Err(_) => {
                    set_tab_status(state, String::from("DHCP renew IPC error"));
                }
            }
        }
        Ok(r) => {
            state.wifi_flow.dhcp_running = false;
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
            set_tab_status(state, format!("DHCP renew rejected: {detail}"));
        }
        Err(_) => {
            state.wifi_flow.dhcp_running = false;
            set_tab_status(state, String::from("DHCP renew IPC error"));
        }
    }
}

pub fn sync_ntp_clock(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    match bus.call(&rbus_req("net", "ntp", "service:net", Vec::new())) {
        Ok(r) if r.status.is_ok() => {
            let secs = r
                .payload
                .get("unix_secs")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            refresh_network(bus, state);
            set_tab_status(state, format!("SNTP synced (epoch={secs})"));
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| r.status.err().map_or("failed", |e| e.as_str()));
            set_tab_status(state, format!("SNTP sync failed: {detail}"));
        }
        Err(_) => {
            set_tab_status(state, String::from("SNTP sync IPC error"));
        }
    }
}

pub fn toggle_ssh(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    if state.ssh_enabled {
        match bus.call(&rbus_req("ssh", "disable", "service:ssh", Vec::new())) {
            Ok(r) if r.status.is_ok() => {
                refresh_ssh(bus, state);
                set_tab_status(state, String::from("SSH Remote Access disabled"));
            }
            Ok(r) => {
                let detail = r
                    .payload
                    .get("error")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
                set_tab_status(state, format!("SSH disable rejected: {detail}"));
            }
            Err(_) => {
                set_tab_status(state, String::from("SSH disable IPC error"));
            }
        }
    } else {
        let fallback_port = if (1..=65535).contains(&state.ssh_port) {
            state.ssh_port
        } else {
            22
        };
        let args = if fallback_port != 22 {
            vec![(String::from("port"), Value::U64(fallback_port))]
        } else {
            Vec::new()
        };
        match bus.call(&rbus_req("ssh", "enable", "service:ssh", args)) {
            Ok(r) if r.status.is_ok() => {
                let port = r
                    .payload
                    .get("port")
                    .and_then(Value::as_u64)
                    .filter(|&p| p > 0)
                    .unwrap_or(fallback_port);
                refresh_ssh(bus, state);
                set_tab_status(state, format!("SSH Remote Access enabled (port {port})"));
            }
            Ok(r) => {
                let detail = r
                    .payload
                    .get("error")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
                set_tab_status(state, format!("SSH enable rejected: {detail}"));
            }
            Err(_) => {
                set_tab_status(state, String::from("SSH enable IPC error"));
            }
        }
    }
}
