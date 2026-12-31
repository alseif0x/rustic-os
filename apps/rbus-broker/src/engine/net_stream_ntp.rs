// SPDX-License-Identifier: Apache-2.0
//! Incremental HTTPS streaming (`net.https_stream_start`, `net.https_stream_poll`) and
//! RFC 4330 SNTP wall-clock synchronization (`net.ntp`) handlers with smart public fallback.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_net::HttpMethod;
use rustic_rbus::{ActionMask, CallRequest, RBusError, Value};

use crate::net_client::NtpTime;

use super::net_autoconfig::{QEMU_SLIRP_IP, effective_dns_for_lease};
use super::net_ops::{current_rtc_unix_secs, format_ipv4, parse_ipv4_literal, require_port_arg};
use super::*;

/// Maximum raw response bytes requested from `net-srv` per `net.https_stream_poll` RBus call.
///
/// Even worst-case 3x UTF-8 replacement expansion stays 192 KiB, well below the 256 KiB
/// `CALL_OUT_CAP` RBus shared-VMO reply buffer.
pub(super) const MAX_RBUS_STREAM_POLL_BYTES: usize = 65_536;

/// Public SNTP hostnames tried in order on non-SLIRP `public_web` interfaces.
const PUBLIC_NTP_HOSTS: [&str; 2] = ["time.cloudflare.com", "pool.ntp.org"];
/// Primary Cloudflare anycast SNTPv4 IPv4 fallback when DNS lookup fails.
const CLOUDFLARE_NTP_PRIMARY: [u8; 4] = [162, 159, 200, 1];
/// Secondary Cloudflare anycast SNTPv4 IPv4 fallback when the primary server fails.
const CLOUDFLARE_NTP_SECONDARY: [u8; 4] = [162, 159, 200, 123];

impl<F: BrokerFs> BrokerEngine<F> {
    pub(super) fn configured_ntp_server(&mut self) -> Option<[u8; 4]> {
        let raw = self.fs.read_file("/etc/net/config.cfg").ok()?;
        let text = core::str::from_utf8(&raw).ok()?;
        for line in text.lines().map(str::trim) {
            if let Some(val) = line.strip_prefix("ntp_server=")
                && let Some(ip) = parse_ipv4_literal(val.trim())
                && ip != [0, 0, 0, 0]
            {
                return Some(ip);
            }
        }
        None
    }

    pub(super) fn exec_net_ntp(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let configured_ntp = self.configured_ntp_server();
        let explicit_ip = match optional_str_arg(req, "server_ip")? {
            Some(raw) if !raw.trim().is_empty() => Some(
                parse_ipv4_literal(raw.trim())
                    .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_ip"))?,
            ),
            _ => None,
        };
        let explicit_host = optional_str_arg(req, "server_host")?
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let server_port = match req.arg("server_port") {
            None | Some(Value::Null) => rustic_net::NTP_PORT,
            Some(Value::U64(p)) => u16::try_from(*p)
                .ok()
                .filter(|&v| v != 0)
                .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_port"))?,
            _ => {
                return Err(ExecFailure::with_detail(RBusError::Invalid, "invalid_port"));
            }
        };

        let nic_info = self.net.as_deref_mut().and_then(|net| net.info().ok());
        let nic_ip = nic_info.map(|i| i.ip).unwrap_or([0, 0, 0, 0]);
        let gateway = nic_info.map(|i| i.gateway).filter(|&g| g != [0, 0, 0, 0]);
        let dns_ip = nic_info
            .map(|i| effective_dns_for_lease(i.dns_server, i.gateway, i.ip))
            .filter(|&ip| ip != [0, 0, 0, 0])
            .unwrap_or(DEFAULT_DNS_SERVER_IP);

        let (server_ip, sample) = if let Some(ip) = explicit_ip {
            // 1. Explicit server_ip argument (exact existing behavior).
            self.query_single_ntp_ip(caller, ip, server_port, true, tick)?
        } else if let Some(host) = explicit_host {
            // 2. Explicit server_host argument resolved via DNS.
            self.query_explicit_ntp_host(caller, host, dns_ip, server_port, tick)?
        } else if let Some(ip) = configured_ntp {
            // 3. Configured ntp_server= from /etc/net/config.cfg (exact existing behavior).
            self.query_single_ntp_ip(caller, ip, server_port, false, tick)?
        } else if self.net_profile == "public_web"
            && nic_ip != [0, 0, 0, 0]
            && nic_ip != QEMU_SLIRP_IP
        {
            // 4. Smart public SNTP fallback on real non-SLIRP LAN/Wi-Fi.
            self.query_public_ntp_with_fallback(caller, dns_ip, gateway, server_port, tick)?
        } else {
            // 5. SLIRP (10.0.2.15), strict/offline, or mock tests -> gateway -> DEFAULT_DNS_SERVER_IP.
            let ip = gateway.unwrap_or(DEFAULT_DNS_SERVER_IP);
            self.query_single_ntp_ip(caller, ip, server_port, false, tick)?
        };

        let server_str = format_ipv4(server_ip);
        let rtc_secs = current_rtc_unix_secs();
        let offset_secs = if rtc_secs > 0 {
            (sample.unix_secs as i64).saturating_sub(rtc_secs as i64)
        } else {
            0
        };
        self.ntp_synced = true;
        self.ntp_offset_secs = offset_secs;
        self.ntp_unix_secs = sample.unix_secs;

        let payload = Value::Map(vec![
            (String::from("unix_secs"), Value::U64(sample.unix_secs)),
            (
                String::from("unix_nanos"),
                Value::U64(u64::from(sample.unix_nanos)),
            ),
            (
                String::from("stratum"),
                Value::U64(u64::from(sample.stratum)),
            ),
            (
                String::from("ntp_offset_secs"),
                Value::Str(format!("{offset_secs}")),
            ),
            (String::from("synced"), Value::Bool(true)),
            (String::from("server_ip"), Value::Str(server_str.clone())),
        ]);
        Ok((None, payload, format!("ntp://{server_str}:{server_port}")))
    }

    fn query_single_ntp_ip(
        &mut self,
        caller: CallerContext,
        ip: [u8; 4],
        server_port: u16,
        is_forced_ip: bool,
        tick: u64,
    ) -> Result<([u8; 4], NtpTime), ExecFailure> {
        let server_str = format_ipv4(ip);
        let forced_ip = is_forced_ip.then_some(server_str.as_str());
        self.check_network_isolation(caller, &server_str, forced_ip, tick)?;
        self.check_app_egress(
            caller,
            "udp",
            &server_str,
            server_port,
            ActionMask::READ,
            forced_ip,
            tick,
        )?;
        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let sample = net
            .ntp_query(ip, server_port)
            .map_err(ExecFailure::from_net)?;
        Ok((ip, sample))
    }

    fn query_explicit_ntp_host(
        &mut self,
        caller: CallerContext,
        host: &str,
        dns_ip: [u8; 4],
        server_port: u16,
        tick: u64,
    ) -> Result<([u8; 4], NtpTime), ExecFailure> {
        let literal_ip = parse_ipv4_literal(host);
        let forced_ip = literal_ip.map(format_ipv4);
        self.check_network_isolation(caller, host, forced_ip.as_deref(), tick)?;
        self.check_app_egress(
            caller,
            "udp",
            host,
            server_port,
            ActionMask::READ,
            forced_ip.as_deref(),
            tick,
        )?;
        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let ip = match literal_ip {
            Some(ip) => ip,
            None => net
                .dns_resolve(host, dns_ip, 53)
                .map_err(ExecFailure::from_net)?,
        };
        let sample = net
            .ntp_query(ip, server_port)
            .map_err(ExecFailure::from_net)?;
        Ok((ip, sample))
    }

    fn query_public_ntp_with_fallback(
        &mut self,
        caller: CallerContext,
        dns_ip: [u8; 4],
        gateway: Option<[u8; 4]>,
        server_port: u16,
        tick: u64,
    ) -> Result<([u8; 4], NtpTime), ExecFailure> {
        if self.net.is_none() {
            return Err(ExecFailure::with_detail(
                RBusError::Unsupported,
                "net_unavailable",
            ));
        }

        // Try resolving time.cloudflare.com -> pool.ntp.org, falling back to 162.159.200.1.
        let mut resolved_primary: Option<([u8; 4], bool)> = None;
        for host in PUBLIC_NTP_HOSTS {
            if self
                .check_network_isolation(caller, host, None, tick)
                .is_ok()
                && self
                    .check_app_egress(
                        caller,
                        "udp",
                        host,
                        server_port,
                        ActionMask::READ,
                        None,
                        tick,
                    )
                    .is_ok()
                && let Some(net) = self.net.as_deref_mut()
                && let Ok(ip) = net.dns_resolve(host, dns_ip, 53)
                && ip != [0, 0, 0, 0]
            {
                resolved_primary = Some((ip, true));
                break;
            }
        }
        let (primary_ip, primary_prechecked) =
            resolved_primary.unwrap_or((CLOUDFLARE_NTP_PRIMARY, false));

        // Ordered deduplicated fallback chain: primary -> 162.159.200.123 (or .1 if primary was .123) -> gateway.
        let mut candidates: Vec<([u8; 4], bool)> = Vec::with_capacity(3);
        candidates.push((primary_ip, primary_prechecked));
        if primary_ip != CLOUDFLARE_NTP_SECONDARY {
            candidates.push((CLOUDFLARE_NTP_SECONDARY, false));
        } else if primary_ip != CLOUDFLARE_NTP_PRIMARY {
            candidates.push((CLOUDFLARE_NTP_PRIMARY, false));
        }
        if let Some(gw) = gateway
            && gw != [0, 0, 0, 0]
            && !candidates.iter().any(|&(ip, _)| ip == gw)
        {
            candidates.push((gw, false));
        }

        let mut last_err: Option<ExecFailure> = None;
        for (candidate_ip, prechecked) in candidates {
            if !prechecked {
                let server_str = format_ipv4(candidate_ip);
                if let Err(err) = self.check_network_isolation(caller, &server_str, None, tick) {
                    last_err = Some(err);
                    continue;
                }
                if let Err(err) = self.check_app_egress(
                    caller,
                    "udp",
                    &server_str,
                    server_port,
                    ActionMask::READ,
                    None,
                    tick,
                ) {
                    last_err = Some(err);
                    continue;
                }
            }
            let net = self.net.as_deref_mut().ok_or_else(|| {
                ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable")
            })?;
            match net.ntp_query(candidate_ip, server_port) {
                Ok(sample) => return Ok((candidate_ip, sample)),
                Err(err) => last_err = Some(ExecFailure::from_net(err)),
            }
        }
        Err(last_err.unwrap_or_else(|| ExecFailure::with_detail(RBusError::Io, "timeout")))
    }

    pub(super) fn exec_net_https_stream_start(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let host = require_str_arg(req, "host")?;
        let port = require_port_arg(req, "port")?;
        let path = require_str_arg(req, "path")?;
        let method = match optional_str_arg(req, "method")? {
            None | Some("POST" | "post") => HttpMethod::Post,
            Some("GET" | "get") => HttpMethod::Get,
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_method",
                ));
            }
        };
        let headers = optional_str_arg(req, "headers")?.unwrap_or("");
        let body_bytes: Vec<u8> = match method {
            HttpMethod::Get => Vec::new(),
            HttpMethod::Post => match req.arg("body") {
                Some(Value::Str(s)) => s.as_bytes().to_vec(),
                Some(Value::Bytes(b)) => b.clone(),
                None | Some(Value::Null) => Vec::new(),
                _ => return Err(ExecFailure::with_detail(RBusError::Invalid, "invalid_body")),
            },
        };
        let ip = match optional_str_arg(req, "ip")? {
            Some(raw) if !raw.trim().is_empty() => Some(
                parse_ipv4_literal(raw.trim())
                    .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_ip"))?,
            ),
            _ => None,
        };
        let credential = optional_str_arg(req, "credential")?;
        let required_action = match method {
            HttpMethod::Get => ActionMask::READ,
            HttpMethod::Post => ActionMask::WRITE,
        };
        let forced_ip = ip.map(format_ipv4);
        self.check_network_isolation(caller, host, forced_ip.as_deref(), tick)?;
        self.check_app_egress(
            caller,
            "https",
            host,
            port,
            required_action,
            forced_ip.as_deref(),
            tick,
        )?;
        let effective_headers = self.resolve_credential_headers(host, headers, credential)?;

        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let started = net
            .https_stream_start(
                method,
                host,
                ip,
                port,
                path,
                &effective_headers,
                &body_bytes,
            )
            .map_err(ExecFailure::from_net)?;
        self.net_stream_owners
            .insert(started.stream_id, caller.subject);

        let proto = if !started.headers_ready {
            "pending"
        } else if started.is_h2 {
            "h2"
        } else {
            "http/1.1"
        };
        let payload = Value::Map(vec![
            (
                String::from("status"),
                Value::U64(u64::from(started.status)),
            ),
            (
                String::from("headers_ready"),
                Value::Bool(started.headers_ready),
            ),
            (String::from("stream_id"), Value::U64(started.stream_id)),
            (String::from("proto"), Value::Str(String::from(proto))),
        ]);
        Ok((None, payload, format!("https://{host}:{port}{path}")))
    }

    pub(super) fn exec_net_https_stream_poll(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let stream_id = req
            .arg("stream_id")
            .and_then(Value::as_u64)
            .filter(|&id| id > 0)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "missing_stream_id"))?;
        let Some(&owner) = self.net_stream_owners.get(&stream_id) else {
            return Err(ExecFailure::with_detail(
                RBusError::NotFound,
                "unknown_stream_id",
            ));
        };
        if !caller.is_admin && owner != caller.subject {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "stream_owner_mismatch",
            ));
        }
        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let chunk = match net.https_stream_poll_bounded(stream_id, MAX_RBUS_STREAM_POLL_BYTES) {
            Ok(ch) => ch,
            Err(err) => {
                self.net_stream_owners.remove(&stream_id);
                return Err(ExecFailure::from_net(err));
            }
        };
        if chunk.done {
            self.net_stream_owners.remove(&stream_id);
        }
        let proto = if !chunk.headers_ready {
            "pending"
        } else if chunk.is_h2 {
            "h2"
        } else {
            "http/1.1"
        };
        let chunk_str = String::from_utf8_lossy(&chunk.data).into_owned();
        let payload = Value::Map(vec![
            (String::from("stream_id"), Value::U64(stream_id)),
            (String::from("status"), Value::U64(u64::from(chunk.status))),
            (
                String::from("headers_ready"),
                Value::Bool(chunk.headers_ready),
            ),
            (String::from("proto"), Value::Str(String::from(proto))),
            (String::from("bytes"), Value::U64(chunk.data.len() as u64)),
            (String::from("chunk"), Value::Str(chunk_str)),
            (String::from("done"), Value::Bool(chunk.done)),
        ]);
        Ok((None, payload, format!("stream:{stream_id}")))
    }
}
