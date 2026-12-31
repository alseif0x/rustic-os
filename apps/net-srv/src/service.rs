// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` network service state machine driving [`rustic_net::NetStack`],
//! RFC 1035 UDP DNS resolution, `ADR-0002` default-deny [`EgressPolicy`],
//! RFC 8446 [`Tls13Client`] over `virtio-rng` entropy, and HTTP/1.1 requests with
//! egress-checked redirects, plus the Ring-3 IPC event loop.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_crypto::{CryptoError, Tls13Client, parse_ca_bundle};
use rustic_net::{
    CookieJar, EgressPolicy, EgressRule, NetConfig, NetError, NetStack, NtpResponse, NtpTimestamp,
    Protocol, TcpState, build_a_query, build_aaaa_query, build_sntp_request,
    parse_a_response_with_ttl, parse_aaaa_response, parse_sntp_response,
    ws::{
        WsError, WsOpcode, build_upgrade_request, decode_frame, encode_client_frame,
        verify_upgrade_response,
    },
};

use crate::dhcp_async::{DHCP_BACKOFF_TICKS, DhcpAsyncController};
use crate::drivers::{ClockSource, NicTransport, RngTransport};
use crate::pool::{ConnPool, DohConfig, NetStats};
use crate::sse_stream::StreamTable;
use crate::wire::{
    MAX_CA_DER_BYTES, MAX_HOST_BYTES, Reply, Request, STATUS_BOUNDS, STATUS_CERT_EXPIRED,
    STATUS_CERT_NOT_YET_VALID, STATUS_DNS_NXDOMAIN, STATUS_DNS_SERVFAIL, STATUS_EGRESS_DENIED,
    STATUS_HOSTNAME_MISMATCH, STATUS_INVALID, STATUS_IO, STATUS_NO_VMO, STATUS_TIMEOUT,
    STATUS_TLS_ERROR, STATUS_UNTRUSTED_CA, STATUS_WS_ERROR, decode_https_payload,
    validate_vmo_range,
};

/// Static fallback QEMU slirp guest IPv4 interface configuration when DHCP is unavailable.
pub const GUEST_IP: [u8; 4] = [10, 0, 2, 15];
pub const GUEST_NETMASK: [u8; 4] = [255, 255, 255, 0];
pub const GUEST_GATEWAY: [u8; 4] = [10, 0, 2, 2];
pub const GUEST_DNS: [u8; 4] = [10, 0, 2, 3];

/// Returns `true` when startup DHCP failure should preserve the QEMU SLIRP fallback
/// (`10.0.2.15/24`, gw `10.0.2.2`, DNS `10.0.2.3`).
///
/// Bare-metal Wi-Fi Driver Domains (`chip_code == CHIP_CODE_WIFI_DOMAIN`, non-QEMU MAC)
/// stay honestly unconfigured (`0.0.0.0`) until Wi-Fi associates and DHCP leases a real IP.
pub const fn uses_qemu_slirp_fallback(mac: [u8; 6], chip_code: u64) -> bool {
    let is_qemu_mac = mac[0] == 0x52 && mac[1] == 0x54 && mac[2] == 0x00;
    is_qemu_mac || chip_code != crate::drivers::CHIP_CODE_WIFI_DOMAIN
}

const MAX_ETH_FRAME_BYTES: usize = 1514;
const MAX_RX_BURST: usize = 64;
pub(crate) const POLL_STEP_TICKS: u64 = 2;

const DNS_TIMEOUT_TICKS: u64 = 300;
const DNS_RETRY_TICKS: u64 = 60;
pub(crate) const TCP_CONNECT_TIMEOUT_TICKS: u64 = 300;
pub(crate) const TLS_HANDSHAKE_TIMEOUT_TICKS: u64 = 500;
pub(crate) const HTTP_RESPONSE_TIMEOUT_TICKS: u64 = 500;
pub(crate) const MAX_REDIRECTS: usize = 5;
const MAX_DNS_CACHE_ENTRIES: usize = 64;
const MIN_DNS_TTL_SECS: u32 = 5;
const MAX_DNS_TTL_SECS: u32 = 3600;
const TICKS_PER_SEC: u64 = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DnsCacheEntry {
    pub(crate) ip: [u8; 4],
    pub(crate) expires_tick: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DnsAaaaCacheEntry {
    pub(crate) ip6: [u8; 16],
    pub(crate) expires_tick: u64,
}

/// Core network service state machine owning `NetStack`, `EgressPolicy`, trust anchors,
/// TTL-bounded IPv4/IPv6 DNS cache, persistent TLS 1.3 HTTP/2+HTTP/1.1 connection pool,
/// optional RFC 8484 DoH resolver, and driver transports.
pub struct NetService<N: NicTransport, R: RngTransport, C: ClockSource> {
    pub(crate) nic: N,
    pub(crate) rng: R,
    pub(crate) clock: C,
    pub(crate) stack: NetStack,
    pub(crate) policy: EgressPolicy,
    pub(crate) trust_anchors_der: Vec<Vec<u8>>,
    pub(crate) now_unix_secs: i64,
    pub(crate) dns_cache: BTreeMap<String, DnsCacheEntry>,
    pub(crate) dns_aaaa_cache: BTreeMap<String, DnsAaaaCacheEntry>,
    dns_cache_hits: u64,
    pub(crate) cookies: CookieJar,
    pub(crate) pool: ConnPool,
    pub(crate) streams: StreamTable,
    pub(crate) doh: Option<DohConfig>,
    pub(crate) stats: NetStats,
    pub(crate) dns_server: [u8; 4],
    pub(crate) dhcp_acquired: bool,
    pub(crate) dhcp: DhcpAsyncController,
    pub(crate) rx_scratch: Vec<u8>,
    ephemeral_seq: u16,
    pub(crate) closing_tcp: Vec<(rustic_net::TcpConnId, u64)>,
}

impl<N: NicTransport, R: RngTransport, C: ClockSource> NetService<N, R, C> {
    pub fn new(nic: N, rng: R, clock: C) -> Self {
        let mac = nic.mac();
        let (ip, netmask, gateway, dns_server) = if uses_qemu_slirp_fallback(mac, nic.chip_code()) {
            (GUEST_IP, GUEST_NETMASK, GUEST_GATEWAY, GUEST_DNS)
        } else {
            ([0, 0, 0, 0], [0, 0, 0, 0], [0, 0, 0, 0], [0, 0, 0, 0])
        };
        let config = NetConfig {
            mac,
            ip,
            netmask,
            gateway,
        };
        Self {
            nic,
            rng,
            clock,
            stack: NetStack::new(config),
            policy: EgressPolicy::new(),
            trust_anchors_der: Vec::new(),
            now_unix_secs: 0,
            dns_cache: BTreeMap::new(),
            dns_aaaa_cache: BTreeMap::new(),
            dns_cache_hits: 0,
            cookies: CookieJar::new(),
            pool: ConnPool::new(),
            streams: StreamTable::new(),
            doh: None,
            stats: NetStats::default(),
            dns_server,
            dhcp_acquired: false,
            dhcp: DhcpAsyncController::new(),
            rx_scratch: vec![0u8; MAX_ETH_FRAME_BYTES],
            ephemeral_seq: 0,
            closing_tcp: Vec::new(),
        }
    }

    /// Returns whether the active IPv4 lease was obtained via DHCPv4.
    pub const fn dhcp_acquired(&self) -> bool {
        self.dhcp_acquired
    }

    /// Returns the active IPv4 interface configuration.
    pub const fn net_config(&self) -> NetConfig {
        self.stack.config()
    }

    /// Borrows the current egress policy (primarily for host unit tests).
    pub fn policy(&self) -> &EgressPolicy {
        &self.policy
    }

    /// Services queued RX Ethernet frames and advances non-blocking DHCP/SLAAC timers while idle.
    pub fn poll_idle(&mut self) {
        let _ = self.pump(0);
        self.tick_dhcp();
        let now = self.clock.now_ticks();
        self.pool.prune(now, &mut self.stack);
        self.prune_closing_tcp();
        let _ = self.flush_tx();
    }

    /// Sends clean shutdown to both underlying Ring-3 driver transports.
    pub fn shutdown(&mut self) {
        let now = self.clock.now_ticks();
        self.teardown_all_streams();
        self.pool.clear(now, &mut self.stack);
        self.clear_closing_tcp(now);
        let _ = self.flush_tx();
        self.nic.shutdown();
        self.rng.shutdown();
    }

    #[cfg(test)]
    pub(crate) fn nic_mut_for_test(&mut self) -> &mut N {
        &mut self.nic
    }

    pub(crate) fn effective_unix_secs(&self) -> i64 {
        if self.now_unix_secs != 0 {
            self.now_unix_secs
        } else {
            self.clock.wall_unix_secs()
        }
    }

    pub(crate) fn build_info_reply(&self) -> Reply {
        let cfg = self.stack.config();
        Reply::info(
            cfg.mac,
            cfg.ip,
            cfg.netmask,
            self.policy.rules().len() as u64,
            self.trust_anchors_der.len() as u64,
            cfg.gateway,
            self.dns_server,
            self.dhcp_acquired,
        )
    }

    /// Reconfigures the interface to a static IPv4/Netmask/Gateway/Custom DNS setup,
    /// flushing cached DNS entries so subsequent lookups use the new resolver.
    pub fn configure_static(
        &mut self,
        ip: [u8; 4],
        netmask: [u8; 4],
        gateway: [u8; 4],
        dns: [u8; 4],
    ) {
        self.stack.reconfigure(NetConfig {
            mac: self.nic.mac(),
            ip,
            netmask,
            gateway,
        });
        self.dns_server = dns;
        self.dhcp_acquired = false;
        self.dhcp.reset_to_idle();
        self.dns_cache.clear();
        self.dns_aaaa_cache.clear();
        let now = self.clock.now_ticks();
        self.pool.clear(now, &mut self.stack);
        let _ = self.flush_tx();
    }

    /// Dispatches one decoded IPC [`Request`] (excluding `AttachVmo` and `Exit`)
    /// against this service and an optional attached shared VMO slice.
    pub fn dispatch(&mut self, request: Request, vmo: Option<&mut [u8]>) -> Reply {
        match request {
            Request::Info => self.build_info_reply(),
            Request::SetTrust {
                ca_offset,
                ca_len,
                now_unix_secs,
            } => {
                let Some(buf) = vmo else {
                    return Reply::error(STATUS_NO_VMO);
                };
                if ca_len == 0 || ca_len > MAX_CA_DER_BYTES as u64 {
                    return Reply::error(STATUS_INVALID);
                }
                let (start, len) = match validate_vmo_range(ca_offset, ca_len, buf.len()) {
                    Ok(range) => range,
                    Err(status) => return Reply::error(status),
                };
                let ca_raw = &buf[start..start + len];
                let Ok(parsed_anchors) = parse_ca_bundle(ca_raw) else {
                    return Reply::error(STATUS_INVALID);
                };
                self.trust_anchors_der = parsed_anchors;
                self.now_unix_secs = i64::try_from(now_unix_secs).unwrap_or(i64::MAX);
                let effective_epoch = if now_unix_secs != 0 {
                    now_unix_secs
                } else {
                    u64::try_from(self.clock.wall_unix_secs().max(0)).unwrap_or(0)
                };
                Reply::trust_set(len as u64, effective_epoch)
            }
            Request::AllowEgress {
                host_offset,
                host_len,
                protocol,
                port,
                ip,
            } => {
                let host = if host_len > 0 {
                    let Some(buf) = vmo else {
                        return Reply::error(STATUS_NO_VMO);
                    };
                    if host_len > MAX_HOST_BYTES as u64 {
                        return Reply::error(STATUS_INVALID);
                    }
                    let (start, len) = match validate_vmo_range(host_offset, host_len, buf.len()) {
                        Ok(range) => range,
                        Err(status) => return Reply::error(status),
                    };
                    let Ok(s) = core::str::from_utf8(&buf[start..start + len]) else {
                        return Reply::error(STATUS_INVALID);
                    };
                    if s.is_empty() {
                        None
                    } else {
                        Some(String::from(s))
                    }
                } else {
                    None
                };

                let rule = match (host, ip) {
                    (Some(h), Some(addr)) => EgressRule::host_and_ip(h, addr, protocol, port),
                    (Some(h), None) => {
                        if let Some(parsed_ip) = parse_ipv4_literal(&h) {
                            EgressRule::ip(parsed_ip, protocol, port)
                        } else if let Some(parsed_ip6) = rustic_net::parse_ipv6_literal(&h) {
                            EgressRule::ipv6(parsed_ip6, protocol, port)
                        } else {
                            EgressRule::host(h, protocol, port)
                        }
                    }
                    (None, Some(addr)) => EgressRule::ip(addr, protocol, port),
                    (None, None) => return Reply::error(STATUS_INVALID),
                };
                self.policy.allow(rule);
                Reply::egress_allowed(self.policy.rules().len() as u64)
            }
            Request::ClearEgress => {
                self.policy.clear();
                self.dns_cache.clear();
                self.dns_aaaa_cache.clear();
                self.cookies.clear();
                let now = self.clock.now_ticks();
                self.pool.clear(now, &mut self.stack);
                let _ = self.flush_tx();
                Reply::ok()
            }
            Request::DnsResolve {
                host_offset,
                host_len,
                dns_ip,
                dns_port,
            } => {
                let Some(buf) = vmo else {
                    return Reply::error(STATUS_NO_VMO);
                };
                if host_len == 0 || host_len > MAX_HOST_BYTES as u64 {
                    return Reply::error(STATUS_INVALID);
                }
                let (start, len) = match validate_vmo_range(host_offset, host_len, buf.len()) {
                    Ok(range) => range,
                    Err(status) => return Reply::error(status),
                };
                let Ok(host_str) = core::str::from_utf8(&buf[start..start + len]) else {
                    return Reply::error(STATUS_INVALID);
                };
                let hostname = String::from(host_str);
                match self.resolve_dns(&hostname, dns_ip, dns_port) {
                    Ok(ip) => Reply::dns_resolved(ip),
                    Err(status) => Reply::error(status),
                }
            }
            Request::HttpsRequest {
                req_offset,
                req_len,
                out_offset,
                out_cap,
                ip,
                port,
                method,
                has_headers,
                now_unix_secs,
            } => {
                let Some(buf) = vmo else {
                    return Reply::error(STATUS_NO_VMO);
                };
                let (req_start, req_count) =
                    match validate_vmo_range(req_offset, req_len, buf.len()) {
                        Ok(range) => range,
                        Err(status) => return Reply::error(status),
                    };
                let (out_start, out_len_cap) =
                    match validate_vmo_range(out_offset, out_cap, buf.len()) {
                        Ok(range) => range,
                        Err(status) => return Reply::error(status),
                    };
                let (host, path, headers, body) = if has_headers {
                    match crate::wire::decode_https_stream_payload(
                        &buf[req_start..req_start + req_count],
                    ) {
                        Ok(p) => (p.host, p.path, p.headers, p.body),
                        Err(status) => return Reply::error(status),
                    }
                } else {
                    match decode_https_payload(&buf[req_start..req_start + req_count]) {
                        Ok(p) => (p.host, p.path, Vec::new(), p.body),
                        Err(status) => return Reply::error(status),
                    }
                };
                let effective_now = if now_unix_secs != 0 {
                    i64::try_from(now_unix_secs).unwrap_or(i64::MAX)
                } else if self.now_unix_secs != 0 {
                    self.now_unix_secs
                } else {
                    self.clock.wall_unix_secs()
                };

                match self.https_exchange(
                    method,
                    &host,
                    ip,
                    port,
                    &path,
                    &headers,
                    &body,
                    effective_now,
                    Some(out_len_cap),
                ) {
                    Ok(outcome) => {
                        if outcome.response.body.len() > out_len_cap {
                            return Reply::error(STATUS_BOUNDS);
                        }
                        buf[out_start..out_start + outcome.response.body.len()]
                            .copy_from_slice(&outcome.response.body);
                        Reply::https_ok_meta(
                            u64::from(outcome.response.status),
                            outcome.response.body.len() as u64,
                            outcome.is_h2,
                            outcome.reused,
                        )
                    }
                    Err(status) => Reply::error(status),
                }
            }
            Request::NtpQuery {
                server_ip,
                server_port,
            } => match self.query_ntp(server_ip, server_port) {
                Ok(resp) => {
                    if resp.stratum > 0
                        && resp.unix_secs >= 1_700_000_000
                        && let Ok(secs) = i64::try_from(resp.unix_secs)
                    {
                        self.now_unix_secs = secs;
                    }
                    Reply::ntp_ok(resp.unix_secs, resp.unix_nanos, resp.stratum)
                }
                Err(status) => Reply::error(status),
            },
            Request::ListEgress {
                out_offset,
                out_cap,
            } => {
                let Some(buf) = vmo else {
                    return Reply::error(STATUS_NO_VMO);
                };
                let (out_start, cap) = match validate_vmo_range(out_offset, out_cap, buf.len()) {
                    Ok(range) => range,
                    Err(status) => return Reply::error(status),
                };
                self.prune_expired_dns();
                let mut text = String::new();
                for rule in self.policy.rules() {
                    let proto = match rule.protocol {
                        Protocol::Udp => "udp",
                        Protocol::Tcp => "tcp",
                        Protocol::Https => "https",
                    };
                    let target = match (&rule.host, rule.ip) {
                        (Some(h), Some(ip)) => {
                            format!("{h}@{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
                        }
                        (Some(h), None) => h.clone(),
                        (None, Some(ip)) => format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]),
                        (None, None) => continue,
                    };
                    let line = format!("{proto}:{} {target}\n", rule.port);
                    if text.len() + line.len() > cap {
                        break;
                    }
                    text.push_str(&line);
                }
                let bytes = text.as_bytes();
                buf[out_start..out_start + bytes.len()].copy_from_slice(bytes);
                Reply::egress_list(
                    bytes.len() as u64,
                    self.dns_cache.len() as u64,
                    self.dns_cache_hits,
                )
            }
            Request::SetStatic {
                ip,
                netmask,
                gateway,
                dns,
            } => {
                if ip == [0, 0, 0, 0] || netmask == [0, 0, 0, 0] {
                    return Reply::error(STATUS_INVALID);
                }
                self.configure_static(ip, netmask, gateway, dns);
                self.build_info_reply()
            }
            Request::DhcpStart { flags } => self.start_dhcp_async(flags, DHCP_BACKOFF_TICKS, None),
            Request::DhcpPoll => self.poll_dhcp_async(),
            Request::DhcpRenew => self.handle_dhcp_renew_sync(),
            // Contract B: `OP_IPV6_INFO` is strictly pure read-only (zero blocking SLAAC!).
            Request::Ipv6Info => {
                Reply::ipv6_info(self.stack.ipv6_global(), self.stack.ipv6_gateway())
            }
            Request::Ping6 { dst_ip } => match self.ping_v6(dst_ip) {
                Ok((rtt_ticks, bytes)) => Reply::ping6_ok(rtt_ticks, bytes),
                Err(status) => Reply::error(status),
            },
            Request::Ping4 { dst_ip } => match self.ping_v4(dst_ip) {
                Ok((rtt_ticks, bytes, ttl)) => Reply::ping4_ok(rtt_ticks, bytes, ttl),
                Err(status) => Reply::error(status),
            },
            Request::HttpsV6Request {
                req_offset,
                req_len,
                out_offset,
                out_cap,
                port,
                method,
                now_unix_secs,
            } => {
                let Some(buf) = vmo else {
                    return Reply::error(STATUS_NO_VMO);
                };
                let (req_start, req_count) =
                    match validate_vmo_range(req_offset, req_len, buf.len()) {
                        Ok(range) => range,
                        Err(status) => return Reply::error(status),
                    };
                let (out_start, out_len_cap) =
                    match validate_vmo_range(out_offset, out_cap, buf.len()) {
                        Ok(range) => range,
                        Err(status) => return Reply::error(status),
                    };
                if req_count <= 16 {
                    return Reply::error(STATUS_INVALID);
                }
                let mut ip6 = [0u8; 16];
                ip6.copy_from_slice(&buf[req_start..req_start + 16]);
                let payload =
                    match decode_https_payload(&buf[req_start + 16..req_start + req_count]) {
                        Ok(p) => p,
                        Err(status) => return Reply::error(status),
                    };
                let effective_now = if now_unix_secs != 0 {
                    i64::try_from(now_unix_secs).unwrap_or(i64::MAX)
                } else if self.now_unix_secs != 0 {
                    self.now_unix_secs
                } else {
                    self.clock.wall_unix_secs()
                };
                match self.https_v6_once(
                    method,
                    &payload.host,
                    ip6,
                    port,
                    &payload.path,
                    &payload.body,
                    effective_now,
                    Some(out_len_cap),
                ) {
                    Ok(outcome) => {
                        if outcome.response.body.len() > out_len_cap {
                            return Reply::error(STATUS_BOUNDS);
                        }
                        buf[out_start..out_start + outcome.response.body.len()]
                            .copy_from_slice(&outcome.response.body);
                        Reply::https_ok_meta(
                            u64::from(outcome.response.status),
                            outcome.response.body.len() as u64,
                            outcome.is_h2,
                            outcome.reused,
                        )
                    }
                    Err(status) => Reply::error(status),
                }
            }
            Request::DnsAaaa {
                host_offset,
                host_len,
                dns_ip,
                dns_port,
            } => {
                let Some(buf) = vmo else {
                    return Reply::error(STATUS_NO_VMO);
                };
                if host_len == 0 || host_len > MAX_HOST_BYTES as u64 {
                    return Reply::error(STATUS_INVALID);
                }
                let (start, len) = match validate_vmo_range(host_offset, host_len, buf.len()) {
                    Ok(range) => range,
                    Err(status) => return Reply::error(status),
                };
                let Ok(host_str) = core::str::from_utf8(&buf[start..start + len]) else {
                    return Reply::error(STATUS_INVALID);
                };
                let hostname = String::from(host_str);
                match self.resolve_dns_aaaa(&hostname, dns_ip, dns_port) {
                    Ok(ip6) => Reply::dns_aaaa_resolved(ip6),
                    Err(status) => Reply::error(status),
                }
            }
            Request::WsExchange {
                req_offset,
                req_len,
                out_offset,
                out_cap,
                ip,
                port,
                now_unix_secs,
            } => {
                let Some(buf) = vmo else {
                    return Reply::error(STATUS_NO_VMO);
                };
                let (req_start, req_count) =
                    match validate_vmo_range(req_offset, req_len, buf.len()) {
                        Ok(range) => range,
                        Err(status) => return Reply::error(status),
                    };
                let (out_start, out_len_cap) =
                    match validate_vmo_range(out_offset, out_cap, buf.len()) {
                        Ok(range) => range,
                        Err(status) => return Reply::error(status),
                    };
                let payload = match decode_https_payload(&buf[req_start..req_start + req_count]) {
                    Ok(p) => p,
                    Err(status) => return Reply::error(status),
                };
                let effective_now = if now_unix_secs != 0 {
                    i64::try_from(now_unix_secs).unwrap_or(i64::MAX)
                } else if self.now_unix_secs != 0 {
                    self.now_unix_secs
                } else {
                    self.clock.wall_unix_secs()
                };
                match self.ws_exchange(
                    &payload.host,
                    ip,
                    port,
                    &payload.path,
                    &payload.body,
                    effective_now,
                ) {
                    Ok((opcode, data)) => {
                        if data.len() > out_len_cap {
                            return Reply::error(STATUS_BOUNDS);
                        }
                        buf[out_start..out_start + data.len()].copy_from_slice(&data);
                        Reply::ws_ok(u64::from(opcode), data.len() as u64)
                    }
                    Err(status) => Reply::error(status),
                }
            }
            Request::SetDoh {
                req_offset,
                req_len,
                port,
                ip,
            } => {
                if req_len == 0 {
                    self.doh = None;
                    self.dns_cache.clear();
                    self.dns_aaaa_cache.clear();
                    return Reply::doh_set(false);
                }
                let Some(buf) = vmo else {
                    return Reply::error(STATUS_NO_VMO);
                };
                let (req_start, req_count) =
                    match validate_vmo_range(req_offset, req_len, buf.len()) {
                        Ok(range) => range,
                        Err(status) => return Reply::error(status),
                    };
                let payload = match decode_https_payload(&buf[req_start..req_start + req_count]) {
                    Ok(p) => p,
                    Err(status) => return Reply::error(status),
                };
                self.doh = Some(DohConfig {
                    host: payload.host,
                    port,
                    path: payload.path,
                    ip,
                });
                self.dns_cache.clear();
                self.dns_aaaa_cache.clear();
                Reply::doh_set(true)
            }
            Request::NetStats => {
                let now = self.clock.now_ticks();
                self.prune_expired_dns();
                self.pool.prune(now, &mut self.stack);
                Reply::net_stats(
                    self.stats.h2_requests,
                    self.stats.h1_requests,
                    self.stats.pool_hits,
                    self.stats.pool_misses,
                    self.pool.active_len() as u64,
                    self.doh.is_some(),
                    self.stats.doh_queries,
                    (self.dns_cache.len() + self.dns_aaaa_cache.len()) as u64,
                    self.dns_cache_hits,
                )
            }
            Request::HttpsStreamStart {
                req_offset,
                req_len,
                ip,
                port,
                method,
                now_unix_secs,
            } => {
                let Some(buf) = vmo else {
                    return Reply::error(STATUS_NO_VMO);
                };
                let (req_start, req_count) =
                    match validate_vmo_range(req_offset, req_len, buf.len()) {
                        Ok(range) => range,
                        Err(status) => return Reply::error(status),
                    };
                let payload = match crate::wire::decode_https_stream_payload(
                    &buf[req_start..req_start + req_count],
                ) {
                    Ok(p) => p,
                    Err(status) => return Reply::error(status),
                };
                let effective_now = if now_unix_secs != 0 {
                    i64::try_from(now_unix_secs).unwrap_or(i64::MAX)
                } else if self.now_unix_secs != 0 {
                    self.now_unix_secs
                } else {
                    self.clock.wall_unix_secs()
                };
                match self.https_stream_start(
                    method,
                    &payload.host,
                    ip,
                    port,
                    &payload.path,
                    &payload.headers,
                    &payload.body,
                    effective_now,
                ) {
                    Ok(started) => Reply::https_stream_started(
                        u64::from(started.status),
                        started.stream_id,
                        started.is_h2,
                        started.headers_ready,
                    ),
                    Err(status) => Reply::error(status),
                }
            }
            Request::HttpsStreamPoll {
                stream_id,
                out_offset,
                out_cap,
            } => {
                let Some(buf) = vmo else {
                    return Reply::error(STATUS_NO_VMO);
                };
                let (out_start, out_len_cap) =
                    match validate_vmo_range(out_offset, out_cap, buf.len()) {
                        Ok(range) => range,
                        Err(status) => return Reply::error(status),
                    };
                match self.https_stream_poll(stream_id, out_len_cap) {
                    Ok(chunk) => {
                        buf[out_start..out_start + chunk.data.len()].copy_from_slice(&chunk.data);
                        Reply::https_stream_chunk(
                            chunk.data.len() as u64,
                            chunk.done,
                            u64::from(chunk.status),
                            chunk.headers_ready,
                            chunk.is_h2,
                        )
                    }
                    Err(status) => Reply::error(status),
                }
            }
            Request::TcpServer(tcp_req) => self.dispatch_tcp_server(tcp_req, vmo),
            Request::AttachVmo { .. } | Request::Exit => Reply::error(STATUS_INVALID),
        }
    }

    pub(crate) fn resolve_dns(
        &mut self,
        hostname: &str,
        dns_ip: [u8; 4],
        dns_port: u16,
    ) -> Result<[u8; 4], u64> {
        if let Some(doh) = self.doh.clone() {
            let target_ip = self.select_target_ip(&doh.host, doh.ip);
            self.policy
                .check(Some(&doh.host), Some(target_ip), Protocol::Https, doh.port)
                .map_err(|_| STATUS_EGRESS_DENIED)?;
            if let Some(cached_ip) = self.lookup_dns_cache(hostname) {
                self.dns_cache_hits = self.dns_cache_hits.saturating_add(1);
                return Ok(cached_ip);
            }
            let (ip, ttl_secs) = self.resolve_doh_a(hostname)?;
            self.cache_dns(hostname, ip, ttl_secs);
            return Ok(ip);
        }

        let server_allowed = self
            .policy
            .check(None, Some(dns_ip), Protocol::Udp, dns_port)
            .is_ok();
        let host_allowed = self
            .policy
            .check(Some(hostname), Some(dns_ip), Protocol::Udp, dns_port)
            .is_ok();
        if !server_allowed && !host_allowed {
            return Err(STATUS_EGRESS_DENIED);
        }

        if let Some(cached_ip) = self.lookup_dns_cache(hostname) {
            self.dns_cache_hits = self.dns_cache_hits.saturating_add(1);
            return Ok(cached_ip);
        }

        let mut entropy = [0u8; 4];
        self.rng.fill(&mut entropy)?;
        let tx_id = u16::from_le_bytes([entropy[0], entropy[1]]);
        let local_port = self.next_ephemeral_port(u16::from_le_bytes([entropy[2], entropy[3]]));

        let query = build_a_query(tx_id, hostname).map_err(|_| STATUS_INVALID)?;

        let start = self.clock.now_ticks();
        let deadline = start.saturating_add(DNS_TIMEOUT_TICKS);
        let mut next_send = start;

        loop {
            let now = self.clock.now_ticks();
            if now >= next_send {
                // Sync `NetStack::last_tick` with `now` before `send_udp` so pending ARP
                // timestamps never appear stale when the first query runs after idle ticks.
                self.flush_tx()?;
                self.stack
                    .send_udp(dns_ip, local_port, dns_port, &query)
                    .map_err(|_| STATUS_IO)?;
                self.flush_tx()?;
                next_send = now.saturating_add(DNS_RETRY_TICKS);
            }

            self.pump(POLL_STEP_TICKS)?;

            while let Some((src_ip, src_port, payload)) = self.stack.recv_udp(local_port) {
                if src_ip != dns_ip || src_port != dns_port {
                    continue;
                }
                if payload.len() < 2 || u16::from_be_bytes([payload[0], payload[1]]) != tx_id {
                    continue;
                }
                match parse_a_response_with_ttl(tx_id, &payload) {
                    Ok((ip, ttl_secs)) => {
                        self.cache_dns(hostname, ip, ttl_secs);
                        return Ok(ip);
                    }
                    Err(NetError::DnsNxDomain) => return Err(STATUS_DNS_NXDOMAIN),
                    Err(NetError::DnsServFail) => return Err(STATUS_DNS_SERVFAIL),
                    Err(_) => return Err(STATUS_INVALID),
                }
            }

            if self.clock.now_ticks() >= deadline {
                return Err(STATUS_TIMEOUT);
            }
        }
    }

    fn resolve_dns_aaaa(
        &mut self,
        hostname: &str,
        dns_ip: [u8; 4],
        dns_port: u16,
    ) -> Result<[u8; 16], u64> {
        if let Some(doh) = self.doh.clone() {
            let target_ip = self.select_target_ip(&doh.host, doh.ip);
            self.policy
                .check(Some(&doh.host), Some(target_ip), Protocol::Https, doh.port)
                .map_err(|_| STATUS_EGRESS_DENIED)?;
            if let Some(cached_ip6) = self.lookup_dns_aaaa_cache(hostname) {
                self.dns_cache_hits = self.dns_cache_hits.saturating_add(1);
                return Ok(cached_ip6);
            }
            let ip6 = self.resolve_doh_aaaa(hostname)?;
            self.cache_dns_aaaa(hostname, ip6, 60);
            return Ok(ip6);
        }

        let server_allowed = self
            .policy
            .check(None, Some(dns_ip), Protocol::Udp, dns_port)
            .is_ok();
        let host_allowed = self
            .policy
            .check(Some(hostname), Some(dns_ip), Protocol::Udp, dns_port)
            .is_ok();
        if !server_allowed && !host_allowed {
            return Err(STATUS_EGRESS_DENIED);
        }

        if let Some(cached_ip6) = self.lookup_dns_aaaa_cache(hostname) {
            self.dns_cache_hits = self.dns_cache_hits.saturating_add(1);
            return Ok(cached_ip6);
        }

        let mut entropy = [0u8; 4];
        self.rng.fill(&mut entropy)?;
        let tx_id = u16::from_le_bytes([entropy[0], entropy[1]]);
        let local_port = self.next_ephemeral_port(u16::from_le_bytes([entropy[2], entropy[3]]));

        let query = build_aaaa_query(tx_id, hostname).map_err(|_| STATUS_INVALID)?;

        let start = self.clock.now_ticks();
        let deadline = start.saturating_add(DNS_TIMEOUT_TICKS);
        let mut next_send = start;

        loop {
            let now = self.clock.now_ticks();
            if now >= next_send {
                self.flush_tx()?;
                self.stack
                    .send_udp(dns_ip, local_port, dns_port, &query)
                    .map_err(|_| STATUS_IO)?;
                self.flush_tx()?;
                next_send = now.saturating_add(DNS_RETRY_TICKS);
            }

            self.pump(POLL_STEP_TICKS)?;

            while let Some((src_ip, src_port, payload)) = self.stack.recv_udp(local_port) {
                if src_ip != dns_ip || src_port != dns_port {
                    continue;
                }
                if payload.len() < 2 || u16::from_be_bytes([payload[0], payload[1]]) != tx_id {
                    continue;
                }
                match parse_aaaa_response(tx_id, &payload) {
                    Ok(ip6) => {
                        self.cache_dns_aaaa(hostname, ip6, 60);
                        return Ok(ip6);
                    }
                    Err(NetError::DnsNxDomain) => return Err(STATUS_DNS_NXDOMAIN),
                    Err(NetError::DnsServFail) => return Err(STATUS_DNS_SERVFAIL),
                    Err(_) => return Err(STATUS_INVALID),
                }
            }

            if self.clock.now_ticks() >= deadline {
                return Err(STATUS_TIMEOUT);
            }
        }
    }

    fn ws_exchange(
        &mut self,
        host: &str,
        explicit_ip: Option<[u8; 4]>,
        port: u16,
        path: &str,
        message: &[u8],
        now_unix_secs: i64,
    ) -> Result<(u8, Vec<u8>), u64> {
        let target_ip = self.select_target_ip(host, explicit_ip);
        self.policy
            .check(Some(host), Some(target_ip), Protocol::Https, port)
            .map_err(|_| STATUS_EGRESS_DENIED)?;

        let mut entropy = [0u8; 94];
        self.rng.fill(&mut entropy)?;
        let isn = u32::from_le_bytes([entropy[0], entropy[1], entropy[2], entropy[3]]);
        let port_salt = u16::from_le_bytes([entropy[4], entropy[5]]);
        let mut client_random = [0u8; 32];
        client_random.copy_from_slice(&entropy[6..38]);
        let mut x25519_secret = [0u8; 32];
        x25519_secret.copy_from_slice(&entropy[38..70]);
        let mut ws_nonce = [0u8; 16];
        ws_nonce.copy_from_slice(&entropy[70..86]);
        let mask_msg = [entropy[86], entropy[87], entropy[88], entropy[89]];
        let mask_ctrl = [entropy[90], entropy[91], entropy[92], entropy[93]];

        let local_port = self.next_ephemeral_port(port_salt);
        let now = self.clock.now_ticks();
        let conn = self
            .stack
            .tcp_connect(target_ip, port, local_port, isn, now);

        let result = (|| -> Result<(u8, Vec<u8>), u64> {
            // 1. TCP 3-way handshake
            let connect_deadline = now.saturating_add(TCP_CONNECT_TIMEOUT_TICKS);
            loop {
                self.pump(POLL_STEP_TICKS)?;
                match self.stack.tcp_state(conn) {
                    TcpState::Established => break,
                    TcpState::Closed => return Err(STATUS_IO),
                    _ => {}
                }
                if self.stack.tcp_is_reset(conn) {
                    return Err(STATUS_IO);
                }
                if self.clock.now_ticks() >= connect_deadline {
                    return Err(STATUS_TIMEOUT);
                }
            }

            // 2. TLS 1.3 handshake with X.509 CA + SAN validation
            let mut tls = Tls13Client::new(
                host,
                self.trust_anchors_der.clone(),
                now_unix_secs,
                client_random,
                x25519_secret,
            )
            .map_err(map_crypto_error)?;

            let client_hello = tls.take_outgoing();
            let t = self.clock.now_ticks();
            self.stack
                .tcp_send(conn, &client_hello, t)
                .map_err(|_| STATUS_IO)?;
            self.flush_tx()?;

            let hs_deadline = t.saturating_add(TLS_HANDSHAKE_TIMEOUT_TICKS);
            while !tls.is_established() {
                self.pump(POLL_STEP_TICKS)?;
                let incoming = self.stack.tcp_recv(conn);
                if !incoming.is_empty() {
                    tls.feed_bytes(&incoming).map_err(map_crypto_error)?;
                }
                let out = tls.take_outgoing();
                if !out.is_empty() {
                    let _ = self.stack.tcp_send(conn, &out, self.clock.now_ticks());
                }
                if tls.is_established() {
                    break;
                }
                if self.stack.tcp_is_reset(conn)
                    || matches!(
                        self.stack.tcp_state(conn),
                        TcpState::CloseWait | TcpState::Closed
                    )
                {
                    return Err(STATUS_TLS_ERROR);
                }
                if self.clock.now_ticks() >= hs_deadline {
                    return Err(STATUS_TIMEOUT);
                }
            }

            // 3. RFC 6455 HTTP/1.1 Upgrade: websocket handshake
            let host_header = if port == 443 {
                String::from(host)
            } else {
                format!("{host}:{port}")
            };
            let (upgrade_req, key_b64) = build_upgrade_request(&host_header, path, ws_nonce);
            tls.write_app_data(&upgrade_req).map_err(map_crypto_error)?;
            let flight = tls.take_outgoing();
            let t_req = self.clock.now_ticks();
            self.stack
                .tcp_send(conn, &flight, t_req)
                .map_err(|_| STATUS_IO)?;
            self.flush_tx()?;

            let mut app_buf = tls.take_app_data();
            let deadline = t_req.saturating_add(HTTP_RESPONSE_TIMEOUT_TICKS);
            let hdr_end = loop {
                if let Some(pos) = app_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if self.clock.now_ticks() >= deadline {
                    return Err(STATUS_TIMEOUT);
                }
                if tls.is_closed()
                    || matches!(
                        self.stack.tcp_state(conn),
                        TcpState::CloseWait | TcpState::Closed
                    )
                {
                    return Err(STATUS_WS_ERROR);
                }
                self.pump(POLL_STEP_TICKS)?;
                let incoming = self.stack.tcp_recv(conn);
                if !incoming.is_empty() {
                    tls.feed_bytes(&incoming).map_err(map_crypto_error)?;
                    app_buf.extend_from_slice(&tls.take_app_data());
                }
            };
            verify_upgrade_response(&app_buf[..hdr_end], &key_b64).map_err(|_| STATUS_WS_ERROR)?;
            app_buf.drain(..hdr_end);

            // 4. Send masked RFC 6455 Text frame
            let frame_bytes = encode_client_frame(WsOpcode::Text, mask_msg, message);
            tls.write_app_data(&frame_bytes).map_err(map_crypto_error)?;
            let out_frame = tls.take_outgoing();
            self.stack
                .tcp_send(conn, &out_frame, self.clock.now_ticks())
                .map_err(|_| STATUS_IO)?;
            self.flush_tx()?;

            // 5. Read server frame (answering Ping with Pong), then send masked Close + close_notify
            let reply_deadline = self
                .clock
                .now_ticks()
                .saturating_add(HTTP_RESPONSE_TIMEOUT_TICKS);
            loop {
                match decode_frame(&app_buf) {
                    Ok((frame, consumed)) => {
                        app_buf.drain(..consumed);
                        match frame.opcode {
                            WsOpcode::Ping => {
                                let pong =
                                    encode_client_frame(WsOpcode::Pong, mask_ctrl, &frame.payload);
                                let _ = tls.write_app_data(&pong);
                                let out = tls.take_outgoing();
                                if !out.is_empty() {
                                    let _ = self.stack.tcp_send(conn, &out, self.clock.now_ticks());
                                    let _ = self.flush_tx();
                                }
                            }
                            WsOpcode::Pong => {}
                            WsOpcode::Close => return Err(STATUS_WS_ERROR),
                            WsOpcode::Text | WsOpcode::Binary | WsOpcode::Continuation => {
                                let close_frame =
                                    encode_client_frame(WsOpcode::Close, mask_ctrl, &[]);
                                let _ = tls.write_app_data(&close_frame);
                                tls.send_close_notify();
                                let out = tls.take_outgoing();
                                if !out.is_empty() {
                                    let _ = self.stack.tcp_send(conn, &out, self.clock.now_ticks());
                                }
                                return Ok((frame.opcode as u8, frame.payload));
                            }
                        }
                    }
                    Err(WsError::Incomplete) => {}
                    Err(_) => return Err(STATUS_WS_ERROR),
                }

                if self.clock.now_ticks() >= reply_deadline {
                    return Err(STATUS_TIMEOUT);
                }
                if tls.is_closed()
                    || matches!(
                        self.stack.tcp_state(conn),
                        TcpState::CloseWait | TcpState::Closed
                    )
                {
                    return Err(STATUS_WS_ERROR);
                }
                self.pump(POLL_STEP_TICKS)?;
                let incoming = self.stack.tcp_recv(conn);
                if !incoming.is_empty() {
                    tls.feed_bytes(&incoming).map_err(map_crypto_error)?;
                    app_buf.extend_from_slice(&tls.take_app_data());
                }
                let out = tls.take_outgoing();
                if !out.is_empty() {
                    let _ = self.stack.tcp_send(conn, &out, self.clock.now_ticks());
                }
            }
        })();

        let t_close = self.clock.now_ticks();
        let _ = self.stack.tcp_close(conn, t_close);
        let _ = self.flush_tx();
        self.stack.tcp_remove(conn);
        result
    }

    fn query_ntp(&mut self, server_ip: [u8; 4], server_port: u16) -> Result<NtpResponse, u64> {
        if self
            .policy
            .check(None, Some(server_ip), Protocol::Udp, server_port)
            .is_err()
        {
            return Err(STATUS_EGRESS_DENIED);
        }

        let mut entropy = [0u8; 10];
        self.rng.fill(&mut entropy)?;
        let originate = NtpTimestamp::new(
            u32::from_be_bytes([entropy[0], entropy[1], entropy[2], entropy[3]]),
            u32::from_be_bytes([entropy[4], entropy[5], entropy[6], entropy[7]]),
        );
        let local_port = self.next_ephemeral_port(u16::from_le_bytes([entropy[8], entropy[9]]));
        let request = build_sntp_request(originate);

        let start = self.clock.now_ticks();
        let deadline = start.saturating_add(DNS_TIMEOUT_TICKS);
        let mut next_send = start;

        loop {
            let now = self.clock.now_ticks();
            if now >= next_send {
                self.flush_tx()?;
                self.stack
                    .send_udp(server_ip, local_port, server_port, &request)
                    .map_err(|_| STATUS_IO)?;
                self.flush_tx()?;
                next_send = now.saturating_add(DNS_RETRY_TICKS);
            }

            self.pump(POLL_STEP_TICKS)?;

            while let Some((src_ip, src_port, payload)) = self.stack.recv_udp(local_port) {
                if src_ip != server_ip || src_port != server_port {
                    continue;
                }
                if let Ok(resp) = parse_sntp_response(&payload, originate) {
                    self.now_unix_secs = i64::try_from(resp.unix_secs).unwrap_or(i64::MAX);
                    return Ok(resp);
                }
            }

            if self.clock.now_ticks() >= deadline {
                return Err(STATUS_TIMEOUT);
            }
        }
    }

    pub(crate) fn pump(&mut self, wait_ticks: u64) -> Result<(), u64> {
        self.flush_tx()?;

        let mut batch: Vec<Vec<u8>> = Vec::new();
        let mut received_any = false;
        for _ in 0..2 {
            batch.clear();
            let count = self.nic.recv_frames_batch(&mut batch, MAX_RX_BURST, 0)?;
            if count == 0 {
                break;
            }
            received_any = true;
            let now = self.clock.now_ticks();
            for frame in &batch {
                self.stack.on_rx_frame_deferred(frame, now);
            }
            self.stack.flush_deferred_acks(now);
            self.flush_tx()?;
            if count < 4 {
                break;
            }
        }

        if !received_any && wait_ticks > 0 {
            batch.clear();
            let count = self
                .nic
                .recv_frames_batch(&mut batch, MAX_RX_BURST, wait_ticks)?;
            if count > 0 {
                let now = self.clock.now_ticks();
                for frame in &batch {
                    self.stack.on_rx_frame_deferred(frame, now);
                }
                self.stack.flush_deferred_acks(now);
                self.flush_tx()?;
                if count >= 4 {
                    batch.clear();
                    let more = self.nic.recv_frames_batch(&mut batch, MAX_RX_BURST, 0)?;
                    if more > 0 {
                        let now_more = self.clock.now_ticks();
                        for frame in &batch {
                            self.stack.on_rx_frame_deferred(frame, now_more);
                        }
                        self.stack.flush_deferred_acks(now_more);
                        self.flush_tx()?;
                    }
                }
            } else {
                self.flush_tx()?;
            }
        }
        Ok(())
    }

    pub(crate) fn flush_tx(&mut self) -> Result<(), u64> {
        let now = self.clock.now_ticks();
        let frames = self.stack.poll_tx_frames(now);
        for frame in frames {
            self.nic.send_frame(&frame)?;
        }
        Ok(())
    }

    pub(crate) fn select_target_ip(&mut self, host: &str, explicit_ip: Option<[u8; 4]>) -> [u8; 4] {
        if let Some(ip) = explicit_ip {
            return ip;
        }
        if let Some(ip) = parse_ipv4_literal(host) {
            return ip;
        }
        let now = self.clock.now_ticks();
        let key = host.to_ascii_lowercase();
        self.dns_cache
            .get(&key)
            .filter(|entry| now < entry.expires_tick)
            .map(|entry| entry.ip)
            .unwrap_or(self.stack.config().gateway)
    }

    pub(crate) fn has_potential_https_rule(&self, host: &str, port: u16) -> bool {
        if port == 0 {
            return false;
        }
        let norm = host.trim_end_matches('.');
        self.policy.rules().iter().any(|rule| {
            if rule.protocol != Protocol::Https || rule.port != port {
                return false;
            }
            match rule.host.as_deref() {
                None | Some("*") => true,
                Some(rh) => rh.trim_end_matches('.').eq_ignore_ascii_case(norm),
            }
        })
    }

    /// Resolves the IPv4 target for an HTTPS connection or redirect hop:
    /// uses `explicit_ip`, IPv4 literal, or unexpired DNS cache first; on cache miss,
    /// performs live DNS resolution when DoH or policy-permitted UDP:53 is configured,
    /// otherwise preserves the gateway fallback for isolated mock/loopback tests.
    pub(crate) fn resolve_target_ip_for_https(
        &mut self,
        host: &str,
        explicit_ip: Option<[u8; 4]>,
    ) -> Result<[u8; 4], u64> {
        if let Some(ip) = explicit_ip {
            return Ok(ip);
        }
        if let Some(ip) = parse_ipv4_literal(host) {
            return Ok(ip);
        }
        if let Some(cached) = self.lookup_dns_cache(host) {
            self.dns_cache_hits = self.dns_cache_hits.saturating_add(1);
            return Ok(cached);
        }
        let dns_ip = self.dns_server;
        let can_udp_dns = dns_ip != [0, 0, 0, 0]
            && (self
                .policy
                .check(None, Some(dns_ip), Protocol::Udp, 53)
                .is_ok()
                || self
                    .policy
                    .check(Some(host), Some(dns_ip), Protocol::Udp, 53)
                    .is_ok());
        if self.doh.is_some() || can_udp_dns {
            return self.resolve_dns(host, dns_ip, 53);
        }
        Ok(self.stack.config().gateway)
    }

    fn lookup_dns_cache(&mut self, host: &str) -> Option<[u8; 4]> {
        let now = self.clock.now_ticks();
        let key = host.to_ascii_lowercase();
        if let Some(&entry) = self.dns_cache.get(&key) {
            if now < entry.expires_tick {
                return Some(entry.ip);
            }
            self.dns_cache.remove(&key);
        }
        None
    }

    fn lookup_dns_aaaa_cache(&mut self, host: &str) -> Option<[u8; 16]> {
        let now = self.clock.now_ticks();
        let key = host.to_ascii_lowercase();
        if let Some(&entry) = self.dns_aaaa_cache.get(&key) {
            if now < entry.expires_tick {
                return Some(entry.ip6);
            }
            self.dns_aaaa_cache.remove(&key);
        }
        None
    }

    fn prune_expired_dns(&mut self) {
        let now = self.clock.now_ticks();
        self.dns_cache.retain(|_, entry| now < entry.expires_tick);
        self.dns_aaaa_cache
            .retain(|_, entry| now < entry.expires_tick);
    }

    fn cache_dns(&mut self, host: &str, ip: [u8; 4], ttl_secs: u32) {
        let key = host.to_ascii_lowercase();
        self.prune_expired_dns();
        if self.dns_cache.len() >= MAX_DNS_CACHE_ENTRIES && !self.dns_cache.contains_key(&key) {
            self.dns_cache.clear();
        }
        let clamped_secs = ttl_secs.clamp(MIN_DNS_TTL_SECS, MAX_DNS_TTL_SECS);
        let expires_tick = self
            .clock
            .now_ticks()
            .saturating_add(u64::from(clamped_secs).saturating_mul(TICKS_PER_SEC));
        self.dns_cache
            .insert(key, DnsCacheEntry { ip, expires_tick });
    }

    fn cache_dns_aaaa(&mut self, host: &str, ip6: [u8; 16], ttl_secs: u32) {
        let key = host.to_ascii_lowercase();
        self.prune_expired_dns();
        if self.dns_aaaa_cache.len() >= MAX_DNS_CACHE_ENTRIES
            && !self.dns_aaaa_cache.contains_key(&key)
        {
            self.dns_aaaa_cache.clear();
        }
        let clamped_secs = ttl_secs.clamp(MIN_DNS_TTL_SECS, MAX_DNS_TTL_SECS);
        let expires_tick = self
            .clock
            .now_ticks()
            .saturating_add(u64::from(clamped_secs).saturating_mul(TICKS_PER_SEC));
        self.dns_aaaa_cache
            .insert(key, DnsAaaaCacheEntry { ip6, expires_tick });
    }

    pub(crate) fn next_ephemeral_port(&mut self, salt: u16) -> u16 {
        if self.ephemeral_seq == 0 {
            self.ephemeral_seq = (salt & 0x3FFF).max(1);
        } else {
            self.ephemeral_seq = self.ephemeral_seq.wrapping_add(1);
            if self.ephemeral_seq == 0 {
                self.ephemeral_seq = 1;
            }
        }
        49_152u16 + (self.ephemeral_seq & 0x3FFF)
    }
}

pub(crate) const fn map_crypto_error(err: CryptoError) -> u64 {
    match err {
        CryptoError::CertExpired => STATUS_CERT_EXPIRED,
        CryptoError::CertNotYetValid => STATUS_CERT_NOT_YET_VALID,
        CryptoError::HostnameMismatch => STATUS_HOSTNAME_MISMATCH,
        CryptoError::UntrustedCa => STATUS_UNTRUSTED_CA,
        _ => STATUS_TLS_ERROR,
    }
}

fn parse_ipv4_literal(s: &str) -> Option<[u8; 4]> {
    let mut parts = s.split('.');
    let mut out = [0u8; 4];
    for slot in &mut out {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 {
            return None;
        }
        if part.len() > 1 && part.starts_with('0') {
            return None;
        }
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *slot = part.parse::<u8>().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use crate::guest_loop::run;

#[cfg(test)]
#[path = "service_tests.rs"]
mod tests;
