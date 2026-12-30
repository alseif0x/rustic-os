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
    CookieJar, DHCP_ACK, DHCP_CLIENT_PORT, DHCP_OFFER, DHCP_SERVER_PORT, DhcpLease, EgressPolicy,
    EgressRule, NetConfig, NetError, NetStack, NtpResponse, NtpTimestamp, Protocol, TcpState,
    build_a_query, build_aaaa_query, build_dhcp_discover, build_dhcp_request, build_sntp_request,
    parse_a_response_with_ttl, parse_aaaa_response, parse_dhcp_reply, parse_sntp_response,
    ws::{
        WsError, WsOpcode, build_upgrade_request, decode_frame, encode_client_frame,
        verify_upgrade_response,
    },
};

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

const MAX_ETH_FRAME_BYTES: usize = 1514;
const MAX_RX_BURST: usize = 16;
pub(crate) const POLL_STEP_TICKS: u64 = 2;

const DHCP_PHASE_TIMEOUT_TICKS: u64 = 40;
const DHCP_RETRY_TICKS: u64 = 20;
// Keep worst-case 2-phase DHCP + SLAAC (`2 * 500 + 35 = 1035 ticks`) strictly below
// `rbus-broker::NetSrvClient::RPC_TIMEOUT_TICKS` (`1500 ticks`) to prevent IPC desync,
// while retrying every 500 ms (10 attempts/phase) for crisp post-Wi-Fi DHCP acquisition.
const DHCP_RENEW_PHASE_TIMEOUT_TICKS: u64 = 500;
const DHCP_RENEW_RETRY_TICKS: u64 = 50;
const SLAAC_TIMEOUT_TICKS: u64 = 35;
const SLAAC_RETRY_TICKS: u64 = 15;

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
struct DnsCacheEntry {
    ip: [u8; 4],
    expires_tick: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DnsAaaaCacheEntry {
    ip6: [u8; 16],
    expires_tick: u64,
}

/// Core network service state machine owning `NetStack`, `EgressPolicy`, trust anchors,
/// TTL-bounded IPv4/IPv6 DNS cache, persistent TLS 1.3 HTTP/2+HTTP/1.1 connection pool,
/// optional RFC 8484 DoH resolver, and driver transports.
pub struct NetService<N: NicTransport, R: RngTransport, C: ClockSource> {
    nic: N,
    pub(crate) rng: R,
    pub(crate) clock: C,
    pub(crate) stack: NetStack,
    pub(crate) policy: EgressPolicy,
    pub(crate) trust_anchors_der: Vec<Vec<u8>>,
    pub(crate) now_unix_secs: i64,
    dns_cache: BTreeMap<String, DnsCacheEntry>,
    dns_aaaa_cache: BTreeMap<String, DnsAaaaCacheEntry>,
    dns_cache_hits: u64,
    pub(crate) cookies: CookieJar,
    pub(crate) pool: ConnPool,
    pub(crate) streams: StreamTable,
    pub(crate) doh: Option<DohConfig>,
    pub(crate) stats: NetStats,
    dns_server: [u8; 4],
    dhcp_acquired: bool,
    rx_scratch: Vec<u8>,
    ephemeral_seq: u16,
    pub(crate) closing_tcp: Vec<(rustic_net::TcpConnId, u64)>,
}

impl<N: NicTransport, R: RngTransport, C: ClockSource> NetService<N, R, C> {
    pub fn new(nic: N, rng: R, clock: C) -> Self {
        let config = NetConfig {
            mac: nic.mac(),
            ip: GUEST_IP,
            netmask: GUEST_NETMASK,
            gateway: GUEST_GATEWAY,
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
            dns_server: GUEST_DNS,
            dhcp_acquired: false,
            rx_scratch: vec![0u8; MAX_ETH_FRAME_BYTES],
            ephemeral_seq: 0,
            closing_tcp: Vec::new(),
        }
    }

    /// Runs an RFC 2131 DHCPv4 `DISCOVER` -> `OFFER` -> `REQUEST` -> `ACK` handshake
    /// over the underlying Ethernet NIC, reconfiguring `NetStack` on success or cleanly
    /// restoring static `GUEST_IP`/`GUEST_NETMASK`/`GUEST_GATEWAY` fallback if no DHCP
    /// server responds within bounded startup ticks.
    pub fn acquire_dhcp_lease(&mut self) -> Option<DhcpLease> {
        self.acquire_dhcp_lease_with_timeout(DHCP_PHASE_TIMEOUT_TICKS, DHCP_RETRY_TICKS)
    }

    /// Runs an RFC 2131 DHCPv4 handshake with explicit per-phase timeout and retry cadence
    /// (used with multi-second timeouts on explicit `DhcpRenew` / post-Wi-Fi association).
    pub fn acquire_dhcp_lease_with_timeout(
        &mut self,
        phase_timeout_ticks: u64,
        retry_ticks: u64,
    ) -> Option<DhcpLease> {
        let mac = self.nic.mac();
        let fallback = self.stack.config();
        let mut xid_bytes = [0u8; 4];
        if self.rng.fill(&mut xid_bytes).is_err() {
            return None;
        }
        let xid = u32::from_be_bytes(xid_bytes).max(1);

        // Temporarily unconfigure IP to 0.0.0.0 so `NetStack` accepts broadcast and
        // unicast DHCP replies before lease binding.
        self.stack.reconfigure(NetConfig {
            mac,
            ip: [0, 0, 0, 0],
            netmask: [0, 0, 0, 0],
            gateway: [0, 0, 0, 0],
        });

        let discover = build_dhcp_discover(xid, mac);
        let offer = self.dhcp_exchange(
            &discover,
            xid,
            mac,
            DHCP_OFFER,
            phase_timeout_ticks,
            retry_ticks,
        );
        let Some(offer_lease) = offer else {
            self.stack.reconfigure(fallback);
            return None;
        };

        let request = build_dhcp_request(xid, mac, offer_lease.ip, offer_lease.server_id);
        let ack = self.dhcp_exchange(
            &request,
            xid,
            mac,
            DHCP_ACK,
            phase_timeout_ticks,
            retry_ticks,
        );
        let Some(ack_lease) = ack else {
            self.stack.reconfigure(fallback);
            return None;
        };

        self.stack.reconfigure(NetConfig {
            mac,
            ip: ack_lease.ip,
            netmask: ack_lease.netmask,
            gateway: ack_lease.gateway,
        });
        if let Some(dns) = ack_lease.dns_server {
            self.dns_server = dns;
        }
        self.dhcp_acquired = true;
        Some(ack_lease)
    }

    /// Sends RFC 4861 Router Solicitations (`ff02::2`) and pumps for a bounded startup
    /// window so SLAAC global/ULA IPv6 address & default gateway autoconfigure when a
    /// router advertisement is present (e.g., QEMU SLIRP `fec0::/64` or bare-metal LAN).
    pub fn acquire_ipv6_slaac(&mut self) -> Option<[u8; 16]> {
        if let Some(existing) = self.stack.ipv6_global() {
            return Some(existing);
        }
        let start = self.clock.now_ticks();
        let deadline = start.saturating_add(SLAAC_TIMEOUT_TICKS);
        let mut next_send = start;
        loop {
            let now = self.clock.now_ticks();
            if now >= next_send {
                let _ = self.stack.send_router_solicit();
                if self.flush_tx().is_err() {
                    return self.stack.ipv6_global();
                }
                next_send = now.saturating_add(SLAAC_RETRY_TICKS);
            }
            if self.pump(POLL_STEP_TICKS).is_err() {
                return self.stack.ipv6_global();
            }
            if let Some(global) = self.stack.ipv6_global() {
                return Some(global);
            }
            if self.clock.now_ticks() >= deadline {
                return None;
            }
        }
    }

    fn dhcp_exchange(
        &mut self,
        payload: &[u8],
        xid: u32,
        mac: [u8; 6],
        expected_type: u8,
        phase_timeout_ticks: u64,
        retry_ticks: u64,
    ) -> Option<DhcpLease> {
        let start = self.clock.now_ticks();
        let deadline = start.saturating_add(phase_timeout_ticks);
        let mut next_send = start;

        loop {
            let now = self.clock.now_ticks();
            if now >= next_send {
                if self
                    .stack
                    .send_udp_broadcast([0, 0, 0, 0], DHCP_CLIENT_PORT, DHCP_SERVER_PORT, payload)
                    .is_err()
                    || self.flush_tx().is_err()
                {
                    return None;
                }
                next_send = now.saturating_add(retry_ticks);
            }

            if self.pump(POLL_STEP_TICKS).is_err() {
                return None;
            }

            while let Some((_src_ip, src_port, body)) = self.stack.recv_udp(DHCP_CLIENT_PORT) {
                if src_port != DHCP_SERVER_PORT {
                    continue;
                }
                if let Ok((kind, lease)) = parse_dhcp_reply(&body, xid, mac)
                    && kind == expected_type
                {
                    return Some(lease);
                }
            }

            if self.clock.now_ticks() >= deadline {
                return None;
            }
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

    /// Services any immediately queued RX Ethernet frames (e.g., ARP requests) while idle.
    pub fn poll_idle(&mut self) {
        let _ = self.pump(0);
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

    fn build_info_reply(&self) -> Reply {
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
            Request::DhcpRenew => {
                self.dns_cache.clear();
                self.dns_aaaa_cache.clear();
                let now = self.clock.now_ticks();
                self.pool.clear(now, &mut self.stack);
                let _ = self.acquire_dhcp_lease_with_timeout(
                    DHCP_RENEW_PHASE_TIMEOUT_TICKS,
                    DHCP_RENEW_RETRY_TICKS,
                );
                let _ = self.acquire_ipv6_slaac();
                self.build_info_reply()
            }
            Request::Ipv6Info => {
                if self.stack.ipv6_global().is_none() {
                    let _ = self.acquire_ipv6_slaac();
                }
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

    fn resolve_dns(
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

        let mut received_any = false;
        for _ in 0..MAX_RX_BURST {
            let n = self.nic.recv_frame(&mut self.rx_scratch, 0)?;
            if n == 0 {
                break;
            }
            received_any = true;
            let now = self.clock.now_ticks();
            self.stack.on_rx_frame(&self.rx_scratch[..n], now);
            self.flush_tx()?;
        }

        if !received_any && wait_ticks > 0 {
            let n = self.nic.recv_frame(&mut self.rx_scratch, wait_ticks)?;
            if n > 0 {
                let now = self.clock.now_ticks();
                self.stack.on_rx_frame(&self.rx_scratch[..n], now);
                self.flush_tx()?;
                for _ in 1..MAX_RX_BURST {
                    let more = self.nic.recv_frame(&mut self.rx_scratch, 0)?;
                    if more == 0 {
                        break;
                    }
                    let now_more = self.clock.now_ticks();
                    self.stack.on_rx_frame(&self.rx_scratch[..more], now_more);
                    self.flush_tx()?;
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
mod guest {
    use super::*;
    use crate::drivers::{CpuHwRng, GuestClock, GuestRngClient, VirtioNetClient, VirtioRngClient};
    use rustic_sdk::{
        abi::ipc as ipc_abi,
        ipc::{Endpoint, Message},
        runtime as sdk_runtime,
        vmo::{Vmo, VmoMapping},
    };

    const IDLE_WAIT_TICKS: u64 = 20;

    struct AttachedVmo {
        vmo: Vmo,
        mapping: VmoMapping,
        active_bytes: usize,
    }

    impl AttachedVmo {
        fn detach(self) {
            let _ = self.mapping.unmap();
            let _ = self.vmo.close();
        }

        fn slice_mut(&mut self) -> Option<&mut [u8]> {
            let len = self.active_bytes;
            self.mapping
                .as_mut_slice()
                .and_then(|buf| buf.get_mut(..len))
        }
    }

    fn attach_vmo(slot: &mut Option<AttachedVmo>, handle: u64, vmo_bytes: u64) -> Reply {
        if let Some(old) = slot.take() {
            old.detach();
        }
        let vmo = Vmo::from_handle(handle);
        let Ok(mapping) = vmo.map(true) else {
            let _ = vmo.close();
            return Reply::error(STATUS_INVALID);
        };
        let active_bytes = if vmo_bytes == 0 {
            mapping.len()
        } else {
            let Ok(requested) = usize::try_from(vmo_bytes) else {
                let _ = mapping.unmap();
                let _ = vmo.close();
                return Reply::error(STATUS_BOUNDS);
            };
            if requested > mapping.len() {
                let _ = mapping.unmap();
                let _ = vmo.close();
                return Reply::error(STATUS_BOUNDS);
            }
            requested
        };
        if active_bytes == 0 {
            let _ = mapping.unmap();
            let _ = vmo.close();
            return Reply::error(STATUS_BOUNDS);
        }
        *slot = Some(AttachedVmo {
            vmo,
            mapping,
            active_bytes,
        });
        Reply::attached(active_bytes as u64)
    }

    fn send_reply(
        endpoint: &Endpoint,
        correlation: u64,
        reply: Reply,
    ) -> Result<(), rustic_sdk::Error> {
        let message = Message::new(correlation, &reply.encode())?;
        loop {
            match endpoint.send(&message) {
                Ok(()) => return Ok(()),
                Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                    sdk_runtime::wait_set(&[endpoint.token()], 2)
                        .map_err(|_| rustic_sdk::Error::Protocol)?;
                }
                Err(err) => return Err(err),
            }
        }
    }

    /// Ring-3 entry point for `net-srv`.
    ///
    /// Bootstrap arguments:
    /// - `net_drv_ep`: IPC endpoint connected to `virtio-net-drv` / NIC driver / `driver-vm-srv`
    /// - `rng_drv_ep`: optional IPC endpoint connected to `virtio-rng-drv` (`0` uses CPU `RDSEED`/`RDRAND`)
    /// - `client_ep`: IPC endpoint connected to `rbus-broker`
    pub fn run(net_drv_ep: u64, rng_drv_ep: u64, client_ep: u64) -> u64 {
        if net_drv_ep == 0 || client_ep == 0 {
            if net_drv_ep != 0 {
                let _ = Endpoint::from_bootstrap(net_drv_ep).close();
            }
            if rng_drv_ep != 0 {
                let _ = Endpoint::from_bootstrap(rng_drv_ep).close();
            }
            if client_ep != 0 {
                let _ = Endpoint::from_bootstrap(client_ep).close();
            }
            return 1;
        }

        let client = Endpoint::from_bootstrap(client_ep);
        let Ok(net_client) = VirtioNetClient::connect(net_drv_ep) else {
            if rng_drv_ep != 0 {
                let _ = Endpoint::from_bootstrap(rng_drv_ep).close();
            }
            let _ = client.close();
            return 2;
        };
        let rng_client = if rng_drv_ep == 0 {
            GuestRngClient::CpuHw(CpuHwRng)
        } else {
            match VirtioRngClient::connect(rng_drv_ep) {
                Ok(virtio_rng) => GuestRngClient::Virtio(virtio_rng),
                Err(_) => {
                    let mut nc = net_client;
                    nc.shutdown();
                    let _ = client.close();
                    return 3;
                }
            }
        };

        let mut service = NetService::new(net_client, rng_client, GuestClock);
        // Defer initial RFC 2131 DHCPv4 / IPv6 SLAAC discovery until after `rbus-broker`
        // completes its `OP_ATTACH_VMO` + `OP_INFO` handshake so unconnected Wi-Fi or
        // unplugged bare-metal NICs never starve `NetSrvClient::connect`'s attach timeout.
        let mut initial_discovery_pending = true;
        let mut vmo_state: Option<AttachedVmo> = None;

        loop {
            service.poll_idle();

            let msg = match client.receive() {
                Ok(message) => message,
                Err(rustic_sdk::Error::Ipc(ipc_abi::Error::WouldBlock)) => {
                    if initial_discovery_pending && vmo_state.is_some() {
                        initial_discovery_pending = false;
                        let _ = service.acquire_dhcp_lease();
                        let _ = service.acquire_ipv6_slaac();
                        continue;
                    }
                    let wait_ticks = if service.has_passive_tcp_activity() {
                        crate::tcp_server::TCP_LISTEN_WAIT_TICKS
                    } else {
                        IDLE_WAIT_TICKS
                    };
                    if sdk_runtime::wait_set(&[client.token()], wait_ticks).is_ok() {
                        if service.has_passive_tcp_activity() {
                            service.pump_tcp_background();
                        }
                        continue;
                    }
                    break;
                }
                Err(_) => break,
            };

            let correlation = msg.correlation();
            let request = match Request::decode(msg.payload()) {
                Ok(req) => req,
                Err(_) => {
                    if send_reply(&client, correlation, Reply::error(STATUS_INVALID)).is_err() {
                        break;
                    }
                    continue;
                }
            };

            match request {
                Request::AttachVmo { handle, bytes } => {
                    let reply = attach_vmo(&mut vmo_state, handle, bytes);
                    if send_reply(&client, correlation, reply).is_err() {
                        break;
                    }
                }
                Request::Exit => {
                    if let Some(attached) = vmo_state.take() {
                        attached.detach();
                    }
                    service.shutdown();
                    let _ = send_reply(&client, correlation, Reply::ok());
                    let _ = client.close();
                    return 0;
                }
                other => {
                    let vmo_slice = vmo_state.as_mut().and_then(AttachedVmo::slice_mut);
                    let reply = service.dispatch(other, vmo_slice);
                    if send_reply(&client, correlation, reply).is_err() {
                        break;
                    }
                }
            }
        }

        if let Some(attached) = vmo_state.take() {
            attached.detach();
        }
        service.shutdown();
        let _ = client.close();
        0
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::run;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{STATUS_OK, encode_https_payload, unpack_ipv4, unpack_mac};
    use alloc::collections::VecDeque;
    use rustic_net::{
        ARP_OP_REQUEST, ETH_TYPE_ARP, ETH_TYPE_IPV4, HttpMethod, IP_PROTO_UDP, encode_arp_reply,
        encode_ethernet, encode_ipv4, encode_udp, parse_arp, parse_ethernet, parse_ipv4, parse_udp,
    };

    const GUEST_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    const GATEWAY_MAC: [u8; 6] = [0x52, 0x55, 0x0a, 0x00, 0x02, 0x02];

    struct MockClock {
        ticks: u64,
    }

    impl ClockSource for MockClock {
        fn now_ticks(&mut self) -> u64 {
            self.ticks += 1;
            self.ticks
        }
    }

    struct MockRng {
        state: u8,
        shutdown_called: bool,
    }

    impl MockRng {
        fn new() -> Self {
            Self {
                state: 0x29,
                shutdown_called: false,
            }
        }
    }

    impl RngTransport for MockRng {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), u64> {
            for b in out.iter_mut() {
                self.state = self.state.wrapping_mul(13).wrapping_add(7);
                *b = self.state;
            }
            Ok(())
        }

        fn shutdown(&mut self) {
            self.shutdown_called = true;
        }
    }

    struct MockDnsNic {
        rx_queue: VecDeque<Vec<u8>>,
        records: BTreeMap<String, [u8; 4]>,
        shutdown_called: bool,
    }

    impl MockDnsNic {
        fn new() -> Self {
            let mut records = BTreeMap::new();
            records.insert(String::from("fixture.rustic.test"), [10, 0, 2, 2]);
            Self {
                rx_queue: VecDeque::new(),
                records,
                shutdown_called: false,
            }
        }

        fn build_dns_response(&self, query: &[u8]) -> Vec<u8> {
            let tx_id = u16::from_be_bytes([query[0], query[1]]);
            let qname = decode_qname(query, 12);
            let mut resp = Vec::new();
            resp.extend_from_slice(&tx_id.to_be_bytes());
            if let Some(&ip) = self.records.get(&qname) {
                resp.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1, NOERROR
                resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
                resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(&query[12..]);
                resp.extend_from_slice(&[0xc0, 0x0c]); // Pointer to question name
                resp.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
                resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
                resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
                resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
                resp.extend_from_slice(&ip);
            } else {
                resp.extend_from_slice(&0x8183u16.to_be_bytes()); // RCODE=3 (NXDOMAIN)
                resp.extend_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(&query[12..]);
            }
            resp
        }
    }

    fn decode_qname(packet: &[u8], mut offset: usize) -> String {
        let mut labels = Vec::new();
        while offset < packet.len() {
            let len = usize::from(packet[offset]);
            offset += 1;
            if len == 0 {
                break;
            }
            if offset + len <= packet.len()
                && let Ok(s) = core::str::from_utf8(&packet[offset..offset + len])
            {
                labels.push(s.to_ascii_lowercase());
            }
            offset += len;
        }
        labels.join(".")
    }

    impl NicTransport for MockDnsNic {
        fn mac(&self) -> [u8; 6] {
            GUEST_MAC
        }

        fn send_frame(&mut self, frame: &[u8]) -> Result<(), u64> {
            let Ok((eth, payload)) = parse_ethernet(frame) else {
                return Ok(());
            };
            match eth.ethertype {
                ETH_TYPE_ARP => {
                    if let Ok(arp) = parse_arp(payload)
                        && arp.operation == ARP_OP_REQUEST
                        && arp.target_ip == GUEST_GATEWAY
                    {
                        let rep = encode_arp_reply(GATEWAY_MAC, GUEST_GATEWAY, GUEST_MAC, GUEST_IP);
                        self.rx_queue.push_back(encode_ethernet(
                            GUEST_MAC,
                            GATEWAY_MAC,
                            ETH_TYPE_ARP,
                            &rep,
                        ));
                    }
                }
                ETH_TYPE_IPV4 => {
                    if let Ok((ip, ip_body)) = parse_ipv4(payload)
                        && ip.protocol == IP_PROTO_UDP
                        && let Ok((udp, udp_body)) = parse_udp(ip.src_ip, ip.dst_ip, ip_body)
                    {
                        let dns_resp = self.build_dns_response(udp_body);
                        let udp_out =
                            encode_udp(ip.dst_ip, ip.src_ip, udp.dst_port, udp.src_port, &dns_resp)
                                .unwrap();
                        let ip_out =
                            encode_ipv4(ip.dst_ip, ip.src_ip, IP_PROTO_UDP, 1, 64, &udp_out)
                                .unwrap();
                        self.rx_queue.push_back(encode_ethernet(
                            GUEST_MAC,
                            GATEWAY_MAC,
                            ETH_TYPE_IPV4,
                            &ip_out,
                        ));
                    }
                }
                _ => {}
            }
            Ok(())
        }

        fn recv_frame(&mut self, out: &mut [u8], _timeout_ticks: u64) -> Result<usize, u64> {
            let Some(frame) = self.rx_queue.pop_front() else {
                return Ok(0);
            };
            out[..frame.len()].copy_from_slice(&frame);
            Ok(frame.len())
        }

        fn shutdown(&mut self) {
            self.shutdown_called = true;
        }
    }

    #[test]
    fn enforces_default_deny_egress_and_resolves_dns_over_arp_udp() {
        let mut svc = NetService::new(MockDnsNic::new(), MockRng::new(), MockClock { ticks: 0 });
        let mut vmo = vec![0u8; 65_536];

        // OP_INFO reports MAC, guest IP, 0 rules, 0 anchors.
        let info = svc.dispatch(Request::Info, None);
        assert_eq!(info.status, STATUS_OK);
        assert_eq!(unpack_mac(info.w1), GUEST_MAC);
        assert_eq!(unpack_ipv4(info.w2), Some(GUEST_IP));
        assert_eq!(info.w3, 0);
        assert_eq!(info.w4, 0);

        // Default-deny blocks DNS and HTTPS before any allow rule is installed.
        let host = b"fixture.rustic.test";
        vmo[..host.len()].copy_from_slice(host);
        let denied_dns = svc.dispatch(
            Request::DnsResolve {
                host_offset: 0,
                host_len: host.len() as u64,
                dns_ip: [10, 0, 2, 2],
                dns_port: 5353,
            },
            Some(&mut vmo),
        );
        assert_eq!(denied_dns, Reply::error(STATUS_EGRESS_DENIED));

        let req_bytes = encode_https_payload("fixture.rustic.test", "/hello", b"").unwrap();
        vmo[..req_bytes.len()].copy_from_slice(&req_bytes);
        let denied_https = svc.dispatch(
            Request::HttpsRequest {
                req_offset: 0,
                req_len: req_bytes.len() as u64,
                out_offset: 32_768,
                out_cap: 32_768,
                ip: Some([10, 0, 2, 2]),
                port: 8443,
                method: HttpMethod::Get,
                has_headers: false,
                now_unix_secs: 1_780_272_000,
            },
            Some(&mut vmo),
        );
        assert_eq!(denied_https, Reply::error(STATUS_EGRESS_DENIED));

        // Invalid CA DER rejected by OP_SET_TRUST.
        vmo[..8].copy_from_slice(b"not-der!");
        assert_eq!(
            svc.dispatch(
                Request::SetTrust {
                    ca_offset: 0,
                    ca_len: 8,
                    now_unix_secs: 1_780_272_000,
                },
                Some(&mut vmo),
            ),
            Reply::error(STATUS_INVALID)
        );

        // Allow UDP to 10.0.2.2:5353 (IPv4 literal host -> EgressRule::ip).
        let dns_host = b"10.0.2.2";
        vmo[..dns_host.len()].copy_from_slice(dns_host);
        let allow_reply = svc.dispatch(
            Request::AllowEgress {
                host_offset: 0,
                host_len: dns_host.len() as u64,
                protocol: Protocol::Udp,
                port: 5353,
                ip: None,
            },
            Some(&mut vmo),
        );
        assert_eq!(allow_reply, Reply::egress_allowed(1));

        // Real ARP + UDP DNS A-record resolution succeeds.
        vmo[..host.len()].copy_from_slice(host);
        let dns_ok = svc.dispatch(
            Request::DnsResolve {
                host_offset: 0,
                host_len: host.len() as u64,
                dns_ip: [10, 0, 2, 2],
                dns_port: 5353,
            },
            Some(&mut vmo),
        );
        assert_eq!(dns_ok, Reply::dns_resolved([10, 0, 2, 2]));

        // NXDOMAIN returns STATUS_DNS_NXDOMAIN cleanly.
        let nx = b"nxdomain.rustic.test";
        vmo[..nx.len()].copy_from_slice(nx);
        let dns_nx = svc.dispatch(
            Request::DnsResolve {
                host_offset: 0,
                host_len: nx.len() as u64,
                dns_ip: [10, 0, 2, 2],
                dns_port: 5353,
            },
            Some(&mut vmo),
        );
        assert_eq!(dns_nx, Reply::error(STATUS_DNS_NXDOMAIN));

        // OP_CLEAR_EGRESS restores total denial immediately.
        assert_eq!(
            svc.dispatch(Request::ClearEgress, Some(&mut vmo)),
            Reply::ok()
        );
        vmo[..host.len()].copy_from_slice(host);
        let denied_again = svc.dispatch(
            Request::DnsResolve {
                host_offset: 0,
                host_len: host.len() as u64,
                dns_ip: [10, 0, 2, 2],
                dns_port: 5353,
            },
            Some(&mut vmo),
        );
        assert_eq!(denied_again, Reply::error(STATUS_EGRESS_DENIED));

        svc.shutdown();
        assert!(svc.nic.shutdown_called);
        assert!(svc.rng.shutdown_called);
    }

    #[test]
    fn dhcp_client_acquires_lease_and_falls_back_cleanly_when_absent() {
        struct MockDhcpNic {
            rx_queue: VecDeque<Vec<u8>>,
            respond: bool,
        }

        impl NicTransport for MockDhcpNic {
            fn mac(&self) -> [u8; 6] {
                GUEST_MAC
            }

            fn send_frame(&mut self, frame: &[u8]) -> Result<(), u64> {
                if !self.respond {
                    return Ok(());
                }
                let Ok((eth, payload)) = parse_ethernet(frame) else {
                    return Ok(());
                };
                if eth.ethertype != ETH_TYPE_IPV4 {
                    return Ok(());
                }
                let Ok((ip, ip_payload)) = parse_ipv4(payload) else {
                    return Ok(());
                };
                if ip.protocol != IP_PROTO_UDP {
                    return Ok(());
                }
                let Ok((udp, body)) = parse_udp(ip.src_ip, ip.dst_ip, ip_payload) else {
                    return Ok(());
                };
                if udp.dst_port != DHCP_SERVER_PORT || body.len() < 244 {
                    return Ok(());
                }
                let xid = [body[4], body[5], body[6], body[7]];
                // Option 53 is at offset 240: [53, 1, msg_type]
                let req_type = body[242];
                let reply_type = if req_type == 1 {
                    DHCP_OFFER
                } else if req_type == 3 {
                    DHCP_ACK
                } else {
                    return Ok(());
                };

                let mut dhcp = vec![0u8; 240];
                dhcp[0] = 2; // BOOTREPLY
                dhcp[1] = 1;
                dhcp[2] = 6;
                dhcp[4..8].copy_from_slice(&xid);
                dhcp[16..20].copy_from_slice(&[192, 168, 77, 42]);
                dhcp[28..34].copy_from_slice(&GUEST_MAC);
                dhcp[236..240].copy_from_slice(&[99, 130, 83, 99]);
                dhcp.extend_from_slice(&[53, 1, reply_type]);
                dhcp.extend_from_slice(&[1, 4, 255, 255, 255, 0]);
                dhcp.extend_from_slice(&[3, 4, 192, 168, 77, 1]);
                dhcp.extend_from_slice(&[6, 4, 192, 168, 77, 53]);
                dhcp.extend_from_slice(&[54, 4, 192, 168, 77, 1]);
                dhcp.push(255);

                let udp_out = encode_udp(
                    [192, 168, 77, 1],
                    [255, 255, 255, 255],
                    DHCP_SERVER_PORT,
                    DHCP_CLIENT_PORT,
                    &dhcp,
                )
                .unwrap();
                let ip_out = encode_ipv4(
                    [192, 168, 77, 1],
                    [255, 255, 255, 255],
                    IP_PROTO_UDP,
                    1,
                    64,
                    &udp_out,
                )
                .unwrap();
                let eth_out = encode_ethernet(GUEST_MAC, GATEWAY_MAC, ETH_TYPE_IPV4, &ip_out);
                self.rx_queue.push_back(eth_out);
                Ok(())
            }

            fn recv_frame(&mut self, out: &mut [u8], _timeout_ticks: u64) -> Result<usize, u64> {
                if let Some(frame) = self.rx_queue.pop_front() {
                    let n = frame.len().min(out.len());
                    out[..n].copy_from_slice(&frame[..n]);
                    Ok(n)
                } else {
                    Ok(0)
                }
            }

            fn shutdown(&mut self) {}
        }

        // 1. Live DHCP server responds -> NetService reconfigures stack & reports dhcp_acquired=true.
        let mut svc = NetService::new(
            MockDhcpNic {
                rx_queue: VecDeque::new(),
                respond: true,
            },
            MockRng::new(),
            MockClock { ticks: 0 },
        );
        let lease = svc
            .acquire_dhcp_lease()
            .expect("DHCP handshake must succeed");
        assert_eq!(lease.ip, [192, 168, 77, 42]);
        assert_eq!(lease.gateway, [192, 168, 77, 1]);
        assert_eq!(lease.dns_server, Some([192, 168, 77, 53]));
        assert!(svc.dhcp_acquired());
        assert_eq!(svc.net_config().ip, [192, 168, 77, 42]);
        let info = svc.dispatch(Request::Info, None);
        assert_eq!(info.status, STATUS_OK);
        assert_eq!(unpack_ipv4(info.w2), Some([192, 168, 77, 42]));
        assert_eq!(info.w6 & 1, 1);
        assert_eq!(((info.w6 >> 32) as u32).to_le_bytes(), [255, 255, 255, 0]);

        // 2. Absent DHCP server -> restores static 10.0.2.15/24 fallback cleanly.
        let mut no_dhcp = NetService::new(
            MockDhcpNic {
                rx_queue: VecDeque::new(),
                respond: false,
            },
            MockRng::new(),
            MockClock { ticks: 0 },
        );
        assert!(no_dhcp.acquire_dhcp_lease().is_none());
        assert!(!no_dhcp.dhcp_acquired());
        assert_eq!(no_dhcp.net_config().ip, GUEST_IP);
        assert_eq!(no_dhcp.net_config().gateway, GUEST_GATEWAY);
    }

    #[test]
    fn ephemeral_ports_are_collision_free_across_consecutive_connections() {
        use alloc::collections::BTreeSet;
        let mut svc = NetService::new(MockDnsNic::new(), MockRng::new(), MockClock { ticks: 0 });
        let mut seen = BTreeSet::new();
        for i in 0u16..1024 {
            // Even adversarial colliding salts must never repeat a port within the 16k window.
            let port = svc.next_ephemeral_port(i.wrapping_neg());
            assert!(port >= 49_152);
            assert!(
                seen.insert(port),
                "ephemeral port {port} collided at iteration {i}"
            );
        }
    }

    #[test]
    fn dns_ttl_cache_hits_expires_and_lists_egress_rules() {
        let mut svc = NetService::new(MockDnsNic::new(), MockRng::new(), MockClock { ticks: 0 });
        let mut vmo = vec![0u8; 4096];

        // Allow DNS server 10.0.2.2:5353 and HTTPS api.rustic.test:443.
        let dns_ip_str = b"10.0.2.2";
        vmo[..dns_ip_str.len()].copy_from_slice(dns_ip_str);
        assert_eq!(
            svc.dispatch(
                Request::AllowEgress {
                    host_offset: 0,
                    host_len: dns_ip_str.len() as u64,
                    protocol: Protocol::Udp,
                    port: 5353,
                    ip: None,
                },
                Some(&mut vmo),
            )
            .status,
            STATUS_OK
        );
        let api_host = b"fixture.rustic.test";
        vmo[..api_host.len()].copy_from_slice(api_host);
        assert_eq!(
            svc.dispatch(
                Request::AllowEgress {
                    host_offset: 0,
                    host_len: api_host.len() as u64,
                    protocol: Protocol::Https,
                    port: 443,
                    ip: None,
                },
                Some(&mut vmo),
            )
            .status,
            STATUS_OK
        );

        // First DNS query sends UDP packet and caches IP with TTL (60s -> 6000 ticks).
        let r1 = svc.dispatch(
            Request::DnsResolve {
                host_offset: 0,
                host_len: api_host.len() as u64,
                dns_ip: [10, 0, 2, 2],
                dns_port: 5353,
            },
            Some(&mut vmo),
        );
        assert_eq!(r1, Reply::dns_resolved([10, 0, 2, 2]));
        assert_eq!(svc.dns_cache_hits, 0);

        // Second DNS query within TTL hits cache without hitting the network!
        let r2 = svc.dispatch(
            Request::DnsResolve {
                host_offset: 0,
                host_len: api_host.len() as u64,
                dns_ip: [10, 0, 2, 2],
                dns_port: 5353,
            },
            Some(&mut vmo),
        );
        assert_eq!(r2, Reply::dns_resolved([10, 0, 2, 2]));
        assert_eq!(svc.dns_cache_hits, 1);

        // ListEgress returns formatted rules + cache entry count & hit count.
        let list = svc.dispatch(
            Request::ListEgress {
                out_offset: 256,
                out_cap: 1024,
            },
            Some(&mut vmo),
        );
        assert_eq!(list.status, STATUS_OK);
        assert_eq!(list.w2, 1); // 1 cached entry
        assert_eq!(list.w3, 1); // 1 cache hit
        let rules_text = core::str::from_utf8(&vmo[256..256 + list.w1 as usize]).unwrap();
        assert!(rules_text.contains("udp:5353 10.0.2.2"));
        assert!(rules_text.contains("https:443 fixture.rustic.test"));

        // Advance clock past TTL (60s = 6000 ticks) -> cache entry expires & prunes!
        svc.clock.ticks += 10_000;
        let list_expired = svc.dispatch(
            Request::ListEgress {
                out_offset: 256,
                out_cap: 1024,
            },
            Some(&mut vmo),
        );
        assert_eq!(list_expired.w2, 0);
    }

    #[test]
    fn set_static_reconfigures_ipv4_netmask_gateway_custom_dns_and_clears_cache() {
        let mut svc = NetService::new(MockDnsNic::new(), MockRng::new(), MockClock { ticks: 0 });
        let rep = svc.dispatch(
            Request::SetStatic {
                ip: [192, 168, 50, 10],
                netmask: [255, 255, 255, 0],
                gateway: [192, 168, 50, 1],
                dns: [1, 1, 1, 1],
            },
            None,
        );
        assert_eq!(rep.status, STATUS_OK);
        assert_eq!(svc.net_config().ip, [192, 168, 50, 10]);
        assert_eq!(svc.net_config().netmask, [255, 255, 255, 0]);
        assert_eq!(svc.net_config().gateway, [192, 168, 50, 1]);
        assert_eq!(svc.dns_server, [1, 1, 1, 1]);
        assert!(!svc.dhcp_acquired());
        assert_eq!(rep.w6 & 1, 0);
        assert_eq!(((rep.w6 >> 32) as u32).to_le_bytes(), [255, 255, 255, 0]);

        // Zero IP or netmask is rejected cleanly without mutating state.
        let bad = svc.dispatch(
            Request::SetStatic {
                ip: [0, 0, 0, 0],
                netmask: [255, 255, 255, 0],
                gateway: [192, 168, 50, 1],
                dns: [1, 1, 1, 1],
            },
            None,
        );
        assert_eq!(bad.status, STATUS_INVALID);
        assert_eq!(svc.net_config().ip, [192, 168, 50, 10]);
    }

    #[test]
    fn m36_dns_aaaa_and_ws_exchange_enforce_default_deny_egress_and_wire_codec() {
        let mut svc = NetService::new(MockDnsNic::new(), MockRng::new(), MockClock { ticks: 0 });
        let mut vmo = [0u8; 1024];
        let host = b"ws.rustic.test";
        vmo[..host.len()].copy_from_slice(host);

        // DNS AAAA denied by default egress policy.
        let aaaa_denied = svc.dispatch(
            Request::DnsAaaa {
                host_offset: 0,
                host_len: host.len() as u64,
                dns_ip: [10, 0, 2, 2],
                dns_port: 5353,
            },
            Some(&mut vmo),
        );
        assert_eq!(aaaa_denied.status, STATUS_EGRESS_DENIED);

        // WSS exchange denied by default egress policy.
        let ws_req = encode_https_payload("ws.rustic.test", "/echo", b"hello-ws").unwrap();
        vmo[..ws_req.len()].copy_from_slice(&ws_req);
        let ws_denied = svc.dispatch(
            Request::WsExchange {
                req_offset: 0,
                req_len: ws_req.len() as u64,
                out_offset: 256,
                out_cap: 512,
                ip: Some([10, 0, 2, 2]),
                port: 8443,
                now_unix_secs: 1_780_000_000,
            },
            Some(&mut vmo),
        );
        assert_eq!(ws_denied.status, STATUS_EGRESS_DENIED);

        // Wire roundtrip for both new opcodes + IPv6 packing.
        let ip6 = [
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x50, 0x54, 0x00, 0xff, 0xfe, 0x12, 0x34, 0x56,
        ];
        let rep6 = Reply::dns_aaaa_resolved(ip6);
        assert_eq!(crate::wire::unpack_ipv6(rep6.w1, rep6.w2), ip6);
        let req_ws = Request::WsExchange {
            req_offset: 0,
            req_len: 32,
            out_offset: 256,
            out_cap: 512,
            ip: Some([10, 0, 2, 2]),
            port: 8443,
            now_unix_secs: 1_780_000_000,
        };
        assert_eq!(Request::decode(&req_ws.encode()), Ok(req_ws));
        let req_aaaa = Request::DnsAaaa {
            host_offset: 0,
            host_len: 14,
            dns_ip: [10, 0, 2, 2],
            dns_port: 5353,
        };
        assert_eq!(Request::decode(&req_aaaa.encode()), Ok(req_aaaa));
    }
}
