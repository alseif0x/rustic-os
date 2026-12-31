// SPDX-License-Identifier: Apache-2.0
//! Abstract `net-srv` backend trait and Ring-3 IPC + shared-VMO client for `rbus-broker`.

use alloc::string::String;
use alloc::vec::Vec;

use rustic_net::{HttpMethod, Protocol};
use rustic_rbus::RBusError;

pub use crate::net_client_async::{
    DhcpPollResult, DhcpStartResult, DhcpState, MAX_CA_DER_BYTES, NET_OP_DHCP_POLL,
    NET_OP_DHCP_START,
};

/// Error returned by a [`NetBackend`] call, carrying both an [`RBusError`] status
/// and a stable machine-readable snake_case reason string.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetCallError {
    pub rbus_error: RBusError,
    pub detail: &'static str,
}

impl NetCallError {
    pub const fn new(rbus_error: RBusError, detail: &'static str) -> Self {
        Self { rbus_error, detail }
    }
}

/// Completed HTTPS response returned by [`NetBackend::https_request`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpsResult {
    pub status: u16,
    pub body: Vec<u8>,
    pub is_h2: bool,
    pub reused: bool,
}

/// Metadata returned when starting an incremental HTTPS SSE/NDJSON stream (M62 / F5b).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HttpsStreamStartResult {
    pub status: u16,
    pub stream_id: u64,
    pub is_h2: bool,
    pub headers_ready: bool,
}

/// One incremental chunk returned by polling an active HTTPS stream (M62 / F5b).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpsStreamChunkResult {
    pub status: u16,
    pub headers_ready: bool,
    pub is_h2: bool,
    pub data: Vec<u8>,
    pub done: bool,
}

/// Live M58 HTTP/2, connection pool, DNS cache, and DoH counters from `net-srv` (`OP_NET_STATS`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetStatsInfo {
    pub h2_requests: u64,
    pub h1_requests: u64,
    pub pool_hits: u64,
    pub pool_misses: u64,
    pub pool_active: u64,
    pub doh_enabled: bool,
    pub doh_queries: u64,
    pub dns_cache_entries: u64,
    pub dns_cache_hits: u64,
}

/// Completed RFC 6455 WebSocket (`wss://`) exchange response returned by [`NetBackend::ws_exchange`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WsResult {
    pub opcode: u8,
    pub payload: Vec<u8>,
}

/// Validated RFC 4330 SNTPv4 wall-clock sample returned by [`NetBackend::ntp_query`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NtpTime {
    pub unix_secs: u64,
    pub unix_nanos: u32,
    pub stratum: u8,
}

/// Live network interface status reported by `net-srv` (`OP_INFO`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetInfo {
    pub mac: [u8; 6],
    pub ip: [u8; 4],
    pub netmask: [u8; 4],
    pub gateway: [u8; 4],
    pub dns_server: [u8; 4],
    pub rules: u64,
    pub anchors: u64,
    pub dhcp_acquired: bool,
}

/// Live IPv6 SLAAC status reported by `net-srv` (`OP_IPV6_INFO`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ipv6Info {
    pub global: Option<[u8; 16]>,
    pub gateway: Option<[u8; 16]>,
}

/// Live network egress rules and TTL DNS cache counters reported by `net-srv` (`OP_LIST_EGRESS`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EgressListResult {
    pub rules: Vec<String>,
    pub dns_cache_entries: u64,
    pub dns_cache_hits: u64,
}

/// Abstract network service backend consumed by [`crate::engine::BrokerEngine`].
///
/// Backed by `NetSrvClient` over Ring-3 IPC to `apps/net-srv` on guest targets,
/// and by deterministic mocks in host unit tests.
pub trait NetBackend {
    fn info(&mut self) -> Result<NetInfo, NetCallError> {
        Ok(NetInfo {
            mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
            ip: [10, 0, 2, 15],
            netmask: [255, 255, 255, 0],
            gateway: [10, 0, 2, 2],
            dns_server: [10, 0, 2, 3],
            rules: 0,
            anchors: 0,
            dhcp_acquired: false,
        })
    }
    fn set_static(
        &mut self,
        ip: [u8; 4],
        netmask: [u8; 4],
        gateway: [u8; 4],
        dns_server: [u8; 4],
    ) -> Result<NetInfo, NetCallError> {
        let cur = self.info()?;
        Ok(NetInfo {
            mac: cur.mac,
            ip,
            netmask,
            gateway,
            dns_server,
            rules: cur.rules,
            anchors: cur.anchors,
            dhcp_acquired: false,
        })
    }
    fn dhcp_renew(&mut self) -> Result<NetInfo, NetCallError> {
        self.info()
    }
    fn dhcp_start(&mut self, _flags: u64) -> Result<DhcpStartResult, NetCallError> {
        let info = self.dhcp_renew()?;
        Ok(DhcpStartResult {
            job_id: 1,
            state: if info.dhcp_acquired {
                DhcpState::Bound
            } else {
                DhcpState::Failed
            },
        })
    }
    fn dhcp_poll(&mut self) -> Result<DhcpPollResult, NetCallError> {
        let info = self.info()?;
        Ok(DhcpPollResult {
            job_id: 1,
            state: if info.dhcp_acquired {
                DhcpState::Bound
            } else {
                DhcpState::Failed
            },
            attempt: 1,
            dhcp_acquired: info.dhcp_acquired,
            elapsed_ms: 0,
            ip: info.ip,
            netmask: info.netmask,
            gateway: info.gateway,
            dns_server: info.dns_server,
            err_status: if info.dhcp_acquired {
                NET_STATUS_OK
            } else {
                NET_STATUS_TIMEOUT
            },
        })
    }
    fn set_trust(&mut self, ca_der: &[u8], now_unix_secs: u64) -> Result<(u64, u64), NetCallError>;
    fn allow_egress(
        &mut self,
        host: Option<&str>,
        protocol: Protocol,
        port: u16,
        ip: Option<[u8; 4]>,
    ) -> Result<u64, NetCallError>;
    fn clear_egress(&mut self) -> Result<(), NetCallError>;
    fn list_egress(&mut self) -> Result<EgressListResult, NetCallError> {
        Ok(EgressListResult::default())
    }
    fn dns_resolve(
        &mut self,
        host: &str,
        dns_ip: [u8; 4],
        dns_port: u16,
    ) -> Result<[u8; 4], NetCallError>;
    fn https_request(
        &mut self,
        method: HttpMethod,
        host: &str,
        ip: Option<[u8; 4]>,
        port: u16,
        path: &str,
        body: &[u8],
    ) -> Result<HttpsResult, NetCallError>;
    #[allow(clippy::too_many_arguments)]
    fn https_request_with_headers(
        &mut self,
        method: HttpMethod,
        host: &str,
        ip: Option<[u8; 4]>,
        port: u16,
        path: &str,
        headers: &str,
        body: &[u8],
    ) -> Result<HttpsResult, NetCallError> {
        let _ = headers;
        self.https_request(method, host, ip, port, path, body)
    }
    fn ntp_query(
        &mut self,
        _server_ip: [u8; 4],
        _server_port: u16,
    ) -> Result<NtpTime, NetCallError> {
        Err(NetCallError::new(RBusError::Unsupported, "ntp_unsupported"))
    }
    fn dns_aaaa(
        &mut self,
        _host: &str,
        _dns_ip: [u8; 4],
        _dns_port: u16,
    ) -> Result<[u8; 16], NetCallError> {
        Err(NetCallError::new(
            RBusError::Unsupported,
            "dns_aaaa_unsupported",
        ))
    }
    fn ws_exchange(
        &mut self,
        _host: &str,
        _ip: Option<[u8; 4]>,
        _port: u16,
        _path: &str,
        _message: &[u8],
    ) -> Result<WsResult, NetCallError> {
        Err(NetCallError::new(RBusError::Unsupported, "ws_unsupported"))
    }
    fn ipv6_info(&mut self) -> Result<Ipv6Info, NetCallError> {
        Ok(Ipv6Info::default())
    }
    fn ping6(&mut self, _dst_ip: [u8; 16]) -> Result<(u64, u64), NetCallError> {
        Err(NetCallError::new(
            RBusError::Unsupported,
            "ping6_unsupported",
        ))
    }
    fn ping4(&mut self, _dst_ip: [u8; 4]) -> Result<(u64, u64, u8), NetCallError> {
        Err(NetCallError::new(
            RBusError::Unsupported,
            "ping4_unsupported",
        ))
    }
    fn https_v6_request(
        &mut self,
        _method: HttpMethod,
        _host: &str,
        _ip6: [u8; 16],
        _port: u16,
        _path: &str,
        _body: &[u8],
    ) -> Result<HttpsResult, NetCallError> {
        Err(NetCallError::new(
            RBusError::Unsupported,
            "https6_unsupported",
        ))
    }
    fn set_doh(
        &mut self,
        _host: Option<&str>,
        _port: u16,
        _path: &str,
        _ip: Option<[u8; 4]>,
    ) -> Result<bool, NetCallError> {
        Ok(false)
    }
    fn stats(&mut self) -> Result<NetStatsInfo, NetCallError> {
        Ok(NetStatsInfo::default())
    }
    #[allow(clippy::too_many_arguments)]
    fn https_stream_start(
        &mut self,
        _method: HttpMethod,
        _host: &str,
        _ip: Option<[u8; 4]>,
        _port: u16,
        _path: &str,
        _headers: &str,
        _body: &[u8],
    ) -> Result<HttpsStreamStartResult, NetCallError> {
        Err(NetCallError::new(
            RBusError::Unsupported,
            "https_stream_unsupported",
        ))
    }
    fn https_stream_poll(
        &mut self,
        _stream_id: u64,
    ) -> Result<HttpsStreamChunkResult, NetCallError> {
        Err(NetCallError::new(
            RBusError::Unsupported,
            "https_stream_unsupported",
        ))
    }
    fn https_stream_poll_bounded(
        &mut self,
        stream_id: u64,
        _max_bytes: usize,
    ) -> Result<HttpsStreamChunkResult, NetCallError> {
        self.https_stream_poll(stream_id)
    }
    fn tcp_listen(&mut self, _port: u16) -> Result<(), NetCallError> {
        Err(NetCallError::new(
            RBusError::Unsupported,
            "tcp_server_unsupported",
        ))
    }
    fn tcp_unlisten(&mut self, _port: u16) -> Result<(), NetCallError> {
        Err(NetCallError::new(
            RBusError::Unsupported,
            "tcp_server_unsupported",
        ))
    }
    fn tcp_accept(&mut self, _port: u16) -> Result<Option<(u32, [u8; 4], u16)>, NetCallError> {
        Err(NetCallError::new(
            RBusError::Unsupported,
            "tcp_server_unsupported",
        ))
    }
    fn tcp_io(
        &mut self,
        _conn_id: u32,
        _tx: &[u8],
        _max_rx: usize,
        _close_write: bool,
    ) -> Result<(Vec<u8>, u8, usize), NetCallError> {
        Err(NetCallError::new(
            RBusError::Unsupported,
            "tcp_server_unsupported",
        ))
    }
    fn tcp_close(&mut self, _conn_id: u32) -> Result<(), NetCallError> {
        Err(NetCallError::new(
            RBusError::Unsupported,
            "tcp_server_unsupported",
        ))
    }
}

/// `net-srv` 64-byte IPC wire opcodes (must stay in lockstep with `apps/net-srv/src/wire.rs`).
pub const NET_OP_ATTACH_VMO: u64 = 1;
pub const NET_OP_SET_TRUST: u64 = 2;
pub const NET_OP_ALLOW_EGRESS: u64 = 3;
pub const NET_OP_CLEAR_EGRESS: u64 = 4;
pub const NET_OP_DNS_RESOLVE: u64 = 5;
pub const NET_OP_HTTPS_REQUEST: u64 = 6;
pub const NET_OP_INFO: u64 = 7;
pub const NET_OP_EXIT: u64 = 8;
pub const NET_OP_NTP_QUERY: u64 = 9;
pub const NET_OP_LIST_EGRESS: u64 = 10;
pub const NET_OP_SET_STATIC: u64 = 11;
pub const NET_OP_DHCP_RENEW: u64 = 12;
pub const NET_OP_WS_EXCHANGE: u64 = 13;
pub const NET_OP_DNS_AAAA: u64 = 14;
pub const NET_OP_IPV6_INFO: u64 = 15;
pub const NET_OP_PING6: u64 = 16;
pub const NET_OP_HTTPS_V6: u64 = 17;
pub const NET_OP_SET_DOH: u64 = 18;
pub const NET_OP_NET_STATS: u64 = 19;
pub const NET_OP_HTTPS_STREAM_START: u64 = 20;
pub const NET_OP_HTTPS_STREAM_POLL: u64 = 21;
pub const NET_OP_TCP_LISTEN: u64 = 22;
pub const NET_OP_TCP_UNLISTEN: u64 = 23;
pub const NET_OP_TCP_ACCEPT: u64 = 24;
pub const NET_OP_TCP_IO: u64 = 25;
pub const NET_OP_TCP_CLOSE: u64 = 26;
pub const NET_OP_PING4: u64 = 27;

/// `net-srv` wire status codes.
pub const NET_STATUS_OK: u64 = 0;
pub const NET_STATUS_INVALID: u64 = 1;
pub const NET_STATUS_NO_VMO: u64 = 2;
pub const NET_STATUS_BOUNDS: u64 = 3;
pub const NET_STATUS_EGRESS_DENIED: u64 = 4;
pub const NET_STATUS_DNS_NXDOMAIN: u64 = 5;
pub const NET_STATUS_DNS_SERVFAIL: u64 = 6;
pub const NET_STATUS_CERT_EXPIRED: u64 = 7;
pub const NET_STATUS_HOSTNAME_MISMATCH: u64 = 8;
pub const NET_STATUS_UNTRUSTED_CA: u64 = 9;
pub const NET_STATUS_REDIRECT_BLOCKED: u64 = 10;
pub const NET_STATUS_TLS_ERROR: u64 = 11;
pub const NET_STATUS_HTTP_ERROR: u64 = 12;
pub const NET_STATUS_TIMEOUT: u64 = 13;
pub const NET_STATUS_IO: u64 = 14;
pub const NET_STATUS_CERT_NOT_YET_VALID: u64 = 15;
pub const NET_STATUS_WS_ERROR: u64 = 16;

const PROTO_UDP: u64 = 1;
const PROTO_TCP: u64 = 2;
const PROTO_HTTPS: u64 = 3;

const METHOD_GET: u8 = 1;
const METHOD_POST: u8 = 2;
const HTTPS_FLAG_HAS_IP: u8 = 1;
const HTTPS_FLAG_HAS_HEADERS: u8 = 2;

/// Maps a `net-srv` wire error status code into an [`RBusError`] + stable detail string.
pub const fn map_net_status(status: u64) -> NetCallError {
    match status {
        NET_STATUS_INVALID => NetCallError::new(RBusError::Invalid, "invalid"),
        NET_STATUS_NO_VMO => NetCallError::new(RBusError::Io, "no_vmo"),
        NET_STATUS_BOUNDS => NetCallError::new(RBusError::TooLarge, "bounds"),
        NET_STATUS_EGRESS_DENIED => NetCallError::new(RBusError::Denied, "egress_denied"),
        NET_STATUS_DNS_NXDOMAIN => NetCallError::new(RBusError::NotFound, "dns_nxdomain"),
        NET_STATUS_DNS_SERVFAIL => NetCallError::new(RBusError::Io, "dns_servfail"),
        NET_STATUS_CERT_EXPIRED => NetCallError::new(RBusError::Denied, "cert_expired"),
        NET_STATUS_HOSTNAME_MISMATCH => NetCallError::new(RBusError::Denied, "hostname_mismatch"),
        NET_STATUS_UNTRUSTED_CA => NetCallError::new(RBusError::Denied, "untrusted_ca"),
        NET_STATUS_REDIRECT_BLOCKED => NetCallError::new(RBusError::Denied, "redirect_blocked"),
        NET_STATUS_TLS_ERROR => NetCallError::new(RBusError::Io, "tls_error"),
        NET_STATUS_HTTP_ERROR => NetCallError::new(RBusError::Io, "http_error"),
        NET_STATUS_TIMEOUT => NetCallError::new(RBusError::Io, "timeout"),
        NET_STATUS_IO => NetCallError::new(RBusError::Io, "io"),
        NET_STATUS_CERT_NOT_YET_VALID => NetCallError::new(RBusError::Denied, "cert_not_yet_valid"),
        NET_STATUS_WS_ERROR => NetCallError::new(RBusError::Io, "ws_error"),
        _ => NetCallError::new(RBusError::Io, "net_error"),
    }
}

/// Packs an IPv4 address into the canonical little-endian `u64` wire representation.
pub const fn pack_ipv4(ip: [u8; 4]) -> u64 {
    u32::from_le_bytes(ip) as u64
}

/// Unpacks an IPv4 address from the canonical wire `u64` representation.
pub const fn unpack_ipv4(packed: u64) -> Option<[u8; 4]> {
    if packed > u32::MAX as u64 {
        return None;
    }
    Some((packed as u32).to_le_bytes())
}

/// Maximum HTTP request body byte length accepted by `net-srv` (128 KiB).
pub const MAX_NET_REQ_BODY_BYTES: usize = 131_072;

/// Encodes `(host, path, body)` into `net-srv`'s length-prefixed HTTPS request payload.
pub fn encode_https_payload(host: &str, path: &str, body: &[u8]) -> Result<Vec<u8>, NetCallError> {
    if host.is_empty()
        || host.len() > 255
        || path.is_empty()
        || path.len() > 2048
        || body.len() > MAX_NET_REQ_BODY_BYTES
    {
        return Err(NetCallError::new(RBusError::Invalid, "invalid_request"));
    }
    let mut out = Vec::with_capacity(2 + host.len() + 2 + path.len() + 4 + body.len());
    out.extend_from_slice(&(host.len() as u16).to_le_bytes());
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(&(path.len() as u16).to_le_bytes());
    out.extend_from_slice(path.as_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

/// Encodes `(host, path, headers_raw, body)` into `net-srv`'s `OP_HTTPS_STREAM_START` payload.
pub fn encode_https_stream_payload(
    host: &str,
    path: &str,
    headers_raw: &str,
    body: &[u8],
) -> Result<Vec<u8>, NetCallError> {
    if host.is_empty()
        || host.len() > 255
        || path.is_empty()
        || path.len() > 2048
        || headers_raw.len() > 4096
        || body.len() > MAX_NET_REQ_BODY_BYTES
    {
        return Err(NetCallError::new(RBusError::Invalid, "invalid_request"));
    }
    let mut out = Vec::with_capacity(
        2 + host.len() + 2 + path.len() + 2 + headers_raw.len() + 4 + body.len(),
    );
    out.extend_from_slice(&(host.len() as u16).to_le_bytes());
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(&(path.len() as u16).to_le_bytes());
    out.extend_from_slice(path.as_bytes());
    out.extend_from_slice(&(headers_raw.len() as u16).to_le_bytes());
    out.extend_from_slice(headers_raw.as_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

/// Packs `(port, method, has_ip)` into the `OP_HTTPS_REQUEST` metadata word.
pub const fn pack_https_meta(port: u16, method: HttpMethod, has_ip: bool) -> u64 {
    pack_https_meta_flags(port, method, has_ip, false)
}

/// Packs `(port, method, has_ip, has_headers)` into the `OP_HTTPS_REQUEST` metadata word.
pub const fn pack_https_meta_flags(
    port: u16,
    method: HttpMethod,
    has_ip: bool,
    has_headers: bool,
) -> u64 {
    let m = match method {
        HttpMethod::Get => METHOD_GET,
        HttpMethod::Post => METHOD_POST,
    };
    let flags = (if has_ip { HTTPS_FLAG_HAS_IP } else { 0 })
        | (if has_headers {
            HTTPS_FLAG_HAS_HEADERS
        } else {
            0
        });
    (port as u64) | ((m as u64) << 16) | ((flags as u64) << 24)
}

/// Encodes a [`Protocol`] into its `net-srv` wire discriminant.
pub const fn proto_to_wire(proto: Protocol) -> u64 {
    match proto {
        Protocol::Udp => PROTO_UDP,
        Protocol::Tcp => PROTO_TCP,
        Protocol::Https => PROTO_HTTPS,
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use super::*;
    use rustic_sdk::{
        Error as SdkError,
        abi::{ipc as ipc_abi, runtime as rt_abi},
        ipc::{Endpoint, Message},
        runtime,
        vmo::{PAGE_SIZE, RIGHT_MAP, RIGHT_READ, RIGHT_WRITE, Vmo, VmoMapping},
    };

    const VMO_PAGES: u64 = 100;
    const VMO_BYTES: usize = (VMO_PAGES as usize) * (PAGE_SIZE as usize);
    const IN_OFF: usize = 0;
    // 144 KiB request buffer holds a full 128 KiB body plus host/path/headers framing
    // while keeping a full 256 KiB output buffer (`OUT_CAP = 262_144`).
    const IN_CAP: usize = 147_456;
    const OUT_OFF: usize = IN_CAP;
    const OUT_CAP: usize = VMO_BYTES - OUT_OFF;

    const CONNECT_TIMEOUT_TICKS: u64 = 300;
    const INFO_TIMEOUT_TICKS: u64 = 150;
    const RPC_TIMEOUT_TICKS: u64 = 1500;
    const EXIT_TIMEOUT_TICKS: u64 = 150;

    /// Ring-3 IPC + shared-VMO client to isolated `apps/net-srv`.
    ///
    /// Dropping this client sends `OP_EXIT` to `net-srv` (triggering clean teardown of
    /// `virtio-net-drv` and `virtio-rng-drv`), unmaps/closes the shared VMO, and closes
    /// the IPC endpoint.
    pub struct NetSrvClient {
        endpoint: Option<Endpoint>,
        vmo: Option<Vmo>,
        mapping: Option<VmoMapping>,
        expected_pid: u64,
        next_corr: u64,
        shut_down: bool,
    }

    impl NetSrvClient {
        pub fn connect(channel_token: u64, expected_pid: u64) -> Result<Self, NetCallError> {
            if channel_token == 0 {
                return Err(NetCallError::new(RBusError::Invalid, "invalid_endpoint"));
            }
            let endpoint = Endpoint::from_bootstrap(channel_token);
            let Ok(vmo) = Vmo::create(VMO_PAGES) else {
                let _ = endpoint.close();
                return Err(NetCallError::new(RBusError::Full, "vmo_alloc_failed"));
            };
            let Ok(mapping) = vmo.map(true) else {
                let _ = vmo.close();
                let _ = endpoint.close();
                return Err(NetCallError::new(RBusError::Io, "vmo_map_failed"));
            };
            if mapping.len() < VMO_BYTES {
                let _ = mapping.unmap();
                let _ = vmo.close();
                let _ = endpoint.close();
                return Err(NetCallError::new(RBusError::Io, "vmo_size_mismatch"));
            }
            let Ok(peer_handle) = vmo.share(&endpoint, RIGHT_READ | RIGHT_WRITE | RIGHT_MAP) else {
                let _ = mapping.unmap();
                let _ = vmo.close();
                let _ = endpoint.close();
                return Err(NetCallError::new(RBusError::Io, "vmo_share_failed"));
            };

            let mut client = Self {
                endpoint: Some(endpoint),
                vmo: Some(vmo),
                mapping: Some(mapping),
                expected_pid,
                next_corr: 1,
                shut_down: false,
            };

            let attach = client.rpc(
                [
                    NET_OP_ATTACH_VMO,
                    peer_handle,
                    VMO_BYTES as u64,
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
                CONNECT_TIMEOUT_TICKS,
            )?;
            if attach[0] != NET_STATUS_OK {
                return Err(map_net_status(attach[0]));
            }

            let info = client.rpc([NET_OP_INFO, 0, 0, 0, 0, 0, 0, 0], CONNECT_TIMEOUT_TICKS)?;
            if info[0] != NET_STATUS_OK {
                return Err(map_net_status(info[0]));
            }

            Ok(client)
        }

        fn write_in(&mut self, data: &[u8]) -> Result<(u64, u64), NetCallError> {
            if data.len() > IN_CAP {
                return Err(NetCallError::new(RBusError::TooLarge, "payload_too_large"));
            }
            let buf = self
                .mapping
                .as_mut()
                .and_then(VmoMapping::as_mut_slice)
                .ok_or(NetCallError::new(RBusError::Io, "no_vmo"))?;
            buf[IN_OFF..IN_OFF + data.len()].copy_from_slice(data);
            Ok((IN_OFF as u64, data.len() as u64))
        }

        fn read_out(&self, len: usize) -> Result<Vec<u8>, NetCallError> {
            if len > OUT_CAP {
                return Err(NetCallError::new(RBusError::TooLarge, "bounds"));
            }
            let buf = self
                .mapping
                .as_ref()
                .map(VmoMapping::as_slice)
                .ok_or(NetCallError::new(RBusError::Io, "no_vmo"))?;
            Ok(buf[OUT_OFF..OUT_OFF + len].to_vec())
        }

        fn rpc(&mut self, words: [u64; 8], timeout_ticks: u64) -> Result<[u64; 8], NetCallError> {
            let corr = self.next_corr;
            self.next_corr = corr.wrapping_add(1).max(1);
            let encoded = rt_abi::encode(words);
            let msg = Message::new(corr, &encoded)
                .map_err(|_| NetCallError::new(RBusError::Io, "ipc_encode"))?;
            let endpoint = self
                .endpoint
                .as_ref()
                .ok_or(NetCallError::new(RBusError::Io, "net_closed"))?;
            let deadline = runtime::clock().saturating_add(timeout_ticks);

            loop {
                match endpoint.send(&msg) {
                    Ok(()) => break,
                    Err(SdkError::Ipc(ipc_abi::Error::WouldBlock)) => {
                        if let Ok(stale) = endpoint.receive() {
                            if self.expected_pid != 0 && stale.sender() != self.expected_pid {
                                return Err(NetCallError::new(
                                    RBusError::Denied,
                                    "net_sender_mismatch",
                                ));
                            }
                            if crate::net_client_async::is_stale_correlation(
                                stale.correlation(),
                                corr,
                            ) {
                                continue;
                            }
                            return Err(NetCallError::new(RBusError::Io, "ipc_protocol"));
                        }
                        if runtime::clock() >= deadline {
                            return Err(NetCallError::new(RBusError::Io, "timeout"));
                        }
                        runtime::wait_set(&[endpoint.token()], 5)
                            .map_err(|_| NetCallError::new(RBusError::Io, "net_closed"))?;
                    }
                    Err(_) => return Err(NetCallError::new(RBusError::Io, "net_closed")),
                }
            }

            loop {
                match endpoint.receive() {
                    Ok(reply) => {
                        if self.expected_pid != 0 && reply.sender() != self.expected_pid {
                            return Err(NetCallError::new(
                                RBusError::Denied,
                                "net_sender_mismatch",
                            ));
                        }
                        if crate::net_client_async::is_stale_correlation(reply.correlation(), corr)
                        {
                            // Discard stale reply from an earlier timed-out RPC and keep waiting.
                            continue;
                        }
                        if reply.correlation() != corr {
                            return Err(NetCallError::new(RBusError::Io, "ipc_protocol"));
                        }
                        return rt_abi::decode(reply.payload())
                            .map_err(|_| NetCallError::new(RBusError::Io, "ipc_protocol"));
                    }
                    Err(SdkError::Ipc(ipc_abi::Error::WouldBlock)) => {
                        if runtime::clock() >= deadline {
                            return Err(NetCallError::new(RBusError::Io, "timeout"));
                        }
                        runtime::wait_set(&[endpoint.token()], 10)
                            .map_err(|_| NetCallError::new(RBusError::Io, "net_closed"))?;
                    }
                    Err(_) => return Err(NetCallError::new(RBusError::Io, "net_closed")),
                }
            }
        }

        fn cleanup(&mut self) {
            if let Some(mapping) = self.mapping.take() {
                let _ = mapping.unmap();
            }
            if let Some(vmo) = self.vmo.take() {
                let _ = vmo.close();
            }
            if let Some(endpoint) = self.endpoint.take() {
                let _ = endpoint.close();
            }
        }
    }

    impl NetBackend for NetSrvClient {
        fn info(&mut self) -> Result<NetInfo, NetCallError> {
            let reply = self.rpc([NET_OP_INFO, 0, 0, 0, 0, 0, 0, 0], INFO_TIMEOUT_TICKS)?;
            if reply[0] != NET_STATUS_OK {
                return Err(map_net_status(reply[0]));
            }
            let mac_bytes = reply[1].to_le_bytes();
            let mac = [
                mac_bytes[0],
                mac_bytes[1],
                mac_bytes[2],
                mac_bytes[3],
                mac_bytes[4],
                mac_bytes[5],
            ];
            let ip =
                unpack_ipv4(reply[2]).ok_or(NetCallError::new(RBusError::Io, "ipc_protocol"))?;
            let gw_dns = reply[5];
            let gateway = ((gw_dns & 0xFFFF_FFFF) as u32).to_le_bytes();
            let dns_server = ((gw_dns >> 32) as u32).to_le_bytes();
            let raw_mask = ((reply[6] >> 32) as u32).to_le_bytes();
            let netmask = if raw_mask == [0, 0, 0, 0] {
                [255, 255, 255, 0]
            } else {
                raw_mask
            };
            Ok(NetInfo {
                mac,
                ip,
                netmask,
                gateway,
                dns_server,
                rules: reply[3],
                anchors: reply[4],
                dhcp_acquired: (reply[6] & 1) != 0,
            })
        }

        fn set_static(
            &mut self,
            ip: [u8; 4],
            netmask: [u8; 4],
            gateway: [u8; 4],
            dns_server: [u8; 4],
        ) -> Result<NetInfo, NetCallError> {
            let reply = self.rpc(
                [
                    NET_OP_SET_STATIC,
                    pack_ipv4(ip),
                    pack_ipv4(netmask),
                    pack_ipv4(gateway),
                    pack_ipv4(dns_server),
                    0,
                    0,
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != NET_STATUS_OK {
                return Err(map_net_status(reply[0]));
            }
            self.info()
        }

        fn dhcp_renew(&mut self) -> Result<NetInfo, NetCallError> {
            let reply = self.rpc([NET_OP_DHCP_RENEW, 0, 0, 0, 0, 0, 0, 0], RPC_TIMEOUT_TICKS)?;
            if reply[0] != NET_STATUS_OK {
                return Err(map_net_status(reply[0]));
            }
            self.info()
        }

        fn dhcp_start(&mut self, flags: u64) -> Result<DhcpStartResult, NetCallError> {
            let reply = self.rpc(
                [NET_OP_DHCP_START, flags, 0, 0, 0, 0, 0, 0],
                RPC_TIMEOUT_TICKS,
            )?;
            crate::net_client_async::decode_dhcp_start_reply(reply)
        }

        fn dhcp_poll(&mut self) -> Result<DhcpPollResult, NetCallError> {
            let reply = self.rpc([NET_OP_DHCP_POLL, 0, 0, 0, 0, 0, 0, 0], RPC_TIMEOUT_TICKS)?;
            crate::net_client_async::decode_dhcp_poll_reply(reply)
        }

        fn set_trust(
            &mut self,
            ca_der: &[u8],
            now_unix_secs: u64,
        ) -> Result<(u64, u64), NetCallError> {
            let (off, len) = self.write_in(ca_der)?;
            let reply = self.rpc(
                [NET_OP_SET_TRUST, off, len, now_unix_secs, 0, 0, 0, 0],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != NET_STATUS_OK {
                return Err(map_net_status(reply[0]));
            }
            Ok((reply[1], reply[2]))
        }

        fn allow_egress(
            &mut self,
            host: Option<&str>,
            protocol: Protocol,
            port: u16,
            ip: Option<[u8; 4]>,
        ) -> Result<u64, NetCallError> {
            let (off, len) = match host {
                Some(h) if !h.is_empty() => self.write_in(h.as_bytes())?,
                _ => (0, 0),
            };
            let reply = self.rpc(
                [
                    NET_OP_ALLOW_EGRESS,
                    off,
                    len,
                    proto_to_wire(protocol),
                    u64::from(port),
                    ip.map_or(0, pack_ipv4),
                    u64::from(ip.is_some()),
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != NET_STATUS_OK {
                return Err(map_net_status(reply[0]));
            }
            Ok(reply[1])
        }

        fn clear_egress(&mut self) -> Result<(), NetCallError> {
            let reply = self.rpc(
                [NET_OP_CLEAR_EGRESS, 0, 0, 0, 0, 0, 0, 0],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != NET_STATUS_OK {
                return Err(map_net_status(reply[0]));
            }
            Ok(())
        }

        fn list_egress(&mut self) -> Result<EgressListResult, NetCallError> {
            let reply = self.rpc(
                [
                    NET_OP_LIST_EGRESS,
                    OUT_OFF as u64,
                    OUT_CAP as u64,
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != NET_STATUS_OK {
                return Err(map_net_status(reply[0]));
            }
            let len = usize::try_from(reply[1])
                .map_err(|_| NetCallError::new(RBusError::Io, "ipc_protocol"))?;
            let raw = self.read_out(len)?;
            let text = core::str::from_utf8(&raw)
                .map_err(|_| NetCallError::new(RBusError::Io, "ipc_protocol"))?;
            let rules = text
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(String::from)
                .collect();
            Ok(EgressListResult {
                rules,
                dns_cache_entries: reply[2],
                dns_cache_hits: reply[3],
            })
        }

        fn dns_resolve(
            &mut self,
            host: &str,
            dns_ip: [u8; 4],
            dns_port: u16,
        ) -> Result<[u8; 4], NetCallError> {
            let (off, len) = self.write_in(host.as_bytes())?;
            let reply = self.rpc(
                [
                    NET_OP_DNS_RESOLVE,
                    off,
                    len,
                    pack_ipv4(dns_ip),
                    u64::from(dns_port),
                    0,
                    0,
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != NET_STATUS_OK {
                return Err(map_net_status(reply[0]));
            }
            unpack_ipv4(reply[1]).ok_or(NetCallError::new(RBusError::Io, "ipc_protocol"))
        }

        fn https_request(
            &mut self,
            method: HttpMethod,
            host: &str,
            ip: Option<[u8; 4]>,
            port: u16,
            path: &str,
            body: &[u8],
        ) -> Result<HttpsResult, NetCallError> {
            self.https_request_with_headers(method, host, ip, port, path, "", body)
        }

        fn https_request_with_headers(
            &mut self,
            method: HttpMethod,
            host: &str,
            ip: Option<[u8; 4]>,
            port: u16,
            path: &str,
            headers: &str,
            body: &[u8],
        ) -> Result<HttpsResult, NetCallError> {
            let has_headers = !headers.is_empty();
            let encoded = if has_headers {
                encode_https_stream_payload(host, path, headers, body)?
            } else {
                encode_https_payload(host, path, body)?
            };
            let (off, len) = self.write_in(&encoded)?;
            let reply = self.rpc(
                [
                    NET_OP_HTTPS_REQUEST,
                    off,
                    len,
                    OUT_OFF as u64,
                    OUT_CAP as u64,
                    ip.map_or(0, pack_ipv4),
                    pack_https_meta_flags(port, method, ip.is_some(), has_headers),
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != NET_STATUS_OK {
                return Err(map_net_status(reply[0]));
            }
            let status = u16::try_from(reply[1])
                .map_err(|_| NetCallError::new(RBusError::Io, "http_error"))?;
            let body_len = usize::try_from(reply[2])
                .map_err(|_| NetCallError::new(RBusError::TooLarge, "bounds"))?;
            let resp_body = self.read_out(body_len)?;
            Ok(HttpsResult {
                status,
                body: resp_body,
                is_h2: (reply[3] & 0xFF) == 2,
                reused: ((reply[3] >> 8) & 1) != 0,
            })
        }

        fn ntp_query(
            &mut self,
            server_ip: [u8; 4],
            server_port: u16,
        ) -> Result<NtpTime, NetCallError> {
            let reply = self.rpc(
                [
                    NET_OP_NTP_QUERY,
                    pack_ipv4(server_ip),
                    u64::from(server_port),
                    0,
                    0,
                    0,
                    0,
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != NET_STATUS_OK {
                return Err(map_net_status(reply[0]));
            }
            let unix_nanos = u32::try_from(reply[2])
                .map_err(|_| NetCallError::new(RBusError::Io, "ipc_protocol"))?;
            let stratum = u8::try_from(reply[3])
                .map_err(|_| NetCallError::new(RBusError::Io, "ipc_protocol"))?;
            Ok(NtpTime {
                unix_secs: reply[1],
                unix_nanos,
                stratum,
            })
        }

        fn dns_aaaa(
            &mut self,
            host: &str,
            dns_ip: [u8; 4],
            dns_port: u16,
        ) -> Result<[u8; 16], NetCallError> {
            let (off, len) = self.write_in(host.as_bytes())?;
            let reply = self.rpc(
                [
                    NET_OP_DNS_AAAA,
                    off,
                    len,
                    pack_ipv4(dns_ip),
                    u64::from(dns_port),
                    0,
                    0,
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != NET_STATUS_OK {
                return Err(map_net_status(reply[0]));
            }
            let a = reply[1].to_le_bytes();
            let b = reply[2].to_le_bytes();
            Ok([
                a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], b[0], b[1], b[2], b[3], b[4], b[5],
                b[6], b[7],
            ])
        }

        fn ws_exchange(
            &mut self,
            host: &str,
            ip: Option<[u8; 4]>,
            port: u16,
            path: &str,
            message: &[u8],
        ) -> Result<WsResult, NetCallError> {
            let encoded = encode_https_payload(host, path, message)?;
            let (off, len) = self.write_in(&encoded)?;
            let reply = self.rpc(
                [
                    NET_OP_WS_EXCHANGE,
                    off,
                    len,
                    OUT_OFF as u64,
                    OUT_CAP as u64,
                    ip.map_or(0, pack_ipv4),
                    pack_https_meta(port, HttpMethod::Get, ip.is_some()),
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != NET_STATUS_OK {
                return Err(map_net_status(reply[0]));
            }
            let opcode =
                u8::try_from(reply[1]).map_err(|_| NetCallError::new(RBusError::Io, "ws_error"))?;
            let body_len = usize::try_from(reply[2])
                .map_err(|_| NetCallError::new(RBusError::TooLarge, "bounds"))?;
            let payload = self.read_out(body_len)?;
            Ok(WsResult { opcode, payload })
        }

        fn ipv6_info(&mut self) -> Result<Ipv6Info, NetCallError> {
            let reply = self.rpc([NET_OP_IPV6_INFO, 0, 0, 0, 0, 0, 0, 0], INFO_TIMEOUT_TICKS)?;
            if reply[0] != NET_STATUS_OK {
                return Err(map_net_status(reply[0]));
            }
            let unpack16 = |lo: u64, hi: u64| -> [u8; 16] {
                let a = lo.to_le_bytes();
                let b = hi.to_le_bytes();
                [
                    a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], b[0], b[1], b[2], b[3], b[4],
                    b[5], b[6], b[7],
                ]
            };
            let flags = reply[5];
            let global = ((flags & 1) != 0).then(|| unpack16(reply[1], reply[2]));
            let gateway = ((flags & 2) != 0).then(|| unpack16(reply[3], reply[4]));
            Ok(Ipv6Info { global, gateway })
        }

        fn ping6(&mut self, dst_ip: [u8; 16]) -> Result<(u64, u64), NetCallError> {
            let lo = u64::from_le_bytes([
                dst_ip[0], dst_ip[1], dst_ip[2], dst_ip[3], dst_ip[4], dst_ip[5], dst_ip[6],
                dst_ip[7],
            ]);
            let hi = u64::from_le_bytes([
                dst_ip[8], dst_ip[9], dst_ip[10], dst_ip[11], dst_ip[12], dst_ip[13], dst_ip[14],
                dst_ip[15],
            ]);
            let reply = self.rpc([NET_OP_PING6, lo, hi, 0, 0, 0, 0, 0], RPC_TIMEOUT_TICKS)?;
            if reply[0] != NET_STATUS_OK {
                return Err(map_net_status(reply[0]));
            }
            Ok((reply[1], reply[2]))
        }

        fn ping4(&mut self, dst_ip: [u8; 4]) -> Result<(u64, u64, u8), NetCallError> {
            let reply = self.rpc(
                [NET_OP_PING4, pack_ipv4(dst_ip), 0, 0, 0, 0, 0, 0],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != NET_STATUS_OK {
                return Err(map_net_status(reply[0]));
            }
            Ok((reply[1], reply[2], reply[3].min(255) as u8))
        }

        fn https_v6_request(
            &mut self,
            method: HttpMethod,
            host: &str,
            ip6: [u8; 16],
            port: u16,
            path: &str,
            body: &[u8],
        ) -> Result<HttpsResult, NetCallError> {
            let inner = encode_https_payload(host, path, body)?;
            let mut framed = Vec::with_capacity(16 + inner.len());
            framed.extend_from_slice(&ip6);
            framed.extend_from_slice(&inner);
            let (off, len) = self.write_in(&framed)?;
            let reply = self.rpc(
                [
                    NET_OP_HTTPS_V6,
                    off,
                    len,
                    OUT_OFF as u64,
                    OUT_CAP as u64,
                    pack_https_meta(port, method, true),
                    0,
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != NET_STATUS_OK {
                return Err(map_net_status(reply[0]));
            }
            let status = u16::try_from(reply[1])
                .map_err(|_| NetCallError::new(RBusError::Io, "http_error"))?;
            let body_len = usize::try_from(reply[2])
                .map_err(|_| NetCallError::new(RBusError::TooLarge, "bounds"))?;
            let resp_body = self.read_out(body_len)?;
            Ok(HttpsResult {
                status,
                body: resp_body,
                is_h2: (reply[3] & 0xFF) == 2,
                reused: ((reply[3] >> 8) & 1) != 0,
            })
        }

        fn set_doh(
            &mut self,
            host: Option<&str>,
            port: u16,
            path: &str,
            ip: Option<[u8; 4]>,
        ) -> Result<bool, NetCallError> {
            let (off, len) = if let Some(h) = host {
                let encoded = encode_https_payload(h, path, &[])?;
                self.write_in(&encoded)?
            } else {
                (0, 0)
            };
            let reply = self.rpc(
                [
                    NET_OP_SET_DOH,
                    off,
                    len,
                    u64::from(port),
                    ip.map_or(0, pack_ipv4),
                    u64::from(ip.is_some()),
                    0,
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != NET_STATUS_OK {
                return Err(map_net_status(reply[0]));
            }
            Ok(reply[1] != 0)
        }

        fn stats(&mut self) -> Result<NetStatsInfo, NetCallError> {
            let reply = self.rpc([NET_OP_NET_STATS, 0, 0, 0, 0, 0, 0, 0], RPC_TIMEOUT_TICKS)?;
            if reply[0] != NET_STATUS_OK {
                return Err(map_net_status(reply[0]));
            }
            Ok(NetStatsInfo {
                h2_requests: reply[1] & 0xFFFF_FFFF,
                h1_requests: reply[1] >> 32,
                pool_hits: reply[2] & 0xFFFF_FFFF,
                pool_misses: reply[2] >> 32,
                pool_active: reply[3] & 0xFFFF_FFFF,
                doh_enabled: (reply[3] >> 32) != 0,
                doh_queries: reply[4],
                dns_cache_entries: reply[5],
                dns_cache_hits: reply[6],
            })
        }

        fn https_stream_start(
            &mut self,
            method: HttpMethod,
            host: &str,
            ip: Option<[u8; 4]>,
            port: u16,
            path: &str,
            headers: &str,
            body: &[u8],
        ) -> Result<HttpsStreamStartResult, NetCallError> {
            let encoded = encode_https_stream_payload(host, path, headers, body)?;
            let (off, len) = self.write_in(&encoded)?;
            let reply = self.rpc(
                [
                    NET_OP_HTTPS_STREAM_START,
                    off,
                    len,
                    ip.map_or(0, pack_ipv4),
                    pack_https_meta(port, method, ip.is_some()),
                    0,
                    0,
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != NET_STATUS_OK {
                return Err(map_net_status(reply[0]));
            }
            let status = u16::try_from(reply[1])
                .map_err(|_| NetCallError::new(RBusError::Io, "http_error"))?;
            let headers_ready = reply[4] != 0 || status != 0;
            Ok(HttpsStreamStartResult {
                status,
                stream_id: reply[2],
                is_h2: reply[3] == 2,
                headers_ready,
            })
        }

        fn https_stream_poll(
            &mut self,
            stream_id: u64,
        ) -> Result<HttpsStreamChunkResult, NetCallError> {
            self.https_stream_poll_bounded(stream_id, OUT_CAP)
        }

        fn https_stream_poll_bounded(
            &mut self,
            stream_id: u64,
            max_bytes: usize,
        ) -> Result<HttpsStreamChunkResult, NetCallError> {
            let cap = max_bytes.min(OUT_CAP);
            let reply = self.rpc(
                [
                    NET_OP_HTTPS_STREAM_POLL,
                    stream_id,
                    OUT_OFF as u64,
                    cap as u64,
                    0,
                    0,
                    0,
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != NET_STATUS_OK {
                return Err(map_net_status(reply[0]));
            }
            let n = usize::try_from(reply[1])
                .map_err(|_| NetCallError::new(RBusError::TooLarge, "bounds"))?;
            if n > cap {
                return Err(NetCallError::new(RBusError::TooLarge, "bounds"));
            }
            let data = if n > 0 { self.read_out(n)? } else { Vec::new() };
            let status = u16::try_from(reply[3])
                .map_err(|_| NetCallError::new(RBusError::Io, "http_error"))?;
            let headers_ready = reply[4] != 0 || status != 0;
            Ok(HttpsStreamChunkResult {
                status,
                headers_ready,
                is_h2: reply[5] == 2,
                data,
                done: reply[2] != 0,
            })
        }

        fn tcp_listen(&mut self, port: u16) -> Result<(), NetCallError> {
            if port == 0 {
                return Err(NetCallError::new(RBusError::Invalid, "invalid_port"));
            }
            let reply = self.rpc(
                [NET_OP_TCP_LISTEN, u64::from(port), 0, 0, 0, 0, 0, 0],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != NET_STATUS_OK {
                return Err(map_net_status(reply[0]));
            }
            Ok(())
        }

        fn tcp_unlisten(&mut self, port: u16) -> Result<(), NetCallError> {
            if port == 0 {
                return Err(NetCallError::new(RBusError::Invalid, "invalid_port"));
            }
            let reply = self.rpc(
                [NET_OP_TCP_UNLISTEN, u64::from(port), 0, 0, 0, 0, 0, 0],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != NET_STATUS_OK {
                return Err(map_net_status(reply[0]));
            }
            Ok(())
        }

        fn tcp_accept(&mut self, port: u16) -> Result<Option<(u32, [u8; 4], u16)>, NetCallError> {
            if port == 0 {
                return Err(NetCallError::new(RBusError::Invalid, "invalid_port"));
            }
            let reply = self.rpc(
                [NET_OP_TCP_ACCEPT, u64::from(port), 0, 0, 0, 0, 0, 0],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != NET_STATUS_OK {
                return Err(map_net_status(reply[0]));
            }
            if reply[1] == 0 {
                return Ok(None);
            }
            let conn_id = u32::try_from(reply[1])
                .map_err(|_| NetCallError::new(RBusError::Io, "ipc_protocol"))?;
            let peer_ip =
                unpack_ipv4(reply[2]).ok_or(NetCallError::new(RBusError::Io, "ipc_protocol"))?;
            let peer_port = u16::try_from(reply[3])
                .map_err(|_| NetCallError::new(RBusError::Io, "ipc_protocol"))?;
            Ok(Some((conn_id, peer_ip, peer_port)))
        }

        fn tcp_io(
            &mut self,
            conn_id: u32,
            tx: &[u8],
            max_rx: usize,
            close_write: bool,
        ) -> Result<(Vec<u8>, u8, usize), NetCallError> {
            if conn_id == 0 {
                return Err(NetCallError::new(RBusError::Invalid, "invalid_conn_id"));
            }
            let (tx_off, tx_len) = if tx.is_empty() {
                (0, 0)
            } else {
                self.write_in(tx)?
            };
            let rx_cap = max_rx.min(OUT_CAP);
            let rx_off = if rx_cap > 0 { OUT_OFF as u64 } else { 0 };
            let reply = self.rpc(
                [
                    NET_OP_TCP_IO,
                    u64::from(conn_id),
                    tx_off,
                    tx_len,
                    rx_off,
                    rx_cap as u64,
                    u64::from(close_write),
                    0,
                ],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != NET_STATUS_OK {
                return Err(map_net_status(reply[0]));
            }
            let rx_len = usize::try_from(reply[1])
                .map_err(|_| NetCallError::new(RBusError::TooLarge, "bounds"))?;
            let rx = if rx_len > 0 {
                self.read_out(rx_len)?
            } else {
                Vec::new()
            };
            let state_code = u8::try_from(reply[2])
                .map_err(|_| NetCallError::new(RBusError::Io, "ipc_protocol"))?;
            let tx_accepted = usize::try_from(reply[3])
                .map_err(|_| NetCallError::new(RBusError::Io, "ipc_protocol"))?;
            Ok((rx, state_code, tx_accepted))
        }

        fn tcp_close(&mut self, conn_id: u32) -> Result<(), NetCallError> {
            if conn_id == 0 {
                return Err(NetCallError::new(RBusError::Invalid, "invalid_conn_id"));
            }
            let reply = self.rpc(
                [NET_OP_TCP_CLOSE, u64::from(conn_id), 0, 0, 0, 0, 0, 0],
                RPC_TIMEOUT_TICKS,
            )?;
            if reply[0] != NET_STATUS_OK {
                return Err(map_net_status(reply[0]));
            }
            Ok(())
        }
    }

    impl Drop for NetSrvClient {
        fn drop(&mut self) {
            if !self.shut_down && self.endpoint.is_some() {
                self.shut_down = true;
                let _ = self.rpc([NET_OP_EXIT, 0, 0, 0, 0, 0, 0, 0], EXIT_TIMEOUT_TICKS);
            }
            self.cleanup();
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub use guest::NetSrvClient;
