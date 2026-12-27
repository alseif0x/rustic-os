// SPDX-License-Identifier: Apache-2.0
//! 64-byte `[u64; 8]` IPC control-frame codec and bounded shared-VMO payload helpers
//! for `apps/net-srv`.

use alloc::string::String;
use alloc::vec::Vec;

use rustic_net::{HttpMethod, Protocol};
use rustic_sdk::abi::runtime;

/// IPC wire opcodes for `net-srv`.
pub const OP_ATTACH_VMO: u64 = 1;
pub const OP_SET_TRUST: u64 = 2;
pub const OP_ALLOW_EGRESS: u64 = 3;
pub const OP_CLEAR_EGRESS: u64 = 4;
pub const OP_DNS_RESOLVE: u64 = 5;
pub const OP_HTTPS_REQUEST: u64 = 6;
pub const OP_INFO: u64 = 7;
pub const OP_EXIT: u64 = 8;
pub const OP_NTP_QUERY: u64 = 9;
pub const OP_LIST_EGRESS: u64 = 10;
pub const OP_SET_STATIC: u64 = 11;
pub const OP_DHCP_RENEW: u64 = 12;
pub const OP_WS_EXCHANGE: u64 = 13;
pub const OP_DNS_AAAA: u64 = 14;
pub const OP_IPV6_INFO: u64 = 15;
pub const OP_PING6: u64 = 16;
pub const OP_HTTPS_V6: u64 = 17;
pub const OP_SET_DOH: u64 = 18;
pub const OP_NET_STATS: u64 = 19;
pub const OP_HTTPS_STREAM_START: u64 = 20;
pub const OP_HTTPS_STREAM_POLL: u64 = 21;
pub use crate::tcp_server::{
    OP_TCP_ACCEPT, OP_TCP_CLOSE, OP_TCP_IO, OP_TCP_LISTEN, OP_TCP_UNLISTEN, TcpServerRequest,
};

/// IPC reply status codes (word 0 of reply payload).
pub const STATUS_OK: u64 = 0;
pub const STATUS_INVALID: u64 = 1;
pub const STATUS_NO_VMO: u64 = 2;
pub const STATUS_BOUNDS: u64 = 3;
pub const STATUS_EGRESS_DENIED: u64 = 4;
pub const STATUS_DNS_NXDOMAIN: u64 = 5;
pub const STATUS_DNS_SERVFAIL: u64 = 6;
pub const STATUS_CERT_EXPIRED: u64 = 7;
pub const STATUS_HOSTNAME_MISMATCH: u64 = 8;
pub const STATUS_UNTRUSTED_CA: u64 = 9;
pub const STATUS_REDIRECT_BLOCKED: u64 = 10;
pub const STATUS_TLS_ERROR: u64 = 11;
pub const STATUS_HTTP_ERROR: u64 = 12;
pub const STATUS_TIMEOUT: u64 = 13;
pub const STATUS_IO: u64 = 14;
pub const STATUS_CERT_NOT_YET_VALID: u64 = 15;
pub const STATUS_WS_ERROR: u64 = 16;

/// Wire protocol discriminants for `OP_ALLOW_EGRESS`.
pub const PROTO_UDP: u64 = 1;
pub const PROTO_TCP: u64 = 2;
pub const PROTO_HTTPS: u64 = 3;

/// Wire method discriminants packed into `OP_HTTPS_REQUEST` metadata word.
pub const METHOD_GET: u8 = 1;
pub const METHOD_POST: u8 = 2;

/// Flag bit inside `OP_HTTPS_REQUEST` metadata word indicating an explicit target IPv4 address.
pub const HTTPS_FLAG_HAS_IP: u8 = 1;
/// Flag bit inside `OP_HTTPS_REQUEST` metadata word indicating extra HTTP headers in the VMO payload.
pub const HTTPS_FLAG_HAS_HEADERS: u8 = 2;

/// Maximum UTF-8 hostname byte length accepted on the wire.
pub const MAX_HOST_BYTES: usize = 255;
/// Maximum UTF-8 HTTP path byte length accepted on the wire.
pub const MAX_PATH_BYTES: usize = 2048;
/// Maximum X.509 CA DER/PEM trust bundle byte length accepted on the wire.
pub const MAX_CA_DER_BYTES: usize = 32_768;
/// Maximum HTTP request body byte length accepted on the wire.
pub const MAX_REQ_BODY_BYTES: usize = 32_768;

/// Wire decoding errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireError {
    Size,
    Invalid,
}

/// Maps a `net-srv` wire status code to its canonical snake_case error detail string.
pub const fn status_detail(status: u64) -> &'static str {
    match status {
        STATUS_OK => "ok",
        STATUS_INVALID => "invalid",
        STATUS_NO_VMO => "no_vmo",
        STATUS_BOUNDS => "bounds",
        STATUS_EGRESS_DENIED => "egress_denied",
        STATUS_DNS_NXDOMAIN => "dns_nxdomain",
        STATUS_DNS_SERVFAIL => "dns_servfail",
        STATUS_CERT_EXPIRED => "cert_expired",
        STATUS_HOSTNAME_MISMATCH => "hostname_mismatch",
        STATUS_UNTRUSTED_CA => "untrusted_ca",
        STATUS_REDIRECT_BLOCKED => "redirect_blocked",
        STATUS_TLS_ERROR => "tls_error",
        STATUS_HTTP_ERROR => "http_error",
        STATUS_TIMEOUT => "timeout",
        STATUS_IO => "io",
        STATUS_CERT_NOT_YET_VALID => "cert_not_yet_valid",
        STATUS_WS_ERROR => "ws_error",
        _ => "unknown",
    }
}

/// Packs an IPv4 address into a little-endian `u64` (`ip[0]` in bits `0..8`).
pub const fn pack_ipv4(ip: [u8; 4]) -> u64 {
    u32::from_le_bytes(ip) as u64
}

/// Unpacks an IPv4 address from a canonical wire `u64` (rejecting non-zero upper bits).
pub const fn unpack_ipv4(packed: u64) -> Option<[u8; 4]> {
    if packed > u32::MAX as u64 {
        return None;
    }
    Some((packed as u32).to_le_bytes())
}

/// Packs a 16-byte IPv6 address into two little-endian `u64` words.
pub const fn pack_ipv6(ip: [u8; 16]) -> (u64, u64) {
    let lo = u64::from_le_bytes([ip[0], ip[1], ip[2], ip[3], ip[4], ip[5], ip[6], ip[7]]);
    let hi = u64::from_le_bytes([ip[8], ip[9], ip[10], ip[11], ip[12], ip[13], ip[14], ip[15]]);
    (lo, hi)
}

/// Unpacks two little-endian `u64` words into a 16-byte IPv6 address.
pub const fn unpack_ipv6(lo: u64, hi: u64) -> [u8; 16] {
    let a = lo.to_le_bytes();
    let b = hi.to_le_bytes();
    [
        a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], b[0], b[1], b[2], b[3], b[4], b[5], b[6],
        b[7],
    ]
}

/// Packs a 6-byte Ethernet MAC address into a little-endian `u64` (`mac[0]` in bits `0..8`).
pub const fn pack_mac(mac: [u8; 6]) -> u64 {
    u64::from_le_bytes([mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], 0, 0])
}

/// Unpacks a 6-byte Ethernet MAC address from a canonical wire `u64`.
pub const fn unpack_mac(packed: u64) -> [u8; 6] {
    let b = packed.to_le_bytes();
    [b[0], b[1], b[2], b[3], b[4], b[5]]
}

/// Encodes a [`Protocol`] into its wire discriminant.
pub const fn proto_to_u64(proto: Protocol) -> u64 {
    match proto {
        Protocol::Udp => PROTO_UDP,
        Protocol::Tcp => PROTO_TCP,
        Protocol::Https => PROTO_HTTPS,
    }
}

/// Decodes a wire discriminant into a [`Protocol`].
pub const fn proto_from_u64(raw: u64) -> Option<Protocol> {
    match raw {
        PROTO_UDP => Some(Protocol::Udp),
        PROTO_TCP => Some(Protocol::Tcp),
        PROTO_HTTPS => Some(Protocol::Https),
        _ => None,
    }
}

/// Packs `(port, method, has_explicit_ip)` into the `OP_HTTPS_REQUEST` metadata word.
pub const fn pack_https_meta(port: u16, method: HttpMethod, has_ip: bool) -> u64 {
    pack_https_meta_flags(port, method, has_ip, false)
}

/// Packs `(port, method, has_explicit_ip, has_headers)` into the `OP_HTTPS_REQUEST` metadata word.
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

/// Unpacks `(port, method, has_explicit_ip)` from the `OP_HTTPS_REQUEST` metadata word.
pub const fn unpack_https_meta(meta: u64) -> Result<(u16, HttpMethod, bool), WireError> {
    match unpack_https_meta_flags(meta) {
        Ok((port, method, has_ip, false)) => Ok((port, method, has_ip)),
        _ => Err(WireError::Invalid),
    }
}

/// Unpacks `(port, method, has_explicit_ip, has_headers)` from the `OP_HTTPS_REQUEST` metadata word.
pub const fn unpack_https_meta_flags(
    meta: u64,
) -> Result<(u16, HttpMethod, bool, bool), WireError> {
    if (meta >> 32) != 0 {
        return Err(WireError::Invalid);
    }
    let port = (meta & 0xFFFF) as u16;
    if port == 0 {
        return Err(WireError::Invalid);
    }
    let method = match ((meta >> 16) & 0xFF) as u8 {
        METHOD_GET => HttpMethod::Get,
        METHOD_POST => HttpMethod::Post,
        _ => return Err(WireError::Invalid),
    };
    let flags = ((meta >> 24) & 0xFF) as u8;
    if (flags & !(HTTPS_FLAG_HAS_IP | HTTPS_FLAG_HAS_HEADERS)) != 0 {
        return Err(WireError::Invalid);
    }
    Ok((
        port,
        method,
        (flags & HTTPS_FLAG_HAS_IP) != 0,
        (flags & HTTPS_FLAG_HAS_HEADERS) != 0,
    ))
}

/// Maximum extra HTTP header block byte length accepted on the streaming wire (4 KiB).
pub const MAX_STREAM_HEADERS_BYTES: usize = 4096;

/// Decoded variable-length VMO payload for `OP_HTTPS_STREAM_START`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpsStreamPayload {
    pub host: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Encodes `(host, path, extra_headers_lines, body)` for `OP_HTTPS_STREAM_START`.
/// `extra_headers_lines` is newline-separated `"Name: Value"` lines (may be empty).
pub fn encode_https_stream_payload(
    host: &str,
    path: &str,
    headers_raw: &str,
    body: &[u8],
) -> Result<Vec<u8>, u64> {
    if host.is_empty()
        || host.len() > MAX_HOST_BYTES
        || path.is_empty()
        || path.len() > MAX_PATH_BYTES
        || headers_raw.len() > MAX_STREAM_HEADERS_BYTES
        || body.len() > MAX_REQ_BODY_BYTES
    {
        return Err(STATUS_INVALID);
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

/// Decodes an `OP_HTTPS_STREAM_START` VMO payload, validating header syntax (`Name: Value`).
pub fn decode_https_stream_payload(bytes: &[u8]) -> Result<HttpsStreamPayload, u64> {
    let mut pos = 0usize;
    let read_u16 = |buf: &[u8], cursor: &mut usize| -> Result<usize, u64> {
        let end = cursor.checked_add(2).ok_or(STATUS_INVALID)?;
        let slice = buf.get(*cursor..end).ok_or(STATUS_INVALID)?;
        *cursor = end;
        Ok(usize::from(u16::from_le_bytes([slice[0], slice[1]])))
    };

    let host_len = read_u16(bytes, &mut pos)?;
    if host_len == 0 || host_len > MAX_HOST_BYTES {
        return Err(STATUS_INVALID);
    }
    let host_end = pos.checked_add(host_len).ok_or(STATUS_INVALID)?;
    let host = core::str::from_utf8(bytes.get(pos..host_end).ok_or(STATUS_INVALID)?)
        .map_err(|_| STATUS_INVALID)?;
    pos = host_end;

    let path_len = read_u16(bytes, &mut pos)?;
    if path_len == 0 || path_len > MAX_PATH_BYTES {
        return Err(STATUS_INVALID);
    }
    let path_end = pos.checked_add(path_len).ok_or(STATUS_INVALID)?;
    let path = core::str::from_utf8(bytes.get(pos..path_end).ok_or(STATUS_INVALID)?)
        .map_err(|_| STATUS_INVALID)?;
    pos = path_end;

    let hdr_len = read_u16(bytes, &mut pos)?;
    if hdr_len > MAX_STREAM_HEADERS_BYTES {
        return Err(STATUS_INVALID);
    }
    let hdr_end = pos.checked_add(hdr_len).ok_or(STATUS_INVALID)?;
    let hdr_str = core::str::from_utf8(bytes.get(pos..hdr_end).ok_or(STATUS_INVALID)?)
        .map_err(|_| STATUS_INVALID)?;
    pos = hdr_end;

    let mut headers = Vec::new();
    for line in hdr_str.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((k, v)) = trimmed.split_once(':') else {
            return Err(STATUS_INVALID);
        };
        let key = k.trim();
        let val = v.trim();
        if key.is_empty()
            || key.bytes().any(|b| b <= 0x20 || b >= 0x7f)
            || val.bytes().any(|b| b == b'\r' || b == b'\n')
        {
            return Err(STATUS_INVALID);
        }
        headers.push((String::from(key), String::from(val)));
    }

    let blen_end = pos.checked_add(4).ok_or(STATUS_INVALID)?;
    let blen_raw = bytes.get(pos..blen_end).ok_or(STATUS_INVALID)?;
    let body_len =
        u32::from_le_bytes([blen_raw[0], blen_raw[1], blen_raw[2], blen_raw[3]]) as usize;
    pos = blen_end;
    if body_len > MAX_REQ_BODY_BYTES {
        return Err(STATUS_INVALID);
    }
    let body_end = pos.checked_add(body_len).ok_or(STATUS_INVALID)?;
    if body_end != bytes.len() {
        return Err(STATUS_INVALID);
    }
    let body = bytes[pos..body_end].to_vec();

    Ok(HttpsStreamPayload {
        host: String::from(host),
        path: String::from(path),
        headers,
        body,
    })
}

/// Decoded variable-length VMO request payload for `OP_HTTPS_REQUEST`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpsPayload {
    pub host: String,
    pub path: String,
    pub body: Vec<u8>,
}

/// Encodes `(host, path, body)` into a bounded binary VMO payload for `OP_HTTPS_REQUEST`.
pub fn encode_https_payload(host: &str, path: &str, body: &[u8]) -> Result<Vec<u8>, u64> {
    if host.is_empty()
        || host.len() > MAX_HOST_BYTES
        || path.is_empty()
        || path.len() > MAX_PATH_BYTES
        || body.len() > MAX_REQ_BODY_BYTES
    {
        return Err(STATUS_INVALID);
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

/// Decodes an `OP_HTTPS_REQUEST` binary VMO payload, rejecting truncation or trailing bytes.
pub fn decode_https_payload(bytes: &[u8]) -> Result<HttpsPayload, u64> {
    let mut pos = 0usize;

    let read_u16 = |buf: &[u8], cursor: &mut usize| -> Result<usize, u64> {
        let end = cursor.checked_add(2).ok_or(STATUS_INVALID)?;
        let slice = buf.get(*cursor..end).ok_or(STATUS_INVALID)?;
        *cursor = end;
        Ok(usize::from(u16::from_le_bytes([slice[0], slice[1]])))
    };

    let host_len = read_u16(bytes, &mut pos)?;
    if host_len == 0 || host_len > MAX_HOST_BYTES {
        return Err(STATUS_INVALID);
    }
    let host_end = pos.checked_add(host_len).ok_or(STATUS_INVALID)?;
    let host_raw = bytes.get(pos..host_end).ok_or(STATUS_INVALID)?;
    let host = core::str::from_utf8(host_raw).map_err(|_| STATUS_INVALID)?;
    pos = host_end;

    let path_len = read_u16(bytes, &mut pos)?;
    if path_len == 0 || path_len > MAX_PATH_BYTES {
        return Err(STATUS_INVALID);
    }
    let path_end = pos.checked_add(path_len).ok_or(STATUS_INVALID)?;
    let path_raw = bytes.get(pos..path_end).ok_or(STATUS_INVALID)?;
    let path = core::str::from_utf8(path_raw).map_err(|_| STATUS_INVALID)?;
    pos = path_end;

    let len_end = pos.checked_add(4).ok_or(STATUS_INVALID)?;
    let len_raw = bytes.get(pos..len_end).ok_or(STATUS_INVALID)?;
    let body_len = u32::from_le_bytes([len_raw[0], len_raw[1], len_raw[2], len_raw[3]]) as usize;
    pos = len_end;

    if body_len > MAX_REQ_BODY_BYTES {
        return Err(STATUS_INVALID);
    }
    let body_end = pos.checked_add(body_len).ok_or(STATUS_INVALID)?;
    let body = bytes.get(pos..body_end).ok_or(STATUS_INVALID)?;
    if body_end != bytes.len() {
        return Err(STATUS_INVALID);
    }

    Ok(HttpsPayload {
        host: String::from(host),
        path: String::from(path),
        body: body.to_vec(),
    })
}

/// Validates `[offset .. offset + len]` inside a shared VMO buffer of size `vmo_len`.
pub fn validate_vmo_range(offset: u64, len: u64, vmo_len: usize) -> Result<(usize, usize), u64> {
    let start = usize::try_from(offset).map_err(|_| STATUS_BOUNDS)?;
    let count = usize::try_from(len).map_err(|_| STATUS_BOUNDS)?;
    let end = start.checked_add(count).ok_or(STATUS_BOUNDS)?;
    if end > vmo_len {
        return Err(STATUS_BOUNDS);
    }
    Ok((start, count))
}

/// Decoded 64-byte IPC client request to `net-srv`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request {
    AttachVmo {
        handle: u64,
        bytes: u64,
    },
    SetTrust {
        ca_offset: u64,
        ca_len: u64,
        now_unix_secs: u64,
    },
    AllowEgress {
        host_offset: u64,
        host_len: u64,
        protocol: Protocol,
        port: u16,
        ip: Option<[u8; 4]>,
    },
    ClearEgress,
    DnsResolve {
        host_offset: u64,
        host_len: u64,
        dns_ip: [u8; 4],
        dns_port: u16,
    },
    HttpsRequest {
        req_offset: u64,
        req_len: u64,
        out_offset: u64,
        out_cap: u64,
        ip: Option<[u8; 4]>,
        port: u16,
        method: HttpMethod,
        has_headers: bool,
        now_unix_secs: u64,
    },
    Info,
    Exit,
    NtpQuery {
        server_ip: [u8; 4],
        server_port: u16,
    },
    ListEgress {
        out_offset: u64,
        out_cap: u64,
    },
    SetStatic {
        ip: [u8; 4],
        netmask: [u8; 4],
        gateway: [u8; 4],
        dns: [u8; 4],
    },
    DhcpRenew,
    WsExchange {
        req_offset: u64,
        req_len: u64,
        out_offset: u64,
        out_cap: u64,
        ip: Option<[u8; 4]>,
        port: u16,
        now_unix_secs: u64,
    },
    DnsAaaa {
        host_offset: u64,
        host_len: u64,
        dns_ip: [u8; 4],
        dns_port: u16,
    },
    Ipv6Info,
    Ping6 {
        dst_ip: [u8; 16],
    },
    HttpsV6Request {
        req_offset: u64,
        req_len: u64,
        out_offset: u64,
        out_cap: u64,
        port: u16,
        method: HttpMethod,
        now_unix_secs: u64,
    },
    SetDoh {
        req_offset: u64,
        req_len: u64,
        port: u16,
        ip: Option<[u8; 4]>,
    },
    NetStats,
    HttpsStreamStart {
        req_offset: u64,
        req_len: u64,
        ip: Option<[u8; 4]>,
        port: u16,
        method: HttpMethod,
        now_unix_secs: u64,
    },
    HttpsStreamPoll {
        stream_id: u64,
        out_offset: u64,
        out_cap: u64,
    },
    TcpServer(TcpServerRequest),
}

impl Request {
    pub fn encode(self) -> [u8; 64] {
        let words = match self {
            Self::AttachVmo { handle, bytes } => [OP_ATTACH_VMO, handle, bytes, 0, 0, 0, 0, 0],
            Self::SetTrust {
                ca_offset,
                ca_len,
                now_unix_secs,
            } => [OP_SET_TRUST, ca_offset, ca_len, now_unix_secs, 0, 0, 0, 0],
            Self::AllowEgress {
                host_offset,
                host_len,
                protocol,
                port,
                ip,
            } => [
                OP_ALLOW_EGRESS,
                host_offset,
                host_len,
                proto_to_u64(protocol),
                u64::from(port),
                ip.map_or(0, pack_ipv4),
                u64::from(ip.is_some()),
                0,
            ],
            Self::ClearEgress => [OP_CLEAR_EGRESS, 0, 0, 0, 0, 0, 0, 0],
            Self::DnsResolve {
                host_offset,
                host_len,
                dns_ip,
                dns_port,
            } => [
                OP_DNS_RESOLVE,
                host_offset,
                host_len,
                pack_ipv4(dns_ip),
                u64::from(dns_port),
                0,
                0,
                0,
            ],
            Self::HttpsRequest {
                req_offset,
                req_len,
                out_offset,
                out_cap,
                ip,
                port,
                method,
                has_headers,
                now_unix_secs,
            } => [
                OP_HTTPS_REQUEST,
                req_offset,
                req_len,
                out_offset,
                out_cap,
                ip.map_or(0, pack_ipv4),
                pack_https_meta_flags(port, method, ip.is_some(), has_headers),
                now_unix_secs,
            ],
            Self::Info => [OP_INFO, 0, 0, 0, 0, 0, 0, 0],
            Self::Exit => [OP_EXIT, 0, 0, 0, 0, 0, 0, 0],
            Self::NtpQuery {
                server_ip,
                server_port,
            } => [
                OP_NTP_QUERY,
                pack_ipv4(server_ip),
                u64::from(server_port),
                0,
                0,
                0,
                0,
                0,
            ],
            Self::ListEgress {
                out_offset,
                out_cap,
            } => [OP_LIST_EGRESS, out_offset, out_cap, 0, 0, 0, 0, 0],
            Self::SetStatic {
                ip,
                netmask,
                gateway,
                dns,
            } => [
                OP_SET_STATIC,
                pack_ipv4(ip),
                pack_ipv4(netmask),
                pack_ipv4(gateway),
                pack_ipv4(dns),
                0,
                0,
                0,
            ],
            Self::DhcpRenew => [OP_DHCP_RENEW, 0, 0, 0, 0, 0, 0, 0],
            Self::WsExchange {
                req_offset,
                req_len,
                out_offset,
                out_cap,
                ip,
                port,
                now_unix_secs,
            } => [
                OP_WS_EXCHANGE,
                req_offset,
                req_len,
                out_offset,
                out_cap,
                ip.map_or(0, pack_ipv4),
                pack_https_meta(port, HttpMethod::Get, ip.is_some()),
                now_unix_secs,
            ],
            Self::DnsAaaa {
                host_offset,
                host_len,
                dns_ip,
                dns_port,
            } => [
                OP_DNS_AAAA,
                host_offset,
                host_len,
                pack_ipv4(dns_ip),
                u64::from(dns_port),
                0,
                0,
                0,
            ],
            Self::Ipv6Info => [OP_IPV6_INFO, 0, 0, 0, 0, 0, 0, 0],
            Self::Ping6 { dst_ip } => {
                let (lo, hi) = pack_ipv6(dst_ip);
                [OP_PING6, lo, hi, 0, 0, 0, 0, 0]
            }
            Self::HttpsV6Request {
                req_offset,
                req_len,
                out_offset,
                out_cap,
                port,
                method,
                now_unix_secs,
            } => [
                OP_HTTPS_V6,
                req_offset,
                req_len,
                out_offset,
                out_cap,
                pack_https_meta(port, method, true),
                now_unix_secs,
                0,
            ],
            Self::SetDoh {
                req_offset,
                req_len,
                port,
                ip,
            } => [
                OP_SET_DOH,
                req_offset,
                req_len,
                u64::from(port),
                ip.map_or(0, pack_ipv4),
                u64::from(ip.is_some()),
                0,
                0,
            ],
            Self::NetStats => [OP_NET_STATS, 0, 0, 0, 0, 0, 0, 0],
            Self::HttpsStreamStart {
                req_offset,
                req_len,
                ip,
                port,
                method,
                now_unix_secs,
            } => [
                OP_HTTPS_STREAM_START,
                req_offset,
                req_len,
                ip.map_or(0, pack_ipv4),
                pack_https_meta(port, method, ip.is_some()),
                now_unix_secs,
                0,
                0,
            ],
            Self::HttpsStreamPoll {
                stream_id,
                out_offset,
                out_cap,
            } => [
                OP_HTTPS_STREAM_POLL,
                stream_id,
                out_offset,
                out_cap,
                0,
                0,
                0,
                0,
            ],
            Self::TcpServer(req) => req.encode_words(),
        };
        runtime::encode(words)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let words = runtime::decode(bytes).map_err(|_| WireError::Size)?;
        let (req, trailing_start) = match words[0] {
            OP_ATTACH_VMO if words[1] != 0 => (
                Self::AttachVmo {
                    handle: words[1],
                    bytes: words[2],
                },
                3,
            ),
            OP_SET_TRUST if words[2] != 0 => (
                Self::SetTrust {
                    ca_offset: words[1],
                    ca_len: words[2],
                    now_unix_secs: words[3],
                },
                4,
            ),
            OP_ALLOW_EGRESS => {
                let protocol = proto_from_u64(words[3]).ok_or(WireError::Invalid)?;
                let port = u16::try_from(words[4]).map_err(|_| WireError::Invalid)?;
                if port == 0 {
                    return Err(WireError::Invalid);
                }
                let ip = match words[6] {
                    0 => {
                        if words[5] != 0 {
                            return Err(WireError::Invalid);
                        }
                        None
                    }
                    1 => Some(unpack_ipv4(words[5]).ok_or(WireError::Invalid)?),
                    _ => return Err(WireError::Invalid),
                };
                if words[2] == 0 && ip.is_none() {
                    return Err(WireError::Invalid);
                }
                (
                    Self::AllowEgress {
                        host_offset: words[1],
                        host_len: words[2],
                        protocol,
                        port,
                        ip,
                    },
                    7,
                )
            }
            OP_CLEAR_EGRESS => (Self::ClearEgress, 1),
            OP_DNS_RESOLVE => {
                if words[2] == 0 {
                    return Err(WireError::Invalid);
                }
                let dns_ip = unpack_ipv4(words[3]).ok_or(WireError::Invalid)?;
                let dns_port = u16::try_from(words[4]).map_err(|_| WireError::Invalid)?;
                if dns_port == 0 {
                    return Err(WireError::Invalid);
                }
                (
                    Self::DnsResolve {
                        host_offset: words[1],
                        host_len: words[2],
                        dns_ip,
                        dns_port,
                    },
                    5,
                )
            }
            OP_HTTPS_REQUEST => {
                if words[2] == 0 || words[4] == 0 {
                    return Err(WireError::Invalid);
                }
                let (port, method, has_ip, has_headers) = unpack_https_meta_flags(words[6])?;
                let ip = if has_ip {
                    Some(unpack_ipv4(words[5]).ok_or(WireError::Invalid)?)
                } else {
                    if words[5] != 0 {
                        return Err(WireError::Invalid);
                    }
                    None
                };
                (
                    Self::HttpsRequest {
                        req_offset: words[1],
                        req_len: words[2],
                        out_offset: words[3],
                        out_cap: words[4],
                        ip,
                        port,
                        method,
                        has_headers,
                        now_unix_secs: words[7],
                    },
                    8,
                )
            }
            OP_INFO => (Self::Info, 1),
            OP_EXIT => (Self::Exit, 1),
            OP_NTP_QUERY => {
                let server_ip = unpack_ipv4(words[1]).ok_or(WireError::Invalid)?;
                let server_port = u16::try_from(words[2]).map_err(|_| WireError::Invalid)?;
                if server_port == 0 {
                    return Err(WireError::Invalid);
                }
                (
                    Self::NtpQuery {
                        server_ip,
                        server_port,
                    },
                    3,
                )
            }
            OP_LIST_EGRESS if words[2] != 0 => (
                Self::ListEgress {
                    out_offset: words[1],
                    out_cap: words[2],
                },
                3,
            ),
            OP_SET_STATIC => {
                let ip = unpack_ipv4(words[1]).ok_or(WireError::Invalid)?;
                let netmask = unpack_ipv4(words[2]).ok_or(WireError::Invalid)?;
                let gateway = unpack_ipv4(words[3]).ok_or(WireError::Invalid)?;
                let dns = unpack_ipv4(words[4]).ok_or(WireError::Invalid)?;
                if ip == [0, 0, 0, 0] || netmask == [0, 0, 0, 0] {
                    return Err(WireError::Invalid);
                }
                (
                    Self::SetStatic {
                        ip,
                        netmask,
                        gateway,
                        dns,
                    },
                    5,
                )
            }
            OP_DHCP_RENEW => (Self::DhcpRenew, 1),
            OP_WS_EXCHANGE => {
                if words[2] == 0 || words[4] == 0 {
                    return Err(WireError::Invalid);
                }
                let (port, _method, has_ip) = unpack_https_meta(words[6])?;
                let ip = if has_ip {
                    Some(unpack_ipv4(words[5]).ok_or(WireError::Invalid)?)
                } else {
                    if words[5] != 0 {
                        return Err(WireError::Invalid);
                    }
                    None
                };
                (
                    Self::WsExchange {
                        req_offset: words[1],
                        req_len: words[2],
                        out_offset: words[3],
                        out_cap: words[4],
                        ip,
                        port,
                        now_unix_secs: words[7],
                    },
                    8,
                )
            }
            OP_DNS_AAAA => {
                if words[2] == 0 {
                    return Err(WireError::Invalid);
                }
                let dns_ip = unpack_ipv4(words[3]).ok_or(WireError::Invalid)?;
                let dns_port = u16::try_from(words[4]).map_err(|_| WireError::Invalid)?;
                if dns_port == 0 {
                    return Err(WireError::Invalid);
                }
                (
                    Self::DnsAaaa {
                        host_offset: words[1],
                        host_len: words[2],
                        dns_ip,
                        dns_port,
                    },
                    5,
                )
            }
            OP_IPV6_INFO => (Self::Ipv6Info, 1),
            OP_PING6 => (
                Self::Ping6 {
                    dst_ip: unpack_ipv6(words[1], words[2]),
                },
                3,
            ),
            OP_HTTPS_V6 => {
                if words[2] == 0 || words[4] == 0 {
                    return Err(WireError::Invalid);
                }
                let (port, method, has_ip) = unpack_https_meta(words[5])?;
                if !has_ip {
                    return Err(WireError::Invalid);
                }
                (
                    Self::HttpsV6Request {
                        req_offset: words[1],
                        req_len: words[2],
                        out_offset: words[3],
                        out_cap: words[4],
                        port,
                        method,
                        now_unix_secs: words[6],
                    },
                    7,
                )
            }
            OP_SET_DOH => {
                let port = u16::try_from(words[3]).map_err(|_| WireError::Invalid)?;
                let ip = match words[5] {
                    0 => {
                        if words[4] != 0 {
                            return Err(WireError::Invalid);
                        }
                        None
                    }
                    1 => Some(unpack_ipv4(words[4]).ok_or(WireError::Invalid)?),
                    _ => return Err(WireError::Invalid),
                };
                if words[2] > 0 && port == 0 {
                    return Err(WireError::Invalid);
                }
                (
                    Self::SetDoh {
                        req_offset: words[1],
                        req_len: words[2],
                        port,
                        ip,
                    },
                    6,
                )
            }
            OP_NET_STATS => (Self::NetStats, 1),
            OP_HTTPS_STREAM_START => {
                if words[2] == 0 {
                    return Err(WireError::Invalid);
                }
                let (port, method, has_ip) = unpack_https_meta(words[4])?;
                let ip = if has_ip {
                    Some(unpack_ipv4(words[3]).ok_or(WireError::Invalid)?)
                } else {
                    if words[3] != 0 {
                        return Err(WireError::Invalid);
                    }
                    None
                };
                (
                    Self::HttpsStreamStart {
                        req_offset: words[1],
                        req_len: words[2],
                        ip,
                        port,
                        method,
                        now_unix_secs: words[5],
                    },
                    6,
                )
            }
            OP_HTTPS_STREAM_POLL => {
                if words[1] == 0 || words[3] == 0 {
                    return Err(WireError::Invalid);
                }
                (
                    Self::HttpsStreamPoll {
                        stream_id: words[1],
                        out_offset: words[2],
                        out_cap: words[3],
                    },
                    4,
                )
            }
            OP_TCP_LISTEN..=OP_TCP_CLOSE => crate::tcp_server::decode_tcp_request(words)?,
            _ => return Err(WireError::Invalid),
        };
        if words[trailing_start..].iter().any(|&w| w != 0) {
            return Err(WireError::Invalid);
        }
        Ok(req)
    }
}

/// Decoded 64-byte IPC reply from `net-srv`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reply {
    pub status: u64,
    pub w1: u64,
    pub w2: u64,
    pub w3: u64,
    pub w4: u64,
    pub w5: u64,
    pub w6: u64,
}

impl Reply {
    pub const fn ok() -> Self {
        Self {
            status: STATUS_OK,
            w1: 0,
            w2: 0,
            w3: 0,
            w4: 0,
            w5: 0,
            w6: 0,
        }
    }

    pub const fn error(status: u64) -> Self {
        Self {
            status,
            w1: 0,
            w2: 0,
            w3: 0,
            w4: 0,
            w5: 0,
            w6: 0,
        }
    }

    pub const fn attached(mapped_bytes: u64) -> Self {
        Self {
            status: STATUS_OK,
            w1: mapped_bytes,
            w2: 0,
            w3: 0,
            w4: 0,
            w5: 0,
            w6: 0,
        }
    }

    pub const fn trust_set(ca_bytes: u64, now_unix_secs: u64) -> Self {
        Self {
            status: STATUS_OK,
            w1: ca_bytes,
            w2: now_unix_secs,
            w3: 0,
            w4: 0,
            w5: 0,
            w6: 0,
        }
    }

    pub const fn egress_allowed(rule_count: u64) -> Self {
        Self {
            status: STATUS_OK,
            w1: rule_count,
            w2: 0,
            w3: 0,
            w4: 0,
            w5: 0,
            w6: 0,
        }
    }

    pub const fn dns_resolved(ip: [u8; 4]) -> Self {
        Self {
            status: STATUS_OK,
            w1: pack_ipv4(ip),
            w2: 0,
            w3: 0,
            w4: 0,
            w5: 0,
            w6: 0,
        }
    }

    pub const fn dns_aaaa_resolved(ip: [u8; 16]) -> Self {
        let (lo, hi) = pack_ipv6(ip);
        Self {
            status: STATUS_OK,
            w1: lo,
            w2: hi,
            w3: 0,
            w4: 0,
            w5: 0,
            w6: 0,
        }
    }

    pub const fn ipv6_info(global: Option<[u8; 16]>, gateway: Option<[u8; 16]>) -> Self {
        let (glo, ghi) = match global {
            Some(ip) => pack_ipv6(ip),
            None => (0, 0),
        };
        let (gwlo, gwhi) = match gateway {
            Some(ip) => pack_ipv6(ip),
            None => (0, 0),
        };
        let flags = (global.is_some() as u64) | ((gateway.is_some() as u64) << 1);
        Self {
            status: STATUS_OK,
            w1: glo,
            w2: ghi,
            w3: gwlo,
            w4: gwhi,
            w5: flags,
            w6: 0,
        }
    }

    pub const fn ping6_ok(rtt_ticks: u64, bytes: u64) -> Self {
        Self {
            status: STATUS_OK,
            w1: rtt_ticks,
            w2: bytes,
            w3: 0,
            w4: 0,
            w5: 0,
            w6: 0,
        }
    }

    pub const fn ws_ok(opcode: u64, payload_len: u64) -> Self {
        Self {
            status: STATUS_OK,
            w1: opcode,
            w2: payload_len,
            w3: 0,
            w4: 0,
            w5: 0,
            w6: 0,
        }
    }

    pub const fn ntp_ok(unix_secs: u64, unix_nanos: u32, stratum: u8) -> Self {
        Self {
            status: STATUS_OK,
            w1: unix_secs,
            w2: unix_nanos as u64,
            w3: stratum as u64,
            w4: 0,
            w5: 0,
            w6: 0,
        }
    }

    pub const fn https_ok(http_status: u64, body_len: u64) -> Self {
        Self::https_ok_meta(http_status, body_len, false, false)
    }

    pub const fn https_ok_meta(http_status: u64, body_len: u64, is_h2: bool, reused: bool) -> Self {
        let meta = (if is_h2 { 2u64 } else { 1u64 }) | ((reused as u64) << 8);
        Self {
            status: STATUS_OK,
            w1: http_status,
            w2: body_len,
            w3: meta,
            w4: 0,
            w5: 0,
            w6: 0,
        }
    }

    pub const fn https_stream_started(http_status: u64, stream_id: u64, is_h2: bool) -> Self {
        Self {
            status: STATUS_OK,
            w1: http_status,
            w2: stream_id,
            w3: if is_h2 { 2 } else { 1 },
            w4: 0,
            w5: 0,
            w6: 0,
        }
    }

    pub const fn https_stream_chunk(bytes_written: u64, done: bool) -> Self {
        Self {
            status: STATUS_OK,
            w1: bytes_written,
            w2: done as u64,
            w3: 0,
            w4: 0,
            w5: 0,
            w6: 0,
        }
    }

    pub const fn doh_set(enabled: bool) -> Self {
        Self {
            status: STATUS_OK,
            w1: enabled as u64,
            w2: 0,
            w3: 0,
            w4: 0,
            w5: 0,
            w6: 0,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub const fn net_stats(
        h2_requests: u64,
        h1_requests: u64,
        pool_hits: u64,
        pool_misses: u64,
        pool_active: u64,
        doh_enabled: bool,
        doh_queries: u64,
        dns_cache_entries: u64,
        dns_cache_hits: u64,
    ) -> Self {
        Self {
            status: STATUS_OK,
            w1: (h2_requests & 0xFFFF_FFFF) | ((h1_requests & 0xFFFF_FFFF) << 32),
            w2: (pool_hits & 0xFFFF_FFFF) | ((pool_misses & 0xFFFF_FFFF) << 32),
            w3: (pool_active & 0xFFFF_FFFF) | ((doh_enabled as u64) << 32),
            w4: doh_queries,
            w5: dns_cache_entries,
            w6: dns_cache_hits,
        }
    }

    pub const fn egress_list(bytes_len: u64, dns_entries: u64, dns_hits: u64) -> Self {
        Self {
            status: STATUS_OK,
            w1: bytes_len,
            w2: dns_entries,
            w3: dns_hits,
            w4: 0,
            w5: 0,
            w6: 0,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub const fn info(
        mac: [u8; 6],
        ip: [u8; 4],
        netmask: [u8; 4],
        rules: u64,
        anchors: u64,
        gateway: [u8; 4],
        dns_server: [u8; 4],
        dhcp_acquired: bool,
    ) -> Self {
        Self {
            status: STATUS_OK,
            w1: pack_mac(mac),
            w2: pack_ipv4(ip),
            w3: rules,
            w4: anchors,
            w5: pack_ipv4(gateway) | (pack_ipv4(dns_server) << 32),
            w6: (dhcp_acquired as u64) | (pack_ipv4(netmask) << 32),
        }
    }

    pub fn encode(self) -> [u8; 64] {
        runtime::encode([
            self.status,
            self.w1,
            self.w2,
            self.w3,
            self.w4,
            self.w5,
            self.w6,
            0,
        ])
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let words = runtime::decode(bytes).map_err(|_| WireError::Size)?;
        if words[7] != 0 {
            return Err(WireError::Invalid);
        }
        Ok(Self {
            status: words[0],
            w1: words[1],
            w2: words[2],
            w3: words[3],
            w4: words[4],
            w5: words[5],
            w6: words[6],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_request_reply_and_https_payload_round_trip() {
        let cases = [
            Request::AttachVmo {
                handle: 0x0200_0001,
                bytes: 65_536,
            },
            Request::SetTrust {
                ca_offset: 0,
                ca_len: 512,
                now_unix_secs: 1_780_272_000,
            },
            Request::AllowEgress {
                host_offset: 0,
                host_len: 19,
                protocol: Protocol::Https,
                port: 8443,
                ip: Some([10, 0, 2, 2]),
            },
            Request::AllowEgress {
                host_offset: 0,
                host_len: 0,
                protocol: Protocol::Udp,
                port: 5353,
                ip: Some([10, 0, 2, 2]),
            },
            Request::ClearEgress,
            Request::DnsResolve {
                host_offset: 64,
                host_len: 19,
                dns_ip: [10, 0, 2, 2],
                dns_port: 5353,
            },
            Request::HttpsRequest {
                req_offset: 0,
                req_len: 128,
                out_offset: 32_768,
                out_cap: 32_768,
                ip: Some([10, 0, 2, 2]),
                port: 8443,
                method: HttpMethod::Post,
                has_headers: false,
                now_unix_secs: 1_780_272_000,
            },
            Request::HttpsRequest {
                req_offset: 0,
                req_len: 64,
                out_offset: 32_768,
                out_cap: 32_768,
                ip: None,
                port: 443,
                method: HttpMethod::Get,
                has_headers: true,
                now_unix_secs: 0,
            },
            Request::Info,
            Request::Exit,
            Request::NtpQuery {
                server_ip: [10, 0, 2, 2],
                server_port: 123,
            },
            Request::SetStatic {
                ip: [192, 168, 1, 50],
                netmask: [255, 255, 255, 0],
                gateway: [192, 168, 1, 1],
                dns: [1, 1, 1, 1],
            },
            Request::DhcpRenew,
            Request::Ipv6Info,
            Request::Ping6 {
                dst_ip: [0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            },
            Request::HttpsV6Request {
                req_offset: 0,
                req_len: 96,
                out_offset: 32_768,
                out_cap: 32_768,
                port: 8443,
                method: HttpMethod::Get,
                now_unix_secs: 1_780_272_000,
            },
        ];

        for req in cases {
            assert_eq!(Request::decode(&req.encode()), Ok(req));
        }

        let replies = [
            Reply::ok(),
            Reply::error(STATUS_EGRESS_DENIED),
            Reply::attached(65_536),
            Reply::trust_set(450, 1_780_272_000),
            Reply::egress_allowed(3),
            Reply::dns_resolved([10, 0, 2, 2]),
            Reply::ntp_ok(1_780_272_000, 500_000_000, 1),
            Reply::https_ok(200, 42),
            Reply::ipv6_info(
                Some([0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 15]),
                Some([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
            ),
            Reply::ping6_ok(4, 12),
            Reply::info(
                [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
                [10, 0, 2, 15],
                [255, 255, 255, 0],
                2,
                1,
                [10, 0, 2, 2],
                [10, 0, 2, 3],
                true,
            ),
        ];
        for rep in replies {
            assert_eq!(Reply::decode(&rep.encode()), Ok(rep));
        }

        assert_eq!(unpack_ipv4(pack_ipv4([10, 0, 2, 15])), Some([10, 0, 2, 15]));
        assert_eq!(unpack_ipv4(1u64 << 32), None);
        assert_eq!(
            unpack_mac(pack_mac([0x52, 0x54, 0x00, 0x12, 0x34, 0x56])),
            [0x52, 0x54, 0x00, 0x12, 0x34, 0x56]
        );
        assert_eq!(status_detail(STATUS_EGRESS_DENIED), "egress_denied");
        assert_eq!(status_detail(STATUS_DNS_NXDOMAIN), "dns_nxdomain");
        assert_eq!(status_detail(STATUS_CERT_EXPIRED), "cert_expired");
        assert_eq!(status_detail(STATUS_HOSTNAME_MISMATCH), "hostname_mismatch");
        assert_eq!(status_detail(STATUS_UNTRUSTED_CA), "untrusted_ca");
        assert_eq!(status_detail(STATUS_REDIRECT_BLOCKED), "redirect_blocked");

        let encoded =
            encode_https_payload("model.rustic.test", "/v1/plan", br#"{"ok":true}"#).unwrap();
        let decoded = decode_https_payload(&encoded).unwrap();
        assert_eq!(decoded.host, "model.rustic.test");
        assert_eq!(decoded.path, "/v1/plan");
        assert_eq!(decoded.body, br#"{"ok":true}"#);

        // Reject trailing bytes and malformed frames.
        let mut with_extra = encoded.clone();
        with_extra.push(0);
        assert_eq!(decode_https_payload(&with_extra), Err(STATUS_INVALID));
        assert_eq!(Request::decode(&[0u8; 63]), Err(WireError::Size));
        assert_eq!(Request::decode(&[0u8; 64]), Err(WireError::Invalid));
        let mut padded = Request::Exit.encode();
        padded[8] = 1;
        assert_eq!(Request::decode(&padded), Err(WireError::Invalid));
    }
}
