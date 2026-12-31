// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` IPv6 core wire codecs (RFC 8200), ICMPv6 Echo (RFC 4443),
//! Neighbor Discovery Protocol NS/NA (RFC 4861), UDPv6 (RFC 8200 §8.1), and
//! canonical RFC 5952 address parsing/formatting.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::error::NetError;
use crate::frame::{
    IP_PROTO_TCP, IP_PROTO_UDP, TCP_MIN_HEADER_LEN, TcpHeader, UDP_HEADER_LEN, UdpHeader,
    accumulate_checksum, finish_checksum,
};

/// EtherType for IPv6 packets.
pub const ETH_TYPE_IPV6: u16 = 0x86DD;
/// Fixed IPv6 base header length in bytes (RFC 8200 §3).
pub const IPV6_HEADER_LEN: usize = 40;
/// Default IPv6 Hop Limit used on transmitted unicast packets.
pub const IPV6_DEFAULT_HOP_LIMIT: u8 = 64;
/// Mandatory IPv6 Hop Limit for RFC 4861 Neighbor Discovery packets.
pub const NDP_HOP_LIMIT: u8 = 255;

/// IPv6 Next Header value for ICMPv6 (RFC 4443).
pub const IP_PROTO_ICMPV6: u8 = 58;
/// ICMPv6 Echo Request type.
pub const ICMPV6_ECHO_REQUEST: u8 = 128;
/// ICMPv6 Echo Reply type.
pub const ICMPV6_ECHO_REPLY: u8 = 129;
/// ICMPv6 Router Solicitation type (RFC 4861 §4.1).
pub const ICMPV6_ROUTER_SOLICIT: u8 = 133;
/// ICMPv6 Router Advertisement type (RFC 4861 §4.2).
pub const ICMPV6_ROUTER_ADVERT: u8 = 134;
/// ICMPv6 Neighbor Solicitation type (RFC 4861 §4.3).
pub const ICMPV6_NEIGHBOR_SOLICIT: u8 = 135;
/// ICMPv6 Neighbor Advertisement type (RFC 4861 §4.4).
pub const ICMPV6_NEIGHBOR_ADVERT: u8 = 136;

/// NDP Option Type: Source Link-Layer Address.
pub const NDP_OPT_SRC_LINK_ADDR: u8 = 1;
/// NDP Option Type: Target Link-Layer Address.
pub const NDP_OPT_TGT_LINK_ADDR: u8 = 2;
/// NDP Option Type: Prefix Information (RFC 4861 §4.6.2).
pub const NDP_OPT_PREFIX_INFO: u8 = 3;
/// Prefix Information Flag: On-Link (`L`).
pub const NDP_PREFIX_FLAG_ON_LINK: u8 = 0x80;
/// Prefix Information Flag: Autonomous address-configuration (`A`, SLAAC RFC 4862).
pub const NDP_PREFIX_FLAG_AUTONOMOUS: u8 = 0x40;

/// NDP Neighbor Advertisement Router flag (`R`).
pub const NDP_FLAG_ROUTER: u32 = 0x8000_0000;
/// NDP Neighbor Advertisement Solicited flag (`S`).
pub const NDP_FLAG_SOLICITED: u32 = 0x4000_0000;
/// NDP Neighbor Advertisement Override flag (`O`).
pub const NDP_FLAG_OVERRIDE: u32 = 0x2000_0000;

/// IPv6 unspecified address (`::`).
pub const IPV6_UNSPECIFIED: [u8; 16] = [0u8; 16];
/// IPv6 all-nodes link-local multicast (`ff02::1`).
pub const IPV6_ALL_NODES_MULTICAST: [u8; 16] =
    [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01];
/// IPv6 all-routers link-local multicast (`ff02::2`).
pub const IPV6_ALL_ROUTERS_MULTICAST: [u8; 16] =
    [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02];

/// Decoded IPv6 40-byte base header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv6Header {
    pub traffic_class: u8,
    pub flow_label: u32,
    pub payload_len: u16,
    pub next_header: u8,
    pub hop_limit: u8,
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
}

/// Decoded ICMPv6 Echo Request or Echo Reply packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Icmpv6Echo {
    pub icmp_type: u8,
    pub code: u8,
    pub identifier: u16,
    pub sequence: u16,
    pub payload: Vec<u8>,
}

/// Decoded RFC 4861 Neighbor Solicitation message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NdpNeighborSolicit {
    pub target: [u8; 16],
    pub src_mac: Option<[u8; 6]>,
}

/// Decoded RFC 4861 Neighbor Advertisement message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NdpNeighborAdvert {
    pub flags: u32,
    pub target: [u8; 16],
    pub tgt_mac: Option<[u8; 6]>,
}

/// Decoded RFC 4861 Router Advertisement message (with optional SLAAC `/64` prefix).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NdpRouterAdvert {
    pub cur_hop_limit: u8,
    pub flags: u8,
    pub router_lifetime: u16,
    pub src_mac: Option<[u8; 6]>,
    pub slaac_prefix64: Option<[u8; 8]>,
}

/// Derives an RFC 4291 EUI-64 link-local IPv6 address (`fe80::/64`) from a 6-byte Ethernet MAC.
pub const fn link_local_from_mac(mac: [u8; 6]) -> [u8; 16] {
    slaac_address_from_prefix([0xfe, 0x80, 0, 0, 0, 0, 0, 0], mac)
}

/// Derives an RFC 4862 SLAAC unicast IPv6 address from a `/64` prefix and 6-byte Ethernet MAC.
pub const fn slaac_address_from_prefix(prefix64: [u8; 8], mac: [u8; 6]) -> [u8; 16] {
    [
        prefix64[0],
        prefix64[1],
        prefix64[2],
        prefix64[3],
        prefix64[4],
        prefix64[5],
        prefix64[6],
        prefix64[7],
        mac[0] ^ 0x02,
        mac[1],
        mac[2],
        0xff,
        0xfe,
        mac[3],
        mac[4],
        mac[5],
    ]
}

/// Derives the RFC 4291 solicited-node multicast IPv6 address (`ff02::1:ffXX:XXXX`) for `target`.
pub const fn solicited_node_multicast_ip(target: [u8; 16]) -> [u8; 16] {
    [
        0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0xff, target[13], target[14], target[15],
    ]
}

/// Maps an IPv6 multicast address onto its RFC 2464 Ethernet multicast MAC (`33:33:xx:xx:xx:xx`).
pub const fn multicast_mac_for_ipv6(dst_ip: [u8; 16]) -> [u8; 6] {
    [0x33, 0x33, dst_ip[12], dst_ip[13], dst_ip[14], dst_ip[15]]
}

/// Returns `true` when `ip` lies in the IPv6 multicast prefix (`ff00::/8`).
pub const fn is_ipv6_multicast(ip: [u8; 16]) -> bool {
    ip[0] == 0xff
}

/// Returns `true` when `mac` is an RFC 2464 IPv6 multicast Ethernet address (`33:33:...`).
pub const fn is_ipv6_multicast_mac(mac: [u8; 6]) -> bool {
    mac[0] == 0x33 && mac[1] == 0x33
}

/// Parses a standard RFC 4291 / RFC 5952 IPv6 address literal (including `::` compression).
pub fn parse_ipv6_literal(text: &str) -> Option<[u8; 16]> {
    if text.is_empty() || text.len() > 39 {
        return None;
    }
    let mut parts = text.split("::");
    let left_str = parts.next()?;
    let right_str = parts.next();
    if parts.next().is_some() {
        // At most one `::` compression allowed.
        return None;
    }

    let parse_groups = |s: &str| -> Option<Vec<u16>> {
        if s.is_empty() {
            return Some(Vec::new());
        }
        let mut groups = Vec::new();
        for seg in s.split(':') {
            if seg.is_empty() || seg.len() > 4 {
                return None;
            }
            if !seg.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            groups.push(u16::from_str_radix(seg, 16).ok()?);
        }
        Some(groups)
    };

    let mut groups = [0u16; 8];
    match right_str {
        None => {
            let left = parse_groups(left_str)?;
            if left.len() != 8 {
                return None;
            }
            groups.copy_from_slice(&left);
        }
        Some(right_s) => {
            let left = parse_groups(left_str)?;
            let right = parse_groups(right_s)?;
            if left.len() + right.len() > 7 {
                // `::` must elide at least one zero group.
                return None;
            }
            for (i, &g) in left.iter().enumerate() {
                groups[i] = g;
            }
            let right_start = 8 - right.len();
            for (i, &g) in right.iter().enumerate() {
                groups[right_start + i] = g;
            }
        }
    }

    let mut out = [0u8; 16];
    for (i, g) in groups.into_iter().enumerate() {
        let b = g.to_be_bytes();
        out[i * 2] = b[0];
        out[i * 2 + 1] = b[1];
    }
    Some(out)
}

/// Formats an IPv6 address according to RFC 5952 canonical lowercase zero-compression rules.
pub fn format_ipv6(ip: [u8; 16]) -> String {
    let mut groups = [0u16; 8];
    for (i, slot) in groups.iter_mut().enumerate() {
        *slot = u16::from_be_bytes([ip[i * 2], ip[i * 2 + 1]]);
    }

    // Find the longest run of consecutive zero groups of length >= 2 (leftmost tie-break).
    let mut best_start = 0usize;
    let mut best_len = 0usize;
    let mut i = 0usize;
    while i < 8 {
        if groups[i] == 0 {
            let start = i;
            while i < 8 && groups[i] == 0 {
                i += 1;
            }
            let run = i - start;
            if run >= 2 && run > best_len {
                best_start = start;
                best_len = run;
            }
        } else {
            i += 1;
        }
    }

    let mut out = String::new();
    let mut idx = 0usize;
    while idx < 8 {
        if best_len >= 2 && idx == best_start {
            out.push_str("::");
            idx += best_len;
            continue;
        }
        if !out.is_empty() && !out.ends_with("::") {
            out.push(':');
        }
        out.push_str(&format!("{:x}", groups[idx]));
        idx += 1;
    }
    out
}

/// Computes the RFC 8200 §8.1 IPv6 pseudo-header + upper-layer checksum (ICMPv6 / UDPv6 / TCPv6).
pub fn ipv6_transport_checksum(
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    next_header: u8,
    payload: &[u8],
) -> u16 {
    let len_bytes = (payload.len() as u32).to_be_bytes();
    let tail = [
        len_bytes[0],
        len_bytes[1],
        len_bytes[2],
        len_bytes[3],
        0,
        0,
        0,
        next_header,
    ];
    let sum = accumulate_checksum(0, &src_ip);
    let sum = accumulate_checksum(sum, &dst_ip);
    let sum = accumulate_checksum(sum, &tail);
    let sum = accumulate_checksum(sum, payload);
    finish_checksum(sum)
}

/// Encodes a 40-byte IPv6 base header followed by `payload`.
pub fn encode_ipv6(
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    next_header: u8,
    hop_limit: u8,
    payload: &[u8],
) -> Result<Vec<u8>, NetError> {
    let payload_len = u16::try_from(payload.len()).map_err(|_| NetError::Invalid)?;
    let mut out = Vec::with_capacity(IPV6_HEADER_LEN + payload.len());
    let mut hdr = [0u8; IPV6_HEADER_LEN];
    hdr[0] = 0x60; // Version = 6, Traffic Class = 0, Flow Label = 0
    hdr[4..6].copy_from_slice(&payload_len.to_be_bytes());
    hdr[6] = next_header;
    hdr[7] = hop_limit;
    hdr[8..24].copy_from_slice(&src_ip);
    hdr[24..40].copy_from_slice(&dst_ip);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Parses and validates an IPv6 packet, returning `(header, payload)` with any trailing
/// Ethernet padding trimmed.
pub fn parse_ipv6(bytes: &[u8]) -> Result<(Ipv6Header, &[u8]), NetError> {
    if bytes.len() < IPV6_HEADER_LEN {
        return Err(NetError::Invalid);
    }
    let version = bytes[0] >> 4;
    if version != 6 {
        return Err(NetError::Invalid);
    }
    let traffic_class = ((bytes[0] & 0x0f) << 4) | (bytes[1] >> 4);
    let flow_label =
        ((u32::from(bytes[1] & 0x0f)) << 16) | (u32::from(bytes[2]) << 8) | u32::from(bytes[3]);
    let payload_len = u16::from_be_bytes([bytes[4], bytes[5]]);
    let payload_end = IPV6_HEADER_LEN
        .checked_add(usize::from(payload_len))
        .ok_or(NetError::Invalid)?;
    if payload_end > bytes.len() {
        return Err(NetError::Invalid);
    }
    let next_header = bytes[6];
    let hop_limit = bytes[7];
    let mut src_ip = [0u8; 16];
    let mut dst_ip = [0u8; 16];
    src_ip.copy_from_slice(&bytes[8..24]);
    dst_ip.copy_from_slice(&bytes[24..40]);
    Ok((
        Ipv6Header {
            traffic_class,
            flow_label,
            payload_len,
            next_header,
            hop_limit,
            src_ip,
            dst_ip,
        },
        &bytes[IPV6_HEADER_LEN..payload_end],
    ))
}

/// Encodes a UDPv6 datagram with its mandatory RFC 8200 §8.1 IPv6 pseudo-header checksum.
pub fn encode_udp_v6(
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Result<Vec<u8>, NetError> {
    let total_usize = UDP_HEADER_LEN
        .checked_add(payload.len())
        .ok_or(NetError::Invalid)?;
    let total = u16::try_from(total_usize).map_err(|_| NetError::Invalid)?;
    let mut out = Vec::with_capacity(total_usize);
    out.extend_from_slice(&src_port.to_be_bytes());
    out.extend_from_slice(&dst_port.to_be_bytes());
    out.extend_from_slice(&total.to_be_bytes());
    out.extend_from_slice(&[0u8, 0u8]);
    out.extend_from_slice(payload);
    let mut csum = ipv6_transport_checksum(src_ip, dst_ip, IP_PROTO_UDP, &out);
    if csum == 0 {
        csum = 0xffff;
    }
    out[6..8].copy_from_slice(&csum.to_be_bytes());
    Ok(out)
}

/// Parses and validates a UDPv6 datagram. Per RFC 8200 §8.1, a zero UDP checksum over IPv6
/// is strictly invalid and MUST be discarded.
pub fn parse_udp_v6(
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    bytes: &[u8],
) -> Result<(UdpHeader, &[u8]), NetError> {
    if bytes.len() < UDP_HEADER_LEN {
        return Err(NetError::Invalid);
    }
    let src_port = u16::from_be_bytes([bytes[0], bytes[1]]);
    let dst_port = u16::from_be_bytes([bytes[2], bytes[3]]);
    let length = u16::from_be_bytes([bytes[4], bytes[5]]);
    let checksum = u16::from_be_bytes([bytes[6], bytes[7]]);
    let len_usize = usize::from(length);
    if len_usize < UDP_HEADER_LEN || len_usize > bytes.len() || checksum == 0 {
        return Err(NetError::Invalid);
    }
    if ipv6_transport_checksum(src_ip, dst_ip, IP_PROTO_UDP, &bytes[..len_usize]) != 0 {
        return Err(NetError::Invalid);
    }
    Ok((
        UdpHeader {
            src_port,
            dst_port,
            length,
            checksum,
        },
        &bytes[UDP_HEADER_LEN..len_usize],
    ))
}

/// Encodes a TCP segment with optional 4-byte-aligned TCP options and its RFC 8200 §8.1
/// IPv6 pseudo-header checksum.
pub fn encode_tcp_v6_with_options(
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    header: &TcpHeader,
    options: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>, NetError> {
    if options.len() > 40 || !options.len().is_multiple_of(4) {
        return Err(NetError::Invalid);
    }
    let header_len = TCP_MIN_HEADER_LEN + options.len();
    let total_usize = header_len
        .checked_add(payload.len())
        .ok_or(NetError::Invalid)?;
    if total_usize > usize::from(u16::MAX) {
        return Err(NetError::Invalid);
    }
    let mut out = Vec::with_capacity(total_usize);
    out.extend_from_slice(&header.src_port.to_be_bytes());
    out.extend_from_slice(&header.dst_port.to_be_bytes());
    out.extend_from_slice(&header.seq.to_be_bytes());
    out.extend_from_slice(&header.ack.to_be_bytes());
    out.push(((header_len / 4) as u8) << 4);
    out.push(header.flags);
    out.extend_from_slice(&header.window.to_be_bytes());
    out.extend_from_slice(&[0u8, 0u8]);
    out.extend_from_slice(&header.urgent_ptr.to_be_bytes());
    out.extend_from_slice(options);
    out.extend_from_slice(payload);
    let csum = ipv6_transport_checksum(src_ip, dst_ip, IP_PROTO_TCP, &out);
    out[16..18].copy_from_slice(&csum.to_be_bytes());
    Ok(out)
}

/// Encodes a 20-byte-header TCP segment with its RFC 8200 §8.1 IPv6 pseudo-header checksum.
pub fn encode_tcp_v6(
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    header: &TcpHeader,
    payload: &[u8],
) -> Result<Vec<u8>, NetError> {
    encode_tcp_v6_with_options(src_ip, dst_ip, header, &[], payload)
}

/// Parses and validates a TCP segment over IPv6 (header length, options skip, and IPv6 checksum).
pub fn parse_tcp_v6(
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    bytes: &[u8],
) -> Result<(TcpHeader, &[u8]), NetError> {
    if bytes.len() < TCP_MIN_HEADER_LEN {
        return Err(NetError::Invalid);
    }
    let data_offset = usize::from(bytes[12] >> 4) * 4;
    if data_offset < TCP_MIN_HEADER_LEN || data_offset > bytes.len() {
        return Err(NetError::Invalid);
    }
    if ipv6_transport_checksum(src_ip, dst_ip, IP_PROTO_TCP, bytes) != 0 {
        return Err(NetError::Invalid);
    }
    let src_port = u16::from_be_bytes([bytes[0], bytes[1]]);
    let dst_port = u16::from_be_bytes([bytes[2], bytes[3]]);
    let seq = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let ack = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let flags = bytes[13];
    let window = u16::from_be_bytes([bytes[14], bytes[15]]);
    let checksum = u16::from_be_bytes([bytes[16], bytes[17]]);
    let urgent_ptr = u16::from_be_bytes([bytes[18], bytes[19]]);
    Ok((
        TcpHeader {
            src_port,
            dst_port,
            seq,
            ack,
            flags,
            window,
            checksum,
            urgent_ptr,
        },
        &bytes[data_offset..],
    ))
}

/// Encodes an RFC 4861 Router Solicitation (`type = 133`) addressed to `ff02::2`.
pub fn encode_ndp_router_solicit(src_ip: [u8; 16], src_mac: Option<[u8; 6]>) -> Vec<u8> {
    let mut out = Vec::with_capacity(if src_mac.is_some() { 16 } else { 8 });
    out.push(ICMPV6_ROUTER_SOLICIT);
    out.push(0); // code
    out.extend_from_slice(&[0u8, 0u8]); // checksum placeholder
    out.extend_from_slice(&[0u8; 4]); // reserved
    if let Some(mac) = src_mac
        && src_ip != IPV6_UNSPECIFIED
    {
        out.push(NDP_OPT_SRC_LINK_ADDR);
        out.push(1);
        out.extend_from_slice(&mac);
    }
    let csum = ipv6_transport_checksum(src_ip, IPV6_ALL_ROUTERS_MULTICAST, IP_PROTO_ICMPV6, &out);
    out[2..4].copy_from_slice(&csum.to_be_bytes());
    out
}

/// Parses and validates an RFC 4861 Router Advertisement (`type = 134`, `hop_limit == 255`,
/// link-local source, valid checksum, optional Source Link-Layer Address & `/64` SLAAC Prefix).
pub fn parse_ndp_router_advert(
    hdr: &Ipv6Header,
    bytes: &[u8],
) -> Result<NdpRouterAdvert, NetError> {
    if hdr.hop_limit != NDP_HOP_LIMIT || bytes.len() < 16 {
        return Err(NetError::Invalid);
    }
    if hdr.src_ip[0] != 0xfe || (hdr.src_ip[1] & 0xc0) != 0x80 {
        // RFC 4861 §6.1.2: Router Advertisements MUST originate from a link-local address.
        return Err(NetError::Invalid);
    }
    if bytes[0] != ICMPV6_ROUTER_ADVERT || bytes[1] != 0 {
        return Err(NetError::Invalid);
    }
    if ipv6_transport_checksum(hdr.src_ip, hdr.dst_ip, IP_PROTO_ICMPV6, bytes) != 0 {
        return Err(NetError::Invalid);
    }
    let cur_hop_limit = bytes[4];
    let flags = bytes[5];
    let router_lifetime = u16::from_be_bytes([bytes[6], bytes[7]]);

    let options = &bytes[16..];
    let mut pos = 0usize;
    let mut src_mac = None;
    let mut slaac_prefix64 = None;
    while pos < options.len() {
        if pos + 2 > options.len() {
            return Err(NetError::Invalid);
        }
        let opt_type = options[pos];
        let opt_units = usize::from(options[pos + 1]);
        if opt_units == 0 {
            return Err(NetError::Invalid);
        }
        let opt_len = opt_units.checked_mul(8).ok_or(NetError::Invalid)?;
        let opt_end = pos.checked_add(opt_len).ok_or(NetError::Invalid)?;
        if opt_end > options.len() {
            return Err(NetError::Invalid);
        }
        match opt_type {
            NDP_OPT_SRC_LINK_ADDR if opt_len >= 8 => {
                let mut mac = [0u8; 6];
                mac.copy_from_slice(&options[pos + 2..pos + 8]);
                src_mac = Some(mac);
            }
            NDP_OPT_PREFIX_INFO if opt_len >= 32 => {
                let prefix_len = options[pos + 2];
                let pflags = options[pos + 3];
                if prefix_len == 64 && (pflags & NDP_PREFIX_FLAG_AUTONOMOUS) != 0 {
                    let mut p = [0u8; 8];
                    p.copy_from_slice(&options[pos + 16..pos + 24]);
                    // Ignore link-local fe80::/64 or multicast prefixes for global SLAAC.
                    if p[0] != 0xff && !(p[0] == 0xfe && (p[1] & 0xc0) == 0x80) {
                        slaac_prefix64.get_or_insert(p);
                    }
                }
            }
            _ => {}
        }
        pos = opt_end;
    }

    Ok(NdpRouterAdvert {
        cur_hop_limit,
        flags,
        router_lifetime,
        src_mac,
        slaac_prefix64,
    })
}

fn encode_icmpv6_echo(
    icmp_type: u8,
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    identifier: u16,
    sequence: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.push(icmp_type);
    out.push(0); // code
    out.extend_from_slice(&[0u8, 0u8]); // checksum placeholder
    out.extend_from_slice(&identifier.to_be_bytes());
    out.extend_from_slice(&sequence.to_be_bytes());
    out.extend_from_slice(payload);
    let csum = ipv6_transport_checksum(src_ip, dst_ip, IP_PROTO_ICMPV6, &out);
    out[2..4].copy_from_slice(&csum.to_be_bytes());
    out
}

/// Encodes an ICMPv6 Echo Request (`type = 128`) with valid IPv6 pseudo-header checksum.
pub fn encode_icmpv6_echo_request(
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    identifier: u16,
    sequence: u16,
    payload: &[u8],
) -> Vec<u8> {
    encode_icmpv6_echo(
        ICMPV6_ECHO_REQUEST,
        src_ip,
        dst_ip,
        identifier,
        sequence,
        payload,
    )
}

/// Encodes an ICMPv6 Echo Reply (`type = 129`) with valid IPv6 pseudo-header checksum.
pub fn encode_icmpv6_echo_reply(
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    identifier: u16,
    sequence: u16,
    payload: &[u8],
) -> Vec<u8> {
    encode_icmpv6_echo(
        ICMPV6_ECHO_REPLY,
        src_ip,
        dst_ip,
        identifier,
        sequence,
        payload,
    )
}

/// Parses and validates an ICMPv6 Echo Request or Echo Reply packet.
pub fn parse_icmpv6_echo(
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    bytes: &[u8],
) -> Result<Icmpv6Echo, NetError> {
    if bytes.len() < 8 {
        return Err(NetError::Invalid);
    }
    let icmp_type = bytes[0];
    let code = bytes[1];
    if (icmp_type != ICMPV6_ECHO_REQUEST && icmp_type != ICMPV6_ECHO_REPLY) || code != 0 {
        return Err(NetError::Invalid);
    }
    if ipv6_transport_checksum(src_ip, dst_ip, IP_PROTO_ICMPV6, bytes) != 0 {
        return Err(NetError::Invalid);
    }
    let identifier = u16::from_be_bytes([bytes[4], bytes[5]]);
    let sequence = u16::from_be_bytes([bytes[6], bytes[7]]);
    Ok(Icmpv6Echo {
        icmp_type,
        code,
        identifier,
        sequence,
        payload: bytes[8..].to_vec(),
    })
}

/// Encodes an RFC 4861 Neighbor Solicitation (`type = 135`) with optional Source Link-Layer Address option.
pub fn encode_ndp_neighbor_solicit(
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    target: [u8; 16],
    src_mac: Option<[u8; 6]>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(if src_mac.is_some() { 32 } else { 24 });
    out.push(ICMPV6_NEIGHBOR_SOLICIT);
    out.push(0); // code
    out.extend_from_slice(&[0u8, 0u8]); // checksum placeholder
    out.extend_from_slice(&[0u8; 4]); // reserved
    out.extend_from_slice(&target);
    if let Some(mac) = src_mac {
        out.push(NDP_OPT_SRC_LINK_ADDR);
        out.push(1); // length in 8-byte units
        out.extend_from_slice(&mac);
    }
    let csum = ipv6_transport_checksum(src_ip, dst_ip, IP_PROTO_ICMPV6, &out);
    out[2..4].copy_from_slice(&csum.to_be_bytes());
    out
}

/// Encodes an RFC 4861 Neighbor Advertisement (`type = 136`) with optional Target Link-Layer Address option.
pub fn encode_ndp_neighbor_advert(
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    flags: u32,
    target: [u8; 16],
    tgt_mac: Option<[u8; 6]>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(if tgt_mac.is_some() { 32 } else { 24 });
    out.push(ICMPV6_NEIGHBOR_ADVERT);
    out.push(0); // code
    out.extend_from_slice(&[0u8, 0u8]); // checksum placeholder
    out.extend_from_slice(&(flags & 0xe000_0000).to_be_bytes());
    out.extend_from_slice(&target);
    if let Some(mac) = tgt_mac {
        out.push(NDP_OPT_TGT_LINK_ADDR);
        out.push(1); // length in 8-byte units
        out.extend_from_slice(&mac);
    }
    let csum = ipv6_transport_checksum(src_ip, dst_ip, IP_PROTO_ICMPV6, &out);
    out[2..4].copy_from_slice(&csum.to_be_bytes());
    out
}

fn parse_ndp_link_addr_option(
    options: &[u8],
    expected_type: u8,
) -> Result<Option<[u8; 6]>, NetError> {
    let mut pos = 0usize;
    let mut found = None;
    while pos < options.len() {
        if pos + 2 > options.len() {
            return Err(NetError::Invalid);
        }
        let opt_type = options[pos];
        let opt_units = usize::from(options[pos + 1]);
        if opt_units == 0 {
            // RFC 4861 §7.1.1: length 0 MUST cause packet rejection.
            return Err(NetError::Invalid);
        }
        let opt_len = opt_units.checked_mul(8).ok_or(NetError::Invalid)?;
        let opt_end = pos.checked_add(opt_len).ok_or(NetError::Invalid)?;
        if opt_end > options.len() {
            return Err(NetError::Invalid);
        }
        if opt_type == expected_type && opt_len >= 8 {
            let mut mac = [0u8; 6];
            mac.copy_from_slice(&options[pos + 2..pos + 8]);
            found = Some(mac);
        }
        pos = opt_end;
    }
    Ok(found)
}

/// Parses and validates an RFC 4861 Neighbor Solicitation (`hop_limit == 255`, checksum, target not multicast).
pub fn parse_ndp_neighbor_solicit(
    hdr: &Ipv6Header,
    bytes: &[u8],
) -> Result<NdpNeighborSolicit, NetError> {
    if hdr.hop_limit != NDP_HOP_LIMIT || bytes.len() < 24 {
        return Err(NetError::Invalid);
    }
    if bytes[0] != ICMPV6_NEIGHBOR_SOLICIT || bytes[1] != 0 {
        return Err(NetError::Invalid);
    }
    if ipv6_transport_checksum(hdr.src_ip, hdr.dst_ip, IP_PROTO_ICMPV6, bytes) != 0 {
        return Err(NetError::Invalid);
    }
    let mut target = [0u8; 16];
    target.copy_from_slice(&bytes[8..24]);
    if is_ipv6_multicast(target) {
        return Err(NetError::Invalid);
    }
    let src_mac = parse_ndp_link_addr_option(&bytes[24..], NDP_OPT_SRC_LINK_ADDR)?;
    if hdr.src_ip == IPV6_UNSPECIFIED && src_mac.is_some() {
        return Err(NetError::Invalid);
    }
    Ok(NdpNeighborSolicit { target, src_mac })
}

/// Parses and validates an RFC 4861 Neighbor Advertisement (`hop_limit == 255`, checksum, target not multicast).
pub fn parse_ndp_neighbor_advert(
    hdr: &Ipv6Header,
    bytes: &[u8],
) -> Result<NdpNeighborAdvert, NetError> {
    if hdr.hop_limit != NDP_HOP_LIMIT || bytes.len() < 24 {
        return Err(NetError::Invalid);
    }
    if bytes[0] != ICMPV6_NEIGHBOR_ADVERT || bytes[1] != 0 {
        return Err(NetError::Invalid);
    }
    if ipv6_transport_checksum(hdr.src_ip, hdr.dst_ip, IP_PROTO_ICMPV6, bytes) != 0 {
        return Err(NetError::Invalid);
    }
    let flags = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let mut target = [0u8; 16];
    target.copy_from_slice(&bytes[8..24]);
    if is_ipv6_multicast(target) {
        return Err(NetError::Invalid);
    }
    if is_ipv6_multicast(hdr.dst_ip) && (flags & NDP_FLAG_SOLICITED) != 0 {
        return Err(NetError::Invalid);
    }
    let tgt_mac = parse_ndp_link_addr_option(&bytes[24..], NDP_OPT_TGT_LINK_ADDR)?;
    Ok(NdpNeighborAdvert {
        flags,
        target,
        tgt_mac,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_address_parsing_formatting_and_eui64() {
        let mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
        let ll = link_local_from_mac(mac);
        assert_eq!(format_ipv6(ll), "fe80::5054:ff:fe12:3456");
        assert_eq!(parse_ipv6_literal("fe80::5054:ff:fe12:3456"), Some(ll));
        assert_eq!(
            parse_ipv6_literal("::1"),
            Some([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
        );
        assert_eq!(
            format_ipv6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            "::1"
        );
        assert_eq!(parse_ipv6_literal("::"), Some([0u8; 16]));
        assert_eq!(format_ipv6([0u8; 16]), "::");
        assert_eq!(
            parse_ipv6_literal("2001:db8::1"),
            Some([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
        );
        assert_eq!(
            format_ipv6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            "2001:db8::1"
        );
        // Reject double `::`, overflowing groups, or non-hex
        assert_eq!(parse_ipv6_literal("2001::db8::1"), None);
        assert_eq!(parse_ipv6_literal("1:2:3:4:5:6:7:8:9"), None);
        assert_eq!(parse_ipv6_literal("2001:db8::zzzz"), None);

        let sn = solicited_node_multicast_ip(ll);
        assert_eq!(format_ipv6(sn), "ff02::1:ff12:3456");
        assert_eq!(
            multicast_mac_for_ipv6(sn),
            [0x33, 0x33, 0xff, 0x12, 0x34, 0x56]
        );
    }

    #[test]
    fn ipv6_udp_icmpv6_and_ndp_round_trip_and_security_checks() {
        let src = parse_ipv6_literal("fe80::1").unwrap();
        let dst = parse_ipv6_literal("fe80::2").unwrap();
        let mac = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc];

        // UDPv6 round-trip and RFC 8200 mandatory checksum check
        let udp = encode_udp_v6(src, dst, 50000, 53, b"dns-v6").unwrap();
        let pkt = encode_ipv6(src, dst, IP_PROTO_UDP, IPV6_DEFAULT_HOP_LIMIT, &udp).unwrap();
        let (hdr, body) = parse_ipv6(&pkt).unwrap();
        assert_eq!(hdr.next_header, IP_PROTO_UDP);
        let (uhdr, upayload) = parse_udp_v6(hdr.src_ip, hdr.dst_ip, body).unwrap();
        assert_eq!((uhdr.src_port, uhdr.dst_port), (50000, 53));
        assert_eq!(upayload, b"dns-v6");

        let mut zero_csum = udp.clone();
        zero_csum[6] = 0;
        zero_csum[7] = 0;
        assert_eq!(parse_udp_v6(src, dst, &zero_csum), Err(NetError::Invalid));

        // ICMPv6 Echo Request/Reply
        let echo_req = encode_icmpv6_echo_request(src, dst, 0x1234, 7, b"ping6");
        let parsed_echo = parse_icmpv6_echo(src, dst, &echo_req).unwrap();
        assert_eq!(parsed_echo.icmp_type, ICMPV6_ECHO_REQUEST);
        assert_eq!((parsed_echo.identifier, parsed_echo.sequence), (0x1234, 7));
        assert_eq!(parsed_echo.payload, b"ping6");

        // NDP Neighbor Solicitation & Advertisement (hop_limit == 255 enforced)
        let ns_dst = solicited_node_multicast_ip(dst);
        let ns = encode_ndp_neighbor_solicit(src, ns_dst, dst, Some(mac));
        let ns_pkt = encode_ipv6(src, ns_dst, IP_PROTO_ICMPV6, NDP_HOP_LIMIT, &ns).unwrap();
        let (ns_hdr, ns_body) = parse_ipv6(&ns_pkt).unwrap();
        let parsed_ns = parse_ndp_neighbor_solicit(&ns_hdr, ns_body).unwrap();
        assert_eq!(parsed_ns.target, dst);
        assert_eq!(parsed_ns.src_mac, Some(mac));

        // Reject NDP with hop_limit != 255 (off-link spoofing protection per RFC 4861)
        let bad_hop_pkt = encode_ipv6(src, ns_dst, IP_PROTO_ICMPV6, 64, &ns).unwrap();
        let (bad_hdr, bad_body) = parse_ipv6(&bad_hop_pkt).unwrap();
        assert_eq!(
            parse_ndp_neighbor_solicit(&bad_hdr, bad_body),
            Err(NetError::Invalid)
        );

        let na = encode_ndp_neighbor_advert(
            dst,
            src,
            NDP_FLAG_SOLICITED | NDP_FLAG_OVERRIDE,
            dst,
            Some(mac),
        );
        let na_pkt = encode_ipv6(dst, src, IP_PROTO_ICMPV6, NDP_HOP_LIMIT, &na).unwrap();
        let (na_hdr, na_body) = parse_ipv6(&na_pkt).unwrap();
        let parsed_na = parse_ndp_neighbor_advert(&na_hdr, na_body).unwrap();
        assert_eq!(parsed_na.target, dst);
        assert_eq!(parsed_na.tgt_mac, Some(mac));

        // TCPv6 round-trip & bad-checksum rejection
        let tcp_hdr = TcpHeader {
            src_port: 49152,
            dst_port: 443,
            seq: 1001,
            ack: 2002,
            flags: crate::frame::TCP_FLAG_ACK | crate::frame::TCP_FLAG_PSH,
            window: 32_768,
            checksum: 0,
            urgent_ptr: 0,
        };
        let seg = encode_tcp_v6(src, dst, &tcp_hdr, b"tls-v6").unwrap();
        let (parsed_tcp, tcp_body) = parse_tcp_v6(src, dst, &seg).unwrap();
        assert_eq!(
            (parsed_tcp.src_port, parsed_tcp.dst_port, parsed_tcp.seq),
            (49152, 443, 1001)
        );
        assert_eq!(tcp_body, b"tls-v6");
        let mut corrupt = seg.clone();
        corrupt[20] ^= 0xff;
        assert_eq!(parse_tcp_v6(src, dst, &corrupt), Err(NetError::Invalid));

        // Router Solicitation + Router Advertisement SLAAC `/64` parsing
        let rs = encode_ndp_router_solicit(src, Some(mac));
        assert_eq!(rs[0], ICMPV6_ROUTER_SOLICIT);
        assert_eq!(rs.len(), 16);

        let router_ll = parse_ipv6_literal("fe80::2").unwrap();
        let mut ra = Vec::new();
        ra.extend_from_slice(&[ICMPV6_ROUTER_ADVERT, 0, 0, 0, 64, 0, 0x07, 0x08]);
        ra.extend_from_slice(&[0u8; 8]); // reachable + retrans timers
        // Option 1: Source Link-Layer Address
        ra.push(NDP_OPT_SRC_LINK_ADDR);
        ra.push(1);
        ra.extend_from_slice(&mac);
        // Option 3: Prefix Information (`fec0::/64`, Autonomous + On-Link)
        ra.push(NDP_OPT_PREFIX_INFO);
        ra.push(4);
        ra.push(64);
        ra.push(NDP_PREFIX_FLAG_ON_LINK | NDP_PREFIX_FLAG_AUTONOMOUS);
        ra.extend_from_slice(&86_400u32.to_be_bytes());
        ra.extend_from_slice(&14_400u32.to_be_bytes());
        ra.extend_from_slice(&[0u8; 4]);
        ra.extend_from_slice(&[0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let ra_csum =
            ipv6_transport_checksum(router_ll, IPV6_ALL_NODES_MULTICAST, IP_PROTO_ICMPV6, &ra);
        ra[2..4].copy_from_slice(&ra_csum.to_be_bytes());
        let ra_pkt = encode_ipv6(
            router_ll,
            IPV6_ALL_NODES_MULTICAST,
            IP_PROTO_ICMPV6,
            NDP_HOP_LIMIT,
            &ra,
        )
        .unwrap();
        let (ra_hdr, ra_body) = parse_ipv6(&ra_pkt).unwrap();
        let parsed_ra = parse_ndp_router_advert(&ra_hdr, ra_body).unwrap();
        assert_eq!(parsed_ra.router_lifetime, 1800);
        assert_eq!(parsed_ra.src_mac, Some(mac));
        assert_eq!(
            parsed_ra.slaac_prefix64,
            Some([0xfe, 0xc0, 0, 0, 0, 0, 0, 0])
        );
        let slaac = slaac_address_from_prefix(parsed_ra.slaac_prefix64.unwrap(), mac);
        assert_eq!(format_ipv6(slaac), "fec0::5054:ff:feaa:bbcc");
    }
}
