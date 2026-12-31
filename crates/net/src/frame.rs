// SPDX-License-Identifier: Apache-2.0
//! Pure wire codecs and RFC 1071 checksums for Ethernet II, ARP, IPv4, UDP, and TCP.

use alloc::vec::Vec;

use crate::error::NetError;

/// Ethernet II header length in bytes (dst MAC + src MAC + EtherType).
pub const ETH_HEADER_LEN: usize = 14;
/// EtherType for IPv4 packets.
pub const ETH_TYPE_IPV4: u16 = 0x0800;
/// EtherType for ARP packets.
pub const ETH_TYPE_ARP: u16 = 0x0806;
/// Ethernet Layer-2 broadcast address.
pub const BROADCAST_MAC: [u8; 6] = [0xff; 6];

/// ARP over Ethernet + IPv4 payload length in bytes.
pub const ARP_LEN: usize = 28;
pub const ARP_HTYPE_ETHERNET: u16 = 1;
pub const ARP_OP_REQUEST: u16 = 1;
pub const ARP_OP_REPLY: u16 = 2;

/// Minimum IPv4 header length in bytes (IHL = 5).
pub const IPV4_MIN_HEADER_LEN: usize = 20;
/// Default IPv4 TTL used on transmitted packets.
pub const IPV4_DEFAULT_TTL: u8 = 64;
/// IPv4 protocol number for ICMP (RFC 792).
pub const IP_PROTO_ICMP: u8 = 1;
/// IPv4 protocol number for TCP.
pub const IP_PROTO_TCP: u8 = 6;
/// IPv4 protocol number for UDP.
pub const IP_PROTO_UDP: u8 = 17;

/// ICMPv4 header length in bytes (type + code + checksum + identifier + sequence).
pub const ICMP_HEADER_LEN: usize = 8;
/// ICMPv4 Echo Reply message type.
pub const ICMP_ECHO_REPLY: u8 = 0;
/// ICMPv4 Echo Request message type.
pub const ICMP_ECHO_REQUEST: u8 = 8;

/// UDP header length in bytes.
pub const UDP_HEADER_LEN: usize = 8;

/// Minimum TCP header length in bytes (data offset = 5).
pub const TCP_MIN_HEADER_LEN: usize = 20;
pub const TCP_FLAG_FIN: u8 = 0x01;
pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_FLAG_RST: u8 = 0x04;
pub const TCP_FLAG_PSH: u8 = 0x08;
pub const TCP_FLAG_ACK: u8 = 0x10;

/// Decoded Ethernet II frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EthernetHeader {
    pub dst_mac: [u8; 6],
    pub src_mac: [u8; 6],
    pub ethertype: u16,
}

/// Decoded ARP packet (Ethernet hardware, IPv4 protocol).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArpPacket {
    pub operation: u16,
    pub sender_mac: [u8; 6],
    pub sender_ip: [u8; 4],
    pub target_mac: [u8; 6],
    pub target_ip: [u8; 4],
}

/// Decoded IPv4 packet header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4Header {
    pub src_ip: [u8; 4],
    pub dst_ip: [u8; 4],
    pub protocol: u8,
    pub ttl: u8,
    pub identification: u16,
    pub total_len: u16,
}

/// Decoded ICMPv4 Echo Request / Echo Reply packet (RFC 792).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Icmpv4Echo {
    pub icmp_type: u8,
    pub identifier: u16,
    pub sequence: u16,
    pub payload: Vec<u8>,
}

/// Decoded UDP datagram header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub length: u16,
    pub checksum: u16,
}

/// Decoded or outgoing TCP segment header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TcpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub checksum: u16,
    pub urgent_ptr: u16,
}

/// Computes the RFC 1071 16-bit ones-complement Internet checksum over `data`.
pub fn internet_checksum(data: &[u8]) -> u16 {
    finish_checksum(accumulate_checksum(0, data))
}

/// Computes the IPv4 pseudo-header + transport segment checksum (UDP/TCP).
pub fn transport_checksum(src_ip: [u8; 4], dst_ip: [u8; 4], protocol: u8, segment: &[u8]) -> u16 {
    let seg_len = segment.len() as u16;
    let pseudo = [
        src_ip[0],
        src_ip[1],
        src_ip[2],
        src_ip[3],
        dst_ip[0],
        dst_ip[1],
        dst_ip[2],
        dst_ip[3],
        0,
        protocol,
        (seg_len >> 8) as u8,
        seg_len as u8,
    ];
    let sum = accumulate_checksum(0, &pseudo);
    let sum = accumulate_checksum(sum, segment);
    finish_checksum(sum)
}

pub(crate) fn accumulate_checksum(mut sum: u32, data: &[u8]) -> u32 {
    let (chunks, remainder) = data.as_chunks::<2>();
    for &chunk in chunks {
        let word = u16::from_be_bytes(chunk);
        sum = sum.wrapping_add(u32::from(word));
    }
    if let Some(&odd) = remainder.first() {
        sum = sum.wrapping_add(u32::from(odd) << 8);
    }
    sum
}

pub(crate) fn finish_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff).wrapping_add(sum >> 16);
    }
    !(sum as u16)
}

/// Encodes an Ethernet II frame (`dst_mac || src_mac || ethertype || payload`).
pub fn encode_ethernet(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    ethertype: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(ETH_HEADER_LEN + payload.len());
    out.extend_from_slice(&dst_mac);
    out.extend_from_slice(&src_mac);
    out.extend_from_slice(&ethertype.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Parses an Ethernet II frame header and returns `(header, payload)`.
pub fn parse_ethernet(frame: &[u8]) -> Result<(EthernetHeader, &[u8]), NetError> {
    if frame.len() < ETH_HEADER_LEN {
        return Err(NetError::Invalid);
    }
    let mut dst_mac = [0u8; 6];
    let mut src_mac = [0u8; 6];
    dst_mac.copy_from_slice(&frame[0..6]);
    src_mac.copy_from_slice(&frame[6..12]);
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    Ok((
        EthernetHeader {
            dst_mac,
            src_mac,
            ethertype,
        },
        &frame[ETH_HEADER_LEN..],
    ))
}

/// Encodes a 28-byte ARP request payload for `target_ip`.
pub fn encode_arp_request(
    sender_mac: [u8; 6],
    sender_ip: [u8; 4],
    target_ip: [u8; 4],
) -> [u8; ARP_LEN] {
    encode_arp_raw(ARP_OP_REQUEST, sender_mac, sender_ip, [0; 6], target_ip)
}

/// Encodes a 28-byte ARP reply payload addressed to `(target_mac, target_ip)`.
pub fn encode_arp_reply(
    sender_mac: [u8; 6],
    sender_ip: [u8; 4],
    target_mac: [u8; 6],
    target_ip: [u8; 4],
) -> [u8; ARP_LEN] {
    encode_arp_raw(ARP_OP_REPLY, sender_mac, sender_ip, target_mac, target_ip)
}

fn encode_arp_raw(
    operation: u16,
    sender_mac: [u8; 6],
    sender_ip: [u8; 4],
    target_mac: [u8; 6],
    target_ip: [u8; 4],
) -> [u8; ARP_LEN] {
    let mut out = [0u8; ARP_LEN];
    out[0..2].copy_from_slice(&ARP_HTYPE_ETHERNET.to_be_bytes());
    out[2..4].copy_from_slice(&ETH_TYPE_IPV4.to_be_bytes());
    out[4] = 6;
    out[5] = 4;
    out[6..8].copy_from_slice(&operation.to_be_bytes());
    out[8..14].copy_from_slice(&sender_mac);
    out[14..18].copy_from_slice(&sender_ip);
    out[18..24].copy_from_slice(&target_mac);
    out[24..28].copy_from_slice(&target_ip);
    out
}

/// Parses an Ethernet/IPv4 ARP packet, ignoring any trailing Ethernet padding.
pub fn parse_arp(bytes: &[u8]) -> Result<ArpPacket, NetError> {
    if bytes.len() < ARP_LEN {
        return Err(NetError::Invalid);
    }
    let htype = u16::from_be_bytes([bytes[0], bytes[1]]);
    let ptype = u16::from_be_bytes([bytes[2], bytes[3]]);
    let hlen = bytes[4];
    let plen = bytes[5];
    let operation = u16::from_be_bytes([bytes[6], bytes[7]]);
    if htype != ARP_HTYPE_ETHERNET
        || ptype != ETH_TYPE_IPV4
        || hlen != 6
        || plen != 4
        || (operation != ARP_OP_REQUEST && operation != ARP_OP_REPLY)
    {
        return Err(NetError::Invalid);
    }
    let mut sender_mac = [0u8; 6];
    let mut sender_ip = [0u8; 4];
    let mut target_mac = [0u8; 6];
    let mut target_ip = [0u8; 4];
    sender_mac.copy_from_slice(&bytes[8..14]);
    sender_ip.copy_from_slice(&bytes[14..18]);
    target_mac.copy_from_slice(&bytes[18..24]);
    target_ip.copy_from_slice(&bytes[24..28]);
    Ok(ArpPacket {
        operation,
        sender_mac,
        sender_ip,
        target_mac,
        target_ip,
    })
}

/// Encodes an IPv4 packet with a valid RFC 1071 header checksum.
pub fn encode_ipv4(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    protocol: u8,
    identification: u16,
    ttl: u8,
    payload: &[u8],
) -> Result<Vec<u8>, NetError> {
    let total_len_usize = IPV4_MIN_HEADER_LEN
        .checked_add(payload.len())
        .ok_or(NetError::Invalid)?;
    let total_len = u16::try_from(total_len_usize).map_err(|_| NetError::Invalid)?;
    let mut out = Vec::with_capacity(total_len_usize);
    let mut hdr = [0u8; IPV4_MIN_HEADER_LEN];
    hdr[0] = 0x45; // Version 4, IHL 5 (20 bytes)
    hdr[1] = 0x00; // DSCP/ECN
    hdr[2..4].copy_from_slice(&total_len.to_be_bytes());
    hdr[4..6].copy_from_slice(&identification.to_be_bytes());
    hdr[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // Don't Fragment
    hdr[8] = ttl;
    hdr[9] = protocol;
    hdr[12..16].copy_from_slice(&src_ip);
    hdr[16..20].copy_from_slice(&dst_ip);
    let csum = internet_checksum(&hdr);
    hdr[10..12].copy_from_slice(&csum.to_be_bytes());
    out.extend_from_slice(&hdr);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Parses and validates an IPv4 packet (header checksum + length + non-fragmented),
/// returning `(header, payload)` with any trailing Ethernet padding trimmed.
pub fn parse_ipv4(bytes: &[u8]) -> Result<(Ipv4Header, &[u8]), NetError> {
    if bytes.len() < IPV4_MIN_HEADER_LEN {
        return Err(NetError::Invalid);
    }
    let version = bytes[0] >> 4;
    let ihl = usize::from(bytes[0] & 0x0f) * 4;
    if version != 4 || ihl < IPV4_MIN_HEADER_LEN || ihl > bytes.len() {
        return Err(NetError::Invalid);
    }
    let total_len = u16::from_be_bytes([bytes[2], bytes[3]]);
    let total_len_usize = usize::from(total_len);
    if total_len_usize < ihl || total_len_usize > bytes.len() {
        return Err(NetError::Invalid);
    }
    if internet_checksum(&bytes[..ihl]) != 0 {
        return Err(NetError::Invalid);
    }
    let flags_frag = u16::from_be_bytes([bytes[6], bytes[7]]);
    // Reject fragmented IPv4 packets (MF flag or non-zero fragment offset).
    if flags_frag & 0x3fff != 0 {
        return Err(NetError::Invalid);
    }
    let identification = u16::from_be_bytes([bytes[4], bytes[5]]);
    let ttl = bytes[8];
    let protocol = bytes[9];
    let mut src_ip = [0u8; 4];
    let mut dst_ip = [0u8; 4];
    src_ip.copy_from_slice(&bytes[12..16]);
    dst_ip.copy_from_slice(&bytes[16..20]);
    Ok((
        Ipv4Header {
            src_ip,
            dst_ip,
            protocol,
            ttl,
            identification,
            total_len,
        },
        &bytes[ihl..total_len_usize],
    ))
}

/// Encodes a UDP datagram with its IPv4 pseudo-header checksum (RFC 768).
pub fn encode_udp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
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
    let mut csum = transport_checksum(src_ip, dst_ip, IP_PROTO_UDP, &out);
    if csum == 0 {
        csum = 0xffff;
    }
    out[6..8].copy_from_slice(&csum.to_be_bytes());
    Ok(out)
}

/// Parses and validates a UDP datagram (length and non-zero pseudo-header checksum).
pub fn parse_udp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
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
    if len_usize < UDP_HEADER_LEN || len_usize > bytes.len() {
        return Err(NetError::Invalid);
    }
    if checksum != 0 && transport_checksum(src_ip, dst_ip, IP_PROTO_UDP, &bytes[..len_usize]) != 0 {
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

/// Encodes a 20-byte-header TCP segment with its IPv4 pseudo-header checksum (RFC 793).
/// Standard IPv4 Ethernet TCP MSS (`1500 - 20 IPv4 - 20 TCP`).
pub const TCP_IPV4_MSS: u16 = 1460;
/// Standard IPv6 Ethernet TCP MSS (`1500 - 40 IPv6 - 20 TCP`).
pub const TCP_IPV6_MSS: u16 = 1440;
/// Local RFC 7323 TCP Window Scale shift count (`65_535 << 2 = 262_140` B).
pub const TCP_LOCAL_WSCALE: u8 = 2;

/// Negotiated TCP options parsed from a `SYN` / `SYN+ACK` header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpSynOptions {
    pub mss: Option<u16>,
    pub wscale: Option<u8>,
}

/// Encodes 4-byte-aligned TCP `SYN`/`SYN+ACK` options (`MSS` and optional RFC 7323 `WSCALE`).
pub fn encode_syn_tcp_options(is_ipv6: bool, wscale: Option<u8>) -> Vec<u8> {
    let mss = if is_ipv6 { TCP_IPV6_MSS } else { TCP_IPV4_MSS };
    let [hi, lo] = mss.to_be_bytes();
    if let Some(shift) = wscale {
        // Kind=2 Len=4 MSS (4 B) + NOP (1 B) + Kind=3 Len=3 WSCALE (3 B) = 8 B aligned.
        alloc::vec![2, 4, hi, lo, 1, 3, 3, shift.min(14)]
    } else {
        alloc::vec![2, 4, hi, lo]
    }
}

/// Parses RFC 793 `MSS` and RFC 7323 `Window Scale` options from a raw TCP segment header.
pub fn parse_tcp_syn_options(bytes: &[u8]) -> TcpSynOptions {
    let mut out = TcpSynOptions::default();
    if bytes.len() < TCP_MIN_HEADER_LEN {
        return out;
    }
    let data_offset = usize::from(bytes[12] >> 4) * 4;
    if data_offset <= TCP_MIN_HEADER_LEN || data_offset > bytes.len() {
        return out;
    }
    let opts = &bytes[TCP_MIN_HEADER_LEN..data_offset];
    let mut i = 0usize;
    while i < opts.len() {
        match opts[i] {
            0 => break, // End of Option List
            1 => {
                // NOP
                i += 1;
            }
            kind => {
                if i + 1 >= opts.len() {
                    break;
                }
                let len = usize::from(opts[i + 1]);
                if len < 2 || i + len > opts.len() {
                    break;
                }
                if kind == 2 && len == 4 {
                    out.mss = Some(u16::from_be_bytes([opts[i + 2], opts[i + 3]]));
                } else if kind == 3 && len == 3 {
                    out.wscale = Some(opts[i + 2].min(14));
                }
                i += len;
            }
        }
    }
    out
}

/// Encodes a TCP segment with optional 4-byte-aligned TCP options and IPv4 pseudo-header checksum.
pub fn encode_tcp_with_options(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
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
    if total_usize > usize::from(u16::MAX) - IPV4_MIN_HEADER_LEN {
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
    let csum = transport_checksum(src_ip, dst_ip, IP_PROTO_TCP, &out);
    out[16..18].copy_from_slice(&csum.to_be_bytes());
    Ok(out)
}

pub fn encode_tcp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    header: &TcpHeader,
    payload: &[u8],
) -> Result<Vec<u8>, NetError> {
    encode_tcp_with_options(src_ip, dst_ip, header, &[], payload)
}

/// Parses and validates a TCP segment (header length, options skip, and pseudo-header checksum).
pub fn parse_tcp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    bytes: &[u8],
) -> Result<(TcpHeader, &[u8]), NetError> {
    if bytes.len() < TCP_MIN_HEADER_LEN {
        return Err(NetError::Invalid);
    }
    let data_offset = usize::from(bytes[12] >> 4) * 4;
    if data_offset < TCP_MIN_HEADER_LEN || data_offset > bytes.len() {
        return Err(NetError::Invalid);
    }
    if transport_checksum(src_ip, dst_ip, IP_PROTO_TCP, bytes) != 0 {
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

fn encode_icmpv4_echo(icmp_type: u8, identifier: u16, sequence: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ICMP_HEADER_LEN + payload.len());
    out.push(icmp_type);
    out.push(0); // code = 0
    out.extend_from_slice(&[0, 0]); // checksum placeholder
    out.extend_from_slice(&identifier.to_be_bytes());
    out.extend_from_slice(&sequence.to_be_bytes());
    out.extend_from_slice(payload);
    let csum = internet_checksum(&out);
    out[2..4].copy_from_slice(&csum.to_be_bytes());
    out
}

/// Encodes an ICMPv4 Echo Request (`type = 8`, RFC 792) with a valid RFC 1071 checksum.
pub fn encode_icmpv4_echo_request(identifier: u16, sequence: u16, payload: &[u8]) -> Vec<u8> {
    encode_icmpv4_echo(ICMP_ECHO_REQUEST, identifier, sequence, payload)
}

/// Encodes an ICMPv4 Echo Reply (`type = 0`, RFC 792) with a valid RFC 1071 checksum.
pub fn encode_icmpv4_echo_reply(identifier: u16, sequence: u16, payload: &[u8]) -> Vec<u8> {
    encode_icmpv4_echo(ICMP_ECHO_REPLY, identifier, sequence, payload)
}

/// Parses and validates an ICMPv4 Echo Request or Echo Reply packet (RFC 792).
pub fn parse_icmpv4_echo(bytes: &[u8]) -> Result<Icmpv4Echo, NetError> {
    if bytes.len() < ICMP_HEADER_LEN {
        return Err(NetError::Invalid);
    }
    if internet_checksum(bytes) != 0 {
        return Err(NetError::Invalid);
    }
    let icmp_type = bytes[0];
    let code = bytes[1];
    if (icmp_type != ICMP_ECHO_REQUEST && icmp_type != ICMP_ECHO_REPLY) || code != 0 {
        return Err(NetError::Invalid);
    }
    let identifier = u16::from_be_bytes([bytes[4], bytes[5]]);
    let sequence = u16::from_be_bytes([bytes[6], bytes[7]]);
    Ok(Icmpv4Echo {
        icmp_type,
        identifier,
        sequence,
        payload: bytes[ICMP_HEADER_LEN..].to_vec(),
    })
}
