// SPDX-License-Identifier: Apache-2.0
//! Pure RFC 1035 DNS A-record query encoder and response parser.
//!
//! Supports RFC 1035 name pointer compression (`0xC0`), enforces a strict hop
//! limit (`MAX_DNS_POINTER_HOPS = 16`) to reject pointer loops, and distinguishes
//! `NXDOMAIN` (`RCODE = 3`), `SERVFAIL` (`RCODE = 2`), and malformed packets.

use alloc::vec::Vec;

use crate::error::NetError;

/// Standard DNS UDP port.
pub const DNS_PORT: u16 = 53;
/// Fixed DNS header size in bytes (RFC 1035 Section 4.1.1).
pub const DNS_HEADER_LEN: usize = 12;
/// Maximum pointer-compression indirections permitted per name.
pub const MAX_DNS_POINTER_HOPS: usize = 16;

const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_CNAME: u16 = 5;
const DNS_TYPE_AAAA: u16 = 28;
const DNS_CLASS_IN: u16 = 1;
const DNS_FLAG_QR: u16 = 0x8000;
const DNS_FLAG_RD: u16 = 0x0100;
const DNS_RCODE_MASK: u16 = 0x000f;
const DNS_RCODE_OK: u16 = 0;
const DNS_RCODE_SERVFAIL: u16 = 2;
const DNS_RCODE_NXDOMAIN: u16 = 3;

/// Encodes a standard recursive RFC 1035 DNS `A` (`IN`) query for `hostname`.
pub fn build_a_query(tx_id: u16, hostname: &str) -> Result<Vec<u8>, NetError> {
    build_query(tx_id, hostname, DNS_TYPE_A)
}

/// Encodes a standard recursive RFC 3596 DNS `AAAA` (`IN`) IPv6 query for `hostname`.
pub fn build_aaaa_query(tx_id: u16, hostname: &str) -> Result<Vec<u8>, NetError> {
    build_query(tx_id, hostname, DNS_TYPE_AAAA)
}

fn build_query(tx_id: u16, hostname: &str, qtype: u16) -> Result<Vec<u8>, NetError> {
    let trimmed = hostname.strip_suffix('.').unwrap_or(hostname);
    if trimmed.is_empty() {
        return Err(NetError::DnsFormat);
    }

    let mut qname = Vec::with_capacity(trimmed.len() + 2);
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(NetError::DnsFormat);
        }
        if label
            .bytes()
            .any(|b| !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
        {
            return Err(NetError::DnsFormat);
        }
        qname.push(label.len() as u8);
        qname.extend_from_slice(label.as_bytes());
    }
    qname.push(0);
    if qname.len() > 255 {
        return Err(NetError::DnsFormat);
    }

    let mut packet = Vec::with_capacity(DNS_HEADER_LEN + qname.len() + 4);
    packet.extend_from_slice(&tx_id.to_be_bytes());
    packet.extend_from_slice(&DNS_FLAG_RD.to_be_bytes());
    packet.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    packet.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    packet.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    packet.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    packet.extend_from_slice(&qname);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
    Ok(packet)
}

/// Parses an RFC 1035 DNS response matching `tx_id` and returns the first `IN/A` IPv4 address.
pub fn parse_a_response(tx_id: u16, packet: &[u8]) -> Result<[u8; 4], NetError> {
    parse_a_response_with_ttl(tx_id, packet).map(|(ip, _)| ip)
}

/// Parses an RFC 1035 DNS response matching `tx_id` and returns `(ipv4, ttl_secs)`
/// from the first `IN/A` answer record.
pub fn parse_a_response_with_ttl(tx_id: u16, packet: &[u8]) -> Result<([u8; 4], u32), NetError> {
    let (rdata, ttl) = parse_answer_rdata_with_ttl(tx_id, packet, DNS_TYPE_A, 4)?;
    Ok(([rdata[0], rdata[1], rdata[2], rdata[3]], ttl))
}

/// Parses an RFC 3596 DNS response matching `tx_id` and returns the first `IN/AAAA` IPv6 address.
pub fn parse_aaaa_response(tx_id: u16, packet: &[u8]) -> Result<[u8; 16], NetError> {
    let (rdata, _) = parse_answer_rdata_with_ttl(tx_id, packet, DNS_TYPE_AAAA, 16)?;
    let mut out = [0u8; 16];
    out.copy_from_slice(rdata);
    Ok(out)
}

fn parse_answer_rdata_with_ttl(
    tx_id: u16,
    packet: &[u8],
    wanted_type: u16,
    expected_len: usize,
) -> Result<(&[u8], u32), NetError> {
    if packet.len() < DNS_HEADER_LEN {
        return Err(NetError::DnsFormat);
    }
    let resp_id = read_u16_be(packet, 0)?;
    if resp_id != tx_id {
        return Err(NetError::DnsFormat);
    }
    let flags = read_u16_be(packet, 2)?;
    if flags & DNS_FLAG_QR == 0 {
        return Err(NetError::DnsFormat);
    }
    match flags & DNS_RCODE_MASK {
        DNS_RCODE_OK => {}
        DNS_RCODE_SERVFAIL => return Err(NetError::DnsServFail),
        DNS_RCODE_NXDOMAIN => return Err(NetError::DnsNxDomain),
        _ => return Err(NetError::DnsFormat),
    }

    let qdcount = usize::from(read_u16_be(packet, 4)?);
    let ancount = usize::from(read_u16_be(packet, 6)?);
    let mut offset = DNS_HEADER_LEN;

    for _ in 0..qdcount {
        offset = skip_dns_name(packet, offset)?;
        offset = offset.checked_add(4).ok_or(NetError::DnsFormat)?;
        if offset > packet.len() {
            return Err(NetError::DnsFormat);
        }
    }

    for _ in 0..ancount {
        offset = skip_dns_name(packet, offset)?;
        if offset.checked_add(10).is_none_or(|end| end > packet.len()) {
            return Err(NetError::DnsFormat);
        }
        let rtype = read_u16_be(packet, offset)?;
        let rclass = read_u16_be(packet, offset + 2)?;
        let rttl = u32::from_be_bytes([
            packet[offset + 4],
            packet[offset + 5],
            packet[offset + 6],
            packet[offset + 7],
        ]);
        let rdlength = usize::from(read_u16_be(packet, offset + 8)?);
        let rdata_start = offset + 10;
        let rdata_end = rdata_start
            .checked_add(rdlength)
            .ok_or(NetError::DnsFormat)?;
        if rdata_end > packet.len() {
            return Err(NetError::DnsFormat);
        }

        if rclass == DNS_CLASS_IN && rtype == wanted_type {
            if rdlength != expected_len {
                return Err(NetError::DnsFormat);
            }
            return Ok((&packet[rdata_start..rdata_end], rttl));
        }

        if rclass == DNS_CLASS_IN && rtype == DNS_TYPE_CNAME {
            let cname_end = skip_dns_name(packet, rdata_start)?;
            if cname_end != rdata_end {
                return Err(NetError::DnsFormat);
            }
        }

        offset = rdata_end;
    }

    Err(NetError::DnsNxDomain)
}

/// Validates a DNS wire-format name (including `0xC0` pointer chains) and returns
/// the offset immediately after the name in the original stream.
fn skip_dns_name(packet: &[u8], start: usize) -> Result<usize, NetError> {
    let mut cursor = start;
    let mut next_after: Option<usize> = None;
    let mut hops = 0usize;
    let mut total_wire_len = 0usize;

    loop {
        if cursor >= packet.len() {
            return Err(NetError::DnsFormat);
        }
        let len_byte = packet[cursor];
        match len_byte & 0xc0 {
            0x00 => {
                if len_byte == 0 {
                    let end = cursor + 1;
                    return Ok(next_after.unwrap_or(end));
                }
                let label_len = usize::from(len_byte);
                total_wire_len = total_wire_len
                    .checked_add(1 + label_len)
                    .ok_or(NetError::DnsFormat)?;
                if total_wire_len > 255 {
                    return Err(NetError::DnsFormat);
                }
                cursor = cursor
                    .checked_add(1 + label_len)
                    .ok_or(NetError::DnsFormat)?;
                if cursor > packet.len() {
                    return Err(NetError::DnsFormat);
                }
            }
            0xc0 => {
                if cursor + 1 >= packet.len() {
                    return Err(NetError::DnsFormat);
                }
                hops += 1;
                if hops > MAX_DNS_POINTER_HOPS {
                    return Err(NetError::DnsFormat);
                }
                if next_after.is_none() {
                    next_after = Some(cursor + 2);
                }
                let ptr = usize::from(u16::from_be_bytes([len_byte & 0x3f, packet[cursor + 1]]));
                if ptr >= packet.len() {
                    return Err(NetError::DnsFormat);
                }
                cursor = ptr;
            }
            _ => return Err(NetError::DnsFormat),
        }
    }
}

fn read_u16_be(packet: &[u8], offset: usize) -> Result<u16, NetError> {
    if offset.checked_add(2).is_none_or(|end| end > packet.len()) {
        return Err(NetError::DnsFormat);
    }
    Ok(u16::from_be_bytes([packet[offset], packet[offset + 1]]))
}
