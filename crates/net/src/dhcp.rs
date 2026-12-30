// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` RFC 2131/2132 DHCPv4 client packet
//! encoder and decoder (`DISCOVER` -> `OFFER` -> `REQUEST` -> `ACK` / `NAK`).

use alloc::vec;
use alloc::vec::Vec;

use crate::error::NetError;

/// Standard BOOTP/DHCP server UDP port.
pub const DHCP_SERVER_PORT: u16 = 67;
/// Standard BOOTP/DHCP client UDP port.
pub const DHCP_CLIENT_PORT: u16 = 68;
/// RFC 2131 DHCP options magic cookie (`99.130.83.99`).
pub const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];

const BOOT_REQUEST: u8 = 1;
const BOOT_REPLY: u8 = 2;
const HTYPE_ETHERNET: u8 = 1;
const HLEN_ETHERNET: u8 = 6;
/// BOOTP flags requesting unicast reply (PTK-acknowledged over 802.11 WPA2/WPA3).
pub const FLAG_UNICAST: u16 = 0x0000;
/// BOOTP flags requesting broadcast reply (GTK fallback for routers requiring broadcast).
pub const FLAG_BROADCAST: u16 = 0x8000;

/// DHCP Message Type option values (option 53).
pub const DHCP_DISCOVER: u8 = 1;
pub const DHCP_OFFER: u8 = 2;
pub const DHCP_REQUEST: u8 = 3;
pub const DHCP_ACK: u8 = 5;
pub const DHCP_NAK: u8 = 6;

const OPT_PAD: u8 = 0;
const OPT_SUBNET_MASK: u8 = 1;
const OPT_ROUTER: u8 = 3;
const OPT_DNS_SERVER: u8 = 6;
const OPT_HOSTNAME: u8 = 12;
const OPT_DOMAIN_NAME: u8 = 15;
const OPT_BROADCAST_ADDR: u8 = 28;
const OPT_REQUESTED_IP: u8 = 50;
const OPT_LEASE_TIME: u8 = 51;
const OPT_OVERLOAD: u8 = 52;
const OPT_MSG_TYPE: u8 = 53;
const OPT_SERVER_ID: u8 = 54;
const OPT_PARAM_LIST: u8 = 55;
const OPT_MAX_MSG_SIZE: u8 = 57;
const OPT_RENEWAL_TIME: u8 = 58;
const OPT_REBINDING_TIME: u8 = 59;
const OPT_CLIENT_ID: u8 = 61;
const OPT_END: u8 = 255;

const DEFAULT_HOSTNAME: &[u8] = b"rusticos";
const DEFAULT_MAX_MSG_SIZE: u16 = 1500;
const STANDARD_PARAM_LIST: &[u8] = &[
    OPT_SUBNET_MASK,
    OPT_ROUTER,
    OPT_DNS_SERVER,
    OPT_DOMAIN_NAME,
    OPT_BROADCAST_ADDR,
    OPT_LEASE_TIME,
    OPT_RENEWAL_TIME,
    OPT_REBINDING_TIME,
];

const MIN_DHCP_HEADER_LEN: usize = 240;
const MIN_BOOTP_PACKET_LEN: usize = 300;
const SNAME_OFFSET: usize = 44;
const SNAME_LEN: usize = 64;
const FILE_OFFSET: usize = 108;
const FILE_LEN: usize = 128;

/// IPv4 network configuration obtained from a DHCPv4 `OFFER` or `ACK`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DhcpLease {
    pub ip: [u8; 4],
    pub netmask: [u8; 4],
    pub gateway: [u8; 4],
    pub dns_server: Option<[u8; 4]>,
    pub server_id: [u8; 4],
    pub lease_secs: u32,
}

/// Unicast-first BOOTP `flags` cadence for real WPA2/WPA3 routers and QEMU SLIRP:
/// `0x0000` (unicast) on attempts 0 and 1, `0x8000` (broadcast) on attempt 2,
/// alternating thereafter (`3 -> 0x0000`, `4 -> 0x8000`, ...).
pub const fn dhcp_flags_for_attempt(attempt: u8) -> u16 {
    if attempt < 2 {
        FLAG_UNICAST
    } else if attempt.is_multiple_of(2) {
        FLAG_BROADCAST
    } else {
        FLAG_UNICAST
    }
}

fn build_base_packet(
    xid: u32,
    mac: [u8; 6],
    ciaddr: [u8; 4],
    flags: u16,
    elapsed_secs: u16,
) -> Vec<u8> {
    let mut pkt = vec![0u8; MIN_DHCP_HEADER_LEN];
    pkt[0] = BOOT_REQUEST;
    pkt[1] = HTYPE_ETHERNET;
    pkt[2] = HLEN_ETHERNET;
    pkt[3] = 0; // hops
    pkt[4..8].copy_from_slice(&xid.to_be_bytes());
    pkt[8..10].copy_from_slice(&elapsed_secs.to_be_bytes());
    pkt[10..12].copy_from_slice(&flags.to_be_bytes());
    pkt[12..16].copy_from_slice(&ciaddr);
    pkt[28..34].copy_from_slice(&mac);
    pkt[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
    pkt
}

fn append_standard_client_options(pkt: &mut Vec<u8>, mac: [u8; 6]) {
    // Option 61: Client Identifier ([type=1 Ethernet, 6-byte MAC]).
    pkt.extend_from_slice(&[OPT_CLIENT_ID, 7, HTYPE_ETHERNET]);
    pkt.extend_from_slice(&mac);
    // Option 12: Host Name ("rusticos").
    pkt.push(OPT_HOSTNAME);
    pkt.push(DEFAULT_HOSTNAME.len() as u8);
    pkt.extend_from_slice(DEFAULT_HOSTNAME);
    // Option 57: Maximum DHCP Message Size (1500).
    let max_sz = DEFAULT_MAX_MSG_SIZE.to_be_bytes();
    pkt.extend_from_slice(&[OPT_MAX_MSG_SIZE, 2, max_sz[0], max_sz[1]]);
    // Option 55: Parameter Request List ([1, 3, 6, 15, 28, 51, 58, 59]).
    pkt.push(OPT_PARAM_LIST);
    pkt.push(STANDARD_PARAM_LIST.len() as u8);
    pkt.extend_from_slice(STANDARD_PARAM_LIST);
}

fn finish_packet(mut pkt: Vec<u8>) -> Vec<u8> {
    pkt.push(OPT_END);
    if pkt.len() < MIN_BOOTP_PACKET_LEN {
        pkt.resize(MIN_BOOTP_PACKET_LEN, 0);
    }
    pkt
}

/// Encodes an RFC 2131 `DHCPDISCOVER` payload with attempt-aware BOOTP flags,
/// live elapsed `secs`, and full RFC 2132 client options (61/12/57/55).
pub fn build_dhcp_discover_ex(xid: u32, mac: [u8; 6], attempt: u8, elapsed_secs: u16) -> Vec<u8> {
    let flags = dhcp_flags_for_attempt(attempt);
    let mut pkt = build_base_packet(xid, mac, [0, 0, 0, 0], flags, elapsed_secs);
    pkt.extend_from_slice(&[OPT_MSG_TYPE, 1, DHCP_DISCOVER]);
    append_standard_client_options(&mut pkt, mac);
    finish_packet(pkt)
}

/// Encodes an RFC 2131 `DHCPDISCOVER` payload for `mac` and transaction ID `xid`.
pub fn build_dhcp_discover(xid: u32, mac: [u8; 6]) -> Vec<u8> {
    build_dhcp_discover_ex(xid, mac, 0, 0)
}

/// Encodes an RFC 2131 `DHCPREQUEST` payload (SELECTING state) accepting `offered_ip`
/// from `server_id`, with attempt-aware BOOTP flags, live `secs`, and Options 61/12/57/55.
pub fn build_dhcp_request_ex(
    xid: u32,
    mac: [u8; 6],
    offered_ip: [u8; 4],
    server_id: [u8; 4],
    attempt: u8,
    elapsed_secs: u16,
) -> Vec<u8> {
    let flags = dhcp_flags_for_attempt(attempt);
    let mut pkt = build_base_packet(xid, mac, [0, 0, 0, 0], flags, elapsed_secs);
    pkt.extend_from_slice(&[OPT_MSG_TYPE, 1, DHCP_REQUEST]);
    pkt.extend_from_slice(&[OPT_REQUESTED_IP, 4]);
    pkt.extend_from_slice(&offered_ip);
    if server_id != [0, 0, 0, 0] {
        pkt.extend_from_slice(&[OPT_SERVER_ID, 4]);
        pkt.extend_from_slice(&server_id);
    }
    append_standard_client_options(&mut pkt, mac);
    finish_packet(pkt)
}

/// Encodes an RFC 2131 `DHCPREQUEST` payload accepting `offered_ip` from `server_id`.
pub fn build_dhcp_request(
    xid: u32,
    mac: [u8; 6],
    offered_ip: [u8; 4],
    server_id: [u8; 4],
) -> Vec<u8> {
    build_dhcp_request_ex(xid, mac, offered_ip, server_id, 0, 0)
}

/// Encodes an RFC 2131 §4.3.2 `DHCPREQUEST` for T1/T2 lease renewal (`ciaddr = client_ip`,
/// omitting Option 50/54).
pub fn build_dhcp_renew_request(
    xid: u32,
    mac: [u8; 6],
    client_ip: [u8; 4],
    attempt: u8,
    elapsed_secs: u16,
) -> Vec<u8> {
    let flags = dhcp_flags_for_attempt(attempt);
    let mut pkt = build_base_packet(xid, mac, client_ip, flags, elapsed_secs);
    pkt.extend_from_slice(&[OPT_MSG_TYPE, 1, DHCP_REQUEST]);
    append_standard_client_options(&mut pkt, mac);
    finish_packet(pkt)
}

#[derive(Default)]
struct ParsedOptions {
    msg_type: Option<u8>,
    netmask: Option<[u8; 4]>,
    gateway: Option<[u8; 4]>,
    dns_server: Option<[u8; 4]>,
    server_id: Option<[u8; 4]>,
    lease_secs: Option<u32>,
    overload: u8,
}

fn parse_option_stream(slice: &[u8], out: &mut ParsedOptions, allow_overload: bool) {
    let mut pos = 0usize;
    while pos < slice.len() {
        let code = slice[pos];
        pos += 1;
        match code {
            OPT_PAD => continue,
            OPT_END => break,
            _ => {
                // Tolerate missing OPT_END or truncated trailing vendor options once core
                // options have been parsed instead of dropping a valid router reply.
                let Some(&raw_len) = slice.get(pos) else {
                    break;
                };
                pos += 1;
                let len = usize::from(raw_len);
                let Some(end) = pos.checked_add(len) else {
                    break;
                };
                let Some(val) = slice.get(pos..end) else {
                    break;
                };
                pos = end;

                match code {
                    OPT_MSG_TYPE if len == 1 => out.msg_type = Some(val[0]),
                    OPT_SUBNET_MASK if len == 4 => {
                        out.netmask = Some([val[0], val[1], val[2], val[3]]);
                    }
                    OPT_ROUTER if len >= 4 && len.is_multiple_of(4) => {
                        out.gateway = Some([val[0], val[1], val[2], val[3]]);
                    }
                    OPT_DNS_SERVER if len >= 4 && len.is_multiple_of(4) => {
                        out.dns_server = Some([val[0], val[1], val[2], val[3]]);
                    }
                    OPT_LEASE_TIME if len == 4 => {
                        out.lease_secs = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
                    }
                    OPT_OVERLOAD if allow_overload && len == 1 => {
                        out.overload = val[0];
                    }
                    OPT_SERVER_ID if len == 4 => {
                        out.server_id = Some([val[0], val[1], val[2], val[3]]);
                    }
                    _ => {}
                }
            }
        }
    }
}

/// Parses and validates a `BOOTREPLY` DHCPv4 packet (`OFFER`, `ACK`, or `NAK`)
/// matching `expected_xid` and `expected_mac`, supporting Option 52 (`file`/`sname`)
/// overload, tolerant trailing option parsing, and IPv4 `src_ip` fallback when
/// Option 54 and `siaddr` are `0.0.0.0`.
pub fn parse_dhcp_reply_with_src(
    raw: &[u8],
    expected_xid: u32,
    expected_mac: [u8; 6],
    ipv4_src_ip: [u8; 4],
) -> Result<(u8, DhcpLease), NetError> {
    if raw.len() < MIN_DHCP_HEADER_LEN {
        return Err(NetError::Invalid);
    }
    if raw[0] != BOOT_REPLY || raw[1] != HTYPE_ETHERNET || raw[2] != HLEN_ETHERNET {
        return Err(NetError::Invalid);
    }
    let xid = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
    if xid != expected_xid {
        return Err(NetError::Invalid);
    }
    if raw[28..34] != expected_mac {
        return Err(NetError::Invalid);
    }
    if raw[236..240] != DHCP_MAGIC_COOKIE {
        return Err(NetError::Invalid);
    }

    let yiaddr = [raw[16], raw[17], raw[18], raw[19]];
    let siaddr = [raw[20], raw[21], raw[22], raw[23]];

    let mut opts = ParsedOptions::default();
    parse_option_stream(&raw[MIN_DHCP_HEADER_LEN..], &mut opts, true);
    // RFC 2132 §9.3 Option 52 overload: bit 0 = `file` field, bit 1 = `sname` field.
    if (opts.overload & 1) != 0 {
        parse_option_stream(&raw[FILE_OFFSET..FILE_OFFSET + FILE_LEN], &mut opts, false);
    }
    if (opts.overload & 2) != 0 {
        parse_option_stream(
            &raw[SNAME_OFFSET..SNAME_OFFSET + SNAME_LEN],
            &mut opts,
            false,
        );
    }

    let kind = opts.msg_type.ok_or(NetError::Invalid)?;
    let resolved_server_id = opts
        .server_id
        .filter(|&ip| ip != [0, 0, 0, 0])
        .or_else(|| (siaddr != [0, 0, 0, 0]).then_some(siaddr))
        .unwrap_or(ipv4_src_ip);

    if kind == DHCP_NAK {
        return Ok((
            DHCP_NAK,
            DhcpLease {
                ip: [0; 4],
                netmask: [0; 4],
                gateway: [0; 4],
                dns_server: None,
                server_id: resolved_server_id,
                lease_secs: 0,
            },
        ));
    }
    if !matches!(kind, DHCP_OFFER | DHCP_ACK) || yiaddr == [0, 0, 0, 0] {
        return Err(NetError::Invalid);
    }

    let resolved_mask = opts.netmask.unwrap_or([255, 255, 255, 0]);
    let resolved_gw = opts.gateway.unwrap_or(resolved_server_id);
    Ok((
        kind,
        DhcpLease {
            ip: yiaddr,
            netmask: resolved_mask,
            gateway: resolved_gw,
            dns_server: opts.dns_server,
            server_id: resolved_server_id,
            lease_secs: opts.lease_secs.unwrap_or(3600),
        },
    ))
}

/// Parses and validates a `BOOTREPLY` DHCPv4 packet (`OFFER`, `ACK`, or `NAK`)
/// matching `expected_xid` and `expected_mac`, returning `(msg_type, lease)`.
pub fn parse_dhcp_reply(
    raw: &[u8],
    expected_xid: u32,
    expected_mac: [u8; 6],
) -> Result<(u8, DhcpLease), NetError> {
    parse_dhcp_reply_with_src(raw, expected_xid, expected_mac, [0, 0, 0, 0])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{
        BROADCAST_MAC, ETH_TYPE_IPV4, IP_PROTO_UDP, encode_ethernet, encode_ipv4, encode_udp,
    };
    use crate::stack::{NetConfig, NetStack};

    fn synthetic_reply(msg_type: u8, xid: u32, mac: [u8; 6], ip: [u8; 4]) -> Vec<u8> {
        let mut pkt = vec![0u8; MIN_DHCP_HEADER_LEN];
        pkt[0] = BOOT_REPLY;
        pkt[1] = HTYPE_ETHERNET;
        pkt[2] = HLEN_ETHERNET;
        pkt[4..8].copy_from_slice(&xid.to_be_bytes());
        pkt[16..20].copy_from_slice(&ip);
        pkt[28..34].copy_from_slice(&mac);
        pkt[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
        pkt.extend_from_slice(&[OPT_MSG_TYPE, 1, msg_type]);
        pkt.extend_from_slice(&[OPT_SUBNET_MASK, 4, 255, 255, 255, 0]);
        pkt.extend_from_slice(&[OPT_ROUTER, 4, 10, 0, 2, 2]);
        pkt.extend_from_slice(&[OPT_DNS_SERVER, 4, 10, 0, 2, 3]);
        pkt.extend_from_slice(&[OPT_SERVER_ID, 4, 10, 0, 2, 2]);
        pkt.extend_from_slice(&[OPT_LEASE_TIME, 4, 0, 0, 0x0e, 0x10]);
        pkt.push(OPT_END);
        pkt
    }

    fn find_option(pkt: &[u8], target: u8) -> Option<&[u8]> {
        let mut pos = MIN_DHCP_HEADER_LEN;
        while pos < pkt.len() {
            let code = pkt[pos];
            pos += 1;
            if code == OPT_PAD {
                continue;
            }
            if code == OPT_END {
                break;
            }
            let len = usize::from(*pkt.get(pos)?);
            pos += 1;
            let val = pkt.get(pos..pos + len)?;
            if code == target {
                return Some(val);
            }
            pos += len;
        }
        None
    }

    #[test]
    fn dhcp_discover_request_and_reply_round_trip() {
        let mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
        let xid = 0x1234_abcd;
        let discover = build_dhcp_discover(xid, mac);
        assert!(discover.len() >= MIN_BOOTP_PACKET_LEN);
        assert_eq!(discover[0], BOOT_REQUEST);
        assert_eq!(&discover[236..240], &DHCP_MAGIC_COOKIE);

        let offer_raw = synthetic_reply(DHCP_OFFER, xid, mac, [10, 0, 2, 15]);
        let (kind, lease) = parse_dhcp_reply(&offer_raw, xid, mac).unwrap();
        assert_eq!(kind, DHCP_OFFER);
        assert_eq!(lease.ip, [10, 0, 2, 15]);
        assert_eq!(lease.netmask, [255, 255, 255, 0]);
        assert_eq!(lease.gateway, [10, 0, 2, 2]);
        assert_eq!(lease.dns_server, Some([10, 0, 2, 3]));
        assert_eq!(lease.server_id, [10, 0, 2, 2]);
        assert_eq!(lease.lease_secs, 3600);

        let req = build_dhcp_request(xid, mac, lease.ip, lease.server_id);
        assert!(req.len() >= MIN_BOOTP_PACKET_LEN);
        assert_eq!(
            parse_dhcp_reply(&offer_raw, xid ^ 1, mac),
            Err(NetError::Invalid)
        );
        assert_eq!(
            parse_dhcp_reply(&offer_raw, xid, [0; 6]),
            Err(NetError::Invalid)
        );
        assert_eq!(
            parse_dhcp_reply(&offer_raw[..100], xid, mac),
            Err(NetError::Invalid)
        );
    }

    #[test]
    fn dhcp_unicast_first_flags_secs_and_rfc2132_options() {
        let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let xid = 0x55aa_1234;

        // Unicast on attempts 0, 1; broadcast on attempt 2; alternating thereafter.
        assert_eq!(dhcp_flags_for_attempt(0), FLAG_UNICAST);
        assert_eq!(dhcp_flags_for_attempt(1), FLAG_UNICAST);
        assert_eq!(dhcp_flags_for_attempt(2), FLAG_BROADCAST);
        assert_eq!(dhcp_flags_for_attempt(3), FLAG_UNICAST);
        assert_eq!(dhcp_flags_for_attempt(4), FLAG_BROADCAST);
        assert_eq!(dhcp_flags_for_attempt(5), FLAG_UNICAST);

        let d0 = build_dhcp_discover_ex(xid, mac, 0, 0);
        assert_eq!(u16::from_be_bytes([d0[8], d0[9]]), 0);
        assert_eq!(u16::from_be_bytes([d0[10], d0[11]]), FLAG_UNICAST);
        assert_eq!(
            find_option(&d0, OPT_CLIENT_ID),
            Some(&[1, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff][..])
        );
        assert_eq!(find_option(&d0, OPT_HOSTNAME), Some(b"rusticos".as_slice()));
        assert_eq!(
            find_option(&d0, OPT_MAX_MSG_SIZE),
            Some(&1500u16.to_be_bytes()[..])
        );
        assert_eq!(
            find_option(&d0, OPT_PARAM_LIST),
            Some(&[1, 3, 6, 15, 28, 51, 58, 59][..])
        );

        let d2 = build_dhcp_discover_ex(xid, mac, 2, 4);
        assert_eq!(u16::from_be_bytes([d2[8], d2[9]]), 4);
        assert_eq!(u16::from_be_bytes([d2[10], d2[11]]), FLAG_BROADCAST);

        let req = build_dhcp_request_ex(xid, mac, [192, 168, 1, 50], [192, 168, 1, 1], 1, 2);
        assert_eq!(u16::from_be_bytes([req[8], req[9]]), 2);
        assert_eq!(u16::from_be_bytes([req[10], req[11]]), FLAG_UNICAST);
        assert_eq!(
            find_option(&req, OPT_REQUESTED_IP),
            Some(&[192, 168, 1, 50][..])
        );
        assert_eq!(
            find_option(&req, OPT_SERVER_ID),
            Some(&[192, 168, 1, 1][..])
        );
        assert_eq!(
            find_option(&req, OPT_CLIENT_ID),
            Some(&[1, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff][..])
        );

        let renew = build_dhcp_renew_request(xid, mac, [192, 168, 1, 50], 0, 1);
        assert_eq!(&renew[12..16], &[192, 168, 1, 50]);
        assert_eq!(find_option(&renew, OPT_REQUESTED_IP), None);
        assert_eq!(find_option(&renew, OPT_SERVER_ID), None);
    }

    #[test]
    fn dhcp_parser_handles_option52_overload_missing_opt_end_and_src_ip_fallback() {
        let mac = [0x02, 0x52, 0x55, 0x53, 0x44, 0x01];
        let xid = 0xdead_beef_u32;
        let mut pkt = vec![0u8; MIN_DHCP_HEADER_LEN];
        pkt[0] = BOOT_REPLY;
        pkt[1] = HTYPE_ETHERNET;
        pkt[2] = HLEN_ETHERNET;
        pkt[4..8].copy_from_slice(&xid.to_be_bytes());
        pkt[16..20].copy_from_slice(&[192, 168, 1, 77]); // yiaddr
        // siaddr deliberately left 0.0.0.0
        pkt[28..34].copy_from_slice(&mac);
        // Place Router + DNS in Option 52 overloaded `file` and `sname` fields!
        pkt[FILE_OFFSET..FILE_OFFSET + 7]
            .copy_from_slice(&[OPT_ROUTER, 4, 192, 168, 1, 1, OPT_END]);
        pkt[SNAME_OFFSET..SNAME_OFFSET + 7].copy_from_slice(&[
            OPT_DNS_SERVER,
            4,
            8,
            8,
            8,
            8,
            OPT_END,
        ]);
        pkt[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
        pkt.extend_from_slice(&[OPT_MSG_TYPE, 1, DHCP_ACK]);
        pkt.extend_from_slice(&[OPT_OVERLOAD, 1, 3]); // both file (1) and sname (2)
        pkt.extend_from_slice(&[OPT_SUBNET_MASK, 4, 255, 255, 255, 0]);
        // Deliberately omit OPT_END and append truncated trailing vendor option.
        pkt.extend_from_slice(&[224, 10, 1, 2]);

        let (kind, lease) = parse_dhcp_reply_with_src(&pkt, xid, mac, [192, 168, 1, 1]).unwrap();
        assert_eq!(kind, DHCP_ACK);
        assert_eq!(lease.ip, [192, 168, 1, 77]);
        assert_eq!(lease.gateway, [192, 168, 1, 1]);
        assert_eq!(lease.dns_server, Some([8, 8, 8, 8]));
        assert_eq!(lease.server_id, [192, 168, 1, 1]);
    }

    #[test]
    fn unconfigured_stack_accepts_only_udp_port_68_and_clears_udp_rx_on_reconfigure() {
        let mac = [0x02, 0x52, 0x55, 0x53, 0x44, 0x01];
        let mut stack = NetStack::new(NetConfig {
            mac,
            ip: [0, 0, 0, 0],
            netmask: [0, 0, 0, 0],
            gateway: [0, 0, 0, 0],
        });

        let make_udp_frame =
            |src_ip: [u8; 4], dst_ip: [u8; 4], sport: u16, dport: u16, body: &[u8]| {
                let udp = encode_udp(src_ip, dst_ip, sport, dport, body).unwrap();
                let ip = encode_ipv4(src_ip, dst_ip, IP_PROTO_UDP, 1, 64, &udp).unwrap();
                encode_ethernet(
                    BROADCAST_MAC,
                    [0xdc, 0x08, 0xda, 0, 0, 1],
                    ETH_TYPE_IPV4,
                    &ip,
                )
            };

        // Flood 80 LAN mDNS/SSDP/NetBIOS broadcasts while ip == 0.0.0.0: NONE may enter udp_rx!
        for _ in 0..80 {
            let mdns = make_udp_frame([192, 168, 1, 9], [224, 0, 0, 251], 5353, 5353, b"mdns");
            let ssdp = make_udp_frame([192, 168, 1, 10], [255, 255, 255, 255], 1900, 1900, b"ssdp");
            stack.on_rx_frame(&mdns, 1);
            stack.on_rx_frame(&ssdp, 1);
        }
        assert!(stack.recv_udp(5353).is_none());
        assert!(stack.recv_udp(1900).is_none());

        // Unicast or broadcast DHCP reply to port 68 IS accepted!
        let dhcp = make_udp_frame([192, 168, 1, 1], [192, 168, 1, 42], 67, 68, b"offer");
        stack.on_rx_frame(&dhcp, 2);
        let got = stack.recv_udp(DHCP_CLIENT_PORT).unwrap();
        assert_eq!(got.0, [192, 168, 1, 1]);
        assert_eq!(got.1, 67);
        assert_eq!(got.2, b"offer");

        // Reconfigure and clear_udp_rx drain queued UDP datagrams.
        stack.on_rx_frame(&dhcp, 3);
        stack.clear_udp_rx();
        assert!(stack.recv_udp(DHCP_CLIENT_PORT).is_none());

        stack.on_rx_frame(&dhcp, 4);
        stack.reconfigure(NetConfig {
            mac,
            ip: [192, 168, 1, 42],
            netmask: [255, 255, 255, 0],
            gateway: [192, 168, 1, 1],
        });
        assert!(stack.recv_udp(DHCP_CLIENT_PORT).is_none());
    }
}
