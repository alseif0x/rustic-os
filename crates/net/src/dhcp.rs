// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` RFC 2131 DHCPv4 client packet
//! encoder and decoder (`DISCOVER` -> `OFFER` -> `REQUEST` -> `ACK`).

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
const FLAG_BROADCAST: u16 = 0x8000;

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
const OPT_REQUESTED_IP: u8 = 50;
const OPT_LEASE_TIME: u8 = 51;
const OPT_MSG_TYPE: u8 = 53;
const OPT_SERVER_ID: u8 = 54;
const OPT_PARAM_LIST: u8 = 55;
const OPT_END: u8 = 255;

const MIN_DHCP_HEADER_LEN: usize = 240;
const MIN_BOOTP_PACKET_LEN: usize = 300;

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

fn build_base_packet(xid: u32, mac: [u8; 6]) -> Vec<u8> {
    let mut pkt = vec![0u8; MIN_DHCP_HEADER_LEN];
    pkt[0] = BOOT_REQUEST;
    pkt[1] = HTYPE_ETHERNET;
    pkt[2] = HLEN_ETHERNET;
    pkt[3] = 0; // hops
    pkt[4..8].copy_from_slice(&xid.to_be_bytes());
    pkt[10..12].copy_from_slice(&FLAG_BROADCAST.to_be_bytes());
    pkt[28..34].copy_from_slice(&mac);
    pkt[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
    pkt
}

fn finish_packet(mut pkt: Vec<u8>) -> Vec<u8> {
    pkt.push(OPT_END);
    if pkt.len() < MIN_BOOTP_PACKET_LEN {
        pkt.resize(MIN_BOOTP_PACKET_LEN, 0);
    }
    pkt
}

/// Encodes an RFC 2131 `DHCPDISCOVER` payload for `mac` and transaction ID `xid`.
pub fn build_dhcp_discover(xid: u32, mac: [u8; 6]) -> Vec<u8> {
    let mut pkt = build_base_packet(xid, mac);
    pkt.extend_from_slice(&[OPT_MSG_TYPE, 1, DHCP_DISCOVER]);
    pkt.extend_from_slice(&[
        OPT_PARAM_LIST,
        3,
        OPT_SUBNET_MASK,
        OPT_ROUTER,
        OPT_DNS_SERVER,
    ]);
    finish_packet(pkt)
}

/// Encodes an RFC 2131 `DHCPREQUEST` payload accepting `offered_ip` from `server_id`.
pub fn build_dhcp_request(
    xid: u32,
    mac: [u8; 6],
    offered_ip: [u8; 4],
    server_id: [u8; 4],
) -> Vec<u8> {
    let mut pkt = build_base_packet(xid, mac);
    pkt.extend_from_slice(&[OPT_MSG_TYPE, 1, DHCP_REQUEST]);
    pkt.extend_from_slice(&[OPT_REQUESTED_IP, 4]);
    pkt.extend_from_slice(&offered_ip);
    pkt.extend_from_slice(&[OPT_SERVER_ID, 4]);
    pkt.extend_from_slice(&server_id);
    pkt.extend_from_slice(&[
        OPT_PARAM_LIST,
        3,
        OPT_SUBNET_MASK,
        OPT_ROUTER,
        OPT_DNS_SERVER,
    ]);
    finish_packet(pkt)
}

/// Parses and validates a `BOOTREPLY` DHCPv4 packet (`OFFER`, `ACK`, or `NAK`)
/// matching `expected_xid` and `expected_mac`, returning `(msg_type, lease)`.
pub fn parse_dhcp_reply(
    raw: &[u8],
    expected_xid: u32,
    expected_mac: [u8; 6],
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

    let mut msg_type: Option<u8> = None;
    let mut netmask: Option<[u8; 4]> = None;
    let mut gateway: Option<[u8; 4]> = None;
    let mut dns_server: Option<[u8; 4]> = None;
    let mut server_id: Option<[u8; 4]> = None;
    let mut lease_secs: u32 = 3600;

    let mut pos = MIN_DHCP_HEADER_LEN;
    while pos < raw.len() {
        let code = raw[pos];
        pos += 1;
        match code {
            OPT_PAD => continue,
            OPT_END => break,
            _ => {
                let len = usize::from(*raw.get(pos).ok_or(NetError::Invalid)?);
                pos += 1;
                let end = pos.checked_add(len).ok_or(NetError::Invalid)?;
                let val = raw.get(pos..end).ok_or(NetError::Invalid)?;
                pos = end;

                match code {
                    OPT_MSG_TYPE if len == 1 => msg_type = Some(val[0]),
                    OPT_SUBNET_MASK if len == 4 => {
                        netmask = Some([val[0], val[1], val[2], val[3]]);
                    }
                    OPT_ROUTER if len >= 4 && len.is_multiple_of(4) => {
                        gateway = Some([val[0], val[1], val[2], val[3]]);
                    }
                    OPT_DNS_SERVER if len >= 4 && len.is_multiple_of(4) => {
                        dns_server = Some([val[0], val[1], val[2], val[3]]);
                    }
                    OPT_LEASE_TIME if len == 4 => {
                        lease_secs = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
                    }
                    OPT_SERVER_ID if len == 4 => {
                        server_id = Some([val[0], val[1], val[2], val[3]]);
                    }
                    _ => {}
                }
            }
        }
    }

    let kind = msg_type.ok_or(NetError::Invalid)?;
    if kind == DHCP_NAK {
        return Ok((
            DHCP_NAK,
            DhcpLease {
                ip: [0; 4],
                netmask: [0; 4],
                gateway: [0; 4],
                dns_server: None,
                server_id: server_id.unwrap_or(siaddr),
                lease_secs: 0,
            },
        ));
    }
    if !matches!(kind, DHCP_OFFER | DHCP_ACK) || yiaddr == [0, 0, 0, 0] {
        return Err(NetError::Invalid);
    }

    let resolved_server_id = server_id.unwrap_or(siaddr);
    let resolved_mask = netmask.unwrap_or([255, 255, 255, 0]);
    let resolved_gw = gateway.unwrap_or(resolved_server_id);
    Ok((
        kind,
        DhcpLease {
            ip: yiaddr,
            netmask: resolved_mask,
            gateway: resolved_gw,
            dns_server,
            server_id: resolved_server_id,
            lease_secs,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
