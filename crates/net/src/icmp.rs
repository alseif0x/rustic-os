// SPDX-License-Identifier: Apache-2.0
//! RFC 792 ICMPv4 Echo Request/Reply (`ping`) integration for [`NetStack`].

use alloc::vec::Vec;

use crate::error::NetError;
use crate::frame::{
    ICMP_ECHO_REPLY, ICMP_ECHO_REQUEST, IP_PROTO_ICMP, IPV4_DEFAULT_TTL, encode_icmpv4_echo_reply,
    encode_icmpv4_echo_request, encode_ipv4, parse_icmpv4_echo,
};
use crate::stack::NetStack;

const MAX_ICMPV4_RX_QUEUE: usize = 32;

/// Received ICMPv4 Echo Reply metadata and payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Icmpv4EchoReply {
    pub src_ip: [u8; 4],
    pub identifier: u16,
    pub sequence: u16,
    pub ttl: u8,
    pub payload: Vec<u8>,
}

impl NetStack {
    /// Sends one ICMPv4 Echo Request (`type = 8`, RFC 792) to `dst_ip` over IPv4/ARP.
    pub fn send_icmpv4_echo(
        &mut self,
        dst_ip: [u8; 4],
        identifier: u16,
        sequence: u16,
        payload: &[u8],
    ) -> Result<(), NetError> {
        let icmp = encode_icmpv4_echo_request(identifier, sequence, payload);
        let ip_id = self.alloc_ip_id();
        let ipv4 = encode_ipv4(
            self.config.ip,
            dst_ip,
            IP_PROTO_ICMP,
            ip_id,
            IPV4_DEFAULT_TTL,
            &icmp,
        )?;
        self.queue_ipv4(dst_ip, ipv4, self.last_tick)
    }

    /// Pops the oldest received ICMPv4 Echo Reply.
    pub fn recv_icmpv4_echo_reply(&mut self) -> Option<Icmpv4EchoReply> {
        self.icmpv4_echo_rx.pop_front()
    }

    pub(crate) fn handle_icmpv4(
        &mut self,
        src_ip: [u8; 4],
        ttl: u8,
        payload: &[u8],
        now_tick: u64,
    ) {
        let Ok(echo) = parse_icmpv4_echo(payload) else {
            return;
        };
        match echo.icmp_type {
            ICMP_ECHO_REQUEST => {
                let reply = encode_icmpv4_echo_reply(echo.identifier, echo.sequence, &echo.payload);
                let ip_id = self.alloc_ip_id();
                if let Ok(ipv4) = encode_ipv4(
                    self.config.ip,
                    src_ip,
                    IP_PROTO_ICMP,
                    ip_id,
                    IPV4_DEFAULT_TTL,
                    &reply,
                ) {
                    let _ = self.queue_ipv4(src_ip, ipv4, now_tick);
                }
            }
            ICMP_ECHO_REPLY => {
                if self.icmpv4_echo_rx.len() >= MAX_ICMPV4_RX_QUEUE {
                    self.icmpv4_echo_rx.pop_front();
                }
                self.icmpv4_echo_rx.push_back(Icmpv4EchoReply {
                    src_ip,
                    identifier: echo.identifier,
                    sequence: echo.sequence,
                    ttl,
                    payload: echo.payload,
                });
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{ETH_TYPE_IPV4, encode_ethernet, parse_ethernet, parse_ipv4};
    use crate::stack::NetConfig;

    #[test]
    fn icmpv4_codec_and_stack_round_trip_echo_request_and_reply() {
        let req = encode_icmpv4_echo_request(0x1337, 5, b"rustic-ping4");
        let parsed = parse_icmpv4_echo(&req).expect("valid icmpv4 request");
        assert_eq!(parsed.icmp_type, ICMP_ECHO_REQUEST);
        assert_eq!(parsed.identifier, 0x1337);
        assert_eq!(parsed.sequence, 5);
        assert_eq!(parsed.payload, b"rustic-ping4");

        // Corrupt payload must fail RFC 1071 checksum verification.
        let mut corrupt = req.clone();
        corrupt[8] ^= 0x55;
        assert_eq!(parse_icmpv4_echo(&corrupt), Err(NetError::Invalid));

        // Two stacks exchange an ICMPv4 ping: stack A sends Echo Request, stack B auto-replies,
        // stack A receives Echo Reply with TTL=64.
        let mut client = NetStack::new(NetConfig {
            mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x10],
            ip: [10, 0, 2, 15],
            netmask: [255, 255, 255, 0],
            gateway: [10, 0, 2, 2],
        });
        let mut peer = NetStack::new(NetConfig {
            mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x02],
            ip: [10, 0, 2, 2],
            netmask: [255, 255, 255, 0],
            gateway: [10, 0, 2, 1],
        });
        client
            .arp_cache
            .insert([10, 0, 2, 2], [0x52, 0x54, 0x00, 0x12, 0x34, 0x02]);

        client
            .send_icmpv4_echo([10, 0, 2, 2], 0xBEEF, 1, b"hello-icmp4")
            .expect("send echo");
        let frames = client.poll_tx_frames(10);
        assert_eq!(frames.len(), 1);
        for f in frames {
            peer.on_rx_frame(&f, 10);
        }
        let reply_frames = peer.poll_tx_frames(11);
        assert_eq!(reply_frames.len(), 1);
        let (eth, ip_bytes) = parse_ethernet(&reply_frames[0]).unwrap();
        assert_eq!(eth.ethertype, ETH_TYPE_IPV4);
        let (ip_hdr, _) = parse_ipv4(ip_bytes).unwrap();
        assert_eq!(ip_hdr.protocol, IP_PROTO_ICMP);

        for f in reply_frames {
            client.on_rx_frame(&f, 12);
        }
        let rep = client.recv_icmpv4_echo_reply().expect("echo reply");
        assert_eq!(rep.src_ip, [10, 0, 2, 2]);
        assert_eq!(rep.identifier, 0xBEEF);
        assert_eq!(rep.sequence, 1);
        assert_eq!(rep.ttl, IPV4_DEFAULT_TTL);
        assert_eq!(rep.payload, b"hello-icmp4");

        // Raw forged reply with bad checksum is silently dropped.
        let bad_ip = encode_ipv4(
            [10, 0, 2, 2],
            [10, 0, 2, 15],
            IP_PROTO_ICMP,
            99,
            55,
            &corrupt,
        )
        .unwrap();
        let bad_eth = encode_ethernet(
            client.config().mac,
            peer.config().mac,
            ETH_TYPE_IPV4,
            &bad_ip,
        );
        client.on_rx_frame(&bad_eth, 14);
        assert!(client.recv_icmpv4_echo_reply().is_none());
    }
}
