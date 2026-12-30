// SPDX-License-Identifier: Apache-2.0
//! Ring-buffered bidirectional L2 Ethernet bridge implementing [`NicTransport`]
//! to couple `net-srv` with the Driver-Domain Wi-Fi VirtIO-MMIO data plane (`M80`).

use alloc::{collections::VecDeque, vec::Vec};

use crate::drivers::NicTransport;
use crate::wire::{STATUS_BOUNDS, STATUS_IO};

const MIN_ETH_FRAME_BYTES: usize = 14;
const MAX_ETH_FRAME_BYTES: usize = 1514;
const MAX_RING_DEPTH: usize = 256;

/// Cumulative byte/frame counters and queue depths for [`BridgeNicTransport`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BridgeNicStats {
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_frames: u64,
    pub rx_frames: u64,
    pub tx_pending: usize,
    pub rx_pending: usize,
    pub shut_down: bool,
}

/// Bidirectional in-memory L2 Ethernet II ring transport implementing [`NicTransport`].
#[derive(Clone, Debug)]
pub struct BridgeNicTransport {
    mac: [u8; 6],
    tx_ring: VecDeque<Vec<u8>>,
    rx_ring: VecDeque<Vec<u8>>,
    tx_bytes: u64,
    rx_bytes: u64,
    tx_frames: u64,
    rx_frames: u64,
    shut_down: bool,
}

impl BridgeNicTransport {
    pub fn new(mac: [u8; 6]) -> Self {
        Self {
            mac,
            tx_ring: VecDeque::new(),
            rx_ring: VecDeque::new(),
            tx_bytes: 0,
            rx_bytes: 0,
            tx_frames: 0,
            rx_frames: 0,
            shut_down: false,
        }
    }

    /// Injects an incoming L2 Ethernet II frame from the Driver Domain into the RX ring.
    pub fn push_rx_frame(&mut self, frame: Vec<u8>) -> bool {
        if self.shut_down
            || !(MIN_ETH_FRAME_BYTES..=MAX_ETH_FRAME_BYTES).contains(&frame.len())
            || self.rx_ring.len() >= MAX_RING_DEPTH
        {
            return false;
        }
        self.rx_ring.push_back(frame);
        true
    }

    /// Pops the oldest guest-transmitted L2 Ethernet II frame from the TX ring.
    pub fn pop_tx_frame(&mut self) -> Option<Vec<u8>> {
        self.tx_ring.pop_front()
    }

    /// Drains all queued guest-transmitted L2 Ethernet II frames in FIFO order.
    pub fn drain_tx_frames(&mut self) -> Vec<Vec<u8>> {
        self.tx_ring.drain(..).collect()
    }

    /// Returns cumulative counters and current ring queue depths.
    pub fn stats(&self) -> BridgeNicStats {
        BridgeNicStats {
            tx_bytes: self.tx_bytes,
            rx_bytes: self.rx_bytes,
            tx_frames: self.tx_frames,
            rx_frames: self.rx_frames,
            tx_pending: self.tx_ring.len(),
            rx_pending: self.rx_ring.len(),
            shut_down: self.shut_down,
        }
    }
}

impl NicTransport for BridgeNicTransport {
    fn mac(&self) -> [u8; 6] {
        self.mac
    }

    fn send_frame(&mut self, frame: &[u8]) -> Result<(), u64> {
        if self.shut_down || self.tx_ring.len() >= MAX_RING_DEPTH {
            return Err(STATUS_IO);
        }
        if !(MIN_ETH_FRAME_BYTES..=MAX_ETH_FRAME_BYTES).contains(&frame.len()) {
            return Err(STATUS_BOUNDS);
        }
        self.tx_ring.push_back(frame.to_vec());
        self.tx_frames = self.tx_frames.saturating_add(1);
        self.tx_bytes = self.tx_bytes.saturating_add(frame.len() as u64);
        Ok(())
    }

    fn recv_frame(&mut self, out: &mut [u8], _timeout_ticks: u64) -> Result<usize, u64> {
        if self.shut_down {
            return Err(STATUS_IO);
        }
        if out.is_empty() {
            return Err(STATUS_BOUNDS);
        }
        let Some(frame) = self.rx_ring.pop_front() else {
            return Ok(0);
        };
        if frame.len() > out.len() {
            return Err(STATUS_BOUNDS);
        }
        out[..frame.len()].copy_from_slice(&frame);
        self.rx_frames = self.rx_frames.saturating_add(1);
        self.rx_bytes = self.rx_bytes.saturating_add(frame.len() as u64);
        Ok(frame.len())
    }

    fn shutdown(&mut self) {
        self.shut_down = true;
        self.tx_ring.clear();
        self.rx_ring.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::drivers::{ClockSource, RngTransport};
    use crate::service::NetService;
    use crate::wire::{Reply, Request};
    use alloc::vec;
    use rustic_net::{
        DHCP_ACK, DHCP_CLIENT_PORT, DHCP_OFFER, DHCP_SERVER_PORT, ETH_TYPE_ARP, ETH_TYPE_IPV4,
        IP_PROTO_UDP, Protocol, encode_arp_reply, encode_ethernet, encode_ipv4, encode_udp,
    };

    const WIFI_MAC: [u8; 6] = [0x02, 0x52, 0x55, 0x53, 0x44, 0x01];
    const AP_GW_MAC: [u8; 6] = [0x02, 0x52, 0x55, 0x53, 0xAA, 0x01];
    const GW_IP: [u8; 4] = [192, 168, 88, 1];
    const LEASE_IP: [u8; 4] = [192, 168, 88, 50];

    struct StepClock(u64);
    impl ClockSource for StepClock {
        fn now_ticks(&mut self) -> u64 {
            self.0 += 1;
            self.0
        }
    }

    struct FixedRng(u8);
    impl RngTransport for FixedRng {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), u64> {
            for b in out.iter_mut() {
                self.0 = self.0.wrapping_add(1);
                *b = self.0;
            }
            Ok(())
        }
        fn shutdown(&mut self) {}
    }

    fn dhcp_reply(xid: [u8; 4], reply_type: u8) -> Vec<u8> {
        let mut d = vec![0u8; 240];
        (d[0], d[1], d[2]) = (2, 1, 6);
        d[4..8].copy_from_slice(&xid);
        d[16..20].copy_from_slice(&LEASE_IP);
        d[28..34].copy_from_slice(&WIFI_MAC);
        d[236..240].copy_from_slice(&[99, 130, 83, 99]);
        d.extend_from_slice(&[
            53, 1, reply_type, 1, 4, 255, 255, 255, 0, 3, 4, 192, 168, 88, 1, 6, 4, 192, 168, 88,
            1, 54, 4, 192, 168, 88, 1, 255,
        ]);
        let udp = encode_udp(GW_IP, [255; 4], DHCP_SERVER_PORT, DHCP_CLIENT_PORT, &d).unwrap();
        let ip = encode_ipv4(GW_IP, [255; 4], IP_PROTO_UDP, 1, 64, &udp).unwrap();
        encode_ethernet(WIFI_MAC, AP_GW_MAC, ETH_TYPE_IPV4, &ip)
    }

    fn dns_a_reply(tx_id: u16, dst_port: u16, answer: [u8; 4]) -> Vec<u8> {
        let mut dns = Vec::from(tx_id.to_be_bytes());
        dns.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        dns.extend_from_slice(b"\x04wifi\x06rustic\x04test\x00\x00\x01\x00\x01");
        dns.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        dns.extend_from_slice(&answer);
        let udp = encode_udp(GW_IP, LEASE_IP, 53, dst_port, &dns).unwrap();
        let ip = encode_ipv4(GW_IP, LEASE_IP, IP_PROTO_UDP, 2, 64, &udp).unwrap();
        encode_ethernet(WIFI_MAC, AP_GW_MAC, ETH_TYPE_IPV4, &ip)
    }

    #[test]
    fn bridge_ring_bounds_stats_and_drain() {
        let mut nic = BridgeNicTransport::new(WIFI_MAC);
        assert_eq!(nic.mac(), WIFI_MAC);
        assert_eq!(nic.send_frame(&[0u8; 13]), Err(STATUS_BOUNDS));
        assert_eq!(nic.send_frame(&vec![0u8; 1515]), Err(STATUS_BOUNDS));
        assert!(!nic.push_rx_frame(vec![0u8; 10]));

        let frame = vec![0xAAu8; 64];
        assert!(nic.send_frame(&frame).is_ok());
        assert!(nic.push_rx_frame(frame.clone()));
        let mut out = [0u8; 128];
        assert_eq!(nic.recv_frame(&mut out, 0), Ok(64));
        assert_eq!(&out[..64], frame.as_slice());
        assert_eq!(
            (
                nic.stats().tx_frames,
                nic.stats().tx_bytes,
                nic.stats().rx_frames,
                nic.stats().rx_bytes
            ),
            (1, 64, 1, 64)
        );
        assert_eq!(nic.drain_tx_frames(), vec![frame]);
        assert!(nic.pop_tx_frame().is_none());

        nic.shutdown();
        assert_eq!(nic.send_frame(&[0u8; 60]), Err(STATUS_IO));
        assert_eq!(nic.recv_frame(&mut out, 0), Err(STATUS_IO));
    }

    #[test]
    fn net_service_exchanges_dhcp_arp_and_ipv4_udp_over_bridge_nic() {
        let bridge = BridgeNicTransport::new(WIFI_MAC);
        let mut svc: NetService<BridgeNicTransport, FixedRng, StepClock> =
            NetService::new(bridge, FixedRng(0), StepClock(0));

        // Start async DHCP (drains stale frames, sets 0.0.0.0, sends DISCOVER with xid [1,2,3,4]).
        let started = svc.dispatch(Request::DhcpStart { flags: 1 }, None);
        assert_eq!(started.status, crate::wire::STATUS_OK);
        assert!(
            svc.nic_mut_for_test()
                .push_rx_frame(dhcp_reply([1, 2, 3, 4], DHCP_OFFER))
        );
        let _ = svc.dispatch(Request::DhcpPoll, None);
        assert!(
            svc.nic_mut_for_test()
                .push_rx_frame(dhcp_reply([1, 2, 3, 4], DHCP_ACK))
        );
        let bound = svc.dispatch(Request::DhcpPoll, None);
        assert_eq!((bound.w1 & 0xFF) as u8, crate::wire::DHCP_STATE_BOUND);
        assert!(svc.dhcp_acquired());
        assert_eq!(
            (svc.net_config().ip, svc.net_config().gateway),
            (LEASE_IP, GW_IP)
        );

        let arp_rep = encode_arp_reply(AP_GW_MAC, GW_IP, WIFI_MAC, LEASE_IP);
        assert!(svc.nic_mut_for_test().push_rx_frame(encode_ethernet(
            WIFI_MAC,
            AP_GW_MAC,
            ETH_TYPE_ARP,
            &arp_rep
        )));
        let tx_id = u16::from_le_bytes([5, 6]);
        let local_port = 49_152 + (u16::from_le_bytes([7, 8]) & 0x3FFF);
        assert!(svc.nic_mut_for_test().push_rx_frame(dns_a_reply(
            tx_id,
            local_port,
            [93, 184, 216, 34]
        )));

        let mut vmo = vec![0u8; 4096];
        let gw = b"192.168.88.1";
        vmo[..gw.len()].copy_from_slice(gw);
        assert_eq!(
            svc.dispatch(
                Request::AllowEgress {
                    host_offset: 0,
                    host_len: gw.len() as u64,
                    protocol: Protocol::Udp,
                    port: 53,
                    ip: None,
                },
                Some(&mut vmo),
            ),
            Reply::egress_allowed(1)
        );
        let host = b"wifi.rustic.test";
        vmo[..host.len()].copy_from_slice(host);
        let resolved = svc.dispatch(
            Request::DnsResolve {
                host_offset: 0,
                host_len: host.len() as u64,
                dns_ip: GW_IP,
                dns_port: 53,
            },
            Some(&mut vmo),
        );
        assert_eq!(resolved, Reply::dns_resolved([93, 184, 216, 34]));
        svc.shutdown();
    }
}
