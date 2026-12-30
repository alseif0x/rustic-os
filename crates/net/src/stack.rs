// SPDX-License-Identifier: Apache-2.0
//! Sans-I/O Ethernet/ARP/IPv4/UDP/TCP network stack.
//!
//! All packet transmission and reception crosses [`NetStack::on_rx_frame`] and
//! [`NetStack::poll_tx_frames`], with caller-supplied monotonic ticks and
//! externally generated cryptographic initial sequence numbers (`isn`).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use crate::error::NetError;
use crate::frame::{
    ARP_OP_REPLY, ARP_OP_REQUEST, BROADCAST_MAC, ETH_TYPE_ARP, ETH_TYPE_IPV4, IP_PROTO_ICMP,
    IP_PROTO_TCP, IP_PROTO_UDP, IPV4_DEFAULT_TTL, TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_PSH,
    TCP_FLAG_RST, TCP_FLAG_SYN, TcpHeader, encode_arp_reply, encode_arp_request, encode_ethernet,
    encode_ipv4, encode_tcp, encode_udp, parse_arp, parse_ethernet, parse_ipv4, parse_tcp,
    parse_udp,
};
use crate::icmp::Icmpv4EchoReply;
use crate::ipv6::{
    ETH_TYPE_IPV6, ICMPV6_ECHO_REPLY, ICMPV6_ECHO_REQUEST, ICMPV6_NEIGHBOR_ADVERT,
    ICMPV6_NEIGHBOR_SOLICIT, ICMPV6_ROUTER_ADVERT, IP_PROTO_ICMPV6, IPV6_ALL_ROUTERS_MULTICAST,
    IPV6_DEFAULT_HOP_LIMIT, NDP_FLAG_OVERRIDE, NDP_FLAG_SOLICITED, NDP_HOP_LIMIT,
    encode_icmpv6_echo_reply, encode_icmpv6_echo_request, encode_ipv6, encode_ndp_neighbor_advert,
    encode_ndp_neighbor_solicit, encode_ndp_router_solicit, encode_tcp_v6, encode_udp_v6,
    is_ipv6_multicast, is_ipv6_multicast_mac, link_local_from_mac, multicast_mac_for_ipv6,
    parse_icmpv6_echo, parse_ipv6, parse_ndp_neighbor_advert, parse_ndp_neighbor_solicit,
    parse_ndp_router_advert, parse_tcp_v6, parse_udp_v6, slaac_address_from_prefix,
    solicited_node_multicast_ip,
};

/// Maximum TCP segment payload size (MSS).
pub const TCP_MSS: usize = 1400;
/// Maximum advertised TCP receive window per connection.
pub const TCP_RX_WINDOW: u16 = 32_768;
/// Default TCP retransmission timeout in caller monotonic ticks.
pub const DEFAULT_TCP_RTO_TICKS: u64 = 20;
/// Maximum TCP retransmissions before closing a stalled connection.
pub const MAX_TCP_RETRIES: u8 = 12;
/// Maximum queued outbound TCP payload bytes per connection.
pub const MAX_TCP_TX_BUFFER: usize = 262_144;
/// Maximum buffered out-of-order TCP segments per connection.
pub const MAX_TCP_OOO_SEGMENTS: usize = 32;
/// Maximum queued incoming UDP datagrams across all ports.
pub const MAX_UDP_RX_QUEUE: usize = 64;
/// Maximum IPv4 packets queued awaiting ARP resolution.
pub const MAX_PENDING_ARP_PACKETS: usize = 64;
/// Ticks between repeated ARP requests for an unresolved next-hop.
pub const ARP_RETRY_TICKS: u64 = 10;
/// Ticks before dropping stale packets awaiting ARP resolution.
pub const ARP_TIMEOUT_TICKS: u64 = 200;

/// Static IPv4 interface configuration for [`NetStack`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetConfig {
    pub mac: [u8; 6],
    pub ip: [u8; 4],
    pub netmask: [u8; 4],
    pub gateway: [u8; 4],
}

/// Opaque handle identifying one TCP connection inside [`NetStack`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TcpConnId(pub u32);

/// Public TCP connection lifecycle state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpState {
    SynSent,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InternalTcpState {
    SynSent,
    SynReceived,
    Established,
    FinWait1,
    FinWait2,
    CloseWait,
    Closing,
    LastAck,
    Closed,
}

impl InternalTcpState {
    const fn to_public(self) -> TcpState {
        match self {
            Self::SynSent | Self::SynReceived => TcpState::SynSent,
            Self::Established => TcpState::Established,
            Self::FinWait1 | Self::Closing | Self::LastAck => TcpState::FinWait1,
            Self::FinWait2 => TcpState::FinWait2,
            Self::CloseWait => TcpState::CloseWait,
            Self::Closed => TcpState::Closed,
        }
    }
}

struct PendingIpv4 {
    next_hop: [u8; 4],
    ipv4_packet: Vec<u8>,
    queued_tick: u64,
}

struct PendingIpv6 {
    next_hop: [u8; 16],
    ipv6_packet: Vec<u8>,
    queued_tick: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PeerAddr {
    V4([u8; 4]),
    V6([u8; 16]),
}

struct UdpDatagram {
    dst_port: u16,
    src_ip: [u8; 4],
    src_port: u16,
    payload: Vec<u8>,
}

struct Udp6Datagram {
    dst_port: u16,
    src_ip: [u8; 16],
    src_port: u16,
    payload: Vec<u8>,
}

struct Icmpv6EchoReply {
    src_ip: [u8; 16],
    identifier: u16,
    sequence: u16,
    payload: Vec<u8>,
}

pub(crate) struct TcpConn {
    pub(crate) local_port: u16,
    pub(crate) peer: PeerAddr,
    pub(crate) dst_port: u16,
    pub(crate) state: InternalTcpState,
    pub(crate) reset: bool,

    // Transmit state
    snd_una: u32,
    pub(crate) snd_nxt: u32,
    snd_max: u32,
    snd_wnd: u32,
    pub(crate) tx_buf: VecDeque<u8>,
    pub(crate) fin_queued: bool,
    fin_seq: Option<u32>,
    dup_acks: u8,
    rto_deadline: Option<u64>,
    rto_ticks: u64,
    retries: u8,

    // Receive state
    pub(crate) rcv_nxt: u32,
    pub(crate) rx_buf: VecDeque<u8>,
    ooo: BTreeMap<u32, Vec<u8>>,
    peer_fin_seq: Option<u32>,
    pub(crate) last_adv_wnd: u16,
}

impl TcpConn {
    pub(crate) fn rx_window(&self) -> u16 {
        let used = self.rx_buf.len().min(usize::from(TCP_RX_WINDOW)) as u16;
        TCP_RX_WINDOW.saturating_sub(used)
    }

    fn in_flight(&self) -> usize {
        self.snd_nxt.wrapping_sub(self.snd_una) as usize
    }

    fn has_unacked(&self) -> bool {
        match self.state {
            InternalTcpState::SynSent | InternalTcpState::SynReceived => true,
            InternalTcpState::Closed => false,
            _ => seq_lt(self.snd_una, self.snd_max),
        }
    }

    fn copy_tx_slice(&self, offset: usize, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        for i in offset..offset + len {
            if let Some(&b) = self.tx_buf.get(i) {
                out.push(b);
            }
        }
        out
    }

    fn arm_rto(&mut self, now_tick: u64, base_rto: u64) {
        self.rto_ticks = base_rto;
        self.retries = 0;
        self.rto_deadline = Some(now_tick.saturating_add(base_rto));
    }

    fn clear_rto(&mut self) {
        self.rto_deadline = None;
        self.retries = 0;
    }

    fn buffer_ooo(&mut self, seg_seq: u32, payload: &[u8]) {
        if payload.is_empty() || self.ooo.len() >= MAX_TCP_OOO_SEGMENTS {
            return;
        }
        let replace = match self.ooo.get(&seg_seq) {
            Some(existing) => payload.len() > existing.len(),
            None => true,
        };
        if replace {
            self.ooo.insert(seg_seq, payload.to_vec());
        }
    }

    /// Drains any out-of-order segments that are now contiguous with `rcv_nxt`.
    pub(crate) fn drain_contiguous_ooo(&mut self) {
        loop {
            let next_key = self
                .ooo
                .keys()
                .copied()
                .find(|&seq| seq_le(seq, self.rcv_nxt));
            let Some(key) = next_key else {
                break;
            };
            let Some(seg) = self.ooo.remove(&key) else {
                break;
            };
            let overlap = self.rcv_nxt.wrapping_sub(key) as usize;
            if overlap < seg.len() {
                let tail = &seg[overlap..];
                let space = usize::from(TCP_RX_WINDOW).saturating_sub(self.rx_buf.len());
                let take = tail.len().min(space);
                self.rx_buf.extend(tail[..take].iter().copied());
                self.rcv_nxt = self.rcv_nxt.wrapping_add(take as u32);
                if take < tail.len() {
                    // Preserve remainder if RX buffer temporarily hit window ceiling.
                    self.ooo.insert(self.rcv_nxt, tail[take..].to_vec());
                    break;
                }
            }
        }
    }
}

/// Sans-I/O Ethernet II / ARP / IPv4 / IPv6 / NDP / ICMPv6 / UDP / TCP stack.
pub struct NetStack {
    pub(crate) config: NetConfig,
    /// Resolved IPv4-to-MAC ARP cache.
    pub arp_cache: BTreeMap<[u8; 4], [u8; 6]>,
    arp_last_req: BTreeMap<[u8; 4], u64>,
    pending_arp: Vec<PendingIpv4>,
    /// Auto-derived RFC 4291 EUI-64 link-local IPv6 address (`fe80::/64`).
    ipv6_link_local: [u8; 16],
    /// Optional configured global/ULA IPv6 unicast address.
    ipv6_global: Option<[u8; 16]>,
    /// Optional IPv6 default gateway (typically link-local `fe80::...`).
    ipv6_gateway: Option<[u8; 16]>,
    /// Resolved IPv6-to-MAC Neighbor Discovery (NDP) cache.
    pub ndp_cache: BTreeMap<[u8; 16], [u8; 6]>,
    ndp_last_req: BTreeMap<[u8; 16], u64>,
    pending_ndp: Vec<PendingIpv6>,
    udp6_rx: VecDeque<Udp6Datagram>,
    pub(crate) icmpv4_echo_rx: VecDeque<Icmpv4EchoReply>,
    icmpv6_echo_rx: VecDeque<Icmpv6EchoReply>,
    tx_queue: Vec<Vec<u8>>,
    udp_rx: VecDeque<UdpDatagram>,
    pub(crate) tcp_conns: BTreeMap<TcpConnId, TcpConn>,
    pub(crate) tcp_listeners: BTreeMap<u16, u32>,
    pub(crate) tcp_accepted: VecDeque<(u16, TcpConnId)>,
    next_conn_id: u32,
    next_ip_id: u16,
    base_rto_ticks: u64,
    pub(crate) last_tick: u64,
}

impl NetStack {
    /// Creates a new [`NetStack`] bound to `config`.
    pub fn new(config: NetConfig) -> Self {
        Self {
            config,
            arp_cache: BTreeMap::new(),
            arp_last_req: BTreeMap::new(),
            pending_arp: Vec::new(),
            ipv6_link_local: link_local_from_mac(config.mac),
            ipv6_global: None,
            ipv6_gateway: None,
            ndp_cache: BTreeMap::new(),
            ndp_last_req: BTreeMap::new(),
            pending_ndp: Vec::new(),
            udp6_rx: VecDeque::new(),
            icmpv4_echo_rx: VecDeque::new(),
            icmpv6_echo_rx: VecDeque::new(),
            tx_queue: Vec::new(),
            udp_rx: VecDeque::new(),
            tcp_conns: BTreeMap::new(),
            tcp_listeners: BTreeMap::new(),
            tcp_accepted: VecDeque::new(),
            next_conn_id: 1,
            next_ip_id: 1,
            base_rto_ticks: DEFAULT_TCP_RTO_TICKS,
            last_tick: 0,
        }
    }

    /// Returns the EUI-64 link-local IPv6 address derived from the NIC MAC.
    pub const fn ipv6_link_local(&self) -> [u8; 16] {
        self.ipv6_link_local
    }

    /// Returns the configured global IPv6 address, if any.
    pub const fn ipv6_global(&self) -> Option<[u8; 16]> {
        self.ipv6_global
    }

    /// Returns the learned or configured IPv6 default gateway, if any.
    pub const fn ipv6_gateway(&self) -> Option<[u8; 16]> {
        self.ipv6_gateway
    }

    /// Configures an optional global/ULA IPv6 address and default IPv6 gateway.
    pub fn configure_ipv6(&mut self, global: Option<[u8; 16]>, gateway: Option<[u8; 16]>) {
        self.ipv6_global = global;
        self.ipv6_gateway = gateway;
    }

    /// Emits an RFC 4861 Router Solicitation (`ff02::2`) to trigger SLAAC Router Advertisement.
    pub fn send_router_solicit(&mut self) -> Result<(), NetError> {
        let src = self.ipv6_link_local;
        let rs = encode_ndp_router_solicit(src, Some(self.config.mac));
        let pkt = encode_ipv6(
            src,
            IPV6_ALL_ROUTERS_MULTICAST,
            IP_PROTO_ICMPV6,
            NDP_HOP_LIMIT,
            &rs,
        )?;
        self.tx_queue.push(encode_ethernet(
            multicast_mac_for_ipv6(IPV6_ALL_ROUTERS_MULTICAST),
            self.config.mac,
            ETH_TYPE_IPV6,
            &pkt,
        ));
        Ok(())
    }

    /// Emits an RFC 4861 NDP Neighbor Solicitation to resolve `target`'s Ethernet MAC.
    pub fn send_ndp_solicit(&mut self, target: [u8; 16]) -> Result<(), NetError> {
        let src = self.ipv6_link_local;
        let dst = solicited_node_multicast_ip(target);
        let ns = encode_ndp_neighbor_solicit(src, dst, target, Some(self.config.mac));
        let pkt = encode_ipv6(src, dst, IP_PROTO_ICMPV6, NDP_HOP_LIMIT, &ns)?;
        self.tx_queue.push(encode_ethernet(
            multicast_mac_for_ipv6(dst),
            self.config.mac,
            ETH_TYPE_IPV6,
            &pkt,
        ));
        Ok(())
    }

    /// Sends one ICMPv6 Echo Request (`type = 128`) to `dst_ip`.
    pub fn send_icmpv6_echo(
        &mut self,
        dst_ip: [u8; 16],
        identifier: u16,
        sequence: u16,
        payload: &[u8],
    ) -> Result<(), NetError> {
        let src_ip = self.select_ipv6_src(dst_ip);
        let echo = encode_icmpv6_echo_request(src_ip, dst_ip, identifier, sequence, payload);
        let pkt = encode_ipv6(
            src_ip,
            dst_ip,
            IP_PROTO_ICMPV6,
            IPV6_DEFAULT_HOP_LIMIT,
            &echo,
        )?;
        self.emit_ipv6_packet(dst_ip, pkt)
    }

    /// Pops the oldest received ICMPv6 Echo Reply `(src_ip, identifier, sequence, payload)`.
    pub fn recv_icmpv6_echo_reply(&mut self) -> Option<([u8; 16], u16, u16, Vec<u8>)> {
        self.icmpv6_echo_rx
            .pop_front()
            .map(|r| (r.src_ip, r.identifier, r.sequence, r.payload))
    }

    /// Sends one UDPv6 datagram to `(dst_ip, dst_port)` from `src_port`.
    pub fn send_udp_v6(
        &mut self,
        dst_ip: [u8; 16],
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Result<(), NetError> {
        let src_ip = self.select_ipv6_src(dst_ip);
        let udp = encode_udp_v6(src_ip, dst_ip, src_port, dst_port, payload)?;
        let pkt = encode_ipv6(src_ip, dst_ip, IP_PROTO_UDP, IPV6_DEFAULT_HOP_LIMIT, &udp)?;
        self.emit_ipv6_packet(dst_ip, pkt)
    }

    /// Pops the oldest received UDPv6 datagram addressed to `local_port`.
    pub fn recv_udp_v6(&mut self, local_port: u16) -> Option<([u8; 16], u16, Vec<u8>)> {
        let pos = self.udp6_rx.iter().position(|d| d.dst_port == local_port)?;
        let dgram = self.udp6_rx.remove(pos)?;
        Some((dgram.src_ip, dgram.src_port, dgram.payload))
    }

    /// Returns the interface configuration.
    pub const fn config(&self) -> NetConfig {
        self.config
    }

    /// Reconfigures IPv4 address, netmask, and gateway, clearing stale ARP and UDP buffers.
    pub fn reconfigure(&mut self, config: NetConfig) {
        self.config = config;
        self.ipv6_link_local = link_local_from_mac(config.mac);
        self.arp_cache.clear();
        self.arp_last_req.clear();
        self.pending_arp.clear();
        self.udp_rx.clear();
    }

    /// Drops all buffered incoming UDPv4 datagrams.
    pub fn clear_udp_rx(&mut self) {
        self.udp_rx.clear();
    }

    /// Emits a limited-broadcast (`255.255.255.255`) UDP datagram directly over Ethernet
    /// broadcast (used by DHCPv4 before an IPv4 address is bound).
    pub fn send_udp_broadcast(
        &mut self,
        src_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Result<(), NetError> {
        let dst_ip = [255, 255, 255, 255];
        let udp = encode_udp(src_ip, dst_ip, src_port, dst_port, payload)?;
        let ip_id = self.alloc_ip_id();
        let ipv4 = encode_ipv4(src_ip, dst_ip, IP_PROTO_UDP, ip_id, IPV4_DEFAULT_TTL, &udp)?;
        self.tx_queue.push(encode_ethernet(
            BROADCAST_MAC,
            self.config.mac,
            ETH_TYPE_IPV4,
            &ipv4,
        ));
        Ok(())
    }

    /// Overrides the base TCP retransmission timeout in ticks (minimum 1).
    pub fn set_retransmit_ticks(&mut self, ticks: u64) {
        self.base_rto_ticks = ticks.max(1);
    }

    /// Explicitly emits an ARP request for `target_ip`.
    pub fn send_arp_request(&mut self, target_ip: [u8; 4], now_tick: u64) {
        self.last_tick = now_tick;
        let arp = encode_arp_request(self.config.mac, self.config.ip, target_ip);
        self.tx_queue.push(encode_ethernet(
            BROADCAST_MAC,
            self.config.mac,
            ETH_TYPE_ARP,
            &arp,
        ));
        self.arp_last_req.insert(target_ip, now_tick);
    }

    /// Sends one UDP datagram to `(dst_ip, dst_port)` from `src_port`.
    pub fn send_udp(
        &mut self,
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        payload: &[u8],
    ) -> Result<(), NetError> {
        let udp = encode_udp(self.config.ip, dst_ip, src_port, dst_port, payload)?;
        let ip_id = self.alloc_ip_id();
        let ipv4 = encode_ipv4(
            self.config.ip,
            dst_ip,
            IP_PROTO_UDP,
            ip_id,
            IPV4_DEFAULT_TTL,
            &udp,
        )?;
        self.queue_ipv4(dst_ip, ipv4, self.last_tick)
    }

    /// Pops the oldest received UDP datagram addressed to `local_port`, returning
    /// `(src_ip, src_port, payload)`.
    pub fn recv_udp(&mut self, local_port: u16) -> Option<([u8; 4], u16, Vec<u8>)> {
        let pos = self.udp_rx.iter().position(|d| d.dst_port == local_port)?;
        let dgram = self.udp_rx.remove(pos)?;
        Some((dgram.src_ip, dgram.src_port, dgram.payload))
    }

    /// Initiates an outbound TCP 3-way handshake using caller-supplied entropy `isn`.
    pub fn tcp_connect(
        &mut self,
        dst_ip: [u8; 4],
        dst_port: u16,
        local_port: u16,
        isn: u32,
        now_tick: u64,
    ) -> TcpConnId {
        self.tcp_connect_peer(PeerAddr::V4(dst_ip), dst_port, local_port, isn, now_tick)
    }

    /// Initiates a TCP connection over IPv6 to `dst_ip:dst_port` with initial sequence `isn`.
    pub fn tcp_connect_v6(
        &mut self,
        dst_ip: [u8; 16],
        dst_port: u16,
        local_port: u16,
        isn: u32,
        now_tick: u64,
    ) -> TcpConnId {
        self.tcp_connect_peer(PeerAddr::V6(dst_ip), dst_port, local_port, isn, now_tick)
    }

    fn tcp_connect_peer(
        &mut self,
        peer: PeerAddr,
        dst_port: u16,
        local_port: u16,
        isn: u32,
        now_tick: u64,
    ) -> TcpConnId {
        self.last_tick = now_tick;
        let id = self.alloc_conn_id();
        let mut conn = TcpConn {
            local_port,
            peer,
            dst_port,
            state: InternalTcpState::SynSent,
            reset: false,
            snd_una: isn,
            snd_nxt: isn.wrapping_add(1),
            snd_max: isn.wrapping_add(1),
            snd_wnd: u32::from(TCP_RX_WINDOW),
            tx_buf: VecDeque::new(),
            fin_queued: false,
            fin_seq: None,
            dup_acks: 0,
            rto_deadline: None,
            rto_ticks: self.base_rto_ticks,
            retries: 0,
            rcv_nxt: 0,
            rx_buf: VecDeque::new(),
            ooo: BTreeMap::new(),
            peer_fin_seq: None,
            last_adv_wnd: TCP_RX_WINDOW,
        };
        conn.arm_rto(now_tick, self.base_rto_ticks);
        self.tcp_conns.insert(id, conn);

        let syn = TcpHeader {
            src_port: local_port,
            dst_port,
            seq: isn,
            ack: 0,
            flags: TCP_FLAG_SYN,
            window: TCP_RX_WINDOW,
            checksum: 0,
            urgent_ptr: 0,
        };
        let _ = self.emit_tcp_segment(peer, &syn, &[], now_tick);
        id
    }

    /// Queues `data` onto an established TCP connection and emits MSS-sized segments.
    pub fn tcp_send(&mut self, id: TcpConnId, data: &[u8], now_tick: u64) -> Result<(), NetError> {
        self.last_tick = now_tick;
        let Some(conn) = self.tcp_conns.get_mut(&id) else {
            return Err(NetError::TcpClosed);
        };
        if conn.reset {
            return Err(NetError::TcpReset);
        }
        match conn.state {
            InternalTcpState::Established | InternalTcpState::CloseWait => {}
            InternalTcpState::SynSent | InternalTcpState::SynReceived => {
                return Err(NetError::Invalid);
            }
            _ => return Err(NetError::TcpClosed),
        }
        if conn.fin_queued {
            return Err(NetError::TcpClosed);
        }
        if conn.tx_buf.len().saturating_add(data.len()) > MAX_TCP_TX_BUFFER {
            return Err(NetError::Full);
        }
        conn.tx_buf.extend(data.iter().copied());
        self.pump_tcp_tx(id, now_tick);
        Ok(())
    }

    /// Drains all in-order received bytes from TCP connection `id` and updates RX window.
    pub fn tcp_recv(&mut self, id: TcpConnId) -> Vec<u8> {
        let mut send_window_update: Option<(PeerAddr, TcpHeader)> = None;
        let out = if let Some(conn) = self.tcp_conns.get_mut(&id) {
            let drained: Vec<u8> = conn.rx_buf.drain(..).collect();
            let new_wnd = conn.rx_window();
            if !drained.is_empty()
                && conn.last_adv_wnd < (TCP_MSS as u16)
                && new_wnd >= (TCP_MSS as u16)
                && matches!(
                    conn.state,
                    InternalTcpState::Established
                        | InternalTcpState::FinWait1
                        | InternalTcpState::FinWait2
                )
            {
                conn.last_adv_wnd = new_wnd;
                send_window_update = Some((
                    conn.peer,
                    TcpHeader {
                        src_port: conn.local_port,
                        dst_port: conn.dst_port,
                        seq: conn.snd_nxt,
                        ack: conn.rcv_nxt,
                        flags: TCP_FLAG_ACK,
                        window: new_wnd,
                        checksum: 0,
                        urgent_ptr: 0,
                    },
                ));
            }
            drained
        } else {
            Vec::new()
        };

        if let Some((peer, hdr)) = send_window_update {
            let _ = self.emit_tcp_segment(peer, &hdr, &[], self.last_tick);
        }
        out
    }

    /// Initiates a clean TCP `FIN+ACK` close on connection `id`.
    pub fn tcp_close(&mut self, id: TcpConnId, now_tick: u64) -> Result<(), NetError> {
        self.last_tick = now_tick;
        let Some(conn) = self.tcp_conns.get_mut(&id) else {
            return Err(NetError::TcpClosed);
        };
        match conn.state {
            InternalTcpState::SynSent | InternalTcpState::SynReceived => {
                conn.state = InternalTcpState::Closed;
                conn.clear_rto();
                return Ok(());
            }
            InternalTcpState::Established => {
                conn.fin_queued = true;
                conn.state = InternalTcpState::FinWait1;
            }
            InternalTcpState::CloseWait => {
                conn.fin_queued = true;
                conn.state = InternalTcpState::LastAck;
            }
            InternalTcpState::FinWait1
            | InternalTcpState::FinWait2
            | InternalTcpState::Closing
            | InternalTcpState::LastAck
            | InternalTcpState::Closed => return Ok(()),
        }
        self.pump_tcp_tx(id, now_tick);
        Ok(())
    }

    /// Returns the public [`TcpState`] of `id` (or [`TcpState::Closed`] if unknown).
    pub fn tcp_state(&self, id: TcpConnId) -> TcpState {
        self.tcp_conns
            .get(&id)
            .map_or(TcpState::Closed, |conn| conn.state.to_public())
    }

    /// Returns `true` if connection `id` was aborted by a peer `RST`.
    pub fn tcp_is_reset(&self, id: TcpConnId) -> bool {
        self.tcp_conns.get(&id).is_some_and(|conn| conn.reset)
    }

    /// Removes a closed TCP connection entry from the table.
    pub fn tcp_remove(&mut self, id: TcpConnId) {
        self.tcp_conns.remove(&id);
    }

    /// Processes one inbound raw Ethernet II frame at monotonic tick `now_tick`.
    pub fn on_rx_frame(&mut self, eth_frame: &[u8], now_tick: u64) {
        self.last_tick = now_tick;
        let Ok((eth, payload)) = parse_ethernet(eth_frame) else {
            return;
        };
        if eth.dst_mac != self.config.mac
            && eth.dst_mac != BROADCAST_MAC
            && !is_ipv6_multicast_mac(eth.dst_mac)
        {
            return;
        }
        match eth.ethertype {
            ETH_TYPE_ARP => self.handle_arp(payload, now_tick),
            ETH_TYPE_IPV4 => self.handle_ipv4(eth.src_mac, payload, now_tick),
            ETH_TYPE_IPV6 => self.handle_ipv6(eth.src_mac, payload, now_tick),
            _ => {}
        }
    }

    /// Drives ARP/NDP retries and TCP retransmission timers for `now_tick`, then drains
    /// and returns all outbound raw Ethernet II frames.
    pub fn poll_tx_frames(&mut self, now_tick: u64) -> Vec<Vec<u8>> {
        self.last_tick = now_tick;
        self.poll_pending_arp(now_tick);
        self.poll_pending_ndp(now_tick);
        self.poll_tcp_timers(now_tick);
        core::mem::take(&mut self.tx_queue)
    }

    fn alloc_conn_id(&mut self) -> TcpConnId {
        let id = TcpConnId(self.next_conn_id);
        self.next_conn_id = self.next_conn_id.wrapping_add(1).max(1);
        id
    }

    pub(crate) fn alloc_ip_id(&mut self) -> u16 {
        let id = self.next_ip_id;
        self.next_ip_id = self.next_ip_id.wrapping_add(1).max(1);
        id
    }

    fn next_hop(&self, dst_ip: [u8; 4]) -> Result<[u8; 4], NetError> {
        if dst_ip == [255, 255, 255, 255] {
            return Ok(dst_ip);
        }
        let same_subnet = (0..4).all(|i| {
            (dst_ip[i] & self.config.netmask[i]) == (self.config.ip[i] & self.config.netmask[i])
        });
        if same_subnet {
            Ok(dst_ip)
        } else if self.config.gateway != [0, 0, 0, 0] {
            Ok(self.config.gateway)
        } else {
            Err(NetError::NoRoute)
        }
    }

    pub(crate) fn queue_ipv4(
        &mut self,
        dst_ip: [u8; 4],
        ipv4_packet: Vec<u8>,
        now_tick: u64,
    ) -> Result<(), NetError> {
        let hop = self.next_hop(dst_ip)?;
        if hop == [255, 255, 255, 255] {
            self.tx_queue.push(encode_ethernet(
                BROADCAST_MAC,
                self.config.mac,
                ETH_TYPE_IPV4,
                &ipv4_packet,
            ));
            return Ok(());
        }
        if let Some(&dst_mac) = self.arp_cache.get(&hop) {
            self.tx_queue.push(encode_ethernet(
                dst_mac,
                self.config.mac,
                ETH_TYPE_IPV4,
                &ipv4_packet,
            ));
            return Ok(());
        }
        if self.pending_arp.len() >= MAX_PENDING_ARP_PACKETS {
            self.pending_arp.remove(0);
        }
        self.pending_arp.push(PendingIpv4 {
            next_hop: hop,
            ipv4_packet,
            queued_tick: now_tick,
        });
        let should_request = match self.arp_last_req.get(&hop) {
            None => true,
            Some(&last) => now_tick.saturating_sub(last) >= ARP_RETRY_TICKS,
        };
        if should_request {
            self.send_arp_request(hop, now_tick);
        }
        Ok(())
    }

    fn handle_arp(&mut self, payload: &[u8], _now_tick: u64) {
        let Ok(arp) = parse_arp(payload) else {
            return;
        };
        if arp.sender_ip != [0, 0, 0, 0] {
            self.arp_cache.insert(arp.sender_ip, arp.sender_mac);
            self.arp_last_req.remove(&arp.sender_ip);
            self.flush_pending_arp(arp.sender_ip, arp.sender_mac);
        }
        if arp.operation == ARP_OP_REQUEST && arp.target_ip == self.config.ip {
            let reply = encode_arp_reply(
                self.config.mac,
                self.config.ip,
                arp.sender_mac,
                arp.sender_ip,
            );
            self.tx_queue.push(encode_ethernet(
                arp.sender_mac,
                self.config.mac,
                ETH_TYPE_ARP,
                &reply,
            ));
        } else if arp.operation == ARP_OP_REPLY && arp.target_ip == self.config.ip {
            self.arp_cache.insert(arp.sender_ip, arp.sender_mac);
            self.flush_pending_arp(arp.sender_ip, arp.sender_mac);
        }
    }

    fn flush_pending_arp(&mut self, hop_ip: [u8; 4], dst_mac: [u8; 6]) {
        let mut remaining = Vec::new();
        for entry in core::mem::take(&mut self.pending_arp) {
            if entry.next_hop == hop_ip {
                self.tx_queue.push(encode_ethernet(
                    dst_mac,
                    self.config.mac,
                    ETH_TYPE_IPV4,
                    &entry.ipv4_packet,
                ));
            } else {
                remaining.push(entry);
            }
        }
        self.pending_arp = remaining;
    }

    fn poll_pending_arp(&mut self, now_tick: u64) {
        self.pending_arp
            .retain(|entry| now_tick.saturating_sub(entry.queued_tick) < ARP_TIMEOUT_TICKS);

        let mut hops_to_request = Vec::new();
        for entry in &self.pending_arp {
            if self.arp_cache.contains_key(&entry.next_hop) {
                continue;
            }
            let due = match self.arp_last_req.get(&entry.next_hop) {
                None => true,
                Some(&last) => now_tick.saturating_sub(last) >= ARP_RETRY_TICKS,
            };
            if due && !hops_to_request.contains(&entry.next_hop) {
                hops_to_request.push(entry.next_hop);
            }
        }
        for hop in hops_to_request {
            self.send_arp_request(hop, now_tick);
        }
    }

    fn handle_ipv4(&mut self, src_mac: [u8; 6], payload: &[u8], now_tick: u64) {
        let Ok((ip_hdr, ip_payload)) = parse_ipv4(payload) else {
            return;
        };
        // Opportunistically cache on-link sender MAC to avoid redundant ARP chatter.
        if self.next_hop(ip_hdr.src_ip).ok() == Some(ip_hdr.src_ip) && src_mac != BROADCAST_MAC {
            self.arp_cache.entry(ip_hdr.src_ip).or_insert(src_mac);
        }
        let accept_unconfigured_dhcp =
            self.config.ip == [0, 0, 0, 0] && ip_hdr.protocol == IP_PROTO_UDP;
        if ip_hdr.dst_ip != self.config.ip
            && ip_hdr.dst_ip != [255, 255, 255, 255]
            && !accept_unconfigured_dhcp
        {
            return;
        }
        match ip_hdr.protocol {
            IP_PROTO_ICMP if ip_hdr.dst_ip == self.config.ip => {
                self.handle_icmpv4(ip_hdr.src_ip, ip_hdr.ttl, ip_payload, now_tick);
            }
            IP_PROTO_UDP => self.handle_udp(ip_hdr.src_ip, ip_hdr.dst_ip, ip_payload),
            IP_PROTO_TCP if ip_hdr.dst_ip == self.config.ip => {
                if let Ok((tcp, body)) = parse_tcp(ip_hdr.src_ip, ip_hdr.dst_ip, ip_payload) {
                    self.handle_tcp_parsed(PeerAddr::V4(ip_hdr.src_ip), tcp, body, now_tick);
                }
            }
            _ => {}
        }
    }

    fn handle_udp(&mut self, src_ip: [u8; 4], dst_ip: [u8; 4], payload: &[u8]) {
        let Ok((udp, body)) = parse_udp(src_ip, dst_ip, payload) else {
            return;
        };
        if self.config.ip == [0, 0, 0, 0] && udp.dst_port != crate::dhcp::DHCP_CLIENT_PORT {
            return;
        }
        if self.udp_rx.len() >= MAX_UDP_RX_QUEUE {
            self.udp_rx.pop_front();
        }
        self.udp_rx.push_back(UdpDatagram {
            dst_port: udp.dst_port,
            src_ip,
            src_port: udp.src_port,
            payload: body.to_vec(),
        });
    }

    fn handle_tcp_parsed(
        &mut self,
        src_peer: PeerAddr,
        tcp: TcpHeader,
        payload: &[u8],
        now_tick: u64,
    ) {
        let existing_id = self.tcp_conns.iter().find_map(|(&id, conn)| {
            (conn.state != InternalTcpState::Closed
                && conn.peer == src_peer
                && conn.dst_port == tcp.src_port
                && conn.local_port == tcp.dst_port)
                .then_some(id)
        });

        let Some(id) = existing_id else {
            // Check passive TCP listeners on incoming pure SYN.
            if tcp.flags & TCP_FLAG_SYN != 0
                && tcp.flags & (TCP_FLAG_ACK | TCP_FLAG_RST) == 0
                && let Some(&base_isn) = self.tcp_listeners.get(&tcp.dst_port)
            {
                let server_isn = base_isn.wrapping_add(self.next_conn_id.wrapping_mul(64_000));
                let conn_id = self.alloc_conn_id();
                let mut conn = TcpConn {
                    local_port: tcp.dst_port,
                    peer: src_peer,
                    dst_port: tcp.src_port,
                    state: InternalTcpState::SynReceived,
                    reset: false,
                    snd_una: server_isn,
                    snd_nxt: server_isn.wrapping_add(1),
                    snd_max: server_isn.wrapping_add(1),
                    snd_wnd: u32::from(tcp.window),
                    tx_buf: VecDeque::new(),
                    fin_queued: false,
                    fin_seq: None,
                    dup_acks: 0,
                    rto_deadline: None,
                    rto_ticks: self.base_rto_ticks,
                    retries: 0,
                    rcv_nxt: tcp.seq.wrapping_add(1),
                    rx_buf: VecDeque::new(),
                    ooo: BTreeMap::new(),
                    peer_fin_seq: None,
                    last_adv_wnd: TCP_RX_WINDOW,
                };
                conn.arm_rto(now_tick, self.base_rto_ticks);
                self.tcp_conns.insert(conn_id, conn);

                let syn_ack = TcpHeader {
                    src_port: tcp.dst_port,
                    dst_port: tcp.src_port,
                    seq: server_isn,
                    ack: tcp.seq.wrapping_add(1),
                    flags: TCP_FLAG_SYN | TCP_FLAG_ACK,
                    window: TCP_RX_WINDOW,
                    checksum: 0,
                    urgent_ptr: 0,
                };
                let _ = self.emit_tcp_segment(src_peer, &syn_ack, &[], now_tick);
            }
            return;
        };

        let mut immediate_reply: Option<(PeerAddr, TcpHeader, Vec<u8>)> = None;
        let mut need_pump = false;
        let mut accepted_port: Option<u16> = None;

        if let Some(conn) = self.tcp_conns.get_mut(&id) {
            let has_syn = tcp.flags & TCP_FLAG_SYN != 0;
            let has_ack = tcp.flags & TCP_FLAG_ACK != 0;
            let has_fin = tcp.flags & TCP_FLAG_FIN != 0;
            let has_rst = tcp.flags & TCP_FLAG_RST != 0;

            if has_rst {
                let valid_rst = match conn.state {
                    InternalTcpState::SynSent => has_ack && tcp.ack == conn.snd_nxt,
                    _ => {
                        seq_ge(tcp.seq, conn.rcv_nxt)
                            && seq_le(tcp.seq, conn.rcv_nxt.wrapping_add(u32::from(TCP_RX_WINDOW)))
                    }
                };
                if valid_rst {
                    conn.state = InternalTcpState::Closed;
                    conn.reset = true;
                    conn.tx_buf.clear();
                    conn.clear_rto();
                }
                return;
            }

            match conn.state {
                InternalTcpState::SynSent => {
                    if has_syn && has_ack && tcp.ack == conn.snd_nxt {
                        conn.snd_una = tcp.ack;
                        conn.snd_wnd = u32::from(tcp.window);
                        conn.rcv_nxt = tcp.seq.wrapping_add(1);
                        conn.state = InternalTcpState::Established;
                        conn.clear_rto();
                        let wnd = conn.rx_window();
                        conn.last_adv_wnd = wnd;
                        immediate_reply = Some((
                            conn.peer,
                            TcpHeader {
                                src_port: conn.local_port,
                                dst_port: conn.dst_port,
                                seq: conn.snd_nxt,
                                ack: conn.rcv_nxt,
                                flags: TCP_FLAG_ACK,
                                window: wnd,
                                checksum: 0,
                                urgent_ptr: 0,
                            },
                            Vec::new(),
                        ));
                    }
                }
                InternalTcpState::SynReceived => {
                    if has_syn && !has_ack && tcp.seq.wrapping_add(1) == conn.rcv_nxt {
                        // Peer retransmitted SYN; re-emit SYN+ACK.
                        immediate_reply = Some((
                            conn.peer,
                            TcpHeader {
                                src_port: conn.local_port,
                                dst_port: conn.dst_port,
                                seq: conn.snd_una,
                                ack: conn.rcv_nxt,
                                flags: TCP_FLAG_SYN | TCP_FLAG_ACK,
                                window: conn.rx_window(),
                                checksum: 0,
                                urgent_ptr: 0,
                            },
                            Vec::new(),
                        ));
                    } else if has_ack && tcp.ack == conn.snd_nxt {
                        conn.snd_una = tcp.ack;
                        conn.snd_wnd = u32::from(tcp.window);
                        conn.state = InternalTcpState::Established;
                        conn.clear_rto();
                        accepted_port = Some(conn.local_port);

                        // Process any piggybacked payload/FIN on the 3rd handshake ACK.
                        let (should_ack, _) =
                            Self::process_inbound_data(conn, tcp.seq, payload, has_fin);
                        if should_ack {
                            let wnd = conn.rx_window();
                            conn.last_adv_wnd = wnd;
                            immediate_reply = Some((
                                conn.peer,
                                TcpHeader {
                                    src_port: conn.local_port,
                                    dst_port: conn.dst_port,
                                    seq: conn.snd_nxt,
                                    ack: conn.rcv_nxt,
                                    flags: TCP_FLAG_ACK,
                                    window: wnd,
                                    checksum: 0,
                                    urgent_ptr: 0,
                                },
                                Vec::new(),
                            ));
                        }
                    }
                }
                InternalTcpState::Established
                | InternalTcpState::FinWait1
                | InternalTcpState::FinWait2
                | InternalTcpState::CloseWait
                | InternalTcpState::Closing
                | InternalTcpState::LastAck => {
                    // 1. Handle cumulative ACK & duplicate ACK fast retransmit.
                    if has_ack {
                        let prev_wnd = conn.snd_wnd;
                        conn.snd_wnd = u32::from(tcp.window);
                        if seq_gt(tcp.ack, conn.snd_una) && seq_le(tcp.ack, conn.snd_max) {
                            let acked_total = tcp.ack.wrapping_sub(conn.snd_una) as usize;
                            let mut data_acked = acked_total;
                            let mut fin_acked = false;
                            if let Some(fseq) = conn.fin_seq
                                && seq_ge(tcp.ack, fseq.wrapping_add(1))
                            {
                                fin_acked = true;
                                data_acked = data_acked.saturating_sub(1);
                            }
                            let drain_n = data_acked.min(conn.tx_buf.len());
                            conn.tx_buf.drain(..drain_n);
                            conn.snd_una = tcp.ack;
                            if seq_lt(conn.snd_nxt, conn.snd_una) {
                                conn.snd_nxt = conn.snd_una;
                            }
                            conn.dup_acks = 0;

                            if fin_acked {
                                conn.state = match conn.state {
                                    InternalTcpState::FinWait1 => InternalTcpState::FinWait2,
                                    InternalTcpState::Closing | InternalTcpState::LastAck => {
                                        InternalTcpState::Closed
                                    }
                                    other => other,
                                };
                            }

                            if conn.has_unacked() {
                                conn.arm_rto(now_tick, self.base_rto_ticks);
                            } else {
                                conn.clear_rto();
                            }
                            need_pump = true;
                        } else if tcp.ack == conn.snd_una
                            && payload.is_empty()
                            && !has_syn
                            && !has_fin
                            && conn.snd_wnd == prev_wnd
                            && seq_lt(conn.snd_una, conn.snd_max)
                        {
                            conn.dup_acks = conn.dup_acks.saturating_add(1);
                            if conn.dup_acks == 3 && !conn.tx_buf.is_empty() {
                                let len = conn.tx_buf.len().min(TCP_MSS);
                                let retransmit_data = conn.copy_tx_slice(0, len);
                                let wnd = conn.rx_window();
                                conn.last_adv_wnd = wnd;
                                immediate_reply = Some((
                                    conn.peer,
                                    TcpHeader {
                                        src_port: conn.local_port,
                                        dst_port: conn.dst_port,
                                        seq: conn.snd_una,
                                        ack: conn.rcv_nxt,
                                        flags: TCP_FLAG_ACK | TCP_FLAG_PSH,
                                        window: wnd,
                                        checksum: 0,
                                        urgent_ptr: 0,
                                    },
                                    retransmit_data,
                                ));
                                conn.arm_rto(now_tick, self.base_rto_ticks);
                            }
                        } else if conn.snd_wnd > prev_wnd && !conn.tx_buf.is_empty() {
                            need_pump = true;
                        }
                    }

                    // 2. Process inbound payload and FIN.
                    if conn.state != InternalTcpState::Closed {
                        let (should_ack, _) =
                            Self::process_inbound_data(conn, tcp.seq, payload, has_fin);
                        if should_ack && immediate_reply.is_none() {
                            let wnd = conn.rx_window();
                            conn.last_adv_wnd = wnd;
                            immediate_reply = Some((
                                conn.peer,
                                TcpHeader {
                                    src_port: conn.local_port,
                                    dst_port: conn.dst_port,
                                    seq: conn.snd_nxt,
                                    ack: conn.rcv_nxt,
                                    flags: TCP_FLAG_ACK,
                                    window: wnd,
                                    checksum: 0,
                                    urgent_ptr: 0,
                                },
                                Vec::new(),
                            ));
                        }
                    }
                }
                InternalTcpState::Closed => {}
            }
        }

        if let Some(port) = accepted_port {
            self.tcp_accepted.push_back((port, id));
        }
        if let Some((reply_ip, reply_hdr, reply_body)) = immediate_reply {
            let _ = self.emit_tcp_segment(reply_ip, &reply_hdr, &reply_body, now_tick);
        }
        if need_pump {
            self.pump_tcp_tx(id, now_tick);
        }
    }

    fn process_inbound_data(
        conn: &mut TcpConn,
        seg_seq: u32,
        payload: &[u8],
        has_fin: bool,
    ) -> (bool, bool) {
        let mut should_ack = false;
        let mut consumed_fin = false;

        if !payload.is_empty() {
            should_ack = true;
            if seg_seq == conn.rcv_nxt {
                let space = usize::from(TCP_RX_WINDOW).saturating_sub(conn.rx_buf.len());
                let take = payload.len().min(space);
                conn.rx_buf.extend(payload[..take].iter().copied());
                conn.rcv_nxt = conn.rcv_nxt.wrapping_add(take as u32);
                conn.drain_contiguous_ooo();
            } else if seq_lt(seg_seq, conn.rcv_nxt) {
                let overlap = conn.rcv_nxt.wrapping_sub(seg_seq) as usize;
                if overlap < payload.len() {
                    let tail = &payload[overlap..];
                    let space = usize::from(TCP_RX_WINDOW).saturating_sub(conn.rx_buf.len());
                    let take = tail.len().min(space);
                    conn.rx_buf.extend(tail[..take].iter().copied());
                    conn.rcv_nxt = conn.rcv_nxt.wrapping_add(take as u32);
                    conn.drain_contiguous_ooo();
                }
            } else {
                // Out-of-order future segment: buffer and emit duplicate ACK for rcv_nxt.
                conn.buffer_ooo(seg_seq, payload);
            }
        }

        if has_fin {
            should_ack = true;
            let fin_seq = seg_seq.wrapping_add(payload.len() as u32);
            if seq_ge(fin_seq, conn.rcv_nxt) {
                conn.peer_fin_seq = Some(fin_seq);
            }
        }

        if let Some(pfin) = conn.peer_fin_seq
            && pfin == conn.rcv_nxt
        {
            conn.peer_fin_seq = None;
            conn.rcv_nxt = conn.rcv_nxt.wrapping_add(1);
            consumed_fin = true;
            should_ack = true;
            conn.state = match conn.state {
                InternalTcpState::Established => InternalTcpState::CloseWait,
                InternalTcpState::FinWait1 => InternalTcpState::Closing,
                InternalTcpState::FinWait2 => {
                    conn.clear_rto();
                    InternalTcpState::Closed
                }
                other => other,
            };
        }

        (should_ack, consumed_fin)
    }

    pub(crate) fn pump_tcp_tx(&mut self, id: TcpConnId, now_tick: u64) {
        let mut to_emit: Vec<(PeerAddr, TcpHeader, Vec<u8>)> = Vec::new();

        if let Some(conn) = self.tcp_conns.get_mut(&id) {
            if matches!(
                conn.state,
                InternalTcpState::Closed
                    | InternalTcpState::SynSent
                    | InternalTcpState::SynReceived
            ) {
                return;
            }

            let max_window = (conn.snd_wnd as usize).min(usize::from(TCP_RX_WINDOW));
            while conn.in_flight() < conn.tx_buf.len() {
                let in_flight = conn.in_flight();
                if in_flight >= max_window {
                    break;
                }
                let avail_wnd = max_window - in_flight;
                let remaining = conn.tx_buf.len() - in_flight;
                let chunk_len = remaining.min(TCP_MSS).min(avail_wnd);
                if chunk_len == 0 {
                    break;
                }
                let payload = conn.copy_tx_slice(in_flight, chunk_len);
                let seq = conn.snd_nxt;
                conn.snd_nxt = conn.snd_nxt.wrapping_add(chunk_len as u32);
                if seq_gt(conn.snd_nxt, conn.snd_max) {
                    conn.snd_max = conn.snd_nxt;
                }
                let is_last = conn.in_flight() == conn.tx_buf.len();
                let mut flags = TCP_FLAG_ACK;
                if is_last {
                    flags |= TCP_FLAG_PSH;
                }
                let wnd = conn.rx_window();
                conn.last_adv_wnd = wnd;
                to_emit.push((
                    conn.peer,
                    TcpHeader {
                        src_port: conn.local_port,
                        dst_port: conn.dst_port,
                        seq,
                        ack: conn.rcv_nxt,
                        flags,
                        window: wnd,
                        checksum: 0,
                        urgent_ptr: 0,
                    },
                    payload,
                ));
                if conn.rto_deadline.is_none() {
                    conn.arm_rto(now_tick, self.base_rto_ticks);
                }
            }

            // If close was requested and all queued payload bytes have been sent, emit FIN+ACK.
            if conn.fin_queued && conn.fin_seq.is_none() && conn.in_flight() == conn.tx_buf.len() {
                let seq = conn.snd_nxt;
                conn.fin_seq = Some(seq);
                conn.snd_nxt = conn.snd_nxt.wrapping_add(1);
                if seq_gt(conn.snd_nxt, conn.snd_max) {
                    conn.snd_max = conn.snd_nxt;
                }
                let wnd = conn.rx_window();
                conn.last_adv_wnd = wnd;
                to_emit.push((
                    conn.peer,
                    TcpHeader {
                        src_port: conn.local_port,
                        dst_port: conn.dst_port,
                        seq,
                        ack: conn.rcv_nxt,
                        flags: TCP_FLAG_FIN | TCP_FLAG_ACK,
                        window: wnd,
                        checksum: 0,
                        urgent_ptr: 0,
                    },
                    Vec::new(),
                ));
                if conn.rto_deadline.is_none() {
                    conn.arm_rto(now_tick, self.base_rto_ticks);
                }
            } else if !conn.tx_buf.is_empty() && conn.snd_wnd == 0 && conn.rto_deadline.is_none() {
                // Arm zero-window probe timer so a lost window update cannot stall forever.
                conn.arm_rto(now_tick, self.base_rto_ticks);
            }
        }

        for (dst_ip, hdr, payload) in to_emit {
            let _ = self.emit_tcp_segment(dst_ip, &hdr, &payload, now_tick);
        }
    }

    fn poll_tcp_timers(&mut self, now_tick: u64) {
        let mut to_emit: Vec<(PeerAddr, TcpHeader, Vec<u8>)> = Vec::new();
        let max_rto = self.base_rto_ticks.saturating_mul(4);

        for conn in self.tcp_conns.values_mut() {
            let Some(deadline) = conn.rto_deadline else {
                continue;
            };
            if now_tick < deadline {
                continue;
            }
            if conn.retries >= MAX_TCP_RETRIES {
                conn.state = InternalTcpState::Closed;
                conn.tx_buf.clear();
                conn.clear_rto();
                continue;
            }
            conn.retries += 1;
            conn.dup_acks = 0;
            conn.rto_ticks = conn.rto_ticks.saturating_mul(2).min(max_rto);
            conn.rto_deadline = Some(now_tick.saturating_add(conn.rto_ticks));

            let wnd = conn.rx_window();
            conn.last_adv_wnd = wnd;

            match conn.state {
                InternalTcpState::SynSent => {
                    to_emit.push((
                        conn.peer,
                        TcpHeader {
                            src_port: conn.local_port,
                            dst_port: conn.dst_port,
                            seq: conn.snd_una,
                            ack: 0,
                            flags: TCP_FLAG_SYN,
                            window: wnd,
                            checksum: 0,
                            urgent_ptr: 0,
                        },
                        Vec::new(),
                    ));
                }
                InternalTcpState::SynReceived => {
                    to_emit.push((
                        conn.peer,
                        TcpHeader {
                            src_port: conn.local_port,
                            dst_port: conn.dst_port,
                            seq: conn.snd_una,
                            ack: conn.rcv_nxt,
                            flags: TCP_FLAG_SYN | TCP_FLAG_ACK,
                            window: wnd,
                            checksum: 0,
                            urgent_ptr: 0,
                        },
                        Vec::new(),
                    ));
                }
                InternalTcpState::Established
                | InternalTcpState::FinWait1
                | InternalTcpState::CloseWait
                | InternalTcpState::Closing
                | InternalTcpState::LastAck => {
                    if !conn.tx_buf.is_empty() {
                        // Retransmit the oldest unacknowledged MSS chunk (or 1-byte zero-window probe).
                        let len = if conn.snd_wnd == 0 {
                            1
                        } else {
                            conn.tx_buf.len().min(TCP_MSS).min(conn.snd_wnd as usize)
                        };
                        let payload = conn.copy_tx_slice(0, len);
                        let end_seq = conn.snd_una.wrapping_add(len as u32);
                        // Reset snd_nxt to end of retransmitted chunk for Go-Back-N recovery
                        // while preserving snd_max so cumulative ACKs from OOO receivers succeed.
                        conn.snd_nxt = end_seq;
                        if seq_gt(end_seq, conn.snd_max) {
                            conn.snd_max = end_seq;
                        }
                        to_emit.push((
                            conn.peer,
                            TcpHeader {
                                src_port: conn.local_port,
                                dst_port: conn.dst_port,
                                seq: conn.snd_una,
                                ack: conn.rcv_nxt,
                                flags: TCP_FLAG_ACK | TCP_FLAG_PSH,
                                window: wnd,
                                checksum: 0,
                                urgent_ptr: 0,
                            },
                            payload,
                        ));
                    } else if let Some(fseq) = conn.fin_seq
                        && seq_lt(conn.snd_una, fseq.wrapping_add(1))
                    {
                        to_emit.push((
                            conn.peer,
                            TcpHeader {
                                src_port: conn.local_port,
                                dst_port: conn.dst_port,
                                seq: fseq,
                                ack: conn.rcv_nxt,
                                flags: TCP_FLAG_FIN | TCP_FLAG_ACK,
                                window: wnd,
                                checksum: 0,
                                urgent_ptr: 0,
                            },
                            Vec::new(),
                        ));
                    } else {
                        conn.clear_rto();
                    }
                }
                InternalTcpState::FinWait2 | InternalTcpState::Closed => {
                    conn.clear_rto();
                }
            }
        }

        for (peer, hdr, payload) in to_emit {
            let _ = self.emit_tcp_segment(peer, &hdr, &payload, now_tick);
        }
    }

    pub(crate) fn emit_tcp_segment(
        &mut self,
        peer: PeerAddr,
        header: &TcpHeader,
        payload: &[u8],
        now_tick: u64,
    ) -> Result<(), NetError> {
        match peer {
            PeerAddr::V4(dst_ip) => {
                let tcp_bytes = encode_tcp(self.config.ip, dst_ip, header, payload)?;
                let ip_id = self.alloc_ip_id();
                let ipv4 = encode_ipv4(
                    self.config.ip,
                    dst_ip,
                    IP_PROTO_TCP,
                    ip_id,
                    IPV4_DEFAULT_TTL,
                    &tcp_bytes,
                )?;
                self.queue_ipv4(dst_ip, ipv4, now_tick)
            }
            PeerAddr::V6(dst_ip) => {
                let src_ip = self.select_ipv6_src(dst_ip);
                let tcp_bytes = encode_tcp_v6(src_ip, dst_ip, header, payload)?;
                let ipv6 = encode_ipv6(
                    src_ip,
                    dst_ip,
                    IP_PROTO_TCP,
                    IPV6_DEFAULT_HOP_LIMIT,
                    &tcp_bytes,
                )?;
                self.emit_ipv6_packet(dst_ip, ipv6)
            }
        }
    }

    fn is_own_ipv6(&self, ip: [u8; 16]) -> bool {
        ip == self.ipv6_link_local || self.ipv6_global == Some(ip)
    }

    fn select_ipv6_src(&self, dst_ip: [u8; 16]) -> [u8; 16] {
        // Use link-local for fe80::/10 or link-local multicast; prefer global otherwise.
        let is_link_local = dst_ip[0] == 0xfe && (dst_ip[1] & 0xc0) == 0x80;
        let is_ll_mcast = dst_ip[0] == 0xff && (dst_ip[1] & 0x0f) <= 0x02;
        if is_link_local || is_ll_mcast {
            self.ipv6_link_local
        } else {
            self.ipv6_global.unwrap_or(self.ipv6_link_local)
        }
    }

    fn emit_ipv6_packet(&mut self, dst_ip: [u8; 16], ipv6_pkt: Vec<u8>) -> Result<(), NetError> {
        if is_ipv6_multicast(dst_ip) {
            self.tx_queue.push(encode_ethernet(
                multicast_mac_for_ipv6(dst_ip),
                self.config.mac,
                ETH_TYPE_IPV6,
                &ipv6_pkt,
            ));
            return Ok(());
        }
        let same_global_prefix = self.ipv6_global.is_some_and(|g| g[..8] == dst_ip[..8]);
        let next_hop = if (dst_ip[0] == 0xfe && (dst_ip[1] & 0xc0) == 0x80)
            || same_global_prefix
            || self.ndp_cache.contains_key(&dst_ip)
        {
            dst_ip
        } else if let Some(gw) = self.ipv6_gateway {
            gw
        } else {
            return Err(NetError::NoRoute);
        };
        if let Some(&dst_mac) = self.ndp_cache.get(&next_hop) {
            self.tx_queue.push(encode_ethernet(
                dst_mac,
                self.config.mac,
                ETH_TYPE_IPV6,
                &ipv6_pkt,
            ));
            return Ok(());
        }
        if self.pending_ndp.len() >= MAX_PENDING_ARP_PACKETS {
            self.pending_ndp.remove(0);
        }
        let now_tick = self.last_tick;
        self.pending_ndp.push(PendingIpv6 {
            next_hop,
            ipv6_packet: ipv6_pkt,
            queued_tick: now_tick,
        });
        let should_solicit = match self.ndp_last_req.get(&next_hop) {
            None => true,
            Some(&last) => now_tick.saturating_sub(last) >= ARP_RETRY_TICKS,
        };
        if should_solicit {
            self.ndp_last_req.insert(next_hop, now_tick);
            let _ = self.send_ndp_solicit(next_hop);
        }
        Ok(())
    }

    fn flush_pending_ndp(&mut self, hop_ip: [u8; 16], dst_mac: [u8; 6]) {
        let mut remaining = Vec::new();
        for entry in core::mem::take(&mut self.pending_ndp) {
            if entry.next_hop == hop_ip {
                self.tx_queue.push(encode_ethernet(
                    dst_mac,
                    self.config.mac,
                    ETH_TYPE_IPV6,
                    &entry.ipv6_packet,
                ));
            } else {
                remaining.push(entry);
            }
        }
        self.pending_ndp = remaining;
    }

    fn poll_pending_ndp(&mut self, now_tick: u64) {
        self.pending_ndp
            .retain(|entry| now_tick.saturating_sub(entry.queued_tick) < ARP_TIMEOUT_TICKS);

        let mut hops_to_request = Vec::new();
        for entry in &self.pending_ndp {
            if self.ndp_cache.contains_key(&entry.next_hop) {
                continue;
            }
            let due = match self.ndp_last_req.get(&entry.next_hop) {
                None => true,
                Some(&last) => now_tick.saturating_sub(last) >= ARP_RETRY_TICKS,
            };
            if due && !hops_to_request.contains(&entry.next_hop) {
                hops_to_request.push(entry.next_hop);
            }
        }
        for hop in hops_to_request {
            self.ndp_last_req.insert(hop, now_tick);
            let _ = self.send_ndp_solicit(hop);
        }
    }

    fn handle_ipv6(&mut self, src_mac: [u8; 6], payload: &[u8], now_tick: u64) {
        let Ok((hdr, body)) = parse_ipv6(payload) else {
            return;
        };
        let accepted_dst = self.is_own_ipv6(hdr.dst_ip)
            || hdr.dst_ip == solicited_node_multicast_ip(self.ipv6_link_local)
            || self
                .ipv6_global
                .is_some_and(|g| hdr.dst_ip == solicited_node_multicast_ip(g))
            || is_ipv6_multicast(hdr.dst_ip);
        if !accepted_dst {
            return;
        }
        if src_mac != BROADCAST_MAC && !is_ipv6_multicast(hdr.src_ip) && hdr.src_ip != [0u8; 16] {
            self.ndp_cache.entry(hdr.src_ip).or_insert(src_mac);
            self.flush_pending_ndp(hdr.src_ip, src_mac);
        }
        match hdr.next_header {
            IP_PROTO_ICMPV6 => self.handle_icmpv6(src_mac, &hdr, body),
            IP_PROTO_UDP if self.is_own_ipv6(hdr.dst_ip) || is_ipv6_multicast(hdr.dst_ip) => {
                if let Ok((udp, data)) = parse_udp_v6(hdr.src_ip, hdr.dst_ip, body) {
                    if self.udp6_rx.len() >= MAX_UDP_RX_QUEUE {
                        self.udp6_rx.pop_front();
                    }
                    self.udp6_rx.push_back(Udp6Datagram {
                        dst_port: udp.dst_port,
                        src_ip: hdr.src_ip,
                        src_port: udp.src_port,
                        payload: data.to_vec(),
                    });
                }
            }
            IP_PROTO_TCP if self.is_own_ipv6(hdr.dst_ip) => {
                if let Ok((tcp, data)) = parse_tcp_v6(hdr.src_ip, hdr.dst_ip, body) {
                    self.handle_tcp_parsed(PeerAddr::V6(hdr.src_ip), tcp, data, now_tick);
                }
            }
            _ => {}
        }
    }

    fn handle_icmpv6(&mut self, src_mac: [u8; 6], hdr: &crate::ipv6::Ipv6Header, body: &[u8]) {
        if body.is_empty() {
            return;
        }
        match body[0] {
            ICMPV6_ECHO_REQUEST => {
                if let Ok(req) = parse_icmpv6_echo(hdr.src_ip, hdr.dst_ip, body) {
                    let reply_src = if self.is_own_ipv6(hdr.dst_ip) {
                        hdr.dst_ip
                    } else {
                        self.select_ipv6_src(hdr.src_ip)
                    };
                    let reply = encode_icmpv6_echo_reply(
                        reply_src,
                        hdr.src_ip,
                        req.identifier,
                        req.sequence,
                        &req.payload,
                    );
                    if let Ok(pkt) = encode_ipv6(
                        reply_src,
                        hdr.src_ip,
                        IP_PROTO_ICMPV6,
                        IPV6_DEFAULT_HOP_LIMIT,
                        &reply,
                    ) {
                        self.tx_queue.push(encode_ethernet(
                            src_mac,
                            self.config.mac,
                            ETH_TYPE_IPV6,
                            &pkt,
                        ));
                    }
                }
            }
            ICMPV6_ECHO_REPLY => {
                if let Ok(rep) = parse_icmpv6_echo(hdr.src_ip, hdr.dst_ip, body) {
                    if self.icmpv6_echo_rx.len() >= MAX_UDP_RX_QUEUE {
                        self.icmpv6_echo_rx.pop_front();
                    }
                    self.icmpv6_echo_rx.push_back(Icmpv6EchoReply {
                        src_ip: hdr.src_ip,
                        identifier: rep.identifier,
                        sequence: rep.sequence,
                        payload: rep.payload,
                    });
                }
            }
            ICMPV6_NEIGHBOR_SOLICIT => {
                if let Ok(ns) = parse_ndp_neighbor_solicit(hdr, body)
                    && self.is_own_ipv6(ns.target)
                {
                    if let Some(mac) = ns.src_mac {
                        self.ndp_cache.insert(hdr.src_ip, mac);
                    }
                    let na_dst = if hdr.src_ip == [0u8; 16] {
                        crate::ipv6::IPV6_ALL_NODES_MULTICAST
                    } else {
                        hdr.src_ip
                    };
                    let flags = if hdr.src_ip == [0u8; 16] {
                        NDP_FLAG_OVERRIDE
                    } else {
                        NDP_FLAG_SOLICITED | NDP_FLAG_OVERRIDE
                    };
                    let dst_mac = if hdr.src_ip == [0u8; 16] {
                        multicast_mac_for_ipv6(na_dst)
                    } else {
                        ns.src_mac.unwrap_or(src_mac)
                    };
                    let na = encode_ndp_neighbor_advert(
                        ns.target,
                        na_dst,
                        flags,
                        ns.target,
                        Some(self.config.mac),
                    );
                    if let Ok(pkt) =
                        encode_ipv6(ns.target, na_dst, IP_PROTO_ICMPV6, NDP_HOP_LIMIT, &na)
                    {
                        self.tx_queue.push(encode_ethernet(
                            dst_mac,
                            self.config.mac,
                            ETH_TYPE_IPV6,
                            &pkt,
                        ));
                    }
                }
            }
            ICMPV6_ROUTER_ADVERT => {
                if let Ok(ra) = parse_ndp_router_advert(hdr, body) {
                    let router_mac = ra.src_mac.unwrap_or(src_mac);
                    self.ndp_cache.insert(hdr.src_ip, router_mac);
                    self.ndp_last_req.remove(&hdr.src_ip);
                    self.flush_pending_ndp(hdr.src_ip, router_mac);
                    if ra.router_lifetime > 0 {
                        self.ipv6_gateway = Some(hdr.src_ip);
                    }
                    if let Some(prefix64) = ra.slaac_prefix64 {
                        self.ipv6_global =
                            Some(slaac_address_from_prefix(prefix64, self.config.mac));
                    }
                }
            }
            ICMPV6_NEIGHBOR_ADVERT => {
                if let Ok(na) = parse_ndp_neighbor_advert(hdr, body)
                    && let Some(mac) = na.tgt_mac
                {
                    self.ndp_cache.insert(na.target, mac);
                    self.ndp_last_req.remove(&na.target);
                    self.flush_pending_ndp(na.target, mac);
                }
            }
            _ => {}
        }
    }
}

#[inline]
const fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

#[inline]
const fn seq_le(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) <= 0
}

#[inline]
const fn seq_gt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

#[inline]
const fn seq_ge(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) >= 0
}
