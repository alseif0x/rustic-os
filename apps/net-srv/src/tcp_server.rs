// SPDX-License-Identifier: Apache-2.0
//! Passive TCP server IPC opcodes (`OP_TCP_LISTEN..=OP_TCP_CLOSE`), handlers,
//! background listener pumping, and unit tests for `apps/net-srv` (`M88`).
#![forbid(unsafe_code)]

use rustic_net::{NetError, TcpConnId, TcpState};

use crate::drivers::{ClockSource, NicTransport, RngTransport};
use crate::service::NetService;
use crate::wire::{
    Reply, Request, STATUS_BOUNDS, STATUS_INVALID, STATUS_IO, STATUS_NO_VMO, STATUS_OK, WireError,
    pack_ipv4, validate_vmo_range,
};

/// IPC wire opcodes for passive TCP server support (`22..=26`).
pub const OP_TCP_LISTEN: u64 = 22;
pub const OP_TCP_UNLISTEN: u64 = 23;
pub const OP_TCP_ACCEPT: u64 = 24;
pub const OP_TCP_IO: u64 = 25;
pub const OP_TCP_CLOSE: u64 = 26;

/// Maximum concurrent passive TCP listening ports allowed in `net-srv`.
pub const MAX_TCP_LISTENERS: usize = 4;

/// `OP_TCP_IO` flags bit 0: initiate TCP half-close (`FIN+ACK`) after queueing TX bytes.
pub const TCP_IO_FLAG_CLOSE_WRITE: u64 = 1;

/// Canonical wire state codes returned in `OP_TCP_IO` reply word `w2`.
pub const TCP_STATE_ESTABLISHED: u64 = 0;
pub const TCP_STATE_CLOSE_WAIT: u64 = 1;
pub const TCP_STATE_FIN_WAIT: u64 = 2;
pub const TCP_STATE_CLOSED: u64 = 3;
pub const TCP_STATE_SYN_SENT: u64 = 4;

/// Short Ring-3 IPC wait timeout (ticks) while passive TCP listeners or closing
/// connections are active so incoming `SYN` frames receive immediate `SYN-ACK`.
pub const TCP_LISTEN_WAIT_TICKS: u64 = 2;

const MAX_CLOSING_TCP_CONNS: usize = 32;
const TCP_CLOSE_LINGER_TICKS: u64 = 500;

/// Maps [`rustic_net::TcpState`] to the canonical `OP_TCP_IO` wire state code.
pub const fn tcp_state_to_code(state: TcpState) -> u64 {
    match state {
        TcpState::Established => TCP_STATE_ESTABLISHED,
        TcpState::CloseWait => TCP_STATE_CLOSE_WAIT,
        TcpState::FinWait1 | TcpState::FinWait2 => TCP_STATE_FIN_WAIT,
        TcpState::Closed => TCP_STATE_CLOSED,
        TcpState::SynSent => TCP_STATE_SYN_SENT,
    }
}

/// Decoded 64-byte IPC request variants for passive TCP server operations (`22..=26`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TcpServerRequest {
    Listen {
        port: u16,
    },
    Unlisten {
        port: u16,
    },
    Accept {
        port: u16,
    },
    Io {
        conn_id: u32,
        tx_offset: u64,
        tx_len: u64,
        rx_offset: u64,
        rx_cap: u64,
        flags: u64,
    },
    Close {
        conn_id: u32,
    },
}

impl TcpServerRequest {
    pub(crate) const fn encode_words(self) -> [u64; 8] {
        match self {
            Self::Listen { port } => [OP_TCP_LISTEN, port as u64, 0, 0, 0, 0, 0, 0],
            Self::Unlisten { port } => [OP_TCP_UNLISTEN, port as u64, 0, 0, 0, 0, 0, 0],
            Self::Accept { port } => [OP_TCP_ACCEPT, port as u64, 0, 0, 0, 0, 0, 0],
            Self::Io {
                conn_id,
                tx_offset,
                tx_len,
                rx_offset,
                rx_cap,
                flags,
            } => [
                OP_TCP_IO,
                conn_id as u64,
                tx_offset,
                tx_len,
                rx_offset,
                rx_cap,
                flags,
                0,
            ],
            Self::Close { conn_id } => [OP_TCP_CLOSE, conn_id as u64, 0, 0, 0, 0, 0, 0],
        }
    }
}

/// Decodes wire words for `OP_TCP_LISTEN..=OP_TCP_CLOSE` and returns `(Request, trailing_start)`.
pub(crate) fn decode_tcp_request(words: [u64; 8]) -> Result<(Request, usize), WireError> {
    match words[0] {
        OP_TCP_LISTEN => {
            let port = u16::try_from(words[1]).map_err(|_| WireError::Invalid)?;
            if port == 0 {
                return Err(WireError::Invalid);
            }
            Ok((Request::TcpServer(TcpServerRequest::Listen { port }), 2))
        }
        OP_TCP_UNLISTEN => {
            let port = u16::try_from(words[1]).map_err(|_| WireError::Invalid)?;
            if port == 0 {
                return Err(WireError::Invalid);
            }
            Ok((Request::TcpServer(TcpServerRequest::Unlisten { port }), 2))
        }
        OP_TCP_ACCEPT => {
            let port = u16::try_from(words[1]).map_err(|_| WireError::Invalid)?;
            if port == 0 {
                return Err(WireError::Invalid);
            }
            Ok((Request::TcpServer(TcpServerRequest::Accept { port }), 2))
        }
        OP_TCP_IO => {
            let conn_id = u32::try_from(words[1]).map_err(|_| WireError::Invalid)?;
            if conn_id == 0 || (words[6] & !TCP_IO_FLAG_CLOSE_WRITE) != 0 {
                return Err(WireError::Invalid);
            }
            Ok((
                Request::TcpServer(TcpServerRequest::Io {
                    conn_id,
                    tx_offset: words[2],
                    tx_len: words[3],
                    rx_offset: words[4],
                    rx_cap: words[5],
                    flags: words[6],
                }),
                7,
            ))
        }
        OP_TCP_CLOSE => {
            let conn_id = u32::try_from(words[1]).map_err(|_| WireError::Invalid)?;
            if conn_id == 0 {
                return Err(WireError::Invalid);
            }
            Ok((Request::TcpServer(TcpServerRequest::Close { conn_id }), 2))
        }
        _ => Err(WireError::Invalid),
    }
}

impl Reply {
    /// Builds an `OP_TCP_ACCEPT` reply (`conn_id == 0` indicates no pending connection).
    pub const fn tcp_accepted(conn_id: u32, peer_ip: [u8; 4], peer_port: u16) -> Self {
        Self {
            status: STATUS_OK,
            w1: conn_id as u64,
            w2: if conn_id == 0 { 0 } else { pack_ipv4(peer_ip) },
            w3: if conn_id == 0 { 0 } else { peer_port as u64 },
            w4: 0,
            w5: 0,
            w6: 0,
        }
    }

    /// Builds an `OP_TCP_IO` reply (`w1 = rx_len`, `w2 = state_code`, `w3 = tx_accepted`).
    pub const fn tcp_io(rx_len: u64, state_code: u64, tx_accepted: u64) -> Self {
        Self {
            status: STATUS_OK,
            w1: rx_len,
            w2: state_code,
            w3: tx_accepted,
            w4: 0,
            w5: 0,
            w6: 0,
        }
    }
}

impl<N: NicTransport, R: RngTransport, C: ClockSource> NetService<N, R, C> {
    /// Returns `true` when passive TCP listeners or lingering closing connections need
    /// short-timeout background NIC RX/TX pumping in the Ring-3 event loop.
    pub fn has_passive_tcp_activity(&self) -> bool {
        self.stack.has_tcp_listeners() || !self.closing_tcp.is_empty()
    }

    /// Pumps NIC RX/TX and TCP retransmission timers for passive listeners and prunes
    /// any closing connections that finished 4-way teardown or hit the linger ceiling.
    pub fn pump_tcp_background(&mut self) {
        let _ = self.pump(0);
        self.prune_closing_tcp();
    }

    pub(crate) fn prune_closing_tcp(&mut self) {
        if self.closing_tcp.is_empty() {
            return;
        }
        let now = self.clock.now_ticks();
        let mut idx = 0;
        while idx < self.closing_tcp.len() {
            let (id, closed_at) = self.closing_tcp[idx];
            if self.stack.tcp_state(id) == TcpState::Closed
                || now.saturating_sub(closed_at) >= TCP_CLOSE_LINGER_TICKS
            {
                self.stack.tcp_remove(id);
                self.closing_tcp.swap_remove(idx);
            } else {
                idx += 1;
            }
        }
    }

    pub(crate) fn clear_closing_tcp(&mut self, now: u64) {
        for (id, _) in core::mem::take(&mut self.closing_tcp) {
            let _ = self.stack.tcp_close(id, now);
            self.stack.tcp_remove(id);
        }
    }

    pub(crate) fn dispatch_tcp_server(
        &mut self,
        req: TcpServerRequest,
        vmo: Option<&mut [u8]>,
    ) -> Reply {
        match req {
            TcpServerRequest::Listen { port } => self.handle_tcp_listen(port),
            TcpServerRequest::Unlisten { port } => self.handle_tcp_unlisten(port),
            TcpServerRequest::Accept { port } => self.handle_tcp_accept(port),
            TcpServerRequest::Io {
                conn_id,
                tx_offset,
                tx_len,
                rx_offset,
                rx_cap,
                flags,
            } => self.handle_tcp_io(conn_id, tx_offset, tx_len, rx_offset, rx_cap, flags, vmo),
            TcpServerRequest::Close { conn_id } => self.handle_tcp_close(conn_id),
        }
    }

    fn handle_tcp_listen(&mut self, port: u16) -> Reply {
        if port == 0 {
            return Reply::error(STATUS_INVALID);
        }
        if self.stack.is_tcp_listening(port) {
            return Reply::ok();
        }
        if self.stack.tcp_listener_count() >= MAX_TCP_LISTENERS {
            return Reply::error(STATUS_BOUNDS);
        }
        let mut isn_bytes = [0u8; 4];
        if let Err(status) = self.rng.fill(&mut isn_bytes) {
            return Reply::error(status);
        }
        let isn = u32::from_le_bytes(isn_bytes);
        self.stack.tcp_listen(port, isn);
        Reply::ok()
    }

    fn handle_tcp_unlisten(&mut self, port: u16) -> Reply {
        if port == 0 {
            return Reply::error(STATUS_INVALID);
        }
        let _ = self.stack.tcp_unlisten(port);
        Reply::ok()
    }

    fn handle_tcp_accept(&mut self, port: u16) -> Reply {
        if port == 0 {
            return Reply::error(STATUS_INVALID);
        }
        if let Err(status) = self.pump(0) {
            return Reply::error(status);
        }
        self.prune_closing_tcp();
        match self.stack.tcp_accept(port) {
            Some(id) => {
                let (peer_ip, peer_port) =
                    self.stack.tcp_peer_ipv4(id).unwrap_or(([0, 0, 0, 0], 0));
                Reply::tcp_accepted(id.0, peer_ip, peer_port)
            }
            None => Reply::tcp_accepted(0, [0, 0, 0, 0], 0),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_tcp_io(
        &mut self,
        conn_id: u32,
        tx_offset: u64,
        tx_len: u64,
        rx_offset: u64,
        rx_cap: u64,
        flags: u64,
        vmo: Option<&mut [u8]>,
    ) -> Reply {
        if conn_id == 0 || (flags & !TCP_IO_FLAG_CLOSE_WRITE) != 0 {
            return Reply::error(STATUS_INVALID);
        }
        let id = TcpConnId(conn_id);
        if self.closing_tcp.iter().any(|&(cid, _)| cid == id) {
            let _ = self.pump(0);
            self.prune_closing_tcp();
            return Reply::tcp_io(0, TCP_STATE_CLOSED, 0);
        }

        let need_vmo = tx_len > 0 || rx_cap > 0;
        let vmo_buf = if need_vmo {
            match vmo {
                Some(buf) => Some(buf),
                None => return Reply::error(STATUS_NO_VMO),
            }
        } else {
            None
        };

        let tx_range = if tx_len > 0 {
            let buf_len = vmo_buf.as_ref().map_or(0, |b| b.len());
            match validate_vmo_range(tx_offset, tx_len, buf_len) {
                Ok(range) => Some(range),
                Err(status) => return Reply::error(status),
            }
        } else {
            None
        };
        let rx_range = if rx_cap > 0 {
            let buf_len = vmo_buf.as_ref().map_or(0, |b| b.len());
            match validate_vmo_range(rx_offset, rx_cap, buf_len) {
                Ok(range) => Some(range),
                Err(status) => return Reply::error(status),
            }
        } else {
            None
        };

        let now = self.clock.now_ticks();
        let mut tx_accepted = 0usize;
        if let Some((tx_start, tx_count)) = tx_range
            && let Some(buf) = vmo_buf.as_deref()
        {
            let slice = &buf[tx_start..tx_start + tx_count];
            match self.stack.tcp_send_partial(id, slice, now) {
                Ok(n) => tx_accepted = n,
                Err(NetError::TcpClosed | NetError::TcpReset) => tx_accepted = 0,
                Err(_) => return Reply::error(STATUS_IO),
            }
        }

        if (flags & TCP_IO_FLAG_CLOSE_WRITE) != 0 {
            let _ = self.stack.tcp_close(id, now);
        }

        if let Err(status) = self.pump(0) {
            return Reply::error(status);
        }
        self.prune_closing_tcp();

        let mut rx_len = 0usize;
        if let Some((rx_start, rx_len_cap)) = rx_range
            && let Some(buf) = vmo_buf
        {
            let received = self.stack.tcp_recv_bounded(id, rx_len_cap);
            rx_len = received.len();
            if rx_len > 0 {
                buf[rx_start..rx_start + rx_len].copy_from_slice(&received);
                let _ = self.flush_tx();
            }
        }

        let state_code = tcp_state_to_code(self.stack.tcp_state(id));
        Reply::tcp_io(rx_len as u64, state_code, tx_accepted as u64)
    }

    fn handle_tcp_close(&mut self, conn_id: u32) -> Reply {
        if conn_id == 0 {
            return Reply::error(STATUS_INVALID);
        }
        let id = TcpConnId(conn_id);
        let now = self.clock.now_ticks();
        if self.stack.tcp_state(id) != TcpState::Closed {
            let _ = self.stack.tcp_close(id, now);
        }
        let _ = self.pump(0);
        if self.stack.tcp_state(id) == TcpState::Closed {
            self.stack.tcp_remove(id);
            self.closing_tcp.retain(|&(cid, _)| cid != id);
        } else if !self.closing_tcp.iter().any(|&(cid, _)| cid == id) {
            if self.closing_tcp.len() >= MAX_CLOSING_TCP_CONNS {
                let (oldest, _) = self.closing_tcp.remove(0);
                self.stack.tcp_remove(oldest);
            }
            self.closing_tcp.push((id, now));
        }
        Reply::ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::GUEST_IP;
    use crate::wire::unpack_ipv4;
    use alloc::collections::VecDeque;
    use alloc::vec;
    use alloc::vec::Vec;
    use rustic_net::{
        ETH_TYPE_IPV4, IP_PROTO_TCP, TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_PSH, TCP_FLAG_SYN,
        TcpHeader, encode_ethernet, encode_ipv4, encode_tcp, parse_ethernet, parse_ipv4, parse_tcp,
    };

    const GUEST_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    const PEER_MAC: [u8; 6] = [0x52, 0x55, 0x0a, 0x00, 0x02, 0x02];
    const PEER_IP: [u8; 4] = [10, 0, 2, 2];

    struct MockClock(u64);
    impl ClockSource for MockClock {
        fn now_ticks(&mut self) -> u64 {
            self.0 += 1;
            self.0
        }
    }

    struct MockRng(u8);
    impl RngTransport for MockRng {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), u64> {
            for b in out.iter_mut() {
                self.0 = self.0.wrapping_mul(29).wrapping_add(11);
                *b = self.0;
            }
            Ok(())
        }
        fn shutdown(&mut self) {}
    }

    struct LoopbackTcpNic {
        rx_queue: VecDeque<Vec<u8>>,
        tx_captured: Vec<Vec<u8>>,
    }

    impl LoopbackTcpNic {
        fn new() -> Self {
            Self {
                rx_queue: VecDeque::new(),
                tx_captured: Vec::new(),
            }
        }
    }

    impl NicTransport for LoopbackTcpNic {
        fn mac(&self) -> [u8; 6] {
            GUEST_MAC
        }
        fn send_frame(&mut self, frame: &[u8]) -> Result<(), u64> {
            self.tx_captured.push(frame.to_vec());
            Ok(())
        }
        fn recv_frame(&mut self, out: &mut [u8], _timeout_ticks: u64) -> Result<usize, u64> {
            let Some(frame) = self.rx_queue.pop_front() else {
                return Ok(0);
            };
            out[..frame.len()].copy_from_slice(&frame);
            Ok(frame.len())
        }
        fn shutdown(&mut self) {}
    }

    fn peer_tcp_frame(
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let hdr = TcpHeader {
            src_port,
            dst_port,
            seq,
            ack,
            flags,
            window: 32_768,
            checksum: 0,
            urgent_ptr: 0,
        };
        let tcp = encode_tcp(PEER_IP, GUEST_IP, &hdr, payload).unwrap();
        let ip = encode_ipv4(PEER_IP, GUEST_IP, IP_PROTO_TCP, 1, 64, &tcp).unwrap();
        encode_ethernet(GUEST_MAC, PEER_MAC, ETH_TYPE_IPV4, &ip)
    }

    fn decode_tx_tcp(frame: &[u8]) -> (TcpHeader, Vec<u8>) {
        let (eth, eth_body) = parse_ethernet(frame).unwrap();
        assert_eq!(eth.ethertype, ETH_TYPE_IPV4);
        let (ip, ip_body) = parse_ipv4(eth_body).unwrap();
        assert_eq!(ip.protocol, IP_PROTO_TCP);
        let (tcp, payload) = parse_tcp(ip.src_ip, ip.dst_ip, ip_body).unwrap();
        (tcp, payload.to_vec())
    }

    #[test]
    fn tcp_server_wire_round_trips_and_rejects_invalid_frames() {
        let cases = [
            Request::TcpServer(TcpServerRequest::Listen { port: 22 }),
            Request::TcpServer(TcpServerRequest::Unlisten { port: 22 }),
            Request::TcpServer(TcpServerRequest::Accept { port: 22 }),
            Request::TcpServer(TcpServerRequest::Io {
                conn_id: 7,
                tx_offset: 0,
                tx_len: 128,
                rx_offset: 32_768,
                rx_cap: 16_384,
                flags: TCP_IO_FLAG_CLOSE_WRITE,
            }),
            Request::TcpServer(TcpServerRequest::Close { conn_id: 7 }),
        ];
        for req in cases {
            assert_eq!(Request::decode(&req.encode()), Ok(req));
        }

        // Port 0 and conn_id 0 and invalid flags must be rejected.
        let mut bad_port = Request::TcpServer(TcpServerRequest::Listen { port: 22 }).encode();
        bad_port[8..16].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(Request::decode(&bad_port), Err(WireError::Invalid));

        let mut bad_flag = Request::TcpServer(TcpServerRequest::Io {
            conn_id: 1,
            tx_offset: 0,
            tx_len: 0,
            rx_offset: 0,
            rx_cap: 0,
            flags: 0,
        })
        .encode();
        bad_flag[48..56].copy_from_slice(&2u64.to_le_bytes());
        assert_eq!(Request::decode(&bad_flag), Err(WireError::Invalid));
    }

    #[test]
    fn full_passive_tcp_listen_accept_io_close_and_unlisten_lifecycle() {
        let nic = LoopbackTcpNic::new();
        let mut svc = NetService::new(nic, MockRng(0x41), MockClock(0));
        let mut vmo = vec![0u8; 65_536];

        // 1. Bind port 22 and enforce max 4 concurrent listeners.
        assert_eq!(
            svc.dispatch(
                Request::TcpServer(TcpServerRequest::Listen { port: 22 }),
                None
            ),
            Reply::ok()
        );
        assert!(svc.has_passive_tcp_activity());
        for p in [2222u16, 2223, 2224] {
            assert_eq!(
                svc.dispatch(
                    Request::TcpServer(TcpServerRequest::Listen { port: p }),
                    None
                ),
                Reply::ok()
            );
        }
        assert_eq!(
            svc.dispatch(
                Request::TcpServer(TcpServerRequest::Listen { port: 2225 }),
                None
            ),
            Reply::error(STATUS_BOUNDS)
        );
        for p in [2222u16, 2223, 2224] {
            assert_eq!(
                svc.dispatch(
                    Request::TcpServer(TcpServerRequest::Unlisten { port: p }),
                    None
                ),
                Reply::ok()
            );
        }

        // 2. Peer sends SYN -> background pump replies SYN+ACK immediately!
        let peer_port = 51_234u16;
        let peer_isn = 0x1122_3344u32;
        svc.inject_test_rx(peer_tcp_frame(
            peer_port,
            22,
            peer_isn,
            0,
            TCP_FLAG_SYN,
            &[],
        ));
        svc.pump_tcp_background();
        let tx = svc.take_test_tx();
        assert_eq!(tx.len(), 1);
        let (syn_ack, _) = decode_tx_tcp(&tx[0]);
        assert_eq!(syn_ack.flags, TCP_FLAG_SYN | TCP_FLAG_ACK);
        assert_eq!(syn_ack.ack, peer_isn.wrapping_add(1));
        let srv_isn = syn_ack.seq;

        // Before 3rd ACK arrives, OP_TCP_ACCEPT returns conn_id = 0.
        let none_acc = svc.dispatch(
            Request::TcpServer(TcpServerRequest::Accept { port: 22 }),
            None,
        );
        assert_eq!(none_acc.status, STATUS_OK);
        assert_eq!(none_acc.w1, 0);

        // 3. Peer sends ACK + client banner -> OP_TCP_ACCEPT returns conn_id + peer IP/port.
        let client_msg = b"SSH-2.0-OpenSSH_Test\r\n";
        svc.inject_test_rx(peer_tcp_frame(
            peer_port,
            22,
            peer_isn.wrapping_add(1),
            srv_isn.wrapping_add(1),
            TCP_FLAG_ACK | TCP_FLAG_PSH,
            client_msg,
        ));
        let acc = svc.dispatch(
            Request::TcpServer(TcpServerRequest::Accept { port: 22 }),
            None,
        );
        assert_eq!(acc.status, STATUS_OK);
        let conn_id = acc.w1 as u32;
        assert_ne!(conn_id, 0);
        assert_eq!(unpack_ipv4(acc.w2), Some(PEER_IP));
        assert_eq!(acc.w3, u64::from(peer_port));
        let _ = svc.take_test_tx();

        // 4. Atomic bidirectional OP_TCP_IO: send server banner & receive client banner.
        let server_msg = b"SSH-2.0-RusticOS_4.1\r\n";
        vmo[..server_msg.len()].copy_from_slice(server_msg);
        let io_rep = svc.dispatch(
            Request::TcpServer(TcpServerRequest::Io {
                conn_id,
                tx_offset: 0,
                tx_len: server_msg.len() as u64,
                rx_offset: 32_768,
                rx_cap: 16_384,
                flags: 0,
            }),
            Some(&mut vmo),
        );
        assert_eq!(io_rep.status, STATUS_OK);
        assert_eq!(io_rep.w1, client_msg.len() as u64);
        assert_eq!(io_rep.w2, TCP_STATE_ESTABLISHED);
        assert_eq!(io_rep.w3, server_msg.len() as u64);
        assert_eq!(&vmo[32_768..32_768 + client_msg.len()], client_msg);

        let sent_frames = svc.take_test_tx();
        assert_eq!(sent_frames.len(), 1);
        let (srv_hdr, srv_data) = decode_tx_tcp(&sent_frames[0]);
        assert_eq!(srv_data, server_msg);
        assert_eq!(srv_hdr.seq, srv_isn.wrapping_add(1));

        // 5. Peer sends FIN+ACK -> OP_TCP_IO reports CloseWait.
        let peer_next = peer_isn.wrapping_add(1 + client_msg.len() as u32);
        let srv_next = srv_isn.wrapping_add(1 + server_msg.len() as u32);
        svc.inject_test_rx(peer_tcp_frame(
            peer_port,
            22,
            peer_next,
            srv_next,
            TCP_FLAG_FIN | TCP_FLAG_ACK,
            &[],
        ));
        let cw_rep = svc.dispatch(
            Request::TcpServer(TcpServerRequest::Io {
                conn_id,
                tx_offset: 0,
                tx_len: 0,
                rx_offset: 32_768,
                rx_cap: 16_384,
                flags: 0,
            }),
            Some(&mut vmo),
        );
        assert_eq!(cw_rep.status, STATUS_OK);
        assert_eq!(cw_rep.w1, 0);
        assert_eq!(cw_rep.w2, TCP_STATE_CLOSE_WAIT);
        let _ = svc.take_test_tx();

        // 6. OP_TCP_CLOSE sends FIN+ACK; peer final ACK -> background cleanup removes conn.
        assert_eq!(
            svc.dispatch(
                Request::TcpServer(TcpServerRequest::Close { conn_id }),
                None
            ),
            Reply::ok()
        );
        let fin_frames = svc.take_test_tx();
        assert_eq!(fin_frames.len(), 1);
        let (fin_hdr, _) = decode_tx_tcp(&fin_frames[0]);
        assert_eq!(fin_hdr.flags, TCP_FLAG_FIN | TCP_FLAG_ACK);

        svc.inject_test_rx(peer_tcp_frame(
            peer_port,
            22,
            peer_next.wrapping_add(1),
            srv_next.wrapping_add(1),
            TCP_FLAG_ACK,
            &[],
        ));
        svc.pump_tcp_background();
        assert_eq!(svc.stack.tcp_state(TcpConnId(conn_id)), TcpState::Closed);
        assert!(svc.closing_tcp.is_empty());

        // 7. OP_TCP_UNLISTEN stops listener and drops future SYNs.
        assert_eq!(
            svc.dispatch(
                Request::TcpServer(TcpServerRequest::Unlisten { port: 22 }),
                None
            ),
            Reply::ok()
        );
        assert!(!svc.has_passive_tcp_activity());
        svc.inject_test_rx(peer_tcp_frame(
            peer_port + 1,
            22,
            0x9988_7766,
            0,
            TCP_FLAG_SYN,
            &[],
        ));
        svc.pump_tcp_background();
        assert!(svc.take_test_tx().is_empty());
    }

    impl NetService<LoopbackTcpNic, MockRng, MockClock> {
        fn inject_test_rx(&mut self, frame: Vec<u8>) {
            self.nic_mut_for_test().rx_queue.push_back(frame);
        }

        fn take_test_tx(&mut self) -> Vec<Vec<u8>> {
            core::mem::take(&mut self.nic_mut_for_test().tx_captured)
        }
    }
}
