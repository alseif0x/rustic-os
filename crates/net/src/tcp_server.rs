// SPDX-License-Identifier: Apache-2.0
//! Passive TCP server helpers (`tcp_listen`, `tcp_unlisten`, `tcp_accept`,
//! `tcp_peer_ipv4`, bounded RX/partial TX) implemented on [`NetStack`].
#![forbid(unsafe_code)]

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::error::NetError;
use crate::frame::{TCP_FLAG_ACK, TcpHeader};
use crate::stack::{InternalTcpState, MAX_TCP_TX_BUFFER, NetStack, PeerAddr, TCP_MSS, TcpConnId};

pub(crate) fn should_emit_window_update(
    state: InternalTcpState,
    last_adv_wnd: u16,
    new_wnd: u16,
) -> bool {
    let reopened = (last_adv_wnd < (TCP_MSS as u16) && new_wnd >= (TCP_MSS as u16))
        || new_wnd.saturating_sub(last_adv_wnd) >= (crate::stack::TCP_RX_WINDOW / 2);
    reopened
        && matches!(
            state,
            InternalTcpState::Established | InternalTcpState::FinWait1 | InternalTcpState::FinWait2
        )
}

impl NetStack {
    /// Starts listening for incoming TCP `SYN` connections on `local_port` using `isn`
    /// as the initial sequence number seed.
    pub fn tcp_listen(&mut self, local_port: u16, isn: u32) {
        self.tcp_listeners.insert(local_port, isn);
    }

    /// Stops listening on `local_port` and discards any unaccepted pending connections
    /// queued for that port. Returns `true` if a listener was active on `local_port`.
    pub fn tcp_unlisten(&mut self, local_port: u16) -> bool {
        let removed = self.tcp_listeners.remove(&local_port).is_some();
        if removed {
            let mut keep = VecDeque::with_capacity(self.tcp_accepted.len());
            while let Some((port, id)) = self.tcp_accepted.pop_front() {
                if port == local_port {
                    self.tcp_conns.remove(&id);
                } else {
                    keep.push_back((port, id));
                }
            }
            self.tcp_accepted = keep;
        }
        removed
    }

    /// Returns `true` if at least one passive TCP listener is currently bound.
    pub fn has_tcp_listeners(&self) -> bool {
        !self.tcp_listeners.is_empty()
    }

    /// Returns the number of active passive TCP listeners.
    pub fn tcp_listener_count(&self) -> usize {
        self.tcp_listeners.len()
    }

    /// Returns `true` if `local_port` currently has an active passive TCP listener.
    pub fn is_tcp_listening(&self, local_port: u16) -> bool {
        self.tcp_listeners.contains_key(&local_port)
    }

    /// Accepts one established inbound TCP connection on `local_port`.
    pub fn tcp_accept(&mut self, local_port: u16) -> Option<TcpConnId> {
        let pos = self
            .tcp_accepted
            .iter()
            .position(|&(port, _)| port == local_port)?;
        self.tcp_accepted.remove(pos).map(|(_, id)| id)
    }

    /// Returns the remote IPv4 address and TCP port of connection `id`, if known and IPv4.
    pub fn tcp_peer_ipv4(&self, id: TcpConnId) -> Option<([u8; 4], u16)> {
        let conn = self.tcp_conns.get(&id)?;
        match conn.peer {
            PeerAddr::V4(ip) => Some((ip, conn.dst_port)),
            PeerAddr::V6(_) => None,
        }
    }

    /// Queues as many bytes of `data` as fit in the connection's TX buffer (up to
    /// [`MAX_TCP_TX_BUFFER`]), emits MSS segments, and returns the accepted byte count.
    pub fn tcp_send_partial(
        &mut self,
        id: TcpConnId,
        data: &[u8],
        now_tick: u64,
    ) -> Result<usize, NetError> {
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
        let avail = MAX_TCP_TX_BUFFER.saturating_sub(conn.tx_buf.len());
        let take = data.len().min(avail);
        if take > 0 {
            conn.tx_buf.extend(data[..take].iter().copied());
            self.pump_tcp_tx(id, now_tick);
        }
        Ok(take)
    }

    /// Drains at most `max_bytes` of in-order received bytes from TCP connection `id`
    /// without dropping remaining buffered bytes, emitting a window update when appropriate.
    pub fn tcp_recv_bounded(&mut self, id: TcpConnId, max_bytes: usize) -> Vec<u8> {
        if max_bytes == 0 {
            return Vec::new();
        }
        let mut send_window_update: Option<(PeerAddr, TcpHeader)> = None;
        let out = if let Some(conn) = self.tcp_conns.get_mut(&id) {
            let take = conn.rx_buf.len().min(max_bytes);
            let drained: Vec<u8> = conn.rx_buf.drain(..take).collect();
            if !drained.is_empty() {
                conn.drain_contiguous_ooo();
            }
            let new_wnd = conn.rx_window();
            let window_reopened = (conn.last_adv_wnd < (TCP_MSS as u16)
                && new_wnd >= (TCP_MSS as u16))
                || new_wnd.saturating_sub(conn.last_adv_wnd) >= (crate::stack::TCP_RX_WINDOW / 2);
            if !drained.is_empty()
                && window_reopened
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{
        ETH_TYPE_IPV4, IP_PROTO_TCP, IPV4_DEFAULT_TTL, TCP_FLAG_FIN, TCP_FLAG_PSH, TCP_FLAG_SYN,
        encode_ethernet, encode_ipv4, encode_tcp, parse_ethernet, parse_ipv4, parse_tcp,
    };
    use crate::stack::{NetConfig, TCP_RX_WINDOW, TcpState};

    const SERVER_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    const CLIENT_MAC: [u8; 6] = [0x52, 0x55, 0x0a, 0x00, 0x02, 0x02];
    const SERVER_IP: [u8; 4] = [10, 0, 2, 15];
    const CLIENT_IP: [u8; 4] = [10, 0, 2, 2];

    fn make_server() -> NetStack {
        NetStack::new(NetConfig {
            mac: SERVER_MAC,
            ip: SERVER_IP,
            netmask: [255, 255, 255, 0],
            gateway: CLIENT_IP,
        })
    }

    fn client_frame(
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
            window: TCP_RX_WINDOW,
            checksum: 0,
            urgent_ptr: 0,
        };
        let tcp = encode_tcp(CLIENT_IP, SERVER_IP, &hdr, payload).unwrap();
        let ip = encode_ipv4(
            CLIENT_IP,
            SERVER_IP,
            IP_PROTO_TCP,
            1,
            IPV4_DEFAULT_TTL,
            &tcp,
        )
        .unwrap();
        encode_ethernet(SERVER_MAC, CLIENT_MAC, ETH_TYPE_IPV4, &ip)
    }

    fn decode_server_tcp(frame: &[u8]) -> (TcpHeader, Vec<u8>) {
        let (eth, eth_body) = parse_ethernet(frame).unwrap();
        assert_eq!(eth.ethertype, ETH_TYPE_IPV4);
        let (ip, ip_body) = parse_ipv4(eth_body).unwrap();
        assert_eq!(ip.src_ip, SERVER_IP);
        assert_eq!(ip.dst_ip, CLIENT_IP);
        assert_eq!(ip.protocol, IP_PROTO_TCP);
        let (tcp, payload) = parse_tcp(ip.src_ip, ip.dst_ip, ip_body).unwrap();
        (tcp, payload.to_vec())
    }

    #[test]
    fn passive_tcp_handles_bidirectional_data_fin_and_second_connection() {
        let mut stack = make_server();
        assert!(!stack.has_tcp_listeners());
        stack.tcp_listen(22, 0x1000_0000);
        assert!(stack.has_tcp_listeners());
        assert!(stack.is_tcp_listening(22));
        assert_eq!(stack.tcp_listener_count(), 1);

        // --- Connection 1 ---
        let c1_port = 51_001;
        let c1_isn = 0x2000_0000;
        stack.on_rx_frame(&client_frame(c1_port, 22, c1_isn, 0, TCP_FLAG_SYN, &[]), 1);
        let frames = stack.poll_tx_frames(1);
        assert_eq!(frames.len(), 1);
        let (syn_ack1, _) = decode_server_tcp(&frames[0]);
        assert_eq!(syn_ack1.flags, TCP_FLAG_SYN | TCP_FLAG_ACK);
        assert_eq!(syn_ack1.ack, c1_isn.wrapping_add(1));
        assert_eq!(syn_ack1.src_port, 22);
        assert_eq!(syn_ack1.dst_port, c1_port);
        let s1_isn = syn_ack1.seq;

        // 3rd handshake ACK with piggybacked client banner.
        let banner = b"SSH-2.0-OpenSSH_9.6\r\n";
        stack.on_rx_frame(
            &client_frame(
                c1_port,
                22,
                c1_isn.wrapping_add(1),
                s1_isn.wrapping_add(1),
                TCP_FLAG_ACK | TCP_FLAG_PSH,
                banner,
            ),
            2,
        );
        let ack_frames = stack.poll_tx_frames(2);
        assert_eq!(ack_frames.len(), 1);
        let (ack1, _) = decode_server_tcp(&ack_frames[0]);
        assert_eq!(ack1.ack, c1_isn.wrapping_add(1 + banner.len() as u32));

        let id1 = stack.tcp_accept(22).expect("conn 1 accepted");
        assert_eq!(stack.tcp_accept(22), None);
        assert_eq!(stack.tcp_peer_ipv4(id1), Some((CLIENT_IP, c1_port)));
        assert_eq!(stack.tcp_state(id1), TcpState::Established);

        // Bounded RX reads in chunks without losing remaining bytes.
        assert_eq!(stack.tcp_recv_bounded(id1, 8), b"SSH-2.0-");
        assert_eq!(stack.tcp_recv_bounded(id1, 64), b"OpenSSH_9.6\r\n");
        assert!(stack.tcp_recv_bounded(id1, 64).is_empty());

        // Bidirectional data: server -> client.
        let reply = b"SSH-2.0-RusticOS_4.1\r\n";
        assert_eq!(stack.tcp_send_partial(id1, reply, 3), Ok(reply.len()));
        let tx_frames = stack.poll_tx_frames(3);
        assert_eq!(tx_frames.len(), 1);
        let (data_hdr, data_body) = decode_server_tcp(&tx_frames[0]);
        assert_eq!(data_body, reply);
        assert_eq!(data_hdr.seq, s1_isn.wrapping_add(1));

        // Client ACKs server data and sends FIN+ACK.
        let c1_next_seq = c1_isn.wrapping_add(1 + banner.len() as u32);
        let s1_next_seq = s1_isn.wrapping_add(1 + reply.len() as u32);
        stack.on_rx_frame(
            &client_frame(
                c1_port,
                22,
                c1_next_seq,
                s1_next_seq,
                TCP_FLAG_FIN | TCP_FLAG_ACK,
                &[],
            ),
            4,
        );
        let _ = stack.poll_tx_frames(4);
        assert_eq!(stack.tcp_state(id1), TcpState::CloseWait);

        // Server closes -> emits FIN+ACK; client sends final ACK -> Closed.
        stack.tcp_close(id1, 5).unwrap();
        let fin_frames = stack.poll_tx_frames(5);
        assert_eq!(fin_frames.len(), 1);
        let (s_fin, _) = decode_server_tcp(&fin_frames[0]);
        assert_eq!(s_fin.flags, TCP_FLAG_FIN | TCP_FLAG_ACK);

        stack.on_rx_frame(
            &client_frame(
                c1_port,
                22,
                c1_next_seq.wrapping_add(1),
                s1_next_seq.wrapping_add(1),
                TCP_FLAG_ACK,
                &[],
            ),
            6,
        );
        let _ = stack.poll_tx_frames(6);
        assert_eq!(stack.tcp_state(id1), TcpState::Closed);
        stack.tcp_remove(id1);
        assert_eq!(stack.tcp_peer_ipv4(id1), None);

        // --- Connection 2 on the same listening port ---
        let c2_port = 51_002;
        let c2_isn = 0x3000_0000;
        stack.on_rx_frame(&client_frame(c2_port, 22, c2_isn, 0, TCP_FLAG_SYN, &[]), 10);
        let frames2 = stack.poll_tx_frames(10);
        assert_eq!(frames2.len(), 1);
        let (syn_ack2, _) = decode_server_tcp(&frames2[0]);
        assert_eq!(syn_ack2.flags, TCP_FLAG_SYN | TCP_FLAG_ACK);
        assert_ne!(syn_ack2.seq, s1_isn, "second connection must get fresh ISN");
        let s2_isn = syn_ack2.seq;

        stack.on_rx_frame(
            &client_frame(
                c2_port,
                22,
                c2_isn.wrapping_add(1),
                s2_isn.wrapping_add(1),
                TCP_FLAG_ACK,
                &[],
            ),
            11,
        );
        let id2 = stack.tcp_accept(22).expect("conn 2 accepted");
        assert_ne!(id2, id1);
        assert_eq!(stack.tcp_peer_ipv4(id2), Some((CLIENT_IP, c2_port)));
        assert_eq!(stack.tcp_send_partial(id2, b"ok2", 12), Ok(3));
        let tx2 = stack.poll_tx_frames(12);
        assert_eq!(decode_server_tcp(&tx2[0]).1, b"ok2");

        // Unlisten stops accepting new SYNs.
        assert!(stack.tcp_unlisten(22));
        assert!(!stack.tcp_unlisten(22));
        assert!(!stack.has_tcp_listeners());
        stack.on_rx_frame(
            &client_frame(51_003, 22, 0x4000_0000, 0, TCP_FLAG_SYN, &[]),
            13,
        );
        assert!(stack.poll_tx_frames(13).is_empty());
        stack.tcp_remove(id2);
    }

    #[test]
    fn retransmitted_syn_does_not_duplicate_and_unlisten_drops_unaccepted() {
        let mut stack = make_server();
        stack.tcp_listen(2222, 0x5555_0000);

        // Initial SYN + duplicate retransmitted SYN before ACK.
        let syn = client_frame(52_000, 2222, 0x7000_0000, 0, TCP_FLAG_SYN, &[]);
        stack.on_rx_frame(&syn, 1);
        let f1 = stack.poll_tx_frames(1);
        assert_eq!(f1.len(), 1);
        let (sa1, _) = decode_server_tcp(&f1[0]);

        stack.on_rx_frame(&syn, 2);
        let f2 = stack.poll_tx_frames(2);
        assert_eq!(f2.len(), 1);
        let (sa2, _) = decode_server_tcp(&f2[0]);
        assert_eq!(sa1.seq, sa2.seq);
        assert_eq!(sa1.ack, sa2.ack);

        // Complete handshake so it sits in `tcp_accepted`, then unlisten without accepting.
        stack.on_rx_frame(
            &client_frame(
                52_000,
                2222,
                0x7000_0001,
                sa1.seq.wrapping_add(1),
                TCP_FLAG_ACK,
                &[],
            ),
            3,
        );
        assert!(stack.tcp_unlisten(2222));
        assert_eq!(stack.tcp_accept(2222), None);
    }
}
