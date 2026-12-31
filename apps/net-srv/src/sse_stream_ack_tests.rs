// SPDX-License-Identifier: Apache-2.0
//! Deterministic unit tests verifying immediate TCP ACK / window-update TX flushing before
//! blocking `recv_frame(wait)` and >32-iteration LAN burst draining inside `https_stream_poll`.

use alloc::collections::VecDeque;
use alloc::rc::Rc;
use alloc::vec;
use core::cell::Cell;

use super::super::*;
use super::{DeterministicRng, GUEST_MAC, ManualClock, PEER_IP, PEER_MAC, PEER_PORT};
use crate::service::{GUEST_GATEWAY, GUEST_IP};
use crate::wire::{Request, STATUS_OK};
use rustic_net::stack::{TCP_MSS, TCP_RX_WINDOW};
use rustic_net::{
    ARP_OP_REQUEST, ETH_TYPE_ARP, ETH_TYPE_IPV4, IP_PROTO_TCP, TCP_FLAG_ACK, TCP_FLAG_FIN,
    TCP_FLAG_PSH, TCP_FLAG_SYN, TcpHeader, encode_arp_reply, encode_ethernet, encode_ipv4,
    encode_tcp, parse_arp, parse_ethernet, parse_ipv4, parse_tcp,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WindowTraceEvent {
    TxWindowUpdate { ack: u32, window: u16 },
    BlockingRecv { timeout_ticks: u64 },
}

struct SharedClock {
    ticks: Rc<Cell<u64>>,
}

impl ClockSource for SharedClock {
    fn now_ticks(&mut self) -> u64 {
        self.ticks.get()
    }
}

struct WindowUpdateTraceNic {
    clock: Rc<Cell<u64>>,
    rx_queue: VecDeque<Vec<u8>>,
    deferred_tail: Option<Vec<u8>>,
    syn_seen: Option<(u16, u32)>,
    server_seq: u32,
    client_next_seq: u32,
    window_shrank: bool,
    window_reopened_before_wait: bool,
    events: Vec<WindowTraceEvent>,
}

impl WindowUpdateTraceNic {
    fn new(clock: Rc<Cell<u64>>) -> Self {
        Self {
            clock,
            rx_queue: VecDeque::new(),
            deferred_tail: None,
            syn_seen: None,
            server_seq: 0x3000_0000,
            client_next_seq: 0,
            window_shrank: false,
            window_reopened_before_wait: false,
            events: Vec::new(),
        }
    }

    fn enqueue_server_segments(&mut self, data: &[u8], fin: bool) -> u32 {
        let (client_port, _) = self.syn_seen.expect("SYN must have been sent");
        let chunks: Vec<&[u8]> = if data.is_empty() {
            vec![&[][..]]
        } else {
            data.chunks(TCP_MSS).collect()
        };
        let last_idx = chunks.len().saturating_sub(1);
        for (idx, chunk) in chunks.into_iter().enumerate() {
            let is_last = idx == last_idx;
            let mut flags = TCP_FLAG_ACK;
            if !chunk.is_empty() {
                flags |= TCP_FLAG_PSH;
            }
            if fin && is_last {
                flags |= TCP_FLAG_FIN;
            }
            let hdr = TcpHeader {
                src_port: PEER_PORT,
                dst_port: client_port,
                seq: self.server_seq,
                ack: self.client_next_seq,
                flags,
                window: 65_535,
                checksum: 0,
                urgent_ptr: 0,
            };
            self.server_seq = self
                .server_seq
                .wrapping_add(chunk.len() as u32)
                .wrapping_add(u32::from(fin && is_last));
            let tcp = encode_tcp(PEER_IP, GUEST_IP, &hdr, chunk).unwrap();
            let ip = encode_ipv4(PEER_IP, GUEST_IP, IP_PROTO_TCP, 1, 64, &tcp).unwrap();
            self.rx_queue
                .push_back(encode_ethernet(GUEST_MAC, PEER_MAC, ETH_TYPE_IPV4, &ip));
        }
        self.server_seq
    }
}

impl NicTransport for WindowUpdateTraceNic {
    fn mac(&self) -> [u8; 6] {
        GUEST_MAC
    }

    fn send_frame(&mut self, frame: &[u8]) -> Result<(), u64> {
        let Ok((eth, payload)) = parse_ethernet(frame) else {
            return Ok(());
        };
        match eth.ethertype {
            ETH_TYPE_ARP => {
                if let Ok(arp) = parse_arp(payload)
                    && arp.operation == ARP_OP_REQUEST
                    && arp.target_ip == GUEST_GATEWAY
                {
                    let rep = encode_arp_reply(PEER_MAC, GUEST_GATEWAY, GUEST_MAC, GUEST_IP);
                    self.rx_queue.push_back(encode_ethernet(
                        GUEST_MAC,
                        PEER_MAC,
                        ETH_TYPE_ARP,
                        &rep,
                    ));
                }
            }
            ETH_TYPE_IPV4 => {
                if let Ok((ip, ip_body)) = parse_ipv4(payload)
                    && ip.protocol == IP_PROTO_TCP
                    && let Ok((tcp, _)) = parse_tcp(ip.src_ip, ip.dst_ip, ip_body)
                {
                    if (tcp.flags & TCP_FLAG_SYN) != 0 && (tcp.flags & TCP_FLAG_ACK) == 0 {
                        self.syn_seen = Some((tcp.src_port, tcp.seq));
                        self.client_next_seq = tcp.seq.wrapping_add(1);
                        let hdr = TcpHeader {
                            src_port: PEER_PORT,
                            dst_port: tcp.src_port,
                            seq: self.server_seq,
                            ack: self.client_next_seq,
                            flags: TCP_FLAG_SYN | TCP_FLAG_ACK,
                            window: 65_535,
                            checksum: 0,
                            urgent_ptr: 0,
                        };
                        self.server_seq = self.server_seq.wrapping_add(1);
                        let seg = encode_tcp(PEER_IP, GUEST_IP, &hdr, &[]).unwrap();
                        let pkt =
                            encode_ipv4(PEER_IP, GUEST_IP, IP_PROTO_TCP, 1, 64, &seg).unwrap();
                        self.rx_queue.push_back(encode_ethernet(
                            GUEST_MAC,
                            PEER_MAC,
                            ETH_TYPE_IPV4,
                            &pkt,
                        ));
                    } else if (tcp.flags & TCP_FLAG_ACK) != 0 {
                        if tcp.window < TCP_RX_WINDOW {
                            self.window_shrank = true;
                        } else if self.window_shrank && tcp.window == TCP_RX_WINDOW {
                            self.window_reopened_before_wait = true;
                            self.events.push(WindowTraceEvent::TxWindowUpdate {
                                ack: tcp.ack,
                                window: tcp.window,
                            });
                        }
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn recv_frame(&mut self, out: &mut [u8], timeout_ticks: u64) -> Result<usize, u64> {
        if let Some(frame) = self.rx_queue.pop_front() {
            out[..frame.len()].copy_from_slice(&frame);
            return Ok(frame.len());
        }
        if timeout_ticks > 0 {
            self.events
                .push(WindowTraceEvent::BlockingRecv { timeout_ticks });
            self.clock
                .set(self.clock.get().saturating_add(timeout_ticks));
            // Deliver the held-back tail ONLY if the window-update ACK was already flushed
            // before entering blocking `recv_frame(wait)`.
            if self.window_reopened_before_wait
                && let Some(tail) = self.deferred_tail.take()
            {
                self.enqueue_server_segments(&tail, false);
                if let Some(frame) = self.rx_queue.pop_front() {
                    out[..frame.len()].copy_from_slice(&frame);
                    return Ok(frame.len());
                }
            }
        }
        Ok(0)
    }

    fn shutdown(&mut self) {}
}

#[test]
fn https_stream_poll_flushes_tcp_window_update_before_blocking_recv() {
    let clock = Rc::new(Cell::new(100u64));
    let mut svc = NetService::new(
        WindowUpdateTraceNic::new(Rc::clone(&clock)),
        DeterministicRng(0x61),
        SharedClock {
            ticks: Rc::clone(&clock),
        },
    );

    let conn = svc.stack.tcp_connect(PEER_IP, PEER_PORT, 52_001, 77, 100);
    svc.pump(0).unwrap();
    svc.pump(0).unwrap();
    assert_eq!(svc.stack.tcp_state(conn), TcpState::Established);

    let mut h2 = Box::new(H2Client::new());
    let h2_sid = h2
        .open_request(&HttpRequest::get("api.model.test", "/download"))
        .unwrap();
    // Feed HTTP/2 200 OK HEADERS (END_HEADERS only, body follows in DATA frame).
    let mut h2_hdr = Vec::new();
    let hblock = [0x88u8]; // Indexed `:status: 200` (static table index 8)
    h2_hdr.extend_from_slice(&[0, 0, hblock.len() as u8, 0x01, 0x04]);
    h2_hdr.extend_from_slice(&h2_sid.to_be_bytes());
    h2_hdr.extend_from_slice(&hblock);
    h2.feed_bytes(&h2_hdr).unwrap();
    let _ = h2.poll_stream_chunk(h2_sid).unwrap();
    let _ = h2.take_outgoing();

    let tls = Tls13Client::new_with_alpn(
        "api.model.test",
        Vec::new(),
        1_780_000_000,
        [5u8; 32],
        [6u8; 32],
        ALPN_H2_H1,
    )
    .unwrap();
    let slot = PooledConn {
        key: PoolKey::v4("api.model.test", PEER_IP, PEER_PORT),
        conn,
        tls,
        proto: PooledProto::Http2(h2),
        rx_leftover: Vec::new(),
        last_used_tick: 100,
        reuses: 0,
    };
    let stream_id = svc.streams.alloc_id();
    svc.streams.entries.push(ActiveHttpsStream {
        id: stream_id,
        phase: StreamPhase::Streaming {
            slot,
            status: 200,
            framing: StreamFraming::Http2 {
                h2_stream_id: h2_sid,
            },
            tx_pending: Vec::new(),
            pending_body: Vec::new(),
            done: false,
            deadline_tick: 100 + STREAM_IDLE_TIMEOUT_TICKS,
            plaintext_bypass: true,
        },
        redirect: StreamRedirectState {
            method: HttpMethod::Get,
            host: String::from("api.model.test"),
            target_ip: PEER_IP,
            port: PEER_PORT,
            path: String::from("/download"),
            extra_headers: Vec::new(),
            body: Vec::new(),
            now_unix_secs: 1_780_000_000,
            hops: 0,
            plaintext_bypass: true,
        },
    });

    // Build a 16 KiB HTTP/2 DATA frame (END_STREAM) and withhold the final byte until
    // the client flushes its TCP window-update ACK before entering `recv_frame(wait)`.
    let body_payload = vec![0x42u8; 16_384];
    let mut data_frame = Vec::with_capacity(9 + body_payload.len());
    let len = body_payload.len();
    data_frame.push(((len >> 16) & 0xff) as u8);
    data_frame.push(((len >> 8) & 0xff) as u8);
    data_frame.push((len & 0xff) as u8);
    data_frame.push(0x00); // FRAME_DATA
    data_frame.push(0x01); // FLAG_END_STREAM
    data_frame.extend_from_slice(&h2_sid.to_be_bytes());
    data_frame.extend_from_slice(&body_payload);

    let split = data_frame.len() - 1;
    let first_ack_target = svc
        .nic_mut_for_test()
        .enqueue_server_segments(&data_frame[..split], false);
    svc.nic_mut_for_test().deferred_tail = Some(data_frame[split..].to_vec());

    let mut vmo = vec![0u8; 32_768];
    let rep = svc.dispatch(
        Request::HttpsStreamPoll {
            stream_id,
            out_offset: 0,
            out_cap: 32_768,
        },
        Some(&mut vmo),
    );
    assert_eq!(rep.status, STATUS_OK);
    assert_eq!(
        rep.w1 as usize, 16_384,
        "must decode full 16 KiB DATA frame"
    );
    assert_eq!(
        rep.w2, 1,
        "END_STREAM must finish the stream in the same poll"
    );
    assert_eq!(&vmo[..16_384], body_payload.as_slice());

    let events = &svc.nic_mut_for_test().events;
    let ack_pos = events
        .iter()
        .position(|e| {
            matches!(
                e,
                WindowTraceEvent::TxWindowUpdate { ack, window }
                    if *ack == first_ack_target && *window == TCP_RX_WINDOW
            )
        })
        .expect("TCP window-update ACK must be flushed");
    let wait_pos = events
        .iter()
        .position(|e| matches!(e, WindowTraceEvent::BlockingRecv { .. }))
        .expect("must enter blocking recv_frame(wait) to collect deferred tail");
    assert!(
        ack_pos < wait_pos,
        "window-update ACK must be flushed BEFORE blocking recv_frame(wait): {events:?}"
    );
}

#[test]
fn https_stream_poll_fills_burst_beyond_32_iterations_and_sets_get_accept_header() {
    struct PacedBurstNic {
        rx_queue: VecDeque<Vec<u8>>,
        delivered_this_pump: bool,
        syn_seen: Option<(u16, u32)>,
        server_seq: u32,
        client_next_seq: u32,
    }

    impl PacedBurstNic {
        fn new() -> Self {
            Self {
                rx_queue: VecDeque::new(),
                delivered_this_pump: false,
                syn_seen: None,
                server_seq: 0x4000_0000,
                client_next_seq: 0,
            }
        }

        fn enqueue_segment(&mut self, data: &[u8]) {
            let (client_port, _) = self.syn_seen.expect("SYN must have been sent");
            let hdr = TcpHeader {
                src_port: PEER_PORT,
                dst_port: client_port,
                seq: self.server_seq,
                ack: self.client_next_seq,
                flags: TCP_FLAG_ACK | TCP_FLAG_PSH,
                window: 65_535,
                checksum: 0,
                urgent_ptr: 0,
            };
            self.server_seq = self.server_seq.wrapping_add(data.len() as u32);
            let tcp = encode_tcp(PEER_IP, GUEST_IP, &hdr, data).unwrap();
            let ip = encode_ipv4(PEER_IP, GUEST_IP, IP_PROTO_TCP, 1, 64, &tcp).unwrap();
            self.rx_queue
                .push_back(encode_ethernet(GUEST_MAC, PEER_MAC, ETH_TYPE_IPV4, &ip));
        }
    }

    impl NicTransport for PacedBurstNic {
        fn mac(&self) -> [u8; 6] {
            GUEST_MAC
        }

        fn send_frame(&mut self, frame: &[u8]) -> Result<(), u64> {
            let Ok((eth, payload)) = parse_ethernet(frame) else {
                return Ok(());
            };
            if eth.ethertype == ETH_TYPE_ARP
                && let Ok(arp) = parse_arp(payload)
                && arp.operation == ARP_OP_REQUEST
                && arp.target_ip == GUEST_GATEWAY
            {
                let rep = encode_arp_reply(PEER_MAC, GUEST_GATEWAY, GUEST_MAC, GUEST_IP);
                self.rx_queue
                    .push_back(encode_ethernet(GUEST_MAC, PEER_MAC, ETH_TYPE_ARP, &rep));
            } else if eth.ethertype == ETH_TYPE_IPV4
                && let Ok((ip, ip_body)) = parse_ipv4(payload)
                && ip.protocol == IP_PROTO_TCP
                && let Ok((tcp, _)) = parse_tcp(ip.src_ip, ip.dst_ip, ip_body)
                && (tcp.flags & TCP_FLAG_SYN) != 0
                && (tcp.flags & TCP_FLAG_ACK) == 0
            {
                self.syn_seen = Some((tcp.src_port, tcp.seq));
                self.client_next_seq = tcp.seq.wrapping_add(1);
                let hdr = TcpHeader {
                    src_port: PEER_PORT,
                    dst_port: tcp.src_port,
                    seq: self.server_seq,
                    ack: self.client_next_seq,
                    flags: TCP_FLAG_SYN | TCP_FLAG_ACK,
                    window: 65_535,
                    checksum: 0,
                    urgent_ptr: 0,
                };
                self.server_seq = self.server_seq.wrapping_add(1);
                let seg = encode_tcp(PEER_IP, GUEST_IP, &hdr, &[]).unwrap();
                let pkt = encode_ipv4(PEER_IP, GUEST_IP, IP_PROTO_TCP, 1, 64, &seg).unwrap();
                self.rx_queue
                    .push_back(encode_ethernet(GUEST_MAC, PEER_MAC, ETH_TYPE_IPV4, &pkt));
            }
            Ok(())
        }

        fn recv_frame(&mut self, out: &mut [u8], _timeout_ticks: u64) -> Result<usize, u64> {
            // Pace to 1 segment per `pump(0)` cycle to exercise `MAX_SLICE_ITERS = 128`.
            if self.delivered_this_pump {
                self.delivered_this_pump = false;
                return Ok(0);
            }
            let Some(frame) = self.rx_queue.pop_front() else {
                return Ok(0);
            };
            self.delivered_this_pump = true;
            out[..frame.len()].copy_from_slice(&frame);
            Ok(frame.len())
        }

        fn shutdown(&mut self) {}
    }

    let mut svc = NetService::new(
        PacedBurstNic::new(),
        DeterministicRng(0x62),
        ManualClock { ticks: 200 },
    );

    // Verify default Accept header for GET vs POST streams.
    let get_req = svc.build_stream_http_request(&StreamRedirectState {
        method: HttpMethod::Get,
        host: String::from("github.com"),
        target_ip: PEER_IP,
        port: 443,
        path: String::from("/"),
        extra_headers: Vec::new(),
        body: Vec::new(),
        now_unix_secs: 1_780_000_000,
        hops: 0,
        plaintext_bypass: true,
    });
    assert!(
        get_req
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("accept") && v == "*/*"),
        "GET stream without explicit Accept must default to */*: {:?}",
        get_req.headers
    );

    let conn = svc.stack.tcp_connect(PEER_IP, PEER_PORT, 52_002, 88, 200);
    svc.pump(0).unwrap();
    svc.pump(0).unwrap();
    svc.pump(0).unwrap();
    assert_eq!(svc.stack.tcp_state(conn), TcpState::Established);

    let tls = Tls13Client::new_with_alpn(
        "github.com",
        Vec::new(),
        1_780_000_000,
        [7u8; 32],
        [8u8; 32],
        ALPN_H2_H1,
    )
    .unwrap();
    let slot = PooledConn {
        key: PoolKey::v4("github.com", PEER_IP, PEER_PORT),
        conn,
        tls,
        proto: PooledProto::Http11,
        rx_leftover: Vec::new(),
        last_used_tick: 200,
        reuses: 0,
    };
    let total_bytes = 48 * 1024;
    let stream_id = svc.streams.alloc_id();
    svc.streams.entries.push(ActiveHttpsStream {
        id: stream_id,
        phase: StreamPhase::Streaming {
            slot,
            status: 200,
            framing: StreamFraming::Http1Fixed {
                remaining: total_bytes,
                keep_alive: false,
            },
            tx_pending: Vec::new(),
            pending_body: Vec::new(),
            done: false,
            deadline_tick: 200 + STREAM_IDLE_TIMEOUT_TICKS,
            plaintext_bypass: true,
        },
        redirect: StreamRedirectState {
            method: HttpMethod::Get,
            host: String::from("github.com"),
            target_ip: PEER_IP,
            port: PEER_PORT,
            path: String::from("/"),
            extra_headers: Vec::new(),
            body: Vec::new(),
            now_unix_secs: 1_780_000_000,
            hops: 0,
            plaintext_bypass: true,
        },
    });

    // Queue 48 paced 1 KiB segments (> old MAX_SLICE_ITERS = 32); must complete in ONE poll.
    let seg = vec![b'G'; 1024];
    for _ in 0..48 {
        svc.nic_mut_for_test().enqueue_segment(&seg);
    }
    svc.nic_mut_for_test().delivered_this_pump = false;

    let mut vmo = vec![0u8; 65_536];
    let rep = svc.dispatch(
        Request::HttpsStreamPoll {
            stream_id,
            out_offset: 0,
            out_cap: 65_536,
        },
        Some(&mut vmo),
    );
    assert_eq!(rep.status, STATUS_OK);
    assert_eq!(
        rep.w1 as usize, total_bytes,
        "MAX_SLICE_ITERS=128 must drain 48 paced segments in one slice"
    );
    assert_eq!(rep.w2, 1);
}
