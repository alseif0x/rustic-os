// SPDX-License-Identifier: Apache-2.0
//! Unit tests for non-blocking HTTPS streaming, 120s idle tolerance, and 128 KiB request payloads.

use super::*;
use alloc::collections::VecDeque;
use alloc::vec;

use rustic_net::{
    ARP_OP_REQUEST, ETH_TYPE_ARP, ETH_TYPE_IPV4, IP_PROTO_TCP, TCP_FLAG_ACK, TCP_FLAG_FIN,
    TCP_FLAG_PSH, TCP_FLAG_SYN, TcpHeader, encode_arp_reply, encode_ethernet, encode_ipv4,
    encode_tcp, parse_arp, parse_ethernet, parse_ipv4, parse_tcp,
};

use crate::service::{GUEST_GATEWAY, GUEST_IP};
use crate::wire::{
    MAX_REQ_BODY_BYTES, Request, STATUS_OK, decode_https_stream_payload,
    encode_https_stream_payload,
};

const GUEST_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
const PEER_MAC: [u8; 6] = [0x52, 0x55, 0x0a, 0x00, 0x02, 0x02];
const PEER_IP: [u8; 4] = [10, 0, 2, 2];
const PEER_PORT: u16 = 8443;

struct ManualClock {
    ticks: u64,
}

impl ClockSource for ManualClock {
    fn now_ticks(&mut self) -> u64 {
        self.ticks
    }
}

struct DeterministicRng(u8);

impl RngTransport for DeterministicRng {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), u64> {
        for b in out.iter_mut() {
            self.0 = self.0.wrapping_mul(29).wrapping_add(11);
            *b = self.0;
        }
        Ok(())
    }
    fn shutdown(&mut self) {}
}

struct MockTcpNic {
    rx_queue: VecDeque<Vec<u8>>,
    auto_syn_ack: bool,
    syn_seen: Option<(u16, u32)>,
    client_tx_payloads: Vec<Vec<u8>>,
    server_seq: u32,
    client_next_seq: u32,
}

impl MockTcpNic {
    fn new(auto_syn_ack: bool) -> Self {
        Self {
            rx_queue: VecDeque::new(),
            auto_syn_ack,
            syn_seen: None,
            client_tx_payloads: Vec::new(),
            server_seq: 0x1000_0000,
            client_next_seq: 0,
        }
    }

    fn enqueue_syn_ack(&mut self) {
        let (client_port, client_isn) = self.syn_seen.expect("SYN must have been sent");
        self.client_next_seq = client_isn.wrapping_add(1);
        let hdr = TcpHeader {
            src_port: PEER_PORT,
            dst_port: client_port,
            seq: self.server_seq,
            ack: self.client_next_seq,
            flags: TCP_FLAG_SYN | TCP_FLAG_ACK,
            window: 65_535,
            checksum: 0,
            urgent_ptr: 0,
        };
        self.server_seq = self.server_seq.wrapping_add(1);
        self.push_tcp_frame(hdr, &[]);
    }

    fn enqueue_server_data(&mut self, data: &[u8], fin: bool) {
        let (client_port, _) = self.syn_seen.expect("SYN must have been sent");
        let mut flags = TCP_FLAG_ACK;
        if !data.is_empty() {
            flags |= TCP_FLAG_PSH;
        }
        if fin {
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
            .wrapping_add(data.len() as u32)
            .wrapping_add(u32::from(fin));
        self.push_tcp_frame(hdr, data);
    }

    fn push_tcp_frame(&mut self, hdr: TcpHeader, payload: &[u8]) {
        let tcp = encode_tcp(PEER_IP, GUEST_IP, &hdr, payload).unwrap();
        let ip = encode_ipv4(PEER_IP, GUEST_IP, IP_PROTO_TCP, 1, 64, &tcp).unwrap();
        self.rx_queue
            .push_back(encode_ethernet(GUEST_MAC, PEER_MAC, ETH_TYPE_IPV4, &ip));
    }
}

impl NicTransport for MockTcpNic {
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
                    && let Ok((tcp, tcp_body)) = parse_tcp(ip.src_ip, ip.dst_ip, ip_body)
                {
                    if (tcp.flags & TCP_FLAG_SYN) != 0 && (tcp.flags & TCP_FLAG_ACK) == 0 {
                        self.syn_seen = Some((tcp.src_port, tcp.seq));
                        if self.auto_syn_ack {
                            self.enqueue_syn_ack();
                        }
                    } else if !tcp_body.is_empty() {
                        self.client_next_seq = tcp.seq.wrapping_add(tcp_body.len() as u32);
                        self.client_tx_payloads.push(tcp_body.to_vec());
                        let ack = TcpHeader {
                            src_port: PEER_PORT,
                            dst_port: tcp.src_port,
                            seq: self.server_seq,
                            ack: self.client_next_seq,
                            flags: TCP_FLAG_ACK,
                            window: 65_535,
                            checksum: 0,
                            urgent_ptr: 0,
                        };
                        self.push_tcp_frame(ack, &[]);
                    }
                }
            }
            _ => {}
        }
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

fn allow_test_egress(svc: &mut NetService<MockTcpNic, DeterministicRng, ManualClock>) {
    let mut vmo = vec![0u8; 256];
    let host = b"api.model.test";
    vmo[..host.len()].copy_from_slice(host);
    let rep = svc.dispatch(
        Request::AllowEgress {
            host_offset: 0,
            host_len: host.len() as u64,
            protocol: Protocol::Https,
            port: PEER_PORT,
            ip: Some(PEER_IP),
        },
        Some(&mut vmo),
    );
    assert_eq!(rep.status, STATUS_OK);
}

#[test]
fn non_blocking_https_stream_start_returns_before_headers_and_advances_on_poll() {
    let mut svc = NetService::new(
        MockTcpNic::new(false),
        DeterministicRng(0x5A),
        ManualClock { ticks: 10 },
    );
    allow_test_egress(&mut svc);

    let payload = encode_https_stream_payload(
        "api.model.test",
        "/v1/chat/completions",
        "Accept: text/event-stream",
        br#"{"stream":true}"#,
    )
    .unwrap();
    let mut vmo = vec![0u8; 262_144];
    vmo[..payload.len()].copy_from_slice(&payload);

    let start_reply = svc.dispatch(
        Request::HttpsStreamStart {
            req_offset: 0,
            req_len: payload.len() as u64,
            ip: Some(PEER_IP),
            port: PEER_PORT,
            method: HttpMethod::Post,
            now_unix_secs: 1_780_000_000,
        },
        Some(&mut vmo),
    );
    assert_eq!(start_reply.status, STATUS_OK);
    assert_eq!(start_reply.w1, 0, "status must be 0 while headers pending");
    assert!(start_reply.w2 > 0, "stream_id must be allocated");
    assert_eq!(start_reply.w4, 0, "headers_ready must be false");
    let stream_id = start_reply.w2;

    let p1 = svc.dispatch(
        Request::HttpsStreamPoll {
            stream_id,
            out_offset: 147_456,
            out_cap: 65_536,
        },
        Some(&mut vmo),
    );
    assert_eq!(p1.status, STATUS_OK);
    assert_eq!(p1.w1, 0);
    assert_eq!(p1.w2, 0);
    assert_eq!(p1.w3, 0);
    assert_eq!(p1.w4, 0);

    svc.nic_mut_for_test().enqueue_syn_ack();
    let p2 = svc.dispatch(
        Request::HttpsStreamPoll {
            stream_id,
            out_offset: 147_456,
            out_cap: 65_536,
        },
        Some(&mut vmo),
    );
    assert_eq!(p2.status, STATUS_OK);
    assert_eq!(p2.w4, 0, "headers still pending during TLS handshake");
    assert!(
        !svc.nic_mut_for_test().client_tx_payloads.is_empty(),
        "ClientHello must have been emitted on TCP Established"
    );
}

#[test]
fn incremental_poll_completes_headers_and_body_and_enforces_120s_idle_tolerance() {
    let mut svc = NetService::new(
        MockTcpNic::new(true),
        DeterministicRng(0x33),
        ManualClock { ticks: 100 },
    );
    allow_test_egress(&mut svc);

    let conn = svc.stack.tcp_connect(PEER_IP, PEER_PORT, 50_001, 42, 100);
    svc.pump(0).unwrap();
    svc.pump(0).unwrap();
    assert_eq!(svc.stack.tcp_state(conn), TcpState::Established);

    let tls = Tls13Client::new_with_alpn(
        "api.model.test",
        Vec::new(),
        1_780_000_000,
        [1u8; 32],
        [2u8; 32],
        ALPN_H2_H1,
    )
    .unwrap();
    let slot = PooledConn {
        key: PoolKey::v4("api.model.test", PEER_IP, PEER_PORT),
        conn,
        tls,
        proto: PooledProto::Http11,
        rx_leftover: Vec::new(),
        last_used_tick: 100,
        reuses: 0,
    };
    let stream_id = svc.streams.alloc_id();
    svc.streams.entries.push(ActiveHttpsStream {
        id: stream_id,
        phase: StreamPhase::AwaitingHeadersH1 {
            slot,
            rx_buf: Vec::new(),
            tx_pending: Vec::new(),
            deadline_tick: 100 + STREAM_IDLE_TIMEOUT_TICKS,
            plaintext_bypass: true,
        },
    });

    let mut vmo = vec![0u8; 262_144];

    // Survives 90 seconds (9_000 ticks) of silence while awaiting headers.
    svc.clock.ticks = 100 + 9_000;
    let wait_hdr = svc.dispatch(
        Request::HttpsStreamPoll {
            stream_id,
            out_offset: 0,
            out_cap: 4096,
        },
        Some(&mut vmo),
    );
    assert_eq!(wait_hdr.status, STATUS_OK);
    assert_eq!(wait_hdr.w1, 0);
    assert_eq!(wait_hdr.w2, 0);
    assert_eq!(wait_hdr.w3, 0);
    assert_eq!(wait_hdr.w4, 0);

    // Server sends HTTP/1.1 200 OK + first SSE chunk incrementally.
    let hdr_and_chunk1 = concat!(
        "HTTP/1.1 200 OK\r\n",
        "Content-Type: text/event-stream\r\n",
        "Transfer-Encoding: chunked\r\n\r\n",
        "c\r\ndata: tok1\n\n\r\n"
    );
    svc.nic_mut_for_test()
        .enqueue_server_data(hdr_and_chunk1.as_bytes(), false);
    let p_hdr = svc.dispatch(
        Request::HttpsStreamPoll {
            stream_id,
            out_offset: 0,
            out_cap: 4096,
        },
        Some(&mut vmo),
    );
    assert_eq!(p_hdr.status, STATUS_OK);
    assert_eq!(p_hdr.w3, 200, "HTTP status must now be 200");
    assert_eq!(p_hdr.w4, 1, "headers_ready must be true");
    assert_eq!(p_hdr.w2, 0, "stream not done yet");
    assert_eq!(&vmo[..p_hdr.w1 as usize], b"data: tok1\n\n");

    // Survives another 90 seconds (9_000 ticks) of mid-stream silence.
    svc.clock.ticks += 9_000;
    let p_idle = svc.dispatch(
        Request::HttpsStreamPoll {
            stream_id,
            out_offset: 0,
            out_cap: 4096,
        },
        Some(&mut vmo),
    );
    assert_eq!(p_idle.status, STATUS_OK);
    assert_eq!(p_idle.w1, 0);
    assert_eq!(p_idle.w2, 0);
    assert_eq!(p_idle.w3, 200);
    assert_eq!(p_idle.w4, 1);

    // Another chunk arrives at +90s, refreshing the 120s idle deadline again.
    svc.nic_mut_for_test()
        .enqueue_server_data(b"c\r\ndata: tok2\n\n\r\n", false);
    let p_c2 = svc.dispatch(
        Request::HttpsStreamPoll {
            stream_id,
            out_offset: 0,
            out_cap: 4096,
        },
        Some(&mut vmo),
    );
    assert_eq!(p_c2.status, STATUS_OK);
    assert_eq!(&vmo[..p_c2.w1 as usize], b"data: tok2\n\n");
    assert_eq!(p_c2.w2, 0);

    // Exceeding 120 seconds (12_001 ticks) of silence times out cleanly.
    svc.clock.ticks += STREAM_IDLE_TIMEOUT_TICKS + 1;
    let p_timeout = svc.dispatch(
        Request::HttpsStreamPoll {
            stream_id,
            out_offset: 0,
            out_cap: 4096,
        },
        Some(&mut vmo),
    );
    assert_eq!(p_timeout.status, STATUS_TIMEOUT);
    assert!(svc.streams.entries.is_empty());
}

#[test]
fn stream_accepts_full_128k_request_payload_and_rejects_oversized() {
    assert_eq!(MAX_REQ_BODY_BYTES, 131_072);
    let body = vec![b'a'; MAX_REQ_BODY_BYTES];
    let encoded = encode_https_stream_payload(
        "api.model.test",
        "/v1/chat/completions",
        "Accept: text/event-stream",
        &body,
    )
    .expect("128 KiB request payload must encode");
    let decoded = decode_https_stream_payload(&encoded).expect("128 KiB payload must decode");
    assert_eq!(decoded.body.len(), 131_072);

    let too_big = vec![b'b'; MAX_REQ_BODY_BYTES + 1];
    assert_eq!(
        encode_https_stream_payload("api.model.test", "/v1", "", &too_big),
        Err(STATUS_INVALID)
    );

    let mut svc = NetService::new(
        MockTcpNic::new(false),
        DeterministicRng(0x77),
        ManualClock { ticks: 5 },
    );
    allow_test_egress(&mut svc);

    let mut vmo = vec![0u8; 409_600];
    vmo[..encoded.len()].copy_from_slice(&encoded);
    let rep = svc.dispatch(
        Request::HttpsStreamStart {
            req_offset: 0,
            req_len: encoded.len() as u64,
            ip: Some(PEER_IP),
            port: PEER_PORT,
            method: HttpMethod::Post,
            now_unix_secs: 1_780_000_000,
        },
        Some(&mut vmo),
    );
    assert_eq!(rep.status, STATUS_OK);
    assert!(rep.w2 > 0);
}
