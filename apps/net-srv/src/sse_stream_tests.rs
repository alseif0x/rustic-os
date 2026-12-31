// SPDX-License-Identifier: Apache-2.0
//! Unit tests for non-blocking HTTPS streaming, 120s idle tolerance, and 128 KiB request payloads.

use super::*;
use alloc::collections::VecDeque;
use alloc::vec;

use rustic_net::{
    ARP_OP_REQUEST, ETH_TYPE_ARP, ETH_TYPE_IPV4, IP_PROTO_TCP, IP_PROTO_UDP, TCP_FLAG_ACK,
    TCP_FLAG_FIN, TCP_FLAG_PSH, TCP_FLAG_SYN, TcpHeader, encode_arp_reply, encode_ethernet,
    encode_ipv4, encode_tcp, encode_udp, parse_arp, parse_ethernet, parse_ipv4, parse_tcp,
    parse_udp,
};

use crate::service::{GUEST_DNS, GUEST_GATEWAY, GUEST_IP};
use crate::wire::{
    MAX_REQ_BODY_BYTES, Request, STATUS_OK, STATUS_REDIRECT_BLOCKED, decode_https_stream_payload,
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
        redirect: StreamRedirectState {
            method: HttpMethod::Post,
            host: String::from("api.model.test"),
            target_ip: PEER_IP,
            port: PEER_PORT,
            path: String::from("/v1/chat/completions"),
            extra_headers: Vec::new(),
            body: Vec::new(),
            now_unix_secs: 1_780_000_000,
            hops: 0,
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

struct MultiHostRedirectNic {
    rx_queue: VecDeque<Vec<u8>>,
    dns_records: alloc::collections::BTreeMap<String, [u8; 4]>,
    dns_queries: Vec<String>,
    http_responses: alloc::collections::BTreeMap<([u8; 4], u16), VecDeque<Vec<u8>>>,
    seen_syns: Vec<([u8; 4], u16)>,
    seen_requests: Vec<([u8; 4], u16, String)>,
    conns: alloc::collections::BTreeMap<u16, ([u8; 4], u16, u32, u32, bool)>,
}

impl MultiHostRedirectNic {
    fn new() -> Self {
        Self {
            rx_queue: VecDeque::new(),
            dns_records: alloc::collections::BTreeMap::new(),
            dns_queries: Vec::new(),
            http_responses: alloc::collections::BTreeMap::new(),
            seen_syns: Vec::new(),
            seen_requests: Vec::new(),
            conns: alloc::collections::BTreeMap::new(),
        }
    }

    fn add_response(&mut self, ip: [u8; 4], port: u16, raw_http: &[u8]) {
        self.http_responses
            .entry((ip, port))
            .or_default()
            .push_back(raw_http.to_vec());
    }

    fn push_tcp(&mut self, src_ip: [u8; 4], hdr: TcpHeader, payload: &[u8]) {
        let tcp = encode_tcp(src_ip, GUEST_IP, &hdr, payload).unwrap();
        let ip = encode_ipv4(src_ip, GUEST_IP, IP_PROTO_TCP, 1, 64, &tcp).unwrap();
        self.rx_queue
            .push_back(encode_ethernet(GUEST_MAC, PEER_MAC, ETH_TYPE_IPV4, &ip));
    }

    fn build_dns_a_reply(&self, query: &[u8]) -> (String, Vec<u8>) {
        let tx_id = u16::from_be_bytes([query[0], query[1]]);
        let mut off = 12usize;
        let mut labels = Vec::new();
        while off < query.len() {
            let len = usize::from(query[off]);
            off += 1;
            if len == 0 {
                break;
            }
            if off + len <= query.len()
                && let Ok(s) = core::str::from_utf8(&query[off..off + len])
            {
                labels.push(s.to_ascii_lowercase());
            }
            off += len;
        }
        let qname = labels.join(".");
        let mut resp = Vec::new();
        resp.extend_from_slice(&tx_id.to_be_bytes());
        if let Some(&ip) = self.dns_records.get(&qname) {
            resp.extend_from_slice(&0x8180u16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&query[12..]);
            resp.extend_from_slice(&[0xc0, 0x0c]);
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&60u32.to_be_bytes());
            resp.extend_from_slice(&4u16.to_be_bytes());
            resp.extend_from_slice(&ip);
        } else {
            resp.extend_from_slice(&0x8183u16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&query[12..]);
        }
        (qname, resp)
    }
}

impl NicTransport for MultiHostRedirectNic {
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
                {
                    let rep = encode_arp_reply(PEER_MAC, arp.target_ip, GUEST_MAC, GUEST_IP);
                    self.rx_queue.push_back(encode_ethernet(
                        GUEST_MAC,
                        PEER_MAC,
                        ETH_TYPE_ARP,
                        &rep,
                    ));
                }
            }
            ETH_TYPE_IPV4 => {
                let Ok((ip, ip_body)) = parse_ipv4(payload) else {
                    return Ok(());
                };
                if ip.protocol == IP_PROTO_UDP
                    && let Ok((udp, udp_body)) = parse_udp(ip.src_ip, ip.dst_ip, ip_body)
                    && udp.dst_port == 53
                {
                    let (qname, dns_resp) = self.build_dns_a_reply(udp_body);
                    self.dns_queries.push(qname);
                    let udp_out =
                        encode_udp(ip.dst_ip, ip.src_ip, udp.dst_port, udp.src_port, &dns_resp)
                            .unwrap();
                    let ip_out =
                        encode_ipv4(ip.dst_ip, ip.src_ip, IP_PROTO_UDP, 1, 64, &udp_out).unwrap();
                    self.rx_queue.push_back(encode_ethernet(
                        GUEST_MAC,
                        PEER_MAC,
                        ETH_TYPE_IPV4,
                        &ip_out,
                    ));
                } else if ip.protocol == IP_PROTO_TCP
                    && let Ok((tcp, tcp_body)) = parse_tcp(ip.src_ip, ip.dst_ip, ip_body)
                {
                    if (tcp.flags & TCP_FLAG_SYN) != 0 && (tcp.flags & TCP_FLAG_ACK) == 0 {
                        self.seen_syns.push((ip.dst_ip, tcp.dst_port));
                        let server_seq = 0x2000_0000u32.wrapping_add(u32::from(tcp.src_port));
                        let client_next = tcp.seq.wrapping_add(1);
                        self.conns.insert(
                            tcp.src_port,
                            (
                                ip.dst_ip,
                                tcp.dst_port,
                                server_seq.wrapping_add(1),
                                client_next,
                                false,
                            ),
                        );
                        self.push_tcp(
                            ip.dst_ip,
                            TcpHeader {
                                src_port: tcp.dst_port,
                                dst_port: tcp.src_port,
                                seq: server_seq,
                                ack: client_next,
                                flags: TCP_FLAG_SYN | TCP_FLAG_ACK,
                                window: 65_535,
                                checksum: 0,
                                urgent_ptr: 0,
                            },
                            &[],
                        );
                    } else if !tcp_body.is_empty()
                        && let Some((srv_ip, srv_port, srv_seq, cli_next, responded)) =
                            self.conns.get_mut(&tcp.src_port)
                    {
                        if *responded {
                            return Ok(());
                        }
                        *responded = true;
                        let target_ip = *srv_ip;
                        let target_port = *srv_port;
                        *cli_next = tcp.seq.wrapping_add(tcp_body.len() as u32);
                        let req_text = String::from_utf8_lossy(tcp_body).into_owned();
                        self.seen_requests.push((target_ip, target_port, req_text));
                        let resp = self
                            .http_responses
                            .get_mut(&(target_ip, target_port))
                            .and_then(VecDeque::pop_front)
                            .unwrap_or_else(|| {
                                b"HTTP/1.1 500 Internal\r\nContent-Length: 0\r\n\r\n".to_vec()
                            });
                        let seq_now = *srv_seq;
                        let ack_now = *cli_next;
                        *srv_seq = srv_seq.wrapping_add(resp.len() as u32).wrapping_add(1);
                        self.push_tcp(
                            target_ip,
                            TcpHeader {
                                src_port: target_port,
                                dst_port: tcp.src_port,
                                seq: seq_now,
                                ack: ack_now,
                                flags: TCP_FLAG_ACK | TCP_FLAG_PSH | TCP_FLAG_FIN,
                                window: 65_535,
                                checksum: 0,
                                urgent_ptr: 0,
                            },
                            &resp,
                        );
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

fn allow_host_https(
    svc: &mut NetService<MultiHostRedirectNic, DeterministicRng, ManualClock>,
    host: &str,
    port: u16,
) {
    let mut vmo = vec![0u8; 256];
    let bytes = host.as_bytes();
    vmo[..bytes.len()].copy_from_slice(bytes);
    let rep = svc.dispatch(
        Request::AllowEgress {
            host_offset: 0,
            host_len: bytes.len() as u64,
            protocol: Protocol::Https,
            port,
            ip: None,
        },
        Some(&mut vmo),
    );
    assert_eq!(rep.status, STATUS_OK);
}

fn allow_udp_dns(svc: &mut NetService<MultiHostRedirectNic, DeterministicRng, ManualClock>) {
    let rep = svc.dispatch(
        Request::AllowEgress {
            host_offset: 0,
            host_len: 0,
            protocol: Protocol::Udp,
            port: 53,
            ip: Some(GUEST_DNS),
        },
        None,
    );
    assert_eq!(rep.status, STATUS_OK);
}

#[allow(clippy::too_many_arguments)]
fn start_plaintext_stream(
    svc: &mut NetService<MultiHostRedirectNic, DeterministicRng, ManualClock>,
    method: HttpMethod,
    host: &str,
    target_ip: [u8; 4],
    port: u16,
    path: &str,
    extra_headers: Vec<(String, String)>,
    body: Vec<u8>,
) -> u64 {
    let redirect = StreamRedirectState {
        method,
        host: String::from(host),
        target_ip,
        port,
        path: String::from(path),
        extra_headers,
        body,
        now_unix_secs: 1_780_000_000,
        hops: 0,
        plaintext_bypass: true,
    };
    let phase = svc.open_stream_tcp_phase(&redirect).unwrap();
    let id = svc.streams.alloc_id();
    svc.streams.entries.push(ActiveHttpsStream {
        id,
        phase,
        redirect,
    });
    id
}

fn poll_stream_to_completion(
    svc: &mut NetService<MultiHostRedirectNic, DeterministicRng, ManualClock>,
    stream_id: u64,
) -> Result<(u16, Vec<u8>), u64> {
    let mut vmo = vec![0u8; 65_536];
    let mut body = Vec::new();
    let mut final_status = 0u16;
    for _ in 0..64 {
        let rep = svc.dispatch(
            Request::HttpsStreamPoll {
                stream_id,
                out_offset: 0,
                out_cap: 16_384,
            },
            Some(&mut vmo),
        );
        if rep.status != STATUS_OK {
            return Err(rep.status);
        }
        let n = rep.w1 as usize;
        if n > 0 {
            body.extend_from_slice(&vmo[..n]);
        }
        if rep.w4 != 0 {
            final_status = rep.w3 as u16;
        }
        if rep.w2 != 0 {
            return Ok((final_status, body));
        }
    }
    Err(STATUS_TIMEOUT)
}

#[test]
fn https_stream_follows_allowed_302_redirect_resolves_dns_and_strips_cross_origin_auth() {
    let github_ip = [140, 82, 121, 4];
    let objects_ip = [185, 199, 108, 133];
    let mut nic = MultiHostRedirectNic::new();
    nic.dns_records
        .insert(String::from("objects.githubusercontent.com"), objects_ip);
    nic.add_response(
        github_ip,
        443,
        b"HTTP/1.1 302 Found\r\nLocation: https://objects.githubusercontent.com/dl/sys-update.rpkg\r\nContent-Length: 0\r\n\r\n",
    );
    nic.add_response(
        objects_ip,
        443,
        b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\nRUSTPKG1_HELLO",
    );

    let mut svc = NetService::new(nic, DeterministicRng(0x41), ManualClock { ticks: 50 });
    allow_udp_dns(&mut svc);
    allow_host_https(&mut svc, "github.com", 443);
    allow_host_https(&mut svc, "objects.githubusercontent.com", 443);

    let stream_id = start_plaintext_stream(
        &mut svc,
        HttpMethod::Post,
        "github.com",
        github_ip,
        443,
        "/alseif0x/rustic-os/releases/latest/download/sys-update.rpkg",
        vec![
            (
                String::from("Accept"),
                String::from("application/octet-stream"),
            ),
            (
                String::from("Authorization"),
                String::from("Bearer secret-token"),
            ),
        ],
        b"initial-post-body".to_vec(),
    );

    let (status, body) = poll_stream_to_completion(&mut svc, stream_id).expect("302 must follow");
    assert_eq!(status, 200);
    assert_eq!(body, b"RUSTPKG1_HELLO");
    assert!(svc.streams.entries.is_empty());

    let nic_ref = svc.nic_mut_for_test();
    assert!(
        nic_ref
            .dns_queries
            .iter()
            .any(|q| q == "objects.githubusercontent.com"),
        "redirect host must be resolved via DNS: {:?}",
        nic_ref.dns_queries
    );
    assert_eq!(nic_ref.seen_requests.len(), 2);
    let (hop2_ip, hop2_port, ref hop2_req) = nic_ref.seen_requests[1];
    assert_eq!(hop2_ip, objects_ip);
    assert_eq!(hop2_port, 443);
    assert!(
        hop2_req.starts_with("GET /dl/sys-update.rpkg HTTP/1.1\r\n"),
        "302 must switch POST to GET: {hop2_req}"
    );
    assert!(
        hop2_req.contains("Host: objects.githubusercontent.com\r\n"),
        "redirect must target new host: {hop2_req}"
    );
    assert!(
        hop2_req.contains("Accept: application/octet-stream\r\n"),
        "safe Accept header must be preserved: {hop2_req}"
    );
    assert!(
        !hop2_req.contains("secret-token"),
        "cross-origin redirect must never leak Authorization header: {hop2_req}"
    );
    assert!(
        !hop2_req.contains("initial-post-body"),
        "302 redirect must drop POST body: {hop2_req}"
    );
}

#[test]
fn https_stream_blocks_disallowed_302_redirect_without_ssrf_and_caps_redirect_loops() {
    // 1. Disallowed host -> STATUS_REDIRECT_BLOCKED with zero DNS/TCP attempts to blocked host.
    let github_ip = [140, 82, 121, 4];
    let mut nic = MultiHostRedirectNic::new();
    nic.add_response(
        github_ip,
        443,
        b"HTTP/1.1 302 Found\r\nLocation: https://evil.internal.test/metadata\r\nContent-Length: 0\r\n\r\n",
    );
    let mut svc = NetService::new(nic, DeterministicRng(0x42), ManualClock { ticks: 60 });
    allow_udp_dns(&mut svc);
    allow_host_https(&mut svc, "github.com", 443);

    let blocked_id = start_plaintext_stream(
        &mut svc,
        HttpMethod::Get,
        "github.com",
        github_ip,
        443,
        "/releases/latest/download/index.sig",
        Vec::new(),
        Vec::new(),
    );
    assert_eq!(
        poll_stream_to_completion(&mut svc, blocked_id),
        Err(STATUS_REDIRECT_BLOCKED)
    );
    assert!(svc.streams.entries.is_empty());
    assert!(
        svc.nic_mut_for_test().dns_queries.is_empty(),
        "blocked redirect must not trigger DNS query"
    );
    assert_eq!(
        svc.nic_mut_for_test().seen_syns.len(),
        1,
        "blocked redirect must not dial TCP to blocked host"
    );

    // 2. Redirect loop exceeding MAX_REDIRECTS (5) fails cleanly with STATUS_REDIRECT_BLOCKED.
    let mut loop_nic = MultiHostRedirectNic::new();
    for _ in 0..=MAX_REDIRECTS + 2 {
        loop_nic.add_response(
            github_ip,
            443,
            b"HTTP/1.1 302 Found\r\nLocation: /loop\r\nContent-Length: 0\r\n\r\n",
        );
    }
    let mut loop_svc = NetService::new(loop_nic, DeterministicRng(0x43), ManualClock { ticks: 70 });
    allow_host_https(&mut loop_svc, "github.com", 443);

    let loop_id = start_plaintext_stream(
        &mut loop_svc,
        HttpMethod::Get,
        "github.com",
        github_ip,
        443,
        "/start",
        Vec::new(),
        Vec::new(),
    );
    assert_eq!(
        poll_stream_to_completion(&mut loop_svc, loop_id),
        Err(STATUS_REDIRECT_BLOCKED)
    );
    assert!(loop_svc.streams.entries.is_empty());
    assert_eq!(
        loop_svc.nic_mut_for_test().seen_syns.len(),
        MAX_REDIRECTS + 1
    );
}

#[test]
fn https_stream_preserves_post_on_307_and_handles_http2_redirects() {
    let origin_ip = [10, 0, 2, 2];
    let mut nic = MultiHostRedirectNic::new();
    nic.add_response(
        origin_ip,
        8443,
        b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /v2/upload\r\nContent-Length: 0\r\n\r\n",
    );
    nic.add_response(
        origin_ip,
        8443,
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK",
    );
    let mut svc = NetService::new(nic, DeterministicRng(0x44), ManualClock { ticks: 80 });
    allow_host_https(&mut svc, "api.model.test", 8443);

    let id = start_plaintext_stream(
        &mut svc,
        HttpMethod::Post,
        "api.model.test",
        origin_ip,
        8443,
        "/v1/upload",
        Vec::new(),
        b"{\"keep\":true}".to_vec(),
    );
    let (status, body) = poll_stream_to_completion(&mut svc, id).expect("307 must follow");
    assert_eq!(status, 200);
    assert_eq!(body, b"OK");
    let (_, _, ref hop2_req) = svc.nic_mut_for_test().seen_requests[1];
    assert!(
        hop2_req.starts_with("POST /v2/upload HTTP/1.1\r\n"),
        "307 must preserve POST: {hop2_req}"
    );
    assert!(
        hop2_req.contains("{\"keep\":true}"),
        "307 must preserve body: {hop2_req}"
    );

    // HTTP/2 `AwaitingHeadersH2` 302 redirect: build a literal HPACK HEADERS(END_HEADERS|END_STREAM) frame.
    let build_h2_302_frame = |stream_id: u32, loc: &str| -> Vec<u8> {
        let mut hblock = Vec::new();
        // Literal without indexing: `:status` = `302`
        hblock.push(0x00);
        hblock.push(7);
        hblock.extend_from_slice(b":status");
        hblock.push(3);
        hblock.extend_from_slice(b"302");
        // Literal without indexing: `location` = `loc` (len < 127)
        hblock.push(0x00);
        hblock.push(8);
        hblock.extend_from_slice(b"location");
        hblock.push(loc.len() as u8);
        hblock.extend_from_slice(loc.as_bytes());
        let len = hblock.len();
        let mut frame = Vec::with_capacity(9 + len);
        frame.push(((len >> 16) & 0xff) as u8);
        frame.push(((len >> 8) & 0xff) as u8);
        frame.push((len & 0xff) as u8);
        frame.push(0x01); // FRAME_HEADERS
        frame.push(0x05); // FLAG_END_HEADERS | FLAG_END_STREAM
        frame.extend_from_slice(&stream_id.to_be_bytes());
        frame.extend_from_slice(&hblock);
        frame
    };

    // Allowed HTTP/2 302 transitions cleanly to ConnectingTcp -> final 200 OK body.
    let github_ip = [140, 82, 121, 4];
    let objects_ip = [185, 199, 108, 133];
    let mut h2_nic = MultiHostRedirectNic::new();
    h2_nic
        .dns_records
        .insert(String::from("objects.githubusercontent.com"), objects_ip);
    h2_nic.add_response(
        objects_ip,
        443,
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nH2_OK",
    );
    let mut h2_svc = NetService::new(h2_nic, DeterministicRng(0x45), ManualClock { ticks: 90 });
    allow_udp_dns(&mut h2_svc);
    allow_host_https(&mut h2_svc, "github.com", 443);
    allow_host_https(&mut h2_svc, "objects.githubusercontent.com", 443);

    let conn = h2_svc.stack.tcp_connect(github_ip, 443, 51_001, 10, 90);
    h2_svc.pump(0).unwrap();
    h2_svc.pump(0).unwrap();
    let mut h2 = Box::new(H2Client::new());
    let sid = h2
        .open_request(&HttpRequest::get("github.com", "/releases/latest"))
        .unwrap();
    h2.feed_bytes(&build_h2_302_frame(
        sid,
        "https://objects.githubusercontent.com/h2.rpkg",
    ))
    .unwrap();
    let tls = Tls13Client::new_with_alpn(
        "github.com",
        Vec::new(),
        1_780_000_000,
        [1u8; 32],
        [2u8; 32],
        ALPN_H2_H1,
    )
    .unwrap();
    let slot = PooledConn {
        key: PoolKey::v4("github.com", github_ip, 443),
        conn,
        tls,
        proto: PooledProto::Http2(h2),
        rx_leftover: Vec::new(),
        last_used_tick: 90,
        reuses: 0,
    };
    let h2_stream_id = h2_svc.streams.alloc_id();
    h2_svc.streams.entries.push(ActiveHttpsStream {
        id: h2_stream_id,
        phase: StreamPhase::AwaitingHeadersH2 {
            slot,
            h2_stream_id: sid,
            tx_pending: Vec::new(),
            deadline_tick: 90 + STREAM_IDLE_TIMEOUT_TICKS,
        },
        redirect: StreamRedirectState {
            method: HttpMethod::Get,
            host: String::from("github.com"),
            target_ip: github_ip,
            port: 443,
            path: String::from("/releases/latest"),
            extra_headers: Vec::new(),
            body: Vec::new(),
            now_unix_secs: 1_780_000_000,
            hops: 0,
            plaintext_bypass: true,
        },
    });
    let (h2_status, h2_body) =
        poll_stream_to_completion(&mut h2_svc, h2_stream_id).expect("H2 302 must follow");
    assert_eq!(h2_status, 200);
    assert_eq!(h2_body, b"H2_OK");

    // Disallowed HTTP/2 302 is blocked with STATUS_REDIRECT_BLOCKED.
    let conn2 = h2_svc.stack.tcp_connect(github_ip, 443, 51_002, 20, 95);
    h2_svc.pump(0).unwrap();
    h2_svc.pump(0).unwrap();
    let mut h2_bad = Box::new(H2Client::new());
    let sid2 = h2_bad
        .open_request(&HttpRequest::get("github.com", "/releases/latest"))
        .unwrap();
    h2_bad
        .feed_bytes(&build_h2_302_frame(sid2, "https://blocked.evil.test/x"))
        .unwrap();
    let tls2 = Tls13Client::new_with_alpn(
        "github.com",
        Vec::new(),
        1_780_000_000,
        [3u8; 32],
        [4u8; 32],
        ALPN_H2_H1,
    )
    .unwrap();
    let slot2 = PooledConn {
        key: PoolKey::v4("github.com", github_ip, 443),
        conn: conn2,
        tls: tls2,
        proto: PooledProto::Http2(h2_bad),
        rx_leftover: Vec::new(),
        last_used_tick: 95,
        reuses: 0,
    };
    let h2_bad_id = h2_svc.streams.alloc_id();
    h2_svc.streams.entries.push(ActiveHttpsStream {
        id: h2_bad_id,
        phase: StreamPhase::AwaitingHeadersH2 {
            slot: slot2,
            h2_stream_id: sid2,
            tx_pending: Vec::new(),
            deadline_tick: 95 + STREAM_IDLE_TIMEOUT_TICKS,
        },
        redirect: StreamRedirectState {
            method: HttpMethod::Get,
            host: String::from("github.com"),
            target_ip: github_ip,
            port: 443,
            path: String::from("/releases/latest"),
            extra_headers: Vec::new(),
            body: Vec::new(),
            now_unix_secs: 1_780_000_000,
            hops: 0,
            plaintext_bypass: true,
        },
    });
    assert_eq!(
        poll_stream_to_completion(&mut h2_svc, h2_bad_id),
        Err(STATUS_REDIRECT_BLOCKED)
    );
}

#[path = "sse_stream_ack_tests.rs"]
mod ack_tests;
