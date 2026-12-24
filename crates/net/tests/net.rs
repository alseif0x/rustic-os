// SPDX-License-Identifier: Apache-2.0
//! Tier-1 host tests for `rustic-net`: RFC 1071 checksums, ARP resolution,
//! 2-stack loopback TCP (3-way handshake, 16 KiB multi-segment transfer,
//! packet-drop retransmission, clean FIN teardown, RST), DNS A-record compression
//! & loop rejection, HTTP/1.1 GET/POST/chunked/close/redirect blocking, and
//! `ADR-0002` default-deny `EgressPolicy`.

use rustic_net::{
    ARP_OP_REPLY, ARP_OP_REQUEST, BROADCAST_MAC, ETH_TYPE_ARP, ETH_TYPE_IPV4, EgressPolicy,
    EgressRule, HttpMethod, HttpRequest, IP_PROTO_TCP, IP_PROTO_UDP, NetConfig, NetError, NetStack,
    Protocol, TCP_FLAG_ACK, TCP_FLAG_RST, TCP_FLAG_SYN, TcpHeader, TcpState, build_a_query,
    encode_arp_reply, encode_arp_request, encode_ethernet, encode_http_request, encode_ipv4,
    encode_tcp, encode_udp, internet_checksum, parse_a_response, parse_arp, parse_ethernet,
    parse_http_response, parse_http_response_streaming, parse_ipv4, parse_tcp, parse_udp,
    parse_url, validate_redirect,
};

fn client_config() -> NetConfig {
    NetConfig {
        mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
        ip: [10, 0, 2, 15],
        netmask: [255, 255, 255, 0],
        gateway: [10, 0, 2, 2],
    }
}

fn server_config() -> NetConfig {
    NetConfig {
        mac: [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc],
        ip: [10, 0, 2, 20],
        netmask: [255, 255, 255, 0],
        gateway: [10, 0, 2, 2],
    }
}

fn pump_loopback(a: &mut NetStack, b: &mut NetStack, tick: u64) -> usize {
    let mut moved = 0;
    for _ in 0..32 {
        let a_tx = a.poll_tx_frames(tick);
        let b_tx = b.poll_tx_frames(tick);
        if a_tx.is_empty() && b_tx.is_empty() {
            break;
        }
        moved += a_tx.len() + b_tx.len();
        for frame in a_tx {
            b.on_rx_frame(&frame, tick);
        }
        for frame in b_tx {
            a.on_rx_frame(&frame, tick);
        }
    }
    moved
}

#[test]
fn rfc1071_checksums_and_frame_codecs() {
    // RFC 1071 Section 3 canonical example:
    // bytes 00 01 f2 03 f4 f5 f6 f7 => 16-bit ones-complement sum = 0xddf2 => checksum = 0x220d.
    let rfc_vec = [0x00u8, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
    assert_eq!(internet_checksum(&rfc_vec), 0x220d);
    let mut with_csum = rfc_vec.to_vec();
    with_csum.extend_from_slice(&0x220du16.to_be_bytes());
    assert_eq!(internet_checksum(&with_csum), 0);

    // Odd-length input verification.
    let odd = [0x12u8, 0x34, 0x56];
    let odd_csum = internet_checksum(&odd);
    let mut verify_odd = vec![0x12, 0x34, 0x56, 0x00];
    verify_odd.extend_from_slice(&odd_csum.to_be_bytes());
    assert_eq!(internet_checksum(&verify_odd), 0);

    // IPv4 + UDP round-trip and bit-flip rejection (including trailing Ethernet padding).
    let src = [10, 0, 2, 15];
    let dst = [10, 0, 2, 3];
    let udp_bytes = encode_udp(src, dst, 49152, 53, b"dns-payload").unwrap();
    let (uhdr, upayload) = parse_udp(src, dst, &udp_bytes).unwrap();
    assert_eq!(uhdr.src_port, 49152);
    assert_eq!(uhdr.dst_port, 53);
    assert_eq!(upayload, b"dns-payload");

    let mut corrupt_udp = udp_bytes.clone();
    corrupt_udp[9] ^= 0x01;
    assert_eq!(parse_udp(src, dst, &corrupt_udp), Err(NetError::Invalid));

    let mut ipv4_bytes = encode_ipv4(src, dst, IP_PROTO_UDP, 42, 64, &udp_bytes).unwrap();
    // Append Ethernet minimum-frame padding; parse_ipv4 must trim to IPv4 total_len.
    ipv4_bytes.extend_from_slice(&[0u8; 18]);
    let (iphdr, ip_payload) = parse_ipv4(&ipv4_bytes).unwrap();
    assert_eq!(iphdr.src_ip, src);
    assert_eq!(iphdr.dst_ip, dst);
    assert_eq!(iphdr.protocol, IP_PROTO_UDP);
    assert_eq!(ip_payload, udp_bytes.as_slice());

    let mut corrupt_ip = ipv4_bytes.clone();
    corrupt_ip[12] ^= 0x80;
    assert_eq!(parse_ipv4(&corrupt_ip), Err(NetError::Invalid));

    // TCP round-trip + corruption check.
    let thdr = TcpHeader {
        src_port: 50000,
        dst_port: 443,
        seq: 0x1122_3344,
        ack: 0x5566_7788,
        flags: TCP_FLAG_SYN | TCP_FLAG_ACK,
        window: 32768,
        checksum: 0,
        urgent_ptr: 0,
    };
    let tcp_bytes = encode_tcp(src, dst, &thdr, b"hello").unwrap();
    let (parsed_tcp, tcp_payload) = parse_tcp(src, dst, &tcp_bytes).unwrap();
    assert_eq!(parsed_tcp.src_port, 50000);
    assert_eq!(parsed_tcp.dst_port, 443);
    assert_eq!(parsed_tcp.seq, 0x1122_3344);
    assert_eq!(parsed_tcp.ack, 0x5566_7788);
    assert_eq!(parsed_tcp.flags, TCP_FLAG_SYN | TCP_FLAG_ACK);
    assert_eq!(tcp_payload, b"hello");

    let mut corrupt_tcp = tcp_bytes.clone();
    corrupt_tcp[20] ^= 0xff;
    assert_eq!(parse_tcp(src, dst, &corrupt_tcp), Err(NetError::Invalid));

    // Ethernet + ARP round-trip (with Ethernet padding).
    let req = encode_arp_request([1, 2, 3, 4, 5, 6], src, dst);
    let mut eth_req = encode_ethernet(BROADCAST_MAC, [1, 2, 3, 4, 5, 6], ETH_TYPE_ARP, &req);
    eth_req.resize(60, 0);
    let (eth, arp_raw) = parse_ethernet(&eth_req).unwrap();
    assert_eq!(eth.ethertype, ETH_TYPE_ARP);
    let arp = parse_arp(arp_raw).unwrap();
    assert_eq!(arp.operation, ARP_OP_REQUEST);
    assert_eq!(arp.sender_ip, src);
    assert_eq!(arp.target_ip, dst);

    let rep = encode_arp_reply([6, 5, 4, 3, 2, 1], dst, [1, 2, 3, 4, 5, 6], src);
    let parsed_rep = parse_arp(&rep).unwrap();
    assert_eq!(parsed_rep.operation, ARP_OP_REPLY);
    assert_eq!(parsed_rep.sender_mac, [6, 5, 4, 3, 2, 1]);
}

#[test]
fn arp_resolution_and_udp_loopback() {
    let mut client = NetStack::new(client_config());
    let mut server = NetStack::new(server_config());

    // Sending UDP to uncached peer triggers ARP request first and buffers the UDP datagram.
    client
        .send_udp(server_config().ip, 40000, 53, b"ping-udp")
        .unwrap();
    let initial_tx = client.poll_tx_frames(1);
    assert_eq!(initial_tx.len(), 1);
    let (eth, payload) = parse_ethernet(&initial_tx[0]).unwrap();
    assert_eq!(eth.ethertype, ETH_TYPE_ARP);
    assert_eq!(eth.dst_mac, BROADCAST_MAC);
    let arp_req = parse_arp(payload).unwrap();
    assert_eq!(arp_req.operation, ARP_OP_REQUEST);
    assert_eq!(arp_req.target_ip, server_config().ip);

    // Server answers ARP automatically and caches client MAC.
    server.on_rx_frame(&initial_tx[0], 1);
    assert_eq!(
        server.arp_cache.get(&client_config().ip),
        Some(&client_config().mac)
    );
    let srv_tx = server.poll_tx_frames(1);
    assert_eq!(srv_tx.len(), 1);

    // Client processes ARP reply, caches server MAC, and flushes pending UDP datagram.
    client.on_rx_frame(&srv_tx[0], 2);
    assert_eq!(
        client.arp_cache.get(&server_config().ip),
        Some(&server_config().mac)
    );
    let flushed = client.poll_tx_frames(2);
    assert_eq!(flushed.len(), 1);
    let (eth2, _) = parse_ethernet(&flushed[0]).unwrap();
    assert_eq!(eth2.ethertype, ETH_TYPE_IPV4);
    assert_eq!(eth2.dst_mac, server_config().mac);

    server.on_rx_frame(&flushed[0], 2);
    let (src_ip, src_port, body) = server.recv_udp(53).expect("UDP datagram delivered");
    assert_eq!(src_ip, client_config().ip);
    assert_eq!(src_port, 40000);
    assert_eq!(body, b"ping-udp");
}

#[test]
fn tcp_two_stack_handshake_16kib_transfer_and_clean_fin_teardown() {
    let mut client = NetStack::new(client_config());
    let mut server = NetStack::new(server_config());
    server.tcp_listen(8443, 0x9000_0001);

    let mut tick = 10u64;
    let c_id = client.tcp_connect(server_config().ip, 8443, 41000, 0x1000_0001, tick);
    assert_eq!(client.tcp_state(c_id), TcpState::SynSent);

    // ARP + 3-way handshake completes over loopback.
    pump_loopback(&mut client, &mut server, tick);
    assert_eq!(client.tcp_state(c_id), TcpState::Established);
    let s_id = server.tcp_accept(8443).expect("server accepted connection");
    assert_eq!(server.tcp_state(s_id), TcpState::Established);

    // 16 KiB multi-segment transfer (16_384 bytes > 11 MSS segments).
    let tx_data: Vec<u8> = (0..16_384usize)
        .map(|i| ((i * 31 + 17) & 0xff) as u8)
        .collect();
    tick += 1;
    client.tcp_send(c_id, &tx_data, tick).unwrap();

    let mut received = Vec::new();
    for _ in 0..16 {
        tick += 1;
        pump_loopback(&mut client, &mut server, tick);
        received.extend_from_slice(&server.tcp_recv(s_id));
        if received.len() == tx_data.len() {
            break;
        }
    }
    assert_eq!(received.len(), tx_data.len());
    assert_eq!(received, tx_data);

    // Reverse direction reply from server to client.
    let reply_data = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone";
    server.tcp_send(s_id, reply_data, tick).unwrap();
    pump_loopback(&mut client, &mut server, tick);
    assert_eq!(client.tcp_recv(c_id), reply_data);

    // Clean active -> passive FIN teardown.
    tick += 1;
    client.tcp_close(c_id, tick).unwrap();
    assert_eq!(client.tcp_state(c_id), TcpState::FinWait1);
    pump_loopback(&mut client, &mut server, tick);
    assert_eq!(client.tcp_state(c_id), TcpState::FinWait2);
    assert_eq!(server.tcp_state(s_id), TcpState::CloseWait);

    tick += 1;
    server.tcp_close(s_id, tick).unwrap();
    pump_loopback(&mut client, &mut server, tick);
    assert_eq!(client.tcp_state(c_id), TcpState::Closed);
    assert_eq!(server.tcp_state(s_id), TcpState::Closed);
    assert_eq!(client.tcp_send(c_id, b"x", tick), Err(NetError::TcpClosed));
}

#[test]
fn tcp_retransmits_after_simulated_packet_drop() {
    let mut client = NetStack::new(client_config());
    let mut server = NetStack::new(server_config());
    client.set_retransmit_ticks(10);
    server.set_retransmit_ticks(10);
    // Pre-populate ARP cache so we directly target TCP frames for deterministic drops.
    client
        .arp_cache
        .insert(server_config().ip, server_config().mac);
    server
        .arp_cache
        .insert(client_config().ip, client_config().mac);
    server.tcp_listen(443, 0x5555_0001);

    // 1. Drop initial SYN, verify RTO retransmission completes handshake.
    let mut tick = 100u64;
    let c_id = client.tcp_connect(server_config().ip, 443, 42000, 0x2222_0001, tick);
    let dropped_syn = client.poll_tx_frames(tick);
    assert_eq!(dropped_syn.len(), 1);
    // Advance past RTO so SYN is retransmitted.
    tick += 10;
    pump_loopback(&mut client, &mut server, tick);
    assert_eq!(client.tcp_state(c_id), TcpState::Established);
    let s_id = server.tcp_accept(443).expect("handshake recovered");

    // 2. Drop segment #2 of a 16 KiB transfer AND drop segment #11 (tail segment),
    // verifying both dup-ACK / OOO recovery and RTO timeout retransmission!
    let tx_data: Vec<u8> = (0..16_384usize)
        .map(|i| ((i * 13 + 7) & 0xff) as u8)
        .collect();
    tick += 1;
    client.tcp_send(c_id, &tx_data, tick).unwrap();

    let first_burst = client.poll_tx_frames(tick);
    assert!(first_burst.len() >= 12);
    let last_idx = first_burst.len() - 1;
    for (idx, frame) in first_burst.into_iter().enumerate() {
        if idx == 2 || idx == last_idx {
            // Simulate packet loss in the middle and at the tail!
            continue;
        }
        server.on_rx_frame(&frame, tick);
    }

    let mut received = server.tcp_recv(s_id);
    assert!(
        received.len() < tx_data.len(),
        "packet drops must prevent premature completion"
    );

    // Advance time across RTO windows until retransmissions deliver all 16 KiB.
    for _ in 0..8 {
        tick += 15;
        pump_loopback(&mut client, &mut server, tick);
        received.extend_from_slice(&server.tcp_recv(s_id));
        if received.len() == tx_data.len() {
            break;
        }
    }
    assert_eq!(received.len(), tx_data.len());
    assert_eq!(received, tx_data);

    // 3. Verify incoming RST marks connection closed and surfaces TcpReset on send.
    let rst_hdr = TcpHeader {
        src_port: 443,
        dst_port: 42000,
        seq: 0x5555_0002 + 64_000, // match server's seq (or check via next segment)
        ack: 0,
        flags: TCP_FLAG_RST,
        window: 0,
        checksum: 0,
        urgent_ptr: 0,
    };
    // Obtain exact server rcv/snd seq by triggering a 1-byte server frame first.
    server.tcp_send(s_id, b"!", tick).unwrap();
    let probe_frames = server.poll_tx_frames(tick);
    let (_, probe_ip) = parse_ethernet(&probe_frames[0]).unwrap();
    let (ip_hdr, probe_tcp_raw) = parse_ipv4(probe_ip).unwrap();
    let (probe_tcp, _) = parse_tcp(ip_hdr.src_ip, ip_hdr.dst_ip, probe_tcp_raw).unwrap();
    let exact_rst = TcpHeader {
        seq: probe_tcp.seq,
        ..rst_hdr
    };
    let rst_seg = encode_tcp(server_config().ip, client_config().ip, &exact_rst, &[]).unwrap();
    let rst_ip = encode_ipv4(
        server_config().ip,
        client_config().ip,
        IP_PROTO_TCP,
        99,
        64,
        &rst_seg,
    )
    .unwrap();
    let rst_eth = encode_ethernet(
        client_config().mac,
        server_config().mac,
        ETH_TYPE_IPV4,
        &rst_ip,
    );
    client.on_rx_frame(&rst_eth, tick);
    assert_eq!(client.tcp_state(c_id), TcpState::Closed);
    assert!(client.tcp_is_reset(c_id));
    assert_eq!(
        client.tcp_send(c_id, b"fail", tick),
        Err(NetError::TcpReset)
    );
}

#[test]
fn dns_a_query_compression_nxdomain_servfail_and_loop_rejection() {
    let query = build_a_query(0x1234, "pkg.rustic.local").unwrap();
    assert_eq!(&query[0..2], &0x1234u16.to_be_bytes());
    assert_eq!(&query[2..4], &0x0100u16.to_be_bytes()); // RD=1
    assert_eq!(&query[4..6], &1u16.to_be_bytes()); // QDCOUNT=1
    assert!(build_a_query(1, "").is_err());
    assert!(build_a_query(1, "bad..host").is_err());
    assert!(build_a_query(1, "bad host").is_err());

    // Valid compressed response: Question at offset 12, CNAME pointing via 0xC00C,
    // then A record pointing to CNAME target via compression pointer.
    let mut resp = Vec::new();
    resp.extend_from_slice(&0x1234u16.to_be_bytes()); // ID
    resp.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1, RCODE=0
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    resp.extend_from_slice(&2u16.to_be_bytes()); // ANCOUNT=2
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
    // Offset 12: 3 pkg 6 rustic 5 local 0
    resp.extend_from_slice(b"\x03pkg\x06rustic\x05local\x00");
    resp.extend_from_slice(&1u16.to_be_bytes()); // QTYPE A
    resp.extend_from_slice(&1u16.to_be_bytes()); // QCLASS IN
    // Answer 1 (CNAME): name = pointer 0xC00C -> "pkg.rustic.local"
    resp.extend_from_slice(&[0xc0, 0x0c]);
    resp.extend_from_slice(&5u16.to_be_bytes()); // TYPE CNAME
    resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
    let cname_target_offset = resp.len() + 2;
    let cname_rdata = [3u8, b'c', b'd', b'n', 0xc0, 0x10]; // "cdn" + ptr to "rustic.local"
    resp.extend_from_slice(&(cname_rdata.len() as u16).to_be_bytes());
    resp.extend_from_slice(&cname_rdata);
    // Answer 2 (A): name = pointer to CNAME target
    resp.extend_from_slice(&(0xc000u16 | (cname_target_offset as u16)).to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
    resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
    resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH=4
    resp.extend_from_slice(&[93, 184, 216, 34]);

    assert_eq!(parse_a_response(0x1234, &resp), Ok([93, 184, 216, 34]));
    assert_eq!(parse_a_response(0x9999, &resp), Err(NetError::DnsFormat));

    // NXDOMAIN (RCODE = 3) and SERVFAIL (RCODE = 2).
    let mut nx = resp[..12].to_vec();
    nx[3] = (nx[3] & 0xf0) | 3;
    assert_eq!(parse_a_response(0x1234, &nx), Err(NetError::DnsNxDomain));

    let mut sf = resp[..12].to_vec();
    sf[3] = (sf[3] & 0xf0) | 2;
    assert_eq!(parse_a_response(0x1234, &sf), Err(NetError::DnsServFail));

    // Self-referential pointer loop (> 16 hops) must be rejected with DnsFormat.
    let mut loop_pkt = Vec::new();
    loop_pkt.extend_from_slice(&0x5678u16.to_be_bytes());
    loop_pkt.extend_from_slice(&0x8180u16.to_be_bytes());
    loop_pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    loop_pkt.extend_from_slice(&0u16.to_be_bytes());
    loop_pkt.extend_from_slice(&0u16.to_be_bytes());
    loop_pkt.extend_from_slice(&0u16.to_be_bytes());
    // Offset 12 points right back to offset 12!
    loop_pkt.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
    assert_eq!(
        parse_a_response(0x5678, &loop_pkt),
        Err(NetError::DnsFormat)
    );

    // Mutual 2-node pointer loop (12 -> 14 -> 12).
    let mut mutual = loop_pkt[..12].to_vec();
    mutual.extend_from_slice(&[0xc0, 0x0e, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
    assert_eq!(parse_a_response(0x5678, &mutual), Err(NetError::DnsFormat));
}

#[test]
fn http_requests_responses_chunked_eof_and_redirect_policy() {
    // GET and POST encoding.
    let get_req = HttpRequest::get("pkg.rustic.local", "/index.json");
    assert_eq!(get_req.method, HttpMethod::Get);
    let get_wire = encode_http_request(&get_req);
    let get_str = core::str::from_utf8(&get_wire).unwrap();
    assert!(get_str.starts_with("GET /index.json HTTP/1.1\r\n"));
    assert!(get_str.contains("Host: pkg.rustic.local\r\n"));
    assert!(get_str.contains("User-Agent: RusticBrowser/0.1 (RusticOS; x86_64)\r\n"));
    assert!(get_str.contains("Connection: close\r\n"));

    let post_req = HttpRequest::post(
        "api.rustic.local",
        "/v1/submit",
        "application/json",
        b"{\"ok\":true}".to_vec(),
    );
    assert_eq!(post_req.method, HttpMethod::Post);
    let post_wire = encode_http_request(&post_req);
    let post_str = core::str::from_utf8(&post_wire).unwrap();
    assert!(post_str.starts_with("POST /v1/submit HTTP/1.1\r\n"));
    assert!(post_str.contains("Content-Length: 11\r\n"));
    assert!(post_str.ends_with("\r\n\r\n{\"ok\":true}"));

    // Content-Length partial & complete parsing + case-insensitive header lookup.
    let raw_cl =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 11\r\n\r\nhello world";
    assert_eq!(parse_http_response(&raw_cl[..raw_cl.len() - 3]), Ok(None));
    let parsed = parse_http_response(raw_cl).unwrap().unwrap();
    assert_eq!(parsed.status, 200);
    assert_eq!(parsed.header("content-type"), Some("text/plain"));
    assert_eq!(parsed.header("CONTENT-LENGTH"), Some("11"));
    assert_eq!(parsed.body, b"hello world");

    // Transfer-Encoding: chunked (with chunk extension & trailer).
    let raw_chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Check: 1\r\n\r\n";
    assert_eq!(
        parse_http_response(&raw_chunked[..raw_chunked.len() - 4]),
        Ok(None)
    );
    let chunked = parse_http_response(raw_chunked).unwrap().unwrap();
    assert_eq!(chunked.status, 200);
    assert_eq!(chunked.body, b"hello world");

    // EOF-delimited close body.
    let raw_eof = b"HTTP/1.0 200 OK\r\nX-Mode: close\r\n\r\nstreamed-to-eof";
    assert_eq!(parse_http_response_streaming(raw_eof, false), Ok(None));
    let eof_resp = parse_http_response(raw_eof).unwrap().unwrap();
    assert_eq!(eof_resp.body, b"streamed-to-eof");

    // URL parsing & ADR-0002 redirect blocking.
    let parsed_url = parse_url("https://pkg.rustic.local:8443/v1/app.rpkg?sig=1#top").unwrap();
    assert_eq!(parsed_url.protocol, Protocol::Https);
    assert_eq!(parsed_url.host, "pkg.rustic.local");
    assert_eq!(parsed_url.ip, None);
    assert_eq!(parsed_url.port, 8443);
    assert_eq!(parsed_url.path, "/v1/app.rpkg?sig=1");
    assert_eq!(parse_url("ftp://example.com/a"), Err(NetError::HttpFormat));
    assert_eq!(
        parse_url("https://user:pass@example.com/"),
        Err(NetError::HttpFormat)
    );

    let mut policy = EgressPolicy::new();
    policy.allow(EgressRule::host("pkg.rustic.local", Protocol::Https, 443));
    let ok_redir = validate_redirect(&policy, "https://PKG.RUSTIC.LOCAL/releases/v2").unwrap();
    assert_eq!(ok_redir.port, 443);
    assert_eq!(ok_redir.path, "/releases/v2");

    // Redirect leaving allowed host, port, or downgrading HTTPS->HTTP MUST be blocked!
    assert_eq!(
        validate_redirect(&policy, "https://evil.example/steal"),
        Err(NetError::RedirectBlocked)
    );
    assert_eq!(
        validate_redirect(&policy, "https://pkg.rustic.local:8443/releases/v2"),
        Err(NetError::RedirectBlocked)
    );
    assert_eq!(
        validate_redirect(&policy, "http://pkg.rustic.local/releases/v2"),
        Err(NetError::RedirectBlocked)
    );
    assert_eq!(
        validate_redirect(&policy, "//pkg.rustic.local/ambiguous"),
        Err(NetError::RedirectBlocked)
    );

    // M25: relative path & query redirects resolved cleanly under EgressPolicy.
    use rustic_net::{extract_content_disposition_filename, resolve_redirect_from};
    let rel_next = resolve_redirect_from(
        &policy,
        "pkg.rustic.local",
        443,
        "/releases/v1/index.html",
        "next.html",
    )
    .unwrap();
    assert_eq!(rel_next.path, "/releases/v1/next.html");
    let rel_parent = resolve_redirect_from(
        &policy,
        "pkg.rustic.local",
        443,
        "/releases/v1/index.html",
        "../v2/app.rpkg?dl=1",
    )
    .unwrap();
    assert_eq!(rel_parent.path, "/releases/v2/app.rpkg?dl=1");
    let rel_query =
        resolve_redirect_from(&policy, "pkg.rustic.local", 443, "/search?q=old", "?q=new").unwrap();
    assert_eq!(rel_query.path, "/search?q=new");
    assert_eq!(
        resolve_redirect_from(
            &policy,
            "pkg.rustic.local",
            443,
            "/index.html",
            "javascript:alert(1)"
        ),
        Err(NetError::RedirectBlocked)
    );

    // M25: empty 302 response carrying Content-Encoding: gzip must parse cleanly.
    let raw_empty_gzip_302 =
        b"HTTP/1.1 302 Found\r\nLocation: /v2/page.html\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\n\r\n";
    let empty_redir = parse_http_response(raw_empty_gzip_302).unwrap().unwrap();
    assert_eq!(empty_redir.status, 302);
    assert!(empty_redir.body.is_empty());

    // M25: chunked uppercase/lowercase hex + OWS + extensions + multi-trailer & invalid rejection.
    let raw_multi_chunk = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
        a ; ext=foo\r\n0123456789\r\n\
        0B\r\nhello world\r\n\
        0\r\nX-One: 1\r\nX-Two: 2\r\n\r\n";
    let mc = parse_http_response(raw_multi_chunk).unwrap().unwrap();
    assert_eq!(mc.body, b"0123456789hello world");

    let bad_chunk_ctrl =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;bad\x01ext\r\nhello\r\n0\r\n\r\n";
    assert_eq!(
        parse_http_response(bad_chunk_ctrl),
        Err(NetError::HttpFormat)
    );

    // M25: host+IP pinned egress rules allow same-host relative/absolute redirects
    // while strictly blocking cross-host redirects.
    use rustic_net::resolve_redirect_with_ip;
    let mut pinned = EgressPolicy::new();
    pinned.allow(EgressRule::host_and_ip(
        "m25.rustic.test",
        [10, 0, 2, 2],
        Protocol::Https,
        8443,
    ));
    let pinned_rel = resolve_redirect_with_ip(
        &pinned,
        "m25.rustic.test",
        Some([10, 0, 2, 2]),
        8443,
        "/start",
        "app/v4.html",
    )
    .unwrap();
    assert_eq!(pinned_rel.path, "/app/v4.html");
    assert_eq!(pinned_rel.ip, Some([10, 0, 2, 2]));
    assert_eq!(
        resolve_redirect_with_ip(
            &pinned,
            "m25.rustic.test",
            Some([10, 0, 2, 2]),
            8443,
            "/start",
            "https://evil.example:8443/steal",
        ),
        Err(NetError::RedirectBlocked)
    );

    // M25: Content-Disposition attachment filename parsing & traversal rejection.
    assert_eq!(
        extract_content_disposition_filename("attachment; filename=\"rustic-v0.2.rpkg\""),
        Some(String::from("rustic-v0.2.rpkg"))
    );
    assert_eq!(
        extract_content_disposition_filename("attachment; filename=\"../../etc/passwd\""),
        Some(String::from("passwd"))
    );
    assert_eq!(
        extract_content_disposition_filename("inline; filename=\"page.html\""),
        None
    );
}

#[test]
fn egress_policy_enforces_strict_default_deny() {
    let mut policy = EgressPolicy::new();

    // Empty policy denies everything.
    assert_eq!(
        policy.check(Some("pkg.rustic.local"), None, Protocol::Https, 443),
        Err(NetError::EgressDenied)
    );
    assert_eq!(
        policy.check(None, Some([10, 0, 2, 3]), Protocol::Udp, 53),
        Err(NetError::EgressDenied)
    );

    // Degenerate wildcard-free rule (host=None, ip=None, ipv6=None) never permits anything.
    policy.allow(EgressRule {
        host: None,
        ip: None,
        ipv6: None,
        protocol: Protocol::Https,
        port: 443,
    });
    assert_eq!(
        policy.check(Some("anything.example"), None, Protocol::Https, 443),
        Err(NetError::EgressDenied)
    );

    // Explicit host rule (case-insensitive, exact protocol + port).
    policy.allow(EgressRule::host("pkg.rustic.local", Protocol::Https, 443));
    assert_eq!(
        policy.check(
            Some("PKG.Rustic.LOCAL."),
            Some([10, 0, 2, 2]),
            Protocol::Https,
            443
        ),
        Ok(())
    );
    assert_eq!(
        policy.check(Some("pkg.rustic.local"), None, Protocol::Tcp, 443),
        Err(NetError::EgressDenied)
    );
    assert_eq!(
        policy.check(Some("pkg.rustic.local"), None, Protocol::Https, 8443),
        Err(NetError::EgressDenied)
    );
    assert_eq!(
        policy.check(None, Some([10, 0, 2, 2]), Protocol::Https, 443),
        Err(NetError::EgressDenied)
    );

    // Explicit IP rule for DNS UDP/53.
    policy.allow(EgressRule::ip([10, 0, 2, 3], Protocol::Udp, 53));
    assert_eq!(
        policy.check(None, Some([10, 0, 2, 3]), Protocol::Udp, 53),
        Ok(())
    );
    assert_eq!(
        policy.check(None, Some([8, 8, 8, 8]), Protocol::Udp, 53),
        Err(NetError::EgressDenied)
    );

    // Pinned host + IP rule requires both to match.
    policy.allow(EgressRule::host_and_ip(
        "pinned.local",
        [10, 0, 2, 99],
        Protocol::Tcp,
        8080,
    ));
    assert_eq!(
        policy.check(
            Some("pinned.local"),
            Some([10, 0, 2, 99]),
            Protocol::Tcp,
            8080
        ),
        Ok(())
    );
    assert_eq!(
        policy.check(
            Some("pinned.local"),
            Some([10, 0, 2, 100]),
            Protocol::Tcp,
            8080
        ),
        Err(NetError::EgressDenied)
    );
    assert_eq!(
        policy.check(Some("pinned.local"), None, Protocol::Tcp, 8080),
        Err(NetError::EgressDenied)
    );

    // clear() immediately restores total denial.
    policy.clear();
    assert!(policy.is_empty());
    assert_eq!(
        policy.check(Some("pkg.rustic.local"), None, Protocol::Https, 443),
        Err(NetError::EgressDenied)
    );
}

#[test]
fn ipv6_ndp_icmpv6_echo_udpv6_dns_aaaa_and_ipv6_egress_policy() {
    use rustic_net::{build_aaaa_query, format_ipv6, parse_aaaa_response, parse_ipv6_literal};

    // 1. Two NetStacks exchange NDP NS/NA, ICMPv6 Echo Request/Reply, and UDPv6 frames.
    let mut node_a = NetStack::new(NetConfig {
        mac: [0x52, 0x54, 0x00, 0x00, 0x00, 0x0a],
        ip: [10, 0, 2, 10],
        netmask: [255, 255, 255, 0],
        gateway: [10, 0, 2, 2],
    });
    let mut node_b = NetStack::new(NetConfig {
        mac: [0x52, 0x54, 0x00, 0x00, 0x00, 0x0b],
        ip: [10, 0, 2, 11],
        netmask: [255, 255, 255, 0],
        gateway: [10, 0, 2, 2],
    });
    let ll_a = node_a.ipv6_link_local();
    let ll_b = node_b.ipv6_link_local();
    assert_ne!(ll_a, ll_b);

    // NDP resolution: A solicits B -> B answers with NA -> A populates ndp_cache.
    node_a.send_ndp_solicit(ll_b).unwrap();
    for frame in node_a.poll_tx_frames(1) {
        node_b.on_rx_frame(&frame, 1);
    }
    let na_frames = node_b.poll_tx_frames(2);
    assert_eq!(na_frames.len(), 1);
    for frame in na_frames {
        node_a.on_rx_frame(&frame, 2);
    }
    assert_eq!(
        node_a.ndp_cache.get(&ll_b),
        Some(&[0x52, 0x54, 0x00, 0x00, 0x00, 0x0b])
    );

    // ICMPv6 Echo Request A -> B -> automatic Echo Reply B -> A.
    node_a
        .send_icmpv6_echo(ll_b, 0x4242, 1, b"rustic-v6")
        .unwrap();
    for frame in node_a.poll_tx_frames(3) {
        node_b.on_rx_frame(&frame, 3);
    }
    for frame in node_b.poll_tx_frames(4) {
        node_a.on_rx_frame(&frame, 4);
    }
    let (src_ip, id, seq, payload) = node_a.recv_icmpv6_echo_reply().unwrap();
    assert_eq!(
        (src_ip, id, seq, payload.as_slice()),
        (ll_b, 0x4242, 1, b"rustic-v6".as_slice())
    );

    // UDPv6 A -> B delivery with strict checksum validation.
    node_a
        .send_udp_v6(ll_b, 41234, 5353, b"hello-udp6")
        .unwrap();
    for frame in node_a.poll_tx_frames(5) {
        node_b.on_rx_frame(&frame, 5);
    }
    let (udp_src, src_port, body) = node_b.recv_udp_v6(5353).unwrap();
    assert_eq!(
        (udp_src, src_port, body.as_slice()),
        (ll_a, 41234, b"hello-udp6".as_slice())
    );

    // 2. DNS AAAA query & response parser.
    let q = build_aaaa_query(0xBEEF, "ipv6.rustic.test").unwrap();
    assert_eq!(&q[0..2], &0xBEEFu16.to_be_bytes());
    let target_v6 = parse_ipv6_literal("2001:db8::cafe:1").unwrap();
    let mut resp = Vec::new();
    resp.extend_from_slice(&0xBEEFu16.to_be_bytes());
    resp.extend_from_slice(&0x8180u16.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&q[12..]); // question
    resp.extend_from_slice(&0xC00Cu16.to_be_bytes()); // name ptr
    resp.extend_from_slice(&28u16.to_be_bytes()); // TYPE AAAA
    resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
    resp.extend_from_slice(&300u32.to_be_bytes()); // TTL
    resp.extend_from_slice(&16u16.to_be_bytes()); // RDLENGTH
    resp.extend_from_slice(&target_v6);
    let parsed_v6 = parse_aaaa_response(0xBEEF, &resp).unwrap();
    assert_eq!(parsed_v6, target_v6);
    assert_eq!(format_ipv6(parsed_v6), "2001:db8::cafe:1");

    // 3. EgressPolicy default-deny for IPv6 targets.
    let mut policy = EgressPolicy::new();
    assert_eq!(
        policy.check_v6(None, Some(target_v6), Protocol::Udp, 123),
        Err(NetError::EgressDenied)
    );
    policy.allow(EgressRule::ipv6(target_v6, Protocol::Udp, 123));
    assert_eq!(
        policy.check_v6(None, Some(target_v6), Protocol::Udp, 123),
        Ok(())
    );
    // IPv6 rule MUST NOT allow IPv4 or a different IPv6 address.
    assert_eq!(
        policy.check(None, Some([10, 0, 2, 2]), Protocol::Udp, 123),
        Err(NetError::EgressDenied)
    );
    assert_eq!(
        policy.check_v6(None, Some(ll_b), Protocol::Udp, 123),
        Err(NetError::EgressDenied)
    );
}

#[test]
fn http_response_decodes_chunked_plus_multi_content_encoding_gzip() {
    // Valid RFC 1952 gzip frame wrapping a raw stored DEFLATE block for "<h1>Web v6</h1>".
    let plain = b"<h1>Web v6</h1>";
    let mut gz = Vec::new();
    gz.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03]);
    // Final stored deflate block: BFINAL=1, BTYPE=00 -> 0x01, LEN, NLEN, data.
    let len = plain.len() as u16;
    gz.push(0x01);
    gz.extend_from_slice(&len.to_le_bytes());
    gz.extend_from_slice(&(!len).to_le_bytes());
    gz.extend_from_slice(plain);
    // Compute IEEE CRC32 for the gzip trailer.
    let mut crc = 0xFFFF_FFFFu32;
    for &b in plain {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    crc = !crc;
    gz.extend_from_slice(&crc.to_le_bytes());
    gz.extend_from_slice(&(plain.len() as u32).to_le_bytes());

    // Split gzip payload across two HTTP/1.1 chunks with multi-coding Content-Encoding.
    let split = gz.len() / 2;
    let mut raw = Vec::new();
    raw.extend_from_slice(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\nContent-Encoding: identity, gzip\r\n\r\n",
    );
    raw.extend_from_slice(format!("{:x}\r\n", split).as_bytes());
    raw.extend_from_slice(&gz[..split]);
    raw.extend_from_slice(b"\r\n");
    raw.extend_from_slice(format!("{:x}\r\n", gz.len() - split).as_bytes());
    raw.extend_from_slice(&gz[split..]);
    raw.extend_from_slice(b"\r\n0\r\n\r\n");

    let parsed = rustic_net::parse_http_response(&raw)
        .expect("parse_http_response must succeed")
        .expect("complete chunked response must be returned");
    assert_eq!(parsed.status, 200);
    assert_eq!(parsed.body.as_slice(), plain);
}

#[test]
fn ipv6_slaac_ndp_queue_and_tcpv6_handshake_data_and_close() {
    use rustic_net::{
        ETH_TYPE_IPV6, ICMPV6_ROUTER_ADVERT, IP_PROTO_ICMPV6, IPV6_ALL_NODES_MULTICAST,
        NDP_HOP_LIMIT, NDP_OPT_PREFIX_INFO, NDP_OPT_SRC_LINK_ADDR, NDP_PREFIX_FLAG_AUTONOMOUS,
        NDP_PREFIX_FLAG_ON_LINK, NetConfig, NetStack, TcpState, encode_ethernet, encode_ipv6,
        format_ipv6, ipv6_transport_checksum, multicast_mac_for_ipv6, parse_ipv6_literal,
    };

    let mac_a = [0x52, 0x54, 0x00, 0x00, 0x00, 0x1a];
    let mac_b = [0x52, 0x54, 0x00, 0x00, 0x00, 0x1b];
    let mut client = NetStack::new(NetConfig {
        mac: mac_a,
        ip: [10, 0, 2, 15],
        netmask: [255, 255, 255, 0],
        gateway: [10, 0, 2, 2],
    });
    let mut server = NetStack::new(NetConfig {
        mac: mac_b,
        ip: [10, 0, 2, 16],
        netmask: [255, 255, 255, 0],
        gateway: [10, 0, 2, 2],
    });

    // 1. Client emits Router Solicitation and receives SLAAC Router Advertisement (`fec0::/64`).
    client.send_router_solicit().unwrap();
    let rs_frames = client.poll_tx_frames(1);
    assert_eq!(rs_frames.len(), 1);

    let router_ll = server.ipv6_link_local();
    let mut ra = Vec::new();
    ra.extend_from_slice(&[ICMPV6_ROUTER_ADVERT, 0, 0, 0, 64, 0, 0x07, 0x08]);
    ra.extend_from_slice(&[0u8; 8]);
    ra.push(NDP_OPT_SRC_LINK_ADDR);
    ra.push(1);
    ra.extend_from_slice(&mac_b);
    ra.push(NDP_OPT_PREFIX_INFO);
    ra.push(4);
    ra.push(64);
    ra.push(NDP_PREFIX_FLAG_ON_LINK | NDP_PREFIX_FLAG_AUTONOMOUS);
    ra.extend_from_slice(&86_400u32.to_be_bytes());
    ra.extend_from_slice(&14_400u32.to_be_bytes());
    ra.extend_from_slice(&[0u8; 4]);
    ra.extend_from_slice(&[0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    let csum = ipv6_transport_checksum(router_ll, IPV6_ALL_NODES_MULTICAST, IP_PROTO_ICMPV6, &ra);
    ra[2..4].copy_from_slice(&csum.to_be_bytes());
    let ra_pkt = encode_ipv6(
        router_ll,
        IPV6_ALL_NODES_MULTICAST,
        IP_PROTO_ICMPV6,
        NDP_HOP_LIMIT,
        &ra,
    )
    .unwrap();
    let ra_frame = encode_ethernet(
        multicast_mac_for_ipv6(IPV6_ALL_NODES_MULTICAST),
        mac_b,
        ETH_TYPE_IPV6,
        &ra_pkt,
    );
    client.on_rx_frame(&ra_frame, 2);

    let client_global = client.ipv6_global().expect("SLAAC global IPv6 must be set");
    assert_eq!(format_ipv6(client_global), "fec0::5054:ff:fe00:1a");
    assert_eq!(client.ipv6_gateway(), Some(router_ll));

    // Configure matching global address on server and listen on port 8443.
    let server_global = parse_ipv6_literal("fec0::2").unwrap();
    server.configure_ipv6(Some(server_global), None);
    server.tcp_listen(8443, 50_000);

    // 2. Client initiates TCPv6 connect WITHOUT pre-populated NDP entry -> NDP queues SYN & completes 3-way handshake!
    let cid = client.tcp_connect_v6(server_global, 8443, 45_000, 10_000, 3);
    let mut tick = 4u64;
    for _ in 0..8 {
        for f in client.poll_tx_frames(tick) {
            server.on_rx_frame(&f, tick);
        }
        tick += 1;
        for f in server.poll_tx_frames(tick) {
            client.on_rx_frame(&f, tick);
        }
        tick += 1;
    }
    assert_eq!(client.tcp_state(cid), TcpState::Established);
    let sid = server.tcp_accept(8443).expect("server must accept TCPv6");
    assert_eq!(server.tcp_state(sid), TcpState::Established);

    // 3. Bidirectional TCPv6 data transfer + clean FIN close.
    client
        .tcp_send(cid, b"GET /v6 HTTP/1.1\r\n\r\n", tick)
        .unwrap();
    for _ in 0..4 {
        for f in client.poll_tx_frames(tick) {
            server.on_rx_frame(&f, tick);
        }
        tick += 1;
        for f in server.poll_tx_frames(tick) {
            client.on_rx_frame(&f, tick);
        }
        tick += 1;
    }
    assert_eq!(server.tcp_recv(sid), b"GET /v6 HTTP/1.1\r\n\r\n");

    server
        .tcp_send(sid, b"HTTP/1.1 200 OK\r\n\r\nv6-ok", tick)
        .unwrap();
    server.tcp_close(sid, tick).unwrap();
    for _ in 0..4 {
        for f in server.poll_tx_frames(tick) {
            client.on_rx_frame(&f, tick);
        }
        tick += 1;
        for f in client.poll_tx_frames(tick) {
            server.on_rx_frame(&f, tick);
        }
        tick += 1;
    }
    assert_eq!(client.tcp_recv(cid), b"HTTP/1.1 200 OK\r\n\r\nv6-ok");
    client.tcp_close(cid, tick).unwrap();
    for _ in 0..4 {
        for f in client.poll_tx_frames(tick) {
            server.on_rx_frame(&f, tick);
        }
        tick += 1;
        for f in server.poll_tx_frames(tick) {
            client.on_rx_frame(&f, tick);
        }
        tick += 1;
    }
    assert_eq!(client.tcp_state(cid), TcpState::Closed);
    assert_eq!(server.tcp_state(sid), TcpState::Closed);
}
