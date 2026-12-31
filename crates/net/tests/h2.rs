// SPDX-License-Identifier: Apache-2.0
//! RFC 7541 HPACK (Appendix B Huffman + Appendix C test vectors) and RFC 9113
//! HTTP/2 client framing, flow control, multiplexing, gzip, RST_STREAM & GOAWAY tests.

#![forbid(unsafe_code)]

use rustic_net::{
    FLAG_ACK, FLAG_END_HEADERS, FLAG_END_STREAM, FLAG_PADDED, FRAME_CONTINUATION, FRAME_DATA,
    FRAME_GOAWAY, FRAME_HEADERS, FRAME_PING, FRAME_RST_STREAM, FRAME_SETTINGS, FRAME_WINDOW_UPDATE,
    H2_CLIENT_PREFACE, H2Client, HpackDecoder, HpackEncoder, HttpRequest, NetError, deflate_gzip,
    encode_frame,
};

fn decode_hex(s: &str) -> Vec<u8> {
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert!(clean.len().is_multiple_of(2));
    clean
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u8::from_str_radix(core::str::from_utf8(c).unwrap(), 16).unwrap())
        .collect()
}

#[test]
fn hpack_rfc7541_appendix_c3_and_c4_requests_with_huffman_and_dynamic_table() {
    // RFC 7541 Appendix C.4: Request Examples with Huffman Coding.
    let mut dec = HpackDecoder::new();

    // C.4.1 First Request
    let req1 = decode_hex("8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff");
    let h1 = dec.decode(&req1).expect("C.4.1 decode");
    assert_eq!(
        h1,
        vec![
            (":method".into(), "GET".into()),
            (":scheme".into(), "http".into()),
            (":path".into(), "/".into()),
            (":authority".into(), "www.example.com".into()),
        ]
    );

    // C.4.2 Second Request (reuses dynamic entry 62 -> :authority: www.example.com)
    let req2 = decode_hex("8286 84be 5886 a8eb 1064 9cbf");
    let h2 = dec.decode(&req2).expect("C.4.2 decode");
    assert_eq!(
        h2,
        vec![
            (":method".into(), "GET".into()),
            (":scheme".into(), "http".into()),
            (":path".into(), "/".into()),
            (":authority".into(), "www.example.com".into()),
            ("cache-control".into(), "no-cache".into()),
        ]
    );

    // C.4.3 Third Request (literal name + value Huffman)
    let req3 = decode_hex("8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf");
    let h3 = dec.decode(&req3).expect("C.4.3 decode");
    assert_eq!(
        h3,
        vec![
            (":method".into(), "GET".into()),
            (":scheme".into(), "https".into()),
            (":path".into(), "/index.html".into()),
            (":authority".into(), "www.example.com".into()),
            ("custom-key".into(), "custom-value".into()),
        ]
    );
}

#[test]
fn hpack_rfc7541_appendix_c6_responses_with_eviction_and_huffman() {
    // RFC 7541 Appendix C.6: Response Examples with Huffman Coding (max table size 256).
    let mut dec = HpackDecoder::new();
    dec.set_max_allowed_size(256);

    // C.6.1 First Response
    let resp1 = decode_hex(
        "4882 6402 5885 aec3 771a 4b61 96d0 7abe 9410 54d4 44a8 2005 9504 0b81 66e0 82a6 2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8 e9ae 82ae 43d3",
    );
    let h1 = dec.decode(&resp1).expect("C.6.1 decode");
    assert_eq!(
        h1,
        vec![
            (":status".into(), "302".into()),
            ("cache-control".into(), "private".into()),
            ("date".into(), "Mon, 21 Oct 2013 20:13:21 GMT".into()),
            ("location".into(), "https://www.example.com".into()),
        ]
    );

    // C.6.2 Second Response (evicts :status 302)
    let resp2 = decode_hex("4883 640e ffc1 c0bf");
    let h2 = dec.decode(&resp2).expect("C.6.2 decode");
    assert_eq!(
        h2,
        vec![
            (":status".into(), "307".into()),
            ("cache-control".into(), "private".into()),
            ("date".into(), "Mon, 21 Oct 2013 20:13:21 GMT".into()),
            ("location".into(), "https://www.example.com".into()),
        ]
    );

    // C.6.3 Third Response (multiple evictions + set-cookie)
    let resp3 = decode_hex(
        "88c1 6196 d07a be94 1054 d444 a820 0595 040b 8166 e084 a62d 1bff c05a 839b d9ab 77ad 94e7 821d d7f2 e6c7 b335 dfdf cd5b 3960 d5af 2708 7f36 72c1 ab27 0fb5 291f 9587 3160 65c0 03ed 4ee5 b106 3d50 07",
    );
    let h3 = dec.decode(&resp3).expect("C.6.3 decode");
    assert_eq!(
        h3,
        vec![
            (":status".into(), "200".into()),
            ("cache-control".into(), "private".into()),
            ("date".into(), "Mon, 21 Oct 2013 20:13:22 GMT".into()),
            ("location".into(), "https://www.example.com".into()),
            ("content-encoding".into(), "gzip".into()),
            (
                "set-cookie".into(),
                "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1".into(),
            ),
        ]
    );
}

#[test]
fn hpack_encoder_decoder_round_trip_and_invalid_huffman_padding_rejected() {
    let mut enc = HpackEncoder::new();
    let mut dec = HpackDecoder::new();
    let sample = [
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "dns.rustic.test:8443"),
        (":path", "/dns-query"),
        ("content-type", "application/dns-message"),
        ("accept", "application/dns-message"),
        ("authorization", "Bearer secret-never-indexed"),
        ("x-custom-id", "m58-0123456789"),
    ];
    let block1 = enc.encode(&sample);
    let block2 = enc.encode(&sample);
    // Second identical request should compress dramatically via dynamic table!
    assert!(
        block2.len() < block1.len(),
        "block2={} block1={}",
        block2.len(),
        block1.len()
    );
    let d1 = dec.decode(&block1).unwrap();
    let d2 = dec.decode(&block2).unwrap();
    let expected: Vec<(String, String)> = sample
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    assert_eq!(d1, expected);
    assert_eq!(d2, expected);

    // Invalid Huffman padding (0x00 trailing bit instead of all 1s) must be rejected.
    let bad = [0x40, 0x81, 0x00, 0x01, b'x'];
    assert_eq!(dec.decode(&bad), Err(NetError::HttpFormat));
}

#[test]
fn h2_client_multiplexes_interleaved_streams_handles_ping_continuation_padded_gzip_and_goaway() {
    let mut client = H2Client::new();
    let init = client.take_outgoing();
    assert!(init.starts_with(H2_CLIENT_PREFACE));

    // Open 3 concurrent streams on the SAME HTTP/2 connection (IDs 1, 3, 5).
    let s1 = client
        .open_request(&HttpRequest::get("h2.rustic.test", "/one"))
        .unwrap();
    let s3 = client
        .open_request(&HttpRequest::post(
            "h2.rustic.test",
            "/two",
            "application/json",
            b"{\"m\":58}".to_vec(),
        ))
        .unwrap();
    let s5 = client
        .open_request(&HttpRequest::get("h2.rustic.test", "/three"))
        .unwrap();
    assert_eq!((s1, s3, s5), (1, 3, 5));
    assert_eq!(client.requests_sent(), 3);
    let _req_wire = client.take_outgoing();

    // Server sends SETTINGS + PING + interleaved responses (s5 finishes first, s3 gzipped + CONTINUATION, s1 PADDED + >64KiB DATA).
    let mut srv_enc = HpackEncoder::new();
    let mut rx = Vec::new();
    // Server SETTINGS (empty) + PING
    encode_frame(&mut rx, FRAME_SETTINGS, 0, 0, &[]);
    encode_frame(&mut rx, FRAME_PING, 0, 0, b"12345678");

    // Stream 5: immediate 200 OK with HEADERS + DATA (completes first!)
    let h5 = srv_enc.encode(&[(":status", "200"), ("content-type", "text/plain")]);
    encode_frame(&mut rx, FRAME_HEADERS, FLAG_END_HEADERS, s5, &h5);
    encode_frame(
        &mut rx,
        FRAME_DATA,
        FLAG_END_STREAM,
        s5,
        b"stream-five-first",
    );

    // Stream 3: HEADERS split across HEADERS + CONTINUATION, gzipped body!
    let gz_body = deflate_gzip(b"compressed-h2-payload-m58");
    let h3 = srv_enc.encode(&[
        (":status", "200"),
        ("content-encoding", "gzip"),
        ("x-stream", "three"),
    ]);
    let split = h3.len() / 2;
    encode_frame(&mut rx, FRAME_HEADERS, 0, s3, &h3[..split]);
    encode_frame(
        &mut rx,
        FRAME_CONTINUATION,
        FLAG_END_HEADERS,
        s3,
        &h3[split..],
    );
    encode_frame(&mut rx, FRAME_DATA, FLAG_END_STREAM, s3, &gz_body);

    // Stream 1: PADDED HEADERS + 70 KiB chunked DATA triggering WINDOW_UPDATE refill!
    let h1 = srv_enc.encode(&[(":status", "201"), ("x-large", "yes")]);
    let mut padded_h1 = Vec::with_capacity(1 + h1.len() + 3);
    padded_h1.push(3);
    padded_h1.extend_from_slice(&h1);
    padded_h1.extend_from_slice(&[0, 0, 0]);
    encode_frame(
        &mut rx,
        FRAME_HEADERS,
        FLAG_PADDED | FLAG_END_HEADERS,
        s1,
        &padded_h1,
    );
    let big_body = vec![b'A'; 70_000];
    for (idx, chunk) in big_body.chunks(16_384).enumerate() {
        let is_last = (idx + 1) * 16_384 >= big_body.len();
        encode_frame(
            &mut rx,
            FRAME_DATA,
            if is_last { FLAG_END_STREAM } else { 0 },
            s1,
            chunk,
        );
    }

    client.feed_bytes(&rx).expect("feed_bytes");

    // Verify outgoing control frames contain SETTINGS ACK + PING ACK + WINDOW_UPDATE!
    let out = client.take_outgoing();
    let mut saw_settings_ack = false;
    let mut saw_ping_ack = false;
    let mut saw_win_update = false;
    let mut p = 0usize;
    while p + 9 <= out.len() {
        let flen = ((out[p] as usize) << 16) | ((out[p + 1] as usize) << 8) | (out[p + 2] as usize);
        let ftype = out[p + 3];
        let fflags = out[p + 4];
        let fpayload = &out[p + 9..p + 9 + flen];
        if ftype == FRAME_SETTINGS && (fflags & FLAG_ACK) != 0 {
            saw_settings_ack = true;
        }
        if ftype == FRAME_PING && (fflags & FLAG_ACK) != 0 && fpayload == b"12345678" {
            saw_ping_ack = true;
        }
        if ftype == FRAME_WINDOW_UPDATE {
            saw_win_update = true;
        }
        p += 9 + flen;
    }
    assert!(saw_settings_ack, "missing SETTINGS ACK");
    assert!(saw_ping_ack, "missing PING ACK");
    assert!(saw_win_update, "missing WINDOW_UPDATE refill");

    // Verify all 3 interleaved responses decoded accurately!
    let r5 = client.take_completed(s5).unwrap().unwrap();
    assert_eq!(r5.status, 200);
    assert_eq!(r5.body, b"stream-five-first");

    let r3 = client.take_completed(s3).unwrap().unwrap();
    assert_eq!(r3.status, 200);
    assert_eq!(r3.header("x-stream"), Some("three"));
    assert_eq!(r3.body, b"compressed-h2-payload-m58");

    let r1 = client.take_completed(s1).unwrap().unwrap();
    assert_eq!(r1.status, 201);
    assert_eq!(r1.body.len(), 70_000);
    assert!(r1.body.iter().all(|&b| b == b'A'));

    // Verify RST_STREAM fails only that stream while keeping connection usable, then GOAWAY marks unusable.
    let s7 = client
        .open_request(&HttpRequest::get("h2.rustic.test", "/rst"))
        .unwrap();
    let mut rst = Vec::new();
    encode_frame(&mut rst, FRAME_RST_STREAM, 0, s7, &8u32.to_be_bytes());
    client.feed_bytes(&rst).unwrap();
    assert!(client.take_completed(s7).unwrap().is_err());
    assert!(client.is_usable());

    let s9 = client
        .open_request(&HttpRequest::get("h2.rustic.test", "/aborted"))
        .unwrap();
    let mut goaway = Vec::new();
    let mut gp = [0u8; 8];
    gp[0..4].copy_from_slice(&s7.to_be_bytes());
    encode_frame(&mut goaway, FRAME_GOAWAY, 0, 0, &gp);
    client.feed_bytes(&goaway).unwrap();
    assert!(!client.is_usable());
    assert_eq!(client.take_completed(s9), Some(Err(NetError::TcpClosed)));
}

#[test]
fn h2_poll_stream_chunk_buffers_gzip_until_end_stream_and_decompresses() {
    let mut client = H2Client::new();
    let _ = client.take_outgoing();
    let sid = client
        .open_request(&HttpRequest::get("github.com", "/"))
        .unwrap();
    let _ = client.take_outgoing();

    let mut srv_enc = HpackEncoder::new();
    let payload: Vec<u8> =
        b"<!doctype html><html><body>RusticOS H2 gzip streaming test!</body></html>".repeat(400);
    let gz = deflate_gzip(&payload);
    assert!(gz.len() > 64);

    // Deliver response HEADERS + first half of gzip DATA without END_STREAM.
    let mut part1 = Vec::new();
    let hdr = srv_enc.encode(&[
        (":status", "200"),
        ("content-type", "text/html; charset=utf-8"),
        ("content-encoding", "gzip"),
    ]);
    encode_frame(&mut part1, FRAME_HEADERS, FLAG_END_HEADERS, sid, &hdr);
    let mid = gz.len() / 2;
    encode_frame(&mut part1, FRAME_DATA, 0, sid, &gz[..mid]);
    client.feed_bytes(&part1).unwrap();

    // Intermediate stream poll must report status 200 without draining raw compressed bytes.
    let c1 = client.poll_stream_chunk(sid).unwrap();
    assert_eq!(c1.status, Some(200));
    assert!(c1.data.is_empty());
    assert!(!c1.done);

    // Deliver remaining gzip DATA with END_STREAM; finalize_stream must inflate full payload.
    let mut part2 = Vec::new();
    encode_frame(&mut part2, FRAME_DATA, FLAG_END_STREAM, sid, &gz[mid..]);
    client.feed_bytes(&part2).unwrap();

    let c2 = client.poll_stream_chunk(sid).unwrap();
    assert_eq!(c2.status, Some(200));
    assert!(c2.done);
    assert_eq!(c2.data, payload);

    // Uncompressed streams must still drain incremental chunks immediately before END_STREAM.
    let sid_plain = client
        .open_request(&HttpRequest::get("example.com", "/stream"))
        .unwrap();
    let _ = client.take_outgoing();
    let mut plain1 = Vec::new();
    let hdr_plain = srv_enc.encode(&[(":status", "200"), ("content-type", "text/event-stream")]);
    encode_frame(
        &mut plain1,
        FRAME_HEADERS,
        FLAG_END_HEADERS,
        sid_plain,
        &hdr_plain,
    );
    encode_frame(&mut plain1, FRAME_DATA, 0, sid_plain, b"data: chunk1\n\n");
    client.feed_bytes(&plain1).unwrap();

    let p1 = client.poll_stream_chunk(sid_plain).unwrap();
    assert_eq!(p1.status, Some(200));
    assert_eq!(p1.data, b"data: chunk1\n\n");
    assert!(!p1.done);

    let mut plain2 = Vec::new();
    encode_frame(
        &mut plain2,
        FRAME_DATA,
        FLAG_END_STREAM,
        sid_plain,
        b"data: chunk2\n\n",
    );
    client.feed_bytes(&plain2).unwrap();
    let p2 = client.poll_stream_chunk(sid_plain).unwrap();
    assert_eq!(p2.data, b"data: chunk2\n\n");
    assert!(p2.done);
}

#[test]
fn h2_stream_exceeds_body_cap_detects_oversized_content_length_and_ignores_redirects() {
    let mut client = H2Client::new();
    let _ = client.take_outgoing();
    let sid = client
        .open_request(&HttpRequest::get("cdn.rustic.test", "/large.bin"))
        .unwrap();
    let _ = client.take_outgoing();

    let mut srv_enc = HpackEncoder::new();
    let mut rx = Vec::new();
    let hdr = srv_enc.encode(&[
        (":status", "200"),
        ("content-type", "application/octet-stream"),
        ("content-length", "1048576"),
    ]);
    encode_frame(&mut rx, FRAME_HEADERS, FLAG_END_HEADERS, sid, &hdr);
    client.feed_bytes(&rx).unwrap();
    assert!(client.stream_exceeds_body_cap(sid, 262_144));
    assert!(!client.stream_exceeds_body_cap(sid, 2 * 1024 * 1024));

    // 302 redirects must not be rejected early even with a large content-length header.
    let sid_redir = client
        .open_request(&HttpRequest::get("cdn.rustic.test", "/redir"))
        .unwrap();
    let _ = client.take_outgoing();
    let mut rx2 = Vec::new();
    let hdr2 = srv_enc.encode(&[
        (":status", "302"),
        ("location", "https://cdn.rustic.test/other"),
        ("content-length", "1048576"),
    ]);
    encode_frame(&mut rx2, FRAME_HEADERS, FLAG_END_HEADERS, sid_redir, &hdr2);
    client.feed_bytes(&rx2).unwrap();
    assert!(!client.stream_exceeds_body_cap(sid_redir, 262_144));
}
