// SPDX-License-Identifier: Apache-2.0
//! Unit tests for `apps/net-srv` 64-byte IPC wire frames and HTTPS payload codecs.

use super::*;

#[test]
fn wire_request_reply_and_https_payload_round_trip() {
    let cases = [
        Request::AttachVmo {
            handle: 0x0200_0001,
            bytes: 65_536,
        },
        Request::SetTrust {
            ca_offset: 0,
            ca_len: 512,
            now_unix_secs: 1_780_272_000,
        },
        Request::AllowEgress {
            host_offset: 0,
            host_len: 19,
            protocol: Protocol::Https,
            port: 8443,
            ip: Some([10, 0, 2, 2]),
        },
        Request::AllowEgress {
            host_offset: 0,
            host_len: 0,
            protocol: Protocol::Udp,
            port: 5353,
            ip: Some([10, 0, 2, 2]),
        },
        Request::ClearEgress,
        Request::DnsResolve {
            host_offset: 64,
            host_len: 19,
            dns_ip: [10, 0, 2, 2],
            dns_port: 5353,
        },
        Request::HttpsRequest {
            req_offset: 0,
            req_len: 128,
            out_offset: 32_768,
            out_cap: 32_768,
            ip: Some([10, 0, 2, 2]),
            port: 8443,
            method: HttpMethod::Post,
            has_headers: false,
            now_unix_secs: 1_780_272_000,
        },
        Request::HttpsRequest {
            req_offset: 0,
            req_len: 64,
            out_offset: 32_768,
            out_cap: 32_768,
            ip: None,
            port: 443,
            method: HttpMethod::Get,
            has_headers: true,
            now_unix_secs: 0,
        },
        Request::Info,
        Request::Exit,
        Request::NtpQuery {
            server_ip: [10, 0, 2, 2],
            server_port: 123,
        },
        Request::SetStatic {
            ip: [192, 168, 1, 50],
            netmask: [255, 255, 255, 0],
            gateway: [192, 168, 1, 1],
            dns: [1, 1, 1, 1],
        },
        Request::DhcpRenew,
        Request::DhcpStart { flags: 0 },
        Request::DhcpPoll,
        Request::Ipv6Info,
        Request::Ping6 {
            dst_ip: [0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        },
        Request::Ping4 {
            dst_ip: [1, 1, 1, 1],
        },
        Request::HttpsV6Request {
            req_offset: 0,
            req_len: 96,
            out_offset: 32_768,
            out_cap: 32_768,
            port: 8443,
            method: HttpMethod::Get,
            now_unix_secs: 1_780_272_000,
        },
    ];

    for req in cases {
        assert_eq!(Request::decode(&req.encode()), Ok(req));
    }

    let replies = [
        Reply::ok(),
        Reply::error(STATUS_EGRESS_DENIED),
        Reply::attached(65_536),
        Reply::trust_set(450, 1_780_272_000),
        Reply::egress_allowed(3),
        Reply::dns_resolved([10, 0, 2, 2]),
        Reply::ntp_ok(1_780_272_000, 500_000_000, 1),
        Reply::https_ok(200, 42),
        Reply::https_stream_started(0, 7, false, false),
        Reply::https_stream_started(200, 7, true, true),
        Reply::https_stream_chunk(0, false, 0, false, false),
        Reply::https_stream_chunk(12, true, 200, true, true),
        Reply::ipv6_info(
            Some([0xfe, 0xc0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 15]),
            Some([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
        ),
        Reply::ping6_ok(4, 12),
        Reply::ping4_ok(3, 32, 64),
        Reply::dhcp_started(7, DHCP_STATE_DISCOVERING),
        Reply::dhcp_poll(
            pack_dhcp_meta(DHCP_STATE_FAILED, 5, 0, 13_200),
            [0, 0, 0, 0],
            [0, 0, 0, 0],
            [0, 0, 0, 0],
            [0, 0, 0, 0],
            7,
            STATUS_TIMEOUT,
        ),
        Reply::info(
            [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
            [10, 0, 2, 15],
            [255, 255, 255, 0],
            2,
            1,
            [10, 0, 2, 2],
            [10, 0, 2, 3],
            true,
        ),
    ];
    for rep in replies {
        assert_eq!(Reply::decode(&rep.encode()), Ok(rep));
    }

    assert_eq!(unpack_ipv4(pack_ipv4([10, 0, 2, 15])), Some([10, 0, 2, 15]));
    assert_eq!(unpack_ipv4(1u64 << 32), None);
    assert_eq!(
        unpack_mac(pack_mac([0x52, 0x54, 0x00, 0x12, 0x34, 0x56])),
        [0x52, 0x54, 0x00, 0x12, 0x34, 0x56]
    );
    assert_eq!(status_detail(STATUS_EGRESS_DENIED), "egress_denied");
    assert_eq!(status_detail(STATUS_DNS_NXDOMAIN), "dns_nxdomain");
    assert_eq!(status_detail(STATUS_CERT_EXPIRED), "cert_expired");
    assert_eq!(status_detail(STATUS_HOSTNAME_MISMATCH), "hostname_mismatch");
    assert_eq!(status_detail(STATUS_UNTRUSTED_CA), "untrusted_ca");
    assert_eq!(status_detail(STATUS_REDIRECT_BLOCKED), "redirect_blocked");

    let encoded = encode_https_payload("model.rustic.test", "/v1/plan", br#"{"ok":true}"#).unwrap();
    let decoded = decode_https_payload(&encoded).unwrap();
    assert_eq!(decoded.host, "model.rustic.test");
    assert_eq!(decoded.path, "/v1/plan");
    assert_eq!(decoded.body, br#"{"ok":true}"#);

    // Reject trailing bytes and malformed frames.
    let mut with_extra = encoded.clone();
    with_extra.push(0);
    assert_eq!(decode_https_payload(&with_extra), Err(STATUS_INVALID));
    assert_eq!(Request::decode(&[0u8; 63]), Err(WireError::Size));
    assert_eq!(Request::decode(&[0u8; 64]), Err(WireError::Invalid));
    let mut padded = Request::Exit.encode();
    padded[8] = 1;
    assert_eq!(Request::decode(&padded), Err(WireError::Invalid));
}
