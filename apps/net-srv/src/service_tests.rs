// SPDX-License-Identifier: Apache-2.0
//! Unit tests for `apps/net-srv/src/service.rs`.

use super::*;
use crate::wire::{STATUS_OK, encode_https_payload, unpack_ipv4, unpack_mac};
use alloc::collections::VecDeque;
use rustic_net::{
    ARP_OP_REQUEST, DHCP_ACK, DHCP_CLIENT_PORT, DHCP_OFFER, DHCP_SERVER_PORT, ETH_TYPE_ARP,
    ETH_TYPE_IPV4, HttpMethod, IP_PROTO_UDP, encode_arp_reply, encode_ethernet, encode_ipv4,
    encode_udp, parse_arp, parse_ethernet, parse_ipv4, parse_udp,
};

const GUEST_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
const GATEWAY_MAC: [u8; 6] = [0x52, 0x55, 0x0a, 0x00, 0x02, 0x02];

struct MockClock {
    ticks: u64,
}

impl ClockSource for MockClock {
    fn now_ticks(&mut self) -> u64 {
        self.ticks += 1;
        self.ticks
    }
}

struct MockRng {
    state: u8,
    shutdown_called: bool,
}

impl MockRng {
    fn new() -> Self {
        Self {
            state: 0x29,
            shutdown_called: false,
        }
    }
}

impl RngTransport for MockRng {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), u64> {
        for b in out.iter_mut() {
            self.state = self.state.wrapping_mul(13).wrapping_add(7);
            *b = self.state;
        }
        Ok(())
    }

    fn shutdown(&mut self) {
        self.shutdown_called = true;
    }
}

struct MockDnsNic {
    rx_queue: VecDeque<Vec<u8>>,
    records: BTreeMap<String, [u8; 4]>,
    shutdown_called: bool,
}

impl MockDnsNic {
    fn new() -> Self {
        let mut records = BTreeMap::new();
        records.insert(String::from("fixture.rustic.test"), [10, 0, 2, 2]);
        Self {
            rx_queue: VecDeque::new(),
            records,
            shutdown_called: false,
        }
    }

    fn build_dns_response(&self, query: &[u8]) -> Vec<u8> {
        let tx_id = u16::from_be_bytes([query[0], query[1]]);
        let qname = decode_qname(query, 12);
        let mut resp = Vec::new();
        resp.extend_from_slice(&tx_id.to_be_bytes());
        if let Some(&ip) = self.records.get(&qname) {
            resp.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1, NOERROR
            resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
            resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&query[12..]);
            resp.extend_from_slice(&[0xc0, 0x0c]); // Pointer to question name
            resp.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
            resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
            resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
            resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
            resp.extend_from_slice(&ip);
        } else {
            resp.extend_from_slice(&0x8183u16.to_be_bytes()); // RCODE=3 (NXDOMAIN)
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&query[12..]);
        }
        resp
    }
}

fn decode_qname(packet: &[u8], mut offset: usize) -> String {
    let mut labels = Vec::new();
    while offset < packet.len() {
        let len = usize::from(packet[offset]);
        offset += 1;
        if len == 0 {
            break;
        }
        if offset + len <= packet.len()
            && let Ok(s) = core::str::from_utf8(&packet[offset..offset + len])
        {
            labels.push(s.to_ascii_lowercase());
        }
        offset += len;
    }
    labels.join(".")
}

impl NicTransport for MockDnsNic {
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
                    let rep = encode_arp_reply(GATEWAY_MAC, GUEST_GATEWAY, GUEST_MAC, GUEST_IP);
                    self.rx_queue.push_back(encode_ethernet(
                        GUEST_MAC,
                        GATEWAY_MAC,
                        ETH_TYPE_ARP,
                        &rep,
                    ));
                }
            }
            ETH_TYPE_IPV4 => {
                if let Ok((ip, ip_body)) = parse_ipv4(payload)
                    && ip.protocol == IP_PROTO_UDP
                    && let Ok((udp, udp_body)) = parse_udp(ip.src_ip, ip.dst_ip, ip_body)
                {
                    let dns_resp = self.build_dns_response(udp_body);
                    let udp_out =
                        encode_udp(ip.dst_ip, ip.src_ip, udp.dst_port, udp.src_port, &dns_resp)
                            .unwrap();
                    let ip_out =
                        encode_ipv4(ip.dst_ip, ip.src_ip, IP_PROTO_UDP, 1, 64, &udp_out).unwrap();
                    self.rx_queue.push_back(encode_ethernet(
                        GUEST_MAC,
                        GATEWAY_MAC,
                        ETH_TYPE_IPV4,
                        &ip_out,
                    ));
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

    fn shutdown(&mut self) {
        self.shutdown_called = true;
    }
}

#[test]
fn enforces_default_deny_egress_and_resolves_dns_over_arp_udp() {
    let mut svc = NetService::new(MockDnsNic::new(), MockRng::new(), MockClock { ticks: 0 });
    let mut vmo = vec![0u8; 65_536];

    // OP_INFO reports MAC, guest IP, 0 rules, 0 anchors.
    let info = svc.dispatch(Request::Info, None);
    assert_eq!(info.status, STATUS_OK);
    assert_eq!(unpack_mac(info.w1), GUEST_MAC);
    assert_eq!(unpack_ipv4(info.w2), Some(GUEST_IP));
    assert_eq!(info.w3, 0);
    assert_eq!(info.w4, 0);

    // Default-deny blocks DNS and HTTPS before any allow rule is installed.
    let host = b"fixture.rustic.test";
    vmo[..host.len()].copy_from_slice(host);
    let denied_dns = svc.dispatch(
        Request::DnsResolve {
            host_offset: 0,
            host_len: host.len() as u64,
            dns_ip: [10, 0, 2, 2],
            dns_port: 5353,
        },
        Some(&mut vmo),
    );
    assert_eq!(denied_dns, Reply::error(STATUS_EGRESS_DENIED));

    let req_bytes = encode_https_payload("fixture.rustic.test", "/hello", b"").unwrap();
    vmo[..req_bytes.len()].copy_from_slice(&req_bytes);
    let denied_https = svc.dispatch(
        Request::HttpsRequest {
            req_offset: 0,
            req_len: req_bytes.len() as u64,
            out_offset: 32_768,
            out_cap: 32_768,
            ip: Some([10, 0, 2, 2]),
            port: 8443,
            method: HttpMethod::Get,
            has_headers: false,
            now_unix_secs: 1_780_272_000,
        },
        Some(&mut vmo),
    );
    assert_eq!(denied_https, Reply::error(STATUS_EGRESS_DENIED));

    // Invalid CA DER rejected by OP_SET_TRUST.
    vmo[..8].copy_from_slice(b"not-der!");
    assert_eq!(
        svc.dispatch(
            Request::SetTrust {
                ca_offset: 0,
                ca_len: 8,
                now_unix_secs: 1_780_272_000,
            },
            Some(&mut vmo),
        ),
        Reply::error(STATUS_INVALID)
    );

    // Allow UDP to 10.0.2.2:5353 (IPv4 literal host -> EgressRule::ip).
    let dns_host = b"10.0.2.2";
    vmo[..dns_host.len()].copy_from_slice(dns_host);
    let allow_reply = svc.dispatch(
        Request::AllowEgress {
            host_offset: 0,
            host_len: dns_host.len() as u64,
            protocol: Protocol::Udp,
            port: 5353,
            ip: None,
        },
        Some(&mut vmo),
    );
    assert_eq!(allow_reply, Reply::egress_allowed(1));

    // Real ARP + UDP DNS A-record resolution succeeds.
    vmo[..host.len()].copy_from_slice(host);
    let dns_ok = svc.dispatch(
        Request::DnsResolve {
            host_offset: 0,
            host_len: host.len() as u64,
            dns_ip: [10, 0, 2, 2],
            dns_port: 5353,
        },
        Some(&mut vmo),
    );
    assert_eq!(dns_ok, Reply::dns_resolved([10, 0, 2, 2]));

    // NXDOMAIN returns STATUS_DNS_NXDOMAIN cleanly.
    let nx = b"nxdomain.rustic.test";
    vmo[..nx.len()].copy_from_slice(nx);
    let dns_nx = svc.dispatch(
        Request::DnsResolve {
            host_offset: 0,
            host_len: nx.len() as u64,
            dns_ip: [10, 0, 2, 2],
            dns_port: 5353,
        },
        Some(&mut vmo),
    );
    assert_eq!(dns_nx, Reply::error(STATUS_DNS_NXDOMAIN));

    // OP_CLEAR_EGRESS restores total denial immediately.
    assert_eq!(
        svc.dispatch(Request::ClearEgress, Some(&mut vmo)),
        Reply::ok()
    );
    vmo[..host.len()].copy_from_slice(host);
    let denied_again = svc.dispatch(
        Request::DnsResolve {
            host_offset: 0,
            host_len: host.len() as u64,
            dns_ip: [10, 0, 2, 2],
            dns_port: 5353,
        },
        Some(&mut vmo),
    );
    assert_eq!(denied_again, Reply::error(STATUS_EGRESS_DENIED));

    svc.shutdown();
    assert!(svc.nic.shutdown_called);
    assert!(svc.rng.shutdown_called);
}

#[test]
fn dhcp_client_acquires_lease_and_falls_back_cleanly_when_absent() {
    struct MockDhcpNic {
        rx_queue: VecDeque<Vec<u8>>,
        respond: bool,
    }

    impl NicTransport for MockDhcpNic {
        fn mac(&self) -> [u8; 6] {
            GUEST_MAC
        }

        fn send_frame(&mut self, frame: &[u8]) -> Result<(), u64> {
            if !self.respond {
                return Ok(());
            }
            let Ok((eth, payload)) = parse_ethernet(frame) else {
                return Ok(());
            };
            if eth.ethertype != ETH_TYPE_IPV4 {
                return Ok(());
            }
            let Ok((ip, ip_payload)) = parse_ipv4(payload) else {
                return Ok(());
            };
            if ip.protocol != IP_PROTO_UDP {
                return Ok(());
            }
            let Ok((udp, body)) = parse_udp(ip.src_ip, ip.dst_ip, ip_payload) else {
                return Ok(());
            };
            if udp.dst_port != DHCP_SERVER_PORT || body.len() < 244 {
                return Ok(());
            }
            let xid = [body[4], body[5], body[6], body[7]];
            // Option 53 is at offset 240: [53, 1, msg_type]
            let req_type = body[242];
            let reply_type = if req_type == 1 {
                DHCP_OFFER
            } else if req_type == 3 {
                DHCP_ACK
            } else {
                return Ok(());
            };

            let mut dhcp = vec![0u8; 240];
            dhcp[0] = 2; // BOOTREPLY
            dhcp[1] = 1;
            dhcp[2] = 6;
            dhcp[4..8].copy_from_slice(&xid);
            dhcp[16..20].copy_from_slice(&[192, 168, 77, 42]);
            dhcp[28..34].copy_from_slice(&GUEST_MAC);
            dhcp[236..240].copy_from_slice(&[99, 130, 83, 99]);
            dhcp.extend_from_slice(&[53, 1, reply_type]);
            dhcp.extend_from_slice(&[1, 4, 255, 255, 255, 0]);
            dhcp.extend_from_slice(&[3, 4, 192, 168, 77, 1]);
            dhcp.extend_from_slice(&[6, 4, 192, 168, 77, 53]);
            dhcp.extend_from_slice(&[54, 4, 192, 168, 77, 1]);
            dhcp.push(255);

            let udp_out = encode_udp(
                [192, 168, 77, 1],
                [255, 255, 255, 255],
                DHCP_SERVER_PORT,
                DHCP_CLIENT_PORT,
                &dhcp,
            )
            .unwrap();
            let ip_out = encode_ipv4(
                [192, 168, 77, 1],
                [255, 255, 255, 255],
                IP_PROTO_UDP,
                1,
                64,
                &udp_out,
            )
            .unwrap();
            let eth_out = encode_ethernet(GUEST_MAC, GATEWAY_MAC, ETH_TYPE_IPV4, &ip_out);
            self.rx_queue.push_back(eth_out);
            Ok(())
        }

        fn recv_frame(&mut self, out: &mut [u8], _timeout_ticks: u64) -> Result<usize, u64> {
            if let Some(frame) = self.rx_queue.pop_front() {
                let n = frame.len().min(out.len());
                out[..n].copy_from_slice(&frame[..n]);
                Ok(n)
            } else {
                Ok(0)
            }
        }

        fn shutdown(&mut self) {}
    }

    // 1. Live DHCP server responds -> NetService reconfigures stack & reports dhcp_acquired=true.
    let mut svc = NetService::new(
        MockDhcpNic {
            rx_queue: VecDeque::new(),
            respond: true,
        },
        MockRng::new(),
        MockClock { ticks: 0 },
    );
    let lease = svc
        .acquire_dhcp_lease()
        .expect("DHCP handshake must succeed");
    assert_eq!(lease.ip, [192, 168, 77, 42]);
    assert_eq!(lease.gateway, [192, 168, 77, 1]);
    assert_eq!(lease.dns_server, Some([192, 168, 77, 53]));
    assert!(svc.dhcp_acquired());
    assert_eq!(svc.net_config().ip, [192, 168, 77, 42]);
    let info = svc.dispatch(Request::Info, None);
    assert_eq!(info.status, STATUS_OK);
    assert_eq!(unpack_ipv4(info.w2), Some([192, 168, 77, 42]));
    assert_eq!(info.w6 & 1, 1);
    assert_eq!(((info.w6 >> 32) as u32).to_le_bytes(), [255, 255, 255, 0]);

    // 2. Absent DHCP server -> restores static 10.0.2.15/24 fallback cleanly.
    let mut no_dhcp = NetService::new(
        MockDhcpNic {
            rx_queue: VecDeque::new(),
            respond: false,
        },
        MockRng::new(),
        MockClock { ticks: 0 },
    );
    assert!(no_dhcp.acquire_dhcp_lease().is_none());
    assert!(!no_dhcp.dhcp_acquired());
    assert_eq!(no_dhcp.net_config().ip, GUEST_IP);
    assert_eq!(no_dhcp.net_config().gateway, GUEST_GATEWAY);
}

#[test]
fn ephemeral_ports_are_collision_free_across_consecutive_connections() {
    use alloc::collections::BTreeSet;
    let mut svc = NetService::new(MockDnsNic::new(), MockRng::new(), MockClock { ticks: 0 });
    let mut seen = BTreeSet::new();
    for i in 0u16..1024 {
        // Even adversarial colliding salts must never repeat a port within the 16k window.
        let port = svc.next_ephemeral_port(i.wrapping_neg());
        assert!(port >= 49_152);
        assert!(
            seen.insert(port),
            "ephemeral port {port} collided at iteration {i}"
        );
    }
}

#[test]
fn dns_ttl_cache_hits_expires_and_lists_egress_rules() {
    let mut svc = NetService::new(MockDnsNic::new(), MockRng::new(), MockClock { ticks: 0 });
    let mut vmo = vec![0u8; 4096];

    // Allow DNS server 10.0.2.2:5353 and HTTPS api.rustic.test:443.
    let dns_ip_str = b"10.0.2.2";
    vmo[..dns_ip_str.len()].copy_from_slice(dns_ip_str);
    assert_eq!(
        svc.dispatch(
            Request::AllowEgress {
                host_offset: 0,
                host_len: dns_ip_str.len() as u64,
                protocol: Protocol::Udp,
                port: 5353,
                ip: None,
            },
            Some(&mut vmo),
        )
        .status,
        STATUS_OK
    );
    let api_host = b"fixture.rustic.test";
    vmo[..api_host.len()].copy_from_slice(api_host);
    assert_eq!(
        svc.dispatch(
            Request::AllowEgress {
                host_offset: 0,
                host_len: api_host.len() as u64,
                protocol: Protocol::Https,
                port: 443,
                ip: None,
            },
            Some(&mut vmo),
        )
        .status,
        STATUS_OK
    );

    // First DNS query sends UDP packet and caches IP with TTL (60s -> 6000 ticks).
    let r1 = svc.dispatch(
        Request::DnsResolve {
            host_offset: 0,
            host_len: api_host.len() as u64,
            dns_ip: [10, 0, 2, 2],
            dns_port: 5353,
        },
        Some(&mut vmo),
    );
    assert_eq!(r1, Reply::dns_resolved([10, 0, 2, 2]));
    assert_eq!(svc.dns_cache_hits, 0);

    // Second DNS query within TTL hits cache without hitting the network!
    let r2 = svc.dispatch(
        Request::DnsResolve {
            host_offset: 0,
            host_len: api_host.len() as u64,
            dns_ip: [10, 0, 2, 2],
            dns_port: 5353,
        },
        Some(&mut vmo),
    );
    assert_eq!(r2, Reply::dns_resolved([10, 0, 2, 2]));
    assert_eq!(svc.dns_cache_hits, 1);

    // ListEgress returns formatted rules + cache entry count & hit count.
    let list = svc.dispatch(
        Request::ListEgress {
            out_offset: 256,
            out_cap: 1024,
        },
        Some(&mut vmo),
    );
    assert_eq!(list.status, STATUS_OK);
    assert_eq!(list.w2, 1); // 1 cached entry
    assert_eq!(list.w3, 1); // 1 cache hit
    let rules_text = core::str::from_utf8(&vmo[256..256 + list.w1 as usize]).unwrap();
    assert!(rules_text.contains("udp:5353 10.0.2.2"));
    assert!(rules_text.contains("https:443 fixture.rustic.test"));

    // Advance clock past TTL (60s = 6000 ticks) -> cache entry expires & prunes!
    svc.clock.ticks += 10_000;
    let list_expired = svc.dispatch(
        Request::ListEgress {
            out_offset: 256,
            out_cap: 1024,
        },
        Some(&mut vmo),
    );
    assert_eq!(list_expired.w2, 0);
}

#[test]
fn set_static_reconfigures_ipv4_netmask_gateway_custom_dns_and_clears_cache() {
    let mut svc = NetService::new(MockDnsNic::new(), MockRng::new(), MockClock { ticks: 0 });
    let rep = svc.dispatch(
        Request::SetStatic {
            ip: [192, 168, 50, 10],
            netmask: [255, 255, 255, 0],
            gateway: [192, 168, 50, 1],
            dns: [1, 1, 1, 1],
        },
        None,
    );
    assert_eq!(rep.status, STATUS_OK);
    assert_eq!(svc.net_config().ip, [192, 168, 50, 10]);
    assert_eq!(svc.net_config().netmask, [255, 255, 255, 0]);
    assert_eq!(svc.net_config().gateway, [192, 168, 50, 1]);
    assert_eq!(svc.dns_server, [1, 1, 1, 1]);
    assert!(!svc.dhcp_acquired());
    assert_eq!(rep.w6 & 1, 0);
    assert_eq!(((rep.w6 >> 32) as u32).to_le_bytes(), [255, 255, 255, 0]);

    // Zero IP or netmask is rejected cleanly without mutating state.
    let bad = svc.dispatch(
        Request::SetStatic {
            ip: [0, 0, 0, 0],
            netmask: [255, 255, 255, 0],
            gateway: [192, 168, 50, 1],
            dns: [1, 1, 1, 1],
        },
        None,
    );
    assert_eq!(bad.status, STATUS_INVALID);
    assert_eq!(svc.net_config().ip, [192, 168, 50, 10]);
}

#[test]
fn m36_dns_aaaa_and_ws_exchange_enforce_default_deny_egress_and_wire_codec() {
    let mut svc = NetService::new(MockDnsNic::new(), MockRng::new(), MockClock { ticks: 0 });
    let mut vmo = [0u8; 1024];
    let host = b"ws.rustic.test";
    vmo[..host.len()].copy_from_slice(host);

    // DNS AAAA denied by default egress policy.
    let aaaa_denied = svc.dispatch(
        Request::DnsAaaa {
            host_offset: 0,
            host_len: host.len() as u64,
            dns_ip: [10, 0, 2, 2],
            dns_port: 5353,
        },
        Some(&mut vmo),
    );
    assert_eq!(aaaa_denied.status, STATUS_EGRESS_DENIED);

    // WSS exchange denied by default egress policy.
    let ws_req = encode_https_payload("ws.rustic.test", "/echo", b"hello-ws").unwrap();
    vmo[..ws_req.len()].copy_from_slice(&ws_req);
    let ws_denied = svc.dispatch(
        Request::WsExchange {
            req_offset: 0,
            req_len: ws_req.len() as u64,
            out_offset: 256,
            out_cap: 512,
            ip: Some([10, 0, 2, 2]),
            port: 8443,
            now_unix_secs: 1_780_000_000,
        },
        Some(&mut vmo),
    );
    assert_eq!(ws_denied.status, STATUS_EGRESS_DENIED);

    // Wire roundtrip for both new opcodes + IPv6 packing.
    let ip6 = [
        0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x50, 0x54, 0x00, 0xff, 0xfe, 0x12, 0x34, 0x56,
    ];
    let rep6 = Reply::dns_aaaa_resolved(ip6);
    assert_eq!(crate::wire::unpack_ipv6(rep6.w1, rep6.w2), ip6);
    let req_ws = Request::WsExchange {
        req_offset: 0,
        req_len: 32,
        out_offset: 256,
        out_cap: 512,
        ip: Some([10, 0, 2, 2]),
        port: 8443,
        now_unix_secs: 1_780_000_000,
    };
    assert_eq!(Request::decode(&req_ws.encode()), Ok(req_ws));
    let req_aaaa = Request::DnsAaaa {
        host_offset: 0,
        host_len: 14,
        dns_ip: [10, 0, 2, 2],
        dns_port: 5353,
    };
    assert_eq!(Request::decode(&req_aaaa.encode()), Ok(req_aaaa));
}

#[test]
fn bare_metal_wifi_domain_leaves_ipv4_zero_on_dhcp_fallback_while_qemu_preserves_slirp() {
    use crate::drivers::CHIP_CODE_WIFI_DOMAIN;

    struct SilentChipNic {
        mac: [u8; 6],
        chip_code: u64,
    }

    impl NicTransport for SilentChipNic {
        fn mac(&self) -> [u8; 6] {
            self.mac
        }
        fn chip_code(&self) -> u64 {
            self.chip_code
        }
        fn send_frame(&mut self, _frame: &[u8]) -> Result<(), u64> {
            Ok(())
        }
        fn recv_frame(&mut self, _out: &mut [u8], _timeout_ticks: u64) -> Result<usize, u64> {
            Ok(0)
        }
        fn shutdown(&mut self) {}
    }

    // 1. Bare-metal Wi-Fi Driver Domain (`02:52:55:53:44:01`, `CHIP_CODE_WIFI_DOMAIN`):
    //    no fake QEMU 10.0.2.15 before Wi-Fi associates and DHCP leases a real IP.
    let wifi_mac = [0x02, 0x52, 0x55, 0x53, 0x44, 0x01];
    assert!(!uses_qemu_slirp_fallback(wifi_mac, CHIP_CODE_WIFI_DOMAIN));
    let mut wifi_svc = NetService::new(
        SilentChipNic {
            mac: wifi_mac,
            chip_code: CHIP_CODE_WIFI_DOMAIN,
        },
        MockRng::new(),
        MockClock { ticks: 0 },
    );
    assert_eq!(wifi_svc.net_config().ip, [0, 0, 0, 0]);
    assert_eq!(wifi_svc.net_config().netmask, [0, 0, 0, 0]);
    assert_eq!(wifi_svc.net_config().gateway, [0, 0, 0, 0]);
    assert_eq!(wifi_svc.dns_server, [0, 0, 0, 0]);
    assert!(!wifi_svc.dhcp_acquired());

    wifi_svc.start_startup_dhcp();
    wifi_svc.clock.ticks = 500;
    wifi_svc.tick_dhcp();
    wifi_svc.clock.ticks = 1_000;
    wifi_svc.tick_dhcp();
    assert!(!wifi_svc.dhcp_acquired());
    assert_eq!(wifi_svc.net_config().ip, [0, 0, 0, 0]);
    assert_eq!(wifi_svc.net_config().netmask, [0, 0, 0, 0]);
    assert_eq!(wifi_svc.net_config().gateway, [0, 0, 0, 0]);
    assert_eq!(wifi_svc.dns_server, [0, 0, 0, 0]);

    assert!(wifi_svc.acquire_dhcp_lease().is_none());
    let info = wifi_svc.dispatch(Request::Info, None);
    assert_eq!(info.status, STATUS_OK);
    assert_eq!(unpack_ipv4(info.w2), Some([0, 0, 0, 0]));
    assert_eq!(unpack_ipv4(info.w5), Some([0, 0, 0, 0]));
    assert_eq!(unpack_ipv4(info.w7), Some([0, 0, 0, 0]));
    assert_eq!(info.w6 & 1, 0);
    assert_eq!(((info.w6 >> 32) as u32).to_le_bytes(), [0, 0, 0, 0]);

    // 2. QEMU VirtIO MAC (`52:54:00:*`) or non-Wi-Fi chip code (`0`, virtual `12`) keeps 10.0.2.15.
    assert!(uses_qemu_slirp_fallback(GUEST_MAC, 0));
    assert!(uses_qemu_slirp_fallback(GUEST_MAC, CHIP_CODE_WIFI_DOMAIN));
    assert!(uses_qemu_slirp_fallback(wifi_mac, 12));
    let mut qemu_svc = NetService::new(
        SilentChipNic {
            mac: GUEST_MAC,
            chip_code: 0,
        },
        MockRng::new(),
        MockClock { ticks: 0 },
    );
    assert!(qemu_svc.acquire_dhcp_lease().is_none());
    assert!(!qemu_svc.dhcp_acquired());
    assert_eq!(qemu_svc.net_config().ip, GUEST_IP);
    assert_eq!(qemu_svc.net_config().netmask, GUEST_NETMASK);
    assert_eq!(qemu_svc.net_config().gateway, GUEST_GATEWAY);
    assert_eq!(qemu_svc.dns_server, GUEST_DNS);
}
