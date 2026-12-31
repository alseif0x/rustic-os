// SPDX-License-Identifier: Apache-2.0
//! Unit tests for HTTPS streaming `GET` + 64 KiB RBus poll chunking and smart public SNTP fallback.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;

use rustic_agent::AGENT_POLICY_PATH;
use rustic_net::{HttpMethod, Protocol};
use rustic_rbus::{ActionMask, ParamType, RBusError, Value};

use crate::net_client::{
    HttpsResult, HttpsStreamChunkResult, HttpsStreamStartResult, NetBackend, NetCallError, NetInfo,
    NtpTime,
};

use super::super::mock_fs::MockFs;
use super::super::net_stream_ntp::MAX_RBUS_STREAM_POLL_BYTES;
use super::super::tests_authority::{call, detail, s};
use super::super::tests_core::{ADMIN, AGENT, seeded_engine};
use super::super::*;

#[derive(Default)]
struct StreamMockState {
    starts: Vec<(HttpMethod, String, u16, String, usize)>,
    poll_caps: Vec<usize>,
    remaining_body: Vec<u8>,
    next_id: u64,
}

struct StreamMockNet {
    state: Rc<RefCell<StreamMockState>>,
}

impl StreamMockNet {
    fn new(response_body: Vec<u8>) -> (Self, Rc<RefCell<StreamMockState>>) {
        let state = Rc::new(RefCell::new(StreamMockState {
            starts: Vec::new(),
            poll_caps: Vec::new(),
            remaining_body: response_body,
            next_id: 0,
        }));
        (
            Self {
                state: Rc::clone(&state),
            },
            state,
        )
    }
}

impl NetBackend for StreamMockNet {
    fn set_trust(&mut self, _: &[u8], _: u64) -> Result<(u64, u64), NetCallError> {
        Ok((0, 0))
    }

    fn allow_egress(
        &mut self,
        _: Option<&str>,
        _: Protocol,
        _: u16,
        _: Option<[u8; 4]>,
    ) -> Result<u64, NetCallError> {
        Ok(1)
    }

    fn clear_egress(&mut self) -> Result<(), NetCallError> {
        Ok(())
    }

    fn dns_resolve(&mut self, _: &str, _: [u8; 4], _: u16) -> Result<[u8; 4], NetCallError> {
        Ok([140, 82, 121, 4])
    }

    fn https_request(
        &mut self,
        _: HttpMethod,
        _: &str,
        _: Option<[u8; 4]>,
        _: u16,
        _: &str,
        _: &[u8],
    ) -> Result<HttpsResult, NetCallError> {
        Ok(HttpsResult {
            status: 200,
            body: Vec::new(),
            is_h2: false,
            reused: false,
        })
    }

    fn https_stream_start(
        &mut self,
        method: HttpMethod,
        host: &str,
        _: Option<[u8; 4]>,
        port: u16,
        path: &str,
        _: &str,
        body: &[u8],
    ) -> Result<HttpsStreamStartResult, NetCallError> {
        let mut st = self.state.borrow_mut();
        st.next_id += 1;
        let id = st.next_id;
        st.starts.push((
            method,
            String::from(host),
            port,
            String::from(path),
            body.len(),
        ));
        Ok(HttpsStreamStartResult {
            status: 200,
            stream_id: id,
            is_h2: true,
            headers_ready: true,
        })
    }

    fn https_stream_poll(&mut self, _: u64) -> Result<HttpsStreamChunkResult, NetCallError> {
        panic!("broker exec_net_https_stream_poll must call https_stream_poll_bounded");
    }

    fn https_stream_poll_bounded(
        &mut self,
        _: u64,
        max_bytes: usize,
    ) -> Result<HttpsStreamChunkResult, NetCallError> {
        let mut st = self.state.borrow_mut();
        st.poll_caps.push(max_bytes);
        let take = st.remaining_body.len().min(max_bytes);
        let chunk: Vec<u8> = st.remaining_body.drain(..take).collect();
        let done = st.remaining_body.is_empty();
        Ok(HttpsStreamChunkResult {
            status: 200,
            headers_ready: true,
            is_h2: true,
            data: chunk,
            done,
        })
    }
}

#[test]
fn net_https_stream_supports_get_bounded_64k_chunks_and_rejects_invalid_method() {
    let page = vec![b'W'; 150_000];
    let mut engine = seeded_engine();
    let (net, state) = StreamMockNet::new(page.clone());
    engine.attach_net(Box::new(net));

    // Schema exposes optional `method` on `https_stream_start` and `server_host` on `ntp`.
    let net_desc = engine.schema.describe("net").unwrap();
    let stream_act = net_desc
        .actions
        .iter()
        .find(|a| a.name == "https_stream_start")
        .unwrap();
    assert_eq!(stream_act.required_action, ActionMask::WRITE);
    assert!(
        stream_act
            .params
            .iter()
            .any(|p| p.name == "method" && p.kind == ParamType::Str && !p.required),
        "https_stream_start schema must declare optional string param `method`"
    );
    let ntp_act = net_desc.actions.iter().find(|a| a.name == "ntp").unwrap();
    assert!(
        ntp_act
            .params
            .iter()
            .any(|p| p.name == "server_host" && p.kind == ParamType::Str && !p.required),
        "net.ntp schema must declare optional string param `server_host`"
    );

    // Invalid HTTP method is rejected before touching NetBackend.
    let invalid = engine.handle_call(
        ADMIN,
        &call(
            "net",
            "https_stream_start",
            "service:net",
            &[
                ("host", s("github.com")),
                ("port", Value::U64(443)),
                ("path", s("/")),
                ("method", s("DELETE")),
            ],
        ),
        10,
    );
    assert_eq!(invalid.status, Err(RBusError::Invalid));
    assert_eq!(detail(&invalid), Some("invalid_method"));
    assert!(state.borrow().starts.is_empty());

    // `method="GET"` starts a GET stream with empty body and polls in <= 64 KiB RBus chunks.
    let started = engine.handle_call(
        ADMIN,
        &call(
            "net",
            "https_stream_start",
            "service:net",
            &[
                ("host", s("en.wikipedia.org")),
                ("port", Value::U64(443)),
                ("path", s("/wiki/Rust")),
                ("method", s("GET")),
            ],
        ),
        11,
    );
    assert_eq!(started.status, Ok(()));
    let stream_id = started
        .payload
        .get("stream_id")
        .and_then(Value::as_u64)
        .unwrap();
    {
        let st = state.borrow();
        assert_eq!(st.starts.len(), 1);
        assert_eq!(st.starts[0].0, HttpMethod::Get);
        assert_eq!(st.starts[0].1, "en.wikipedia.org");
        assert_eq!(st.starts[0].4, 0);
    }

    let mut collected = Vec::new();
    let mut chunk_sizes = Vec::new();
    for tick in 12..20 {
        let polled = engine.handle_call(
            ADMIN,
            &call(
                "net",
                "https_stream_poll",
                "service:net",
                &[("stream_id", Value::U64(stream_id))],
            ),
            tick,
        );
        assert_eq!(polled.status, Ok(()));
        let chunk = polled.payload.get("chunk").and_then(Value::as_str).unwrap();
        let bytes = polled.payload.get("bytes").and_then(Value::as_u64).unwrap() as usize;
        assert_eq!(chunk.len(), bytes);
        assert!(bytes <= MAX_RBUS_STREAM_POLL_BYTES);
        chunk_sizes.push(bytes);
        collected.extend_from_slice(chunk.as_bytes());
        if polled.payload.get("done").and_then(Value::as_bool) == Some(true) {
            break;
        }
    }
    assert_eq!(chunk_sizes, vec![65_536, 65_536, 18_928]);
    assert_eq!(collected.len(), page.len());
    assert_eq!(collected, page);
    assert_eq!(state.borrow().poll_caps, vec![65_536, 65_536, 65_536]);

    // Omitted method still defaults to POST.
    let post_start = engine.handle_call(
        ADMIN,
        &call(
            "net",
            "https_stream_start",
            "service:net",
            &[
                ("host", s("api.openai.com")),
                ("port", Value::U64(443)),
                ("path", s("/v1/responses")),
                ("body", s("{\"stream\":true}")),
            ],
        ),
        21,
    );
    assert_eq!(post_start.status, Ok(()));
    assert_eq!(state.borrow().starts[1].0, HttpMethod::Post);
    assert_eq!(state.borrow().starts[1].4, 15);
}

#[test]
fn net_https_stream_get_checks_read_egress_while_post_requires_write_egress() {
    const POLICY: &str = "\
format = rustic-agent-policy-v1

[rule agent-net]
agent = readerbot
kind = external_mcp
scope = service:net
actions = read, write
confirmation = none
max_ttl_ms = 60000
";
    let mut fs = MockFs::new();
    fs.seed_file(AGENT_POLICY_PATH, POLICY.as_bytes());
    let mut engine = BrokerEngine::new(fs);
    engine.note_admin_client(ADMIN.subject.pid);
    let (net, state) = StreamMockNet::new(b"<html>ok</html>".to_vec());
    engine.attach_net(Box::new(net));

    let opened = engine.handle_call(
        ADMIN,
        &call(
            "agent",
            "session_open",
            "service:agent",
            &[
                ("name", s("readerbot")),
                ("kind", s("external_mcp")),
                ("subject_pid", Value::U64(AGENT.subject.pid)),
                ("ttl_ms", Value::U64(30_000)),
            ],
        ),
        10,
    );
    assert_eq!(opened.status, Ok(()));
    let sid = opened
        .payload
        .get("session_id")
        .and_then(Value::as_u64)
        .unwrap();

    // Grant READ-only per-session egress on wikipedia.org:443.
    let allow = engine.handle_call(
        ADMIN,
        &call(
            "net",
            "set_app_policy",
            "service:net",
            &[
                ("target", s(&format!("session:{sid}"))),
                ("policy", s("allow_host")),
                ("host", s("wikipedia.org")),
                ("port", Value::U64(443)),
                ("actions", s("read")),
            ],
        ),
        11,
    );
    assert_eq!(allow.status, Ok(()));

    // POST (default) on READ-only egress host MUST be denied.
    let denied_post = engine.handle_call(
        AGENT,
        &call(
            "net",
            "https_stream_start",
            "service:net",
            &[
                ("host", s("wikipedia.org")),
                ("port", Value::U64(443)),
                ("path", s("/api")),
                ("body", s("{}")),
            ],
        ),
        12,
    );
    assert_eq!(denied_post.status, Err(RBusError::Denied));
    assert_eq!(detail(&denied_post), Some("agent_egress_denied"));

    // GET on the exact same READ-only egress host MUST succeed!
    let ok_get = engine.handle_call(
        AGENT,
        &call(
            "net",
            "https_stream_start",
            "service:net",
            &[
                ("host", s("wikipedia.org")),
                ("port", Value::U64(443)),
                ("path", s("/")),
                ("method", s("get")),
            ],
        ),
        13,
    );
    assert_eq!(ok_get.status, Ok(()));
    assert_eq!(state.borrow().starts.len(), 1);
    assert_eq!(state.borrow().starts[0].0, HttpMethod::Get);
}

#[derive(Default)]
struct NtpMockState {
    info: Option<NetInfo>,
    dns_records: BTreeMap<String, [u8; 4]>,
    failing_ntp_ips: BTreeSet<[u8; 4]>,
    dns_queries: Vec<(String, [u8; 4], u16)>,
    ntp_queries: Vec<([u8; 4], u16)>,
}

struct NtpMockNet {
    state: Rc<RefCell<NtpMockState>>,
}

impl NtpMockNet {
    fn new(info: NetInfo) -> (Self, Rc<RefCell<NtpMockState>>) {
        let state = Rc::new(RefCell::new(NtpMockState {
            info: Some(info),
            ..Default::default()
        }));
        (
            Self {
                state: Rc::clone(&state),
            },
            state,
        )
    }
}

impl NetBackend for NtpMockNet {
    fn info(&mut self) -> Result<NetInfo, NetCallError> {
        Ok(self.state.borrow().info.unwrap())
    }

    fn set_trust(&mut self, _: &[u8], _: u64) -> Result<(u64, u64), NetCallError> {
        Ok((0, 0))
    }

    fn allow_egress(
        &mut self,
        _: Option<&str>,
        _: Protocol,
        _: u16,
        _: Option<[u8; 4]>,
    ) -> Result<u64, NetCallError> {
        Ok(1)
    }

    fn clear_egress(&mut self) -> Result<(), NetCallError> {
        Ok(())
    }

    fn dns_resolve(
        &mut self,
        host: &str,
        dns_ip: [u8; 4],
        dns_port: u16,
    ) -> Result<[u8; 4], NetCallError> {
        let mut st = self.state.borrow_mut();
        st.dns_queries.push((String::from(host), dns_ip, dns_port));
        st.dns_records
            .get(host)
            .copied()
            .ok_or_else(|| NetCallError::new(RBusError::NotFound, "dns_nxdomain"))
    }

    fn https_request(
        &mut self,
        _: HttpMethod,
        _: &str,
        _: Option<[u8; 4]>,
        _: u16,
        _: &str,
        _: &[u8],
    ) -> Result<HttpsResult, NetCallError> {
        Ok(HttpsResult {
            status: 200,
            body: Vec::new(),
            is_h2: false,
            reused: false,
        })
    }

    fn ntp_query(&mut self, server_ip: [u8; 4], server_port: u16) -> Result<NtpTime, NetCallError> {
        let mut st = self.state.borrow_mut();
        st.ntp_queries.push((server_ip, server_port));
        if st.failing_ntp_ips.contains(&server_ip) {
            return Err(NetCallError::new(RBusError::Io, "timeout"));
        }
        Ok(NtpTime {
            unix_secs: 1_780_500_000,
            unix_nanos: 500_000_000,
            stratum: 2,
        })
    }
}

fn lan_info(ip: [u8; 4], gateway: [u8; 4], dns_server: [u8; 4]) -> NetInfo {
    NetInfo {
        mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        ip,
        netmask: [255, 255, 255, 0],
        gateway,
        dns_server,
        rules: 4,
        anchors: 1,
        dhcp_acquired: true,
    }
}

#[test]
fn net_ntp_supports_server_host_public_lan_fallbacks_and_preserves_slirp_and_offline() {
    let lan = lan_info([192, 168, 1, 50], [192, 168, 1, 1], [192, 168, 1, 1]);
    let mut engine = seeded_engine();
    let (net, state) = NtpMockNet::new(lan);
    engine.attach_net(Box::new(net));
    engine.net_profile = String::from("public_web");

    // 1. Explicit `server_ip` takes top priority over `server_host` and `public_web`.
    let ip_resp = engine.handle_call(
        ADMIN,
        &call(
            "net",
            "ntp",
            "service:net",
            &[
                ("server_ip", s("198.51.100.123")),
                ("server_host", s("ntp.custom.test")),
            ],
        ),
        9,
    );
    assert_eq!(ip_resp.status, Ok(()));
    assert_eq!(
        ip_resp.payload.get("server_ip").and_then(Value::as_str),
        Some("198.51.100.123")
    );
    assert!(state.borrow().dns_queries.is_empty());
    assert_eq!(state.borrow().ntp_queries, vec![([198, 51, 100, 123], 123)]);

    // 2. Explicit `server_host` resolves via active DNS and returns `server_ip`.
    state.borrow_mut().ntp_queries.clear();
    state
        .borrow_mut()
        .dns_records
        .insert(String::from("ntp.custom.test"), [203, 0, 113, 123]);
    let host_resp = engine.handle_call(
        ADMIN,
        &call(
            "net",
            "ntp",
            "service:net",
            &[("server_host", s("ntp.custom.test"))],
        ),
        10,
    );
    assert_eq!(host_resp.status, Ok(()));
    assert_eq!(
        host_resp.payload.get("server_ip").and_then(Value::as_str),
        Some("203.0.113.123")
    );
    assert_eq!(
        state.borrow().dns_queries,
        vec![(String::from("ntp.custom.test"), [192, 168, 1, 1], 53)]
    );
    assert_eq!(state.borrow().ntp_queries, vec![([203, 0, 113, 123], 123)]);

    // 3. Configured `ntp_server=` in `/etc/net/config.cfg` takes precedence over `public_web`.
    state.borrow_mut().dns_queries.clear();
    state.borrow_mut().ntp_queries.clear();
    let _ = engine.fs.mkdir("/etc");
    let _ = engine.fs.mkdir("/etc/net");
    engine
        .fs
        .write_file(
            "/etc/net/config.cfg",
            b"profile=public_dhcp\nntp_server=10.10.10.123\n",
            false,
        )
        .unwrap();
    let cfg_resp = engine.handle_call(ADMIN, &call("net", "ntp", "service:net", &[]), 10);
    assert_eq!(cfg_resp.status, Ok(()));
    assert_eq!(
        cfg_resp.payload.get("server_ip").and_then(Value::as_str),
        Some("10.10.10.123")
    );
    assert!(state.borrow().dns_queries.is_empty());
    assert_eq!(state.borrow().ntp_queries, vec![([10, 10, 10, 123], 123)]);
    engine
        .fs
        .write_file("/etc/net/config.cfg", b"profile=public_dhcp\n", false)
        .unwrap();

    // 2. Real non-SLIRP LAN in `public_web` resolves `time.cloudflare.com` first.
    state.borrow_mut().dns_queries.clear();
    state.borrow_mut().ntp_queries.clear();
    state
        .borrow_mut()
        .dns_records
        .insert(String::from("time.cloudflare.com"), [162, 159, 200, 1]);
    let cf_resp = engine.handle_call(ADMIN, &call("net", "ntp", "service:net", &[]), 11);
    assert_eq!(cf_resp.status, Ok(()));
    assert_eq!(
        cf_resp.payload.get("server_ip").and_then(Value::as_str),
        Some("162.159.200.1")
    );
    assert_eq!(
        state.borrow().dns_queries,
        vec![(String::from("time.cloudflare.com"), [192, 168, 1, 1], 53)]
    );
    assert_eq!(state.borrow().ntp_queries, vec![([162, 159, 200, 1], 123)]);

    // 3. When `time.cloudflare.com` DNS fails, falls back to `pool.ntp.org`.
    state.borrow_mut().dns_queries.clear();
    state.borrow_mut().ntp_queries.clear();
    state.borrow_mut().dns_records.remove("time.cloudflare.com");
    state
        .borrow_mut()
        .dns_records
        .insert(String::from("pool.ntp.org"), [129, 6, 15, 28]);
    let pool_resp = engine.handle_call(ADMIN, &call("net", "ntp", "service:net", &[]), 12);
    assert_eq!(pool_resp.status, Ok(()));
    assert_eq!(
        pool_resp.payload.get("server_ip").and_then(Value::as_str),
        Some("129.6.15.28")
    );
    assert_eq!(
        state.borrow().dns_queries,
        vec![
            (String::from("time.cloudflare.com"), [192, 168, 1, 1], 53),
            (String::from("pool.ntp.org"), [192, 168, 1, 1], 53),
        ]
    );
    assert_eq!(state.borrow().ntp_queries, vec![([129, 6, 15, 28], 123)]);

    // 4. When DNS fails AND primary 162.159.200.1 times out, falls back to 162.159.200.123.
    state.borrow_mut().dns_queries.clear();
    state.borrow_mut().ntp_queries.clear();
    state.borrow_mut().dns_records.clear();
    state
        .borrow_mut()
        .failing_ntp_ips
        .insert([162, 159, 200, 1]);
    let sec_resp = engine.handle_call(ADMIN, &call("net", "ntp", "service:net", &[]), 13);
    assert_eq!(sec_resp.status, Ok(()));
    assert_eq!(
        sec_resp.payload.get("server_ip").and_then(Value::as_str),
        Some("162.159.200.123")
    );
    assert_eq!(
        state.borrow().ntp_queries,
        vec![([162, 159, 200, 1], 123), ([162, 159, 200, 123], 123)]
    );

    // 5. When both Cloudflare anycast IPs fail, finally falls back to gateway.
    state.borrow_mut().ntp_queries.clear();
    state
        .borrow_mut()
        .failing_ntp_ips
        .insert([162, 159, 200, 123]);
    let gw_fb = engine.handle_call(ADMIN, &call("net", "ntp", "service:net", &[]), 14);
    assert_eq!(gw_fb.status, Ok(()));
    assert_eq!(
        gw_fb.payload.get("server_ip").and_then(Value::as_str),
        Some("192.168.1.1")
    );
    assert_eq!(
        state.borrow().ntp_queries,
        vec![
            ([162, 159, 200, 1], 123),
            ([162, 159, 200, 123], 123),
            ([192, 168, 1, 1], 123),
        ]
    );

    // 6. SLIRP (10.0.2.15) even in `public_web` preserves direct gateway query (zero DNS).
    state.borrow_mut().failing_ntp_ips.clear();
    state.borrow_mut().dns_queries.clear();
    state.borrow_mut().ntp_queries.clear();
    state.borrow_mut().info = Some(lan_info([10, 0, 2, 15], [10, 0, 2, 2], [10, 0, 2, 3]));
    let slirp_resp = engine.handle_call(ADMIN, &call("net", "ntp", "service:net", &[]), 15);
    assert_eq!(slirp_resp.status, Ok(()));
    assert_eq!(
        slirp_resp.payload.get("server_ip").and_then(Value::as_str),
        Some("10.0.2.2")
    );
    assert!(state.borrow().dns_queries.is_empty());
    assert_eq!(state.borrow().ntp_queries, vec![([10, 0, 2, 2], 123)]);

    // 7. Non-SLIRP LAN in `offline` or `strict` preserves direct gateway query (zero DNS).
    state.borrow_mut().info = Some(lan);
    for profile in ["strict", "offline"] {
        engine.net_profile = String::from(profile);
        state.borrow_mut().dns_queries.clear();
        state.borrow_mut().ntp_queries.clear();
        let resp = engine.handle_call(ADMIN, &call("net", "ntp", "service:net", &[]), 16);
        assert_eq!(resp.status, Ok(()));
        assert_eq!(
            resp.payload.get("server_ip").and_then(Value::as_str),
            Some("192.168.1.1")
        );
        assert!(state.borrow().dns_queries.is_empty());
        assert_eq!(state.borrow().ntp_queries, vec![([192, 168, 1, 1], 123)]);
    }
}
