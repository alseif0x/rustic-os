// SPDX-License-Identifier: Apache-2.0
//! Phase F2b broker unit tests:
//! - Default-deny egress for active `AgentSession` callers (even when global allowlist permits)
//! - Explicit per-session / per-mission host/port egress rules and desktop non-agent compatibility
//! - Host-bound keyring credentials with strict host verification, broker-side header injection,
//!   agent raw secret read blocking, and zero secret leakage into audit/errors
//! - SHA-256 hash-chained `/var/log/rbus-audit.log` persistence across broker restarts,
//!   `audit.verify` single-byte/deletion/reorder tamper detection, log rotation to `.1.log`,
//!   and `snap.rollback` discontinuity detection (`audit.rollback_detected`).

use alloc::boxed::Box;
use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;

use rustic_agent::AGENT_POLICY_PATH;
use rustic_net::{HttpMethod, Protocol};
use rustic_rbus::{ActionMask, RBusError, Value};

use super::mock_fs::MockFs;
use super::tests_authority::{call, detail, grant, s};
use super::tests_core::{ADMIN, AGENT, vfs_read_req, vfs_write_req};
use super::*;
use crate::audit_chain::{
    AUDIT_ANCHOR_PATH, AUDIT_CHAIN_PATH, AUDIT_CHAIN_ROTATED_PATH, ROLLBACK_ACTION,
    ROLLBACK_SERVICE,
};
use crate::net_client::{HttpsResult, HttpsStreamStartResult, NetBackend, NetCallError};

const DESKTOP_APP: CallerContext = CallerContext {
    subject: SubjectId::new(BOOT_GEN, 42),
    is_admin: false,
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct RecordedRequest {
    kind: &'static str,
    host: String,
    port: u16,
    path: String,
    headers: String,
}

#[derive(Default)]
struct CaptureNetState {
    requests: Vec<RecordedRequest>,
    next_stream_id: u64,
}

/// Mock `NetBackend` with a permissive global allowlist (`*`) that records every
/// request and header block received from `rbus-broker`.
struct CaptureNet {
    state: Rc<RefCell<CaptureNetState>>,
}

impl CaptureNet {
    fn new() -> (Self, Rc<RefCell<CaptureNetState>>) {
        let state = Rc::new(RefCell::new(CaptureNetState::default()));
        (
            Self {
                state: Rc::clone(&state),
            },
            state,
        )
    }
}

impl NetBackend for CaptureNet {
    fn set_trust(&mut self, ca_der: &[u8], now_unix_secs: u64) -> Result<(u64, u64), NetCallError> {
        Ok((ca_der.len() as u64, now_unix_secs))
    }

    fn allow_egress(
        &mut self,
        _host: Option<&str>,
        _protocol: Protocol,
        _port: u16,
        _ip: Option<[u8; 4]>,
    ) -> Result<u64, NetCallError> {
        Ok(1)
    }

    fn clear_egress(&mut self) -> Result<(), NetCallError> {
        Ok(())
    }

    fn dns_resolve(
        &mut self,
        host: &str,
        _dns_ip: [u8; 4],
        dns_port: u16,
    ) -> Result<[u8; 4], NetCallError> {
        self.state.borrow_mut().requests.push(RecordedRequest {
            kind: "dns",
            host: String::from(host),
            port: dns_port,
            path: String::new(),
            headers: String::new(),
        });
        Ok([203, 0, 113, 10])
    }

    fn https_request(
        &mut self,
        method: HttpMethod,
        host: &str,
        ip: Option<[u8; 4]>,
        port: u16,
        path: &str,
        body: &[u8],
    ) -> Result<HttpsResult, NetCallError> {
        self.https_request_with_headers(method, host, ip, port, path, "", body)
    }

    fn https_request_with_headers(
        &mut self,
        _method: HttpMethod,
        host: &str,
        _ip: Option<[u8; 4]>,
        port: u16,
        path: &str,
        headers: &str,
        _body: &[u8],
    ) -> Result<HttpsResult, NetCallError> {
        self.state.borrow_mut().requests.push(RecordedRequest {
            kind: "https",
            host: String::from(host),
            port,
            path: String::from(path),
            headers: String::from(headers),
        });
        Ok(HttpsResult {
            status: 200,
            body: b"{\"ok\":true}".to_vec(),
            is_h2: false,
            reused: false,
        })
    }

    fn https_stream_start(
        &mut self,
        _method: HttpMethod,
        host: &str,
        _ip: Option<[u8; 4]>,
        port: u16,
        path: &str,
        headers: &str,
        _body: &[u8],
    ) -> Result<HttpsStreamStartResult, NetCallError> {
        let mut st = self.state.borrow_mut();
        st.next_stream_id += 1;
        let sid = st.next_stream_id;
        st.requests.push(RecordedRequest {
            kind: "https_stream",
            host: String::from(host),
            port,
            path: String::from(path),
            headers: String::from(headers),
        });
        Ok(HttpsStreamStartResult {
            status: 200,
            stream_id: sid,
            is_h2: true,
            headers_ready: true,
        })
    }
}

const NET_AGENT_POLICY: &str = "\
format = rustic-agent-policy-v1

[rule agent-net]
agent = netbot
kind = external_mcp
scope = service:net
actions = read, write
confirmation = none
max_ttl_ms = 60000

[rule agent-keyring]
agent = netbot
kind = external_mcp
scope = service:keyring
actions = read, write, delete
confirmation = none
max_ttl_ms = 60000

[rule agent-work]
agent = netbot
kind = external_mcp
scope = /work
actions = read, write, create, snapshot
confirmation = none
max_ttl_ms = 60000

[rule agent-mission]
agent = netbot
kind = external_mcp
scope = service:mission
actions = read, snapshot
confirmation = none
max_ttl_ms = 60000
";

fn setup_net_agent_engine() -> (BrokerEngine<MockFs>, Rc<RefCell<CaptureNetState>>, u64) {
    let mut fs = MockFs::new();
    fs.seed_file(AGENT_POLICY_PATH, NET_AGENT_POLICY.as_bytes());
    fs.seed_file("/work/hello.txt", b"hello\n");
    let mut engine = BrokerEngine::new(fs);
    engine.note_admin_client(ADMIN.subject.pid);

    let (net, cap) = CaptureNet::new();
    engine.attach_net(Box::new(net));

    // Unlock encrypted /vault for keyring tests.
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call(
                    "session",
                    "unlock",
                    "service:session",
                    &[("passphrase", s("VaultPass2026!"))]
                ),
                10,
            )
            .status,
        Ok(())
    );

    // Open active AgentSession for AGENT (pid 7) with service:net + service:keyring grants.
    let opened = engine.handle_call(
        ADMIN,
        &call(
            "agent",
            "session_open",
            "service:agent",
            &[
                ("name", s("netbot")),
                ("kind", s("external_mcp")),
                ("subject_pid", Value::U64(AGENT.subject.pid)),
                ("ttl_ms", Value::U64(30_000)),
            ],
        ),
        20,
    );
    assert_eq!(opened.status, Ok(()));
    let sid = opened
        .payload
        .get("session_id")
        .and_then(Value::as_u64)
        .unwrap();
    (engine, cap, sid)
}

#[test]
fn agent_session_enforces_default_deny_egress_while_desktop_apps_keep_global_allowlist() {
    let (mut engine, cap, sid) = setup_net_agent_engine();

    // Even if global allowlist permits `*` AND AGENT's PID was previously bound to `browser`,
    // an active AgentSession MUST be default-denied!
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call(
                    "net",
                    "set_app_policy",
                    "service:net",
                    &[
                        ("target", s(&format!("{}", AGENT.subject.pid))),
                        ("policy", s("bind_role")),
                        ("role", s("browser")),
                    ],
                ),
                21,
            )
            .status,
        Ok(())
    );

    let denied_get = engine.handle_call(
        AGENT,
        &call(
            "net",
            "https_get",
            "service:net",
            &[
                ("host", s("api.openai.com")),
                ("port", Value::U64(443)),
                ("path", s("/v1/models")),
            ],
        ),
        22,
    );
    assert_eq!(denied_get.status, Err(RBusError::Denied));
    assert_eq!(detail(&denied_get), Some("agent_egress_denied"));

    let denied_stream = engine.handle_call(
        AGENT,
        &call(
            "net",
            "https_stream_start",
            "service:net",
            &[
                ("host", s("api.openai.com")),
                ("port", Value::U64(443)),
                ("path", s("/v1/chat/completions")),
                ("body", s("{}")),
            ],
        ),
        23,
    );
    assert_eq!(denied_stream.status, Err(RBusError::Denied));
    assert_eq!(detail(&denied_stream), Some("agent_egress_denied"));

    let denied_dns = engine.handle_call(
        AGENT,
        &call(
            "net",
            "dns",
            "service:net",
            &[("host", s("exfil.evil.test"))],
        ),
        24,
    );
    assert_eq!(denied_dns.status, Err(RBusError::Denied));
    assert_eq!(detail(&denied_dns), Some("agent_egress_denied"));
    assert!(cap.borrow().requests.is_empty());

    // Regular desktop app WITHOUT an AgentSession keeps existing global-fallback behavior.
    grant(
        &mut engine,
        DESKTOP_APP,
        "net",
        ActionMask::READ | ActionMask::WRITE,
    );
    let desktop_ok = engine.handle_call(
        DESKTOP_APP,
        &call(
            "net",
            "https_get",
            "service:net",
            &[
                ("host", s("example.test")),
                ("port", Value::U64(443)),
                ("path", s("/")),
            ],
        ),
        26,
    );
    assert_eq!(desktop_ok.status, Ok(()));
    assert_eq!(cap.borrow().requests.len(), 1);

    // Wildcard/allow_web on session target is rejected.
    let bad_wild = engine.handle_call(
        ADMIN,
        &call(
            "net",
            "set_app_policy",
            "service:net",
            &[
                ("target", s(&format!("session:{sid}"))),
                ("policy", s("allow_host")),
                ("host", s("*")),
                ("port", Value::U64(443)),
            ],
        ),
        27,
    );
    assert_eq!(bad_wild.status, Err(RBusError::Invalid));

    // Granting explicit host/port on the agent session allows ONLY that exact host & port!
    let allow_openai = engine.handle_call(
        ADMIN,
        &call(
            "net",
            "set_app_policy",
            "service:net",
            &[
                ("target", s(&format!("session:{sid}"))),
                ("policy", s("allow_host")),
                ("host", s("api.openai.com")),
                ("port", Value::U64(443)),
            ],
        ),
        28,
    );
    assert_eq!(allow_openai.status, Ok(()));

    let allowed_get = engine.handle_call(
        AGENT,
        &call(
            "net",
            "https_get",
            "service:net",
            &[
                ("host", s("API.OPENAI.COM")),
                ("port", Value::U64(443)),
                ("path", s("/v1/models")),
            ],
        ),
        29,
    );
    assert_eq!(allowed_get.status, Ok(()));

    let allowed_dns = engine.handle_call(
        AGENT,
        &call(
            "net",
            "dns",
            "service:net",
            &[("host", s("api.openai.com"))],
        ),
        30,
    );
    assert_eq!(allowed_dns.status, Ok(()));

    // Wrong port or different host stays strictly DENIED.
    let wrong_port = engine.handle_call(
        AGENT,
        &call(
            "net",
            "https_get",
            "service:net",
            &[
                ("host", s("api.openai.com")),
                ("port", Value::U64(8443)),
                ("path", s("/v1/models")),
            ],
        ),
        31,
    );
    assert_eq!(wrong_port.status, Err(RBusError::Denied));
    assert_eq!(detail(&wrong_port), Some("agent_egress_denied"));

    let wrong_host = engine.handle_call(
        AGENT,
        &call(
            "net",
            "https_get",
            "service:net",
            &[
                ("host", s("api.anthropic.com")),
                ("port", Value::U64(443)),
                ("path", s("/v1/messages")),
            ],
        ),
        32,
    );
    assert_eq!(wrong_host.status, Err(RBusError::Denied));
    assert_eq!(detail(&wrong_host), Some("agent_egress_denied"));

    let wrong_dns = engine.handle_call(
        AGENT,
        &call(
            "net",
            "dns",
            "service:net",
            &[("host", s("api.anthropic.com"))],
        ),
        33,
    );
    assert_eq!(wrong_dns.status, Err(RBusError::Denied));
    assert_eq!(detail(&wrong_dns), Some("agent_egress_denied"));

    // Stopping the session clears its explicit egress rules.
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call(
                    "agent",
                    "session_stop",
                    "service:agent",
                    &[("session_id", Value::U64(sid))],
                ),
                34,
            )
            .status,
        Ok(())
    );
    assert!(engine.app_firewall.session_egress_rules(sid).is_empty());
}

#[test]
fn host_bound_credentials_inject_only_to_bound_host_block_raw_reads_and_never_leak() {
    let (mut engine, cap, sid) = setup_net_agent_engine();
    let openai_secret = "sk-openai-ULTRASECRET-987654";
    let anthropic_secret = "sk-ant-ULTRASECRET-123456";

    // Admin stores two host-bound provider credentials + one legacy plain keyring secret.
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call(
                    "keyring",
                    "set",
                    "service:keyring",
                    &[
                        ("app", s("credentials")),
                        ("key", s("openai")),
                        ("value", s(openai_secret)),
                        ("allowed_hosts", s("api.openai.com")),
                        ("header_format", s("Authorization: Bearer <secret>")),
                    ],
                ),
                30,
            )
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call(
                    "keyring",
                    "set",
                    "service:keyring",
                    &[
                        ("app", s("credentials")),
                        ("key", s("anthropic")),
                        ("value", s(anthropic_secret)),
                        ("allowed_hosts", Value::List(vec![s("api.anthropic.com")])),
                        ("header_format", s("x-api-key: <secret>")),
                    ],
                ),
                31,
            )
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call(
                    "keyring",
                    "set",
                    "service:keyring",
                    &[
                        ("app", s("notes")),
                        ("key", s("plain_token")),
                        ("value", s("plain-note-value")),
                    ],
                ),
                32,
            )
            .status,
        Ok(())
    );

    // Agent (even holding service:keyring READ/WRITE/DELETE) MUST NOT read raw host-bound secrets,
    // nor overwrite/rebind or delete them!
    let raw_read_agent = engine.handle_call(
        AGENT,
        &call(
            "keyring",
            "get",
            "service:keyring",
            &[("app", s("credentials")), ("key", s("openai"))],
        ),
        33,
    );
    assert_eq!(raw_read_agent.status, Err(RBusError::Denied));
    assert_eq!(detail(&raw_read_agent), Some("credential_raw_read_denied"));
    assert!(raw_read_agent.payload.get("value").is_none());

    let rebind_attempt = engine.handle_call(
        AGENT,
        &call(
            "keyring",
            "set",
            "service:keyring",
            &[
                ("app", s("credentials")),
                ("key", s("openai")),
                ("value", s("hijacked")),
                ("allowed_hosts", s("evil.attacker.test")),
            ],
        ),
        34,
    );
    assert_eq!(rebind_attempt.status, Err(RBusError::Denied));
    assert_eq!(detail(&rebind_attempt), Some("admin_required"));

    let delete_attempt = engine.handle_call(
        AGENT,
        &call(
            "keyring",
            "delete",
            "service:keyring",
            &[("app", s("credentials")), ("key", s("openai"))],
        ),
        35,
    );
    assert_eq!(delete_attempt.status, Err(RBusError::Denied));
    assert_eq!(detail(&delete_attempt), Some("admin_required"));

    // Non-admin desktop app is also denied raw read of host-bound credentials.
    grant(&mut engine, DESKTOP_APP, "keyring", ActionMask::READ);
    let raw_read_desktop = engine.handle_call(
        DESKTOP_APP,
        &call(
            "keyring",
            "get",
            "service:keyring",
            &[("app", s("credentials")), ("key", s("openai"))],
        ),
        37,
    );
    assert_eq!(raw_read_desktop.status, Err(RBusError::Denied));
    assert_eq!(
        detail(&raw_read_desktop),
        Some("credential_raw_read_denied")
    );

    // Allow BOTH provider hosts on the agent session so we specifically test host-binding
    // mismatch (preventing Provider A's key from ever being sent to Provider B!).
    for host in ["api.openai.com", "api.anthropic.com"] {
        assert_eq!(
            engine
                .handle_call(
                    ADMIN,
                    &call(
                        "net",
                        "set_app_policy",
                        "service:net",
                        &[
                            ("target", s(&format!("session:{sid}"))),
                            ("policy", s("allow_host")),
                            ("host", s(host)),
                            ("port", Value::U64(443)),
                        ],
                    ),
                    38,
                )
                .status,
            Ok(())
        );
    }

    // 1) Matching host: `openai` -> `api.openai.com` injects Bearer header & strips spoofed header.
    let ok_post = engine.handle_call(
        AGENT,
        &call(
            "net",
            "https_post",
            "service:net",
            &[
                ("host", s("api.openai.com")),
                ("port", Value::U64(443)),
                ("path", s("/v1/responses")),
                ("body", s("{\"model\":\"gpt\"}")),
                (
                    "headers",
                    s("Content-Type: application/json\nAuthorization: Bearer spoofed"),
                ),
                ("credential", s("openai")),
            ],
        ),
        40,
    );
    assert_eq!(ok_post.status, Ok(()));
    {
        let reqs = cap.borrow();
        assert_eq!(reqs.requests.len(), 1);
        assert_eq!(reqs.requests[0].host, "api.openai.com");
        assert!(
            reqs.requests[0]
                .headers
                .contains(&format!("Authorization: Bearer {openai_secret}\n"))
        );
        assert!(!reqs.requests[0].headers.contains("spoofed"));
    }

    // 2) Provider mismatch: `openai` credential sent to `api.anthropic.com` MUST BE DENIED!
    let mismatch_post = engine.handle_call(
        AGENT,
        &call(
            "net",
            "https_post",
            "service:net",
            &[
                ("host", s("api.anthropic.com")),
                ("port", Value::U64(443)),
                ("path", s("/v1/messages")),
                ("body", s("{}")),
                ("credential", s("openai")),
            ],
        ),
        41,
    );
    assert_eq!(mismatch_post.status, Err(RBusError::Denied));
    assert_eq!(detail(&mismatch_post), Some("credential_host_mismatch"));

    let mismatch_stream = engine.handle_call(
        AGENT,
        &call(
            "net",
            "https_stream_start",
            "service:net",
            &[
                ("host", s("api.anthropic.com")),
                ("port", Value::U64(443)),
                ("path", s("/v1/messages")),
                ("body", s("{}")),
                ("credential", s("openai")),
            ],
        ),
        42,
    );
    assert_eq!(mismatch_stream.status, Err(RBusError::Denied));
    assert_eq!(detail(&mismatch_stream), Some("credential_host_mismatch"));
    assert_eq!(cap.borrow().requests.len(), 1);

    // 3) Matching streaming call: `anthropic` -> `api.anthropic.com` injects `x-api-key`!
    let ok_stream = engine.handle_call(
        AGENT,
        &call(
            "net",
            "https_stream_start",
            "service:net",
            &[
                ("host", s("api.anthropic.com")),
                ("port", Value::U64(443)),
                ("path", s("/v1/messages")),
                ("body", s("{\"stream\":true}")),
                ("headers", s("anthropic-version: 2023-06-01")),
                ("credential", s("credentials/anthropic")),
            ],
        ),
        43,
    );
    assert_eq!(ok_stream.status, Ok(()));
    {
        let reqs = cap.borrow();
        assert_eq!(reqs.requests.len(), 2);
        assert_eq!(reqs.requests[1].kind, "https_stream");
        assert!(
            reqs.requests[1]
                .headers
                .contains(&format!("x-api-key: {anthropic_secret}\n"))
        );
        assert!(
            reqs.requests[1]
                .headers
                .contains("anthropic-version: 2023-06-01")
        );
    }

    // 4) Plain non-host-bound secret cannot be injected into HTTP requests.
    let plain_refused = engine.handle_call(
        AGENT,
        &call(
            "net",
            "https_get",
            "service:net",
            &[
                ("host", s("api.openai.com")),
                ("port", Value::U64(443)),
                ("path", s("/v1/models")),
                ("credential", s("notes/plain_token")),
            ],
        ),
        44,
    );
    assert_eq!(plain_refused.status, Err(RBusError::Denied));
    assert_eq!(detail(&plain_refused), Some("credential_not_host_bound"));

    // 5) ZERO secret leakage anywhere in audit logs or anchor!
    for path in [AUDIT_LOG_PATH, AUDIT_CHAIN_PATH, AUDIT_ANCHOR_PATH] {
        if let Some(bytes) = engine.fs().files.get(path) {
            let text = core::str::from_utf8(bytes).unwrap();
            assert!(!text.contains(openai_secret), "secret leaked in {path}");
            assert!(!text.contains(anthropic_secret), "secret leaked in {path}");
        }
    }
    for entry in engine.audit_log().entries() {
        assert!(!entry.resource.contains(openai_secret));
        assert!(!entry.detail.contains(openai_secret));
        assert!(!entry.resource.contains(anthropic_secret));
        assert!(!entry.detail.contains(anthropic_secret));
    }
}

#[test]
fn sha256_audit_chain_persists_across_restarts_detects_tampering_and_rotates() {
    let mut fs = MockFs::new();
    fs.seed_file("/work/a.txt", b"v1\n");
    let mut engine = BrokerEngine::new(fs);

    assert_eq!(
        engine
            .handle_call(ADMIN, &vfs_read_req("/work/a.txt"), 10)
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(ADMIN, &vfs_write_req("/work/a.txt", "v2\n", None, None), 11)
            .status,
        Ok(())
    );

    let v1 = engine.handle_call(ADMIN, &call("audit", "verify", "audit", &[]), 12);
    assert_eq!(v1.status, Ok(()));
    assert_eq!(v1.payload.get("ok").and_then(Value::as_bool), Some(true));
    assert_eq!(
        v1.payload.get("entries_checked").and_then(Value::as_u64),
        Some(2)
    );
    let seq_before_reboot = v1.payload.get("tip_seq").and_then(Value::as_u64).unwrap();
    let hash_before_reboot =
        String::from(v1.payload.get("tip_hash").and_then(Value::as_str).unwrap());
    assert_eq!(seq_before_reboot, 2);
    assert_eq!(hash_before_reboot.len(), 64);
    assert_eq!(
        v1.payload.get("rollback_events").and_then(Value::as_u64),
        Some(0)
    );
    assert!(matches!(v1.payload.get("tampered_seq"), Some(Value::Null)));

    // Reboot broker on top of persisted MockFs: seq continues strictly after pre-reboot tip (3 -> 4)!
    let persisted_fs = engine.fs().clone();
    let mut rebooted = BrokerEngine::new(persisted_fs);
    let after_reboot = rebooted.handle_call(ADMIN, &vfs_read_req("/work/a.txt"), 50);
    assert_eq!(after_reboot.status, Ok(()));
    assert_eq!(after_reboot.audit_seq, 4);

    let v2 = rebooted.handle_call(ADMIN, &call("audit", "verify", "audit", &[]), 51);
    assert_eq!(v2.status, Ok(()));
    assert_eq!(v2.payload.get("ok").and_then(Value::as_bool), Some(true));
    assert_eq!(
        v2.payload.get("entries_checked").and_then(Value::as_u64),
        Some(4)
    );
    assert_eq!(v2.payload.get("tip_seq").and_then(Value::as_u64), Some(4));

    // Tamper 1 byte in a middle line -> verify MUST fail with exact tampered_seq!
    {
        let mut tampered_fs = rebooted.fs().clone();
        let raw = tampered_fs.files.get_mut(AUDIT_CHAIN_PATH).unwrap();
        let text = String::from_utf8(raw.clone()).unwrap();
        let mut lines: Vec<String> = text.lines().map(String::from).collect();
        lines[1] = lines[1].replacen("\"ok\"", "\"no\"", 1);
        let rebuilt = format!("{}\n", lines.join("\n"));
        *raw = rebuilt.into_bytes();
        let mut check_eng = BrokerEngine::new(tampered_fs);
        let bad = check_eng.handle_call(ADMIN, &call("audit", "verify", "audit", &[]), 60);
        assert_eq!(bad.payload.get("ok").and_then(Value::as_bool), Some(false));
        assert_eq!(
            bad.payload.get("tampered_seq").and_then(Value::as_u64),
            Some(2)
        );
        assert_eq!(
            bad.payload.get("error").and_then(Value::as_str),
            Some("entry_hash_mismatch")
        );
    }

    // Delete 1 middle line -> verify MUST detect prev_hash / sequence break!
    {
        let mut deleted_fs = rebooted.fs().clone();
        let raw = deleted_fs.files.get_mut(AUDIT_CHAIN_PATH).unwrap();
        let text = String::from_utf8(raw.clone()).unwrap();
        let mut lines: Vec<&str> = text.lines().collect();
        lines.remove(1);
        let rebuilt = format!("{}\n", lines.join("\n"));
        *raw = rebuilt.into_bytes();
        let mut check_eng = BrokerEngine::new(deleted_fs);
        let bad = check_eng.handle_call(ADMIN, &call("audit", "verify", "audit", &[]), 61);
        assert_eq!(bad.payload.get("ok").and_then(Value::as_bool), Some(false));
        assert_eq!(
            bad.payload.get("tampered_seq").and_then(Value::as_u64),
            Some(3)
        );
        assert_eq!(
            bad.payload.get("error").and_then(Value::as_str),
            Some("prev_hash_mismatch")
        );
    }

    // Reorder two lines -> verify MUST fail!
    {
        let mut reordered_fs = rebooted.fs().clone();
        let raw = reordered_fs.files.get_mut(AUDIT_CHAIN_PATH).unwrap();
        let text = String::from_utf8(raw.clone()).unwrap();
        let mut lines: Vec<&str> = text.lines().collect();
        lines.swap(1, 2);
        let rebuilt = format!("{}\n", lines.join("\n"));
        *raw = rebuilt.into_bytes();
        let mut check_eng = BrokerEngine::new(reordered_fs);
        let bad = check_eng.handle_call(ADMIN, &call("audit", "verify", "audit", &[]), 62);
        assert_eq!(bad.payload.get("ok").and_then(Value::as_bool), Some(false));
    }

    // Rotation test: small cap rotates `/var/log/rbus-audit.log` -> `/var/log/rbus-audit.1.log`
    // while keeping full chain continuity across both files!
    let mut rot_fs = MockFs::new();
    rot_fs.seed_file("/work/r.txt", b"rotate\n");
    let mut rot_eng = BrokerEngine::new(rot_fs);
    rot_eng.set_audit_rotate_max_bytes(512);
    for tick in 100u64..108 {
        assert_eq!(
            rot_eng
                .handle_call(ADMIN, &vfs_read_req("/work/r.txt"), tick)
                .status,
            Ok(())
        );
    }
    assert!(rot_eng.fs().files.contains_key(AUDIT_CHAIN_ROTATED_PATH));
    assert!(rot_eng.fs().files.contains_key(AUDIT_CHAIN_PATH));
    let rot_ok = rot_eng.handle_call(ADMIN, &call("audit", "verify", "audit", &[]), 200);
    assert_eq!(
        rot_ok.payload.get("ok").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        rot_ok.payload.get("tip_seq").and_then(Value::as_u64),
        Some(8)
    );
    assert!(
        rot_ok
            .payload
            .get("entries_checked")
            .and_then(Value::as_u64)
            .unwrap()
            >= 2
    );

    // Tampering 1 byte inside rotated `.1.log` is also caught by `audit.verify`!
    {
        let mut rot_tamper_fs = rot_eng.fs().clone();
        let raw = rot_tamper_fs
            .files
            .get_mut(AUDIT_CHAIN_ROTATED_PATH)
            .unwrap();
        let text = String::from_utf8(raw.clone()).unwrap();
        let tampered = text.replacen("\"ok\"", "\"xx\"", 1);
        *raw = tampered.into_bytes();
        let mut check_rot = BrokerEngine::new(rot_tamper_fs);
        let bad = check_rot.handle_call(ADMIN, &call("audit", "verify", "audit", &[]), 201);
        assert_eq!(bad.payload.get("ok").and_then(Value::as_bool), Some(false));
        assert_eq!(
            bad.payload.get("error").and_then(Value::as_str),
            Some("entry_hash_mismatch")
        );
    }

    // Deleting line 1 (genesis) is caught as `genesis_mismatch`.
    {
        let mut del_first_fs = rebooted.fs().clone();
        let raw = del_first_fs.files.get_mut(AUDIT_CHAIN_PATH).unwrap();
        let text = String::from_utf8(raw.clone()).unwrap();
        let mut lines: Vec<&str> = text.lines().collect();
        lines.remove(0);
        *raw = format!("{}\n", lines.join("\n")).into_bytes();
        let mut check_eng = BrokerEngine::new(del_first_fs);
        let bad = check_eng.handle_call(ADMIN, &call("audit", "verify", "audit", &[]), 202);
        assert_eq!(bad.payload.get("ok").and_then(Value::as_bool), Some(false));
        assert_eq!(
            bad.payload.get("tampered_seq").and_then(Value::as_u64),
            Some(1)
        );
        assert_eq!(
            bad.payload.get("error").and_then(Value::as_str),
            Some("genesis_mismatch")
        );
    }

    // Truncating the last line without updating the anchor is caught as `anchor_mismatch`.
    {
        let mut trunc_fs = rebooted.fs().clone();
        let raw = trunc_fs.files.get_mut(AUDIT_CHAIN_PATH).unwrap();
        let text = String::from_utf8(raw.clone()).unwrap();
        let mut lines: Vec<&str> = text.lines().collect();
        lines.pop();
        *raw = format!("{}\n", lines.join("\n")).into_bytes();
        let mut check_eng = BrokerEngine::new(trunc_fs);
        let bad = check_eng.handle_call(ADMIN, &call("audit", "verify", "audit", &[]), 203);
        assert_eq!(bad.payload.get("ok").and_then(Value::as_bool), Some(false));
        assert_eq!(
            bad.payload.get("error").and_then(Value::as_str),
            Some("anchor_mismatch")
        );
    }
}

#[test]
fn snap_rollback_detects_audit_rewind_appends_chained_event_and_surfaces_in_verify() {
    let mut fs = MockFs::new();
    fs.seed_file("/work/doc.txt", b"initial\n");
    let mut engine = BrokerEngine::new(fs);

    // Record initial audit entries, then snapshot `/`.
    assert_eq!(
        engine
            .handle_call(ADMIN, &vfs_read_req("/work/doc.txt"), 10)
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call("snap", "create", "/", &[("name", s("pre-rewind"))]),
                11,
            )
            .status,
        Ok(())
    );

    // Perform more audited actions AFTER the snapshot.
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &vfs_write_req("/work/doc.txt", "mutated-1\n", None, None),
                12,
            )
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &vfs_write_req("/work/doc.txt", "mutated-2\n", None, None),
                13,
            )
            .status,
        Ok(())
    );
    let seq_before_rollback = engine.audit_chain.tip_seq();
    assert_eq!(seq_before_rollback, 4);

    // Roll back to `pre-rewind`: `/var/log/rbus-audit.log` is rewound to seq 1!
    let rb = engine.handle_call(
        ADMIN,
        &call("snap", "rollback", "/", &[("name", s("pre-rewind"))]),
        14,
    );
    assert_eq!(rb.status, Ok(()));
    assert_eq!(
        rb.payload
            .get("audit_rollback_detected")
            .and_then(Value::as_bool),
        Some(true)
    );

    // Sequence numbers remained strictly monotonic (`expected_seq + 1` for rollback_detected,
    // `expected_seq + 2` for snap.rollback itself)!
    assert!(rb.audit_seq > seq_before_rollback);
    let chain_text =
        core::str::from_utf8(engine.fs().files.get(AUDIT_CHAIN_PATH).unwrap()).unwrap();
    assert!(chain_text.contains(ROLLBACK_SERVICE));
    assert!(chain_text.contains(ROLLBACK_ACTION));
    assert!(chain_text.contains("expected_seq=4"));
    assert!(chain_text.contains("disk_seq=1"));

    // Subsequent normal calls continue chaining cleanly after the rollback event.
    assert_eq!(
        engine
            .handle_call(ADMIN, &vfs_read_req("/work/doc.txt"), 15)
            .status,
        Ok(())
    );

    // `audit.verify` validates the entire chain AND surfaces `rollback_events == 1`!
    let verified = engine.handle_call(ADMIN, &call("audit", "verify", "audit", &[]), 16);
    assert_eq!(verified.status, Ok(()));
    assert_eq!(
        verified.payload.get("ok").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        verified
            .payload
            .get("rollback_events")
            .and_then(Value::as_u64),
        Some(1)
    );
    assert!(
        verified
            .payload
            .get("tip_seq")
            .and_then(Value::as_u64)
            .unwrap()
            > seq_before_rollback
    );
    assert!(matches!(
        verified.payload.get("tampered_seq"),
        Some(Value::Null)
    ));
}

#[test]
fn runtime_max_wait_handles_capacity_is_32() {
    assert_eq!(rustic_sdk::abi::runtime::MAX_WAIT_HANDLES, 32);
    assert_eq!(crate::server::MAX_CLIENTS, 64);
}

#[test]
fn audit_anchor_flushes_periodically_on_checkpoints_and_detects_fork() {
    use crate::audit_chain::{
        ANCHOR_FLUSH_INTERVAL, compute_entry_hash, format_chained_line, parse_and_verify_line,
    };

    let mut fs = MockFs::new();
    fs.seed_file("/work/a.txt", b"hello\n");
    fs.seed_file(AGENT_POLICY_PATH, NET_AGENT_POLICY.as_bytes());
    let mut engine = BrokerEngine::new(fs);

    // First 5 normal reads append to `/var/log/rbus-audit.log` WITHOUT rewriting the anchor on every entry.
    for tick in 1u64..=5 {
        assert_eq!(
            engine
                .handle_call(ADMIN, &vfs_read_req("/work/a.txt"), tick)
                .status,
            Ok(())
        );
    }
    assert!(engine.fs().files.contains_key(AUDIT_CHAIN_PATH));
    assert!(
        !engine.fs().files.contains_key(AUDIT_ANCHOR_PATH),
        "anchor must not be written on every single non-checkpoint entry"
    );

    // Rebooting when no anchor exists yet still resumes strictly after seq 5 from the chain log
    // and initializes the anchor on startup.
    {
        let mut rebooted = BrokerEngine::new(engine.fs().clone());
        let anchor_on_boot = core::str::from_utf8(
            rebooted
                .fs()
                .files
                .get(AUDIT_ANCHOR_PATH)
                .expect("boot anchor"),
        )
        .unwrap();
        assert!(anchor_on_boot.starts_with("seq=5 "));
        let next = rebooted.handle_call(ADMIN, &vfs_read_req("/work/a.txt"), 99);
        assert_eq!(next.audit_seq, 6);
    }

    // Entries 6..31 still do not flush the anchor; entry 32 (`seq % 32 == 0`) flushes it!
    for tick in 6u64..ANCHOR_FLUSH_INTERVAL {
        assert_eq!(
            engine
                .handle_call(ADMIN, &vfs_read_req("/work/a.txt"), tick)
                .status,
            Ok(())
        );
    }
    assert!(!engine.fs().files.contains_key(AUDIT_ANCHOR_PATH));

    assert_eq!(
        engine
            .handle_call(ADMIN, &vfs_read_req("/work/a.txt"), ANCHOR_FLUSH_INTERVAL)
            .status,
        Ok(())
    );
    let anchor_32 = String::from(
        core::str::from_utf8(
            engine
                .fs()
                .files
                .get(AUDIT_ANCHOR_PATH)
                .expect("periodic anchor at 32"),
        )
        .unwrap(),
    );
    assert!(anchor_32.starts_with(&format!("seq={ANCHOR_FLUSH_INTERVAL} ")));

    // Entries 33..34 advance the chain log while anchor remains at 32.
    for tick in (ANCHOR_FLUSH_INTERVAL + 1)..=(ANCHOR_FLUSH_INTERVAL + 2) {
        assert_eq!(
            engine
                .handle_call(ADMIN, &vfs_read_req("/work/a.txt"), tick)
                .status,
            Ok(())
        );
    }
    assert_eq!(
        core::str::from_utf8(engine.fs().files.get(AUDIT_ANCHOR_PATH).unwrap()).unwrap(),
        anchor_32
    );

    // Forking the chain offline at seq 32 (rewriting seq 32..34 with valid self-consistent hashes)
    // MUST still be caught as `anchor_mismatch` against the periodic anchor at seq 32!
    {
        let mut forked_fs = engine.fs().clone();
        let raw = forked_fs.files.get_mut(AUDIT_CHAIN_PATH).unwrap();
        let text = String::from_utf8(raw.clone()).unwrap();
        let mut lines: Vec<String> = text.lines().map(String::from).collect();
        let mut prev_hash = parse_and_verify_line(&lines[(ANCHOR_FLUSH_INTERVAL - 2) as usize])
            .unwrap()
            .entry_hash;
        for line in lines.iter_mut().skip(ANCHOR_FLUSH_INTERVAL as usize - 1) {
            let mut rec = parse_and_verify_line(line).unwrap();
            if rec.entry.seq == ANCHOR_FLUSH_INTERVAL {
                rec.entry.detail = String::from("forged");
            }
            let new_hash = compute_entry_hash(&prev_hash, &rec.entry);
            *line = format_chained_line(&rec.entry, &prev_hash, &new_hash);
            prev_hash = new_hash;
        }
        *raw = format!("{}\n", lines.join("\n")).into_bytes();
        let mut check_eng = BrokerEngine::new(forked_fs);
        let bad = check_eng.handle_call(ADMIN, &call("audit", "verify", "audit", &[]), 200);
        assert_eq!(bad.payload.get("ok").and_then(Value::as_bool), Some(false));
        assert_eq!(
            bad.payload.get("error").and_then(Value::as_str),
            Some("anchor_mismatch")
        );
        assert_eq!(
            bad.payload.get("tampered_seq").and_then(Value::as_u64),
            Some(ANCHOR_FLUSH_INTERVAL)
        );
    }

    // `audit.verify` succeeds when log (seq 34) is legitimately ahead of periodic anchor (seq 32),
    // and flushes the anchor to the `audit.verify` entry (seq 35).
    let verified = engine.handle_call(ADMIN, &call("audit", "verify", "audit", &[]), 100);
    assert_eq!(verified.status, Ok(()));
    assert_eq!(
        verified.payload.get("ok").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        verified.payload.get("tip_seq").and_then(Value::as_u64),
        Some(ANCHOR_FLUSH_INTERVAL + 2)
    );
    let anchor_after_verify =
        core::str::from_utf8(engine.fs().files.get(AUDIT_ANCHOR_PATH).unwrap()).unwrap();
    assert!(anchor_after_verify.starts_with(&format!("seq={} ", ANCHOR_FLUSH_INTERVAL + 3)));

    // `snap.create` flushes the anchor BEFORE taking the snapshot AND AFTER logging `snap.create`.
    assert_eq!(
        engine
            .handle_call(ADMIN, &vfs_read_req("/work/a.txt"), 101)
            .status,
        Ok(())
    );
    let pre_snap_seq = engine.audit_chain.tip_seq();
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call("snap", "create", "/", &[("name", s("ckpt"))]),
                102,
            )
            .status,
        Ok(())
    );
    let snap_anchor = core::str::from_utf8(
        engine
            .fs()
            .snapshots
            .get("ckpt")
            .unwrap()
            .files
            .get(AUDIT_ANCHOR_PATH)
            .expect("snapshot must contain pre-snapshot anchor"),
    )
    .unwrap();
    assert!(snap_anchor.starts_with(&format!("seq={pre_snap_seq} ")));
    let post_snap_seq = engine.audit_chain.tip_seq();
    let post_snap_anchor =
        core::str::from_utf8(engine.fs().files.get(AUDIT_ANCHOR_PATH).unwrap()).unwrap();
    assert!(post_snap_anchor.starts_with(&format!("seq={post_snap_seq} ")));

    // `agent.session_stop` also flushes the anchor checkpoint.
    let opened = engine.handle_call(
        ADMIN,
        &call(
            "agent",
            "session_open",
            "service:agent",
            &[
                ("name", s("netbot")),
                ("kind", s("external_mcp")),
                ("subject_pid", Value::U64(AGENT.subject.pid)),
                ("ttl_ms", Value::U64(30_000)),
            ],
        ),
        103,
    );
    assert_eq!(opened.status, Ok(()));
    let sid = opened
        .payload
        .get("session_id")
        .and_then(Value::as_u64)
        .unwrap();
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call(
                    "agent",
                    "session_stop",
                    "service:agent",
                    &[("session_id", Value::U64(sid))],
                ),
                104,
            )
            .status,
        Ok(())
    );
    let post_stop_seq = engine.audit_chain.tip_seq();
    let post_stop_anchor =
        core::str::from_utf8(engine.fs().files.get(AUDIT_ANCHOR_PATH).unwrap()).unwrap();
    assert!(post_stop_anchor.starts_with(&format!("seq={post_stop_seq} ")));
}

#[test]
fn high_frequency_ui_calls_skip_audit_while_denied_ui_remains_chained() {
    let mut engine = BrokerEngine::new(MockFs::new());
    engine.attach_ui(Box::new(super::tests_ui::MockUi::new()));
    engine.record_client_registration(ADMIN, ADMIN.subject.pid, true, true, 1);
    engine.record_client_registration(ADMIN, AGENT.subject.pid, false, true, 1);
    grant(
        &mut engine,
        AGENT,
        "ui",
        ActionMask::READ | ActionMask::WRITE,
    );

    let open = engine.handle_call(
        ADMIN,
        &call(
            "ui",
            "open",
            "service:ui",
            &[
                ("title", s("AdminWin")),
                ("x", Value::U64(0)),
                ("y", Value::U64(0)),
                ("w", Value::U64(320)),
                ("h", Value::U64(200)),
            ],
        ),
        10,
    );
    assert_eq!(open.status, Ok(()));
    let win_id = open
        .payload
        .get("window_id")
        .and_then(Value::as_u64)
        .unwrap();

    let legacy_before = engine.fs().files.get(AUDIT_LOG_PATH).map_or(0, Vec::len);
    let chain_before = engine.fs().files.get(AUDIT_CHAIN_PATH).map_or(0, Vec::len);
    let tip_before = engine.audit_chain.tip_seq();

    // High-frequency non-security UI render/poll/telemetry calls succeed with zero audit disk writes.
    for req in [
        call("ui", "info", "service:ui", &[]),
        call("ui", "windows", "service:ui", &[]),
        call(
            "ui",
            "tree",
            "service:ui",
            &[("window_id", Value::U64(win_id))],
        ),
        call("ui", "cursor", "service:ui", &[]),
        call("ui", "shell_config", "service:ui", &[]),
        call("ui", "a11y_status", "service:ui", &[]),
        call(
            "ui",
            "set_telemetry",
            "service:ui",
            &[("cpu", Value::U64(25)), ("ram", Value::U64(40))],
        ),
        call(
            "ui",
            "set_scene",
            "service:ui",
            &[
                ("window_id", Value::U64(win_id)),
                ("commands", Value::List(Vec::new())),
                ("nodes", Value::List(Vec::new())),
            ],
        ),
        call(
            "ui",
            "poll_event",
            "service:ui",
            &[("window_id", Value::U64(win_id))],
        ),
    ] {
        let resp = engine.handle_call(ADMIN, &req, 11);
        assert_eq!(resp.status, Ok(()), "ui.{} failed", req.action);
        assert_eq!(
            resp.audit_seq, 0,
            "ui.{} should skip idle audit",
            req.action
        );
    }

    assert_eq!(
        engine.fs().files.get(AUDIT_LOG_PATH).map_or(0, Vec::len),
        legacy_before
    );
    assert_eq!(
        engine.fs().files.get(AUDIT_CHAIN_PATH).map_or(0, Vec::len),
        chain_before
    );
    assert_eq!(engine.audit_chain.tip_seq(), tip_before);

    // Denied UI calls (e.g. non-admin querying an admin window tree or pushing telemetry)
    // MUST still be persisted to BOTH `/var/audit.log` and the SHA-256 chain!
    let denied_tree = engine.handle_call(
        AGENT,
        &call(
            "ui",
            "tree",
            "service:ui",
            &[("window_id", Value::U64(win_id))],
        ),
        12,
    );
    assert_eq!(denied_tree.status, Err(RBusError::Denied));
    assert!(denied_tree.audit_seq > tip_before);

    let denied_telem = engine.handle_call(
        AGENT,
        &call(
            "ui",
            "set_telemetry",
            "service:ui",
            &[("cpu", Value::U64(99))],
        ),
        13,
    );
    assert_eq!(denied_telem.status, Err(RBusError::Denied));
    assert!(denied_telem.audit_seq > denied_tree.audit_seq);

    assert!(engine.fs().files.get(AUDIT_LOG_PATH).unwrap().len() > legacy_before);
    assert!(engine.fs().files.get(AUDIT_CHAIN_PATH).unwrap().len() > chain_before);

    let verified = engine.handle_call(ADMIN, &call("audit", "verify", "audit", &[]), 14);
    assert_eq!(verified.status, Ok(()));
    assert_eq!(
        verified.payload.get("ok").and_then(Value::as_bool),
        Some(true)
    );
}
