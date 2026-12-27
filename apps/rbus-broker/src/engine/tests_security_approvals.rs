// SPDX-License-Identifier: Apache-2.0
//! Host regression tests verifying approval, permission-grant, and confinement fixes:
//! - P1 #6: `approval.show` returns full exact payload (`full_content`, `content_preview`,
//!   `content_bytes`, `truncated`) with `offset`/`max_bytes` pagination while `approval.list`
//!   stays concise.
//! - P1 #7: Approving `approval.request` (`permission_request`) issues concrete finite-TTL
//!   workspace/service grants or exact `(host, port)` egress firewall rules bounded by session TTL.
//! - P2a: `vfs.tar_list` / `vfs.tar_extract` / `vfs.tar_create` refuse arbitrary, foreign, or
//!   out-of-scope `mission_id` values.
//! - P2b: `for_mission` approvals pin the exact resource (keyring key, file path, host:port[:ip])
//!   so cross-resource calls are rejected.
//! - P2c: Network approval previews explicitly include caller-forced `ip=<value>`.

use alloc::boxed::Box;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;

use rustic_agent::MAX_APPROVAL_LIST_PREVIEW_LEN;
use rustic_net::{HttpMethod, Protocol, TarEntry, encode_tar_gz};
use rustic_rbus::{ActionMask, AutonomyMode, ConfirmationPolicy, RBusError, ResourceScope, Value};

use super::mock_fs::MockFs;
use super::tests_authority::{approval_id, call, grant, grant_with, s};
use super::tests_core::{ADMIN, AGENT, seeded_engine, vfs_read_req, vfs_write_req};
use super::tests_security_review::{AutoApproveUi, OTHER_AGENT, pair_agent};
use super::*;
use crate::net_client::{HttpsResult, NetBackend, NetCallError};

type NetHits = Rc<RefCell<Vec<(String, u16)>>>;

struct MockNet {
    hits: NetHits,
}

impl MockNet {
    fn new() -> (Self, NetHits) {
        let hits = Rc::new(RefCell::new(Vec::new()));
        (
            Self {
                hits: Rc::clone(&hits),
            },
            hits,
        )
    }
}

impl NetBackend for MockNet {
    fn set_trust(&mut self, ca_der: &[u8], epoch: u64) -> Result<(u64, u64), NetCallError> {
        Ok((ca_der.len() as u64, epoch))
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
    fn dns_resolve(&mut self, host: &str, _: [u8; 4], port: u16) -> Result<[u8; 4], NetCallError> {
        self.hits.borrow_mut().push((String::from(host), port));
        Ok([203, 0, 113, 10])
    }
    fn https_request(
        &mut self,
        _: HttpMethod,
        host: &str,
        _: Option<[u8; 4]>,
        port: u16,
        _: &str,
        _: &[u8],
    ) -> Result<HttpsResult, NetCallError> {
        self.hits.borrow_mut().push((String::from(host), port));
        Ok(HttpsResult {
            status: 200,
            body: b"ok".to_vec(),
            is_h2: false,
            reused: false,
        })
    }
    fn https_request_with_headers(
        &mut self,
        _: HttpMethod,
        host: &str,
        _: Option<[u8; 4]>,
        port: u16,
        _: &str,
        _: &str,
        _: &[u8],
    ) -> Result<HttpsResult, NetCallError> {
        self.hits.borrow_mut().push((String::from(host), port));
        Ok(HttpsResult {
            status: 200,
            body: b"ok".to_vec(),
            is_h2: false,
            reused: false,
        })
    }
}

#[test]
fn p1_6_approval_show_exposes_full_untruncated_content_with_pagination_while_list_stays_concise() {
    let mut engine = seeded_engine();
    grant_with(
        &mut engine,
        AGENT,
        "/work/alpha",
        ActionMask::READ | ActionMask::WRITE,
        ConfirmationPolicy::Required,
        None,
    );

    // Craft payload where malicious marker appears WELL PAST the old 120-char truncation cliff!
    let mut payload = String::new();
    for _ in 0..20 {
        payload.push_str("// benign comment line padding\n");
    }
    payload.push_str("HIDDEN_PAYLOAD_AFTER_600_CHARS=exfiltrate()\n");
    for _ in 0..200 {
        payload.push_str("tail-line-0123456789abcdef0123456789abcdef\n");
    }
    assert!(payload.len() > 9_000, "test payload should exceed 8 KiB");

    let pend = engine.handle_call(
        AGENT,
        &vfs_write_req("/work/alpha/doc.txt", &payload, None, None),
        10,
    );
    assert_eq!(pend.status, Err(RBusError::ConfirmationRequired));
    let aid = approval_id(&pend);

    // 1. approval.list stays concise!
    let listed = engine.handle_call(
        ADMIN,
        &call("approval", "list", "service:approval", &[]),
        11,
    );
    let Value::List(ref entries) = *listed.payload.get("entries").unwrap() else {
        panic!("expected entries");
    };
    let list_preview = entries[0].get("preview").and_then(Value::as_str).unwrap();
    assert!(list_preview.len() <= MAX_APPROVAL_LIST_PREVIEW_LEN);

    // 2. approval.show exposes payload well past 120 chars AND supports offset/max_bytes pagination!
    let page1 = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "show",
            "service:approval",
            &[
                ("id", Value::U64(aid)),
                ("offset", Value::U64(0)),
                ("max_bytes", Value::U64(4_096)),
            ],
        ),
        12,
    );
    assert_eq!(page1.status, Ok(()));
    let full1 = page1
        .payload
        .get("full_content")
        .and_then(Value::as_str)
        .unwrap();
    assert!(full1.contains("HIDDEN_PAYLOAD_AFTER_600_CHARS=exfiltrate()"));
    assert_eq!(
        page1.payload.get("content_bytes").and_then(Value::as_u64),
        Some(payload.len() as u64)
    );
    assert_eq!(
        page1.payload.get("truncated").and_then(Value::as_bool),
        Some(true)
    );
    let next1 = page1
        .payload
        .get("next_offset")
        .and_then(Value::as_u64)
        .unwrap();

    // Reassemble entire payload across pages verbatim!
    let mut assembled = String::from(full1);
    let mut off = next1;
    loop {
        let page = engine.handle_call(
            ADMIN,
            &call(
                "approval",
                "show",
                "service:approval",
                &[
                    ("id", Value::U64(aid)),
                    ("offset", Value::U64(off)),
                    ("max_bytes", Value::U64(4_096)),
                ],
            ),
            13,
        );
        assert_eq!(page.status, Ok(()));
        assembled.push_str(
            page.payload
                .get("full_content")
                .and_then(Value::as_str)
                .unwrap(),
        );
        if page.payload.get("truncated").and_then(Value::as_bool) != Some(true) {
            break;
        }
        off = page
            .payload
            .get("next_offset")
            .and_then(Value::as_u64)
            .unwrap();
    }
    assert_eq!(assembled, payload);
}

#[test]
fn p1_7_permission_request_approval_actually_grants_workspace_and_egress_bounded_by_session() {
    let mut fs = MockFs::new();
    fs.seed_file("/work/tienda/app.js", b"ok\n");
    fs.seed_file("/work/extra/file.txt", b"extra-content\n");
    fs.seed_file("/work/extra/other.txt", b"secret-sibling\n");
    let mut engine = BrokerEngine::new(fs);
    engine.attach_ui(Box::new(AutoApproveUi::new()));
    let (net, net_hits) = MockNet::new();
    engine.attach_net(Box::new(net));

    // Pair AGENT on /work/tienda with 10_000 ms (1_000 ticks) session TTL -> expires at 1_011.
    let paired = pair_agent(&mut engine, AGENT, "/work/tienda", 10_000, 10);
    let session_exp = paired
        .payload
        .get("expires_tick")
        .and_then(Value::as_u64)
        .unwrap();
    assert_eq!(session_exp, 1_011);

    // 1. Blocked initially on `/work/extra/file.txt` and `api.example.com:443`.
    assert_eq!(
        engine
            .handle_call(AGENT, &vfs_read_req("/work/extra/file.txt"), 20)
            .status,
        Err(RBusError::Denied)
    );
    let net_api_req = call(
        "net",
        "https_get",
        "service:net",
        &[
            ("host", s("api.example.com")),
            ("port", Value::U64(443)),
            ("path", s("/v1")),
        ],
    );
    assert_eq!(
        engine.handle_call(AGENT, &net_api_req, 21).status,
        Err(RBusError::Denied)
    );

    // 2. Agent calls `approval.request` for `/work/extra/file.txt` (read) -> human approves -> SUCCEEDS!
    let ws_req = engine.handle_call(
        AGENT,
        &call(
            "approval",
            "request",
            "service:approval",
            &[
                ("kind", s("workspace")),
                ("resource", s("/work/extra/file.txt")),
                ("action", s("read")),
                ("reason", s("need schema file")),
            ],
        ),
        22,
    );
    assert_eq!(ws_req.status, Ok(()));
    let ws_aid = ws_req
        .payload
        .get("approval_id")
        .and_then(Value::as_u64)
        .unwrap();
    let ws_app = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "approve",
            "service:approval",
            &[("id", Value::U64(ws_aid))],
        ),
        23,
    );
    assert_eq!(ws_app.status, Ok(()));
    assert_eq!(
        ws_app.payload.get("granted").and_then(Value::as_bool),
        Some(true)
    );

    // Now `/work/extra/file.txt` succeeds, while sibling `/work/extra/other.txt` remains DENIED!
    assert_eq!(
        engine
            .handle_call(AGENT, &vfs_read_req("/work/extra/file.txt"), 24)
            .status,
        Ok(())
    );
    assert_eq!(
        engine
            .handle_call(AGENT, &vfs_read_req("/work/extra/other.txt"), 25)
            .status,
        Err(RBusError::Denied)
    );

    // 3. Agent calls `approval.request` for `egress` `api.example.com:443` -> human approves -> SUCCEEDS!
    let eg_req = engine.handle_call(
        AGENT,
        &call(
            "approval",
            "request",
            "service:approval",
            &[
                ("kind", s("egress")),
                ("resource", s("api.example.com:443")),
                ("action", s("https_get")),
                ("reason", s("fetch OpenAPI spec")),
            ],
        ),
        26,
    );
    assert_eq!(eg_req.status, Ok(()));
    let eg_aid = eg_req
        .payload
        .get("approval_id")
        .and_then(Value::as_u64)
        .unwrap();
    let eg_app = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "approve",
            "service:approval",
            &[("id", Value::U64(eg_aid))],
        ),
        27,
    );
    assert_eq!(eg_app.status, Ok(()));
    assert_eq!(
        eg_app.payload.get("granted").and_then(Value::as_bool),
        Some(true)
    );

    // Subsequent call to `api.example.com:443` NOW SUCCEEDS, while other host/port stay DENIED!
    assert_eq!(engine.handle_call(AGENT, &net_api_req, 28).status, Ok(()));
    assert_eq!(net_hits.borrow().len(), 1);
    let evil_host_req = call(
        "net",
        "https_get",
        "service:net",
        &[
            ("host", s("evil.example.com")),
            ("port", Value::U64(443)),
            ("path", s("/")),
        ],
    );
    assert_eq!(
        engine.handle_call(AGENT, &evil_host_req, 29).status,
        Err(RBusError::Denied)
    );
    let wrong_port_req = call(
        "net",
        "https_get",
        "service:net",
        &[
            ("host", s("api.example.com")),
            ("port", Value::U64(8443)),
            ("path", s("/")),
        ],
    );
    assert_eq!(
        engine.handle_call(AGENT, &wrong_port_req, 30).status,
        Err(RBusError::Denied)
    );

    // 4. Reject privileged/invalid requests (admin action, forbidden service, wildcard host).
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call(
                    "approval",
                    "request",
                    "service:approval",
                    &[
                        ("kind", s("service")),
                        ("resource", s("approval")),
                        ("action", s("admin")),
                        ("reason", s("escalate")),
                    ],
                ),
                31,
            )
            .status,
        Err(RBusError::Denied)
    );
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call(
                    "approval",
                    "request",
                    "service:approval",
                    &[
                        ("kind", s("egress")),
                        ("resource", s("*:443")),
                        ("action", s("https_get")),
                        ("reason", s("wildcard")),
                    ],
                ),
                32,
            )
            .status,
        Err(RBusError::Invalid)
    );

    // 5. After session expires at tick 1_011, BOTH workspace and egress grants are expired/revoked!
    assert_eq!(
        engine
            .handle_call(AGENT, &vfs_read_req("/work/extra/file.txt"), session_exp)
            .status,
        Err(RBusError::Revoked)
    );
    assert_eq!(
        engine
            .handle_call(AGENT, &net_api_req, session_exp + 1)
            .status,
        Err(RBusError::Revoked)
    );
}

#[test]
fn p2a_tar_list_and_tar_extract_reject_arbitrary_or_foreign_mission_id_bypass() {
    let mut fs = MockFs::new();
    let alpha_tgz = encode_tar_gz(&[TarEntry {
        path: String::from("a.txt"),
        is_dir: false,
        mode: 0o644,
        data: b"alpha\n".to_vec(),
    }])
    .unwrap();
    let beta_tgz = encode_tar_gz(&[TarEntry {
        path: String::from("secret.txt"),
        is_dir: false,
        mode: 0o644,
        data: b"beta-secret\n".to_vec(),
    }])
    .unwrap();
    fs.seed_file("/work/alpha/a.tar.gz", &alpha_tgz);
    fs.seed_file("/work/beta/secret.tar.gz", &beta_tgz);
    fs.seed_file("/vault/vault.tar.gz", &beta_tgz);
    let mut engine = BrokerEngine::new(fs);

    // Give AGENT access ONLY to `/work/alpha` and `service:mission`, and OTHER_AGENT to `/work/beta`.
    grant(
        &mut engine,
        AGENT,
        "/work/alpha",
        ActionMask::READ | ActionMask::SNAPSHOT,
    );
    grant(
        &mut engine,
        AGENT,
        "mission",
        ActionMask::READ | ActionMask::SNAPSHOT,
    );
    grant(
        &mut engine,
        OTHER_AGENT,
        "/work/beta",
        ActionMask::READ | ActionMask::SNAPSHOT,
    );
    grant(
        &mut engine,
        OTHER_AGENT,
        "mission",
        ActionMask::READ | ActionMask::SNAPSHOT,
    );

    let m_alpha = engine.handle_call(
        AGENT,
        &call(
            "mission",
            "open",
            "service:mission",
            &[("name", s("a")), ("scope", s("/work/alpha"))],
        ),
        10,
    );
    let mid_alpha = m_alpha
        .payload
        .get("mission_id")
        .and_then(Value::as_u64)
        .unwrap();
    let m_beta = engine.handle_call(
        OTHER_AGENT,
        &call(
            "mission",
            "open",
            "service:mission",
            &[("name", s("b")), ("scope", s("/work/beta"))],
        ),
        11,
    );
    let mid_beta = m_beta
        .payload
        .get("mission_id")
        .and_then(Value::as_u64)
        .unwrap();

    // Bypass 1: `tar_list` on `/work/beta/secret.tar.gz` with nonexistent `mission_id = 999` -> DENIED!
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call(
                    "vfs",
                    "tar_list",
                    "/work/beta/secret.tar.gz",
                    &[
                        ("path", s("/work/beta/secret.tar.gz")),
                        ("mission_id", Value::U64(999))
                    ],
                ),
                12,
            )
            .status,
        Err(RBusError::Denied)
    );
    // Bypass 2: `tar_list` on `/work/beta/secret.tar.gz` with OTHER_AGENT's `mission_id` -> DENIED!
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call(
                    "vfs",
                    "tar_list",
                    "/work/beta/secret.tar.gz",
                    &[
                        ("path", s("/work/beta/secret.tar.gz")),
                        ("mission_id", Value::U64(mid_beta))
                    ],
                ),
                13,
            )
            .status,
        Err(RBusError::Denied)
    );
    // Bypass 3: `tar_list` on `/work/beta/secret.tar.gz` with AGENT's own `/work/alpha` mission -> DENIED!
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call(
                    "vfs",
                    "tar_list",
                    "/work/beta/secret.tar.gz",
                    &[
                        ("path", s("/work/beta/secret.tar.gz")),
                        ("mission_id", Value::U64(mid_alpha))
                    ],
                ),
                14,
            )
            .status,
        Err(RBusError::Denied)
    );
    // Bypass 4: `tar_list` on `/vault/vault.tar.gz` with `mission_id = 999` -> DENIED!
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call(
                    "vfs",
                    "tar_list",
                    "/vault/vault.tar.gz",
                    &[
                        ("path", s("/vault/vault.tar.gz")),
                        ("mission_id", Value::U64(999))
                    ],
                ),
                15,
            )
            .status,
        Err(RBusError::Denied)
    );
    // Bypass 5: `tar_extract` into `/work/beta/pwned` with `mission_id = 999` -> DENIED!
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call(
                    "vfs",
                    "tar_extract",
                    "/work/beta/pwned",
                    &[
                        ("path", s("/work/beta/pwned")),
                        ("archive", s("/work/alpha/a.tar.gz")),
                        ("mission_id", Value::U64(999)),
                    ],
                ),
                16,
            )
            .status,
        Err(RBusError::Denied)
    );
    assert!(!engine.fs().files.contains_key("/work/beta/pwned/a.txt"));

    // Legitimate `tar_list` inside AGENT's own mission scope succeeds!
    assert_eq!(
        engine
            .handle_call(
                AGENT,
                &call(
                    "vfs",
                    "tar_list",
                    "/work/alpha/a.tar.gz",
                    &[
                        ("path", s("/work/alpha/a.tar.gz")),
                        ("mission_id", Value::U64(mid_alpha))
                    ],
                ),
                17,
            )
            .status,
        Ok(())
    );
}

#[test]
fn p2b_for_mission_approval_pins_exact_resource_across_keyring_vfs_and_net() {
    let mut engine = seeded_engine();
    let (net, _) = MockNet::new();
    engine.attach_net(Box::new(net));

    // Unlock vault so keyring calls work.
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call(
                    "session",
                    "unlock",
                    "service:session",
                    &[("passphrase", s("VaultPass!"))]
                ),
                5,
            )
            .status,
        Ok(())
    );
    // Seed two keyring secrets (not host-bound, so normal app/service read is confirmation-gated).
    for (k, v) in [
        ("openai_api_key", "sk-openai-1"),
        ("anthropic_api_key", "sk-anth-2"),
    ] {
        assert_eq!(
            engine
                .handle_call(
                    ADMIN,
                    &call(
                        "keyring",
                        "set",
                        "service:keyring",
                        &[("app", s("demo")), ("key", s(k)), ("value", s(v))],
                    ),
                    6,
                )
                .status,
            Ok(())
        );
    }

    grant(
        &mut engine,
        AGENT,
        "/work/alpha",
        ActionMask::READ | ActionMask::SNAPSHOT,
    );
    grant(
        &mut engine,
        AGENT,
        "mission",
        ActionMask::READ | ActionMask::SNAPSHOT,
    );
    engine.authority.issue_grant(
        AGENT.subject,
        ResourceScope::service("keyring").unwrap(),
        ActionMask::READ,
        AutonomyMode::Delegated,
        ConfirmationPolicy::Required,
        7,
        None,
        None,
    );
    engine.authority.issue_grant(
        AGENT.subject,
        ResourceScope::service("net").unwrap(),
        ActionMask::READ,
        AutonomyMode::Delegated,
        ConfirmationPolicy::Required,
        7,
        None,
        None,
    );

    let m = engine.handle_call(
        AGENT,
        &call(
            "mission",
            "open",
            "service:mission",
            &[("name", s("pin")), ("scope", s("/work/alpha"))],
        ),
        10,
    );
    let mid = m.payload.get("mission_id").and_then(Value::as_u64).unwrap();

    // 1. Keyring: approve `for_mission` for `openai_api_key` -> MUST NOT authorize `anthropic_api_key`!
    let k_openai = call(
        "keyring",
        "get",
        "service:keyring",
        &[("app", s("demo")), ("key", s("openai_api_key"))],
    );
    let k_anth = call(
        "keyring",
        "get",
        "service:keyring",
        &[("app", s("demo")), ("key", s("anthropic_api_key"))],
    );
    let k_aid = approval_id(&engine.handle_call(AGENT, &k_openai, 11));
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call(
                    "approval",
                    "approve",
                    "service:approval",
                    &[
                        ("id", Value::U64(k_aid)),
                        ("mode", s("for_mission")),
                        ("mission_id", Value::U64(mid)),
                        ("execute", Value::Bool(true)),
                    ],
                ),
                12,
            )
            .status,
        Ok(())
    );
    // Repeated access to `openai_api_key` succeeds, while `anthropic_api_key` requires its own approval!
    assert_eq!(engine.handle_call(AGENT, &k_openai, 13).status, Ok(()));
    assert_eq!(
        engine.handle_call(AGENT, &k_anth, 14).status,
        Err(RBusError::ConfirmationRequired)
    );

    // 2. Network: approve `for_mission` for `api.example.com:443` -> MUST NOT authorize port 8443 or forced IP!
    let n_ok = call(
        "net",
        "https_get",
        "service:net",
        &[
            ("host", s("api.example.com")),
            ("port", Value::U64(443)),
            ("path", s("/a")),
        ],
    );
    let n_forced_ip = call(
        "net",
        "https_get",
        "service:net",
        &[
            ("host", s("api.example.com")),
            ("port", Value::U64(443)),
            ("path", s("/a")),
            ("ip", s("198.51.100.77")),
        ],
    );
    let n_other_port = call(
        "net",
        "https_get",
        "service:net",
        &[
            ("host", s("api.example.com")),
            ("port", Value::U64(8443)),
            ("path", s("/a")),
        ],
    );
    let n_aid = approval_id(&engine.handle_call(AGENT, &n_ok, 15));
    assert_eq!(
        engine
            .handle_call(
                ADMIN,
                &call(
                    "approval",
                    "approve",
                    "service:approval",
                    &[
                        ("id", Value::U64(n_aid)),
                        ("mode", s("for_mission")),
                        ("mission_id", Value::U64(mid)),
                    ],
                ),
                16,
            )
            .status,
        Ok(())
    );
    assert_eq!(engine.handle_call(AGENT, &n_ok, 17).status, Ok(()));
    assert_eq!(
        engine.handle_call(AGENT, &n_forced_ip, 18).status,
        Err(RBusError::ConfirmationRequired)
    );
    assert_eq!(
        engine.handle_call(AGENT, &n_other_port, 19).status,
        Err(RBusError::ConfirmationRequired)
    );
}

#[test]
fn p2c_network_approval_preview_includes_explicit_forced_ip() {
    let mut engine = seeded_engine();
    engine.authority.issue_grant(
        AGENT.subject,
        ResourceScope::service("net").unwrap(),
        ActionMask::READ | ActionMask::WRITE,
        AutonomyMode::Delegated,
        ConfirmationPolicy::Required,
        1,
        None,
        None,
    );

    let net_req = call(
        "net",
        "https_post",
        "service:net",
        &[
            ("host", s("api.example.com")),
            ("port", Value::U64(443)),
            ("path", s("/v1/push")),
            ("ip", s("198.51.100.42")),
            ("body", s("payload")),
        ],
    );
    let aid = approval_id(&engine.handle_call(AGENT, &net_req, 10));
    let shown = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "show",
            "service:approval",
            &[("id", Value::U64(aid))],
        ),
        11,
    );
    assert_eq!(shown.status, Ok(()));
    let preview = shown
        .payload
        .get("preview")
        .and_then(Value::as_str)
        .unwrap();
    assert!(preview.contains("ip=198.51.100.42"), "preview={preview}");
    assert!(
        preview.contains("dest=api.example.com:443/v1/push"),
        "preview={preview}"
    );
}
