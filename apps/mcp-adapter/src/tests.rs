// SPDX-License-Identifier: Apache-2.0
//! Host unit tests for `apps/mcp-adapter`:
//! - Classic `initialize` (`2024-11-05`, `2025-11-25`, default)
//! - Modern `2026-07-28` `server/discover` exact `DiscoverResult`
//! - Grant-filtered 20-tool `tools/list` (never exposing raw internal RBus services)
//! - Single active external agent session enforcement + clean disconnect reset
//! - Pairing via Trusted System Prompt with mandatory external-egress warning + headless safety
//! - Non-blocking 45s-capped waits (`permission_wait`, `mission_wait`, `run_wait`) with
//!   interleaved `ping` and `notifications/cancelled`.

use alloc::{string::String, vec, vec::Vec};
use rustic_rbus::{
    ActionMask, CallRequest, CallResponse, JSONRPC_INVALID_PARAMS, JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND, JSONRPC_PARSE_ERROR, JsonValue, RBusError, ServiceDesc, Value,
    parse_json,
};

use crate::bridge::{LineFrameError, LineFramer, RBusBridge, SERVER_NAME, SERVER_VERSION};
use crate::session::{MANDATORY_EXTERNAL_EGRESS_WARNING, McpSession, TICKS_PER_SEC};

struct MockGrantSpec {
    id: u64,
    scope: &'static str,
    actions: ActionMask,
    expires_tick: u64,
}

struct MockBridge {
    grants: Vec<MockGrantSpec>,
    now_tick: u64,
    compositor_available: bool,
    calls: Vec<CallRequest>,
    wait_polls_before_resolve: usize,
    wait_poll_count: usize,
    pair_polls_before_decision: usize,
    pair_poll_count: usize,
    pair_decision: &'static str,
    next_call_override: Option<CallResponse>,
}

impl MockBridge {
    fn new() -> Self {
        Self {
            grants: Vec::new(),
            now_tick: 100,
            compositor_available: false,
            calls: Vec::new(),
            wait_polls_before_resolve: 999,
            wait_poll_count: 0,
            pair_polls_before_decision: 999,
            pair_poll_count: 0,
            pair_decision: "approved",
            next_call_override: None,
        }
    }

    fn grants_payload(&self) -> Value {
        let items: Vec<Value> = self
            .grants
            .iter()
            .map(|g| {
                Value::Map(vec![
                    (String::from("id"), Value::U64(g.id)),
                    (String::from("scope"), Value::Str(String::from(g.scope))),
                    (
                        String::from("actions"),
                        Value::U64(u64::from(g.actions.bits())),
                    ),
                    (String::from("expires_tick"), Value::U64(g.expires_tick)),
                    (String::from("revoked"), Value::Bool(false)),
                ])
            })
            .collect();
        Value::Map(vec![
            (String::from("subject_pid"), Value::U64(6)),
            (String::from("boot_gen"), Value::U64(1)),
            (String::from("now_tick"), Value::U64(self.now_tick)),
            (String::from("has_session"), Value::Bool(false)),
            (
                String::from("active_grants"),
                Value::U64(items.len() as u64),
            ),
            (String::from("grants"), Value::List(items)),
            (
                String::from("compositor_available"),
                Value::Bool(self.compositor_available),
            ),
        ])
    }
}

impl RBusBridge for MockBridge {
    fn list(&mut self) -> Result<Vec<String>, RBusError> {
        panic!("mcp-adapter must NEVER enumerate raw internal broker services for tools/list")
    }

    fn describe(&mut self, _service: &str) -> Result<ServiceDesc, RBusError> {
        panic!("mcp-adapter must NEVER describe raw internal broker services for tools/list")
    }

    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        self.calls.push(req.clone());
        if let Some(custom) = self.next_call_override.take() {
            return Ok(custom);
        }
        match (req.service.as_str(), req.action.as_str()) {
            ("agent", "grants") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: self.grants_payload(),
                audit_seq: 0,
            }),
            ("agent", "pair_request") => {
                if !self.compositor_available {
                    return Ok(CallResponse {
                        status: Err(RBusError::Unsupported),
                        new_version: None,
                        payload: Value::Map(vec![(
                            String::from("error"),
                            Value::Str(String::from("ui_unavailable")),
                        )]),
                        audit_seq: 1,
                    });
                }
                let code = req
                    .arg("pairing_code")
                    .and_then(Value::as_str)
                    .unwrap_or("ABCDEF");
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("prompt_id"), Value::U64(42)),
                        (String::from("pairing_code"), Value::Str(String::from(code))),
                        (String::from("status"), Value::Str(String::from("pending"))),
                        (
                            String::from("warning"),
                            Value::Str(String::from(MANDATORY_EXTERNAL_EGRESS_WARNING)),
                        ),
                        (String::from("recommended_poll_ms"), Value::U64(250)),
                    ]),
                    audit_seq: 2,
                })
            }
            ("agent", "pair_poll") => {
                self.pair_poll_count += 1;
                if self.pair_poll_count >= self.pair_polls_before_decision {
                    if self.pair_decision == "approved" {
                        self.grants.push(MockGrantSpec {
                            id: 10,
                            scope: "/work/tienda",
                            actions: ActionMask::READ | ActionMask::WRITE | ActionMask::SNAPSHOT,
                            expires_tick: 100_000,
                        });
                    }
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("resolved"), Value::Bool(true)),
                            (
                                String::from("status"),
                                Value::Str(String::from(self.pair_decision)),
                            ),
                            (
                                String::from("decision"),
                                Value::Str(String::from(self.pair_decision)),
                            ),
                            (String::from("session_id"), Value::U64(77)),
                            (
                                String::from("warning"),
                                Value::Str(String::from(MANDATORY_EXTERNAL_EGRESS_WARNING)),
                            ),
                        ]),
                        audit_seq: 3,
                    })
                } else {
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("resolved"), Value::Bool(false)),
                            (String::from("status"), Value::Str(String::from("pending"))),
                            (String::from("recommended_poll_ms"), Value::U64(250)),
                        ]),
                        audit_seq: 0,
                    })
                }
            }
            ("agent", "pair_cancel") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![(String::from("cancelled"), Value::Bool(true))]),
                audit_seq: 4,
            }),
            ("agent", "session_stop") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![(
                    String::from("state"),
                    Value::Str(String::from("stopped")),
                )]),
                audit_seq: 5,
            }),
            ("approval", "wait") => {
                self.wait_poll_count += 1;
                let resolved = self.wait_poll_count >= self.wait_polls_before_resolve;
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("id"), Value::U64(1)),
                        (
                            String::from("status"),
                            Value::Str(String::from(if resolved {
                                "approved_once"
                            } else {
                                "pending"
                            })),
                        ),
                        (String::from("resolved"), Value::Bool(resolved)),
                        (
                            String::from("decision"),
                            if resolved {
                                Value::Str(String::from("once"))
                            } else {
                                Value::Null
                            },
                        ),
                        (String::from("recommended_poll_ms"), Value::U64(250)),
                        (String::from("max_wait_s"), Value::U64(45)),
                    ]),
                    audit_seq: 10,
                })
            }
            ("mission", "wait") => {
                self.wait_poll_count += 1;
                let resolved = self.wait_poll_count >= self.wait_polls_before_resolve;
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("mission_id"), Value::U64(3)),
                        (
                            String::from("state"),
                            Value::Str(String::from(if resolved { "merged" } else { "submitted" })),
                        ),
                        (String::from("resolved"), Value::Bool(resolved)),
                        (String::from("recommended_poll_ms"), Value::U64(250)),
                    ]),
                    audit_seq: 11,
                })
            }
            ("run", "wait") => {
                self.wait_poll_count += 1;
                let done = self.wait_poll_count >= self.wait_polls_before_resolve;
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("run_id"), Value::U64(5)),
                        (
                            String::from("state"),
                            Value::Str(String::from(if done { "completed" } else { "running" })),
                        ),
                        (String::from("done"), Value::Bool(done)),
                        (
                            String::from("exit_code"),
                            if done { Value::U64(0) } else { Value::Null },
                        ),
                        (String::from("output"), Value::Str(String::from("ok\n"))),
                        (String::from("recommended_poll_ms"), Value::U64(250)),
                    ]),
                    audit_seq: 12,
                })
            }
            ("vfs", "write") => Ok(CallResponse {
                status: Ok(()),
                new_version: Some(2),
                payload: Value::Map(vec![
                    (
                        String::from("path"),
                        Value::Str(String::from(
                            req.arg("path").and_then(Value::as_str).unwrap_or(""),
                        )),
                    ),
                    (String::from("version"), Value::U64(2)),
                ]),
                audit_seq: 20,
            }),
            _ => Ok(CallResponse {
                status: Ok(()),
                new_version: Some(1),
                payload: Value::Map(vec![
                    (String::from("content"), Value::Str(String::from("hello\n"))),
                    (String::from("version"), Value::U64(1)),
                ]),
                audit_seq: 21,
            }),
        }
    }
}

#[test]
fn initialize_negotiates_2024_and_2025_and_server_discover_returns_exact_2026_schema() {
    let mut rbus = MockBridge::new();

    // 1. Modern 2026-07-28 server/discover exact DiscoverResult.
    let mut s1 = McpSession::new();
    let discover_replies = s1.handle_line(
        r#"{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"protocolVersion":"2026-07-28","_meta":{"io.modelcontextprotocol/clientInfo":{"name":"claude-code","version":"2.0"}}}}"#,
        &mut rbus,
        10,
    );
    assert_eq!(discover_replies.len(), 1);
    let doc = parse_json(&discover_replies[0]).unwrap();
    let res = doc.get("result").unwrap();
    assert_eq!(
        res.get("resultType").and_then(JsonValue::as_str),
        Some("complete")
    );
    let versions: Vec<&str> = res
        .get("supportedVersions")
        .and_then(JsonValue::as_array)
        .unwrap()
        .iter()
        .filter_map(JsonValue::as_str)
        .collect();
    assert_eq!(versions, vec!["2026-07-28", "2025-11-25", "2024-11-05"]);
    assert_eq!(
        res.get("capabilities")
            .and_then(|c| c.get("tools"))
            .and_then(|t| t.get("listChanged"))
            .and_then(JsonValue::as_bool),
        Some(false)
    );
    let srv_info = res
        .get("_meta")
        .and_then(|m| m.get("io.modelcontextprotocol/serverInfo"))
        .unwrap();
    assert_eq!(
        srv_info.get("name").and_then(JsonValue::as_str),
        Some(SERVER_NAME)
    );
    assert_eq!(
        srv_info.get("version").and_then(JsonValue::as_str),
        Some(SERVER_VERSION)
    );
    assert_eq!(
        res.get("instructions").and_then(JsonValue::as_str),
        Some(
            "RusticOS isolated mission agent server. All file edits occur inside RusticFS mission branches until human-approved."
        )
    );
    assert_eq!(res.get("ttlMs").and_then(JsonValue::as_u64), Some(60_000));
    assert_eq!(
        res.get("cacheScope").and_then(JsonValue::as_str),
        Some("private")
    );

    // 2. Classic initialize with 2024-11-05 echoes 2024-11-05.
    let init_2024 = s1.handle_line(
        r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2024-11-05","clientInfo":{"name":"claude-code"}}}"#,
        &mut rbus,
        11,
    );
    let j24 = parse_json(&init_2024[0]).unwrap();
    assert_eq!(
        j24.get("result")
            .and_then(|r| r.get("protocolVersion"))
            .and_then(JsonValue::as_str),
        Some("2024-11-05")
    );
    assert_eq!(
        j24.get("result")
            .and_then(|r| r.get("serverInfo"))
            .and_then(|s| s.get("name"))
            .and_then(JsonValue::as_str),
        Some("rusticos-mcp")
    );

    // 3. Classic initialize with 2025-11-25 echoes 2025-11-25; omitted defaults to 2025-11-25.
    let mut s2 = McpSession::new();
    let init_2025 = s2.handle_line(
        r#"{"jsonrpc":"2.0","id":3,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"codex"}}}"#,
        &mut rbus,
        12,
    );
    assert_eq!(
        parse_json(&init_2025[0])
            .unwrap()
            .get("result")
            .and_then(|r| r.get("protocolVersion"))
            .and_then(JsonValue::as_str),
        Some("2025-11-25")
    );

    let mut s3 = McpSession::new();
    let init_default = s3.handle_line(
        r#"{"jsonrpc":"2.0","id":4,"method":"initialize","params":{"clientInfo":{"name":"default"}}}"#,
        &mut rbus,
        13,
    );
    assert_eq!(
        parse_json(&init_default[0])
            .unwrap()
            .get("result")
            .and_then(|r| r.get("protocolVersion"))
            .and_then(JsonValue::as_str),
        Some("2025-11-25")
    );
}

#[test]
fn tools_list_filters_strictly_by_live_grants_and_blocks_raw_internal_tools() {
    let mut rbus = MockBridge::new();
    let mut session = McpSession::new();

    // 0 grants -> only session_info, permission_request, permission_wait.
    let list0 = session.handle_line(
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        &mut rbus,
        100,
    );
    let names0: Vec<String> = parse_json(&list0[0])
        .unwrap()
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(JsonValue::as_array)
        .unwrap()
        .iter()
        .filter_map(|t| t.get("name").and_then(JsonValue::as_str).map(String::from))
        .collect();
    assert_eq!(
        names0,
        vec!["session_info", "permission_request", "permission_wait"]
    );

    // Grant /work/alpha read,write,snapshot -> exposes fs_* read/write/edit + base tools only!
    rbus.grants.push(MockGrantSpec {
        id: 1,
        scope: "/work/alpha",
        actions: ActionMask::READ | ActionMask::WRITE | ActionMask::SNAPSHOT,
        expires_tick: 60_000,
    });
    let list1 = session.handle_line(
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        &mut rbus,
        100,
    );
    let names1: Vec<String> = parse_json(&list1[0])
        .unwrap()
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(JsonValue::as_array)
        .unwrap()
        .iter()
        .filter_map(|t| t.get("name").and_then(JsonValue::as_str).map(String::from))
        .collect();
    assert_eq!(
        names1,
        vec![
            "session_info",
            "fs_list",
            "fs_read",
            "fs_search",
            "fs_write",
            "fs_edit",
            "permission_request",
            "permission_wait",
        ]
    );
    assert!(!names1.iter().any(|n| n.contains('.')));

    // Attempting to call a raw internal broker action is rejected with JSONRPC_INVALID_PARAMS.
    for raw in ["snap.rollback", "vfs.read", "sys.power", "pkg.install"] {
        let req = alloc::format!(
            r#"{{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{{"name":"{raw}","arguments":{{}}}}}}"#
        );
        let reply = session.handle_line(&req, &mut rbus, 101);
        let err_code = parse_json(&reply[0])
            .unwrap()
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_i64);
        assert_eq!(err_code, Some(JSONRPC_INVALID_PARAMS), "{raw}");
    }

    // Valid canonical fs_write forwards expected_version and idempotency_key cleanly.
    let write_reply = session.handle_line(
        r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"fs_write","arguments":{"path":"/work/alpha/doc.txt","content":"hi\n","expected_version":1,"idempotency_key":42}}}"#,
        &mut rbus,
        102,
    );
    let last = rbus.calls.last().unwrap();
    assert_eq!(last.service, "vfs");
    assert_eq!(last.action, "write");
    assert_eq!(last.expected_version, Some(1));
    assert_eq!(last.idempotency_key, Some(42));
    assert_eq!(
        parse_json(&write_reply[0])
            .unwrap()
            .get("result")
            .and_then(|r| r.get("isError"))
            .and_then(JsonValue::as_bool),
        Some(false)
    );
}

#[test]
fn non_blocking_45s_wait_interleaves_ping_cancellation_resolution_and_cap() {
    let mut rbus = MockBridge::new();
    let mut session = McpSession::new();

    // 1. Start permission_wait(id=1, max_wait_s=120) -> capped at 45s, returns no immediate reply!
    rbus.wait_polls_before_resolve = 999;
    let initial = session.handle_line(
        r#"{"jsonrpc":"2.0","id":100,"method":"tools/call","params":{"name":"permission_wait","arguments":{"id":1,"max_wait_s":120}}}"#,
        &mut rbus,
        1_000,
    );
    assert!(initial.is_empty());
    assert!(session.has_pending_work());

    // 2. Interleaved `ping` during wait replies IMMEDIATELY without stalling!
    let ping = session.handle_line(
        r#"{"jsonrpc":"2.0","id":"p1","method":"ping"}"#,
        &mut rbus,
        1_010,
    );
    assert_eq!(ping.len(), 1);
    assert_eq!(
        parse_json(&ping[0])
            .unwrap()
            .get("id")
            .and_then(JsonValue::as_str),
        Some("p1")
    );
    assert!(session.has_pending_work());

    // 3. `notifications/cancelled` aborts the wait immediately with a structured cancelled result!
    let cancelled = session.handle_line(
        r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":100,"reason":"client timeout"}}"#,
        &mut rbus,
        1_020,
    );
    assert_eq!(cancelled.len(), 1);
    assert!(!session.has_pending_work());
    let cdoc = parse_json(&cancelled[0]).unwrap();
    assert_eq!(cdoc.get("id").and_then(JsonValue::as_i64), Some(100));
    assert_eq!(
        cdoc.get("result")
            .and_then(|r| r.get("isError"))
            .and_then(JsonValue::as_bool),
        Some(true)
    );
    let inner_text = cdoc
        .get("result")
        .and_then(|r| r.get("content"))
        .and_then(JsonValue::as_array)
        .unwrap()[0]
        .get("text")
        .and_then(JsonValue::as_str)
        .unwrap();
    let inner = parse_json(inner_text).unwrap();
    assert_eq!(
        inner.get("cancelled").and_then(JsonValue::as_bool),
        Some(true)
    );

    // 4. 45s cap test: mission_wait with max_wait_s=300 caps at 45s (4500 ticks) and returns pending!
    rbus.wait_poll_count = 0;
    rbus.wait_polls_before_resolve = 999;
    let m_start = session.handle_line(
        r#"{"jsonrpc":"2.0","id":101,"method":"tools/call","params":{"name":"mission_wait","arguments":{"mission_id":3,"max_wait_s":300}}}"#,
        &mut rbus,
        2_000,
    );
    assert!(m_start.is_empty());
    // At 44s (4400 ticks), still waiting:
    assert!(
        session
            .poll_pending(&mut rbus, 2_000 + 44 * TICKS_PER_SEC)
            .is_empty()
    );
    assert!(session.has_pending_work());
    // At 45s (4500 ticks), cap triggers cleanly:
    let cap_replies = session.poll_pending(&mut rbus, 2_000 + 45 * TICKS_PER_SEC);
    assert_eq!(cap_replies.len(), 1);
    assert!(!session.has_pending_work());
    let cap_doc = parse_json(&cap_replies[0]).unwrap();
    assert_eq!(cap_doc.get("id").and_then(JsonValue::as_i64), Some(101));
    assert_eq!(
        cap_doc
            .get("result")
            .and_then(|r| r.get("isError"))
            .and_then(JsonValue::as_bool),
        Some(false)
    );
    let cap_inner = parse_json(
        cap_doc
            .get("result")
            .and_then(|r| r.get("content"))
            .and_then(JsonValue::as_array)
            .unwrap()[0]
            .get("text")
            .and_then(JsonValue::as_str)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        cap_inner
            .get("payload")
            .and_then(|p| p.get("timed_out"))
            .and_then(JsonValue::as_bool),
        Some(true)
    );
    assert_eq!(
        cap_inner
            .get("payload")
            .and_then(|p| p.get("waited_s"))
            .and_then(JsonValue::as_u64),
        Some(45)
    );

    // 5. Resolution before cap: run_wait resolves cleanly on second poll!
    rbus.wait_poll_count = 0;
    rbus.wait_polls_before_resolve = 2;
    let r_start = session.handle_line(
        r#"{"jsonrpc":"2.0","id":102,"method":"tools/call","params":{"name":"run_wait","arguments":{"run_id":5}}}"#,
        &mut rbus,
        10_000,
    );
    assert!(r_start.is_empty());
    let r_done = session.poll_pending(&mut rbus, 10_025);
    assert_eq!(r_done.len(), 1);
    assert!(!session.has_pending_work());
    let r_inner = parse_json(
        parse_json(&r_done[0])
            .unwrap()
            .get("result")
            .and_then(|r| r.get("content"))
            .and_then(JsonValue::as_array)
            .unwrap()[0]
            .get("text")
            .and_then(JsonValue::as_str)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        r_inner
            .get("payload")
            .and_then(|p| p.get("done"))
            .and_then(JsonValue::as_bool),
        Some(true)
    );
}

#[test]
fn pairing_prompt_interleaves_ping_shows_warning_handles_headless_and_enforces_single_session() {
    let mut rbus = MockBridge::new();
    rbus.compositor_available = false;

    // 1. Headless mode (`mode=rbus`): initialize with requestedScope does NOT block on compositor.
    let mut headless = McpSession::new();
    let init_h = headless.handle_line(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"headless-client"},"requestedScope":"/work/alpha"}}"#,
        &mut rbus,
        100,
    );
    assert_eq!(init_h.len(), 1);
    assert!(!headless.has_pending_work());
    assert!(headless.has_active_session());

    // 2. Single-session enforcement: a second initialize while active is REJECTED!
    let second_init = headless.handle_line(
        r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"clientInfo":{"name":"second-client"}}}"#,
        &mut rbus,
        101,
    );
    assert_eq!(
        parse_json(&second_init[0])
            .unwrap()
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_i64),
        Some(JSONRPC_INVALID_REQUEST)
    );

    // Different client calling server/discover while active is ALSO rejected!
    let other_discover = headless.handle_line(
        r#"{"jsonrpc":"2.0","id":3,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/clientInfo":{"name":"intruder"}}}}"#,
        &mut rbus,
        102,
    );
    assert_eq!(
        parse_json(&other_discover[0])
            .unwrap()
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_i64),
        Some(JSONRPC_INVALID_REQUEST)
    );

    // Disconnect resets session cleanly so the next client can connect immediately!
    headless.on_disconnect(&mut rbus);
    assert!(!headless.has_active_session());
    let next_init = headless.handle_line(
        r#"{"jsonrpc":"2.0","id":4,"method":"initialize","params":{"clientInfo":{"name":"next-client"}}}"#,
        &mut rbus,
        103,
    );
    assert!(parse_json(&next_init[0]).unwrap().get("result").is_some());

    // 3. Desktop compositor present: rustic/pair triggers Trusted System Prompt with 6-char code
    // & mandatory external-egress warning, services `ping` while polling, and opens session on approval!
    rbus.compositor_available = true;
    rbus.pair_polls_before_decision = 2;
    rbus.pair_decision = "approved";
    let mut gui = McpSession::new();
    let pair_start = gui.handle_line(
        r#"{"jsonrpc":"2.0","id":20,"method":"rustic/pair","params":{"clientName":"Claude Code","scope":"/work/tienda"}}"#,
        &mut rbus,
        500,
    );
    assert!(pair_start.is_empty());
    assert!(gui.has_pending_work());

    let pair_req = rbus
        .calls
        .iter()
        .rev()
        .find(|c| c.service == "agent" && c.action == "pair_request")
        .expect("pair_request sent");
    let code = pair_req
        .arg("pairing_code")
        .and_then(Value::as_str)
        .unwrap();
    assert_eq!(code.len(), 6);
    assert_eq!(
        pair_req.arg("client_name").and_then(Value::as_str),
        Some("Claude Code")
    );
    assert_eq!(
        pair_req.arg("scope").and_then(Value::as_str),
        Some("/work/tienda")
    );

    // Ping replies immediately while pairing prompt is open.
    let ping = gui.handle_line(
        r#"{"jsonrpc":"2.0","id":"p-pair","method":"ping"}"#,
        &mut rbus,
        510,
    );
    assert_eq!(ping.len(), 1);

    // First poll still pending -> empty.
    assert!(gui.poll_pending(&mut rbus, 525).is_empty());
    // Second poll approved -> emits pairing result with mandatory warning & session_id!
    let approved = gui.poll_pending(&mut rbus, 550);
    assert_eq!(approved.len(), 1);
    let apr_doc = parse_json(&approved[0]).unwrap();
    let apr_res = apr_doc.get("result").unwrap();
    assert_eq!(
        apr_res.get("paired").and_then(JsonValue::as_bool),
        Some(true)
    );
    assert_eq!(
        apr_res.get("warning").and_then(JsonValue::as_str),
        Some(MANDATORY_EXTERNAL_EGRESS_WARNING)
    );
    assert_eq!(
        apr_res.get("session_id").and_then(JsonValue::as_u64),
        Some(77)
    );

    // After approval, tools/list immediately exposes the newly granted workspace tools!
    let tools_after = gui.handle_line(
        r#"{"jsonrpc":"2.0","id":21,"method":"tools/list"}"#,
        &mut rbus,
        560,
    );
    let names: Vec<String> = parse_json(&tools_after[0])
        .unwrap()
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(JsonValue::as_array)
        .unwrap()
        .iter()
        .filter_map(|t| t.get("name").and_then(JsonValue::as_str).map(String::from))
        .collect();
    assert!(names.contains(&String::from("fs_read")));
    assert!(names.contains(&String::from("fs_write")));

    // Disconnecting a paired client stops its broker session cleanly!
    gui.on_disconnect(&mut rbus);
    assert!(
        rbus.calls
            .iter()
            .any(|c| c.service == "agent" && c.action == "session_stop")
    );

    // 4. Cancelling an in-flight pairing prompt calls `agent.pair_cancel` and returns cancelled.
    rbus.pair_poll_count = 0;
    rbus.pair_polls_before_decision = 999;
    let mut cancel_sess = McpSession::new();
    let p_start = cancel_sess.handle_line(
        r#"{"jsonrpc":"2.0","id":30,"method":"rustic/pair","params":{"clientName":"Codex","scope":"/work/tienda"}}"#,
        &mut rbus,
        700,
    );
    assert!(p_start.is_empty());
    let p_cancel = cancel_sess.handle_line(
        r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":30,"reason":"aborted"}}"#,
        &mut rbus,
        710,
    );
    assert_eq!(p_cancel.len(), 1);
    assert!(!cancel_sess.has_pending_work());
    assert_eq!(
        parse_json(&p_cancel[0])
            .unwrap()
            .get("result")
            .and_then(|r| r.get("cancelled"))
            .and_then(JsonValue::as_bool),
        Some(true)
    );
    assert!(
        rbus.calls
            .iter()
            .any(|c| c.service == "agent" && c.action == "pair_cancel")
    );

    // 5. `initialize` with `requestedScope` when 0 grants and compositor present triggers pairing,
    // responds to `ping` while waiting, and emits `InitializeResult` once human approves!
    rbus.grants.clear();
    rbus.pair_poll_count = 0;
    rbus.pair_polls_before_decision = 1;
    rbus.pair_decision = "approved";
    let mut init_pair = McpSession::new();
    let started = init_pair.handle_line(
        r#"{"jsonrpc":"2.0","id":40,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"Claude Code"},"_meta":{"io.rusticos/requestedScope":"/work/tienda"}}}"#,
        &mut rbus,
        800,
    );
    assert!(started.is_empty());
    assert!(init_pair.has_pending_work());
    let ping_mid = init_pair.handle_line(
        r#"{"jsonrpc":"2.0","id":"mid","method":"ping"}"#,
        &mut rbus,
        805,
    );
    assert_eq!(ping_mid.len(), 1);
    let init_done = init_pair.poll_pending(&mut rbus, 825);
    assert_eq!(init_done.len(), 1);
    let init_doc = parse_json(&init_done[0]).unwrap();
    assert_eq!(init_doc.get("id").and_then(JsonValue::as_i64), Some(40));
    assert_eq!(
        init_doc
            .get("result")
            .and_then(|r| r.get("protocolVersion"))
            .and_then(JsonValue::as_str),
        Some("2025-11-25")
    );
    assert!(init_pair.has_active_session());

    // `notifications/exit` resets the active session cleanly so the next client can connect.
    assert!(
        init_pair
            .handle_line(
                r#"{"jsonrpc":"2.0","method":"notifications/exit"}"#,
                &mut rbus,
                830
            )
            .is_empty()
    );
    assert!(!init_pair.has_active_session());

    // 6. MCP 2026-07-28 `server/discover` (used by Claude Code 2.1+) with
    // `_meta["io.rusticos/requestedScope"]` also triggers non-blocking Trusted System Prompt
    // pairing, stays responsive to `ping`, and emits `DiscoverResult` + paired session on approval.
    rbus.grants.clear();
    rbus.pair_poll_count = 0;
    rbus.pair_polls_before_decision = 1;
    rbus.pair_decision = "approved";
    let mut disc_pair = McpSession::new();
    let disc_started = disc_pair.handle_line(
        r#"{"jsonrpc":"2.0","id":"server-discover-probe-1","method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientInfo":{"name":"claude-code","version":"2.1.358"},"io.rusticos/requestedScope":"/work/tienda"}}}"#,
        &mut rbus,
        900,
    );
    assert!(disc_started.is_empty());
    assert!(disc_pair.has_pending_work());
    let disc_done = disc_pair.poll_pending(&mut rbus, 925);
    assert_eq!(disc_done.len(), 1);
    let disc_doc = parse_json(&disc_done[0]).unwrap();
    assert_eq!(
        disc_doc.get("id").and_then(JsonValue::as_str),
        Some("server-discover-probe-1")
    );
    assert_eq!(
        disc_doc
            .get("result")
            .and_then(|r| r.get("resultType"))
            .and_then(JsonValue::as_str),
        Some("complete")
    );
    assert!(disc_pair.has_active_session());
    assert_eq!(disc_pair.active_client_name(), Some("claude-code"));

    // Denied `server/discover` pairing returns a JSON-RPC error and does NOT activate a session.
    rbus.grants.clear();
    rbus.pair_poll_count = 0;
    rbus.pair_polls_before_decision = 1;
    rbus.pair_decision = "denied";
    let mut disc_deny = McpSession::new();
    assert!(
        disc_deny
            .handle_line(
                r#"{"jsonrpc":"2.0","id":"disc-deny","method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/clientInfo":{"name":"claude-code"},"io.rusticos/requestedScope":"/work/tienda"}}}"#,
                &mut rbus,
                1000,
            )
            .is_empty()
    );
    let deny_done = disc_deny.poll_pending(&mut rbus, 1025);
    assert_eq!(deny_done.len(), 1);
    let deny_doc = parse_json(&deny_done[0]).unwrap();
    assert_eq!(
        deny_doc
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_i64),
        Some(JSONRPC_INVALID_REQUEST)
    );
    assert!(!disc_deny.has_active_session());
}

#[test]
fn line_framer_and_jsonrpc_error_codes_stay_strict() {
    let mut framer = LineFramer::with_limit(16);
    assert!(framer.feed(b"{\"id\":1").is_empty());
    assert_eq!(
        framer.feed(b"}\r\n{\"id\":2}\n"),
        vec![
            Ok(String::from("{\"id\":1}")),
            Ok(String::from("{\"id\":2}")),
        ]
    );
    assert_eq!(
        framer.feed(&[0xff, 0xfe, b'\n']),
        vec![Err(LineFrameError::InvalidUtf8)]
    );
    assert_eq!(
        framer.feed(b"0123456789abcdefXoverflow\nok\n"),
        vec![Err(LineFrameError::LineTooLong), Ok(String::from("ok"))]
    );
    framer.feed(b"partial");
    framer.reset();
    assert_eq!(framer.feed(b"ok\n"), vec![Ok(String::from("ok"))]);

    let mut rbus = MockBridge::new();
    let mut session = McpSession::new();
    let bad_json = session.handle_line("{broken", &mut rbus, 1);
    assert_eq!(
        parse_json(&bad_json[0])
            .unwrap()
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_i64),
        Some(JSONRPC_PARSE_ERROR)
    );
    let unknown = session.handle_line(
        r#"{"jsonrpc":"2.0","id":5,"method":"no/such"}"#,
        &mut rbus,
        2,
    );
    assert_eq!(
        parse_json(&unknown[0])
            .unwrap()
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_i64),
        Some(JSONRPC_METHOD_NOT_FOUND)
    );
}
