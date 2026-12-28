// SPDX-License-Identifier: Apache-2.0
//! End-to-end M115 integration tests in `apps/mcp-adapter` covering every `#362` and `#363`
//! acceptance requirement:
//! - Unpaired session surface (3 tools only) & strict multi-client scope isolation
//! - Fresh paired client cold-start workspace identification directly from compact summary
//! - Mid-session grant expiration rejection + refreshed `session_revision` + zero revival on reconnect
//! - Cart-test workflow progressive discovery + on-demand schema expansion + exact wire byte savings
//! - Updated & removed handler stale-revision fail-closed rejection with recovery hints
//! - Ambiguous, empty, and oversized (`>512 B`) query recovery without broadening access
//! - 100% unchanged classic MCP fallback when `_meta["io.rusticos/raiMode"]` is omitted.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_agent_tools::{
    EffectClass, ExecutionDomain, MAX_DISCOVER_QUERY_BYTES, MAX_RAI_SESSION_SUMMARY_BYTES,
    RAI_PROTOCOL_VERSION, RaiActionDescriptor, ToolGroup, descriptor_revision,
    find_action_descriptor,
};
use rustic_rbus::{
    ActionMask, CallRequest, CallResponse, ConfirmationPolicy, JsonValue, RBusError, ServiceDesc,
    Value, parse_json, serialize_json,
};

use crate::bridge::RBusBridge;
use crate::session::McpSession;

#[derive(Clone)]
struct RaiGrant {
    id: u64,
    scope: &'static str,
    actions: ActionMask,
    confirmation: ConfirmationPolicy,
    expires_tick: u64,
    revoked: bool,
}

struct RaiMockBridge {
    grants: Vec<RaiGrant>,
    now_tick: u64,
    has_session: bool,
    session_id: Option<u64>,
    compositor_available: bool,
    calls: Vec<CallRequest>,
    pair_polls_before_approve: usize,
    pair_poll_count: usize,
}

impl RaiMockBridge {
    fn new() -> Self {
        Self {
            grants: Vec::new(),
            now_tick: 100,
            has_session: false,
            session_id: None,
            compositor_available: false,
            calls: Vec::new(),
            pair_polls_before_approve: 1,
            pair_poll_count: 0,
        }
    }

    fn with_full_cart_grants() -> Self {
        let mut b = Self::new();
        b.has_session = true;
        b.session_id = Some(42);
        b.grants = vec![
            RaiGrant {
                id: 1,
                scope: "/work/tienda",
                actions: ActionMask::READ | ActionMask::SNAPSHOT,
                confirmation: ConfirmationPolicy::None,
                expires_tick: 50_000,
                revoked: false,
            },
            RaiGrant {
                id: 2,
                scope: "service:mission",
                actions: ActionMask::READ | ActionMask::SNAPSHOT,
                confirmation: ConfirmationPolicy::None,
                expires_tick: 50_000,
                revoked: false,
            },
            RaiGrant {
                id: 3,
                scope: "service:run",
                actions: ActionMask::READ | ActionMask::WRITE | ActionMask::EXEC,
                confirmation: ConfirmationPolicy::None,
                expires_tick: 50_000,
                revoked: false,
            },
        ];
        b
    }

    fn grants_payload(&self) -> Value {
        let items: Vec<Value> = self
            .grants
            .iter()
            .map(|g| {
                let conf = match g.confirmation {
                    ConfirmationPolicy::None => "none",
                    ConfirmationPolicy::Required => "required",
                };
                Value::Map(vec![
                    (String::from("id"), Value::U64(g.id)),
                    (String::from("scope"), Value::Str(String::from(g.scope))),
                    (
                        String::from("actions"),
                        Value::U64(u64::from(g.actions.bits())),
                    ),
                    (String::from("confirmation"), Value::Str(String::from(conf))),
                    (String::from("expires_tick"), Value::U64(g.expires_tick)),
                    (String::from("revoked"), Value::Bool(g.revoked)),
                ])
            })
            .collect();
        Value::Map(vec![
            (String::from("subject_pid"), Value::U64(9)),
            (String::from("boot_gen"), Value::U64(1)),
            (String::from("now_tick"), Value::U64(self.now_tick)),
            (String::from("has_session"), Value::Bool(self.has_session)),
            (
                String::from("session_id"),
                self.session_id.map_or(Value::Null, Value::U64),
            ),
            (String::from("grants"), Value::List(items)),
            (
                String::from("compositor_available"),
                Value::Bool(self.compositor_available),
            ),
        ])
    }
}

impl RBusBridge for RaiMockBridge {
    fn list(&mut self) -> Result<Vec<String>, RBusError> {
        panic!("mcp-adapter must never enumerate raw broker services")
    }

    fn describe(&mut self, _service: &str) -> Result<ServiceDesc, RBusError> {
        panic!("mcp-adapter must never describe raw broker services")
    }

    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        self.calls.push(req.clone());
        match (req.service.as_str(), req.action.as_str()) {
            ("agent", "grants") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: self.grants_payload(),
                audit_seq: 0,
            }),
            ("agent", "session_info") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![
                    (
                        String::from("session_id"),
                        self.session_id.map_or(Value::Null, Value::U64),
                    ),
                    (String::from("state"), Value::Str(String::from("active"))),
                    (String::from("active_mission_id"), Value::Null),
                ]),
                audit_seq: 1,
            }),
            ("agent", "session_stop") => {
                // Broker stops the session and revokes all session grants immediately!
                self.grants.clear();
                self.has_session = false;
                self.session_id = None;
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(
                        String::from("state"),
                        Value::Str(String::from("stopped")),
                    )]),
                    audit_seq: 2,
                })
            }
            ("agent", "pair_request") => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(vec![
                    (String::from("prompt_id"), Value::U64(11)),
                    (
                        String::from("pairing_code"),
                        Value::Str(String::from("ABCDEF")),
                    ),
                    (String::from("recommended_poll_ms"), Value::U64(100)),
                ]),
                audit_seq: 3,
            }),
            ("agent", "pair_poll") => {
                self.pair_poll_count += 1;
                if self.pair_poll_count >= self.pair_polls_before_approve {
                    self.has_session = true;
                    self.session_id = Some(88);
                    self.grants.push(RaiGrant {
                        id: 50,
                        scope: "/work/tienda",
                        actions: ActionMask::READ | ActionMask::WRITE | ActionMask::SNAPSHOT,
                        confirmation: ConfirmationPolicy::None,
                        expires_tick: 500,
                        revoked: false,
                    });
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("resolved"), Value::Bool(true)),
                            (String::from("status"), Value::Str(String::from("approved"))),
                            (String::from("session_id"), Value::U64(88)),
                        ]),
                        audit_seq: 4,
                    })
                } else {
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("resolved"), Value::Bool(false)),
                            (String::from("status"), Value::Str(String::from("pending"))),
                        ]),
                        audit_seq: 0,
                    })
                }
            }
            ("vfs", "read") => Ok(CallResponse {
                status: Ok(()),
                new_version: Some(3),
                payload: Value::Map(vec![
                    (
                        String::from("path"),
                        Value::Str(String::from(
                            req.arg("path").and_then(Value::as_str).unwrap_or(""),
                        )),
                    ),
                    (
                        String::from("content"),
                        Value::Str(String::from("const factor = 1 + discountPct / 100;\n")),
                    ),
                    (String::from("version"), Value::U64(3)),
                ]),
                audit_seq: 10,
            }),
            ("vfs", "write") => Ok(CallResponse {
                status: Ok(()),
                new_version: Some(4),
                payload: Value::Map(vec![(String::from("version"), Value::U64(4))]),
                audit_seq: 11,
            }),
            _ => Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload: Value::Map(Vec::new()),
                audit_seq: 12,
            }),
        }
    }
}

fn parse_tool_text_body(reply_line: &str) -> (bool, JsonValue) {
    let doc = parse_json(reply_line).expect("valid JSON-RPC reply");
    let res = doc.get("result").expect("result object");
    let is_error = res
        .get("isError")
        .and_then(JsonValue::as_bool)
        .expect("isError bool");
    let text = res
        .get("content")
        .and_then(JsonValue::as_array)
        .and_then(|arr| arr.first())
        .and_then(|item| item.get("text"))
        .and_then(JsonValue::as_str)
        .expect("text content");
    (is_error, parse_json(text).expect("valid inner JSON"))
}

fn extract_tool_names(list_reply: &str) -> Vec<String> {
    parse_json(list_reply)
        .unwrap()
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(JsonValue::as_array)
        .unwrap()
        .iter()
        .filter_map(|t| t.get("name").and_then(JsonValue::as_str).map(String::from))
        .collect()
}

#[test]
fn unpaired_retains_only_3_base_tools_and_two_clients_have_zero_scope_leakage() {
    // 1. Unpaired client in progressive mode sees ONLY the 3 documented base tools.
    let mut rbus_unpaired = RaiMockBridge::new();
    let mut s_unpaired = McpSession::new();
    let init = s_unpaired.handle_line(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"agent-unpaired"},"_meta":{"io.rusticos/raiMode":"progressive"}}}"#,
        &mut rbus_unpaired,
        100,
    );
    let init_doc = parse_json(&init[0]).unwrap();
    let rai = init_doc
        .get("result")
        .and_then(|r| r.get("_meta"))
        .and_then(|m| m.get("io.rusticos/rai"))
        .expect("rai summary attached");
    assert_eq!(
        rai.get("rai_version").and_then(JsonValue::as_str),
        Some(RAI_PROTOCOL_VERSION)
    );
    assert_eq!(
        rai.get("state").and_then(JsonValue::as_str),
        Some("unpaired")
    );
    assert_eq!(
        rai.get("advisory_only").and_then(JsonValue::as_bool),
        Some(true)
    );
    assert!(serialize_json(rai).len() <= MAX_RAI_SESSION_SUMMARY_BYTES);

    let list_unpaired = s_unpaired.handle_line(
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        &mut rbus_unpaired,
        101,
    );
    assert_eq!(
        extract_tool_names(&list_unpaired[0]),
        vec!["session_info", "permission_request", "permission_wait"]
    );

    // Unpaired client calling action_discover or action_schema is denied cleanly!
    let probe = s_unpaired.handle_line(
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"action_discover","arguments":{"query":"edit files"}}}"#,
        &mut rbus_unpaired,
        102,
    );
    let (is_err, body) = parse_tool_text_body(&probe[0]);
    assert!(is_err);
    assert_eq!(
        body.get("error").and_then(JsonValue::as_str),
        Some("unpaired")
    );
    assert!(
        body.get("recovery_hint")
            .and_then(JsonValue::as_str)
            .is_some()
    );

    // 2. Two independent clients with different workspace scopes have ZERO cross-leakage.
    let mut rbus_a = RaiMockBridge::new();
    rbus_a.has_session = true;
    rbus_a.session_id = Some(1);
    rbus_a.grants.push(RaiGrant {
        id: 1,
        scope: "/work/alpha",
        actions: ActionMask::READ | ActionMask::WRITE,
        confirmation: ConfirmationPolicy::None,
        expires_tick: 50_000,
        revoked: false,
    });
    let mut rbus_b = RaiMockBridge::new();
    rbus_b.has_session = true;
    rbus_b.session_id = Some(2);
    rbus_b.grants.push(RaiGrant {
        id: 2,
        scope: "/work/beta",
        actions: ActionMask::READ,
        confirmation: ConfirmationPolicy::None,
        expires_tick: 60_000,
        revoked: false,
    });

    let mut sa = McpSession::new();
    let mut sb = McpSession::new();
    let reply_a = sa.handle_line(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"_meta":{"io.rusticos/raiMode":"progressive"}}}"#,
        &mut rbus_a,
        100,
    );
    let reply_b = sb.handle_line(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"_meta":{"io.rusticos/raiMode":"progressive"}}}"#,
        &mut rbus_b,
        100,
    );
    assert!(reply_a[0].contains("/work/alpha"));
    assert!(!reply_a[0].contains("/work/beta"));
    assert!(reply_b[0].contains("/work/beta"));
    assert!(!reply_b[0].contains("/work/alpha"));
    assert!(reply_a[0].contains("\"state\":\"paired\""));
    assert!(reply_b[0].contains("\"state\":\"restricted\""));
}

#[test]
fn fresh_paired_client_identifies_workspace_from_summary_and_acts_immediately() {
    let mut rbus = RaiMockBridge::with_full_cart_grants();
    let mut session = McpSession::new();

    // Cold-start `server/discover` with `raiMode: "progressive"` delivers compact summary.
    let disc = session.handle_line(
        r#"{"jsonrpc":"2.0","id":"d1","method":"server/discover","params":{"protocolVersion":"2026-07-28","_meta":{"io.modelcontextprotocol/clientInfo":{"name":"claude-code","version":"2.1"},"io.rusticos/raiMode":"progressive"}}}"#,
        &mut rbus,
        100,
    );
    let doc = parse_json(&disc[0]).unwrap();
    let rai = doc
        .get("result")
        .and_then(|r| r.get("_meta"))
        .and_then(|m| m.get("io.rusticos/rai"))
        .expect("rai metadata in server/discover");
    assert!(serialize_json(rai).len() <= MAX_RAI_SESSION_SUMMARY_BYTES);
    assert_eq!(rai.get("state").and_then(JsonValue::as_str), Some("paired"));
    assert_eq!(
        rai.get("execution_backend").and_then(JsonValue::as_str),
        Some("wasm")
    );
    let ws = rai
        .get("workspaces")
        .and_then(JsonValue::as_array)
        .expect("workspaces array");
    assert_eq!(ws.len(), 1);
    assert_eq!(ws[0].get("ref").and_then(JsonValue::as_str), Some("ws_0"));
    assert_eq!(
        ws[0].get("scope").and_then(JsonValue::as_str),
        Some("/work/tienda")
    );

    // Client knows its authorized workspace immediately and performs a valid operation directly!
    let read_reply = session.handle_line(
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fs_read","arguments":{"path":"/work/tienda/cart.js"}}}"#,
        &mut rbus,
        105,
    );
    let (is_err, body) = parse_tool_text_body(&read_reply[0]);
    assert!(!is_err);
    assert_eq!(body.get("ok").and_then(JsonValue::as_bool), Some(true));
    assert!(
        rbus.calls
            .iter()
            .any(|c| c.service == "vfs" && c.action == "read")
    );
}

#[test]
fn expired_grant_between_discovery_and_invocation_rejects_refreshes_revision_and_never_revives() {
    let mut rbus = RaiMockBridge::new();
    rbus.compositor_available = true;
    rbus.pair_polls_before_approve = 1;

    let mut session = McpSession::new();
    // Pair via `initialize` with `requestedScope` + `raiMode: "progressive"` (grant expires at tick 500).
    let start = session.handle_line(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"claude-code"},"_meta":{"io.rusticos/requestedScope":"/work/tienda","io.rusticos/raiMode":"progressive"}}}"#,
        &mut rbus,
        100,
    );
    assert!(start.is_empty());
    assert!(session.has_pending_work());

    let approved = session.poll_pending(&mut rbus, 120);
    assert_eq!(approved.len(), 1);
    let rev_live = parse_json(&approved[0])
        .unwrap()
        .get("result")
        .and_then(|r| r.get("_meta"))
        .and_then(|m| m.get("io.rusticos/rai"))
        .and_then(|v| v.get("session_revision"))
        .and_then(JsonValue::as_str)
        .map(String::from)
        .expect("initial paired session_revision");

    // Verify paired progressive `tools/list` exposes the 5 compact bootstrap tools while live.
    let list_live = session.handle_line(
        r#"{"jsonrpc":"2.0","id":10,"method":"tools/list"}"#,
        &mut rbus,
        125,
    );
    assert_eq!(
        extract_tool_names(&list_live[0]),
        vec![
            "session_info",
            "action_discover",
            "action_schema",
            "permission_request",
            "permission_wait",
        ]
    );

    // Advance past grant expiry (500) -> calling fs_read MUST be rejected before touching vfs!
    rbus.now_tick = 600;
    rbus.calls.clear();
    let call_after_expiry = session.handle_line(
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fs_read","arguments":{"path":"/work/tienda/cart.js"}}}"#,
        &mut rbus,
        600,
    );
    let (is_err, body) = parse_tool_text_body(&call_after_expiry[0]);
    assert!(is_err);
    assert_eq!(
        body.get("error").and_then(JsonValue::as_str),
        Some("expired")
    );
    assert!(
        !rbus.calls.iter().any(|c| c.service == "vfs"),
        "expired grant must never dispatch to vfs"
    );

    let refreshed_rai = body
        .get("rai_session")
        .expect("refreshed rai_session in expired error");
    assert_eq!(
        refreshed_rai.get("state").and_then(JsonValue::as_str),
        Some("expired")
    );
    let rev_expired = refreshed_rai
        .get("session_revision")
        .and_then(JsonValue::as_str)
        .expect("refreshed session_revision");
    assert_ne!(rev_expired, rev_live);

    // `action_discover` after expiry also fails closed with `expired`!
    let disc_exp = session.handle_line(
        r#"{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"action_discover","arguments":{"query":"search"}}}"#,
        &mut rbus,
        600,
    );
    let (disc_err, disc_body) = parse_tool_text_body(&disc_exp[0]);
    assert!(disc_err);
    assert_eq!(
        disc_body.get("error").and_then(JsonValue::as_str),
        Some("expired")
    );

    // tools/list immediately collapses back to the 3 base tools.
    let list_exp = session.handle_line(
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
        &mut rbus,
        601,
    );
    assert_eq!(
        extract_tool_names(&list_exp[0]),
        vec!["session_info", "permission_request", "permission_wait"]
    );

    // Disconnect + reconnect MUST stop the broker session and revive 0 permissions!
    session.on_disconnect(&mut rbus);
    assert!(
        rbus.calls
            .iter()
            .any(|c| c.service == "agent" && c.action == "session_stop")
    );
    let reinit = session.handle_line(
        r#"{"jsonrpc":"2.0","id":4,"method":"initialize","params":{"_meta":{"io.rusticos/raiMode":"progressive"}}}"#,
        &mut rbus,
        700,
    );
    let re_rai = parse_json(&reinit[0])
        .unwrap()
        .get("result")
        .and_then(|r| r.get("_meta"))
        .and_then(|m| m.get("io.rusticos/rai"))
        .unwrap()
        .clone();
    assert_eq!(
        re_rai.get("state").and_then(JsonValue::as_str),
        Some("unpaired")
    );
    assert_eq!(
        re_rai
            .get("workspaces")
            .and_then(JsonValue::as_array)
            .map(<[JsonValue]>::len),
        Some(0)
    );
    let relist = session.handle_line(
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/list"}"#,
        &mut rbus,
        701,
    );
    assert_eq!(
        extract_tool_names(&relist[0]),
        vec!["session_info", "permission_request", "permission_wait"]
    );
}

#[test]
fn cart_workflow_progressive_discovery_and_wire_byte_savings_vs_classic_20_tools() {
    let mut rbus_prog = RaiMockBridge::with_full_cart_grants();
    let mut prog_session = McpSession::new();
    let _ = prog_session.handle_line(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"_meta":{"io.rusticos/raiMode":"progressive"}}}"#,
        &mut rbus_prog,
        100,
    );

    let prog_list = prog_session.handle_line(
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        &mut rbus_prog,
        101,
    );
    assert_eq!(
        extract_tool_names(&prog_list[0]),
        vec![
            "session_info",
            "action_discover",
            "action_schema",
            "permission_request",
            "permission_wait",
        ]
    );

    // Classic session with exact same full grants for apples-to-apples wire-byte comparison!
    let mut rbus_classic = RaiMockBridge::with_full_cart_grants();
    let mut classic_session = McpSession::new();
    let _ = classic_session.handle_line(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}"#,
        &mut rbus_classic,
        100,
    );
    let classic_list = classic_session.handle_line(
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        &mut rbus_classic,
        101,
    );
    assert_eq!(extract_tool_names(&classic_list[0]).len(), 20);

    let prog_bootstrap_bytes = prog_list[0].len();
    let classic_full_bytes = classic_list[0].len();
    assert!(
        prog_bootstrap_bytes < classic_full_bytes / 2,
        "progressive bootstrap ({prog_bootstrap_bytes} B) should be <50% of full 20-tool list ({classic_full_bytes} B)"
    );

    // Discover actions for cart-test workflow.
    let disc = prog_session.handle_line(
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"action_discover","arguments":{"query":"search edit test cart","limit":10}}}"#,
        &mut rbus_prog,
        102,
    );
    let (is_err, disc_body) = parse_tool_text_body(&disc[0]);
    assert!(!is_err);
    let items = disc_body
        .get("payload")
        .and_then(|p| p.get("items"))
        .and_then(JsonValue::as_array)
        .expect("discovered items");
    let found_ids: Vec<&str> = items
        .iter()
        .filter_map(|i| i.get("action_id").and_then(JsonValue::as_str))
        .collect();
    for needed in [
        "files.search",
        "files.read",
        "files.edit",
        "mission.open",
        "mission.diff",
        "mission.submit",
        "runs.start",
        "runs.wait",
    ] {
        assert!(
            found_ids.contains(&needed),
            "missing {needed} in {found_ids:?}"
        );
    }
    for unrelated in [
        "files.delete",
        "files.move",
        "mission.abandon",
        "runs.cancel",
    ] {
        assert!(!found_ids.contains(&unrelated));
    }

    // Expand ONLY W1 schemas (`files.search`, `files.read`) and measure wire bytes!
    let expand_w1 = prog_session.handle_line(
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"action_schema","arguments":{"action_ids":["files.search","files.read"]}}}"#,
        &mut rbus_prog,
        103,
    );
    let (exp_err, exp_body) = parse_tool_text_body(&expand_w1[0]);
    assert!(!exp_err);
    let expanded = exp_body
        .get("payload")
        .and_then(|p| p.get("actions"))
        .and_then(JsonValue::as_array)
        .unwrap();
    assert_eq!(expanded.len(), 2);
    assert!(expanded[0].get("inputSchema").is_some());
    assert!(expanded[1].get("inputSchema").is_some());
    assert!(
        prog_bootstrap_bytes + expand_w1[0].len() < classic_full_bytes,
        "progressive bootstrap + W1 expanded schemas ({}) should remain well below classic 20-tool list ({})",
        prog_bootstrap_bytes + expand_w1[0].len(),
        classic_full_bytes
    );

    // Expand full 8-action cart workflow (all <= 8 per call).
    let expand_cart = prog_session.handle_line(
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"action_schema","arguments":{"action_ids":["files.search","files.read","files.edit","mission.open","mission.diff","mission.submit","runs.start","runs.wait"]}}}"#,
        &mut rbus_prog,
        104,
    );
    let (cart_err, cart_body) = parse_tool_text_body(&expand_cart[0]);
    assert!(!cart_err);
    let cart_actions = cart_body
        .get("payload")
        .and_then(|p| p.get("actions"))
        .and_then(JsonValue::as_array)
        .unwrap();
    assert_eq!(cart_actions.len(), 8);
    assert!(cart_actions.iter().all(
        |a| a.get("status").and_then(JsonValue::as_str) == Some("ok")
            && a.get("inputSchema").is_some()
    ));
}

#[test]
fn stale_and_removed_handler_revisions_fail_closed_without_invoking_wrong_tool() {
    static UPDATED_EDIT_CATALOG: [RaiActionDescriptor; 1] = [RaiActionDescriptor {
        action_id: "files.edit",
        tool_name: Some("fs_edit"),
        group: Some(ToolGroup::Files),
        summary: "Handler v2 updated edit contract.",
        effect_class: EffectClass::StagedWrite,
        execution_domain: ExecutionDomain::VfsCow,
        keywords: &["edit"],
        unsupported_reason: None,
    }];
    static REMOVED_CATALOG: [RaiActionDescriptor; 0] = [];

    let mut rbus = RaiMockBridge::with_full_cart_grants();
    let mut session = McpSession::new();
    let _ = session.handle_line(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"_meta":{"io.rusticos/raiMode":"progressive"}}}"#,
        &mut rbus,
        100,
    );

    let old_rev = descriptor_revision(find_action_descriptor("files.edit").unwrap());
    let new_rev = descriptor_revision(&UPDATED_EDIT_CATALOG[0]);
    assert_ne!(old_rev, new_rev);

    // 1. Handler updated -> stale `_rai_revision` rejects WITHOUT calling vfs!
    session.set_rai_catalog_override(Some(&UPDATED_EDIT_CATALOG));
    rbus.calls.clear();
    let stale_call = session.handle_line(
        &format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"fs_edit","arguments":{{"path":"/work/tienda/cart.js","old_text":"a","new_text":"b","_rai_revision":"{old_rev}"}}}}}}"#
        ),
        &mut rbus,
        101,
    );
    let (is_err, body) = parse_tool_text_body(&stale_call[0]);
    assert!(is_err);
    assert_eq!(
        body.get("error").and_then(JsonValue::as_str),
        Some("stale_descriptor")
    );
    assert_eq!(
        body.get("current_revision").and_then(JsonValue::as_str),
        Some(new_rev.as_str())
    );
    assert!(
        body.get("recovery_hint")
            .and_then(JsonValue::as_str)
            .is_some()
    );
    assert!(
        rbus.calls.is_empty(),
        "stale descriptor rejection must not invoke any broker service"
    );

    // 2. Handler removed -> calling with `_rai_revision` returns `handler_unavailable` without execution.
    session.set_rai_catalog_override(Some(&REMOVED_CATALOG));
    let removed_call = session.handle_line(
        &format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"fs_edit","arguments":{{"path":"/work/tienda/cart.js","old_text":"a","new_text":"b","_rai_revision":"{new_rev}"}}}}}}"#
        ),
        &mut rbus,
        102,
    );
    let (rem_err, rem_body) = parse_tool_text_body(&removed_call[0]);
    assert!(rem_err);
    assert_eq!(
        rem_body.get("error").and_then(JsonValue::as_str),
        Some("handler_unavailable")
    );
    assert!(
        rem_body
            .get("recovery_hint")
            .and_then(JsonValue::as_str)
            .is_some()
    );
    assert!(rbus.calls.is_empty());
}

#[test]
fn ambiguous_empty_oversized_queries_and_classic_mcp_fallback_behave_cleanly() {
    let mut rbus = RaiMockBridge::new();
    rbus.has_session = true;
    rbus.session_id = Some(60);
    rbus.grants.push(RaiGrant {
        id: 1,
        scope: "/work/tienda",
        actions: ActionMask::READ,
        confirmation: ConfirmationPolicy::Required,
        expires_tick: 50_000,
        revoked: false,
    });

    let mut session = McpSession::new();
    let _ = session.handle_line(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"_meta":{"io.rusticos/raiMode":"progressive"}}}"#,
        &mut rbus,
        100,
    );

    // 1. Empty query recovers cleanly with ambiguous=true without broadening access.
    let empty = session.handle_line(
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"action_discover","arguments":{}}}"#,
        &mut rbus,
        101,
    );
    let (e_err, e_body) = parse_tool_text_body(&empty[0]);
    assert!(!e_err);
    let e_payload = e_body.get("payload").unwrap();
    assert_eq!(
        e_payload.get("ambiguous").and_then(JsonValue::as_bool),
        Some(true)
    );
    assert!(
        e_payload
            .get("clarification_hint")
            .and_then(JsonValue::as_str)
            .is_some()
    );
    let e_items = e_payload
        .get("items")
        .and_then(JsonValue::as_array)
        .unwrap();
    assert!(e_items.iter().all(|i| {
        i.get("action_id").and_then(JsonValue::as_str) != Some("files.edit")
            && i.get("action_id").and_then(JsonValue::as_str) != Some("runs.start")
    }));
    // Confirmation flag is NEVER hidden on files.* items!
    let fs_read_item = e_items
        .iter()
        .find(|i| i.get("action_id").and_then(JsonValue::as_str) == Some("files.read"))
        .expect("files.read present");
    assert_eq!(
        fs_read_item
            .get("confirmation_required")
            .and_then(JsonValue::as_bool),
        Some(true)
    );

    // 2. Ambiguous vague query recovers cleanly without broadening access.
    let ambig = session.handle_line(
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"action_discover","arguments":{"query":"do something vaguely helpful"}}}"#,
        &mut rbus,
        102,
    );
    let (a_err, a_body) = parse_tool_text_body(&ambig[0]);
    assert!(!a_err);
    assert_eq!(
        a_body
            .get("payload")
            .and_then(|p| p.get("ambiguous"))
            .and_then(JsonValue::as_bool),
        Some(true)
    );

    // 3. Oversized (>512 B) query returns structured `query_too_large` error with recovery hint.
    let big = "x".repeat(MAX_DISCOVER_QUERY_BYTES + 1);
    let oversized = session.handle_line(
        &format!(
            r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"action_discover","arguments":{{"query":"{big}"}}}}}}"#
        ),
        &mut rbus,
        103,
    );
    let (o_err, o_body) = parse_tool_text_body(&oversized[0]);
    assert!(o_err);
    assert_eq!(
        o_body.get("error").and_then(JsonValue::as_str),
        Some("query_too_large")
    );
    assert!(
        o_body
            .get("recovery_hint")
            .and_then(JsonValue::as_str)
            .is_some()
    );

    // 4. Classic MCP fallback without `_meta["io.rusticos/raiMode"]`: 100% classic output!
    let mut rbus_classic = RaiMockBridge::with_full_cart_grants();
    let mut classic = McpSession::new();
    let c_init = classic.handle_line(
        r#"{"jsonrpc":"2.0","id":10,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"classic-client"}}}"#,
        &mut rbus_classic,
        100,
    );
    let c_init_doc = parse_json(&c_init[0]).unwrap();
    assert!(
        c_init_doc
            .get("result")
            .and_then(|r| r.get("_meta"))
            .is_none(),
        "classic initialize must NOT emit _meta"
    );
    let c_disc = classic.handle_line(
        r#"{"jsonrpc":"2.0","id":11,"method":"server/discover","params":{"protocolVersion":"2026-07-28"}}"#,
        &mut rbus_classic,
        101,
    );
    let c_disc_doc = parse_json(&c_disc[0]).unwrap();
    assert!(
        c_disc_doc
            .get("result")
            .and_then(|r| r.get("_meta"))
            .and_then(|m| m.get("io.rusticos/rai"))
            .is_none(),
        "classic server/discover must NOT emit io.rusticos/rai"
    );
    let c_list = classic.handle_line(
        r#"{"jsonrpc":"2.0","id":12,"method":"tools/list"}"#,
        &mut rbus_classic,
        102,
    );
    let c_names = extract_tool_names(&c_list[0]);
    assert_eq!(c_names.len(), 20);
    assert!(!c_names.contains(&String::from("action_discover")));
    assert!(!c_names.contains(&String::from("action_schema")));
}
