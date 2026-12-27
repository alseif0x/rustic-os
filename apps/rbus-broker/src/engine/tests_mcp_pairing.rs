// SPDX-License-Identifier: Apache-2.0
//! Host unit tests for `agent.grants`, Trusted System Prompt external agent pairing
//! (`agent.pair_request`, `agent.pair_poll`, `agent.pair_cancel`), and `approval.request`.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;

use rustic_rbus::{
    ActionMask, AutonomyMode, CallRequest, ConfirmationPolicy, GrantIssuePayload, RBusError,
    ResourceScope, SubjectId, Value,
};

use super::mock_fs::MockFs;
use super::tests_core::{ADMIN, AGENT, vfs_read_req};
use super::*;
use crate::agent_pairing_ops::MANDATORY_EXTERNAL_EGRESS_WARNING;
use crate::ui_client::{
    CursorInfo, UiBackend, UiCallError, UiCapture, UiEvent, UiInfo, UiNode, UiSceneCmd,
    UiSceneResult, UiTrustedPromptDismissed, UiTrustedPromptPoll, UiTrustedPromptRequest,
    UiTrustedPromptShown, UiWindowSummary,
};

const OTHER_AGENT: CallerContext = CallerContext {
    subject: SubjectId::new(BOOT_GEN, 9),
    is_admin: false,
};

struct PairingMockUi {
    last_request: alloc::rc::Rc<RefCell<Option<UiTrustedPromptRequest>>>,
    next_poll: alloc::rc::Rc<RefCell<UiTrustedPromptPoll>>,
    dismissed: alloc::rc::Rc<RefCell<Vec<u64>>>,
    next_id: u64,
}

struct PairingUiHandles {
    last_request: alloc::rc::Rc<RefCell<Option<UiTrustedPromptRequest>>>,
    next_poll: alloc::rc::Rc<RefCell<UiTrustedPromptPoll>>,
    dismissed: alloc::rc::Rc<RefCell<Vec<u64>>>,
}

impl PairingMockUi {
    fn new() -> (Self, PairingUiHandles) {
        let last = alloc::rc::Rc::new(RefCell::new(None));
        let poll = alloc::rc::Rc::new(RefCell::new(UiTrustedPromptPoll {
            active: true,
            active_prompt_id: 1,
            armed: false,
            remaining_arming_ms: 800,
            has_decision: false,
            decision_prompt_id: 0,
            decision_code: 0,
        }));
        let dismissed = alloc::rc::Rc::new(RefCell::new(Vec::new()));
        (
            Self {
                last_request: last.clone(),
                next_poll: poll.clone(),
                dismissed: dismissed.clone(),
                next_id: 1,
            },
            PairingUiHandles {
                last_request: last,
                next_poll: poll,
                dismissed,
            },
        )
    }
}

impl UiBackend for PairingMockUi {
    fn info(&mut self) -> Result<UiInfo, UiCallError> {
        Err(UiCallError::new(RBusError::Unsupported, "unused"))
    }

    fn list_windows(&mut self) -> Result<Vec<UiWindowSummary>, UiCallError> {
        Ok(Vec::new())
    }

    fn open_window(
        &mut self,
        _: u64,
        _: &str,
        _: i32,
        _: i32,
        _: u32,
        _: u32,
    ) -> Result<u32, UiCallError> {
        Err(UiCallError::new(RBusError::Unsupported, "unused"))
    }
    fn activate_window(&mut self, _: u32) -> Result<(), UiCallError> {
        Err(UiCallError::new(RBusError::Unsupported, "unused"))
    }
    fn close_window(&mut self, _: u32, _: u64, _: bool) -> Result<(), UiCallError> {
        Err(UiCallError::new(RBusError::Unsupported, "unused"))
    }
    fn set_scene(
        &mut self,
        _: u32,
        _: u64,
        _: bool,
        _: &[UiNode],
        _: &[UiSceneCmd],
    ) -> Result<UiSceneResult, UiCallError> {
        Err(UiCallError::new(RBusError::Unsupported, "unused"))
    }
    fn get_tree(&mut self, _: u32) -> Result<Vec<UiNode>, UiCallError> {
        Err(UiCallError::new(RBusError::Unsupported, "unused"))
    }
    fn dispatch_action(&mut self, _: u32, _: u32, _: &str, _: &str) -> Result<u64, UiCallError> {
        Err(UiCallError::new(RBusError::Unsupported, "unused"))
    }
    fn poll_event(&mut self, _: u32, _: u64, _: bool) -> Result<UiEvent, UiCallError> {
        Err(UiCallError::new(RBusError::Unsupported, "unused"))
    }
    fn capture(
        &mut self,
        _: u32,
        _: i32,
        _: i32,
        _: u32,
        _: u32,
        _: i32,
        _: i32,
        _: u32,
        _: u32,
    ) -> Result<UiCapture, UiCallError> {
        Err(UiCallError::new(RBusError::Unsupported, "unused"))
    }
    fn cursor(&mut self) -> Result<CursorInfo, UiCallError> {
        Err(UiCallError::new(RBusError::Unsupported, "unused"))
    }
    fn resize_window(&mut self, _: u32, _: u32, _: u32) -> Result<(u32, u32), UiCallError> {
        Err(UiCallError::new(RBusError::Unsupported, "unused"))
    }
    fn poll_launch(&mut self) -> Result<Option<String>, UiCallError> {
        Ok(None)
    }
    fn clipboard_set(&mut self, _: &str) -> Result<u64, UiCallError> {
        Err(UiCallError::new(RBusError::Unsupported, "unused"))
    }
    fn clipboard_get(&mut self) -> Result<String, UiCallError> {
        Err(UiCallError::new(RBusError::Unsupported, "unused"))
    }
    fn present_surface(
        &mut self,
        _: u32,
        _: u64,
        _: bool,
        _: u32,
        _: u32,
        _: u32,
        _: u32,
        _: &[u8],
    ) -> Result<u64, UiCallError> {
        Err(UiCallError::new(RBusError::Unsupported, "unused"))
    }
    fn keymap(&mut self, _: Option<&str>) -> Result<String, UiCallError> {
        Ok(String::from("us"))
    }

    fn trusted_prompt_show(
        &mut self,
        req: &UiTrustedPromptRequest,
    ) -> Result<UiTrustedPromptShown, UiCallError> {
        let _ = crate::ui_client::encode_trusted_prompt_payload(req)?;
        let id = self.next_id;
        self.next_id += 1;
        *self.last_request.borrow_mut() = Some(req.clone());
        {
            let mut p = self.next_poll.borrow_mut();
            p.active = true;
            p.active_prompt_id = id;
            p.has_decision = false;
            p.decision_prompt_id = 0;
            p.decision_code = 0;
        }
        Ok(UiTrustedPromptShown {
            prompt_id: id,
            created_ms: req.created_ms,
            blits: 1,
        })
    }

    fn trusted_prompt_poll(&mut self) -> Result<UiTrustedPromptPoll, UiCallError> {
        Ok(*self.next_poll.borrow())
    }

    fn trusted_prompt_dismiss(
        &mut self,
        prompt_id: u64,
    ) -> Result<UiTrustedPromptDismissed, UiCallError> {
        self.dismissed.borrow_mut().push(prompt_id);
        let mut p = self.next_poll.borrow_mut();
        p.active = false;
        p.active_prompt_id = 0;
        Ok(UiTrustedPromptDismissed {
            dismissed: true,
            prompt_id,
            blits: 1,
        })
    }
}

fn call(service: &str, action: &str, args: &[(&str, Value)]) -> CallRequest {
    CallRequest {
        service: String::from(service),
        action: String::from(action),
        resource: alloc::format!("service:{service}"),
        args: args
            .iter()
            .map(|(k, v)| (String::from(*k), v.clone()))
            .collect(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

#[test]
fn agent_grants_returns_only_callers_own_live_grants() {
    let mut fs = MockFs::new();
    fs.seed_file("/work/alpha/doc.txt", b"hello\n");
    let mut engine = BrokerEngine::new(fs);

    engine
        .handle_grant_issue(
            ADMIN,
            GrantIssuePayload {
                subject: AGENT.subject,
                scope: ResourceScope::workspace("/work/alpha").unwrap(),
                actions: ActionMask::READ | ActionMask::WRITE,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: Some(500),
                snapshot_name: None,
            },
            10,
        )
        .unwrap();
    engine
        .handle_grant_issue(
            ADMIN,
            GrantIssuePayload {
                subject: OTHER_AGENT.subject,
                scope: ResourceScope::workspace("/work/beta").unwrap(),
                actions: ActionMask::READ,
                autonomy: AutonomyMode::Delegated,
                confirmation: ConfirmationPolicy::None,
                expires_tick: Some(500),
                snapshot_name: None,
            },
            11,
        )
        .unwrap();

    // AGENT sees only its own /work/alpha grant, never OTHER_AGENT's /work/beta grant.
    let resp = engine.handle_call(AGENT, &call("agent", "grants", &[]), 100);
    assert_eq!(resp.status, Ok(()));
    assert_eq!(
        resp.payload.get("now_tick").and_then(Value::as_u64),
        Some(100)
    );
    assert_eq!(
        resp.payload
            .get("compositor_available")
            .and_then(Value::as_bool),
        Some(false)
    );
    let Value::List(grants) = resp.payload.get("grants").unwrap() else {
        panic!("expected grants list");
    };
    assert_eq!(grants.len(), 1);
    assert_eq!(
        grants[0].get("scope").and_then(Value::as_str),
        Some("/work/alpha")
    );

    // After expiry, AGENT sees 0 live grants.
    let expired = engine.handle_call(AGENT, &call("agent", "grants", &[]), 500);
    assert_eq!(
        expired.payload.get("active_grants").and_then(Value::as_u64),
        Some(0)
    );
}

#[test]
fn pairing_trusted_prompt_enforces_warning_headless_mode_approval_denial_and_single_session() {
    let mut fs = MockFs::new();
    fs.seed_file("/work/tienda/app.js", b"console.log('ok');\n");
    let mut engine = BrokerEngine::new(fs);

    // 1. Headless mode (no compositor) fails cleanly with Unsupported/ui_unavailable without blocking.
    let headless = engine.handle_call(
        AGENT,
        &call(
            "agent",
            "pair_request",
            &[
                ("client_name", Value::Str(String::from("Claude Code"))),
                ("scope", Value::Str(String::from("/work/tienda"))),
            ],
        ),
        20,
    );
    assert_eq!(headless.status, Err(RBusError::Unsupported));

    // Attach compositor UI backend.
    let (mock_ui, handles) = PairingMockUi::new();
    let (last_req, next_poll, dismissed) =
        (handles.last_request, handles.next_poll, handles.dismissed);
    engine.attach_ui(Box::new(mock_ui));

    // 2. Forbidden scopes (/vault, /etc) are refused immediately.
    let bad_scope = engine.handle_call(
        AGENT,
        &call(
            "agent",
            "pair_request",
            &[
                ("client_name", Value::Str(String::from("Claude Code"))),
                ("scope", Value::Str(String::from("/vault"))),
            ],
        ),
        25,
    );
    assert_eq!(bad_scope.status, Err(RBusError::Denied));

    // 3. Valid pairing request displays Trusted System Prompt with client name, 6-char code,
    // requested folder, and mandatory external-egress warning.
    let pair = engine.handle_call(
        AGENT,
        &call(
            "agent",
            "pair_request",
            &[
                ("client_name", Value::Str(String::from("Claude Code"))),
                ("scope", Value::Str(String::from("/work/tienda"))),
                ("pairing_code", Value::Str(String::from("AB12CD"))),
                ("ttl_ms", Value::U64(60_000)),
            ],
        ),
        30,
    );
    assert_eq!(pair.status, Ok(()));
    let prompt_id = pair
        .payload
        .get("prompt_id")
        .and_then(Value::as_u64)
        .unwrap();
    assert_eq!(
        pair.payload.get("pairing_code").and_then(Value::as_str),
        Some("AB12CD")
    );
    assert_eq!(
        pair.payload.get("warning").and_then(Value::as_str),
        Some(MANDATORY_EXTERNAL_EGRESS_WARNING)
    );

    let shown = last_req.borrow().clone().expect("trusted prompt shown");
    assert_eq!(shown.kind, 1);
    assert_eq!(shown.actor, "Claude Code");
    assert_eq!(shown.digest_short, "AB12CD");
    assert!(shown.detail_lines.iter().any(|l| l.contains("Claude Code")));
    assert!(shown.detail_lines.iter().any(|l| l.contains("AB12CD")));
    assert!(
        shown
            .detail_lines
            .iter()
            .any(|l| l.contains("/work/tienda"))
    );
    assert!(
        shown
            .detail_lines
            .iter()
            .any(|l| l == MANDATORY_EXTERNAL_EGRESS_WARNING)
    );

    // 4. While pending, poll returns resolved=false and skips audit spam; another subject is blocked.
    let pending = engine.handle_call(
        AGENT,
        &call(
            "agent",
            "pair_poll",
            &[("prompt_id", Value::U64(prompt_id))],
        ),
        35,
    );
    assert_eq!(pending.status, Ok(()));
    assert_eq!(
        pending.payload.get("resolved").and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(pending.audit_seq, 0);

    let concurrent = engine.handle_call(
        OTHER_AGENT,
        &call(
            "agent",
            "pair_request",
            &[
                ("client_name", Value::Str(String::from("Codex"))),
                ("scope", Value::Str(String::from("/work/tienda"))),
            ],
        ),
        36,
    );
    assert_eq!(concurrent.status, Err(RBusError::Conflict));

    // 5. Human cancels via pair_cancel -> dismisses prompt cleanly.
    let cancelled = engine.handle_call(
        AGENT,
        &call(
            "agent",
            "pair_cancel",
            &[("prompt_id", Value::U64(prompt_id))],
        ),
        38,
    );
    assert_eq!(cancelled.status, Ok(()));
    assert_eq!(*dismissed.borrow(), vec![prompt_id]);

    // 6. Re-request and simulate human hardware approval -> session & scoped grants open!
    let pair2 = engine.handle_call(
        AGENT,
        &call(
            "agent",
            "pair_request",
            &[
                ("client_name", Value::Str(String::from("Claude Code"))),
                ("scope", Value::Str(String::from("/work/tienda"))),
                ("ttl_ms", Value::U64(60_000)),
            ],
        ),
        40,
    );
    assert_eq!(pair2.status, Ok(()));
    let prompt2 = pair2
        .payload
        .get("prompt_id")
        .and_then(Value::as_u64)
        .unwrap();
    {
        let mut p = next_poll.borrow_mut();
        p.active = false;
        p.has_decision = true;
        p.decision_prompt_id = prompt2;
        p.decision_code = 1; // approved
    }
    let approved = engine.handle_call(
        AGENT,
        &call("agent", "pair_poll", &[("prompt_id", Value::U64(prompt2))]),
        50,
    );
    assert_eq!(approved.status, Ok(()));
    assert_eq!(
        approved.payload.get("resolved").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        approved.payload.get("status").and_then(Value::as_str),
        Some("approved")
    );
    assert!(
        approved
            .payload
            .get("session_id")
            .and_then(Value::as_u64)
            .is_some()
    );

    // Agent can now read inside /work/tienda, and another external MCP agent cannot pair concurrently.
    assert_eq!(
        engine
            .handle_call(AGENT, &vfs_read_req("/work/tienda/app.js"), 55)
            .status,
        Ok(())
    );
    let second = engine.handle_call(
        OTHER_AGENT,
        &call(
            "agent",
            "pair_request",
            &[
                ("client_name", Value::Str(String::from("Codex"))),
                ("scope", Value::Str(String::from("/work/tienda"))),
            ],
        ),
        56,
    );
    assert_eq!(second.status, Err(RBusError::Conflict));
}

#[test]
fn approval_request_queues_pollable_ticket_with_untrusted_reason_and_quota() {
    let mut engine = BrokerEngine::new(MockFs::new());

    // Submit explicit egress permission request.
    let req = call(
        "approval",
        "request",
        &[
            ("kind", Value::Str(String::from("egress"))),
            ("resource", Value::Str(String::from("api.example.com:443"))),
            ("action", Value::Str(String::from("https_get"))),
            ("reason", Value::Str(String::from("download API schema"))),
        ],
    );
    let resp = engine.handle_call(AGENT, &req, 100);
    assert_eq!(resp.status, Ok(()));
    let id = resp
        .payload
        .get("approval_id")
        .and_then(Value::as_u64)
        .unwrap();
    assert_eq!(
        resp.payload.get("status").and_then(Value::as_str),
        Some("pending")
    );
    assert_eq!(
        resp.payload.get("agent_reason").and_then(Value::as_str),
        Some("download API schema")
    );

    // Owner polls approval.wait -> pending.
    let wait1 = engine.handle_call(
        AGENT,
        &call("approval", "wait", &[("id", Value::U64(id))]),
        105,
    );
    assert_eq!(wait1.status, Ok(()));
    assert_eq!(
        wait1.payload.get("resolved").and_then(Value::as_bool),
        Some(false)
    );

    // Human denies with comment -> approval.wait resolves immediately with comment.
    let deny = engine.handle_call(
        ADMIN,
        &call(
            "approval",
            "deny",
            &[
                ("id", Value::U64(id)),
                ("comment", Value::Str(String::from("no external egress"))),
            ],
        ),
        110,
    );
    assert_eq!(deny.status, Ok(()));
    let wait2 = engine.handle_call(
        AGENT,
        &call("approval", "wait", &[("id", Value::U64(id))]),
        111,
    );
    assert_eq!(
        wait2.payload.get("resolved").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        wait2.payload.get("decision").and_then(Value::as_str),
        Some("deny")
    );
    assert_eq!(
        wait2.payload.get("comment").and_then(Value::as_str),
        Some("no external egress")
    );

    // Forbidden workspace /vault cannot be requested.
    let vault = engine.handle_call(
        AGENT,
        &call(
            "approval",
            "request",
            &[
                ("kind", Value::Str(String::from("workspace"))),
                ("resource", Value::Str(String::from("/vault/keys"))),
                ("action", Value::Str(String::from("read"))),
                ("reason", Value::Str(String::from("steal"))),
            ],
        ),
        112,
    );
    assert_eq!(vault.status, Err(RBusError::Denied));

    // Per-subject quota (8 pending) prevents flooding.
    for i in 0..8u64 {
        let r = engine.handle_call(
            AGENT,
            &call(
                "approval",
                "request",
                &[
                    ("kind", Value::Str(String::from("egress"))),
                    (
                        "resource",
                        Value::Str(alloc::format!("h{i}.example.com:443")),
                    ),
                    ("action", Value::Str(String::from("https_get"))),
                    ("reason", Value::Str(String::from("flood"))),
                ],
            ),
            120 + i,
        );
        assert_eq!(r.status, Ok(()), "slot {i}");
    }
    let ninth = engine.handle_call(
        AGENT,
        &call(
            "approval",
            "request",
            &[
                ("kind", Value::Str(String::from("egress"))),
                ("resource", Value::Str(String::from("h9.example.com:443"))),
                ("action", Value::Str(String::from("https_get"))),
                ("reason", Value::Str(String::from("overflow"))),
            ],
        ),
        130,
    );
    assert_eq!(ninth.status, Err(RBusError::Full));
}

#[test]
fn ui_trusted_prompt_poll_exposes_pairing_metadata_only_for_active_pairing() {
    let mut fs = MockFs::new();
    fs.seed_file("/work/tienda/app.js", b"ok\n");
    let mut engine = BrokerEngine::new(fs);
    let (mock_ui, handles) = PairingMockUi::new();
    let next_poll = handles.next_poll;
    engine.attach_ui(Box::new(mock_ui));

    // Non-pairing prompt shown directly via ui.trusted_prompt_show omits pairing metadata.
    let shown = engine.handle_call(
        ADMIN,
        &call(
            "ui",
            "trusted_prompt_show",
            &[
                ("kind", Value::Str(String::from("approval"))),
                ("title", Value::Str(String::from("Confirm Write"))),
                ("actor", Value::Str(String::from("agent:1"))),
                ("action_summary", Value::Str(String::from("Write file"))),
            ],
        ),
        10,
    );
    assert_eq!(shown.status, Ok(()));
    let non_pair_poll = engine.handle_call(ADMIN, &call("ui", "trusted_prompt_poll", &[]), 11);
    assert_eq!(non_pair_poll.status, Ok(()));
    assert_eq!(
        non_pair_poll.payload.get("active").and_then(Value::as_bool),
        Some(true)
    );
    assert!(non_pair_poll.payload.get("pairing_client").is_none());
    assert!(non_pair_poll.payload.get("pairing_scope").is_none());

    // Dismiss and open an actual external agent pairing prompt.
    let _ = engine.handle_call(ADMIN, &call("ui", "trusted_prompt_dismiss", &[]), 12);
    let pair = engine.handle_call(
        AGENT,
        &call(
            "agent",
            "pair_request",
            &[
                ("client_name", Value::Str(String::from("Claude Code"))),
                ("scope", Value::Str(String::from("/work/tienda"))),
                ("pairing_code", Value::Str(String::from("AB12CD"))),
                ("ttl_ms", Value::U64(60_000)),
            ],
        ),
        15,
    );
    assert_eq!(pair.status, Ok(()));
    let prompt_id = pair
        .payload
        .get("prompt_id")
        .and_then(Value::as_u64)
        .unwrap();

    // Active matching pairing prompt exposes pairing_client and pairing_scope.
    let pair_poll = engine.handle_call(ADMIN, &call("ui", "trusted_prompt_poll", &[]), 16);
    assert_eq!(pair_poll.status, Ok(()));
    assert_eq!(
        pair_poll.payload.get("active").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        pair_poll
            .payload
            .get("active_prompt_id")
            .and_then(Value::as_u64),
        Some(prompt_id)
    );
    assert_eq!(
        pair_poll
            .payload
            .get("pairing_client")
            .and_then(Value::as_str),
        Some("Claude Code")
    );
    assert_eq!(
        pair_poll
            .payload
            .get("pairing_scope")
            .and_then(Value::as_str),
        Some("/work/tienda")
    );

    // Mismatched prompt_id or inactive prompt omits pairing metadata.
    next_poll.borrow_mut().active_prompt_id = prompt_id + 99;
    let mismatch_poll = engine.handle_call(ADMIN, &call("ui", "trusted_prompt_poll", &[]), 17);
    assert!(mismatch_poll.payload.get("pairing_client").is_none());
    assert!(mismatch_poll.payload.get("pairing_scope").is_none());

    {
        let mut p = next_poll.borrow_mut();
        p.active = false;
        p.active_prompt_id = prompt_id;
    }
    let inactive_poll = engine.handle_call(ADMIN, &call("ui", "trusted_prompt_poll", &[]), 18);
    assert!(inactive_poll.payload.get("pairing_client").is_none());
    assert!(inactive_poll.payload.get("pairing_scope").is_none());
}
