// SPDX-License-Identifier: Apache-2.0
//! End-to-end live `BrokerEngine` (`rustic-rbus-broker`) dynamic `M112` RBus integration tests.

use rustic_context_srv::{
    CONTEXT_ENGINE_SERVICE_NAME, CallerAuthView, ContextServer, context_engine_service_desc,
};
use rustic_rbus::{
    ActionMask, AuditOutcome, CallRequest, RBusError, ServiceDesc, SubjectId, Value,
    decode_service_list,
};
use rustic_rbus_broker::dynamic_services::CallDispatch;
use rustic_rbus_broker::engine::{BOOT_GEN, BrokerEngine, CallerContext};

use super::support::{LiveRBus, NullBrokerFs, bv, s, sv, uv};

#[test]
fn live_broker_engine_dynamic_m112_rbus_end_to_end_context_srv() {
    const ADMIN: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 1),
        is_admin: true,
    };
    const PROVIDER: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 200),
        is_admin: false,
    };
    const CLIENT: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 300),
        is_admin: false,
    };
    const RESTRICTED: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 301),
        is_admin: false,
    };

    let mut bus = LiveRBus {
        engine: BrokerEngine::new(NullBrokerFs),
        server: ContextServer::new(),
        provider: PROVIDER,
    };
    bus.server.bind_caller_auth(
        CLIENT.subject,
        CallerAuthView::scoped("ws-alpha", vec![s("/work/alpha")]),
    );
    bus.server.bind_caller_auth(
        RESTRICTED.subject,
        CallerAuthView::scoped("ws-beta", vec![s("/work/beta")]),
    );

    let desc = context_engine_service_desc();
    assert!(desc.validate().is_ok() && desc.actions.len() == 32);
    bus.grant(ADMIN, PROVIDER.subject, ActionMask::ADMIN, 1);
    bus.engine
        .handle_register_service(PROVIDER, desc, 2)
        .unwrap();

    let (list_bytes, _) = bus.engine.handle_list().unwrap();
    assert!(
        decode_service_list(&list_bytes)
            .unwrap()
            .iter()
            .any(|n| n == CONTEXT_ENGINE_SERVICE_NAME)
    );
    assert_eq!(
        ServiceDesc::decode(
            &bus.engine
                .handle_describe(CONTEXT_ENGINE_SERVICE_NAME)
                .unwrap()
        )
        .unwrap()
        .actions
        .len(),
        32
    );

    // Unauthorized caller denied synchronously before forwarding.
    let unauth = CallRequest {
        service: s(CONTEXT_ENGINE_SERVICE_NAME),
        action: s("journal_query"),
        resource: format!("service:{CONTEXT_ENGINE_SERVICE_NAME}"),
        args: vec![],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let CallDispatch::Immediate(denied) =
        bus.engine.handle_call_or_forward(CLIENT, &unauth, 5, None)
    else {
        panic!("unauthorized call must refuse immediately");
    };
    assert_eq!(denied.status, Err(RBusError::Denied));

    let rwd = ActionMask::READ | ActionMask::WRITE | ActionMask::DELETE;
    bus.grant(ADMIN, CLIENT.subject, rwd, 6);
    bus.grant(ADMIN, RESTRICTED.subject, rwd, 7);

    // 1. Journal 2PC over live BrokerEngine (`prepare`, `commit`, `abort`, `query`).
    let p_ok = bus.call_strs(
        CLIENT,
        "journal_prepare",
        &[
            ("workspace_id", "ws-alpha"),
            ("service", "vfs"),
            ("actor", "w1"),
            ("object_id", "obj-1"),
            ("path", "/work/alpha/deps.toml"),
            ("action_kind", "dependency_selection"),
            ("effect_class", "scoped_snapshot_restore"),
        ],
        10,
    );
    let op1 = p_ok.payload.get("op_id").and_then(Value::as_u64).unwrap();
    assert_eq!(
        bus.call(
            CLIENT,
            "journal_commit",
            vec![
                uv("op_id", op1),
                uv("revision", 2),
                sv("content_sha256", "sha-2"),
            ],
            11,
        )
        .status,
        Ok(())
    );
    let p_ab = bus.call_strs(
        CLIENT,
        "journal_prepare",
        &[
            ("workspace_id", "ws-alpha"),
            ("service", "vfs"),
            ("actor", "w1"),
            ("object_id", "obj-2"),
            ("path", "/work/alpha/tmp.txt"),
            ("action_kind", "document_edit"),
        ],
        12,
    );
    let op2 = p_ab.payload.get("op_id").and_then(Value::as_u64).unwrap();
    assert_eq!(
        bus.call(
            CLIENT,
            "journal_abort",
            vec![uv("op_id", op2), sv("reason", "cancelled")],
            13,
        )
        .status,
        Ok(())
    );
    assert_eq!(
        bus.call_strs(
            CLIENT,
            "journal_query",
            &[("commit_phase", "committed")],
            14,
        )
        .payload
        .get("count")
        .and_then(Value::as_u64),
        Some(1)
    );
    assert_eq!(
        bus.call_strs(RESTRICTED, "journal_query", &[], 15)
            .payload
            .get("count")
            .and_then(Value::as_u64),
        Some(0)
    );

    // 2. Context Engine over live BrokerEngine.
    assert_eq!(
        bus.call_strs(
            CLIENT,
            "context_append",
            &[
                ("record_type", "project"),
                ("project_id", "p-alpha"),
                ("space_id", "ws-alpha"),
                ("scope_path", "/work/alpha"),
                ("title", "Alpha"),
                ("original_goal", "Build safely"),
                ("revision", "r1"),
            ],
            20,
        )
        .status,
        Ok(())
    );
    let bad_promo = bus.call(
        CLIENT,
        "context_append",
        vec![
            sv("record_type", "evidence"),
            sv("project_id", "p-alpha"),
            sv("kind", "verified_result"),
            sv("actor", "w1"),
            sv("claim", "Self"),
            sv("source_ref", "/work/alpha/lib.rs"),
            sv("revision", "r1"),
            sv("environment", "host"),
            sv("verifier_actor", "w1"),
            sv("verifier_procedure", "self"),
            bv("passed", true),
        ],
        21,
    );
    assert_eq!(bad_promo.status, Err(RBusError::Denied));
    assert_eq!(
        bad_promo.payload.get("error").and_then(Value::as_str),
        Some("self_promotion_forbidden")
    );
    let ev_ok = bus.call(
        CLIENT,
        "context_append",
        vec![
            sv("record_type", "evidence"),
            sv("project_id", "p-alpha"),
            sv("kind", "verified_result"),
            sv("actor", "w1"),
            sv("claim", "Verified ok"),
            sv("source_ref", "/work/alpha/lib.rs"),
            sv("revision", "r1"),
            sv("environment", "host"),
            sv("verifier_actor", "ci"),
            sv("verifier_procedure", "cargo test"),
            bv("passed", true),
        ],
        22,
    );
    let ev_id = ev_ok
        .payload
        .get("evidence_id")
        .and_then(Value::as_u64)
        .unwrap();
    assert_eq!(
        bus.call(
            RESTRICTED,
            "context_forget",
            vec![uv("evidence_id", ev_id)],
            23
        )
        .status,
        Err(RBusError::Denied)
    );
    assert_eq!(
        bus.call_strs(
            CLIENT,
            "context_invalidate",
            &[
                ("project_id", "p-alpha"),
                ("scope_path", "/work/alpha"),
                ("affected_paths", "/work/alpha/lib.rs"),
                ("from_revision", "r1"),
                ("to_revision", "r2"),
                ("actor", "w1"),
                ("summary", "Edit lib.rs"),
            ],
            24,
        )
        .payload
        .get("invalidated_count")
        .and_then(Value::as_u64),
        Some(1)
    );
    assert_eq!(
        bus.call_strs(CLIENT, "context_query", &[("project_id", "p-alpha")], 25)
            .payload
            .get("evidence_count")
            .and_then(Value::as_u64),
        Some(1)
    );
    assert!(
        bus.call_strs(CLIENT, "context_handoff", &[("project_id", "p-alpha")], 26)
            .payload
            .get("rendered_text")
            .and_then(Value::as_str)
            .unwrap()
            .contains("Build safely")
    );
    assert_eq!(
        bus.call(CLIENT, "context_forget", vec![uv("evidence_id", ev_id)], 27)
            .payload
            .get("removed_count")
            .and_then(Value::as_u64),
        Some(1)
    );

    // 3. Semantic Graph over live BrokerEngine.
    for (id, kind, label, scope) in [
        ("p_a", "project", "Alpha", "/work/alpha"),
        ("p_b", "project", "Beta", "/work/alpha/sub"),
        ("svc_db", "service", "SharedDB", "/work/alpha/shared"),
    ] {
        assert_eq!(
            bus.call_strs(
                CLIENT,
                "graph_link",
                &[
                    ("mode", "node"),
                    ("node_id", id),
                    ("node_kind", kind),
                    ("label", label),
                    ("space_id", "ws-alpha"),
                    ("scope_path", scope),
                    ("owner", "c"),
                    ("provenance", scope),
                    ("revision", "r1"),
                ],
                30,
            )
            .status,
            Ok(())
        );
    }
    let mut last_eid = 0u64;
    for from in ["p_a", "p_b"] {
        let r = bus.call_strs(
            CLIENT,
            "graph_link",
            &[
                ("mode", "link"),
                ("from_node_id", from),
                ("to_node_id", "svc_db"),
                ("relation", "uses"),
                ("edge_kind", "declared"),
                ("space_id", "ws-alpha"),
                ("scope_path", "/work/alpha"),
                ("owner", "c"),
                ("provenance", "/work/alpha"),
                ("revision", "r1"),
            ],
            31,
        );
        last_eid = r.payload.get("edge_id").and_then(Value::as_u64).unwrap();
    }
    assert_eq!(
        bus.call_strs(
            CLIENT,
            "graph_query",
            &[("start_node_id", "p_a"), ("mode", "bfs")],
            32,
        )
        .payload
        .get("visited_count")
        .and_then(Value::as_u64),
        Some(2)
    );
    assert_eq!(
        bus.call_strs(
            CLIENT,
            "graph_archive_preview",
            &[("project_id", "p_a")],
            33
        )
        .payload
        .get("auto_remove_refused")
        .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        bus.call(
            RESTRICTED,
            "graph_forget",
            vec![uv("edge_id", last_eid)],
            34
        )
        .status,
        Err(RBusError::Denied)
    );
    assert_eq!(
        bus.call(CLIENT, "graph_forget", vec![uv("edge_id", last_eid)], 35)
            .status,
        Ok(())
    );

    let audits: Vec<_> = bus
        .engine
        .audit_log()
        .entries()
        .iter()
        .filter(|e| e.resource_class == "dynamic_forward")
        .collect();
    assert!(audits.len() >= 19);
    assert!(audits.iter().any(|e| e.outcome == AuditOutcome::Denied));
    assert!(audits.iter().any(|e| e.outcome == AuditOutcome::Allowed));
}

fn call_live_with_confirmed(
    bus: &mut LiveRBus,
    caller: CallerContext,
    action: &str,
    args: Vec<(String, Value)>,
    confirmed: bool,
    tick: u64,
) -> rustic_rbus::CallResponse {
    let req = CallRequest {
        service: s(CONTEXT_ENGINE_SERVICE_NAME),
        action: s(action),
        resource: format!("service:{CONTEXT_ENGINE_SERVICE_NAME}"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed,
    };
    let CallDispatch::Deferred { forward_id, .. } =
        bus.engine.handle_call_or_forward(caller, &req, tick, None)
    else {
        panic!("expected CallDispatch::Deferred for {action}");
    };
    let (polled_id, raw) = bus
        .engine
        .handle_poll_forward(bus.provider, tick, 65_536)
        .unwrap()
        .expect("forwarded call queued");
    assert_eq!(polled_id, forward_id);
    let fwd = rustic_rbus::ForwardedCall::decode(&raw).unwrap();
    let resp = bus.server.handle_forwarded_call(&fwd, tick);
    let len = resp.encode().unwrap().len() as u64;
    bus.engine
        .handle_complete_forward(bus.provider, forward_id, resp, len, tick)
        .unwrap();
    bus.engine
        .take_completed_forwards()
        .into_iter()
        .next()
        .unwrap()
        .response
}

#[test]
fn live_broker_engine_continuum_eight_actions_end_to_end() {
    const ADMIN: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 1),
        is_admin: true,
    };
    const PROVIDER: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 210),
        is_admin: false,
    };
    const OPERATOR: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 310),
        is_admin: false,
    };
    const OTHER_SPACE: CallerContext = CallerContext {
        subject: SubjectId::new(BOOT_GEN, 311),
        is_admin: false,
    };

    let mut bus = LiveRBus {
        engine: BrokerEngine::new(NullBrokerFs),
        server: ContextServer::new(),
        provider: PROVIDER,
    };
    bus.server.bind_caller_auth(
        OPERATOR.subject,
        CallerAuthView::scoped("space_fixture5", vec![s("/workspace")]),
    );
    bus.server.bind_caller_auth(
        OTHER_SPACE.subject,
        CallerAuthView::scoped("space_other", vec![s("/work/other")]),
    );

    let desc = context_engine_service_desc();
    assert!(desc.validate().is_ok());
    assert_eq!(desc.actions.len(), 32);
    bus.grant(ADMIN, PROVIDER.subject, ActionMask::ADMIN, 1);
    bus.engine
        .handle_register_service(PROVIDER, desc, 2)
        .unwrap();

    let rw = ActionMask::READ | ActionMask::WRITE;
    bus.grant(ADMIN, OPERATOR.subject, rw, 5);
    bus.grant(ADMIN, OTHER_SPACE.subject, rw, 6);

    // 1. continuum_list + space-switch redaction verification.
    let list_ok = bus.call_strs(OPERATOR, "continuum_list", &[], 10);
    assert_eq!(list_ok.status, Ok(()));
    assert_eq!(
        list_ok
            .payload
            .get("objective_count")
            .and_then(Value::as_u64),
        Some(1)
    );
    assert!(
        list_ok
            .payload
            .get("rendered_cli")
            .and_then(Value::as_str)
            .unwrap()
            .contains("[OBSERVED]")
    );

    let list_redacted = bus.call_strs(OTHER_SPACE, "continuum_list", &[], 11);
    assert_eq!(list_redacted.status, Ok(()));
    let red_cli = list_redacted
        .payload
        .get("rendered_cli")
        .and_then(Value::as_str)
        .unwrap();
    assert!(red_cli.contains("[UNAVAILABLE]"));
    assert!(!red_cli.contains("intent_001"));
    assert!(!red_cli.contains("Keep compatible dependency A"));

    // 2. continuum_inspect + 3. continuum_impact (0 live writes).
    let inspect = bus.call_strs(
        OPERATOR,
        "continuum_inspect",
        &[("objective_id", "intent_001"), ("query", "deps.toml")],
        12,
    );
    assert_eq!(inspect.status, Ok(()));
    assert!(
        inspect
            .payload
            .get("timeline_count")
            .and_then(Value::as_u64)
            .unwrap()
            >= 1
    );

    let impact = bus.call_strs(
        OPERATOR,
        "continuum_impact",
        &[("target_op_id", "op_001")],
        13,
    );
    assert_eq!(impact.status, Ok(()));
    assert_eq!(
        impact.payload.get("live_writes").and_then(Value::as_u64),
        Some(0)
    );
    assert_eq!(
        impact
            .payload
            .get("auto_promotable")
            .and_then(Value::as_bool),
        Some(true)
    );

    // 4. continuum_preview -> 5. continuum_compare -> 6. continuum_discard (0 live writes).
    let pv1 = bus.call_strs(
        OPERATOR,
        "continuum_preview",
        &[("target_op_id", "op_001")],
        20,
    );
    assert_eq!(pv1.status, Ok(()));
    assert_eq!(
        pv1.payload.get("live_writes").and_then(Value::as_u64),
        Some(0)
    );
    assert_eq!(
        pv1.payload
            .get("live_smoke_passed")
            .and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        pv1.payload
            .get("candidate_smoke_passed")
            .and_then(Value::as_bool),
        Some(true)
    );
    let digest1 = pv1
        .payload
        .get("approval_digest")
        .and_then(Value::as_str)
        .unwrap()
        .to_string();
    assert_eq!(digest1.len(), 64);

    let cmp1 = bus.call_strs(OPERATOR, "continuum_compare", &[], 21);
    assert_eq!(cmp1.status, Ok(()));
    assert_eq!(
        cmp1.payload.get("stale").and_then(Value::as_bool),
        Some(false)
    );

    let disc = bus.call_strs(OPERATOR, "continuum_discard", &[], 22);
    assert_eq!(disc.status, Ok(()));
    assert_eq!(
        disc.payload.get("discarded").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        disc.payload.get("live_writes").and_then(Value::as_u64),
        Some(0)
    );

    // 7. continuum_apply: reject non-confirmed, reject stale drift, then succeed with exact digest.
    let pv2 = bus.call_strs(
        OPERATOR,
        "continuum_preview",
        &[("target_op_id", "op_001")],
        30,
    );
    assert_eq!(pv2.status, Ok(()));
    let digest2 = pv2
        .payload
        .get("approval_digest")
        .and_then(Value::as_str)
        .unwrap()
        .to_string();

    // Non-confirmed call fails closed.
    let no_hw = call_live_with_confirmed(
        &mut bus,
        OPERATOR,
        "continuum_apply",
        vec![sv("approval_digest", &digest2), sv("idempotency_key", "k1")],
        false,
        31,
    );
    assert_eq!(no_hw.status, Err(RBusError::Denied));

    // Live file edit while comparison open -> compare reports stale -> apply fails closed!
    bus.server
        .continuum
        .write_live_fixture_file("docs/notes.md", b"# Live drift while open\n", 32)
        .unwrap();
    let cmp_stale = bus.call_strs(OPERATOR, "continuum_compare", &[], 33);
    assert_eq!(cmp_stale.status, Ok(()));
    assert_eq!(
        cmp_stale.payload.get("stale").and_then(Value::as_bool),
        Some(true)
    );
    let stale_apply = call_live_with_confirmed(
        &mut bus,
        OPERATOR,
        "continuum_apply",
        vec![sv("approval_digest", &digest2), sv("idempotency_key", "k2")],
        true,
        34,
    );
    assert_eq!(stale_apply.status, Err(RBusError::Conflict));
    let _ = bus.call_strs(OPERATOR, "continuum_discard", &[], 35);

    // Fresh preview on clean server -> exact hardware-confirmed apply succeeds!
    let mut bus2 = LiveRBus {
        engine: BrokerEngine::new(NullBrokerFs),
        server: ContextServer::new(),
        provider: PROVIDER,
    };
    bus2.server.bind_caller_auth(
        OPERATOR.subject,
        CallerAuthView::scoped("space_fixture5", vec![s("/workspace")]),
    );
    bus2.grant(ADMIN, PROVIDER.subject, ActionMask::ADMIN, 1);
    bus2.engine
        .handle_register_service(PROVIDER, context_engine_service_desc(), 2)
        .unwrap();
    bus2.grant(ADMIN, OPERATOR.subject, rw, 5);

    let pv3 = bus2.call_strs(
        OPERATOR,
        "continuum_preview",
        &[("target_op_id", "op_001")],
        40,
    );
    let digest3 = pv3
        .payload
        .get("approval_digest")
        .and_then(Value::as_str)
        .unwrap()
        .to_string();
    let applied = call_live_with_confirmed(
        &mut bus2,
        OPERATOR,
        "continuum_apply",
        vec![
            sv("approval_digest", &digest3),
            sv("idempotency_key", "k-ok"),
        ],
        true,
        41,
    );
    assert_eq!(applied.status, Ok(()));
    assert_eq!(
        applied.payload.get("applied").and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        applied
            .payload
            .get("live_smoke_passed")
            .and_then(Value::as_bool),
        Some(true)
    );

    // 8. continuum_resume: review, resume (0 revived grants, 0 shell replay), handoff gate, opt-out.
    let res_rev = bus2.call_strs(
        OPERATOR,
        "continuum_resume",
        &[("mode", "review"), ("project_id", "proj_fixture5")],
        50,
    );
    assert_eq!(res_rev.status, Ok(()));
    assert_eq!(
        res_rev
            .payload
            .get("revived_grants")
            .and_then(Value::as_u64),
        Some(0)
    );

    let res_run = bus2.call_strs(
        OPERATOR,
        "continuum_resume",
        &[("mode", "resume"), ("project_id", "proj_fixture5")],
        51,
    );
    assert_eq!(res_run.status, Ok(()));
    assert_eq!(
        res_run
            .payload
            .get("opened_windows")
            .and_then(Value::as_u64),
        Some(1)
    );
    assert_eq!(
        res_run
            .payload
            .get("revived_grants")
            .and_then(Value::as_u64),
        Some(0)
    );
    assert_eq!(
        res_run
            .payload
            .get("restarted_agent_processes")
            .and_then(Value::as_u64),
        Some(0)
    );
    assert_eq!(
        res_run
            .payload
            .get("executed_commands_on_restore")
            .and_then(Value::as_u64),
        Some(0)
    );

    // Retry is duplicate-free.
    let res_retry = bus2.call_strs(
        OPERATOR,
        "continuum_resume",
        &[("mode", "resume"), ("project_id", "proj_fixture5")],
        52,
    );
    assert_eq!(
        res_retry
            .payload
            .get("opened_windows")
            .and_then(Value::as_u64),
        Some(0)
    );
    assert_eq!(
        res_retry
            .payload
            .get("skipped_duplicate_windows")
            .and_then(Value::as_u64),
        Some(1)
    );

    // Handoff fails without human_requested=true and succeeds when true with 0 revived grants.
    let no_human = bus2.call(
        OPERATOR,
        "continuum_resume",
        vec![
            sv("mode", "handoff"),
            sv("project_id", "proj_fixture5"),
            sv("target", "worker_2"),
            bv("human_requested", false),
        ],
        53,
    );
    assert_eq!(no_human.status, Err(RBusError::Denied));

    let human_ok = bus2.call(
        OPERATOR,
        "continuum_resume",
        vec![
            sv("mode", "handoff"),
            sv("project_id", "proj_fixture5"),
            sv("target", "worker_2"),
            bv("human_requested", true),
        ],
        54,
    );
    assert_eq!(human_ok.status, Ok(()));
    assert_eq!(
        human_ok
            .payload
            .get("revived_grants")
            .and_then(Value::as_u64),
        Some(0)
    );
}
