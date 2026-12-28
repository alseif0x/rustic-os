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
    assert!(desc.validate().is_ok() && desc.actions.len() == 24);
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
        24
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
