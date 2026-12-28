// SPDX-License-Identifier: Apache-2.0
//! `#252` Context Engine and `#294` Semantic Relation Graph integration tests.

use rustic_context_srv::{
    CONTEXT_ENGINE_SCHEMA_VERSION, CallerAuthView, ContextEngine, ContextEngineError,
    CorrectEdgeRequest, EdgeKind, EvidenceKind, GraphError, NewActivityRequest, NewDecisionRequest,
    NewNextActionRequest, NewNodeRequest, NewOpenQuestionRequest, NewProjectRequest, NodeKind,
    SEMANTIC_GRAPH_SCHEMA_VERSION, SemanticGraph, TraversalBounds, TraversalMode, TraversalQuery,
    UserCorrectionRequest,
};

use super::support::{add_edge, add_node, ev_req, s};

#[test]
fn context_engine_epistemology_invalidation_conflicts_corrections_and_handoff() {
    let mut eng = ContextEngine::new();
    eng.create_project(NewProjectRequest {
        project_id: s("proj-1"),
        space_id: s("space-alpha"),
        scope_path: s("/work/proj1"),
        title: s("Continuum Parser"),
        original_goal: s("Ship deterministic parser"),
        current_revision: s("rev-A"),
        tick: 10,
    })
    .unwrap();
    let dec1 = eng
        .record_decision(NewDecisionRequest {
            project_id: s("proj-1"),
            scope_path: s("/work/proj1/src"),
            actor: s("worker-1"),
            summary: s("Use recursive descent"),
            rationale: s("Bounded stack"),
            plan_changing: true,
            revision: s("rev-A"),
            tick: 11,
        })
        .unwrap();

    // Non-self-promotion enforced on direct VerifiedResult and on Hypothesis promotion.
    let self_v = ev_req(
        "proj-1",
        EvidenceKind::VerifiedResult,
        "worker-1",
        "Pass",
        "/work/proj1/src/parser.rs",
        "rev-A",
        "host",
        12,
        Some("worker-1"),
        Some("cargo test"),
        Some(true),
    );
    assert_eq!(
        eng.record_evidence(self_v),
        Err(ContextEngineError::SelfPromotionForbidden)
    );

    let hyp = eng
        .record_evidence(ev_req(
            "proj-1",
            EvidenceKind::Hypothesis,
            "worker-1",
            "Handles nesting",
            "/work/proj1/src/parser.rs",
            "rev-A",
            "host",
            13,
            None,
            None,
            None,
        ))
        .unwrap();
    assert_eq!(
        eng.promote_evidence_to_verified(hyp, "worker-1", "cargo test", "host", true, 14),
        Err(ContextEngineError::SelfPromotionForbidden)
    );
    assert_eq!(
        eng.promote_evidence_to_verified(hyp, "ci-verifier", "cargo test", "host", true, 15)
            .unwrap()
            .kind,
        EvidenceKind::VerifiedResult
    );

    let docs_ev = eng
        .record_evidence(ev_req(
            "proj-1",
            EvidenceKind::VerifiedResult,
            "worker-2",
            "Docs lint",
            "/work/proj1/docs/README.md",
            "rev-A",
            "host",
            16,
            Some("ci-verifier"),
            Some("doc-lint"),
            Some(true),
        ))
        .unwrap();

    // Relevant edit invalidates parser test (kept visible) without invalidating unrelated docs.
    let inv = eng
        .record_relevant_edit(
            "proj-1",
            "/work/proj1/src",
            vec![s("/work/proj1/src/parser.rs")],
            "rev-A",
            "rev-B",
            "worker-1",
            "Refactor lexer",
            20,
        )
        .unwrap();
    assert_eq!(
        (inv.invalidated_evidence_ids, inv.unaffected_evidence_ids),
        (vec![hyp], vec![docs_ev])
    );
    assert!(
        eng.get_evidence(hyp).unwrap().historical_stale
            && eng.get_evidence(hyp).unwrap().rerun_requested
    );
    assert!(!eng.get_evidence(docs_ev).unwrap().historical_stale);

    // Cross-worker conflict preserves BOTH environments & marks BOTH disputed.
    let e_ok = eng
        .record_evidence(ev_req(
            "proj-1",
            EvidenceKind::VerifiedResult,
            "worker-1",
            "Pass on host",
            "/work/proj1/src/parser.rs",
            "rev-B",
            "host-x86_64",
            25,
            Some("v-a"),
            Some("cargo test"),
            Some(true),
        ))
        .unwrap();
    let e_fail = eng
        .record_evidence(ev_req(
            "proj-1",
            EvidenceKind::VerifiedResult,
            "worker-2",
            "Fail on qemu",
            "/work/proj1/src/parser.rs",
            "rev-B",
            "qemu-no-std",
            26,
            Some("v-b"),
            Some("qemu-smoke"),
            Some(false),
        ))
        .unwrap();
    assert!(eng.get_evidence(e_ok).unwrap().disputed && eng.get_evidence(e_fail).unwrap().disputed);

    // Secret/grant markers, revoked source, blocker, next action, and user correction hook.
    eng.record_activity(NewActivityRequest {
        project_id: s("proj-1"),
        scope_path: s("/work/proj1/src"),
        actor: s("worker-1"),
        summary: s(
            "Tried sk-live-9 ghp_abc Bearer tok token=xyz password=pw grant_id=55 /vault/k.key",
        ),
        affected_paths: vec![s("/work/proj1/src/parser.rs")],
        from_revision: None,
        to_revision: None,
        attempt_outcome: Some(s("failed_oob")),
        tick: 27,
    })
    .unwrap();
    eng.record_evidence(ev_req(
        "proj-1",
        EvidenceKind::Observation,
        "worker-1",
        "REVOKED_SENTINEL",
        "/work/proj1/revoked/leak.txt",
        "rev-B",
        "host",
        28,
        None,
        None,
        None,
    ))
    .unwrap();
    eng.revoke_source("/work/proj1/revoked").unwrap();
    eng.record_open_question(NewOpenQuestionRequest {
        project_id: s("proj-1"),
        scope_path: s("/work/proj1/src"),
        question: s("Why does qemu stack depth differ?"),
        blocker: true,
        tick: 29,
    })
    .unwrap();
    eng.record_next_action(NewNextActionRequest {
        project_id: s("proj-1"),
        scope_path: s("/work/proj1/src"),
        description: s("Switch to explicit heap stack"),
        verification_step: Some(s("Re-run qemu-smoke on rev-B")),
        tick: 30,
    })
    .unwrap();
    eng.apply_user_correction(UserCorrectionRequest {
        project_id: s("proj-1"),
        scope_path: s("/work/proj1/src"),
        user_actor: s("owner"),
        target_decision_id: Some(dec1),
        updated_goal: Some(s("Ship iterative heap-backed parser")),
        correction_summary: s("Replace recursion with Vec stack"),
        rationale: s("Avoid Ring-3 stack overflow"),
        revision: s("rev-B"),
        tick: 31,
    })
    .unwrap();

    let caller = CallerAuthView::scoped("space-alpha", vec![s("/work/proj1")]);
    let h = eng.build_compact_handoff("proj-1", &caller).unwrap();
    assert_eq!(
        (h.schema_version.as_str(), h.original_goal.as_str()),
        (
            CONTEXT_ENGINE_SCHEMA_VERSION,
            "Ship iterative heap-backed parser"
        )
    );
    assert!(
        h.rendered_text.contains("Replace recursion")
            && h.rendered_text.contains("host-x86_64")
            && h.rendered_text.contains("qemu-no-std")
            && h.rendered_text.contains("Re-run qemu-smoke")
    );
    for bad in [
        "sk-",
        "ghp_",
        "Bearer ",
        "token=",
        "password=",
        "grant_id=",
        "/vault",
        "REVOKED_SENTINEL",
    ] {
        assert!(!h.rendered_text.contains(bad), "leaked {bad}");
    }
    let wrong = CallerAuthView::scoped("space-other", vec![s("/work/proj1")]);
    assert_eq!(
        eng.build_compact_handoff("proj-1", &wrong),
        Err(ContextEngineError::Unauthorized)
    );
}

#[test]
fn graph_traversal_cycles_fanout_live_acl_archive_preview_and_invalidation() {
    let mut g = SemanticGraph::new();
    for (id, kind, label, scope) in [
        ("p_alice", NodeKind::Person, "Alice", "/work/pub"),
        ("g_v7", NodeKind::Goal, "Ship v7", "/work/pub"),
        ("proj_alpha", NodeKind::Project, "Alpha", "/work/pub/alpha"),
        (
            "proj_beta",
            NodeKind::Project,
            "Beta Secret",
            "/work/secret/beta",
        ),
        (
            "doc_alpha",
            NodeKind::Document,
            "Alpha Spec",
            "/work/pub/alpha",
        ),
        ("app_cli", NodeKind::Application, "CLI", "/work/pub/alpha"),
        (
            "svc_shared_db",
            NodeKind::Service,
            "Shared Postgres",
            "/work/pub/shared",
        ),
        ("agent_1", NodeKind::Agent, "Builder", "/work/pub/alpha"),
        ("dev_1", NodeKind::Device, "Laptop", "/work/pub/alpha"),
        ("dec_1", NodeKind::Decision, "Use CoW", "/work/pub/alpha"),
        ("dep_1", NodeKind::Dependency, "CoreLib", "/work/pub/alpha"),
        ("out_1", NodeKind::Outcome, "Green", "/work/pub/alpha"),
        ("pub_root", NodeKind::Document, "Root", "/work/pub/root"),
        (
            "secret_mid",
            NodeKind::Document,
            "SECRET_HUB",
            "/work/secret/hub",
        ),
        (
            "pub_beyond",
            NodeKind::Document,
            "Beyond",
            "/work/pub/beyond",
        ),
    ] {
        add_node(&mut g, id, kind, label, scope);
    }

    let mut ids = Vec::new();
    for (from, to, rel, kind, scope) in [
        (
            "proj_alpha",
            "doc_alpha",
            "owns",
            EdgeKind::Declared,
            "/work/pub/alpha",
        ),
        (
            "doc_alpha",
            "dec_1",
            "records",
            EdgeKind::Observed,
            "/work/pub/alpha",
        ),
        (
            "dec_1",
            "proj_alpha",
            "applies",
            EdgeKind::Inferred,
            "/work/pub/alpha",
        ),
        (
            "proj_alpha",
            "svc_shared_db",
            "uses",
            EdgeKind::Declared,
            "/work/pub/alpha",
        ),
        (
            "proj_beta",
            "svc_shared_db",
            "uses",
            EdgeKind::Declared,
            "/work/secret/beta",
        ),
        (
            "proj_alpha",
            "out_1",
            "produced",
            EdgeKind::Disputed,
            "/work/pub/alpha",
        ),
        (
            "pub_root",
            "secret_mid",
            "links",
            EdgeKind::Declared,
            "/work/pub/root",
        ),
        (
            "secret_mid",
            "pub_beyond",
            "links",
            EdgeKind::Declared,
            "/work/pub/beyond",
        ),
    ] {
        ids.push(add_edge(&mut g, from, to, rel, kind, scope));
    }
    let (cyc_e, disp_e) = (ids[2], ids[5]);

    let pub_c = CallerAuthView::scoped("ws-main", vec![s("/work/pub")]);
    let admin_c = CallerAuthView::admin("ws-main", Vec::new());

    // Live ACL check on intermediate node prevents traversal through secret_mid and hides counts.
    let acl = g.traverse(
        &TraversalQuery {
            start_node_id: s("pub_root"),
            mode: TraversalMode::Bfs,
            bounds: TraversalBounds::default(),
            include_stale: false,
            allowed_edge_kinds: None,
            relation_filter: None,
        },
        &pub_c,
    );
    assert_eq!(acl.schema_version, SEMANTIC_GRAPH_SCHEMA_VERSION);
    assert_eq!(
        (acl.visited_count, acl.nodes.len(), acl.explanations.len()),
        (1, 1, 0)
    );

    // Bounded BFS & DFS safely terminate on cycles.
    for mode in [TraversalMode::Bfs, TraversalMode::Dfs] {
        let r = g.traverse(
            &TraversalQuery {
                start_node_id: s("proj_alpha"),
                mode,
                bounds: TraversalBounds {
                    max_depth: 10,
                    max_visited: 32,
                    max_results: 32,
                },
                include_stale: false,
                allowed_edge_kinds: None,
                relation_filter: None,
            },
            &pub_c,
        );
        assert!(r.visited_count >= 5 && !r.truncated);
    }

    // Large fan-out bounded strictly by max_visited / max_results without OOM.
    add_node(&mut g, "fan_root", NodeKind::Goal, "Fan", "/work/pub/fan");
    for i in 0..80usize {
        let cid = format!("fan_{i:03}");
        add_node(&mut g, &cid, NodeKind::Document, &cid, "/work/pub/fan");
        add_edge(
            &mut g,
            "fan_root",
            &cid,
            "has",
            EdgeKind::Observed,
            "/work/pub/fan",
        );
    }
    let fan = g.traverse(
        &TraversalQuery {
            start_node_id: s("fan_root"),
            mode: TraversalMode::Bfs,
            bounds: TraversalBounds {
                max_depth: 2,
                max_visited: 12,
                max_results: 8,
            },
            include_stale: false,
            allowed_edge_kinds: None,
            relation_filter: None,
        },
        &pub_c,
    );
    assert!(fan.truncated && fan.visited_count <= 12 && fan.nodes.len() <= 8);

    // Read-only archive preview flags shared service & refuses auto-removal without leaking hidden projects.
    let before = (g.node_count(), g.edge_count());
    let prev_admin = g.preview_project_archive("proj_alpha", &admin_c).unwrap();
    assert!(prev_admin.auto_remove_refused && prev_admin.shared_warnings.len() == 1);
    assert_eq!(
        prev_admin.shared_warnings[0].resource_node_id,
        "svc_shared_db"
    );
    assert_eq!(
        prev_admin.shared_warnings[0].overlapping_projects,
        vec![s("proj_beta")]
    );
    assert!(prev_admin.safe_to_archive_nodes.contains(&s("doc_alpha")));
    assert_eq!((g.node_count(), g.edge_count()), before);

    let prev_pub = g.preview_project_archive("proj_alpha", &pub_c).unwrap();
    assert!(
        prev_pub.auto_remove_refused && prev_pub.shared_warnings[0].overlapping_projects.is_empty()
    );
    assert!(!prev_pub.shared_warnings[0].reason.contains("proj_beta"));

    // Correct, forget, and invalidate_source_and_rebuild.
    g.correct_link(
        disp_e,
        CorrectEdgeRequest {
            relation: None,
            kind: Some(EdgeKind::Observed),
            provenance: None,
            revision: Some(s("r2")),
            valid: Some(true),
            confidence_pct: Some(100),
            tick: 20,
        },
    )
    .unwrap();
    assert_eq!(g.get_edge(disp_e).unwrap().kind, EdgeKind::Observed);
    g.forget_link(disp_e).unwrap();
    assert!(g.get_edge(disp_e).is_none());
    let reb = g
        .invalidate_source_and_rebuild("/work/pub/alpha", 30)
        .unwrap();
    assert!(
        reb.invalidated_nodes > 0 && reb.removed_inferred_edges >= 1 && g.get_edge(cyc_e).is_none()
    );

    assert_eq!(
        g.add_node(NewNodeRequest {
            node_id: s("v"),
            kind: NodeKind::Document,
            label: s("V"),
            space_id: s("ws-main"),
            scope_path: s("/vault/x"),
            owner: s("a"),
            provenance: s("/vault"),
            revision: s("r1"),
            tick: 31,
        }),
        Err(GraphError::ExcludedScopeForbidden)
    );
}
