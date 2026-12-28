// SPDX-License-Identifier: Apache-2.0
//! `#354` Conservative Impact Graph & bounded `RecoveryPlan` integration tests.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::CallerAuthView;
use rustic_continuum::fixture5::{
    DEFAULT_SEED, DEFAULT_WORKSPACE_SCOPE, DEPS_REL_PATH, FIXTURE5_SPACE_ID, INTRO_REL_PATH,
    RENDER_BUNDLE_ADAPTER_ID, RENDER_BUNDLE_ADAPTER_VERSION, build_fixture5_on_rusticfs,
    workspace_path, write_fs_file,
};
use rustic_continuum::impact::{
    ControlDependency, DiagnosticKind, DriftKind, ImpactClass, ImpactGraph, ObjectRevKey,
    ObjectRevRef, OperationRecord, PinAvailability, RECOVERY_PLAN_SCHEMA_VERSION, RecoveryClass,
    TraversalLimits, detect_base_drift_on_fs, evaluate_against_labels, render_impact_summary,
};
use rustic_crypto::sha256;
use rustic_rusticfs::TreeRef;

pub(super) fn workspace_caller() -> CallerAuthView {
    CallerAuthView::scoped(FIXTURE5_SPACE_ID, vec![DEFAULT_WORKSPACE_SCOPE.to_string()])
}

pub(super) fn default_limits() -> TraversalLimits {
    TraversalLimits::new(DEFAULT_WORKSPACE_SCOPE)
}

pub(super) fn make_simple_op(
    op_id: &str,
    seq: u64,
    mission: Option<&str>,
    recovery_class: RecoveryClass,
    inputs: Vec<ObjectRevRef>,
    outputs: Vec<ObjectRevRef>,
) -> OperationRecord {
    OperationRecord {
        op_id: op_id.to_string(),
        seq,
        space_id: FIXTURE5_SPACE_ID.to_string(),
        intent_id: Some("intent_test".to_string()),
        mission_id: mission.map(ToString::to_string),
        attempt_id: format!("att_{seq}"),
        actor: "worker".to_string(),
        action_kind: "edit".to_string(),
        recovery_class,
        adapter_id: None,
        adapter_version: None,
        produced_tool_env: None,
        consumed_tool_envs: Vec::new(),
        inputs,
        outputs,
        control_deps: Vec::new(),
        missing_read_edges: false,
        evidence_ref: format!("journal:seq={seq}"),
        external_destination: None,
        description: format!("test operation {op_id}"),
    }
}

#[test]
fn impact_fixture5_removes_only_op001_recomputes_bundle_and_preserves_independent_work() {
    let (fs, trace) = build_fixture5_on_rusticfs(DEFAULT_SEED).expect("fixture5 build");
    assert!(trace.baseline_smoke.passed, "baseline must pass smoke test");
    assert!(
        !trace.live_broken_smoke.passed,
        "live broken workspace after op_003 must fail smoke test"
    );
    assert_eq!(
        trace.revived_grants_after_reboot, 0,
        "ADR-0002: zero grants may revive across simulated reboot"
    );
    assert_eq!(trace.suspended_missions_on_reboot, vec![1, 2]);
    fs.fsck().expect("fsck clean after simulated reboot");

    let graph = trace.build_impact_graph().expect("build impact graph");
    let plan = graph
        .plan_recovery(1, &["op_001"], &workspace_caller(), &default_limits())
        .expect("plan recovery");

    assert_eq!(plan.schema_version, RECOVERY_PLAN_SCHEMA_VERSION);
    assert!(plan.complete);
    assert!(!plan.truncated);
    assert!(!plan.has_restricted_dependency);
    assert!(plan.auto_promotable);
    assert!(plan.diagnostics.is_empty());

    assert_eq!(plan.class_of("op_001"), Some(ImpactClass::Remove));
    assert_eq!(plan.class_of("op_002"), Some(ImpactClass::Preserve));
    assert_eq!(plan.class_of("op_003"), Some(ImpactClass::Recompute));
    assert_eq!(plan.class_of("op_004"), Some(ImpactClass::Preserve));
    assert_eq!(plan.class_of("op_005"), Some(ImpactClass::Preserve));
    assert_eq!(plan.class_of("op_006"), Some(ImpactClass::Preserve));

    for entry in &plan.entries {
        assert!(
            !entry.reason.is_empty(),
            "missing reason on {}",
            entry.op_id
        );
        assert!(
            !entry.evidence_ref.is_empty(),
            "missing evidence_ref on {}",
            entry.op_id
        );
    }

    let op2 = plan.entry("op_002").expect("op_002 entry");
    assert!(op2.reason.contains("mission parentage"));

    let summary = render_impact_summary(&plan);
    assert!(summary.contains(RECOVERY_PLAN_SCHEMA_VERSION));
    assert!(summary.contains("auto_promotable=true"));
    assert!(summary.contains("op_001"));
    assert!(summary.contains("op_003"));

    let mut labels = BTreeMap::new();
    labels.insert("op_001".to_string(), ImpactClass::Remove);
    labels.insert("op_002".to_string(), ImpactClass::Preserve);
    labels.insert("op_003".to_string(), ImpactClass::Recompute);
    labels.insert("op_004".to_string(), ImpactClass::Preserve);
    labels.insert("op_005".to_string(), ImpactClass::Preserve);
    labels.insert("op_006".to_string(), ImpactClass::Preserve);
    let eval = evaluate_against_labels(&plan, &labels);
    assert!(eval.is_perfect(), "evaluation mismatch: {eval:?}");
    assert!(eval.false_positives.is_empty());
    assert!(eval.missed_dependencies.is_empty());

    let drift = detect_base_drift_on_fs(&plan, &fs).expect("drift check");
    assert!(
        !drift.drifted,
        "freshly planned live tree must have 0 drift"
    );
}

#[test]
fn impact_same_file_overwrite_and_rename_conflicts_block_auto_promotion() {
    let (_fs, trace) = build_fixture5_on_rusticfs(DEFAULT_SEED).expect("fixture5");
    let mut graph = trace.build_impact_graph().expect("graph");
    let deps_abs = workspace_path(DEFAULT_WORKSPACE_SCOPE, DEPS_REL_PATH);
    let deps_live = trace.live_revisions[&deps_abs].clone();

    let overwrite_op = make_simple_op(
        "op_007_overwrite",
        7,
        None,
        RecoveryClass::DirectInverse,
        vec![ObjectRevRef::input(
            ObjectRevKey::new(deps_live.object_id, deps_live.revision),
            &deps_abs,
            deps_live.digest,
        )],
        vec![ObjectRevRef::output(
            ObjectRevKey::new(deps_live.object_id, deps_live.revision + 5),
            &deps_abs,
            sha256(b"human-override-deps"),
            Some(ObjectRevKey::new(deps_live.object_id, deps_live.revision)),
            Some(deps_live.digest),
        )],
    );
    graph.add_operation(overwrite_op).expect("add overwrite");

    let plan = graph
        .plan_recovery(2, &["op_001"], &workspace_caller(), &default_limits())
        .expect("plan");
    assert!(!plan.auto_promotable);
    assert_eq!(plan.class_of("op_001"), Some(ImpactClass::ResolveConflict));
    assert_eq!(
        plan.class_of("op_007_overwrite"),
        Some(ImpactClass::ResolveConflict)
    );
    assert!(
        plan.diagnostics
            .iter()
            .any(|d| d.kind == DiagnosticKind::LaterOverwriteConflict)
    );

    let mut rename_graph = trace.build_impact_graph().expect("graph");
    let mut rename_out = ObjectRevRef::output(
        ObjectRevKey::new(deps_live.object_id, deps_live.revision + 1),
        workspace_path(DEFAULT_WORKSPACE_SCOPE, "deps_renamed.toml"),
        deps_live.digest,
        Some(ObjectRevKey::new(deps_live.object_id, deps_live.revision)),
        Some(deps_live.digest),
    );
    rename_out.renamed_from = Some(deps_abs.clone());
    let rename_op = make_simple_op(
        "op_008_rename",
        8,
        None,
        RecoveryClass::DirectInverse,
        vec![ObjectRevRef::input(
            ObjectRevKey::new(deps_live.object_id, deps_live.revision),
            &deps_abs,
            deps_live.digest,
        )],
        vec![rename_out],
    );
    rename_graph.add_operation(rename_op).expect("add rename");
    let rename_plan = rename_graph
        .plan_recovery(3, &["op_001"], &workspace_caller(), &default_limits())
        .expect("rename plan");
    assert!(!rename_plan.auto_promotable);
    assert_eq!(
        rename_plan.class_of("op_008_rename"),
        Some(ImpactClass::ResolveConflict)
    );
    assert!(
        rename_plan
            .diagnostics
            .iter()
            .any(|d| d.kind == DiagnosticKind::RenameConflict)
    );
}

#[test]
fn impact_shared_inputs_recompute_all_affected_consumers_and_preserve_unrelated_readers() {
    let (_fs, trace) = build_fixture5_on_rusticfs(DEFAULT_SEED).expect("fixture5");
    let mut graph = trace.build_impact_graph().expect("graph");
    let deps_abs = workspace_path(DEFAULT_WORKSPACE_SCOPE, DEPS_REL_PATH);
    let intro_abs = workspace_path(DEFAULT_WORKSPACE_SCOPE, INTRO_REL_PATH);
    let deps_live = trace.live_revisions[&deps_abs].clone();
    let intro_live = trace.live_revisions[&intro_abs].clone();

    // Second consumer reading BOTH deps.toml@rev_1 and shared docs/intro.md@rev_0 -> Recompute.
    let mut second_consumer = make_simple_op(
        "op_007_index",
        7,
        Some("mission_3"),
        RecoveryClass::DeterministicReplay,
        vec![
            ObjectRevRef::input(
                ObjectRevKey::new(deps_live.object_id, deps_live.revision),
                &deps_abs,
                deps_live.digest,
            ),
            ObjectRevRef::input(
                ObjectRevKey::new(intro_live.object_id, intro_live.revision),
                &intro_abs,
                intro_live.digest,
            ),
        ],
        vec![ObjectRevRef::output(
            ObjectRevKey::new(801, 1),
            workspace_path(DEFAULT_WORKSPACE_SCOPE, "dist/index.txt"),
            sha256(b"idx"),
            None,
            None,
        )],
    );
    second_consumer.adapter_id = Some("continuum.render_index".into());
    second_consumer.adapter_version = Some("1.0.0".into());
    graph
        .add_operation(second_consumer)
        .expect("add second consumer");

    // Unrelated consumer reading ONLY shared docs/intro.md@rev_0 (untouched by op_001) -> Preserve.
    let mut intro_only = make_simple_op(
        "op_008_toc",
        8,
        Some("mission_3"),
        RecoveryClass::DeterministicReplay,
        vec![ObjectRevRef::input(
            ObjectRevKey::new(intro_live.object_id, intro_live.revision),
            &intro_abs,
            intro_live.digest,
        )],
        vec![ObjectRevRef::output(
            ObjectRevKey::new(802, 1),
            workspace_path(DEFAULT_WORKSPACE_SCOPE, "dist/toc.txt"),
            sha256(b"toc"),
            None,
            None,
        )],
    );
    intro_only.adapter_id = Some("continuum.render_toc".into());
    intro_only.adapter_version = Some("1.0.0".into());
    graph.add_operation(intro_only).expect("add intro only");

    let plan = graph
        .plan_recovery(4, &["op_001"], &workspace_caller(), &default_limits())
        .expect("plan shared inputs");
    assert!(plan.auto_promotable);
    assert_eq!(plan.class_of("op_003"), Some(ImpactClass::Recompute));
    assert_eq!(plan.class_of("op_007_index"), Some(ImpactClass::Recompute));
    assert_eq!(plan.class_of("op_008_toc"), Some(ImpactClass::Preserve));
}

#[test]
fn impact_missing_read_edge_expired_version_uninstrumented_and_multiple_producers() {
    let (_fs, trace) = build_fixture5_on_rusticfs(DEFAULT_SEED).expect("fixture5");

    // 1. Missing read edge on post-target op prevents proving independence.
    let mut g_missing = trace.build_impact_graph().expect("graph");
    let mut uninstrumented_op = make_simple_op(
        "op_009_mystery",
        9,
        None,
        RecoveryClass::DirectInverse,
        Vec::new(),
        vec![ObjectRevRef::output(
            ObjectRevKey::new(900, 1),
            workspace_path(DEFAULT_WORKSPACE_SCOPE, "docs/mystery.md"),
            sha256(b"mystery"),
            None,
            None,
        )],
    );
    uninstrumented_op.missing_read_edges = true;
    g_missing
        .add_operation(uninstrumented_op)
        .expect("add mystery op");
    let plan_missing = g_missing
        .plan_recovery(10, &["op_001"], &workspace_caller(), &default_limits())
        .expect("plan missing");
    assert!(!plan_missing.auto_promotable);
    assert_eq!(
        plan_missing.class_of("op_009_mystery"),
        Some(ImpactClass::Review)
    );
    assert!(
        plan_missing
            .diagnostics
            .iter()
            .any(|d| d.kind == DiagnosticKind::MissingReadEdge)
    );

    // 2. Uninstrumented out-of-band edit to docs/intro.md escalates op_003 to Review.
    let mut g_uninst = trace.build_impact_graph().expect("graph");
    g_uninst
        .mark_uninstrumented_write(
            &workspace_path(DEFAULT_WORKSPACE_SCOPE, INTRO_REL_PATH),
            "out-of-band editor write",
        )
        .expect("mark uninstrumented");
    let plan_uninst = g_uninst
        .plan_recovery(101, &["op_001"], &workspace_caller(), &default_limits())
        .expect("plan uninstrumented");
    assert!(!plan_uninst.auto_promotable);
    assert_eq!(plan_uninst.class_of("op_003"), Some(ImpactClass::Review));
    assert!(
        plan_uninst
            .diagnostics
            .iter()
            .any(|d| d.kind == DiagnosticKind::UninstrumentedWrite)
    );

    // 3. Expired preimage revision for op_001 blocks removal.
    let mut g_expired_pre = trace.build_impact_graph().expect("graph");
    let op1_pre_key = trace.operations[0].outputs[0]
        .before_rev
        .expect("op_001 before_rev");
    g_expired_pre.set_revision_availability(op1_pre_key, PinAvailability::Expired);
    let plan_exp_pre = g_expired_pre
        .plan_recovery(11, &["op_001"], &workspace_caller(), &default_limits())
        .expect("plan expired preimage");
    assert!(!plan_exp_pre.auto_promotable);
    assert_eq!(plan_exp_pre.class_of("op_001"), Some(ImpactClass::Blocked));
    assert!(
        plan_exp_pre
            .diagnostics
            .iter()
            .any(|d| d.kind == DiagnosticKind::ExpiredOrDeletedRevision)
    );

    // 4. Deleted input revision for op_003 blocks recompute.
    let mut g_deleted_inp = trace.build_impact_graph().expect("graph");
    let intro_key = trace.operations[2].inputs[1].key;
    g_deleted_inp.set_revision_availability(intro_key, PinAvailability::Deleted);
    let plan_del_inp = g_deleted_inp
        .plan_recovery(12, &["op_001"], &workspace_caller(), &default_limits())
        .expect("plan deleted input");
    assert!(!plan_del_inp.auto_promotable);
    assert_eq!(plan_del_inp.class_of("op_003"), Some(ImpactClass::Blocked));

    // 5. Multiple producers for same (object_id, revision) -> ResolveConflict.
    let mut g_multi = trace.build_impact_graph().expect("graph");
    let deps_out_ref = trace.operations[0].outputs[0].clone();
    let dup_producer = make_simple_op(
        "op_001_dup_producer",
        1,
        Some("mission_alt"),
        RecoveryClass::ScopedSnapshotRestore,
        Vec::new(),
        vec![deps_out_ref],
    );
    g_multi
        .add_operation(dup_producer)
        .expect("add dup producer");
    let plan_multi = g_multi
        .plan_recovery(13, &["op_001"], &workspace_caller(), &default_limits())
        .expect("plan multi producer");
    assert!(!plan_multi.auto_promotable);
    assert_eq!(
        plan_multi.class_of("op_001"),
        Some(ImpactClass::ResolveConflict)
    );
    assert!(
        plan_multi
            .diagnostics
            .iter()
            .any(|d| d.kind == DiagnosticKind::MultipleProducers)
    );
}

#[test]
fn impact_restricted_dependency_blocks_safely_without_leaking_paths_or_ids() {
    let (_fs, trace) = build_fixture5_on_rusticfs(DEFAULT_SEED).expect("fixture5");
    let mut graph = trace.build_impact_graph().expect("graph");
    let deps_abs = workspace_path(DEFAULT_WORKSPACE_SCOPE, DEPS_REL_PATH);
    let deps_live = trace.live_revisions[&deps_abs].clone();

    let restricted_secret_path = "/workspace/private_hr/payroll_secret_2026.csv";
    let vault_secret_path = "/vault/secret_signing_key.pem";
    let restricted_op = make_simple_op(
        "op_secret_payroll_sync",
        7,
        Some("mission_restricted"),
        RecoveryClass::DeterministicReplay,
        vec![
            ObjectRevRef::input(
                ObjectRevKey::new(deps_live.object_id, deps_live.revision),
                &deps_abs,
                deps_live.digest,
            ),
            ObjectRevRef::input(
                ObjectRevKey::new(777, 1),
                vault_secret_path,
                sha256(b"vault-key"),
            ),
        ],
        vec![ObjectRevRef::output(
            ObjectRevKey::new(778, 1),
            restricted_secret_path,
            sha256(b"secret-payroll"),
            None,
            None,
        )],
    );
    graph
        .add_operation(restricted_op)
        .expect("add restricted op");

    let mut transitive_op = make_simple_op(
        "op_public_summary",
        8,
        Some("mission_public"),
        RecoveryClass::DeterministicReplay,
        vec![ObjectRevRef::input(
            ObjectRevKey::new(778, 1),
            workspace_path(DEFAULT_WORKSPACE_SCOPE, "dist/summary.txt"),
            sha256(b"secret-payroll"),
        )],
        vec![ObjectRevRef::output(
            ObjectRevKey::new(779, 1),
            workspace_path(DEFAULT_WORKSPACE_SCOPE, "dist/summary_out.txt"),
            sha256(b"summary"),
            None,
            None,
        )],
    );
    transitive_op.adapter_id = Some(RENDER_BUNDLE_ADAPTER_ID.into());
    transitive_op.adapter_version = Some(RENDER_BUNDLE_ADAPTER_VERSION.into());
    graph
        .add_operation(transitive_op)
        .expect("add transitive op");

    graph
        .revoke_scope("/workspace/private_hr")
        .expect("revoke private_hr");
    let plan = graph
        .plan_recovery(20, &["op_001"], &workspace_caller(), &default_limits())
        .expect("plan with restricted dep");

    assert!(plan.has_restricted_dependency);
    assert!(!plan.auto_promotable);
    assert!(
        plan.entries
            .iter()
            .any(|e| e.opaque_restricted && e.classification == ImpactClass::Blocked),
        "restricted dependency must be surfaced as opaque Blocked marker, never silently safe"
    );
    assert_eq!(
        plan.class_of("op_public_summary"),
        Some(ImpactClass::Blocked)
    );

    let summary = render_impact_summary(&plan);
    let forbidden_tokens = [
        "payroll_secret_2026",
        "private_hr",
        "secret_signing_key",
        "/vault",
        "op_secret_payroll_sync",
    ];
    for tok in forbidden_tokens {
        assert!(
            !summary.contains(tok),
            "CLI summary leaked restricted token '{tok}':\n{summary}"
        );
        for entry in &plan.entries {
            assert!(!entry.op_id.contains(tok));
            assert!(!entry.reason.contains(tok));
            assert!(!entry.evidence_ref.contains(tok));
            assert!(entry.affected_paths.iter().all(|p| !p.contains(tok)));
        }
        for diag in &plan.diagnostics {
            assert!(!diag.op_id.contains(tok));
            assert!(!diag.detail.contains(tok));
        }
        assert!(plan.pinned_base_revisions.keys().all(|k| !k.contains(tok)));
    }
}

#[test]
fn impact_cycles_traversal_limits_control_tool_edges_and_base_drift() {
    // 1. True cycle fails closed.
    let mut g_cycle = ImpactGraph::new(FIXTURE5_SPACE_ID).expect("graph");
    let mut op_a = make_simple_op(
        "op_a",
        1,
        None,
        RecoveryClass::ScopedSnapshotRestore,
        vec![ObjectRevRef::input(
            ObjectRevKey::new(10, 1),
            "/workspace/a.txt",
            sha256(b"a0"),
        )],
        vec![ObjectRevRef::output(
            ObjectRevKey::new(10, 2),
            "/workspace/a.txt",
            sha256(b"a1"),
            Some(ObjectRevKey::new(10, 1)),
            Some(sha256(b"a0")),
        )],
    );
    op_a.control_deps.push(ControlDependency {
        upstream_op_id: "op_b".into(),
        reason: "feedback loop".into(),
    });
    let mut op_b = make_simple_op(
        "op_b",
        2,
        None,
        RecoveryClass::DeterministicReplay,
        vec![ObjectRevRef::input(
            ObjectRevKey::new(10, 2),
            "/workspace/a.txt",
            sha256(b"a1"),
        )],
        vec![ObjectRevRef::output(
            ObjectRevKey::new(11, 1),
            "/workspace/b.txt",
            sha256(b"b1"),
            None,
            None,
        )],
    );
    op_b.adapter_id = Some("adapter.b".into());
    op_b.adapter_version = Some("1.0.0".into());
    g_cycle.add_operation(op_a).expect("add op_a");
    g_cycle.add_operation(op_b).expect("add op_b");

    let cycle_plan = g_cycle
        .plan_recovery(30, &["op_a"], &workspace_caller(), &default_limits())
        .expect("cycle plan");
    assert!(!cycle_plan.auto_promotable);
    assert_eq!(cycle_plan.class_of("op_a"), Some(ImpactClass::Blocked));
    assert_eq!(cycle_plan.class_of("op_b"), Some(ImpactClass::Blocked));
    assert!(
        cycle_plan
            .diagnostics
            .iter()
            .any(|d| d.kind == DiagnosticKind::CycleDetected)
    );

    // 2. Diamond DAG + tool_env_version edge is NOT flagged as a cycle.
    let mut g_diamond = ImpactGraph::new(FIXTURE5_SPACE_ID).expect("graph");
    let mut root = make_simple_op(
        "d_root",
        1,
        None,
        RecoveryClass::ScopedSnapshotRestore,
        Vec::new(),
        vec![ObjectRevRef::output(
            ObjectRevKey::new(20, 2),
            "/workspace/root.toml",
            sha256(b"r"),
            Some(ObjectRevKey::new(20, 1)),
            Some(sha256(b"r0")),
        )],
    );
    root.produced_tool_env = Some("rustc-1.98.1-custom".into());
    let mut left = make_simple_op(
        "d_left",
        2,
        None,
        RecoveryClass::DeterministicReplay,
        vec![ObjectRevRef::input(
            ObjectRevKey::new(20, 2),
            "/workspace/root.toml",
            sha256(b"r"),
        )],
        vec![ObjectRevRef::output(
            ObjectRevKey::new(21, 1),
            "/workspace/left.out",
            sha256(b"l"),
            None,
            None,
        )],
    );
    left.adapter_id = Some("adapter.left".into());
    left.adapter_version = Some("1.0.0".into());
    let mut right = make_simple_op(
        "d_right",
        3,
        None,
        RecoveryClass::DeterministicReplay,
        Vec::new(),
        vec![ObjectRevRef::output(
            ObjectRevKey::new(22, 1),
            "/workspace/right.out",
            sha256(b"ri"),
            None,
            None,
        )],
    );
    right.consumed_tool_envs.push("rustc-1.98.1-custom".into());
    right.adapter_id = Some("adapter.right".into());
    right.adapter_version = Some("1.0.0".into());
    let mut join = make_simple_op(
        "d_join",
        4,
        None,
        RecoveryClass::DeterministicReplay,
        vec![
            ObjectRevRef::input(
                ObjectRevKey::new(21, 1),
                "/workspace/left.out",
                sha256(b"l"),
            ),
            ObjectRevRef::input(
                ObjectRevKey::new(22, 1),
                "/workspace/right.out",
                sha256(b"ri"),
            ),
        ],
        vec![ObjectRevRef::output(
            ObjectRevKey::new(23, 1),
            "/workspace/join.out",
            sha256(b"j"),
            None,
            None,
        )],
    );
    join.adapter_id = Some("adapter.join".into());
    join.adapter_version = Some("1.0.0".into());
    for op in [root, left, right, join] {
        g_diamond.add_operation(op).expect("add diamond op");
    }
    let diamond_plan = g_diamond
        .plan_recovery(31, &["d_root"], &workspace_caller(), &default_limits())
        .expect("diamond plan");
    assert!(diamond_plan.auto_promotable);
    assert_eq!(
        diamond_plan.class_of("d_left"),
        Some(ImpactClass::Recompute)
    );
    assert_eq!(
        diamond_plan.class_of("d_right"),
        Some(ImpactClass::Recompute)
    );
    assert_eq!(
        diamond_plan.class_of("d_join"),
        Some(ImpactClass::Recompute)
    );

    // 3. Traversal limit hit forces incomplete & non-auto-promotable plan.
    let (mut fs, trace) = build_fixture5_on_rusticfs(DEFAULT_SEED).expect("fixture5");
    let graph = trace.build_impact_graph().expect("graph");
    let tight_limits = TraversalLimits {
        max_nodes: 16,
        max_depth: 0,
        max_steps: 16,
        scope: DEFAULT_WORKSPACE_SCOPE.to_string(),
    };
    let trunc_plan = graph
        .plan_recovery(32, &["op_001"], &workspace_caller(), &tight_limits)
        .expect("truncated plan");
    assert!(!trunc_plan.complete);
    assert!(trunc_plan.truncated);
    assert!(!trunc_plan.auto_promotable);
    assert!(
        trunc_plan
            .diagnostics
            .iter()
            .any(|d| d.kind == DiagnosticKind::TraversalLimitExceeded)
    );

    // 4. Base drift after planning detected against real RusticFS.
    let clean_plan = graph
        .plan_recovery(33, &["op_001"], &workspace_caller(), &default_limits())
        .expect("clean plan");
    let intro_abs = workspace_path(DEFAULT_WORKSPACE_SCOPE, INTRO_REL_PATH);
    write_fs_file(
        &mut fs,
        TreeRef::Live,
        &intro_abs,
        b"mutated after plan",
        999,
    )
    .expect("mutate live file");
    let drift = detect_base_drift_on_fs(&clean_plan, &fs).expect("drift check");
    assert!(drift.drifted);
    assert_eq!(drift.entries.len(), 1);
    assert_eq!(drift.entries[0].path, intro_abs);
    assert_eq!(drift.entries[0].kind, DriftKind::RevisionChanged);
}

#[test]
fn impact_labeled_fixture_accuracy_and_constant_subgraph_scaling() {
    let build_scaled_graph =
        |unrelated_count: usize| -> (ImpactGraph, BTreeMap<String, ImpactClass>) {
            let mut g = ImpactGraph::new(FIXTURE5_SPACE_ID).expect("graph");
            let mut labels = BTreeMap::new();

            let target = make_simple_op(
                "op_target",
                1,
                Some("mission_1"),
                RecoveryClass::ScopedSnapshotRestore,
                vec![ObjectRevRef::input(
                    ObjectRevKey::new(1, 1),
                    "/workspace/deps.toml",
                    sha256(b"A"),
                )],
                vec![ObjectRevRef::output(
                    ObjectRevKey::new(1, 2),
                    "/workspace/deps.toml",
                    sha256(b"B"),
                    Some(ObjectRevKey::new(1, 1)),
                    Some(sha256(b"A")),
                )],
            );
            g.add_operation(target).expect("target");
            labels.insert("op_target".into(), ImpactClass::Remove);

            let mut dep1 = make_simple_op(
                "op_dep_1",
                2,
                Some("mission_2"),
                RecoveryClass::DeterministicReplay,
                vec![ObjectRevRef::input(
                    ObjectRevKey::new(1, 2),
                    "/workspace/deps.toml",
                    sha256(b"B"),
                )],
                vec![ObjectRevRef::output(
                    ObjectRevKey::new(2, 1),
                    "/workspace/mid.txt",
                    sha256(b"mid"),
                    None,
                    None,
                )],
            );
            dep1.adapter_id = Some("adapter.mid".into());
            dep1.adapter_version = Some("1.0.0".into());
            g.add_operation(dep1).expect("dep1");
            labels.insert("op_dep_1".into(), ImpactClass::Recompute);

            let mut dep2 = make_simple_op(
                "op_dep_2",
                3,
                Some("mission_3"),
                RecoveryClass::DeterministicReplay,
                vec![ObjectRevRef::input(
                    ObjectRevKey::new(2, 1),
                    "/workspace/mid.txt",
                    sha256(b"mid"),
                )],
                vec![ObjectRevRef::output(
                    ObjectRevKey::new(3, 1),
                    "/workspace/final.txt",
                    sha256(b"fin"),
                    None,
                    None,
                )],
            );
            dep2.adapter_id = Some("adapter.final".into());
            dep2.adapter_version = Some("1.0.0".into());
            g.add_operation(dep2).expect("dep2");
            labels.insert("op_dep_2".into(), ImpactClass::Recompute);

            for i in 0..unrelated_count {
                let id = format!("op_unrelated_{i}");
                let obj_id = 100 + i as u64;
                let op = make_simple_op(
                    &id,
                    10 + i as u64,
                    Some("mission_1"),
                    RecoveryClass::DirectInverse,
                    Vec::new(),
                    vec![ObjectRevRef::output(
                        ObjectRevKey::new(obj_id, 1),
                        format!("/workspace/docs/u_{i}.md"),
                        sha256(id.as_bytes()),
                        None,
                        None,
                    )],
                );
                g.add_operation(op).expect("unrelated");
                labels.insert(id, ImpactClass::Preserve);
            }
            (g, labels)
        };

    let (small_g, small_labels) = build_scaled_graph(10);
    let (large_g, large_labels) = build_scaled_graph(300);

    let small_plan = small_g
        .plan_recovery(40, &["op_target"], &workspace_caller(), &default_limits())
        .expect("small plan");
    let large_plan = large_g
        .plan_recovery(41, &["op_target"], &workspace_caller(), &default_limits())
        .expect("large plan");

    let small_eval = evaluate_against_labels(&small_plan, &small_labels);
    let large_eval = evaluate_against_labels(&large_plan, &large_labels);

    assert!(small_eval.is_perfect());
    assert!(large_eval.is_perfect());
    assert!(large_eval.missed_dependencies.is_empty());
    assert!(large_eval.false_positives.is_empty());
    assert_eq!(
        small_eval.traversal_steps, large_eval.traversal_steps,
        "revision-indexed traversal steps must depend on affected subgraph, not total history size"
    );
    assert_eq!(large_eval.visited_nodes, 3);
    assert_eq!(large_eval.total_graph_ops, 303);
}
