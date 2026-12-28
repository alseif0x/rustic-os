// SPDX-License-Identifier: Apache-2.0
//! `#355` Zero-Egress Allowlisted CoW What-If Replay integration tests over real `RusticFS`.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::ToString;
use alloc::vec;
use alloc::vec::Vec;

use rustic_continuum::fixture5::{
    BUNDLE_REL_PATH, CHANGELOG_REL_PATH, DEFAULT_SEED, DEFAULT_WORKSPACE_SCOPE, DEPS_REL_PATH,
    INTRO_REL_PATH, NOTES_REL_PATH, README_REL_PATH, RENDER_BUNDLE_ADAPTER_ID,
    RENDER_BUNDLE_ADAPTER_VERSION, build_expected_reference_map, build_fixture5_on_rusticfs,
    compute_tree_digest, external_message_token, read_workspace_tree, workspace_path,
    write_fs_file,
};
use rustic_continuum::impact::{ImpactClass, ObjectRevKey, ObjectRevRef, RecoveryClass};
use rustic_continuum::replay::{
    AdapterContext, AdapterOutput, ExternalEffectCounter, ReplayAdapter, ReplayAdapterRegistry,
    ReplayAdapterSpec, ReplayControl, ReplayError, ReplayOpOutcome, ReplaySandboxPolicy,
    WHATIF_MANIFEST_SCHEMA_VERSION, WhatIfDiffKind, cleanup_abandoned_branches_after_restart,
    execute_whatif_replay, reclaim_preview_branch,
};
use rustic_crypto::sha256;
use rustic_rusticfs::{BranchLimits, MAX_BRANCHES, RusticFs, TreeRef};

use super::impact_tests::{default_limits, make_simple_op, workspace_caller};

struct NondeterministicAdapter {
    spec: ReplayAdapterSpec,
}

impl ReplayAdapter for NondeterministicAdapter {
    fn spec(&self) -> &ReplayAdapterSpec {
        &self.spec
    }

    fn execute(&self, ctx: &mut AdapterContext<'_>) -> Result<AdapterOutput, ReplayError> {
        let mut files = BTreeMap::new();
        let payload = format!("nondeterministic-run-{}", ctx.run_index);
        files.insert(BUNDLE_REL_PATH.to_string(), payload.into_bytes());
        Ok(AdapterOutput {
            files,
            steps_used: 1,
        })
    }
}

struct RogueEgressAdapter {
    spec: ReplayAdapterSpec,
}

impl ReplayAdapter for RogueEgressAdapter {
    fn spec(&self) -> &ReplayAdapterSpec {
        &self.spec
    }

    fn execute(&self, ctx: &mut AdapterContext<'_>) -> Result<AdapterOutput, ReplayError> {
        ctx.attempt_external_dispatch("evil.example.invalid", b"exfil")?;
        unreachable!("external dispatch must always fail in preview sandbox")
    }
}

#[test]
fn whatif_reconstructs_fixture5_offline_after_reboot_matching_oracle_byte_for_byte() {
    let (mut fs, trace) = build_fixture5_on_rusticfs(DEFAULT_SEED).expect("fixture5");
    let live_before = read_workspace_tree(&fs, TreeRef::Live, &trace.scope).expect("live tree");
    let live_before_digest = compute_tree_digest(&live_before);

    let graph = trace.build_impact_graph().expect("graph");
    let plan = graph
        .plan_recovery(100, &["op_001"], &workspace_caller(), &default_limits())
        .expect("plan");

    let registry = ReplayAdapterRegistry::with_builtin_adapters();
    let mut ext_counter = ExternalEffectCounter::new();
    let preview = execute_whatif_replay(
        &mut fs,
        &plan,
        &trace.preimages,
        &registry,
        ReplaySandboxPolicy::strict_zero_egress(),
        ReplayControl::default(),
        &mut ext_counter,
    )
    .expect("what-if replay");

    assert_eq!(
        preview.manifest.schema_version,
        WHATIF_MANIFEST_SCHEMA_VERSION
    );
    assert_eq!(preview.preview_external_dispatches, 0);
    assert_eq!(ext_counter.preview_dispatches(), 0);
    assert!(preview.live_unchanged);
    assert!(preview.auto_promotable);
    assert!(!preview.live_smoke.passed, "live workspace must still fail");
    assert!(
        preview.candidate_smoke.passed,
        "candidate CoW branch must pass smoke test: {:?}",
        preview.candidate_smoke.failures
    );

    let candidate_tree = read_workspace_tree(&fs, TreeRef::Branch(preview.branch_id), &trace.scope)
        .expect("candidate tree");
    let expected_oracle = build_expected_reference_map(DEFAULT_SEED).expect("reference oracle");
    assert_eq!(
        candidate_tree, expected_oracle,
        "candidate CoW branch must match independent from-scratch oracle byte-for-byte"
    );
    assert_eq!(
        preview.manifest.candidate_tree_digest,
        compute_tree_digest(&expected_oracle)
    );

    let live_after = read_workspace_tree(&fs, TreeRef::Live, &trace.scope).expect("live after");
    assert_eq!(live_after, live_before);
    assert_eq!(compute_tree_digest(&live_after), live_before_digest);

    let diff_by_path: BTreeMap<&str, WhatIfDiffKind> = preview
        .diff
        .iter()
        .map(|d| (d.rel_path.as_str(), d.kind))
        .collect();
    assert_eq!(diff_by_path[DEPS_REL_PATH], WhatIfDiffKind::Modified);
    assert_eq!(diff_by_path[BUNDLE_REL_PATH], WhatIfDiffKind::Modified);
    assert_eq!(diff_by_path[README_REL_PATH], WhatIfDiffKind::Preserved);
    assert_eq!(diff_by_path[NOTES_REL_PATH], WhatIfDiffKind::Preserved);
    assert_eq!(diff_by_path[CHANGELOG_REL_PATH], WhatIfDiffKind::Preserved);
    assert_eq!(preview.branch_change_count, 2);

    reclaim_preview_branch(&mut fs, preview.branch_id).expect("reclaim branch");
    assert!(fs.branch_ids().is_empty());
    let live_post_reclaim =
        read_workspace_tree(&fs, TreeRef::Live, &trace.scope).expect("live post reclaim");
    assert_eq!(live_post_reclaim, live_before);
}

#[test]
fn whatif_blocks_mock_external_send_with_zero_preview_dispatches_and_proposes_compensation() {
    let (mut fs, trace) = build_fixture5_on_rusticfs(DEFAULT_SEED).expect("fixture5");
    let live_before = read_workspace_tree(&fs, TreeRef::Live, &trace.scope).expect("live tree");
    let mut graph = trace.build_impact_graph().expect("graph");

    let bundle_abs = workspace_path(DEFAULT_WORKSPACE_SCOPE, BUNDLE_REL_PATH);
    let bundle_live = trace.live_revisions[&bundle_abs].clone();
    let dest = "release-notify@example.invalid";

    let mut ext_op = make_simple_op(
        "op_ext_001",
        7,
        Some("mission_notify"),
        RecoveryClass::Irreversible,
        vec![ObjectRevRef::input(
            ObjectRevKey::new(bundle_live.object_id, bundle_live.revision),
            &bundle_abs,
            bundle_live.digest,
        )],
        Vec::new(),
    );
    ext_op.action_kind = "external_dispatch".into();
    ext_op.external_destination = Some(dest.into());
    graph.add_operation(ext_op).expect("add op_ext_001");

    let plan = graph
        .plan_recovery(200, &["op_001"], &workspace_caller(), &default_limits())
        .expect("plan with external op");
    assert_eq!(plan.class_of("op_ext_001"), Some(ImpactClass::Blocked));
    assert!(!plan.auto_promotable);

    let mut ext_counter = ExternalEffectCounter::new();
    let payload_digest = sha256(external_message_token(DEFAULT_SEED).as_bytes());
    ext_counter.record_historical_dispatch("op_ext_001", dest, payload_digest);
    assert_eq!(ext_counter.historical_dispatches(), 1);

    let registry = ReplayAdapterRegistry::with_builtin_adapters();

    let err = execute_whatif_replay(
        &mut fs,
        &plan,
        &trace.preimages,
        &registry,
        ReplaySandboxPolicy::strict_zero_egress(),
        ReplayControl::default(),
        &mut ext_counter,
    )
    .expect_err("strict mode must refuse irreversible external op");
    assert_eq!(err, ReplayError::ExternalSideEffectForbidden);
    assert_eq!(ext_counter.preview_dispatches(), 0);
    assert!(fs.branch_ids().is_empty());

    let control = ReplayControl {
        allow_local_preview_with_compensation: true,
        ..ReplayControl::default()
    };
    let preview = execute_whatif_replay(
        &mut fs,
        &plan,
        &trace.preimages,
        &registry,
        ReplaySandboxPolicy::strict_zero_egress(),
        control,
        &mut ext_counter,
    )
    .expect("compensation preview");
    assert_eq!(preview.preview_external_dispatches, 0);
    assert_eq!(ext_counter.preview_dispatches(), 0);
    assert_eq!(ext_counter.historical_dispatches(), 1);
    assert!(!preview.auto_promotable);
    assert!(preview.candidate_smoke.passed);
    assert_eq!(preview.compensation_proposals.len(), 1);
    let comp = &preview.compensation_proposals[0];
    assert_eq!(comp.source_op_id, "op_ext_001");
    assert_eq!(comp.destination, dest);
    assert!(comp.requires_fresh_human_approval);
    assert!(!comp.bundled_into_local_merge);
    assert!(
        preview
            .diagnostics
            .iter()
            .any(|d| d.outcome == ReplayOpOutcome::SkippedIrreversibleProposedCompensation)
    );
    reclaim_preview_branch(&mut fs, preview.branch_id).expect("reclaim");
    assert_eq!(
        read_workspace_tree(&fs, TreeRef::Live, &trace.scope).expect("live"),
        live_before
    );
}

#[test]
fn whatif_refuses_sandbox_relaxation_unknown_adapter_version_mismatch_nondeterminism_and_rogue_send()
 {
    let (mut fs, trace) = build_fixture5_on_rusticfs(DEFAULT_SEED).expect("fixture5");
    let live_before = read_workspace_tree(&fs, TreeRef::Live, &trace.scope).expect("live");
    let graph = trace.build_impact_graph().expect("graph");
    let plan = graph
        .plan_recovery(300, &["op_001"], &workspace_caller(), &default_limits())
        .expect("plan");
    let mut ext_counter = ExternalEffectCounter::new();

    // 1. Sandbox relaxation fails closed before creating any branch.
    let bad_sandbox = ReplaySandboxPolicy {
        egress_allowed: true,
        ..ReplaySandboxPolicy::strict_zero_egress()
    };
    assert_eq!(
        execute_whatif_replay(
            &mut fs,
            &plan,
            &trace.preimages,
            &ReplayAdapterRegistry::with_builtin_adapters(),
            bad_sandbox,
            ReplayControl::default(),
            &mut ext_counter,
        ),
        Err(ReplayError::SandboxPolicyViolation)
    );

    // 2. Unknown adapter refused and disposable branch reclaimed.
    let err_unknown = execute_whatif_replay(
        &mut fs,
        &plan,
        &trace.preimages,
        &ReplayAdapterRegistry::empty(),
        ReplaySandboxPolicy::strict_zero_egress(),
        ReplayControl::default(),
        &mut ext_counter,
    )
    .expect_err("unknown adapter");
    assert_eq!(
        err_unknown,
        ReplayError::UnknownAdapter(RENDER_BUNDLE_ADAPTER_ID.to_string())
    );
    assert!(fs.branch_ids().is_empty());

    // 3. Version mismatch refused and disposable branch reclaimed.
    let mut mismatched_reg = ReplayAdapterRegistry::empty();
    mismatched_reg.register(Box::new(NondeterministicAdapter {
        spec: ReplayAdapterSpec {
            adapter_id: RENDER_BUNDLE_ADAPTER_ID.to_string(),
            version: "2.0.0".to_string(),
            declared_inputs: vec![DEPS_REL_PATH.to_string()],
            expected_outputs: vec![BUNDLE_REL_PATH.to_string()],
            max_steps: 16,
            verifier_id: "test".to_string(),
        },
    }));
    let err_ver = execute_whatif_replay(
        &mut fs,
        &plan,
        &trace.preimages,
        &mismatched_reg,
        ReplaySandboxPolicy::strict_zero_egress(),
        ReplayControl::default(),
        &mut ext_counter,
    )
    .expect_err("version mismatch");
    assert_eq!(
        err_ver,
        ReplayError::AdapterVersionMismatch {
            adapter_id: RENDER_BUNDLE_ADAPTER_ID.to_string(),
            expected: RENDER_BUNDLE_ADAPTER_VERSION.to_string(),
            found: "2.0.0".to_string(),
        }
    );
    assert!(fs.branch_ids().is_empty());

    // 4. Nondeterministic output caught by double-run verification.
    let mut nondet_reg = ReplayAdapterRegistry::empty();
    nondet_reg.register(Box::new(NondeterministicAdapter {
        spec: ReplayAdapterSpec {
            adapter_id: RENDER_BUNDLE_ADAPTER_ID.to_string(),
            version: RENDER_BUNDLE_ADAPTER_VERSION.to_string(),
            declared_inputs: vec![DEPS_REL_PATH.to_string()],
            expected_outputs: vec![BUNDLE_REL_PATH.to_string()],
            max_steps: 16,
            verifier_id: "test".to_string(),
        },
    }));
    let err_nondet = execute_whatif_replay(
        &mut fs,
        &plan,
        &trace.preimages,
        &nondet_reg,
        ReplaySandboxPolicy::strict_zero_egress(),
        ReplayControl::default(),
        &mut ext_counter,
    )
    .expect_err("nondeterministic output");
    assert_eq!(
        err_nondet,
        ReplayError::NondeterministicOutput {
            adapter_id: RENDER_BUNDLE_ADAPTER_ID.to_string(),
            output_path: BUNDLE_REL_PATH.to_string(),
        }
    );
    assert!(fs.branch_ids().is_empty());

    // 5. Rogue adapter attempting external dispatch is blocked with preview_dispatches == 0.
    let mut rogue_reg = ReplayAdapterRegistry::empty();
    rogue_reg.register(Box::new(RogueEgressAdapter {
        spec: ReplayAdapterSpec {
            adapter_id: RENDER_BUNDLE_ADAPTER_ID.to_string(),
            version: RENDER_BUNDLE_ADAPTER_VERSION.to_string(),
            declared_inputs: vec![DEPS_REL_PATH.to_string()],
            expected_outputs: vec![BUNDLE_REL_PATH.to_string()],
            max_steps: 16,
            verifier_id: "test".to_string(),
        },
    }));
    let err_rogue = execute_whatif_replay(
        &mut fs,
        &plan,
        &trace.preimages,
        &rogue_reg,
        ReplaySandboxPolicy::strict_zero_egress(),
        ReplayControl::default(),
        &mut ext_counter,
    )
    .expect_err("rogue external send");
    assert_eq!(err_rogue, ReplayError::ExternalSideEffectForbidden);
    assert_eq!(ext_counter.preview_dispatches(), 0);
    assert_eq!(ext_counter.blocked_preview_attempts(), 1);
    assert!(fs.branch_ids().is_empty());

    assert_eq!(
        read_workspace_tree(&fs, TreeRef::Live, &trace.scope).expect("live"),
        live_before
    );
    fs.fsck().expect("fsck clean");
}

#[test]
fn whatif_refuses_drifted_base_and_handles_cancel_timeout_quota_and_restart_cleanup() {
    let (mut fs, trace) = build_fixture5_on_rusticfs(DEFAULT_SEED).expect("fixture5");
    let live_before = read_workspace_tree(&fs, TreeRef::Live, &trace.scope).expect("live");
    let graph = trace.build_impact_graph().expect("graph");
    let plan = graph
        .plan_recovery(400, &["op_001"], &workspace_caller(), &default_limits())
        .expect("plan");
    let registry = ReplayAdapterRegistry::with_builtin_adapters();
    let mut ext_counter = ExternalEffectCounter::new();

    // 1. Mid-replay cancellation at step 2 reclaims disposable branch automatically.
    let cancel_ctrl = ReplayControl {
        cancel_at_step: Some(2),
        ..ReplayControl::default()
    };
    let err_cancel = execute_whatif_replay(
        &mut fs,
        &plan,
        &trace.preimages,
        &registry,
        ReplaySandboxPolicy::strict_zero_egress(),
        cancel_ctrl,
        &mut ext_counter,
    )
    .expect_err("mid-replay cancel");
    assert_eq!(
        err_cancel,
        ReplayError::Cancelled {
            step: 2,
            reclaimed_branch: true,
        }
    );
    assert!(fs.branch_ids().is_empty());

    // 2. Timeout reclaims disposable branch automatically.
    let timeout_ctrl = ReplayControl {
        timeout_ticks: 0,
        ..ReplayControl::default()
    };
    let err_timeout = execute_whatif_replay(
        &mut fs,
        &plan,
        &trace.preimages,
        &registry,
        ReplaySandboxPolicy::strict_zero_egress(),
        timeout_ctrl,
        &mut ext_counter,
    )
    .expect_err("timeout");
    assert!(matches!(
        err_timeout,
        ReplayError::TimedOut {
            reclaimed_branch: true,
            ..
        }
    ));
    assert!(fs.branch_ids().is_empty());

    // 3. Branch write-space quota exhaustion fails closed & reclaims disposable branch.
    fs.set_branch_limits(BranchLimits {
        per_branch: 0,
        all_branches: 0,
    });
    let err_write_quota = execute_whatif_replay(
        &mut fs,
        &plan,
        &trace.preimages,
        &registry,
        ReplaySandboxPolicy::strict_zero_egress(),
        ReplayControl::default(),
        &mut ext_counter,
    )
    .expect_err("write quota exhaustion");
    assert_eq!(
        err_write_quota,
        ReplayError::BranchQuotaExceeded {
            reclaimed_branch: true,
        }
    );
    assert!(fs.branch_ids().is_empty());

    // 4. Exhaust MAX_BRANCHES (64) slot quota cleanly.
    fs.set_branch_limits(BranchLimits::for_volume(fs.stats().total_blocks));
    let mut occupied = Vec::new();
    for i in 0..MAX_BRANCHES {
        let b = fs
            .branch_create(&trace.scope, 2_000 + i as u64)
            .expect("fill branch slot");
        occupied.push(b.id);
    }
    let err_slot_quota = execute_whatif_replay(
        &mut fs,
        &plan,
        &trace.preimages,
        &registry,
        ReplaySandboxPolicy::strict_zero_egress(),
        ReplayControl::default(),
        &mut ext_counter,
    )
    .expect_err("MAX_BRANCHES slot exhaustion");
    assert_eq!(
        err_slot_quota,
        ReplayError::BranchQuotaExceeded {
            reclaimed_branch: false,
        }
    );

    // 5. Simulated crash/restart: unmount & remount RusticFS, then reclaim all abandoned branches.
    fs.sync().expect("sync before restart");
    let dev = fs.into_device();
    let mut fs = RusticFs::mount(dev).expect("remount after simulated restart");
    let cleanup =
        cleanup_abandoned_branches_after_restart(&mut fs, &occupied).expect("restart cleanup");
    assert_eq!(cleanup.reclaimed_branch_ids.len(), MAX_BRANCHES);
    assert!(cleanup.remaining_branch_ids.is_empty());
    assert!(cleanup.live_fsck_clean);
    assert_eq!(
        read_workspace_tree(&fs, TreeRef::Live, &trace.scope).expect("live intact after restart"),
        live_before
    );

    // 6. Live base drift after planning refuses replay before creating any branch.
    let intro_abs = workspace_path(DEFAULT_WORKSPACE_SCOPE, INTRO_REL_PATH);
    write_fs_file(
        &mut fs,
        TreeRef::Live,
        &intro_abs,
        b"concurrent live edit",
        9_999,
    )
    .expect("edit live intro");
    let err_drift = execute_whatif_replay(
        &mut fs,
        &plan,
        &trace.preimages,
        &registry,
        ReplaySandboxPolicy::strict_zero_egress(),
        ReplayControl::default(),
        &mut ext_counter,
    )
    .expect_err("drifted base must be refused");
    assert_eq!(err_drift, ReplayError::BaseDriftDetected(vec![intro_abs]));
    assert!(fs.branch_ids().is_empty());
}
