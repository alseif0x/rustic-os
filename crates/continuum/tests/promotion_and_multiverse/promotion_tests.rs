// SPDX-License-Identifier: Apache-2.0
//! `#356` Exact-Approval Atomic 3-Way Promotion & Crash Recovery integration tests.

use rustic_agent::continuum_privacy::CallerAuthView;
use rustic_continuum::promotion::{
    CommitCrashPoint, NonRevertibleEffect, PROMOTION_SCHEMA_VERSION, PromotionApproval,
    PromotionAuthority, PromotionError, PromotionJournal, PromotionOutcome, PromotionPhase,
    PromotionRequest, cancel_promotion, promote_candidate, promote_candidate_with_hooks,
    reconcile_promotion_after_restart, validate_promotion_preconditions,
};
use rustic_crypto::sha256;
use rustic_rusticfs::{BranchState, ConflictReason, MergeOutcome, RusticFs, TreeRef};

use super::{
    WORKSPACE, ensure_dir, format_fs, read_file, seed_five_doc_workspace, workspace_caller,
    write_file,
};

fn build_candidate_branch(fs: &mut RusticFs<rustic_rusticfs::MemoryBlockDevice>) -> u64 {
    let branch = fs.branch_create(WORKSPACE, 10).expect("branch_create");
    write_file(
        fs,
        TreeRef::Branch(branch.id),
        "/workspace/deps.toml",
        b"dep = \"A\"\n",
        11,
    );
    write_file(
        fs,
        TreeRef::Branch(branch.id),
        "/workspace/dist/bundle.txt",
        b"bundle built with dep=A\n",
        12,
    );
    branch.id
}

#[test]
fn promotion_preserves_unrelated_live_edit_records_causal_correction_and_preserves_branch_undo() {
    let mut fs = format_fs(512);
    seed_five_doc_workspace(&mut fs);

    let mut journal = PromotionJournal::new();
    assert_eq!(journal.schema_version, PROMOTION_SCHEMA_VERSION);
    journal.record_historical_op(1, "op_001_bad_dep_B", WORKSPACE, 2);

    let branch_id = build_candidate_branch(&mut fs);
    let plan_digest = sha256(b"plan-remove-op-001");
    let approval = PromotionApproval::capture_from_branch(
        &fs,
        101,
        42,
        plan_digest,
        branch_id,
        &["/workspace/deps.toml", "/workspace/docs/intro.md"],
        7001,
        1_000,
        true,
    )
    .expect("capture approval");

    // Human edits an UNRELATED file and adds a new file AFTER preview & approval!
    write_file(
        &mut fs,
        TreeRef::Live,
        "/workspace/docs/notes.md",
        b"Human notes v2 written AFTER preview\n",
        20,
    );
    write_file(
        &mut fs,
        TreeRef::Live,
        "/workspace/docs/changelog.md",
        b"- added after preview\n",
        21,
    );

    let authority = PromotionAuthority::hardware_confirmed(workspace_caller());
    let req = PromotionRequest {
        idempotency_key: "promote-op-001-fix".to_string(),
        branch_id,
        caused_by_op_id: 1,
        approval,
        non_revertible_effects: vec![NonRevertibleEffect {
            effect_id: "ext-email-001".to_string(),
            destination: "team@example.test".to_string(),
            summary: "Prior notification email cannot be unsent by local merge".to_string(),
        }],
    };

    let outcome =
        promote_candidate(&mut fs, &mut journal, &req, &authority, 30).expect("promote_candidate");
    let PromotionOutcome::Committed {
        correction_op_id,
        caused_by_op_id,
        branch_id: merged_branch_id,
        revertible_paths,
        non_revertible_effects,
        replayed_idempotently,
        ..
    } = outcome
    else {
        panic!("expected Committed outcome, got {outcome:?}");
    };

    assert!(!replayed_idempotently);
    assert_eq!(caused_by_op_id, 1);
    assert_eq!(merged_branch_id, branch_id);
    assert_eq!(
        revertible_paths,
        vec![
            "/workspace/deps.toml".to_string(),
            "/workspace/dist/bundle.txt".to_string()
        ]
    );
    assert_eq!(non_revertible_effects.len(), 1);

    // Live workspace has restored deps.toml + rebuilt bundle AND keeps all unrelated edits!
    assert_eq!(
        read_file(&fs, TreeRef::Live, "/workspace/deps.toml"),
        b"dep = \"A\"\n"
    );
    assert_eq!(
        read_file(&fs, TreeRef::Live, "/workspace/dist/bundle.txt"),
        b"bundle built with dep=A\n"
    );
    assert_eq!(
        read_file(&fs, TreeRef::Live, "/workspace/README.md"),
        b"# Project README (mission 1 independent edit)\n"
    );
    assert_eq!(
        read_file(&fs, TreeRef::Live, "/workspace/docs/notes.md"),
        b"Human notes v2 written AFTER preview\n"
    );
    assert_eq!(
        read_file(&fs, TreeRef::Live, "/workspace/docs/changelog.md"),
        b"- added after preview\n"
    );

    // Original operation stays visible alongside the single new CorrectionOpRecord.
    assert!(journal.has_historical_op(1));
    assert_eq!(journal.correction_ops.len(), 1);
    assert_eq!(journal.correction_ops[0].correction_op_id, correction_op_id);
    assert_eq!(journal.correction_ops[0].caused_by_op_id, 1);
    assert!(fs.fsck().is_ok());

    // Existing RusticFs::branch_undo continues to work cleanly on the merged branch!
    assert_eq!(
        fs.branch_info(branch_id).expect("branch_info").state,
        BranchState::Merged
    );
    let undo_out = fs.branch_undo(branch_id, 40).expect("branch_undo");
    assert!(matches!(undo_out, MergeOutcome::Applied { .. }));
    assert_eq!(
        read_file(&fs, TreeRef::Live, "/workspace/deps.toml"),
        b"dep = \"B\"\n"
    );
    assert_eq!(
        read_file(&fs, TreeRef::Live, "/workspace/docs/notes.md"),
        b"Human notes v2 written AFTER preview\n"
    );
    assert!(fs.fsck().is_ok());
}

#[test]
fn promotion_preconditions_fail_closed_on_stale_input_modified_output_vault_expiry_and_authority() {
    let mut fs = format_fs(512);
    seed_five_doc_workspace(&mut fs);
    ensure_dir(&mut fs, TreeRef::Live, "/vault", 7);

    let branch_id = build_candidate_branch(&mut fs);
    let plan_digest = sha256(b"plan-precondition-checks");
    let valid_approval = PromotionApproval::capture_from_branch(
        &fs,
        201,
        43,
        plan_digest,
        branch_id,
        &["/workspace/deps.toml", "/workspace/docs/intro.md"],
        7002,
        500,
        true,
    )
    .expect("capture valid approval");
    let valid_auth = PromotionAuthority::hardware_confirmed(workspace_caller());

    // 1. Incomplete plan rejected.
    let mut incomplete = valid_approval.clone();
    incomplete.plan_complete = false;
    assert_eq!(
        validate_promotion_preconditions(&fs, &incomplete, branch_id, &valid_auth, 100),
        Err(PromotionError::IncompletePlan)
    );

    // 2. Missing test evidence rejected.
    let mut no_receipt = valid_approval.clone();
    no_receipt.test_evidence_receipt_id = 0;
    assert_eq!(
        validate_promotion_preconditions(&fs, &no_receipt, branch_id, &valid_auth, 100),
        Err(PromotionError::MissingTestEvidence)
    );

    // 3. Expired approval rejected.
    assert_eq!(
        validate_promotion_preconditions(&fs, &valid_approval, branch_id, &valid_auth, 500),
        Err(PromotionError::ApprovalExpired)
    );

    // 4. Revoked authority, missing hardware confirmation, out-of-scope caller, and coarse tier rejected.
    let mut revoked = valid_auth.clone();
    revoked.authority_valid = false;
    assert_eq!(
        validate_promotion_preconditions(&fs, &valid_approval, branch_id, &revoked, 100),
        Err(PromotionError::AuthorityRevoked)
    );

    let mut no_hw = valid_auth.clone();
    no_hw.hardware_confirmed = false;
    assert_eq!(
        validate_promotion_preconditions(&fs, &valid_approval, branch_id, &no_hw, 100),
        Err(PromotionError::HardwareConfirmationRequired)
    );

    let mut scope_revoked = valid_auth.clone();
    scope_revoked.revoked_scopes.push(WORKSPACE.to_string());
    assert_eq!(
        validate_promotion_preconditions(&fs, &valid_approval, branch_id, &scope_revoked, 100),
        Err(PromotionError::AuthorityRevoked)
    );

    let wrong_caller = PromotionAuthority::hardware_confirmed(CallerAuthView::scoped(
        "space-alpha",
        vec!["/other".to_string()],
    ));
    assert_eq!(
        validate_promotion_preconditions(&fs, &valid_approval, branch_id, &wrong_caller, 100),
        Err(PromotionError::AuthorityRevoked)
    );

    let coarse_caller = PromotionAuthority::hardware_confirmed(CallerAuthView::scoped(
        "high",
        vec![WORKSPACE.to_string()],
    ));
    assert_eq!(
        validate_promotion_preconditions(&fs, &valid_approval, branch_id, &coarse_caller, 100),
        Err(PromotionError::CoarseTierForbidden)
    );

    // 5. /vault target rejected both as scope and as affected path.
    let mut vault_scope = valid_approval.clone();
    vault_scope.scope = "/vault".to_string();
    assert_eq!(
        validate_promotion_preconditions(&fs, &vault_scope, branch_id, &valid_auth, 100),
        Err(PromotionError::ForbiddenTargetPath)
    );
    let mut vault_input = valid_approval.clone();
    vault_input
        .affected_input_revisions
        .push(("/vault/master.key".to_string(), 1));
    assert_eq!(
        validate_promotion_preconditions(&fs, &vault_input, branch_id, &valid_auth, 100),
        Err(PromotionError::ForbiddenTargetPath)
    );

    // 6. Modifying a required live input rejects stale approval.
    write_file(
        &mut fs,
        TreeRef::Live,
        "/workspace/docs/intro.md",
        b"Intro edited after preview!\n",
        110,
    );
    assert!(matches!(
        validate_promotion_preconditions(&fs, &valid_approval, branch_id, &valid_auth, 120),
        Err(PromotionError::StaleInputRevision { ref path, .. }) if path == "/workspace/docs/intro.md"
    ));

    // Re-capture approval with fresh live input, then tamper with candidate branch output.
    let fresh_approval = PromotionApproval::capture_from_branch(
        &fs,
        202,
        43,
        plan_digest,
        branch_id,
        &["/workspace/deps.toml", "/workspace/docs/intro.md"],
        7002,
        500,
        true,
    )
    .expect("re-capture approval");
    write_file(
        &mut fs,
        TreeRef::Branch(branch_id),
        "/workspace/dist/bundle.txt",
        b"tampered candidate bundle after approval\n",
        130,
    );
    assert!(matches!(
        validate_promotion_preconditions(&fs, &fresh_approval, branch_id, &valid_auth, 140),
        Err(PromotionError::CandidateOutputModified { ref path, .. }) if path == "/workspace/dist/bundle.txt"
    ));

    // Even if output revision numbers were forged, reviewed_diff_digest still fails closed!
    let mut forged = fresh_approval.clone();
    let new_gen = fs
        .stat(rustic_rusticfs::TreePath::new(
            TreeRef::Branch(branch_id),
            "/workspace/dist/bundle.txt",
        ))
        .expect("stat")
        .generation;
    for (p, g) in &mut forged.affected_output_revisions {
        if p == "/workspace/dist/bundle.txt" {
            *g = new_gen;
        }
    }
    assert_eq!(
        validate_promotion_preconditions(&fs, &forged, branch_id, &valid_auth, 140),
        Err(PromotionError::ReviewedDiffMismatch)
    );
    assert!(fs.fsck().is_ok());
}

#[test]
fn promotion_touched_path_conflict_aborts_atomically_preserving_live_edit() {
    let mut fs = format_fs(512);
    seed_five_doc_workspace(&mut fs);

    let branch_id = build_candidate_branch(&mut fs);
    // Pin only docs/intro.md as required input so RusticFS 3-way merge itself handles the touched-path conflict.
    let approval = PromotionApproval::capture_from_branch(
        &fs,
        301,
        44,
        sha256(b"plan-conflict"),
        branch_id,
        &["/workspace/docs/intro.md"],
        7003,
        500,
        true,
    )
    .expect("capture");

    // Human edits deps.toml concurrently on Live!
    write_file(
        &mut fs,
        TreeRef::Live,
        "/workspace/deps.toml",
        b"dep = \"C_human_override\"\n",
        25,
    );

    let mut journal = PromotionJournal::new();
    let authority = PromotionAuthority::hardware_confirmed(workspace_caller());
    let req = PromotionRequest {
        idempotency_key: "promote-conflict-test".to_string(),
        branch_id,
        caused_by_op_id: 1,
        approval,
        non_revertible_effects: Vec::new(),
    };

    let outcome = promote_candidate(&mut fs, &mut journal, &req, &authority, 30)
        .expect("conflict returns ConflictAborted");
    let PromotionOutcome::ConflictAborted { conflicts, .. } = outcome else {
        panic!("expected ConflictAborted, got {outcome:?}");
    };
    assert!(
        conflicts.iter().any(|c| {
            c.path == "/workspace/deps.toml" && c.reason == ConflictReason::BothChanged
        })
    );

    // Live tree was NEVER mutated: human edit on deps.toml and original bundle remain intact.
    assert_eq!(
        read_file(&fs, TreeRef::Live, "/workspace/deps.toml"),
        b"dep = \"C_human_override\"\n"
    );
    assert_eq!(
        read_file(&fs, TreeRef::Live, "/workspace/dist/bundle.txt"),
        b"bundle built with dep=B\n"
    );
    assert!(journal.correction_ops.is_empty());
    assert!(fs.fsck().is_ok());
}

#[test]
fn promotion_idempotency_single_use_approval_and_explicit_cancel() {
    let mut fs = format_fs(512);
    seed_five_doc_workspace(&mut fs);
    let mut journal = PromotionJournal::new();
    let authority = PromotionAuthority::hardware_confirmed(workspace_caller());

    let branch_id = build_candidate_branch(&mut fs);
    let approval = PromotionApproval::capture_from_branch(
        &fs,
        401,
        45,
        sha256(b"plan-idem"),
        branch_id,
        &["/workspace/deps.toml"],
        7004,
        1_000,
        true,
    )
    .expect("capture");
    let req = PromotionRequest {
        idempotency_key: "idem-key-1".to_string(),
        branch_id,
        caused_by_op_id: 1,
        approval: approval.clone(),
        non_revertible_effects: Vec::new(),
    };

    let first = promote_candidate(&mut fs, &mut journal, &req, &authority, 40).expect("first");
    let gen_after_first = fs.stats().generation;
    let first_corr_id = match first {
        PromotionOutcome::Committed {
            correction_op_id,
            replayed_idempotently,
            ..
        } => {
            assert!(!replayed_idempotently);
            correction_op_id
        }
        other => panic!("unexpected {other:?}"),
    };

    // Repeating exact same commit request returns recorded outcome without re-applying.
    let second = promote_candidate(&mut fs, &mut journal, &req, &authority, 50).expect("second");
    match second {
        PromotionOutcome::Committed {
            correction_op_id,
            replayed_idempotently,
            ..
        } => {
            assert!(replayed_idempotently);
            assert_eq!(correction_op_id, first_corr_id);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(fs.stats().generation, gen_after_first);
    assert_eq!(journal.correction_ops.len(), 1);

    // Reusing the same idempotency_key with a different plan fails closed.
    let mut different_plan = req.clone();
    different_plan.approval.plan_id = 999;
    assert_eq!(
        promote_candidate(&mut fs, &mut journal, &different_plan, &authority, 55),
        Err(PromotionError::IdempotencyConflict)
    );

    // Reusing the consumed approval_id under a brand-new idempotency_key fails closed.
    let mut reused_approval = req.clone();
    reused_approval.idempotency_key = "idem-key-2".to_string();
    assert_eq!(
        promote_candidate(&mut fs, &mut journal, &reused_approval, &authority, 56),
        Err(PromotionError::ApprovalAlreadyConsumed)
    );

    // Explicit cancel before commit on a new candidate branch.
    let branch2 = fs.branch_create(WORKSPACE, 60).expect("branch2");
    write_file(
        &mut fs,
        TreeRef::Branch(branch2.id),
        "/workspace/README.md",
        b"cancelled candidate edit\n",
        61,
    );
    let approval2 = PromotionApproval::capture_from_branch(
        &fs,
        402,
        46,
        sha256(b"plan-cancel"),
        branch2.id,
        &["/workspace/README.md"],
        7005,
        1_000,
        true,
    )
    .expect("capture2");

    let cancelled = cancel_promotion(
        &mut fs,
        &mut journal,
        "cancel-key-1",
        approval2.approval_id,
        approval2.plan_id,
        approval2.plan_digest,
        branch2.id,
        2,
        WORKSPACE,
        "operator aborted",
        true,
        65,
    )
    .expect("cancel");
    assert!(matches!(cancelled, PromotionOutcome::Cancelled { .. }));
    assert!(fs.branch_info(branch2.id).is_err());

    // Retrying with same key returns Cancelled; trying with a new key fails with ApprovalCancelled.
    let req_cancel_same = PromotionRequest {
        idempotency_key: "cancel-key-1".to_string(),
        branch_id: branch2.id,
        caused_by_op_id: 2,
        approval: approval2.clone(),
        non_revertible_effects: Vec::new(),
    };
    assert!(matches!(
        promote_candidate(&mut fs, &mut journal, &req_cancel_same, &authority, 70),
        Ok(PromotionOutcome::Cancelled { .. })
    ));

    let mut req_cancel_new = req_cancel_same;
    req_cancel_new.idempotency_key = "cancel-key-retry-bypass".to_string();
    assert_eq!(
        promote_candidate(&mut fs, &mut journal, &req_cancel_new, &authority, 71),
        Err(PromotionError::ApprovalCancelled)
    );
    assert_eq!(
        read_file(&fs, TreeRef::Live, "/workspace/README.md"),
        b"# Project README (mission 1 independent edit)\n"
    );
    assert!(fs.fsck().is_ok());
}

#[test]
fn promotion_crash_injection_at_every_commit_boundary_and_restart_reconciliation() {
    let authority = PromotionAuthority::hardware_confirmed(workspace_caller());

    // (a) BeforeSeal and (b) BeforeMerge both leave intact OLD state, drop orphan branch,
    // record zero corrections, and pass fs.fsck() after real RusticFs::mount restart.
    for (idx, crash_point) in [CommitCrashPoint::BeforeSeal, CommitCrashPoint::BeforeMerge]
        .into_iter()
        .enumerate()
    {
        let mut fs = format_fs(512);
        seed_five_doc_workspace(&mut fs);
        let mut journal = PromotionJournal::new();
        journal.record_historical_op(1, "op_001_bad_dep_B", WORKSPACE, 2);

        let branch_id = build_candidate_branch(&mut fs);
        let approval = PromotionApproval::capture_from_branch(
            &fs,
            500 + idx as u64,
            50 + idx as u64,
            sha256(b"plan-crash-pre-merge"),
            branch_id,
            &["/workspace/deps.toml"],
            7010,
            1_000,
            true,
        )
        .expect("capture");
        let req = PromotionRequest {
            idempotency_key: format!("crash-pre-merge-{idx}"),
            branch_id,
            caused_by_op_id: 1,
            approval,
            non_revertible_effects: Vec::new(),
        };

        let err = promote_candidate_with_hooks(
            &mut fs,
            &mut journal,
            &req,
            &authority,
            30,
            crash_point,
            |_| true,
        );
        assert_eq!(err, Err(PromotionError::SimulatedCrash(crash_point)));

        // Simulate full power loss & volume remount.
        let dev = fs.into_device();
        let mut fs = RusticFs::mount(dev).expect("remount RusticFs");

        if crash_point == CommitCrashPoint::BeforeMerge {
            assert_eq!(
                fs.branch_info(branch_id).expect("sealed on disk").state,
                BranchState::Sealed
            );
        }

        let report = reconcile_promotion_after_restart(&mut fs, &mut journal, 40, |_| true)
            .expect("reconcile");
        assert_eq!(report.resolved.len(), 1);
        assert!(matches!(
            report.resolved[0].outcome,
            PromotionOutcome::Aborted { .. }
        ));
        assert!(report.resolved[0].dropped_orphan_branch);
        assert!(fs.branch_info(branch_id).is_err());

        // Intact pre-commit state on Live, zero correction ops, original op visible, fsck clean.
        assert_eq!(
            read_file(&fs, TreeRef::Live, "/workspace/deps.toml"),
            b"dep = \"B\"\n"
        );
        assert_eq!(
            read_file(&fs, TreeRef::Live, "/workspace/dist/bundle.txt"),
            b"bundle built with dep=B\n"
        );
        assert!(journal.correction_ops.is_empty());
        assert!(journal.has_historical_op(1));
        assert!(fs.fsck().is_ok());
    }

    // (c) AfterMergeBeforeJournal: RusticFS already committed new state; restart reconciliation
    // finalizes ONCE, keeps original op visible, preserves unrelated live edits AND branch_undo!
    let mut fs = format_fs(512);
    seed_five_doc_workspace(&mut fs);
    let mut journal = PromotionJournal::new();
    journal.record_historical_op(1, "op_001_bad_dep_B", WORKSPACE, 2);

    let branch_id = build_candidate_branch(&mut fs);
    let approval = PromotionApproval::capture_from_branch(
        &fs,
        510,
        55,
        sha256(b"plan-crash-after-merge"),
        branch_id,
        &["/workspace/deps.toml"],
        7011,
        1_000,
        true,
    )
    .expect("capture");

    // Unrelated live edit made AFTER preview survives even across crash-after-merge!
    write_file(
        &mut fs,
        TreeRef::Live,
        "/workspace/docs/notes.md",
        b"Human notes surviving crash recovery\n",
        25,
    );

    let req = PromotionRequest {
        idempotency_key: "crash-after-merge".to_string(),
        branch_id,
        caused_by_op_id: 1,
        approval,
        non_revertible_effects: Vec::new(),
    };

    let err = promote_candidate_with_hooks(
        &mut fs,
        &mut journal,
        &req,
        &authority,
        30,
        CommitCrashPoint::AfterMergeBeforeJournal,
        |_| true,
    );
    assert_eq!(
        err,
        Err(PromotionError::SimulatedCrash(
            CommitCrashPoint::AfterMergeBeforeJournal
        ))
    );
    assert!(journal.correction_ops.is_empty());

    // Remount volume after simulated crash and reconcile.
    let dev = fs.into_device();
    let mut fs = RusticFs::mount(dev).expect("remount RusticFs");
    let report = reconcile_promotion_after_restart(&mut fs, &mut journal, 45, |_| true)
        .expect("reconcile after merge crash");
    assert_eq!(report.resolved.len(), 1);
    assert!(!report.resolved[0].dropped_orphan_branch);
    let reconciled_corr_id = match report.resolved[0].outcome {
        PromotionOutcome::Committed {
            correction_op_id,
            caused_by_op_id,
            ..
        } => {
            assert_eq!(caused_by_op_id, 1);
            correction_op_id
        }
        ref other => panic!("expected Committed, got {other:?}"),
    };

    // Second reconciliation is a pure no-op; retrying original request is idempotent!
    let report2 = reconcile_promotion_after_restart(&mut fs, &mut journal, 46, |_| true)
        .expect("reconcile idempotent");
    assert!(report2.resolved.is_empty());

    let retry = promote_candidate(&mut fs, &mut journal, &req, &authority, 47).expect("idempotent");
    match retry {
        PromotionOutcome::Committed {
            correction_op_id,
            replayed_idempotently,
            ..
        } => {
            assert!(replayed_idempotently);
            assert_eq!(correction_op_id, reconciled_corr_id);
        }
        other => panic!("expected idempotent Committed, got {other:?}"),
    }

    assert_eq!(journal.correction_ops.len(), 1);
    assert!(journal.has_historical_op(1));
    assert_eq!(
        read_file(&fs, TreeRef::Live, "/workspace/deps.toml"),
        b"dep = \"A\"\n"
    );
    assert_eq!(
        read_file(&fs, TreeRef::Live, "/workspace/docs/notes.md"),
        b"Human notes surviving crash recovery\n"
    );
    assert!(fs.fsck().is_ok());

    // Existing RusticFs::branch_undo still works cleanly after crash-recovery reconciliation!
    let undo = fs.branch_undo(branch_id, 60).expect("branch_undo");
    assert!(matches!(undo, MergeOutcome::Applied { .. }));
    assert_eq!(
        read_file(&fs, TreeRef::Live, "/workspace/deps.toml"),
        b"dep = \"B\"\n"
    );
    assert!(fs.fsck().is_ok());
}

#[test]
fn promotion_post_commit_verification_failure_marks_uncertain_without_silent_replay() {
    let mut fs = format_fs(512);
    seed_five_doc_workspace(&mut fs);
    let mut journal = PromotionJournal::new();
    let authority = PromotionAuthority::hardware_confirmed(workspace_caller());

    let branch_id = build_candidate_branch(&mut fs);
    let approval = PromotionApproval::capture_from_branch(
        &fs,
        601,
        60,
        sha256(b"plan-uncertain"),
        branch_id,
        &["/workspace/deps.toml"],
        7020,
        1_000,
        true,
    )
    .expect("capture");
    let req = PromotionRequest {
        idempotency_key: "uncertain-key".to_string(),
        branch_id,
        caused_by_op_id: 1,
        approval,
        non_revertible_effects: Vec::new(),
    };

    // Post-commit invariant verifier fails -> marks UncertainRequiresReview without replaying.
    let outcome = promote_candidate_with_hooks(
        &mut fs,
        &mut journal,
        &req,
        &authority,
        30,
        CommitCrashPoint::None,
        |_| false,
    )
    .expect("returns UncertainRequiresReview");
    assert!(matches!(
        outcome,
        PromotionOutcome::UncertainRequiresReview { .. }
    ));
    assert!(journal.correction_ops.is_empty());
    assert!(matches!(
        journal.transactions[0].phase,
        PromotionPhase::UncertainRequiresReview { .. }
    ));

    // Repeating same request returns UncertainRequiresReview without silently replaying.
    let retry = promote_candidate(&mut fs, &mut journal, &req, &authority, 35)
        .expect("idempotent uncertain");
    assert!(matches!(
        retry,
        PromotionOutcome::UncertainRequiresReview { .. }
    ));

    // Reusing the approval with a fresh key is rejected (never silently replayed).
    let mut replay_attempt = req.clone();
    replay_attempt.idempotency_key = "uncertain-replay-attempt".to_string();
    assert_eq!(
        promote_candidate(&mut fs, &mut journal, &replay_attempt, &authority, 36),
        Err(PromotionError::ApprovalAlreadyConsumed)
    );
    assert!(fs.fsck().is_ok());
}

#[test]
fn promotion_restart_reconciliation_marks_uncertain_on_post_merge_divergence_or_invariant_failure()
{
    let authority = PromotionAuthority::hardware_confirmed(workspace_caller());

    // Case A: Crash AfterMergeBeforeJournal, then post-commit invariant verifier fails on restart.
    let mut fs = format_fs(512);
    seed_five_doc_workspace(&mut fs);
    let mut journal = PromotionJournal::new();
    let branch_id = build_candidate_branch(&mut fs);
    let approval = PromotionApproval::capture_from_branch(
        &fs,
        701,
        70,
        sha256(b"plan-restart-uncertain-inv"),
        branch_id,
        &["/workspace/deps.toml"],
        7030,
        1_000,
        true,
    )
    .expect("capture");
    let req = PromotionRequest {
        idempotency_key: "restart-uncertain-inv".to_string(),
        branch_id,
        caused_by_op_id: 1,
        approval,
        non_revertible_effects: Vec::new(),
    };
    assert_eq!(
        promote_candidate_with_hooks(
            &mut fs,
            &mut journal,
            &req,
            &authority,
            30,
            CommitCrashPoint::AfterMergeBeforeJournal,
            |_| true,
        ),
        Err(PromotionError::SimulatedCrash(
            CommitCrashPoint::AfterMergeBeforeJournal
        ))
    );

    let dev = fs.into_device();
    let mut fs = RusticFs::mount(dev).expect("remount");
    let report = reconcile_promotion_after_restart(&mut fs, &mut journal, 40, |_| false)
        .expect("reconcile uncertain");
    assert_eq!(report.resolved.len(), 1);
    assert!(matches!(
        report.resolved[0].outcome,
        PromotionOutcome::UncertainRequiresReview { .. }
    ));
    assert!(journal.correction_ops.is_empty());
    assert!(fs.fsck().is_ok());

    // Case B: Crash AfterMergeBeforeJournal, then unexpected out-of-band drift on planned output.
    let mut fs2 = format_fs(512);
    seed_five_doc_workspace(&mut fs2);
    let mut journal2 = PromotionJournal::new();
    let branch_id2 = build_candidate_branch(&mut fs2);
    let approval2 = PromotionApproval::capture_from_branch(
        &fs2,
        702,
        71,
        sha256(b"plan-restart-uncertain-drift"),
        branch_id2,
        &["/workspace/deps.toml"],
        7031,
        1_000,
        true,
    )
    .expect("capture2");
    let req2 = PromotionRequest {
        idempotency_key: "restart-uncertain-drift".to_string(),
        branch_id: branch_id2,
        caused_by_op_id: 1,
        approval: approval2,
        non_revertible_effects: Vec::new(),
    };
    assert_eq!(
        promote_candidate_with_hooks(
            &mut fs2,
            &mut journal2,
            &req2,
            &authority,
            30,
            CommitCrashPoint::AfterMergeBeforeJournal,
            |_| true,
        ),
        Err(PromotionError::SimulatedCrash(
            CommitCrashPoint::AfterMergeBeforeJournal
        ))
    );
    // Out-of-band edit alters planned output before reconciliation runs.
    write_file(
        &mut fs2,
        TreeRef::Live,
        "/workspace/dist/bundle.txt",
        b"unexpected out-of-band content\n",
        35,
    );
    let dev2 = fs2.into_device();
    let mut fs2 = RusticFs::mount(dev2).expect("remount2");
    let report2 = reconcile_promotion_after_restart(&mut fs2, &mut journal2, 45, |_| true)
        .expect("reconcile drift");
    assert_eq!(report2.resolved.len(), 1);
    match &report2.resolved[0].outcome {
        PromotionOutcome::UncertainRequiresReview {
            mismatched_paths, ..
        } => {
            assert_eq!(
                mismatched_paths,
                &vec!["/workspace/dist/bundle.txt".to_string()]
            );
        }
        other => panic!("expected UncertainRequiresReview, got {other:?}"),
    }
    assert!(journal2.correction_ops.is_empty());
    assert!(fs2.fsck().is_ok());
}
