// SPDX-License-Identifier: Apache-2.0
//! `#302` Isolated Multi-Branch Multiverse Trials & Selective Merge integration tests.

use rustic_continuum::multiverse::{
    ChangeCategory, CompletedExternalEffect, ExternalActionOutcome, ExternalActionRequest,
    MULTIVERSE_SCHEMA_VERSION, MultiverseError, MultiverseManager, NewTrialRequest,
    SelectiveMergeOutcome, SelectiveMergeRequest, TrialKind, TrialMeasurement, TrialState,
    compute_combined_check_digest,
};
use rustic_rusticfs::{BranchLimits, ConflictReason, TreeRef};

use super::{WORKSPACE, ensure_dir, format_fs, read_file, workspace_caller, write_file};

fn seed_multiverse_workspace(
    fs: &mut rustic_rusticfs::RusticFs<rustic_rusticfs::MemoryBlockDevice>,
) {
    ensure_dir(fs, TreeRef::Live, WORKSPACE, 1);
    ensure_dir(fs, TreeRef::Live, "/workspace/config", 1);
    ensure_dir(fs, TreeRef::Live, "/workspace/services", 1);
    ensure_dir(fs, TreeRef::Live, "/workspace/docs", 1);
    write_file(
        fs,
        TreeRef::Live,
        "/workspace/deps.toml",
        b"engine = \"1.0\"\n",
        2,
    );
    write_file(
        fs,
        TreeRef::Live,
        "/workspace/config/app.toml",
        b"mode = \"balanced\"\n",
        2,
    );
    write_file(
        fs,
        TreeRef::Live,
        "/workspace/services/worker.service",
        b"workers = 2\n",
        2,
    );
    write_file(
        fs,
        TreeRef::Live,
        "/workspace/README.md",
        b"Live README v0\n",
        2,
    );
    write_file(
        fs,
        TreeRef::Live,
        "/workspace/docs/notes.md",
        b"Live notes v0\n",
        2,
    );
}

#[test]
fn multiverse_fork_two_trials_concurrent_live_edit_and_side_by_side_compare() {
    let mut fs = format_fs(512);
    seed_multiverse_workspace(&mut fs);

    let mut mgr = MultiverseManager::default();
    let trial_a = mgr
        .fork_trial(
            &mut fs,
            NewTrialRequest::filesystem("trial_a", WORKSPACE, 1_000, 128 * 1024),
            10,
        )
        .expect("fork trial_a");
    let trial_b = mgr
        .fork_trial(
            &mut fs,
            NewTrialRequest::filesystem("trial_b", WORKSPACE, 1_000, 128 * 1024),
            11,
        )
        .expect("fork trial_b");
    assert_eq!(trial_a.schema_version, MULTIVERSE_SCHEMA_VERSION);
    assert_eq!(mgr.active_trial_count(), 2);

    // Edit trial_a across file, setting, dependency, and service categories.
    mgr.write_trial_file(
        &mut fs,
        trial_a.trial_id,
        "/workspace/deps.toml",
        b"engine = \"2.0-fast\"\n",
        15,
    )
    .expect("write trial_a deps");
    mgr.write_trial_file(
        &mut fs,
        trial_a.trial_id,
        "/workspace/config/app.toml",
        b"mode = \"turbo\"\n",
        16,
    )
    .expect("write trial_a config");
    mgr.write_trial_file(
        &mut fs,
        trial_a.trial_id,
        "/workspace/services/worker.service",
        b"workers = 4\n",
        17,
    )
    .expect("write trial_a service");
    mgr.write_trial_file(
        &mut fs,
        trial_a.trial_id,
        "/workspace/README.md",
        b"Trial A README\n",
        18,
    )
    .expect("write trial_a readme");

    // Edit trial_b independently with an alternative experiment.
    mgr.write_trial_file(
        &mut fs,
        trial_b.trial_id,
        "/workspace/deps.toml",
        b"engine = \"1.5-safe\"\n",
        19,
    )
    .expect("write trial_b deps");
    mgr.write_trial_file(
        &mut fs,
        trial_b.trial_id,
        "/workspace/config/app.toml",
        b"mode = \"low_power\"\n",
        20,
    )
    .expect("write trial_b config");

    // Concurrently edit the LIVE original workspace!
    write_file(
        &mut fs,
        TreeRef::Live,
        "/workspace/docs/notes.md",
        b"Live notes edited concurrently\n",
        21,
    );
    write_file(
        &mut fs,
        TreeRef::Live,
        "/workspace/README.md",
        b"Live README edited concurrently\n",
        22,
    );

    // Attach measured outcomes to both trials.
    mgr.record_trial_measurement(
        trial_a.trial_id,
        TrialMeasurement {
            check_name: "smoke_suite".to_string(),
            passed: true,
            metric_label: "latency_ms".to_string(),
            metric_value: 14,
            detail: "all checks green".to_string(),
            recorded_tick: 23,
        },
    )
    .expect("record measurement A");
    mgr.record_trial_measurement(
        trial_b.trial_id,
        TrialMeasurement {
            check_name: "smoke_suite".to_string(),
            passed: true,
            metric_label: "latency_ms".to_string(),
            metric_value: 29,
            detail: "lower power".to_string(),
            recorded_tick: 24,
        },
    )
    .expect("record measurement B");

    // Live original stayed 100% isolated from both trial writes.
    assert_eq!(
        read_file(&fs, TreeRef::Live, "/workspace/deps.toml"),
        b"engine = \"1.0\"\n"
    );
    assert_eq!(
        read_file(&fs, TreeRef::Live, "/workspace/config/app.toml"),
        b"mode = \"balanced\"\n"
    );
    assert_eq!(
        read_file(&fs, TreeRef::Live, "/workspace/docs/notes.md"),
        b"Live notes edited concurrently\n"
    );

    let inv = mgr
        .compare_trials(&fs, &[trial_a.trial_id, trial_b.trial_id])
        .expect("compare_trials");
    assert_eq!(inv.schema_version, MULTIVERSE_SCHEMA_VERSION);
    assert_eq!(inv.trials.len(), 2);
    assert_eq!(inv.trials[0].dependency_changes, 1);
    assert_eq!(inv.trials[0].setting_changes, 1);
    assert_eq!(inv.trials[0].service_changes, 1);
    assert_eq!(inv.trials[0].changed_files, 1);
    assert_eq!(inv.trials[0].outcomes[0].metric_value, 14);
    assert_eq!(inv.trials[1].outcomes[0].metric_value, 29);

    let deps_row = inv.row("/workspace/deps.toml").expect("deps row");
    assert_eq!(deps_row.category, ChangeCategory::Dependency);
    assert!(!deps_row.live_changed_since_base);

    let readme_row = inv.row("/workspace/README.md").expect("readme row");
    assert_eq!(readme_row.category, ChangeCategory::File);
    assert!(readme_row.live_changed_since_base);
    assert!(readme_row.per_trial[0].conflicts_with_live);
    assert!(!readme_row.per_trial[1].conflicts_with_live);

    let summary = inv.render_summary();
    assert!(summary.contains("trial_a") && summary.contains("trial_b"));
    assert!(fs.fsck().is_ok());
}

#[test]
fn multiverse_selective_merge_preserves_unrelated_flags_conflicts_and_requires_combined_check() {
    let mut fs = format_fs(512);
    seed_multiverse_workspace(&mut fs);

    let mut mgr = MultiverseManager::default();
    let trial_a = mgr
        .fork_trial(
            &mut fs,
            NewTrialRequest::filesystem("trial_a", WORKSPACE, 1_000, 128 * 1024),
            10,
        )
        .expect("fork trial_a");

    mgr.write_trial_file(
        &mut fs,
        trial_a.trial_id,
        "/workspace/config/app.toml",
        b"mode = \"turbo\"\n",
        15,
    )
    .expect("config");
    mgr.write_trial_file(
        &mut fs,
        trial_a.trial_id,
        "/workspace/deps.toml",
        b"engine = \"2.0\"\n",
        16,
    )
    .expect("deps");
    mgr.write_trial_file(
        &mut fs,
        trial_a.trial_id,
        "/workspace/services/worker.service",
        b"workers = 6\n",
        17,
    )
    .expect("service");
    mgr.write_trial_file(
        &mut fs,
        trial_a.trial_id,
        "/workspace/README.md",
        b"Trial A conflicting README\n",
        18,
    )
    .expect("readme");

    // Concurrent live edits: docs/notes.md (unrelated) and README.md (conflicting!).
    write_file(
        &mut fs,
        TreeRef::Live,
        "/workspace/docs/notes.md",
        b"Unrelated live work\n",
        20,
    );
    write_file(
        &mut fs,
        TreeRef::Live,
        "/workspace/README.md",
        b"Human live README edit\n",
        21,
    );

    // 1. Selectively merge ONE non-conflicting file: config/app.toml.
    let single_req = SelectiveMergeRequest {
        trial_id: trial_a.trial_id,
        selected_paths: vec!["/workspace/config/app.toml".to_string()],
        combined_check_digest: None,
        caller: workspace_caller(),
        authority_valid: true,
    };
    let single_out = mgr
        .promote_selected_files(&mut fs, &single_req, 30)
        .expect("single selective merge");
    assert!(matches!(
        single_out,
        SelectiveMergeOutcome::Promoted {
            combined_check_verified: false,
            ..
        }
    ));
    assert_eq!(
        read_file(&fs, TreeRef::Live, "/workspace/config/app.toml"),
        b"mode = \"turbo\"\n"
    );
    // Unselected trial files and unrelated live edits remain untouched!
    assert_eq!(
        read_file(&fs, TreeRef::Live, "/workspace/deps.toml"),
        b"engine = \"1.0\"\n"
    );
    assert_eq!(
        read_file(&fs, TreeRef::Live, "/workspace/docs/notes.md"),
        b"Unrelated live work\n"
    );

    // 2. Conflicting file flags Conflicts cleanly without mutating Live.
    let conflict_req = SelectiveMergeRequest {
        trial_id: trial_a.trial_id,
        selected_paths: vec!["/workspace/README.md".to_string()],
        combined_check_digest: None,
        caller: workspace_caller(),
        authority_valid: true,
    };
    let conflict_out = mgr
        .promote_selected_files(&mut fs, &conflict_req, 31)
        .expect("conflict detection");
    let SelectiveMergeOutcome::Conflicts { conflicts, .. } = conflict_out else {
        panic!("expected Conflicts, got {conflict_out:?}");
    };
    assert!(
        conflicts.iter().any(|c| {
            c.path == "/workspace/README.md" && c.reason == ConflictReason::BothChanged
        })
    );
    assert_eq!(
        read_file(&fs, TreeRef::Live, "/workspace/README.md"),
        b"Human live README edit\n"
    );

    // 3. Merging multiple files together REQUIRES a fresh combined_check_digest!
    let multi_paths = vec![
        "/workspace/deps.toml".to_string(),
        "/workspace/services/worker.service".to_string(),
    ];
    let missing_check = SelectiveMergeRequest {
        trial_id: trial_a.trial_id,
        selected_paths: multi_paths.clone(),
        combined_check_digest: None,
        caller: workspace_caller(),
        authority_valid: true,
    };
    assert_eq!(
        mgr.promote_selected_files(&mut fs, &missing_check, 32),
        Err(MultiverseError::CombinedVerificationRequired)
    );

    let stale_digest =
        compute_combined_check_digest(&fs, &mgr, trial_a.trial_id, &multi_paths).expect("digest");
    // Modify one trial file after computing digest -> stale digest rejected!
    mgr.write_trial_file(
        &mut fs,
        trial_a.trial_id,
        "/workspace/services/worker.service",
        b"workers = 8\n",
        33,
    )
    .expect("update trial service");
    let stale_req = SelectiveMergeRequest {
        trial_id: trial_a.trial_id,
        selected_paths: multi_paths.clone(),
        combined_check_digest: Some(stale_digest),
        caller: workspace_caller(),
        authority_valid: true,
    };
    assert_eq!(
        mgr.promote_selected_files(&mut fs, &stale_req, 34),
        Err(MultiverseError::CombinedVerificationMismatch)
    );

    // Recompute fresh combined check digest -> atomic multi-file promotion succeeds!
    let fresh_digest =
        compute_combined_check_digest(&fs, &mgr, trial_a.trial_id, &multi_paths).expect("fresh");
    let valid_multi = SelectiveMergeRequest {
        trial_id: trial_a.trial_id,
        selected_paths: multi_paths,
        combined_check_digest: Some(fresh_digest),
        caller: workspace_caller(),
        authority_valid: true,
    };
    let multi_out = mgr
        .promote_selected_files(&mut fs, &valid_multi, 35)
        .expect("multi selective merge");
    assert!(matches!(
        multi_out,
        SelectiveMergeOutcome::Promoted {
            combined_check_verified: true,
            ..
        }
    ));
    assert_eq!(
        read_file(&fs, TreeRef::Live, "/workspace/deps.toml"),
        b"engine = \"2.0\"\n"
    );
    assert_eq!(
        read_file(&fs, TreeRef::Live, "/workspace/services/worker.service"),
        b"workers = 8\n"
    );
    assert_eq!(
        read_file(&fs, TreeRef::Live, "/workspace/docs/notes.md"),
        b"Unrelated live work\n"
    );
    assert!(fs.fsck().is_ok());
}

#[test]
fn multiverse_refuses_physical_process_clone_vault_secrets_grants_handles_and_revoked_auth() {
    let mut fs = format_fs(512);
    seed_multiverse_workspace(&mut fs);
    ensure_dir(&mut fs, TreeRef::Live, "/vault", 5);

    let mut mgr = MultiverseManager::default();

    // UnsupportedPhysical rejected.
    let mut physical = NewTrialRequest::filesystem("phys", WORKSPACE, 100, 64 * 1024);
    physical.trial_kind = TrialKind::UnsupportedPhysical;
    assert_eq!(
        mgr.fork_trial(&mut fs, physical, 10),
        Err(MultiverseError::UnsupportedPhysicalTrial)
    );

    // Running kernel/process cloning rejected.
    let mut proc_clone = NewTrialRequest::filesystem("proc", WORKSPACE, 100, 64 * 1024);
    proc_clone.clone_running_process = true;
    assert_eq!(
        mgr.fork_trial(&mut fs, proc_clone, 10),
        Err(MultiverseError::RunningProcessCloneForbidden)
    );

    // Physical device passthrough in DisposableGuest rejected, while virtual device accepted.
    let mut bad_guest = NewTrialRequest::filesystem("guest_hw", WORKSPACE, 100, 64 * 1024);
    bad_guest.trial_kind = TrialKind::DisposableGuest;
    bad_guest.permitted_devices = vec!["/dev/nvme0n1".to_string()];
    assert_eq!(
        mgr.fork_trial(&mut fs, bad_guest, 10),
        Err(MultiverseError::PhysicalDeviceForbidden)
    );

    let mut ok_guest = NewTrialRequest::filesystem("guest_ok", WORKSPACE, 100, 64 * 1024);
    ok_guest.trial_kind = TrialKind::DisposableGuest;
    ok_guest.permitted_devices = vec!["virtio-console-ephemeral".to_string()];
    ok_guest.exportable_paths = vec!["/workspace/config".to_string()];
    let guest_trial = mgr
        .fork_trial(&mut fs, ok_guest, 10)
        .expect("disposable guest");
    assert_eq!(guest_trial.trial_kind, TrialKind::DisposableGuest);

    // /vault scope, active grants, live handles, external effects, and coarse tiers rejected.
    assert_eq!(
        mgr.fork_trial(
            &mut fs,
            NewTrialRequest::filesystem("vault_trial", "/vault", 100, 64 * 1024),
            10,
        ),
        Err(MultiverseError::ExcludedPathForbidden)
    );
    let mut with_grant = NewTrialRequest::filesystem("grant_trial", WORKSPACE, 100, 64 * 1024);
    with_grant.cloned_grant_ids.push(99);
    assert_eq!(
        mgr.fork_trial(&mut fs, with_grant, 10),
        Err(MultiverseError::SecretsOrGrantsExcluded)
    );
    let mut with_handle = NewTrialRequest::filesystem("handle_trial", WORKSPACE, 100, 64 * 1024);
    with_handle.cloned_handle_ids.push(7);
    assert_eq!(
        mgr.fork_trial(&mut fs, with_handle, 10),
        Err(MultiverseError::SecretsOrGrantsExcluded)
    );
    let mut with_ext = NewTrialRequest::filesystem("ext_trial", WORKSPACE, 100, 64 * 1024);
    with_ext
        .cloned_external_effects
        .push("webhook-1".to_string());
    assert_eq!(
        mgr.fork_trial(&mut fs, with_ext, 10),
        Err(MultiverseError::SecretsOrGrantsExcluded)
    );
    assert_eq!(
        mgr.fork_trial(
            &mut fs,
            NewTrialRequest::filesystem("high", WORKSPACE, 100, 64 * 1024),
            10,
        ),
        Err(MultiverseError::CoarseTierForbidden)
    );

    // Writing a secret token into a trial file MUST NOT be exportable/mergeable into Live!
    mgr.write_trial_file(
        &mut fs,
        guest_trial.trial_id,
        "/workspace/config/app.toml",
        b"api = \"Bearer sk-live-secret-token-9999\"\n",
        15,
    )
    .expect("write inside isolated trial");
    let secret_merge = SelectiveMergeRequest {
        trial_id: guest_trial.trial_id,
        selected_paths: vec!["/workspace/config/app.toml".to_string()],
        combined_check_digest: None,
        caller: workspace_caller(),
        authority_valid: true,
    };
    assert_eq!(
        mgr.promote_selected_files(&mut fs, &secret_merge, 20),
        Err(MultiverseError::SecretsOrGrantsExcluded)
    );

    // Non-exportable path outside exportable_paths rejected.
    mgr.write_trial_file(
        &mut fs,
        guest_trial.trial_id,
        "/workspace/deps.toml",
        b"engine = \"9.9\"\n",
        16,
    )
    .expect("write deps");
    let non_exportable = SelectiveMergeRequest {
        trial_id: guest_trial.trial_id,
        selected_paths: vec!["/workspace/deps.toml".to_string()],
        combined_check_digest: None,
        caller: workspace_caller(),
        authority_valid: true,
    };
    assert_eq!(
        mgr.promote_selected_files(&mut fs, &non_exportable, 21),
        Err(MultiverseError::PathNotExportable)
    );

    // Revoked authority fails closed.
    let revoked = SelectiveMergeRequest {
        trial_id: guest_trial.trial_id,
        selected_paths: vec!["/workspace/config/app.toml".to_string()],
        combined_check_digest: None,
        caller: workspace_caller(),
        authority_valid: false,
    };
    assert_eq!(
        mgr.promote_selected_files(&mut fs, &revoked, 22),
        Err(MultiverseError::AuthorityRevoked)
    );
    assert!(fs.fsck().is_ok());
}

#[test]
fn multiverse_blocks_external_actions_and_discard_proves_completed_effects_are_unreversed() {
    let mut fs = format_fs(512);
    seed_multiverse_workspace(&mut fs);

    let mut mgr = MultiverseManager::default();
    let trial = mgr
        .fork_trial(
            &mut fs,
            NewTrialRequest::filesystem("trial_ext", WORKSPACE, 1_000, 128 * 1024),
            10,
        )
        .expect("fork trial");
    mgr.write_trial_file(
        &mut fs,
        trial.trial_id,
        "/workspace/config/app.toml",
        b"mode = \"experiment\"\n",
        12,
    )
    .expect("write trial file");

    // External action attempted inside the trial is strictly blocked (0 dispatches!).
    let blocked = mgr
        .attempt_external_action_in_trial(
            trial.trial_id,
            ExternalActionRequest {
                action_kind: "email.send".to_string(),
                destination: "alerts@example.test".to_string(),
                summary: "Send deployment notice".to_string(),
            },
            15,
        )
        .expect("attempt_external_action_in_trial");
    assert!(matches!(
        blocked,
        ExternalActionOutcome::BlockedInTrial { .. }
    ));
    assert_eq!(mgr.external_dispatch_count(), 0);

    // Record an already-completed external effect that happened outside trial isolation.
    mgr.record_completed_external_effect(
        trial.trial_id,
        CompletedExternalEffect {
            effect_id: "ext-webhook-77".to_string(),
            destination: "https://hooks.example.test/release".to_string(),
            summary: "Webhook already delivered before trial discard".to_string(),
            completed_tick: 16,
        },
    )
    .expect("record completed effect");

    // Discard trial: reclaims CoW branch while honestly reporting unreversed external effect!
    let report = mgr
        .discard_trial(&mut fs, trial.trial_id, 20)
        .expect("discard_trial");
    assert_eq!(report.schema_version, MULTIVERSE_SCHEMA_VERSION);
    assert!(report.reclaimed_branch);
    assert_eq!(report.unreversed_external_effects.len(), 1);
    assert_eq!(
        report.unreversed_external_effects[0].effect_id,
        "ext-webhook-77"
    );
    assert!(
        report
            .honest_warning
            .as_deref()
            .is_some_and(|w| w.contains("CANNOT be reversed"))
    );
    assert_eq!(
        mgr.manifest(trial.trial_id).expect("manifest").state,
        TrialState::Discarded
    );
    assert!(fs.branch_ids().is_empty());
    assert_eq!(
        read_file(&fs, TreeRef::Live, "/workspace/config/app.toml"),
        b"mode = \"balanced\"\n"
    );
    assert!(fs.fsck().is_ok());
}

#[test]
fn multiverse_mid_test_termination_quota_exhaustion_and_abandoned_branch_reclamation() {
    let mut fs = format_fs(256);
    seed_multiverse_workspace(&mut fs);
    // Tighten real RusticFS branch limits to exercise volume-level QuotaExceeded as well.
    fs.set_branch_limits(BranchLimits {
        per_branch: 4,
        all_branches: 8,
    });

    let mut mgr = MultiverseManager::new(2);
    let trial_a = mgr
        .fork_trial(
            &mut fs,
            NewTrialRequest::filesystem("trial_a", WORKSPACE, 100, 8 * 1024),
            10,
        )
        .expect("fork trial_a");
    let trial_b = mgr
        .fork_trial(
            &mut fs,
            NewTrialRequest::filesystem("trial_b", WORKSPACE, 100, 64 * 1024),
            10,
        )
        .expect("fork trial_b");

    // 1. Active trial count quota exhausted -> QuotaExceeded, live untouched.
    assert_eq!(
        mgr.fork_trial(
            &mut fs,
            NewTrialRequest::filesystem("trial_c", WORKSPACE, 100, 64 * 1024),
            12,
        ),
        Err(MultiverseError::QuotaExceeded)
    );

    // 2. Per-trial manifest quota exhausted on trial_a -> QuotaExceeded.
    let big_12k = vec![b'A'; 12 * 1024];
    assert_eq!(
        mgr.write_trial_file(
            &mut fs,
            trial_a.trial_id,
            "/workspace/blob.bin",
            &big_12k,
            15
        ),
        Err(MultiverseError::QuotaExceeded)
    );

    // 3. Real RusticFS per-branch block limit exhausted on trial_b -> QuotaExceeded.
    let big_24k = vec![b'B'; 24 * 1024];
    assert_eq!(
        mgr.write_trial_file(
            &mut fs,
            trial_b.trial_id,
            "/workspace/blob.bin",
            &big_24k,
            16
        ),
        Err(MultiverseError::QuotaExceeded)
    );

    // Write valid small edit to trial_a, then terminate trial_a mid-test!
    mgr.write_trial_file(
        &mut fs,
        trial_a.trial_id,
        "/workspace/config/app.toml",
        b"mode = \"crashed_mid_test\"\n",
        18,
    )
    .expect("small write");
    let term = mgr
        .terminate_trial(&mut fs, trial_a.trial_id, "worker killed mid-test", 20)
        .expect("terminate_trial");
    assert!(term.reclaimed_branch);
    assert!(matches!(
        mgr.manifest(trial_a.trial_id).expect("manifest").state,
        TrialState::Terminated { .. }
    ));

    // Advance past trial_b lifetime and reclaim expired/abandoned branches.
    let reclaimed = mgr
        .reclaim_expired_trials(&mut fs, 200)
        .expect("reclaim_expired_trials");
    assert_eq!(reclaimed.len(), 1);
    assert_eq!(reclaimed[0].trial_id, trial_b.trial_id);
    assert!(reclaimed[0].reclaimed_branch);
    assert_eq!(mgr.active_trial_count(), 0);
    assert!(fs.branch_ids().is_empty());

    // Live original workspace integrity is 100% intact and fs.fsck() passes cleanly!
    assert_eq!(
        read_file(&fs, TreeRef::Live, "/workspace/config/app.toml"),
        b"mode = \"balanced\"\n"
    );
    assert_eq!(
        read_file(&fs, TreeRef::Live, "/workspace/deps.toml"),
        b"engine = \"1.0\"\n"
    );
    assert!(fs.fsck().is_ok());

    // Quota is restored: a fresh trial forks cleanly after reclamation!
    let trial_fresh = mgr
        .fork_trial(
            &mut fs,
            NewTrialRequest::filesystem("trial_fresh", WORKSPACE, 100, 64 * 1024),
            210,
        )
        .expect("fork after reclamation");
    assert_eq!(trial_fresh.state, TrialState::Active);
    assert!(fs.fsck().is_ok());
}

#[test]
fn multiverse_selective_merge_handles_trial_deletions_and_name_taken_conflicts() {
    let mut fs = format_fs(512);
    seed_multiverse_workspace(&mut fs);

    let mut mgr = MultiverseManager::default();
    let trial = mgr
        .fork_trial(
            &mut fs,
            NewTrialRequest::filesystem("trial_del", WORKSPACE, 1_000, 128 * 1024),
            10,
        )
        .expect("fork");

    // Delete docs/notes.md inside trial AND create a new file new_report.md inside trial.
    mgr.delete_trial_file(&mut fs, trial.trial_id, "/workspace/docs/notes.md", 12)
        .expect("delete in trial");
    mgr.write_trial_file(
        &mut fs,
        trial.trial_id,
        "/workspace/new_report.md",
        b"trial report\n",
        13,
    )
    .expect("create new_report in trial");

    // Live independently creates a DIFFERENT new_report.md (NameTaken conflict!).
    write_file(
        &mut fs,
        TreeRef::Live,
        "/workspace/new_report.md",
        b"live human report\n",
        14,
    );

    // Selecting new_report.md flags NameTaken cleanly and preserves Live.
    let conflict = mgr
        .promote_selected_files(
            &mut fs,
            &SelectiveMergeRequest {
                trial_id: trial.trial_id,
                selected_paths: vec!["/workspace/new_report.md".to_string()],
                combined_check_digest: None,
                caller: workspace_caller(),
                authority_valid: true,
            },
            20,
        )
        .expect("name_taken");
    match conflict {
        SelectiveMergeOutcome::Conflicts { conflicts, .. } => {
            assert!(conflicts.iter().any(|c| {
                c.path == "/workspace/new_report.md" && c.reason == ConflictReason::NameTaken
            }));
        }
        other => panic!("expected NameTaken conflict, got {other:?}"),
    }
    assert_eq!(
        read_file(&fs, TreeRef::Live, "/workspace/new_report.md"),
        b"live human report\n"
    );

    // Selectively promoting the deletion of docs/notes.md removes it cleanly while preserving live new_report.md!
    let del_ok = mgr
        .promote_selected_files(
            &mut fs,
            &SelectiveMergeRequest {
                trial_id: trial.trial_id,
                selected_paths: vec!["/workspace/docs/notes.md".to_string()],
                combined_check_digest: None,
                caller: workspace_caller(),
                authority_valid: true,
            },
            25,
        )
        .expect("selective deletion");
    assert!(matches!(del_ok, SelectiveMergeOutcome::Promoted { .. }));
    assert!(
        fs.stat(rustic_rusticfs::TreePath::new(
            TreeRef::Live,
            "/workspace/docs/notes.md"
        ))
        .is_err()
    );
    assert_eq!(
        read_file(&fs, TreeRef::Live, "/workspace/new_report.md"),
        b"live human report\n"
    );
    assert!(fs.fsck().is_ok());
}
