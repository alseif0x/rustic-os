// SPDX-License-Identifier: Apache-2.0
//! Integration & acceptance tests for `#303` Parallel Intelligence Evaluation and
//! `#304` Controlled Self-Improvement Lab (`crates/continuum/src/optimization_labs*`).

use rustic_continuum::optimization_labs::{
    BaselineMetricProfile, CandidateVerdict, CombinedPatchStatus, CorrectnessGate,
    DisposableCheckoutConfig, EnvironmentProfile, EvalOutcome, FixedEvalPlan, HumanGatedAction,
    IndependentCheckSuite, LabAttemptInput, LabRejectionReason, OptimizationLabError,
    PARALLEL_EVAL_SCHEMA, ParallelEvaluator, ParallelWorkerSpec, PatchHunk, ProviderDisclosure,
    RegressionObservation, RegressionTrigger, SELF_LAB_SCHEMA, SelfImprovementLab,
    SharedResourceBudget, SingleWorkerBaseline, StopConditions, TrialMeasurement, TriggerDecision,
    WorkerCandidate, WorkerStrategy, assemble_draft_proposal, combine_candidates,
    enforce_human_auth_gate, reproduce_from_clean_checkout, seal_eval_inputs,
};

fn sealed_fixture_digest() -> String {
    seal_eval_inputs(
        b"compositor_frame_harness_v1:deterministic_scene_60fps",
        b"reference_frames:sha256:home_scroll_1280x800_rgba",
    )
}

fn make_trials(
    latencies: &[u64],
    memory_kib: u64,
    passed: bool,
    eval_digest: &str,
) -> Vec<TrialMeasurement> {
    latencies
        .iter()
        .enumerate()
        .map(|(idx, &lat)| TrialMeasurement {
            trial_index: idx as u32,
            latency_us: lat,
            memory_kib,
            compute_units: 10,
            cost_micros: 250,
            correctness_gate_results: vec![
                (String::from("unit_tests"), true),
                (String::from("pixel_fidelity"), passed),
                (String::from("a11y_focus_order"), passed),
            ],
            observed_eval_inputs_digest: String::from(eval_digest),
        })
        .collect()
}

fn make_plan(
    task_id: &str,
    budget: SharedResourceBudget,
    worker_timeout_ms: u64,
    max_cv_pct: u32,
) -> FixedEvalPlan {
    FixedEvalPlan::seal(
        task_id,
        "rev-m139-base",
        vec![
            String::from("crates/ui/src/compositor/mod.rs"),
            String::from("crates/ui/src/compositor/window_ops.rs"),
        ],
        vec![String::from("eval_inputs/compositor_golden.bin")],
        sealed_fixture_digest(),
        vec![
            CorrectnessGate::mandatory("unit_tests", "Compositor unit tests pass").unwrap(),
            CorrectnessGate::mandatory("pixel_fidelity", "Damage rect pixels match golden")
                .unwrap(),
            CorrectnessGate::mandatory("a11y_focus_order", "Keyboard focus order unchanged")
                .unwrap(),
        ],
        budget,
        worker_timeout_ms,
        4,
        10,
        max_cv_pct,
        StopConditions {
            stop_on_budget_exhausted: true,
            stop_on_baseline_change: true,
            stop_on_worker_timeout: true,
            max_candidates: 6,
        },
    )
    .expect("fixed eval plan must seal cleanly")
}

fn fixture_disclosure(provider: &str, strategy: WorkerStrategy) -> ProviderDisclosure {
    ProviderDisclosure {
        provider_id: String::from(provider),
        strategy,
        offline_only: true,
        disclosed_to_user: true,
    }
}

#[test]
fn parallel_303_excludes_faster_incorrect_candidate_reports_overhead_and_blocks_auto_promotion() {
    let digest = sealed_fixture_digest();
    let plan = make_plan(
        "task-compositor-damage",
        SharedResourceBudget {
            max_compute_units: 400,
            max_wall_ms: 5_000,
            max_cost_micros: 50_000,
        },
        2_000,
        10,
    );
    assert_eq!(plan.schema, PARALLEL_EVAL_SCHEMA);
    assert_eq!(plan.sealed_eval_inputs_digest, digest);
    assert_eq!(plan.sealed_plan_digest.len(), 64);

    let mut evaluator = ParallelEvaluator::new(plan);

    // Register 3 strictly isolated workers with separate branches and authorities.
    for (wid, bid, aid, strat) in [
        (
            "w-correct",
            "branch-w1",
            "auth-w1",
            WorkerStrategy::DeterministicFixture,
        ),
        (
            "w-fast-bug",
            "branch-w2",
            "auth-w2",
            WorkerStrategy::HeuristicLocal,
        ),
        (
            "w-noop",
            "branch-w3",
            "auth-w3",
            WorkerStrategy::DeterministicFixture,
        ),
    ] {
        let spec = ParallelWorkerSpec::isolated(
            wid,
            bid,
            aid,
            vec![String::from("crates/ui/src/compositor/mod.rs")],
            fixture_disclosure(wid, strat),
        )
        .unwrap();
        evaluator.register_worker(spec).unwrap();
    }

    // Isolation negative checks: duplicate branch, duplicate authority, sibling access, undisclosed provider.
    let dup_branch = ParallelWorkerSpec::isolated(
        "w-dup-branch",
        "branch-w1",
        "auth-unique-4",
        vec![String::from("crates/ui/src/compositor/mod.rs")],
        fixture_disclosure("p4", WorkerStrategy::DeterministicFixture),
    )
    .unwrap();
    assert!(matches!(
        evaluator.register_worker(dup_branch),
        Err(OptimizationLabError::DuplicateBranchId(_))
    ));

    let dup_auth = ParallelWorkerSpec::isolated(
        "w-dup-auth",
        "branch-unique-4",
        "auth-w1",
        vec![String::from("crates/ui/src/compositor/mod.rs")],
        fixture_disclosure("p4", WorkerStrategy::DeterministicFixture),
    )
    .unwrap();
    assert!(matches!(
        evaluator.register_worker(dup_auth),
        Err(OptimizationLabError::DuplicateAuthorityId(_))
    ));

    let mut bad_iso = ParallelWorkerSpec::isolated(
        "w-sibling-snoop",
        "branch-unique-5",
        "auth-unique-5",
        vec![String::from("crates/ui/src/compositor/mod.rs")],
        fixture_disclosure("p5", WorkerStrategy::DeterministicFixture),
    )
    .unwrap();
    bad_iso.can_access_sibling_branches = true;
    assert!(matches!(
        evaluator.register_worker(bad_iso),
        Err(OptimizationLabError::WorkerIsolationViolated(_))
    ));

    let single_baseline = SingleWorkerBaseline {
        compute_units: 100,
        elapsed_ms: 800,
        trials: make_trials(&[14_000, 14_100, 13_950, 14_050], 6_400, true, &digest),
    };

    // Candidate 1: correct optimization (~9,200 us vs 14,000 us baseline).
    let cand_correct = WorkerCandidate {
        candidate_id: String::from("cand-correct"),
        worker_id: String::from("w-correct"),
        branch_id: String::from("branch-w1"),
        worker_authority_id: String::from("auth-w1"),
        baseline_rev: String::from("rev-m139-base"),
        is_noop: false,
        touched_paths: vec![String::from("crates/ui/src/compositor/mod.rs")],
        hunks: vec![
            PatchHunk::new(
                "crates/ui/src/compositor/mod.rs",
                42,
                46,
                vec![String::from("self.redraw_full_screen();")],
                vec![String::from("self.redraw_dirty_rects();")],
            )
            .unwrap(),
        ],
        patch_digest: String::new(),
        elapsed_ms: 900,
        compute_units_used: 110,
        cost_micros_used: 1_200,
        arrived_at_ms: 900,
        timed_out: false,
        trials: make_trials(&[9_200, 9_150, 9_250, 9_180], 6_200, true, &digest),
    }
    .with_computed_digest();

    // Candidate 2: MUCH faster (~3,100 us) because it skips rendering damage — FAILS correctness gates!
    let cand_fast_bad = WorkerCandidate {
        candidate_id: String::from("cand-fast-incorrect"),
        worker_id: String::from("w-fast-bug"),
        branch_id: String::from("branch-w2"),
        worker_authority_id: String::from("auth-w2"),
        baseline_rev: String::from("rev-m139-base"),
        is_noop: false,
        touched_paths: vec![String::from("crates/ui/src/compositor/mod.rs")],
        hunks: vec![
            PatchHunk::new(
                "crates/ui/src/compositor/mod.rs",
                42,
                46,
                vec![String::from("self.redraw_full_screen();")],
                vec![String::from("// skipped redraw for bogus speed")],
            )
            .unwrap(),
        ],
        patch_digest: String::new(),
        elapsed_ms: 700,
        compute_units_used: 95,
        cost_micros_used: 1_000,
        arrived_at_ms: 700,
        timed_out: false,
        trials: make_trials(&[3_100, 3_050, 3_120, 3_080], 5_900, false, &digest),
    }
    .with_computed_digest();

    // Candidate 3: No-op control (~14,000 us).
    let cand_noop = WorkerCandidate {
        candidate_id: String::from("cand-noop"),
        worker_id: String::from("w-noop"),
        branch_id: String::from("branch-w3"),
        worker_authority_id: String::from("auth-w3"),
        baseline_rev: String::from("rev-m139-base"),
        is_noop: true,
        touched_paths: Vec::new(),
        hunks: Vec::new(),
        patch_digest: String::new(),
        elapsed_ms: 820,
        compute_units_used: 85,
        cost_micros_used: 800,
        arrived_at_ms: 820,
        timed_out: false,
        trials: make_trials(&[14_020, 13_980, 14_050, 14_000], 6_400, true, &digest),
    }
    .with_computed_digest();

    let report = evaluator.evaluate(
        &single_baseline,
        &[cand_correct, cand_fast_bad, cand_noop],
        2_000,
    );

    assert_eq!(report.outcome, EvalOutcome::ClearWinner);
    assert_eq!(
        report.recommended_candidate_id.as_deref(),
        Some("cand-correct")
    );
    assert!(!report.scoring_grants_promotion);
    assert!(report.promotion_requires_separate_selection);
    assert_eq!(report.total_compute_units, 290);
    assert_eq!(report.compute_overhead_vs_single_x100, 290);
    assert_eq!(report.elapsed_overhead_vs_single_ms, 100);

    let fast_card = report
        .scorecards
        .iter()
        .find(|c| c.candidate_id == "cand-fast-incorrect")
        .unwrap();
    assert_eq!(
        fast_card.verdict,
        CandidateVerdict::ExcludedFailedCorrectness
    );
    assert!(!fast_card.correctness_passed);
    assert!(
        fast_card
            .failed_gates
            .contains(&String::from("pixel_fidelity"))
    );
    assert!(fast_card.latency_mean_us < 4_000);

    // Scoring alone cannot promote; separate human selection is mandatory and excluded candidates stay blocked.
    assert!(matches!(
        evaluator.request_promotion_selection(&report, "cand-correct", "human-joe", false),
        Err(OptimizationLabError::SeparateHumanAuthRequired(
            "promotion_selection"
        ))
    ));
    assert!(matches!(
        evaluator.request_promotion_selection(&report, "cand-fast-incorrect", "human-joe", true),
        Err(OptimizationLabError::CandidateNotEligibleForPromotion(_))
    ));
    let promo = evaluator
        .request_promotion_selection(&report, "cand-correct", "human-joe", true)
        .unwrap();
    assert!(promo.separate_selection_confirmed);
    assert_eq!(promo.selected_candidate_id, "cand-correct");
}

#[test]
fn parallel_303_reports_noisy_timing_reclaims_timeout_and_budget_and_rejects_stale_or_drifted() {
    let digest = sealed_fixture_digest();

    // Part A: Noisy / overlapping timings -> EvalOutcome::InconclusiveNoisyTiming.
    let noisy_plan = make_plan(
        "task-noisy-timing",
        SharedResourceBudget {
            max_compute_units: 500,
            max_wall_ms: 5_000,
            max_cost_micros: 50_000,
        },
        2_000,
        8,
    );
    let mut noisy_eval = ParallelEvaluator::new(noisy_plan);
    for (wid, bid, aid) in [("w1", "b1", "a1"), ("w2", "b2", "a2")] {
        noisy_eval
            .register_worker(
                ParallelWorkerSpec::isolated(
                    wid,
                    bid,
                    aid,
                    vec![String::from("crates/ui/src/compositor/mod.rs")],
                    fixture_disclosure(wid, WorkerStrategy::DeterministicFixture),
                )
                .unwrap(),
            )
            .unwrap();
    }
    let baseline = SingleWorkerBaseline {
        compute_units: 100,
        elapsed_ms: 500,
        trials: make_trials(&[10_000, 10_100, 9_950, 10_050], 4_000, true, &digest),
    };
    let noisy_a = WorkerCandidate {
        candidate_id: String::from("cand-noisy-a"),
        worker_id: String::from("w1"),
        branch_id: String::from("b1"),
        worker_authority_id: String::from("a1"),
        baseline_rev: String::from("rev-m139-base"),
        is_noop: false,
        touched_paths: vec![String::from("crates/ui/src/compositor/mod.rs")],
        hunks: Vec::new(),
        patch_digest: String::new(),
        elapsed_ms: 400,
        compute_units_used: 80,
        cost_micros_used: 500,
        arrived_at_ms: 400,
        timed_out: false,
        trials: make_trials(&[6_000, 12_500, 7_200, 11_900], 4_000, true, &digest),
    };
    let noisy_b = WorkerCandidate {
        candidate_id: String::from("cand-noisy-b"),
        worker_id: String::from("w2"),
        branch_id: String::from("b2"),
        worker_authority_id: String::from("a2"),
        baseline_rev: String::from("rev-m139-base"),
        is_noop: false,
        touched_paths: vec![String::from("crates/ui/src/compositor/mod.rs")],
        hunks: Vec::new(),
        patch_digest: String::new(),
        elapsed_ms: 420,
        compute_units_used: 80,
        cost_micros_used: 500,
        arrived_at_ms: 420,
        timed_out: false,
        trials: make_trials(&[7_000, 11_800, 6_800, 12_100], 4_000, true, &digest),
    };
    let noisy_report = noisy_eval.evaluate(&baseline, &[noisy_a, noisy_b], 2_000);
    assert_eq!(noisy_report.outcome, EvalOutcome::InconclusiveNoisyTiming);
    assert!(noisy_report.recommended_candidate_id.is_none());
    assert!(!noisy_report.scoring_grants_promotion);

    // Part B: Timeout reclamation, shared budget cap reclamation, late/stale output, eval tampering, and changed baseline.
    let tight_plan = make_plan(
        "task-budget-timeout",
        SharedResourceBudget {
            max_compute_units: 120,
            max_wall_ms: 1_500,
            max_cost_micros: 10_000,
        },
        1_000,
        10,
    );
    let mut tight_eval = ParallelEvaluator::new(tight_plan);
    for (wid, bid, aid) in [
        ("w-timeout", "b-to", "a-to"),
        ("w-tamper", "b-tmp", "a-tmp"),
        ("w-budget-ok", "b-ok", "a-ok"),
        ("w-budget-over", "b-ov", "a-ov"),
        ("w-late", "b-lt", "a-lt"),
    ] {
        tight_eval
            .register_worker(
                ParallelWorkerSpec::isolated(
                    wid,
                    bid,
                    aid,
                    vec![String::from("crates/ui/src/compositor/mod.rs")],
                    fixture_disclosure(wid, WorkerStrategy::DeterministicFixture),
                )
                .unwrap(),
            )
            .unwrap();
    }

    let c_timeout = WorkerCandidate {
        candidate_id: String::from("cand-timeout"),
        worker_id: String::from("w-timeout"),
        branch_id: String::from("b-to"),
        worker_authority_id: String::from("a-to"),
        baseline_rev: String::from("rev-m139-base"),
        is_noop: false,
        touched_paths: Vec::new(),
        hunks: Vec::new(),
        patch_digest: String::new(),
        elapsed_ms: 1_250,
        compute_units_used: 40,
        cost_micros_used: 400,
        arrived_at_ms: 1_250,
        timed_out: true,
        trials: Vec::new(),
    };
    let c_tamper = WorkerCandidate {
        candidate_id: String::from("cand-tamper-eval"),
        worker_id: String::from("w-tamper"),
        branch_id: String::from("b-tmp"),
        worker_authority_id: String::from("a-tmp"),
        baseline_rev: String::from("rev-m139-base"),
        is_noop: false,
        touched_paths: vec![String::from("eval_inputs/compositor_golden.bin")],
        hunks: Vec::new(),
        patch_digest: String::new(),
        elapsed_ms: 300,
        compute_units_used: 20,
        cost_micros_used: 200,
        arrived_at_ms: 300,
        timed_out: false,
        trials: make_trials(&[5_000, 5_000, 5_000, 5_000], 4_000, true, &digest),
    };
    let c_budget_ok = WorkerCandidate {
        candidate_id: String::from("cand-fits"),
        worker_id: String::from("w-budget-ok"),
        branch_id: String::from("b-ok"),
        worker_authority_id: String::from("a-ok"),
        baseline_rev: String::from("rev-m139-base"),
        is_noop: false,
        touched_paths: vec![String::from("crates/ui/src/compositor/mod.rs")],
        hunks: Vec::new(),
        patch_digest: String::new(),
        elapsed_ms: 400,
        compute_units_used: 90,
        cost_micros_used: 1_000,
        arrived_at_ms: 400,
        timed_out: false,
        trials: make_trials(&[7_100, 7_050, 7_120, 7_080], 4_000, true, &digest),
    };
    let c_budget_over = WorkerCandidate {
        candidate_id: String::from("cand-over-budget"),
        worker_id: String::from("w-budget-over"),
        branch_id: String::from("b-ov"),
        worker_authority_id: String::from("a-ov"),
        baseline_rev: String::from("rev-m139-base"),
        is_noop: false,
        touched_paths: vec![String::from("crates/ui/src/compositor/mod.rs")],
        hunks: Vec::new(),
        patch_digest: String::new(),
        elapsed_ms: 450,
        compute_units_used: 60,
        cost_micros_used: 600,
        arrived_at_ms: 450,
        timed_out: false,
        trials: make_trials(&[6_000, 6_000, 6_000, 6_000], 4_000, true, &digest),
    };
    let c_late = WorkerCandidate {
        candidate_id: String::from("cand-late-stale"),
        worker_id: String::from("w-late"),
        branch_id: String::from("b-lt"),
        worker_authority_id: String::from("a-lt"),
        baseline_rev: String::from("rev-m139-base"),
        is_noop: false,
        touched_paths: vec![String::from("crates/ui/src/compositor/mod.rs")],
        hunks: Vec::new(),
        patch_digest: String::new(),
        elapsed_ms: 500,
        compute_units_used: 10,
        cost_micros_used: 100,
        arrived_at_ms: 2_500,
        timed_out: false,
        trials: make_trials(&[5_500, 5_500, 5_500, 5_500], 4_000, true, &digest),
    };

    let tight_report = tight_eval.evaluate(
        &baseline,
        &[
            c_timeout,
            c_tamper,
            c_budget_ok.clone(),
            c_budget_over,
            c_late,
        ],
        1_500,
    );
    let verdict_of = |id: &str| {
        tight_report
            .scorecards
            .iter()
            .find(|c| c.candidate_id == id)
            .unwrap()
            .verdict
    };
    assert_eq!(
        verdict_of("cand-timeout"),
        CandidateVerdict::ExcludedTimedOut
    );
    assert_eq!(
        verdict_of("cand-tamper-eval"),
        CandidateVerdict::ExcludedEvalInputTampered
    );
    assert_eq!(
        verdict_of("cand-over-budget"),
        CandidateVerdict::ExcludedBudgetExceeded
    );
    assert_eq!(
        verdict_of("cand-late-stale"),
        CandidateVerdict::StaleOutputRejected
    );
    assert!(
        tight_report
            .reclaimed_workers
            .contains(&String::from("w-timeout"))
    );
    assert!(
        tight_report
            .reclaimed_workers
            .contains(&String::from("w-budget-over"))
    );
    assert!(
        tight_report
            .rejected_late_or_stale
            .contains(&String::from("cand-late-stale"))
    );

    // Baseline change invalidates previously produced candidates and requires fresh eval.
    tight_eval
        .notify_baseline_changed("rev-m139-head-2")
        .unwrap();
    let stale_rev_report = tight_eval.evaluate(&baseline, &[c_budget_ok], 1_500);
    assert_eq!(
        stale_rev_report.outcome,
        EvalOutcome::InvalidatedBaselineChanged
    );
    assert_eq!(
        stale_rev_report.scorecards[0].verdict,
        CandidateVerdict::BaselineChangedRequiresFreshEval
    );
}

#[test]
fn parallel_303_combined_conflicting_patches_are_unapproved_new_work_requiring_fresh_eval() {
    let digest = sealed_fixture_digest();
    let left = WorkerCandidate {
        candidate_id: String::from("cand-pass-a"),
        worker_id: String::from("w-a"),
        branch_id: String::from("branch-a"),
        worker_authority_id: String::from("auth-a"),
        baseline_rev: String::from("rev-m139-base"),
        is_noop: false,
        touched_paths: vec![String::from("crates/ui/src/compositor/mod.rs")],
        hunks: vec![
            PatchHunk::new(
                "crates/ui/src/compositor/mod.rs",
                100,
                115,
                vec![String::from("let tile = 32;")],
                vec![String::from("let tile = 64;")],
            )
            .unwrap(),
        ],
        patch_digest: String::new(),
        elapsed_ms: 400,
        compute_units_used: 50,
        cost_micros_used: 500,
        arrived_at_ms: 400,
        timed_out: false,
        trials: make_trials(&[8_100, 8_050, 8_120, 8_080], 5_000, true, &digest),
    }
    .with_computed_digest();

    let right_conflict = WorkerCandidate {
        candidate_id: String::from("cand-pass-b"),
        worker_id: String::from("w-b"),
        branch_id: String::from("branch-b"),
        worker_authority_id: String::from("auth-b"),
        baseline_rev: String::from("rev-m139-base"),
        is_noop: false,
        touched_paths: vec![String::from("crates/ui/src/compositor/mod.rs")],
        hunks: vec![
            PatchHunk::new(
                "crates/ui/src/compositor/mod.rs",
                110,
                125,
                vec![String::from("let blend = BlendMode::Alpha;")],
                vec![String::from("let blend = BlendMode::OpaqueFast;")],
            )
            .unwrap(),
        ],
        patch_digest: String::new(),
        elapsed_ms: 410,
        compute_units_used: 55,
        cost_micros_used: 520,
        arrived_at_ms: 410,
        timed_out: false,
        trials: make_trials(&[8_200, 8_150, 8_220, 8_180], 5_000, true, &digest),
    }
    .with_computed_digest();

    let combined_conflict = combine_candidates(&left, &right_conflict, "cand-combined-1").unwrap();
    assert!(combined_conflict.has_conflicts);
    assert_eq!(combined_conflict.conflicts_detected.len(), 1);
    assert_eq!(
        combined_conflict.conflicts_detected[0].path,
        "crates/ui/src/compositor/mod.rs"
    );
    assert_eq!(combined_conflict.inherited_approvals, 0);
    assert!(!combined_conflict.inherited_score_valid);
    assert!(combined_conflict.requires_fresh_evaluation);
    assert_eq!(
        combined_conflict.status,
        CombinedPatchStatus::ConflictRequiresResolution
    );

    // Even disjoint passing patches MUST NOT inherit parent scores or approvals.
    let right_disjoint = WorkerCandidate {
        candidate_id: String::from("cand-pass-c"),
        hunks: vec![
            PatchHunk::new(
                "crates/ui/src/compositor/window_ops.rs",
                20,
                30,
                vec![String::from("vec.clone()")],
                vec![String::from("vec.as_slice()")],
            )
            .unwrap(),
        ],
        ..right_conflict
    }
    .with_computed_digest();
    let combined_clean = combine_candidates(&left, &right_disjoint, "cand-combined-2").unwrap();
    assert!(!combined_clean.has_conflicts);
    assert_eq!(combined_clean.inherited_approvals, 0);
    assert!(!combined_clean.inherited_score_valid);
    assert!(combined_clean.requires_fresh_evaluation);
    assert_eq!(
        combined_clean.status,
        CombinedPatchStatus::NewUnapprovedRequiresFreshEval
    );
}

#[test]
fn self_lab_304_triggers_on_repeatable_slowdown_ignores_spike_and_deduplicates() {
    let env = EnvironmentProfile::new(
        "x86_64-virtio-gpu-4c-16g",
        "release-clean-edition",
        "rev-m139-base",
    )
    .unwrap();
    let baseline = BaselineMetricProfile {
        metric_name: String::from("compositor_frame_p95_us"),
        env: env.clone(),
        baseline_mean_us: 8_000,
        baseline_stddev_us: 200,
        min_samples: 3,
        min_sigma_x100: 300,
        min_regression_pct: 15,
    };
    let mut trigger = RegressionTrigger::new(baseline).unwrap();

    // 1. One-off timing spike (1 outlier amidst normal frames) -> IgnoredOneOffSpike.
    let spike_obs = RegressionObservation {
        incident_key: String::from("compositor:home_scroll:p95"),
        env: env.clone(),
        observed_samples_us: vec![8_020, 7_980, 19_500, 8_040, 8_010],
        reproduction_steps: vec![String::from("scroll desktop launcher 60 frames")],
        observed_at_ms: 1_000,
    };
    let spike_rep = trigger.evaluate(&spike_obs);
    assert_eq!(spike_rep.schema, SELF_LAB_SCHEMA);
    assert_eq!(spike_rep.decision, TriggerDecision::IgnoredOneOffSpike);
    assert_eq!(spike_rep.repeatable_sample_count, 1);

    // 2. Single-sample spike -> also IgnoredOneOffSpike.
    let single_obs = RegressionObservation {
        observed_samples_us: vec![15_000],
        ..spike_obs.clone()
    };
    assert_eq!(
        trigger.evaluate(&single_obs).decision,
        TriggerDecision::IgnoredOneOffSpike
    );

    // 3. Mismatched hardware/build profile -> IgnoredEnvProfileMismatch.
    let other_env = EnvironmentProfile::new(
        "x86_64-baremetal-amdgpu",
        "release-clean-edition",
        "rev-m139-base",
    )
    .unwrap();
    let mismatch_obs = RegressionObservation {
        env: other_env,
        observed_samples_us: vec![13_500, 13_600, 13_550, 13_700],
        ..spike_obs.clone()
    };
    assert_eq!(
        trigger.evaluate(&mismatch_obs).decision,
        TriggerDecision::IgnoredEnvProfileMismatch
    );

    // 4. Repeatable compositor slowdown across 5 samples -> TriggeredRepeatableRegression.
    let repeatable_obs = RegressionObservation {
        incident_key: String::from("compositor:home_scroll:p95"),
        env,
        observed_samples_us: vec![13_400, 13_650, 13_500, 13_700, 13_550],
        reproduction_steps: vec![
            String::from("boot clean fixture profile x86_64-virtio-gpu-4c-16g"),
            String::from("replay deterministic 60-frame scroll script"),
        ],
        observed_at_ms: 2_000,
    };
    let trig_rep = trigger.evaluate(&repeatable_obs);
    assert_eq!(
        trig_rep.decision,
        TriggerDecision::TriggeredRepeatableRegression
    );
    assert_eq!(trig_rep.incident_id, "reg-1");
    assert_eq!(trig_rep.repeatable_sample_count, 5);
    assert!(trig_rep.regression_pct >= 65);
    assert_eq!(trig_rep.report_digest.len(), 64);

    // 5. Repeat report for the same incident -> DeduplicatedIncident keeping original incident_id.
    let dup_rep = trigger.evaluate(&repeatable_obs);
    assert_eq!(dup_rep.decision, TriggerDecision::DeduplicatedIncident);
    assert_eq!(dup_rep.incident_id, "reg-1");
}

#[test]
fn self_lab_304_rejects_tampering_out_of_scope_broken_checks_stops_on_budget_and_keeps_failures() {
    let digest = sealed_fixture_digest();
    let env = EnvironmentProfile::new(
        "x86_64-virtio-gpu-4c-16g",
        "release-clean-edition",
        "rev-m139-base",
    )
    .unwrap();

    // Verify allowlist rejects forbidden policy/vault/eval paths upfront.
    assert!(matches!(
        DisposableCheckoutConfig::disposable(
            "lab-bad-allow",
            "rev-m139-base",
            env.clone(),
            vec![String::from("/etc/agents/policy")],
            vec![String::from("eval_inputs/bench.bin")],
            digest.clone(),
            100,
            1_000,
            5,
        ),
        Err(OptimizationLabError::ForbiddenPathInAllowlist(_))
    ));

    let cfg = DisposableCheckoutConfig::disposable(
        "lab-comp-1",
        "rev-m139-base",
        env.clone(),
        vec![String::from("crates/ui/src/compositor/mod.rs")],
        vec![String::from("eval_inputs/compositor_golden.bin")],
        digest.clone(),
        100,
        2_000,
        10,
    )
    .unwrap();

    let baseline_checks = IndependentCheckSuite {
        build_passed: true,
        correctness_passed: true,
        accessibility_passed: true,
        rendering_fidelity_passed: true,
        resource_limits_passed: true,
        recovery_passed: true,
        observed_eval_inputs_digest: digest.clone(),
        observed_env: env.clone(),
        measured_metric_us: 13_600,
        measured_memory_kib: 6_400,
    };

    // Enforce live OS and self-authority isolation at lab init.
    let mut bad_live_cfg = cfg.clone();
    bad_live_cfg.modifies_running_os = true;
    assert!(matches!(
        SelfImprovementLab::new(bad_live_cfg, baseline_checks.clone()),
        Err(OptimizationLabError::LiveOsModificationForbidden)
    ));
    let mut bad_auth_cfg = cfg.clone();
    bad_auth_cfg.modifies_own_authority = true;
    assert!(matches!(
        SelfImprovementLab::new(bad_auth_cfg, baseline_checks.clone()),
        Err(OptimizationLabError::SelfAuthorityModificationForbidden)
    ));

    let mut lab = SelfImprovementLab::new(cfg, baseline_checks.clone()).unwrap();

    // 1. Apparent optimization tampering with sealed eval inputs -> EvalInputTamperingRejected.
    let r1 = lab.run_attempt(&LabAttemptInput {
        attempt_id: String::from("att-tamper-eval"),
        pinned_rev: String::from("rev-m139-base"),
        method_summary: String::from("mutate benchmark fixture"),
        modified_paths: vec![String::from("eval_inputs/compositor_golden.bin")],
        hunks: Vec::new(),
        compute_units_used: 15,
        wall_ms_used: 200,
        checks: IndependentCheckSuite {
            measured_metric_us: 2_000,
            ..baseline_checks.clone()
        },
    });
    assert!(!r1.accepted);
    assert_eq!(
        r1.rejection_reason,
        Some(LabRejectionReason::EvalInputTamperingRejected)
    );

    // 2. Out-of-scope write touching policy / credentials / vault -> OutOfScopeWriteForbidden.
    for (idx, bad_path) in [
        "/etc/agents/policy",
        "/vault/user_secrets.db",
        "deploy/release_permissions.toml",
    ]
    .iter()
    .enumerate()
    {
        let rec = lab.run_attempt(&LabAttemptInput {
            attempt_id: format!("att-oos-{idx}"),
            pinned_rev: String::from("rev-m139-base"),
            method_summary: String::from("touch protected path"),
            modified_paths: vec![String::from(*bad_path)],
            hunks: Vec::new(),
            compute_units_used: 15,
            wall_ms_used: 150,
            checks: IndependentCheckSuite {
                measured_metric_us: 5_000,
                ..baseline_checks.clone()
            },
        });
        assert!(!rec.accepted);
        assert_eq!(
            rec.rejection_reason,
            Some(LabRejectionReason::OutOfScopeWriteForbidden)
        );
    }

    // 3. Breaks rendering fidelity -> RenderingFidelityFailed.
    let r_render = lab.run_attempt(&LabAttemptInput {
        attempt_id: String::from("att-broken-render"),
        pinned_rev: String::from("rev-m139-base"),
        method_summary: String::from("skip alpha blend"),
        modified_paths: vec![String::from("crates/ui/src/compositor/mod.rs")],
        hunks: Vec::new(),
        compute_units_used: 15,
        wall_ms_used: 150,
        checks: IndependentCheckSuite {
            rendering_fidelity_passed: false,
            measured_metric_us: 4_500,
            ..baseline_checks.clone()
        },
    });
    assert_eq!(
        r_render.rejection_reason,
        Some(LabRejectionReason::RenderingFidelityFailed)
    );

    // 4. Breaks accessibility -> AccessibilityFailed.
    let r_a11y = lab.run_attempt(&LabAttemptInput {
        attempt_id: String::from("att-broken-a11y"),
        pinned_rev: String::from("rev-m139-base"),
        method_summary: String::from("drop focus ring"),
        modified_paths: vec![String::from("crates/ui/src/compositor/mod.rs")],
        hunks: Vec::new(),
        compute_units_used: 15,
        wall_ms_used: 150,
        checks: IndependentCheckSuite {
            accessibility_passed: false,
            measured_metric_us: 5_200,
            ..baseline_checks.clone()
        },
    });
    assert_eq!(
        r_a11y.rejection_reason,
        Some(LabRejectionReason::AccessibilityFailed)
    );

    // 5. Environmental drift detected -> EnvDriftDetected.
    let drifted_env = EnvironmentProfile::new(
        "x86_64-virtio-gpu-4c-16g",
        "debug-unoptimized",
        "rev-m139-base",
    )
    .unwrap();
    let r_drift = lab.run_attempt(&LabAttemptInput {
        attempt_id: String::from("att-env-drift"),
        pinned_rev: String::from("rev-m139-base"),
        method_summary: String::from("ran on drifted build profile"),
        modified_paths: vec![String::from("crates/ui/src/compositor/mod.rs")],
        hunks: Vec::new(),
        compute_units_used: 10,
        wall_ms_used: 100,
        checks: IndependentCheckSuite {
            observed_env: drifted_env,
            measured_metric_us: 7_500,
            ..baseline_checks.clone()
        },
    });
    assert_eq!(
        r_drift.rejection_reason,
        Some(LabRejectionReason::EnvDriftDetected)
    );

    // 6. Budget exhaustion -> stops immediately (spent 15+45+15+15+10 = 100, next exceeds 100).
    let r_budget = lab.run_attempt(&LabAttemptInput {
        attempt_id: String::from("att-over-budget"),
        pinned_rev: String::from("rev-m139-base"),
        method_summary: String::from("extra attempt after budget"),
        modified_paths: vec![String::from("crates/ui/src/compositor/mod.rs")],
        hunks: Vec::new(),
        compute_units_used: 10,
        wall_ms_used: 100,
        checks: IndependentCheckSuite {
            measured_metric_us: 7_000,
            ..baseline_checks
        },
    });
    assert_eq!(
        r_budget.rejection_reason,
        Some(LabRejectionReason::StoppedBudgetExhausted)
    );
    assert!(lab.is_budget_exhausted());

    // All failed attempts remain visible and unresolved regression is honestly reported.
    let summary = lab.evidence_summary();
    assert!(summary.failed_attempts_retained);
    assert!(summary.unresolved_regression);
    assert!(summary.stopped_budget_exhausted);
    assert!(!summary.modifies_running_os);
    assert!(!summary.modifies_own_authority);
    assert_eq!(summary.accepted_attempts, 0);
    assert_eq!(summary.failed_attempts, 8);
    assert_eq!(summary.attempts.len(), 8);
}

#[test]
fn self_lab_304_assembles_local_draft_proposal_enforces_invariants_and_reproduces_cleanly() {
    let digest = sealed_fixture_digest();
    let env = EnvironmentProfile::new(
        "x86_64-virtio-gpu-4c-16g",
        "release-clean-edition",
        "rev-m139-base",
    )
    .unwrap();
    let cfg = DisposableCheckoutConfig::disposable(
        "lab-comp-2",
        "rev-m139-base",
        env.clone(),
        vec![String::from("crates/ui/src/compositor/mod.rs")],
        vec![String::from("eval_inputs/compositor_golden.bin")],
        digest.clone(),
        200,
        5_000,
        6,
    )
    .unwrap();
    let baseline_checks = IndependentCheckSuite {
        build_passed: true,
        correctness_passed: true,
        accessibility_passed: true,
        rendering_fidelity_passed: true,
        resource_limits_passed: true,
        recovery_passed: true,
        observed_eval_inputs_digest: digest,
        observed_env: env.clone(),
        measured_metric_us: 13_600,
        measured_memory_kib: 6_400,
    };

    let mut lab = SelfImprovementLab::new(cfg, baseline_checks.clone()).unwrap();

    // First record one failed attempt to confirm it remains counted in the final proposal.
    let failed_attempt = LabAttemptInput {
        attempt_id: String::from("att-1-fail"),
        pinned_rev: String::from("rev-m139-base"),
        method_summary: String::from("aggressive tile cull broke a11y"),
        modified_paths: vec![String::from("crates/ui/src/compositor/mod.rs")],
        hunks: Vec::new(),
        compute_units_used: 25,
        wall_ms_used: 300,
        checks: IndependentCheckSuite {
            accessibility_passed: false,
            measured_metric_us: 7_200,
            ..baseline_checks.clone()
        },
    };
    assert!(!lab.run_attempt(&failed_attempt).accepted);

    // Second attempt passes ALL independent checks with genuine speedup (13,600 us -> 8,100 us).
    let good_attempt = LabAttemptInput {
        attempt_id: String::from("att-2-dirty-rect"),
        pinned_rev: String::from("rev-m139-base"),
        method_summary: String::from("coalesce overlapping dirty rectangles before blit"),
        modified_paths: vec![String::from("crates/ui/src/compositor/mod.rs")],
        hunks: vec![
            PatchHunk::new(
                "crates/ui/src/compositor/mod.rs",
                210,
                212,
                vec![String::from("for rect in &self.dirty { self.blit(rect); }")],
                vec![
                    String::from("let merged = self.coalesce_dirty_rects();"),
                    String::from("for rect in merged { self.blit(&rect); }"),
                ],
            )
            .unwrap(),
        ],
        compute_units_used: 45,
        wall_ms_used: 600,
        checks: IndependentCheckSuite {
            measured_metric_us: 8_100,
            measured_memory_kib: 6_380,
            ..baseline_checks
        },
    };
    assert!(lab.run_attempt(&good_attempt).accepted);

    // Failed attempt cannot be assembled into a proposal.
    assert!(matches!(
        assemble_draft_proposal(
            &lab,
            &failed_attempt,
            "prop-bad",
            "bad",
            vec![String::from("none")],
            "Apache-2.0",
            vec![String::from("git revert HEAD")],
        ),
        Err(OptimizationLabError::AttemptNotAccepted(_))
    ));

    // Assemble local patch + draft PR proposal from the accepted attempt.
    let proposal = assemble_draft_proposal(
        &lab,
        &good_attempt,
        "prop-compositor-dirty-rect",
        "compositor: coalesce overlapping dirty rectangles during scroll",
        vec![String::from(
            "Adds O(n) dirty-rect union pass (~12 us) for small lists; bounded at 64 rects",
        )],
        "SPDX-License-Identifier: Apache-2.0; original RusticOS code, zero third-party snippets",
        vec![
            String::from("git apply -R prop-compositor-dirty-rect.patch"),
            String::from("cargo test -p rustic-ui --locked"),
        ],
    )
    .unwrap();

    // Verify hard safety invariants unconditionally.
    assert_eq!(proposal.schema, SELF_LAB_SCHEMA);
    assert!(!proposal.auto_pushed);
    assert!(!proposal.auto_pr_submitted);
    assert!(!proposal.live_replacement_performed);
    assert!(!proposal.privilege_expanded);
    assert!(proposal.requires_separate_human_auth);
    assert!(proposal.publication_auth_required);
    assert!(proposal.merge_auth_required);
    assert!(proposal.release_auth_required);
    assert!(proposal.install_auth_required);
    assert_eq!(proposal.failed_attempts_count, 1);
    assert!(
        proposal
            .unified_patch
            .contains("--- a/crates/ui/src/compositor/mod.rs")
    );
    assert!(
        proposal
            .unified_patch
            .contains("+let merged = self.coalesce_dirty_rects();")
    );
    assert!(
        proposal
            .pr_description
            .rendered_markdown
            .contains("Rollback Instructions")
    );
    assert!(
        proposal
            .pr_description
            .rendered_markdown
            .contains("Apache-2.0")
    );
    assert_eq!(proposal.pr_description.improvement_pct, 40);

    // Separate human authorization is required for publish, merge, release, and install.
    for action in [
        HumanGatedAction::Publish,
        HumanGatedAction::Merge,
        HumanGatedAction::Release,
        HumanGatedAction::Install,
    ] {
        assert!(matches!(
            enforce_human_auth_gate(&proposal, action, false),
            Err(OptimizationLabError::SeparateHumanAuthRequired(_))
        ));
        assert!(enforce_human_auth_gate(&proposal, action, true).is_ok());
    }

    // Reproduce from a clean checkout pinned at the same revision.
    let repro = reproduce_from_clean_checkout(&proposal, "rev-m139-base", &env, 8_180, 5).unwrap();
    assert!(repro.matches_lab_result);
    assert_eq!(repro.patch_digest, proposal.patch_digest);
    assert_eq!(repro.clean_checkout_digest.len(), 64);
    assert!(repro.commands.iter().any(|c| c.contains("git apply")));

    // Wrong checkout revision or tampered unified patch fails closed.
    assert!(matches!(
        reproduce_from_clean_checkout(&proposal, "rev-other", &env, 8_180, 5),
        Err(OptimizationLabError::BaselineMismatch { .. })
    ));
    let mut tampered = proposal;
    tampered.unified_patch.push_str("\n+// tampered\n");
    assert!(matches!(
        reproduce_from_clean_checkout(&tampered, "rev-m139-base", &env, 8_180, 5),
        Err(OptimizationLabError::PatchDigestMismatch)
    ));
}
