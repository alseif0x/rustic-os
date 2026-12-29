// SPDX-License-Identifier: Apache-2.0
//! Tier-1 integration acceptance tests for Wave 5 / M139 (`#300` Opt-In Time Budget
//! & Repetitive-Work Automation Advisor) in `rustic-agent`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use rustic_agent::{
    ActivityKind, DetectorConfig, EMPLOYER_MONITORING_SUPPORTED, EventPayloadKind,
    ForecastCostModel, ForecastLabel, GroupingOutcome, MeasuredOutcome, ObservationError,
    PRODUCTIVITY_SCORING_ENABLED, PatternDetector, ProposedWorkflowStep, SavingsForecaster,
    SemanticEventCategory, SemanticEventInput, TIME_BUDGET_SCHEMA, TimeBudgetObserver,
    VariableInputSpec,
};

#[allow(clippy::too_many_arguments)]
fn make_event(
    event_id: &str,
    app_id: &str,
    project_id: &str,
    lane: &str,
    category: SemanticEventCategory,
    activity_kind: ActivityKind,
    start_ms: u64,
    end_ms: u64,
) -> SemanticEventInput {
    SemanticEventInput {
        event_id: String::from(event_id),
        app_id: String::from(app_id),
        project_id: String::from(project_id),
        target_path: format!("/home/user/work/{project_id}"),
        category,
        activity_kind,
        start_ms,
        end_ms,
        payload_kind: EventPayloadKind::SemanticMetadataOnly,
        task_lane: String::from(lane),
        summary_tag: format!("step_{}", category.as_str()),
    }
}

fn enable_standard_observer() -> TimeBudgetObserver {
    let mut obs = TimeBudgetObserver::new();
    obs.enable_collection();
    obs.opt_in_app("files").unwrap();
    obs.opt_in_app("sheets").unwrap();
    for cat in SemanticEventCategory::ALL {
        obs.enable_category(cat);
    }
    obs
}

#[test]
fn acceptance_1_weekly_sequences_interval_merging_no_double_counting_and_net_savings() {
    let mut obs = enable_standard_observer();

    // 3 weekly runs spaced 7 days apart:
    //   - Invoice lane: Download [0..60s] (plus duplicate replay), overlapping Wait [50..90s],
    //     Rename [90..150s], FileIntoFolder [150..210s], IdleGap [210..270s], pure Wait [270..300s].
    //   - Concurrent Report lane: ExportReport [30..100s], FormatTable [100..140s].
    //   Per week: raw_active=290s, active_union=210s (overlap_removed=80s), wait=30s, idle=60s.
    //   3 weeks:  raw_active=870s, active=630s, overlap_removed=240s, wait=90s, idle=180s, double=0.
    let week_ms = 7 * 24 * 60 * 60 * 1000u64;
    for week in 0..3u64 {
        let base = 1_000_000 + week * week_ms;
        let dl = make_event(
            &format!("w{week}_inv_dl"),
            "files",
            "billing",
            "lane-invoices",
            SemanticEventCategory::Download,
            ActivityKind::ActiveEffort,
            base,
            base + 60_000,
        );
        assert_eq!(obs.record_event(dl.clone()), Ok(true));
        // Duplicate replay of same event_id must be deduplicated cleanly.
        assert_eq!(obs.record_event(dl), Ok(false));

        obs.record_event(make_event(
            &format!("w{week}_inv_wait_overlap"),
            "files",
            "billing",
            "lane-invoices",
            SemanticEventCategory::Download,
            ActivityKind::Waiting,
            base + 50_000,
            base + 90_000,
        ))
        .unwrap();

        obs.record_event(make_event(
            &format!("w{week}_inv_rename"),
            "files",
            "billing",
            "lane-invoices",
            SemanticEventCategory::Rename,
            ActivityKind::ActiveEffort,
            base + 90_000,
            base + 150_000,
        ))
        .unwrap();

        obs.record_event(make_event(
            &format!("w{week}_inv_file"),
            "files",
            "billing",
            "lane-invoices",
            SemanticEventCategory::FileIntoFolder,
            ActivityKind::ActiveEffort,
            base + 150_000,
            base + 210_000,
        ))
        .unwrap();

        // Overlapping concurrent task on another lane.
        obs.record_event(make_event(
            &format!("w{week}_rep_export"),
            "sheets",
            "billing",
            "lane-reports",
            SemanticEventCategory::ExportReport,
            ActivityKind::ActiveEffort,
            base + 30_000,
            base + 100_000,
        ))
        .unwrap();

        obs.record_event(make_event(
            &format!("w{week}_rep_format"),
            "sheets",
            "billing",
            "lane-reports",
            SemanticEventCategory::FormatTable,
            ActivityKind::ActiveEffort,
            base + 100_000,
            base + 140_000,
        ))
        .unwrap();

        // Explicit interruption / idle gap followed by pure waiting period.
        obs.record_event(make_event(
            &format!("w{week}_idle_interrupt"),
            "files",
            "billing",
            "lane-invoices",
            SemanticEventCategory::ArchiveBatch,
            ActivityKind::IdleGap,
            base + 210_000,
            base + 270_000,
        ))
        .unwrap();

        obs.record_event(make_event(
            &format!("w{week}_pure_wait"),
            "files",
            "billing",
            "lane-invoices",
            SemanticEventCategory::ExportReport,
            ActivityKind::Waiting,
            base + 270_000,
            base + 300_000,
        ))
        .unwrap();
    }

    let detector = PatternDetector::default();
    let report = detector.analyze(&mut obs);
    assert_eq!(report.schema_version, TIME_BUDGET_SCHEMA);
    assert_eq!(report.overall_breakdown.double_counted_ms, 0);
    assert_eq!(report.overall_breakdown.raw_active_sum_ms, 870_000);
    assert_eq!(report.overall_breakdown.active_ms, 630_000);
    assert_eq!(
        report.overall_breakdown.concurrent_overlap_removed_ms,
        240_000
    );
    assert_eq!(report.overall_breakdown.waiting_ms, 90_000);
    assert_eq!(report.overall_breakdown.idle_ms, 180_000);

    let invoice_pat = report
        .patterns
        .iter()
        .find(|p| {
            p.steps
                == vec![
                    SemanticEventCategory::Download,
                    SemanticEventCategory::Rename,
                    SemanticEventCategory::FileIntoFolder,
                ]
        })
        .expect("weekly invoice pattern must be detected");
    assert_eq!(invoice_pat.sample_count, 3);
    assert!(invoice_pat.confidence_pct >= 80);
    assert_eq!(invoice_pat.mean_active_per_occurrence_ms, 180_000);
    assert_eq!(invoice_pat.breakdown.double_counted_ms, 0);
    assert!(!invoice_pat.assumptions.is_empty());

    // Honest net savings forecast subtracting setup + supervision + error correction.
    let cost_model = ForecastCostModel {
        period_label: String::from("monthly_4_weeks"),
        expected_runs_per_period: 4,
        automation_coverage_pct: 80,
        setup_cost_ms: 120_000,
        supervision_ms_per_run: 15_000,
        error_correction_ms_per_run: 10_000,
    };
    let forecast = SavingsForecaster::forecast_pattern(invoice_pat, &cost_model).unwrap();
    assert_eq!(forecast.label, ForecastLabel::Estimate);
    // gross = 180_000 * 4 * 80% = 576_000
    // setup = 120_000, supervision = 60_000, error_correction = 40_000 => net = 356_000
    assert_eq!(forecast.gross_saved_ms, 576_000);
    assert_eq!(forecast.setup_ms, 120_000);
    assert_eq!(forecast.supervision_ms, 60_000);
    assert_eq!(forecast.error_correction_ms, 40_000);
    assert_eq!(forecast.net_savings_ms, 356_000);
    assert!(forecast.recommended);

    // When overhead exceeds gross savings, net savings is honestly negative and NOT recommended.
    let heavy_overhead = ForecastCostModel {
        period_label: String::from("single_run"),
        expected_runs_per_period: 1,
        automation_coverage_pct: 50,
        setup_cost_ms: 300_000,
        supervision_ms_per_run: 30_000,
        error_correction_ms_per_run: 20_000,
    };
    let negative = SavingsForecaster::forecast_pattern(invoice_pat, &heavy_overhead).unwrap();
    assert_eq!(negative.label, ForecastLabel::Estimate);
    assert_eq!(negative.net_savings_ms, 90_000 - 300_000 - 30_000 - 20_000);
    assert!(!negative.recommended);
}

#[test]
fn acceptance_2_ambiguous_rejection_exclusions_permanent_dismissal_history_deletion_and_hard_privacy()
 {
    let mut obs = enable_standard_observer();

    // 1. Hard privacy exclusions reject keystrokes, screenshots, passwords, protected fields,
    //    /vault paths, and raw document contents unconditionally.
    for payload_kind in [
        EventPayloadKind::RawKeystrokes,
        EventPayloadKind::Screenshot,
        EventPayloadKind::PasswordOrSecret,
        EventPayloadKind::ProtectedField,
        EventPayloadKind::RawDocumentContents,
    ] {
        let mut bad = make_event(
            "bad_payload",
            "files",
            "billing",
            "lane-1",
            SemanticEventCategory::Rename,
            ActivityKind::ActiveEffort,
            1_000,
            2_000,
        );
        bad.payload_kind = payload_kind;
        assert!(matches!(
            obs.record_event(bad),
            Err(ObservationError::ProtectedContentRejected(_))
        ));
    }

    let mut vault_ev = make_event(
        "vault_ev",
        "files",
        "billing",
        "lane-1",
        SemanticEventCategory::FileIntoFolder,
        ActivityKind::ActiveEffort,
        1_000,
        2_000,
    );
    vault_ev.target_path = String::from("/vault/ssh/id_ed25519");
    assert!(matches!(
        obs.record_event(vault_ev),
        Err(ObservationError::ProtectedContentRejected(_))
    ));

    let mut passwd_tag = make_event(
        "passwd_tag",
        "files",
        "billing",
        "lane-1",
        SemanticEventCategory::Rename,
        ActivityKind::ActiveEffort,
        1_000,
        2_000,
    );
    passwd_tag.summary_tag = String::from("user_password_reset");
    assert!(matches!(
        obs.record_event(passwd_tag),
        Err(ObservationError::ProtectedContentRejected(_))
    ));

    // 2. Seed an ambiguous project with tied conflicting step sequences on the same lane:
    //    2x [Download, Rename] vs 2x [Rename, Download].
    let gap = 1_000_000u64;
    for ep in 0..4u64 {
        let t = 10_000 + ep * gap;
        let (first, second) = if ep % 2 == 0 {
            (
                SemanticEventCategory::Download,
                SemanticEventCategory::Rename,
            )
        } else {
            (
                SemanticEventCategory::Rename,
                SemanticEventCategory::Download,
            )
        };
        obs.record_event(make_event(
            &format!("amb_{ep}_a"),
            "files",
            "noisy-project",
            "lane-mixed",
            first,
            ActivityKind::ActiveEffort,
            t,
            t + 5_000,
        ))
        .unwrap();
        obs.record_event(make_event(
            &format!("amb_{ep}_b"),
            "files",
            "noisy-project",
            "lane-mixed",
            second,
            ActivityKind::ActiveEffort,
            t + 5_000,
            t + 10_000,
        ))
        .unwrap();
    }

    // 3. Seed an excluded project ("secret-legal") and a clean project ("ops-archive")
    //    whose sequence contains an ignored step (ArchiveBatch).
    for ep in 0..2u64 {
        let t = 5_000_000 + ep * gap;
        obs.record_event(make_event(
            &format!("sec_{ep}_a"),
            "files",
            "secret-legal",
            "lane-legal",
            SemanticEventCategory::Download,
            ActivityKind::ActiveEffort,
            t,
            t + 5_000,
        ))
        .unwrap();
        obs.record_event(make_event(
            &format!("sec_{ep}_b"),
            "files",
            "secret-legal",
            "lane-legal",
            SemanticEventCategory::FileIntoFolder,
            ActivityKind::ActiveEffort,
            t + 5_000,
            t + 10_000,
        ))
        .unwrap();

        let o = 9_000_000 + ep * gap;
        obs.record_event(make_event(
            &format!("ops_{ep}_a"),
            "files",
            "ops-archive",
            "lane-ops",
            SemanticEventCategory::ConvertDocument,
            ActivityKind::ActiveEffort,
            o,
            o + 4_000,
        ))
        .unwrap();
        obs.record_event(make_event(
            &format!("ops_{ep}_ignored"),
            "files",
            "ops-archive",
            "lane-ops",
            SemanticEventCategory::ArchiveBatch,
            ActivityKind::ActiveEffort,
            o + 4_000,
            o + 8_000,
        ))
        .unwrap();
        obs.record_event(make_event(
            &format!("ops_{ep}_b"),
            "files",
            "ops-archive",
            "lane-ops",
            SemanticEventCategory::FileIntoFolder,
            ActivityKind::ActiveEffort,
            o + 8_000,
            o + 12_000,
        ))
        .unwrap();
    }

    // Exclude "secret-legal" (also purges its already-recorded events!) and ignore ArchiveBatch.
    obs.exclude_project("secret-legal").unwrap();
    assert!(matches!(
        obs.record_event(make_event(
            "sec_after_exclude",
            "files",
            "secret-legal",
            "lane-legal",
            SemanticEventCategory::Download,
            ActivityKind::ActiveEffort,
            20_000_000,
            20_005_000,
        )),
        Err(ObservationError::ProjectExcluded(_))
    ));
    obs.ignore_step(SemanticEventCategory::ArchiveBatch);

    let detector = PatternDetector::default();
    let report = detector.analyze(&mut obs);

    // Ambiguous grouping was explicitly rejected, never guessed.
    assert!(report.rejected_groupings.iter().any(|g| matches!(
        g,
        GroupingOutcome::RejectedAmbiguous { project_id, competing_sequences, .. }
        if project_id == "noisy-project" && competing_sequences.len() == 2
    )));

    // Excluded project is absent; ignored step ArchiveBatch is absent from ops-archive steps.
    assert!(
        !report
            .patterns
            .iter()
            .any(|p| p.project_id == "secret-legal")
    );
    let ops_pat = report
        .patterns
        .iter()
        .find(|p| p.project_id == "ops-archive")
        .expect("ops-archive pattern should exist without ignored ArchiveBatch step");
    assert_eq!(
        ops_pat.steps,
        vec![
            SemanticEventCategory::ConvertDocument,
            SemanticEventCategory::FileIntoFolder,
        ]
    );
    assert!(!obs.derived_suggestions().is_empty());

    // Permanently dismiss the ops-archive pattern and confirm it NEVER reappears.
    let dismissed_fp = ops_pat.fingerprint.clone();
    obs.dismiss_pattern_permanently(&dismissed_fp).unwrap();
    let reanalyzed = detector.analyze(&mut obs);
    assert!(
        !reanalyzed
            .patterns
            .iter()
            .any(|p| p.fingerprint == dismissed_fp)
    );
    assert_eq!(reanalyzed.skipped_dismissed_count, 1);

    // Seed another fresh pattern, analyze so derived suggestions exist, then verify delete_history
    // removes ALL raw events AND ALL derived suggestions (`derived_suggestions_remaining == 0`).
    for ep in 0..2u64 {
        let t = 30_000_000 + ep * gap;
        obs.record_event(make_event(
            &format!("fresh_{ep}_a"),
            "sheets",
            "finance",
            "lane-fin",
            SemanticEventCategory::ExportReport,
            ActivityKind::ActiveEffort,
            t,
            t + 10_000,
        ))
        .unwrap();
        obs.record_event(make_event(
            &format!("fresh_{ep}_b"),
            "sheets",
            "finance",
            "lane-fin",
            SemanticEventCategory::FormatTable,
            ActivityKind::ActiveEffort,
            t + 10_000,
            t + 20_000,
        ))
        .unwrap();
    }
    let before_delete = detector.analyze(&mut obs);
    assert_eq!(before_delete.patterns.len(), 1);
    assert_eq!(obs.derived_suggestions().len(), 1);

    let deleted = obs.delete_history();
    assert!(deleted.events_deleted > 0);
    assert_eq!(deleted.derived_suggestions_deleted, 1);
    assert_eq!(deleted.derived_suggestions_remaining, 0);
    assert!(obs.events().is_empty());
    assert!(obs.derived_suggestions().is_empty());
}

#[test]
fn acceptance_3_default_off_strict_authority_separation_dry_run_calibration_and_immediate_stop() {
    // 1. Default-off invariant: zero background collection, zero productivity scoring,
    //    zero employer monitoring, visible status indicator.
    let mut obs = TimeBudgetObserver::new();
    assert!(!obs.collection_enabled);
    assert!(!obs.productivity_scoring_enabled);
    assert!(!obs.employer_monitoring_supported);
    const {
        assert!(!PRODUCTIVITY_SCORING_ENABLED);
        assert!(!EMPLOYER_MONITORING_SUPPORTED);
    }
    assert!(obs.status_indicator_visible);

    let sample_ev = make_event(
        "pre_opt_in",
        "files",
        "invoices",
        "lane-1",
        SemanticEventCategory::Download,
        ActivityKind::ActiveEffort,
        1_000,
        5_000,
    );
    assert_eq!(
        obs.record_event(sample_ev),
        Err(ObservationError::CollectionDisabled)
    );
    assert!(obs.events().is_empty());

    // Explicit opt-in + per-app & per-category checks + pause/resume.
    obs.enable_collection();
    assert!(obs.status().status_indicator_visible);
    assert_eq!(
        obs.record_event(make_event(
            "no_app",
            "files",
            "invoices",
            "lane-1",
            SemanticEventCategory::Download,
            ActivityKind::ActiveEffort,
            1_000,
            5_000,
        )),
        Err(ObservationError::AppNotOptedIn(String::from("files")))
    );
    obs.opt_in_app("files").unwrap();
    assert_eq!(
        obs.record_event(make_event(
            "no_cat",
            "files",
            "invoices",
            "lane-1",
            SemanticEventCategory::Download,
            ActivityKind::ActiveEffort,
            1_000,
            5_000,
        )),
        Err(ObservationError::CategoryNotEnabled(
            SemanticEventCategory::Download
        ))
    );
    obs.enable_category(SemanticEventCategory::Download);
    obs.enable_category(SemanticEventCategory::Rename);
    obs.enable_category(SemanticEventCategory::FileIntoFolder);

    obs.pause();
    assert_eq!(
        obs.record_event(make_event(
            "paused_ev",
            "files",
            "invoices",
            "lane-1",
            SemanticEventCategory::Download,
            ActivityKind::ActiveEffort,
            1_000,
            5_000,
        )),
        Err(ObservationError::CollectionPaused)
    );
    obs.resume();

    // Record 3 clean episodes for draft skill & calibration test.
    for ep in 0..3u64 {
        let t = 100_000 + ep * 1_000_000;
        obs.record_event(make_event(
            &format!("ep{ep}_dl"),
            "files",
            "invoices",
            "lane-inv",
            SemanticEventCategory::Download,
            ActivityKind::ActiveEffort,
            t,
            t + 30_000,
        ))
        .unwrap();
        obs.record_event(make_event(
            &format!("ep{ep}_rn"),
            "files",
            "invoices",
            "lane-inv",
            SemanticEventCategory::Rename,
            ActivityKind::ActiveEffort,
            t + 30_000,
            t + 60_000,
        ))
        .unwrap();
        obs.record_event(make_event(
            &format!("ep{ep}_mv"),
            "files",
            "invoices",
            "lane-inv",
            SemanticEventCategory::FileIntoFolder,
            ActivityKind::ActiveEffort,
            t + 60_000,
            t + 90_000,
        ))
        .unwrap();
    }

    let detector = PatternDetector::new(DetectorConfig::default());
    let report = detector.analyze(&mut obs);
    assert_eq!(report.patterns.len(), 1);
    let pat = &report.patterns[0];

    let forecast = SavingsForecaster::forecast_pattern(
        pat,
        &ForecastCostModel {
            period_label: String::from("monthly"),
            expected_runs_per_period: 4,
            automation_coverage_pct: 75,
            setup_cost_ms: 40_000,
            supervision_ms_per_run: 5_000,
            error_correction_ms_per_run: 5_000,
        },
    )
    .unwrap();
    assert_eq!(forecast.label, ForecastLabel::Estimate);
    assert_eq!(forecast.scheduled_jobs, 0);
    assert_eq!(forecast.outbound_bytes, 0);
    assert_eq!(forecast.grants_created, 0);

    // Generate editable DraftSkillProposal and edit proposed workflow steps & variables.
    let mut draft = SavingsForecaster::generate_draft_skill(
        pat,
        forecast.clone(),
        "Weekly Invoice Filing Draft",
    )
    .unwrap();
    assert!(!draft.activated);
    assert_eq!(draft.scheduled_jobs, 0);
    assert_eq!(draft.outbound_bytes, 0);
    assert_eq!(draft.grants_created, 0);

    SavingsForecaster::edit_proposed_workflow(
        &mut draft,
        vec![
            ProposedWorkflowStep {
                step_index: 1,
                category: SemanticEventCategory::Rename,
                label: String::from("Rename invoice PDF"),
                target_template: String::from("${source_dir}/${client_code}_invoice.pdf"),
                requires_human_confirmation: true,
            },
            ProposedWorkflowStep {
                step_index: 2,
                category: SemanticEventCategory::FileIntoFolder,
                label: String::from("Move into quarterly ledger"),
                target_template: String::from("${dest_folder}/${client_code}_invoice.pdf"),
                requires_human_confirmation: true,
            },
        ],
        vec![
            VariableInputSpec {
                name: String::from("source_dir"),
                description: String::from("Downloads folder"),
                required: true,
                default_value: Some(String::from("/home/user/Downloads")),
            },
            VariableInputSpec {
                name: String::from("dest_folder"),
                description: String::from("Target ledger directory"),
                required: true,
                default_value: None,
            },
            VariableInputSpec {
                name: String::from("client_code"),
                description: String::from("Client prefix"),
                required: true,
                default_value: None,
            },
        ],
    )
    .unwrap();
    assert!(!draft.activated);
    assert_eq!(draft.scheduled_jobs, 0);
    assert_eq!(draft.outbound_bytes, 0);
    assert_eq!(draft.grants_created, 0);

    // Dry-run rejects missing required variable and rejects /vault variable injection.
    assert!(matches!(
        draft.dry_run(&BTreeMap::new()),
        Err(ObservationError::MissingVariableInput(_))
    ));
    let mut vault_inputs = BTreeMap::new();
    vault_inputs.insert(String::from("dest_folder"), String::from("/vault/private"));
    vault_inputs.insert(String::from("client_code"), String::from("ACME"));
    assert!(matches!(
        draft.dry_run(&vault_inputs),
        Err(ObservationError::ProtectedContentRejected(_))
    ));

    // Offline dry-run succeeds with ZERO jobs scheduled, ZERO outbound bytes, ZERO grants created.
    let mut valid_inputs = BTreeMap::new();
    valid_inputs.insert(
        String::from("dest_folder"),
        String::from("/home/user/work/invoices/Q1"),
    );
    valid_inputs.insert(String::from("client_code"), String::from("ACME"));
    let dry = draft.dry_run(&valid_inputs).unwrap();
    assert_eq!(dry.step_previews.len(), 2);
    assert!(dry.step_previews.iter().all(|s| s.simulated_only));
    assert!(
        dry.step_previews[1]
            .rendered_action
            .contains("/home/user/work/invoices/Q1/ACME_invoice.pdf")
    );
    assert_eq!(dry.scheduled_jobs, 0);
    assert_eq!(dry.outbound_bytes, 0);
    assert_eq!(dry.grants_created, 0);
    assert_eq!(dry.side_effects_executed, 0);

    // Post-opt-in calibration: compare initial forecast vs measured results.
    // Forecast net = (90_000 * 4 * 75%) - 40_000 - 20_000 - 20_000 = 270_000 - 80_000 = 190_000 ms.
    assert_eq!(forecast.net_savings_ms, 190_000);
    let measured = MeasuredOutcome {
        pattern_fingerprint: pat.fingerprint.clone(),
        runs_observed: 4,
        measured_gross_saved_ms: 250_000,
        measured_setup_ms: 45_000,
        measured_supervision_ms: 25_000,
        measured_error_correction_ms: 15_000,
    };
    let cal = SavingsForecaster::compare_forecast_vs_measured(&forecast, &measured).unwrap();
    assert_eq!(cal.label, ForecastLabel::Measured);
    assert_eq!(cal.forecast_net_savings_ms, 190_000);
    assert_eq!(cal.measured_net_savings_ms, 165_000);
    assert_eq!(cal.delta_ms, -25_000);
    assert!(cal.overestimated);
    assert!(cal.accuracy_pct >= 80);

    // Disabling collection stops recording IMMEDIATELY (`events_recorded_after_disable == 0`).
    let count_before_disable = obs.events().len();
    obs.disable_collection();
    assert!(!obs.collection_enabled);
    assert_eq!(obs.events_recorded_after_disable, 0);

    for i in 0..5u64 {
        let res = obs.record_event(make_event(
            &format!("after_disable_{i}"),
            "files",
            "invoices",
            "lane-inv",
            SemanticEventCategory::Download,
            ActivityKind::ActiveEffort,
            50_000_000 + i * 10_000,
            50_005_000 + i * 10_000,
        ));
        assert_eq!(res, Err(ObservationError::CollectionDisabled));
    }
    assert_eq!(obs.events().len(), count_before_disable);
    assert_eq!(obs.events_recorded_after_disable, 0);
    assert_eq!(obs.status().events_recorded_after_disable, 0);
}

#[test]
fn bounded_retention_and_detector_caps_are_enforced_locally() {
    let mut obs = TimeBudgetObserver::new().with_retention(6, 50_000).unwrap();
    obs.enable_collection();
    obs.opt_in_app("files").unwrap();
    obs.enable_category(SemanticEventCategory::Download);
    obs.enable_category(SemanticEventCategory::Rename);

    // Record 10 events spaced 1_000 ms apart; retention count cap of 6 keeps newest 6 only.
    for i in 0..10u64 {
        obs.record_event(make_event(
            &format!("cap_{i}"),
            "files",
            "bounded",
            "lane-cap",
            SemanticEventCategory::Download,
            ActivityKind::ActiveEffort,
            i * 1_000,
            i * 1_000 + 500,
        ))
        .unwrap();
    }
    assert_eq!(obs.events().len(), 6);
    assert_eq!(obs.events()[0].event_id, "cap_4");

    // Advance beyond retention_window_ms (50_000 ms) -> older entries automatically evicted.
    obs.record_event(make_event(
        "fresh_window",
        "files",
        "bounded",
        "lane-cap",
        SemanticEventCategory::Rename,
        ActivityKind::ActiveEffort,
        200_000,
        201_000,
    ))
    .unwrap();
    assert_eq!(obs.events().len(), 1);
    assert_eq!(obs.events()[0].event_id, "fresh_window");

    // Detector max_events bound truncates scanned events cleanly without panicking.
    for i in 0..5u64 {
        obs.record_event(make_event(
            &format!("det_{i}"),
            "files",
            "bounded",
            "lane-cap",
            SemanticEventCategory::Download,
            ActivityKind::ActiveEffort,
            202_000 + i * 1_000,
            202_500 + i * 1_000,
        ))
        .unwrap();
    }
    let detector = PatternDetector::new(DetectorConfig {
        max_events: 3,
        max_patterns: 1,
        ..DetectorConfig::default()
    });
    let report = detector.analyze(&mut obs);
    assert_eq!(report.events_scanned, 3);
    assert_eq!(report.events_truncated_by_bound, 3);
}
