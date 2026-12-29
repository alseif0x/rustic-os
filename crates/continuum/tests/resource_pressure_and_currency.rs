// SPDX-License-Identifier: Apache-2.0
//! Comprehensive `#280` Memory & Real-`RusticFS` CoW Storage Pressure Controller and
//! `#301` Computational Currency Atomic Reservation Ledger acceptance tests.

use std::collections::BTreeMap;

use rustic_continuum::currency_ledger::{
    AccountingWindow, AlertLevel, AttributionTarget, CURRENCY_LEDGER_SCHEMA_VERSION, CurrencyCode,
    CurrencyLedger, CurrencyLedgerError, LimitEnforcement, OverThresholdPolicy,
    PowerMeasurementScope, PreflightConstraint, PreflightPlanRequest, ProviderPriceQuote,
    ReservationRequest, ResourceKind, ResourceLimitSpec, TelemetryCapabilities, WindowResetRule,
    attribute_shared_model_cost, format_minor_currency,
};
use rustic_continuum::resource_pressure::{
    AtomicContentState, CleanupOptionKind, EmergencyReserveConfig, MemoryPressureController,
    MemoryPressurePolicy, MemoryTechniqueKind, PressureLevel, RESOURCE_PRESSURE_SCHEMA_VERSION,
    ReserveBucket, ResourcePressureError, SharedBlockEstimator, StorageCowController,
    StorageQuotaPolicy, WorkloadClass, WorkloadMemoryUsage, default_memory_technique_evaluations,
};
use rustic_rusticfs::{BLOCK_SIZE, MemoryBlockDevice, RusticFs, TreePath, TreeRef};

const MIB: u64 = 1024 * 1024;

fn mem_ctrl(total_mib: u64) -> MemoryPressureController {
    let reserves = EmergencyReserveConfig {
        input_bytes: 2 * MIB,
        supervisor_bytes: 4 * MIB,
        fs_metadata_bytes: 4 * MIB,
        recovery_bytes: 4 * MIB,
    };
    let pol = MemoryPressurePolicy {
        elevated_used_pct: 70,
        critical_used_pct: 85,
        emergency_used_pct: 95,
        max_acceptable_input_delay_ms: 50,
        reserves,
    };
    MemoryPressureController::new(total_mib * MIB, pol).expect("valid controller")
}

fn wl(
    pid: u64,
    name: &str,
    uid: u32,
    class: WorkloadClass,
    priv_m: u64,
    cache_m: u64,
) -> WorkloadMemoryUsage {
    let mut w = WorkloadMemoryUsage::new(pid, name, uid, class);
    (w.private_anon_bytes, w.reclaimable_cache_bytes) = (priv_m * MIB, cache_m * MIB);
    w
}

fn mk_req(
    scope: &str,
    who: &str,
    res: ResourceKind,
    amt: u64,
    idem: Option<&str>,
    unc: bool,
) -> ReservationRequest {
    ReservationRequest {
        scope: String::from(scope),
        requester: String::from(who),
        resource: res,
        amount: amt,
        idempotency_key: idem.map(String::from),
        uncertain_charge: unc,
    }
}

fn mk_spec(
    scope: &str,
    target: AttributionTarget,
    res: ResourceKind,
    cap: u64,
    win: AccountingWindow,
    pol: OverThresholdPolicy,
) -> ResourceLimitSpec {
    ResourceLimitSpec {
        scope: String::from(scope),
        parent_scope: None,
        target,
        resource: res,
        cap,
        currency: (res == ResourceKind::ProviderFeeMinor).then(CurrencyCode::eur),
        provider_model_key: None,
        hard_required: true,
        per_workload: true,
        window: win,
        on_exceed: pol,
    }
}

fn caps_with_acme(provider: &str, model: &str) -> TelemetryCapabilities {
    let mut caps = TelemetryCapabilities::commodity_without_power_cap();
    caps.register_provider_price(ProviderPriceQuote {
        provider: String::from(provider),
        model: String::from(model),
        currency: CurrencyCode::eur(),
        minor_units_per_1k_input_tokens: 1,
        minor_units_per_1k_output_tokens: 3,
    });
    caps
}

#[test]
fn shared_page_accounting_never_double_counts_across_processes_missions_or_cycles() {
    let mut ctrl = mem_ctrl(256);
    assert!(!ctrl.shared_pages().cross_user_dedup_enabled());

    let mut w1 = wl(
        10,
        "editor",
        1000,
        WorkloadClass::ForegroundInteractive,
        20,
        4,
    );
    let mut w2 = wl(11, "preview", 1000, WorkloadClass::BackgroundUserApp, 12, 0);
    let mut w3 = wl(
        12,
        "other-user",
        2000,
        WorkloadClass::BackgroundUserApp,
        10,
        0,
    );
    (w1.mission_id, w2.mission_id) = (Some(String::from("m-alpha")), Some(String::from("m-alpha")));
    w3.mission_id = Some(String::from("m-beta"));
    for w in [w1, w2, w3] {
        ctrl.register_workload(w).unwrap();
    }

    for pid in [10, 11, 12] {
        ctrl.attach_shared_read_only_page(pid, 100, 16 * MIB, 0, true)
            .unwrap();
    }
    ctrl.attach_shared_read_only_page(10, 200, 8 * MIB, 1000, true)
        .unwrap();
    ctrl.attach_shared_read_only_page(11, 200, 8 * MIB, 1000, true)
        .unwrap();

    // Cross-user dedup and writable page sharing MUST fail closed.
    assert!(matches!(
        ctrl.attach_shared_read_only_page(12, 200, 8 * MIB, 1000, true),
        Err(ResourcePressureError::CrossUserDedupForbidden { .. })
    ));
    assert!(matches!(
        ctrl.attach_shared_read_only_page(10, 300, 4 * MIB, 1000, false),
        Err(ResourcePressureError::CrossUserDedupForbidden { .. })
    ));

    let base = ctrl.accounting_snapshot();
    assert_eq!(base.schema, RESOURCE_PRESSURE_SCHEMA_VERSION);
    assert!(!base.cross_user_dedup_enabled);
    assert_eq!(
        (
            base.shared_physical_bytes,
            base.shared_logical_sum_bytes,
            base.double_count_avoided_bytes
        ),
        (24 * MIB, 64 * MIB, 40 * MIB)
    );
    assert_eq!(
        base.per_mission_physical_bytes.get("m-alpha"),
        Some(&(60 * MIB))
    );
    assert_eq!(
        base.per_mission_physical_bytes.get("m-beta"),
        Some(&(26 * MIB))
    );

    // 5 repeated pressure evaluation & re-attach cycles: zero double-counting or drift.
    for tick in 1..=5 {
        ctrl.attach_shared_read_only_page(10, 100, 16 * MIB, 0, true)
            .unwrap();
        let rep = ctrl.evaluate_pressure(tick);
        assert_eq!(
            (
                rep.accounting.shared_physical_bytes,
                rep.accounting.pressure_cycles_completed
            ),
            (24 * MIB, tick)
        );
    }
}

#[test]
fn memory_pressure_levels_protect_drafts_explain_victims_and_replenish_reserves() {
    let mut ctrl = mem_ctrl(114);
    ctrl.register_workload(wl(1, "supervisor", 0, WorkloadClass::Supervisor, 2, 0))
        .unwrap();
    let mut ed = wl(
        2,
        "notes-editor",
        1000,
        WorkloadClass::ForegroundInteractive,
        18,
        6,
    );
    (ed.has_unsaved_draft, ed.draft_bytes) = (true, 16 * 1024);
    ed.draft_path = Some(String::from("/home/user/draft.md"));
    ctrl.register_workload(ed).unwrap();
    let mut ag = wl(
        3,
        "research-agent",
        1000,
        WorkloadClass::AgentMission,
        20,
        4,
    );
    ag.mission_id = Some(String::from("m-research"));
    ctrl.register_workload(ag).unwrap();
    ctrl.register_workload(wl(4, "bg-indexer", 1000, WorkloadClass::BatchIndex, 12, 4))
        .unwrap();

    assert_eq!(
        ctrl.evaluate_pressure(10).level_before,
        PressureLevel::Normal
    );

    ctrl.update_workload_memory(4, 24 * MIB, 4 * MIB).unwrap();
    let r_elev = ctrl.evaluate_pressure(20);
    assert!(
        r_elev.level_before == PressureLevel::Elevated
            && r_elev.reclaimed_cache_bytes > 0
            && r_elev.paused_workloads.is_empty()
    );

    ctrl.update_workload_memory(3, 38 * MIB, 4 * MIB).unwrap();
    let r_crit = ctrl.evaluate_pressure(30);
    assert!(
        r_crit.level_before == PressureLevel::Critical
            && r_crit.unsaved_drafts_protected
            && r_crit.protected_draft_pids == vec![2]
    );
    assert!(r_crit.paused_workloads.iter().any(|p| p.pid == 4));
    assert!(
        r_crit
            .paused_workloads
            .iter()
            .all(|p| p.pid != 2 && p.pid != 1)
    );
    assert!(r_crit.user_explanation.contains("paused"));

    assert_eq!(
        ctrl.cancel_workload_and_recover(1, 31).unwrap_err(),
        ResourcePressureError::EssentialServiceCannotBeEvicted(1)
    );
    assert_eq!(
        ctrl.cancel_workload_and_recover(2, 32).unwrap_err(),
        ResourcePressureError::UnsavedDraftProtected(2)
    );

    for cycle in 1..=3 {
        let save = ctrl.emergency_save_draft(2, 40 + cycle).unwrap();
        assert!(save.saved_ok && save.used_emergency_reserve && save.input_delay_within_budget);
        ctrl.update_workload_memory(3, 10 * MIB, 0).unwrap();
        ctrl.update_workload_memory(4, 6 * MIB, 0).unwrap();
        assert_eq!(
            ctrl.evaluate_pressure(50 + cycle).level_after,
            PressureLevel::Normal
        );
        assert!(ctrl.reserves().is_fully_replenished());
        ctrl.set_unsaved_draft(2, true, 16 * 1024, Some("/home/user/draft.md"))
            .unwrap();
    }
    assert!(ctrl.reserves().replenish_cycles() >= 3);
}

#[test]
fn memory_exhaustion_drill_inference_while_typing_saves_draft_and_recovers() {
    let mut ctrl = mem_ctrl(114);
    let mut ed = wl(
        20,
        "editor",
        1000,
        WorkloadClass::ForegroundInteractive,
        12,
        0,
    );
    (ed.has_unsaved_draft, ed.draft_bytes) = (true, 8 * 1024);
    ed.draft_path = Some(String::from("/home/user/notes-unsaved.txt"));
    ctrl.register_workload(ed).unwrap();
    ctrl.register_workload(wl(
        21,
        "sync-daemon",
        1000,
        WorkloadClass::BackgroundUserApp,
        10,
        0,
    ))
    .unwrap();
    ctrl.register_workload(wl(
        22,
        "local-llm-fixture",
        1000,
        WorkloadClass::LocalInference,
        8,
        0,
    ))
    .unwrap();

    let drill = ctrl
        .run_memory_exhaustion_drill(20, 22, 92 * MIB, 100)
        .unwrap();
    assert_eq!(drill.schema, RESOURCE_PRESSURE_SCHEMA_VERSION);
    assert_eq!(drill.peak_pressure.level_before, PressureLevel::Emergency);
    assert!(
        drill.peak_pressure.unsaved_drafts_protected
            && drill.peak_pressure.protected_draft_pids == vec![20]
    );
    assert!(
        drill.peak_pressure.emergency_reserves_intact && drill.peak_pressure.input_delay_ms <= 50
    );
    assert!(
        drill
            .peak_pressure
            .paused_workloads
            .iter()
            .any(|p| p.pid == 22 && p.paused)
    );

    assert!(drill.emergency_save.saved_ok && drill.emergency_save.used_emergency_reserve);
    assert!(
        drill.emergency_save.fs_metadata_reserve_drawn_bytes > 0
            && drill.emergency_save.recovery_reserve_drawn_bytes >= 8 * 1024
    );
    assert!(drill.emergency_save.input_delay_within_budget);

    assert!(drill.recovery.returned_to_normal && drill.recovery.replenish.fully_replenished);
    assert!(drill.recovery.resumed_workload_pids.contains(&21));
    assert_eq!(
        ctrl.reserves().available_for(ReserveBucket::Input),
        ctrl.policy().reserves.input_bytes
    );
}

#[test]
fn memory_technique_evaluations_are_independent_and_disable_cross_user_dedup() {
    let evals = default_memory_technique_evaluations();
    assert_eq!(
        [evals[0].kind, evals[1].kind, evals[2].kind],
        [
            MemoryTechniqueKind::CompressedMemory,
            MemoryTechniqueKind::OptionalProtectedSwap,
            MemoryTechniqueKind::ReadOnlyPageSharing
        ]
    );
    for ev in evals {
        assert!(!ev.cross_user_dedup_enabled && !ev.cpu_impact.is_empty());
        assert!(!ev.write_amplification_impact.is_empty() && !ev.isolation_impact.is_empty());
    }
    assert!(!evals[1].enabled_by_default && evals[1].encryption_required_for_swap);
}

#[test]
fn real_rusticfs_cow_quotas_shared_block_estimator_and_out_of_space_reboot_atomicity() {
    let total_blocks = 72u64;
    let mut fs =
        RusticFs::format(MemoryBlockDevice::new(total_blocks as usize), total_blocks).unwrap();
    fs.mkdir("/etc", 1).unwrap();
    fs.create_file("/etc/app.cfg", 1).unwrap();
    let old_cfg = b"version=1\nmode=stable\n";
    fs.write_at("/etc/app.cfg", 0, old_cfg, 1).unwrap();
    fs.mkdir("/data", 2).unwrap();
    fs.create_file("/data/shared.bin", 2).unwrap();
    fs.write_at("/data/shared.bin", 0, &vec![0x5Au8; 6 * BLOCK_SIZE], 2)
        .unwrap();

    let storage = StorageCowController::new(StorageQuotaPolicy {
        max_branch_blocks_per_branch: 12,
        max_branch_blocks_total: 20,
        max_snapshot_count: 2,
        max_log_bytes: 2 * BLOCK_SIZE as u64,
        max_temp_download_bytes: 2 * BLOCK_SIZE as u64,
        min_free_reserve_blocks: 6,
    });
    storage.apply_branch_quotas(&mut fs);

    storage
        .create_bounded_snapshot(&mut fs, "snap-1", 3)
        .unwrap();
    let u_est =
        SharedBlockEstimator::estimate_file_unlink_reclaim(&fs, "/data/shared.bin").unwrap();
    assert!(
        u_est.logical_blocks == 6
            && u_est.unique_reclaimable_blocks < 6
            && u_est.shared_retained_blocks > 0
    );

    storage
        .create_bounded_snapshot(&mut fs, "snap-2", 4)
        .unwrap();
    assert!(matches!(
        storage.create_bounded_snapshot(&mut fs, "snap-3", 5),
        Err(ResourcePressureError::StorageQuotaExceeded { .. })
    ));
    storage
        .write_bounded_log(&mut fs, "sys.log", &[b'L'; 4096], 6)
        .unwrap();
    assert!(matches!(
        storage.write_bounded_log(&mut fs, "big.log", &[b'L'; 3 * BLOCK_SIZE], 7),
        Err(ResourcePressureError::StorageQuotaExceeded { .. })
    ));
    storage
        .write_bounded_temp_download(&mut fs, "pkg.tmp", &[b'T'; 2 * BLOCK_SIZE], 8)
        .unwrap();
    assert!(matches!(
        storage.write_bounded_temp_download(&mut fs, "over.tmp", &[b'T'; BLOCK_SIZE], 9),
        Err(ResourcePressureError::StorageQuotaExceeded { .. })
    ));

    let stale = fs.branch_create("/data", 10).unwrap();
    let bp = TreePath::new(TreeRef::Branch(stale.id), "/data/branch_only.bin");
    fs.create_file(bp, 10).unwrap();
    fs.write_at(bp, 0, &[0xCCu8; 4 * BLOCK_SIZE], 10).unwrap();
    assert!(
        SharedBlockEstimator::estimate_branch(&fs, stale.id)
            .unwrap()
            .unique_reclaimable_blocks
            >= 4
    );

    let free_now = fs.stats().free_blocks;
    if free_now > 8 {
        fs.create_file("/data/filler.bin", 11).unwrap();
        let _ = fs.write_at(
            "/data/filler.bin",
            0,
            &vec![0xEFu8; (free_now - 6) as usize * BLOCK_SIZE],
            11,
        );
    }

    let new_big = vec![b'2'; 10 * BLOCK_SIZE];
    let failed = storage
        .attempt_atomic_staged_update(&mut fs, "/etc", "/etc/app.cfg", &new_big, 12)
        .expect_err("OOS/quota");
    assert!(failed.live_content_preserved && !failed.cleanup_options.is_empty());
    assert!(matches!(
        failed.error_code,
        "storage_out_of_space" | "storage_quota_exceeded"
    ));
    assert!(failed.cleanup_options.iter().any(|c| matches!(
        c.kind,
        CleanupOptionKind::DropUnmergedBranch | CleanupOptionKind::TrimTempDownloads
    )));

    let (mut fs, v_old) = storage
        .simulate_reboot_and_verify(fs, "/etc/app.cfg", old_cfg, &new_big)
        .unwrap();
    assert!(v_old.fsck_clean && v_old.observed_state == AtomicContentState::OldPreserved);

    fs.branch_drop(stale.id).unwrap();
    let _ = fs.unlink("/data/filler.bin", 20);
    let _ = fs.unlink("/tmp/downloads/pkg.tmp", 20);
    fs.snapshot_delete("snap-2").unwrap();

    let new_cfg = b"version=2\nmode=verified_atomic\n";
    let committed = storage
        .attempt_atomic_staged_update(&mut fs, "/etc", "/etc/app.cfg", new_cfg, 25)
        .unwrap();
    assert_eq!(committed.bytes_committed, new_cfg.len());
    let (_fs, v_new) = storage
        .simulate_reboot_and_verify(fs, "/etc/app.cfg", old_cfg, new_cfg)
        .unwrap();
    assert!(v_new.fsck_clean && v_new.observed_state == AtomicContentState::NewCommitted);
}

#[test]
fn real_rusticfs_branch_merge_out_of_space_preserves_atomicity_across_reboot() {
    let total_blocks = 56u64;
    let mut fs =
        RusticFs::format(MemoryBlockDevice::new(total_blocks as usize), total_blocks).unwrap();
    fs.mkdir("/work", 1).unwrap();
    fs.create_file("/work/state.txt", 1).unwrap();
    let (old_s, new_s) = (b"committed-v1", b"branch-v2-pending-merge");
    fs.write_at("/work/state.txt", 0, old_s, 1).unwrap();

    let storage = StorageCowController::new(StorageQuotaPolicy::for_volume(total_blocks));
    storage.apply_branch_quotas(&mut fs);
    let br = fs.branch_create("/work", 2).unwrap();
    let bp = TreePath::new(TreeRef::Branch(br.id), "/work/state.txt");
    fs.truncate(bp, 0, 2).unwrap();
    fs.write_at(bp, 0, new_s, 2).unwrap();
    let sealed_gen = fs.branch_seal(br.id).unwrap();

    fs.mkdir("/tmp", 3).unwrap();
    fs.mkdir("/tmp/downloads", 3).unwrap();
    for idx in 0..64u32 {
        let name = format!("/tmp/downloads/fill-{idx}.bin");
        if fs.create_file(name.as_str(), 4).is_err()
            || fs
                .write_at(name.as_str(), 0, &[0xABu8; BLOCK_SIZE], 4)
                .is_err()
        {
            break;
        }
    }

    let fail = storage
        .attempt_atomic_branch_merge(&mut fs, br.id, sealed_gen, 5)
        .expect_err("must hit NoSpace");
    assert!(
        fail.error_code == "storage_out_of_space"
            && fail.live_content_preserved
            && !fail.cleanup_options.is_empty()
    );

    let (mut fs, r_old) = storage
        .simulate_reboot_and_verify(fs, "/work/state.txt", old_s, new_s)
        .unwrap();
    assert!(r_old.fsck_clean && r_old.observed_state == AtomicContentState::OldPreserved);

    for entry in fs.readdir("/tmp/downloads").unwrap() {
        let _ = fs.unlink(format!("/tmp/downloads/{}", entry.name).as_str(), 6);
    }
    storage
        .attempt_atomic_branch_merge(&mut fs, br.id, sealed_gen, 7)
        .unwrap();
    let (_fs, r_new) = storage
        .simulate_reboot_and_verify(fs, "/work/state.txt", old_s, new_s)
        .unwrap();
    assert!(r_new.fsck_clean && r_new.observed_state == AtomicContentState::NewCommitted);
}

#[test]
fn overnight_job_preflight_blocks_unenforceable_100w_power_cap_and_accepts_revised_plan() {
    let now_wall: i64 = 1_798_578_000;
    let deadline_0700 = now_wall + 9 * 3_600;
    let mut ledger = CurrencyLedger::new(caps_with_acme("acme-ai", "planner-v1"), 1_000, now_wall);

    let c = |r, cap, cur, mk: Option<&str>, hard, pwl| PreflightConstraint {
        resource: r,
        cap,
        currency: cur,
        provider_model_key: mk.map(String::from),
        hard_required: hard,
        per_workload: pwl,
    };
    let plan = PreflightPlanRequest {
        plan_id: String::from("overnight-batch-0700"),
        target: AttributionTarget::Mission(String::from("overnight-batch")),
        deadline_epoch_secs: Some(deadline_0700),
        tz_offset_minutes: 60,
        constraints: vec![
            c(
                ResourceKind::ProviderFeeMinor,
                200,
                Some(CurrencyCode::eur()),
                Some("acme-ai/planner-v1"),
                true,
                true,
            ),
            c(ResourceKind::RuntimeSecs, 9 * 3_600, None, None, true, true),
            c(ResourceKind::PowerWatts, 100, None, None, true, false),
        ],
    };

    let rep = ledger.preflight_plan(&plan);
    assert_eq!(rep.schema, CURRENCY_LEDGER_SCHEMA_VERSION);
    assert!(rep.execution_blocked && rep.requires_revised_plan && !rep.execution_allowed);
    assert_eq!(
        rep.unenforceable_hard_limits,
        vec![ResourceKind::PowerWatts]
    );
    assert!(!rep.revised_plan_options.is_empty());

    ledger.capabilities_mut().has_machine_power_telemetry = true;
    assert_eq!(
        ledger.capabilities().power_scope(false),
        PowerMeasurementScope::MachineWideTelemetryOnly
    );
    assert_eq!(
        ledger.capabilities().power_scope(true),
        PowerMeasurementScope::PerWorkloadEstimateOnly
    );
    assert_eq!(
        ledger.preflight_plan(&plan).assessments[2].enforcement,
        LimitEnforcement::Estimated
    );

    let win = AccountingWindow::new(
        WindowResetRule::OneShotDeadline {
            deadline_epoch_secs: deadline_0700,
        },
        60,
        now_wall,
    )
    .unwrap();
    let mut pw = mk_spec(
        "mission:overnight",
        AttributionTarget::Mission(String::from("overnight")),
        ResourceKind::PowerWatts,
        100,
        win,
        OverThresholdPolicy::GracefulStop,
    );
    pw.per_workload = false;
    assert!(matches!(
        ledger.register_budget(pw),
        Err(CurrencyLedgerError::HardLimitUnenforceable {
            resource: ResourceKind::PowerWatts,
            enforcement: LimitEnforcement::Estimated,
            ..
        })
    ));

    let mut revised = plan.clone();
    revised.constraints[2].hard_required = false;
    assert!(ledger.preflight_plan(&revised).execution_allowed);

    ledger.capabilities_mut().has_hardware_power_cap = true;
    let hw_ok = ledger.preflight_plan(&plan);
    assert!(
        hw_ok.execution_allowed
            && hw_ok.assessments[2].enforcement == LimitEnforcement::Enforceable
    );
    assert_eq!(format_minor_currency(&CurrencyCode::eur(), 200), "EUR 2.00");
}

#[test]
fn atomic_cap_race_descendants_peers_alerts_and_idempotent_single_release() {
    let now_wall = 1_798_578_000;
    let mut ledger = CurrencyLedger::new(caps_with_acme("acme-ai", "planner-v1"), 100, now_wall);
    let win = AccountingWindow::new(WindowResetRule::Daily, 60, now_wall).unwrap();

    let mut parent = mk_spec(
        "mission:parent",
        AttributionTarget::Mission(String::from("parent")),
        ResourceKind::ProviderFeeMinor,
        200,
        win,
        OverThresholdPolicy::CheckpointAndPause,
    );
    parent.provider_model_key = Some(String::from("acme-ai/planner-v1"));
    ledger.register_budget(parent).unwrap();

    let mut child = mk_spec(
        "mission:parent/child-a",
        AttributionTarget::Mission(String::from("child-a")),
        ResourceKind::ProviderFeeMinor,
        180,
        win,
        OverThresholdPolicy::GracefulStop,
    );
    child.parent_scope = Some(String::from("mission:parent"));
    child.provider_model_key = Some(String::from("acme-ai/planner-v1"));
    ledger.register_budget(child).unwrap();

    let race = ledger.race_concurrent_requests(&[
        mk_req(
            "mission:parent/child-a",
            "worker-a",
            ResourceKind::ProviderFeeMinor,
            150,
            Some("req-1"),
            false,
        ),
        mk_req(
            "mission:parent",
            "peer-b",
            ResourceKind::ProviderFeeMinor,
            80,
            Some("req-2"),
            false,
        ),
    ]);
    assert!(race.cap_never_exceeded && race.accepted.len() == 1 && race.rejected.len() == 1);
    assert!(matches!(
        race.rejected[0].1,
        CurrencyLedgerError::CapExceeded {
            cap: 200,
            available: 50,
            ..
        }
    ));
    let res_id = race.accepted[0].reservation_id;
    assert_eq!(race.accepted[0].alert_level, AlertLevel::Warn75);

    let retry = ledger
        .reserve_atomic(&mk_req(
            "mission:parent/child-a",
            "worker-a",
            ResourceKind::ProviderFeeMinor,
            150,
            Some("req-1"),
            false,
        ))
        .unwrap();
    assert!(retry.deduplicated_retry && retry.reservation_id == res_id);

    let second = ledger
        .reserve_atomic(&mk_req(
            "mission:parent/child-a",
            "worker-a",
            ResourceKind::ProviderFeeMinor,
            30,
            Some("req-3"),
            false,
        ))
        .unwrap();
    assert_eq!(second.alert_level, AlertLevel::Limit100);
    assert!(
        second
            .alerts_emitted
            .iter()
            .any(|a| a.scope == "mission:parent" && a.level == AlertLevel::Warn90)
    );
    assert!(
        second
            .alerts_emitted
            .iter()
            .any(|a| a.scope == "mission:parent/child-a" && a.level == AlertLevel::Limit100)
    );

    let (c1, c2) = (
        ledger.cancel_reservation(res_id).unwrap(),
        ledger.cancel_reservation(res_id).unwrap(),
    );
    assert_eq!(
        (c1.released_amount, c1.already_released, c1.release_count),
        (150, false, 1)
    );
    assert_eq!(
        (c2.released_amount, c2.already_released, c2.release_count),
        (0, true, 1)
    );
    let pst = ledger
        .pool_status("mission:parent", ResourceKind::ProviderFeeMinor)
        .unwrap();
    assert_eq!((pst.reserved_active, pst.available), (30, 170));
}

#[test]
fn reconcile_shared_models_delayed_reports_restarts_disconnects_clocks_disk_and_error_bounds() {
    assert_eq!(ResourceKind::ALL.len(), 11);
    let shared = attribute_shared_model_cost(
        "local-qwen-7b",
        ResourceKind::VramBytes,
        1_000,
        &[
            (String::from("m:a"), 1),
            (String::from("m:b"), 1),
            (String::from("m:c"), 1),
        ],
    )
    .unwrap();
    assert_eq!(
        (
            shared.attributed_sum,
            shared
                .shares
                .iter()
                .map(|s| s.attributed_amount)
                .sum::<u64>()
        ),
        (1_000, 1_000)
    );

    let (now_wall, deadline_0700) = (1_798_578_000i64, 1_798_578_000i64 + 3_600);
    let mut ledger = CurrencyLedger::new(caps_with_acme("acme", "known"), 500, now_wall);
    let daily = AccountingWindow::new(WindowResetRule::Daily, 0, now_wall).unwrap();

    // Essential starvation & unknown provider pricing fail closed.
    let ess = mk_spec(
        "essential:human-input",
        AttributionTarget::EssentialSystem(String::from("human-input")),
        ResourceKind::CpuMillis,
        0,
        daily,
        OverThresholdPolicy::GracefulStop,
    );
    assert!(matches!(
        ledger.register_budget(ess),
        Err(CurrencyLedgerError::EssentialServiceStarvationBlocked { .. })
    ));

    let mut unk = mk_spec(
        "app:mystery",
        AttributionTarget::App(String::from("mystery")),
        ResourceKind::ProviderFeeMinor,
        500,
        daily,
        OverThresholdPolicy::GracefulStop,
    );
    unk.provider_model_key = Some(String::from("unknown/model"));
    assert!(matches!(
        ledger.register_budget(unk),
        Err(CurrencyLedgerError::HardLimitUnenforceable {
            enforcement: LimitEnforcement::Unavailable,
            ..
        })
    ));

    let one_shot = AccountingWindow::new(
        WindowResetRule::OneShotDeadline {
            deadline_epoch_secs: deadline_0700,
        },
        60,
        now_wall,
    )
    .unwrap();
    let mut night = mk_spec(
        "mission:nightly",
        AttributionTarget::Mission(String::from("nightly")),
        ResourceKind::ProviderFeeMinor,
        200,
        one_shot,
        OverThresholdPolicy::GracefulStop,
    );
    night.provider_model_key = Some(String::from("acme/known"));
    ledger.register_budget(night).unwrap();

    // Uncertain charge + delayed report, worker disconnect, and restart orphan cleanup.
    let r_u = ledger
        .reserve_atomic(&mk_req(
            "mission:nightly",
            "w1",
            ResourceKind::ProviderFeeMinor,
            100,
            Some("u1"),
            true,
        ))
        .unwrap();
    let del = ledger
        .reconcile_delayed_usage_report(r_u.reservation_id, 62, 545)
        .unwrap();
    assert_eq!(
        (
            del.provider_report_lag_secs,
            del.settlement.actual_used,
            del.settlement.unused_released
        ),
        (45, 62, 38)
    );

    let r_w2 = ledger
        .reserve_atomic(&mk_req(
            "mission:nightly",
            "w2",
            ResourceKind::ProviderFeeMinor,
            50,
            None,
            false,
        ))
        .unwrap();
    let r_w3 = ledger
        .reserve_atomic(&mk_req(
            "mission:nightly",
            "w3",
            ResourceKind::ProviderFeeMinor,
            40,
            None,
            false,
        ))
        .unwrap();
    let disc = ledger
        .reconcile_worker_disconnect("w2", &BTreeMap::from([(r_w2.reservation_id, 18)]))
        .unwrap();
    assert_eq!(
        (disc.partial_settled_total, disc.unused_released_total),
        (18, 32)
    );
    let rst = ledger.reconcile_after_restart(&BTreeMap::new()).unwrap();
    assert_eq!(
        (
            rst.orphaned_cancelled_once,
            rst.total_released_orphan_amount,
            rst.double_release_count
        ),
        (1, 40, 0)
    );
    assert!(
        ledger
            .cancel_reservation(r_w3.reservation_id)
            .unwrap()
            .already_released
    );

    // Disk pressure pauses non-essential storage while protecting essential services.
    let dl = mk_spec(
        "app:downloader",
        AttributionTarget::App(String::from("downloader")),
        ResourceKind::StorageBytes,
        100 * MIB,
        daily,
        OverThresholdPolicy::CheckpointAndPause,
    );
    ledger.register_budget(dl).unwrap();
    let dp = ledger.reconcile_disk_pressure(2 * MIB, 16 * MIB);
    assert!(
        dp.pressure_active
            && dp.essential_services_protected
            && dp.paused_scopes == vec!["app:downloader"]
    );
    assert!(matches!(
        ledger.reserve_atomic(&mk_req(
            "app:downloader",
            "dl",
            ResourceKind::StorageBytes,
            MIB,
            None,
            false
        )),
        Err(CurrencyLedgerError::DiskPressureBlocked { .. })
    ));

    // Backward wall-clock jump ignored for resets; suspend across 07:00 stops job gracefully.
    let back = ledger.advance_clocks_and_reconcile(510, now_wall - 7_200, 0);
    assert!(
        back.wall_clock_jump_detected
            && back.backward_clock_jump_ignored_for_reset
            && back.windows_reset.is_empty()
    );
    let susp = ledger.advance_clocks_and_reconcile(520, deadline_0700 + 300, 4_000);
    assert!(
        susp.suspend_crossed_deadlines
            .iter()
            .any(|(s, p)| s == "mission:nightly" && *p == OverThresholdPolicy::GracefulStop)
    );
    assert!(matches!(
        ledger.reserve_atomic(&mk_req(
            "mission:nightly",
            "late",
            ResourceKind::ProviderFeeMinor,
            5,
            None,
            false
        )),
        Err(CurrencyLedgerError::DeadlineMissed { .. })
    ));

    // Observed-vs-attributed error bounds refuse fake physical power/SSD precision without telemetry.
    let ep = ledger.evaluate_measurement_error_bounds(ResourceKind::PowerWatts, true, 85, 60);
    let es =
        ledger.evaluate_measurement_error_bounds(ResourceKind::SsdWriteBytes, false, 1000, 950);
    assert!(
        !ep.telemetry_backed
            && ep.no_physical_power_or_ssd_precision_without_telemetry
            && ep.max_error_bound_pct >= 35
    );
    assert!(
        !es.telemetry_backed
            && es.no_physical_power_or_ssd_precision_without_telemetry
            && es.max_error_bound_pct >= 35
    );
}
