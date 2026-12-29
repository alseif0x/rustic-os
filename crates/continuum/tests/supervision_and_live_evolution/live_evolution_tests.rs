// SPDX-License-Identifier: Apache-2.0
//! Integration tests for `#340` Live Evolution planned handover:
//! stateless & stateful versioned handover, `GrantRevalidator`, incompatible major schema
//! `MaintenanceWindowFallback`, `RetryClass` & `operation_id` external-effect reconciliation,
//! byte-intact draft protection, candidate crashes & power-loss single-authority reconciliation,
//! repeated handovers under memory pressure, and published `LiveEvolutionSupportTable`.

use std::collections::BTreeSet;

use rustic_continuum::live_evolution::{
    ActiveDraftRecord, BoundedStateExport, CandidateReleaseSpec, ConcurrentOperation,
    DEFAULT_MAX_STATE_EXPORT_BYTES, EvolutionComponentClass, EvolutionServiceState,
    HANDOVER_TRUSTED_PROMPT_ARMING_DELAY_MS, HandoverFault, HandoverPhase,
    LIVE_EVOLUTION_SCHEMA_VERSION, LiveEvolutionError, LiveEvolutionSupportTable, LiveHandoverMode,
    ObservedInstance, PolicyGrantRevalidator, RetryClass, SchemaCompatibilityRange,
    ServiceGrantRecord, StateSchemaVersion, reconcile_handover_after_power_loss,
};
use rustic_crypto::sha256;

#[test]
fn live_evolution_stateless_and_stateful_handover_revalidates_grants_and_fences_handles() {
    let mut stateless = EvolutionServiceState::new(
        "fixture-stateless",
        EvolutionComponentClass::StatelessUserSpaceService,
        false,
        "1.0.0",
        StateSchemaVersion::new(1, 0),
        Vec::new(),
        64 * 1024,
    )
    .unwrap();
    stateless.add_owned_resource(1001);
    stateless.register_open_app("notes-window-1");
    let candidate_stateless = CandidateReleaseSpec {
        target_version: "1.1.0".into(),
        schema_version: StateSchemaVersion::new(1, 0),
        supported_import_range: SchemaCompatibilityRange::new(1, 0, 1),
        max_export_bytes: DEFAULT_MAX_STATE_EXPORT_BYTES,
        required_memory_bytes: 64 * 1024,
        quiesce_ticks: 5,
        drain_ticks: 10,
        cutover_ticks: 3,
        health_check_ticks: 4,
    };
    let revalidator = PolicyGrantRevalidator::default();
    let r_sl = stateless
        .execute_planned_handover(
            &candidate_stateless,
            &revalidator,
            &[],
            1_000,
            HandoverFault::None,
        )
        .unwrap();
    assert_eq!(r_sl.schema_version, LIVE_EVOLUTION_SCHEMA_VERSION);
    assert_eq!(r_sl.final_phase, HandoverPhase::Committed);
    assert_eq!(
        r_sl.phase_history,
        vec![
            HandoverPhase::Preflight,
            HandoverPhase::Quiescing,
            HandoverPhase::DrainingPending,
            HandoverPhase::BoundedStateExport,
            HandoverPhase::CandidateValidation,
            HandoverPhase::Rebinding,
            HandoverPhase::HealthCheck,
            HandoverPhase::Committed,
        ]
    );
    assert_eq!(r_sl.old_handle_gen, 1);
    assert_eq!(r_sl.new_handle_gen, 2);
    assert!(r_sl.apps_kept_open);
    assert!(r_sl.resource_ownership_preserved);
    assert_eq!(
        stateless.send_fenced_operation(1, None),
        Err(LiveEvolutionError::StaleHandleGeneration {
            service: "fixture-stateless".into(),
            expected: 2,
            received: 1,
        })
    );
    stateless
        .send_fenced_operation(2, Some("post-cutover-1"))
        .unwrap();

    let mut stateful = EvolutionServiceState::new(
        "vfs-index-svc",
        EvolutionComponentClass::StatefulUserSpaceService,
        true,
        "2.0.0",
        StateSchemaVersion::new(1, 0),
        b"state:v1:entries=42".to_vec(),
        128 * 1024,
    )
    .unwrap();
    stateful.add_owned_resource(501);
    stateful.add_owned_resource(502);
    stateful.register_open_app("editor-tab-1");
    for (id, subj, action, exp, revoked) in [
        (1, "app:editor", "fs.read", 5_000, false),
        (2, "app:revoked", "fs.write", 5_000, true),
        (3, "app:expired", "fs.read", 900, false),
        (4, "app:policy-revoked", "fs.read", 5_000, false),
        (5, "app:coarse", "*", 5_000, false),
    ] {
        stateful.register_grant(ServiceGrantRecord {
            grant_id: id,
            subject: subj.into(),
            scope: "/home/project".into(),
            action: action.into(),
            expires_tick: exp,
            revoked,
        });
    }
    let mut policy_rev = PolicyGrantRevalidator::default();
    policy_rev.revoked_grant_ids.insert(4);
    let mut allowed = BTreeSet::new();
    allowed.insert("/home/project".into());
    policy_rev.allowed_scopes = Some(allowed);

    let candidate_sf = CandidateReleaseSpec {
        target_version: "2.1.0".into(),
        schema_version: StateSchemaVersion::new(1, 2),
        supported_import_range: SchemaCompatibilityRange::new(1, 0, 2),
        max_export_bytes: 4096,
        required_memory_bytes: 128 * 1024,
        quiesce_ticks: 8,
        drain_ticks: 12,
        cutover_ticks: 5,
        health_check_ticks: 6,
    };
    let r_sf = stateful
        .execute_planned_handover(&candidate_sf, &policy_rev, &[], 1_000, HandoverFault::None)
        .unwrap();
    assert_eq!(r_sf.final_phase, HandoverPhase::Committed);
    assert_eq!(r_sf.revoked_grants_dropped, 4);
    assert_eq!(r_sf.revalidated_grants_count, 1);
    assert_eq!(r_sf.stale_grants_copied, 0);
    assert_eq!(stateful.active_grant_ids(), vec![1]);
    assert_eq!(stateful.state_payload(), b"state:v1:entries=42");
    assert_eq!(r_sf.leaked_permissions, 0);
    assert_eq!(r_sf.leaked_resources, 0);

    assert!(matches!(
        BoundedStateExport::build(
            StateSchemaVersion::new(1, 0),
            "svc",
            1,
            true,
            8,
            vec![1u8; 16],
            vec![],
            vec![],
        ),
        Err(LiveEvolutionError::ExportExceedsBudget {
            bytes: 16,
            max_bytes: 8
        })
    ));
    assert_eq!(
        BoundedStateExport::build(
            StateSchemaVersion::new(1, 0),
            "svc",
            1,
            true,
            256,
            b"bearer_token=supersecret".to_vec(),
            vec![],
            vec![],
        ),
        Err(LiveEvolutionError::ForbiddenAuthorityInStateExport)
    );
    let mut export = BoundedStateExport::build(
        StateSchemaVersion::new(1, 0),
        "svc",
        1,
        true,
        256,
        b"clean-state".to_vec(),
        vec![],
        vec![],
    )
    .unwrap();
    export.payload[0] ^= 0xff;
    assert_eq!(
        export.validate(256),
        Err(LiveEvolutionError::StateDigestMismatch)
    );
}

#[test]
fn live_evolution_incompatible_major_schema_uses_maintenance_window_fallback_keeping_apps_open() {
    let mut svc = EvolutionServiceState::new(
        "mail-store-svc",
        EvolutionComponentClass::StatefulUserSpaceService,
        true,
        "1.4.0",
        StateSchemaVersion::new(1, 4),
        b"mailbox-index-v1".to_vec(),
        96 * 1024,
    )
    .unwrap();
    svc.register_open_app("mail-gui");
    svc.register_open_app("editor-gui");
    svc.register_draft(ActiveDraftRecord::new(
        "draft-mail-1",
        "mail-gui",
        b"Important unsent reply".to_vec(),
    ));

    let breaking_candidate = CandidateReleaseSpec {
        target_version: "2.0.0".into(),
        schema_version: StateSchemaVersion::new(2, 0),
        supported_import_range: SchemaCompatibilityRange::new(2, 0, 0),
        max_export_bytes: 4096,
        required_memory_bytes: 96 * 1024,
        quiesce_ticks: 5,
        drain_ticks: 5,
        cutover_ticks: 2,
        health_check_ticks: 2,
    };

    let rep = svc
        .execute_planned_handover(
            &breaking_candidate,
            &PolicyGrantRevalidator::default(),
            &[],
            2_000,
            HandoverFault::None,
        )
        .unwrap();
    assert_eq!(rep.final_phase, HandoverPhase::MaintenanceWindowFallback);
    assert_eq!(
        rep.phase_history,
        vec![
            HandoverPhase::Preflight,
            HandoverPhase::MaintenanceWindowFallback,
        ]
    );
    assert!(rep.apps_kept_open);
    assert_eq!(rep.authoritative_instance_id, 1);
    assert_eq!(rep.active_authoritative_instances, 1);
    assert_eq!(rep.drafts_verified_intact, 1);
    assert_eq!(rep.drafts_corrupted, 0);
    assert_eq!(rep.dropped_requests, 0);
    assert_eq!(rep.leaked_resources, 0);
    assert_eq!(svc.version(), "1.4.0");
}

#[test]
fn live_evolution_reconciles_concurrent_ops_protects_drafts_and_adr0007_prompt() {
    let mut svc = EvolutionServiceState::new(
        "compositor-svc",
        EvolutionComponentClass::CompositorSession,
        true,
        "3.0.0",
        StateSchemaVersion::new(1, 0),
        b"surfaces=3".to_vec(),
        256 * 1024,
    )
    .unwrap();
    svc.add_owned_surface(10);
    svc.add_owned_surface(20);
    svc.add_owned_surface(30);
    svc.register_open_app("writer-1");
    svc.register_draft(ActiveDraftRecord::new(
        "doc-draft-9",
        "writer-1",
        b"Byte-for-byte protected user manuscript".to_vec(),
    ));
    svc.record_precommitted_operation("charge-invoice-99");
    svc.arm_trusted_prompt(10_000);

    let concurrent_ops = vec![
        ConcurrentOperation {
            operation_id: "read-status-1".into(),
            client_id: "writer-1".into(),
            retry_class: RetryClass::IdempotentRetryable,
            payload_sha256: sha256(b"status"),
            already_committed_externally: false,
        },
        ConcurrentOperation {
            operation_id: "charge-invoice-99".into(),
            client_id: "billing-1".into(),
            retry_class: RetryClass::NonRetryableReconcile,
            payload_sha256: sha256(b"invoice-99"),
            already_committed_externally: true,
        },
        ConcurrentOperation {
            operation_id: "submit-order-100".into(),
            client_id: "billing-1".into(),
            retry_class: RetryClass::NonRetryableReconcile,
            payload_sha256: sha256(b"order-100"),
            already_committed_externally: false,
        },
        ConcurrentOperation {
            operation_id: "draft-autosave-9".into(),
            client_id: "writer-1".into(),
            retry_class: RetryClass::ConcurrentDraftProtected,
            payload_sha256: sha256(b"Byte-for-byte protected user manuscript"),
            already_committed_externally: false,
        },
    ];

    let candidate = CandidateReleaseSpec {
        target_version: "3.1.0".into(),
        schema_version: StateSchemaVersion::new(1, 1),
        supported_import_range: SchemaCompatibilityRange::new(1, 0, 1),
        max_export_bytes: 8192,
        required_memory_bytes: 256 * 1024,
        quiesce_ticks: 4,
        drain_ticks: 6,
        cutover_ticks: 3,
        health_check_ticks: 3,
    };

    let rep = svc
        .execute_planned_handover(
            &candidate,
            &PolicyGrantRevalidator::default(),
            &concurrent_ops,
            3_000,
            HandoverFault::None,
        )
        .unwrap();
    assert_eq!(rep.final_phase, HandoverPhase::Committed);
    assert_eq!(rep.retried_idempotent_ops, 1);
    assert_eq!(rep.reconciled_non_retryable_ops, 2);
    assert_eq!(rep.deduped_already_committed_ops, 1);
    assert_eq!(rep.duplicate_external_ops, 0);
    assert_eq!(rep.drafts_verified_intact, 1);
    assert_eq!(rep.drafts_corrupted, 0);
    assert!(rep.surface_ownership_preserved);
    assert_eq!(rep.leaked_surfaces, 0);
    assert!(rep.trusted_prompt_bypass_blocked);
    assert_eq!(
        svc.active_drafts()[0].content,
        b"Byte-for-byte protected user manuscript"
    );

    assert_eq!(
        svc.send_fenced_operation(rep.new_handle_gen, Some("charge-invoice-99")),
        Err(LiveEvolutionError::DuplicateExternalOperation {
            service: "compositor-svc".into(),
            operation_id: "charge-invoice-99".into(),
        })
    );

    assert!(matches!(
        svc.verify_trusted_prompt_confirm(10_000 + HANDOVER_TRUSTED_PROMPT_ARMING_DELAY_MS, false),
        Err(LiveEvolutionError::TrustedPromptBypassBlocked { .. })
    ));
    assert!(matches!(
        svc.verify_trusted_prompt_confirm(
            10_000 + HANDOVER_TRUSTED_PROMPT_ARMING_DELAY_MS - 1,
            true
        ),
        Err(LiveEvolutionError::TrustedPromptBypassBlocked { .. })
    ));
    svc.verify_trusted_prompt_confirm(10_000 + HANDOVER_TRUSTED_PROMPT_ARMING_DELAY_MS, true)
        .expect("hardware confirmation after >= 800 ms accepted");
}

#[test]
fn live_evolution_handles_candidate_crashes_and_power_loss_with_single_authority() {
    let candidate = CandidateReleaseSpec {
        target_version: "1.2.0".into(),
        schema_version: StateSchemaVersion::new(1, 1),
        supported_import_range: SchemaCompatibilityRange::new(1, 0, 1),
        max_export_bytes: 4096,
        required_memory_bytes: 64 * 1024,
        quiesce_ticks: 5,
        drain_ticks: 5,
        cutover_ticks: 4,
        health_check_ticks: 4,
    };
    let rev = PolicyGrantRevalidator::default();

    let mut svc = EvolutionServiceState::new(
        "net-svc",
        EvolutionComponentClass::StatefulUserSpaceService,
        true,
        "1.1.0",
        StateSchemaVersion::new(1, 0),
        b"routes=5".to_vec(),
        64 * 1024,
    )
    .unwrap();
    svc.add_owned_resource(700);
    svc.register_draft(ActiveDraftRecord::new("d1", "app", b"draft".to_vec()));

    let r_before = svc
        .execute_planned_handover(
            &candidate,
            &rev,
            &[],
            1_000,
            HandoverFault::CandidateCrashBeforeCutover,
        )
        .unwrap();
    assert_eq!(r_before.final_phase, HandoverPhase::RolledBack);
    assert_eq!(r_before.authoritative_instance_id, 1);
    assert_eq!(r_before.active_authoritative_instances, 1);
    assert_eq!(r_before.leaked_resources, 0);
    assert_eq!(r_before.leaked_permissions, 0);
    assert_eq!(r_before.drafts_corrupted, 0);

    let r_after = svc
        .execute_planned_handover(
            &candidate,
            &rev,
            &[],
            1_200,
            HandoverFault::CandidateCrashAfterCutover,
        )
        .unwrap();
    assert_eq!(r_after.final_phase, HandoverPhase::RolledBack);
    assert_eq!(r_after.authoritative_instance_id, 1);
    assert_eq!(r_after.active_authoritative_instances, 1);
    assert_eq!(r_after.old_handle_gen, 1);
    assert_eq!(r_after.new_handle_gen, 3);
    assert_eq!(r_after.leaked_resources, 0);
    assert!(matches!(
        svc.send_fenced_operation(1, None),
        Err(LiveEvolutionError::StaleHandleGeneration { expected: 3, .. })
    ));
    assert!(matches!(
        svc.send_fenced_operation(2, None),
        Err(LiveEvolutionError::StaleHandleGeneration { expected: 3, .. })
    ));
    svc.send_fenced_operation(3, None).unwrap();

    let r_pl_pre = svc
        .execute_planned_handover(
            &candidate,
            &rev,
            &[],
            1_400,
            HandoverFault::PowerLossBeforeCommitMarker,
        )
        .unwrap();
    let journal_pre = r_pl_pre.journal_record.expect("pre-commit journal");
    let rec_pre = reconcile_handover_after_power_loss(
        &journal_pre,
        &[
            ObservedInstance {
                instance_id: journal_pre.incumbent_instance_id,
                handle_gen: journal_pre.incumbent_handle_gen,
                alive: true,
            },
            ObservedInstance {
                instance_id: journal_pre.candidate_instance_id,
                handle_gen: journal_pre.candidate_handle_gen,
                alive: true,
            },
        ],
    )
    .unwrap();
    assert_eq!(rec_pre.active_authoritative_instances, 1);
    assert_eq!(
        rec_pre.authoritative_instance_id,
        journal_pre.incumbent_instance_id
    );
    assert!(rec_pre.split_brain_prevented);
    assert_eq!(
        rec_pre.fenced_instance_ids,
        vec![journal_pre.candidate_instance_id]
    );
    assert_eq!(rec_pre.revived_grants, 0);

    let r_pl_post = svc
        .execute_planned_handover(
            &candidate,
            &rev,
            &[],
            1_600,
            HandoverFault::PowerLossAfterCommitMarker,
        )
        .unwrap();
    let journal_post = r_pl_post.journal_record.expect("post-commit journal");
    let rec_post = reconcile_handover_after_power_loss(
        &journal_post,
        &[
            ObservedInstance {
                instance_id: journal_post.incumbent_instance_id,
                handle_gen: journal_post.incumbent_handle_gen,
                alive: true,
            },
            ObservedInstance {
                instance_id: journal_post.candidate_instance_id,
                handle_gen: journal_post.candidate_handle_gen,
                alive: true,
            },
        ],
    )
    .unwrap();
    assert_eq!(rec_post.active_authoritative_instances, 1);
    assert_eq!(
        rec_post.authoritative_instance_id,
        journal_post.candidate_instance_id
    );
    assert!(rec_post.split_brain_prevented);
    assert_eq!(
        rec_post.fenced_instance_ids,
        vec![journal_post.incumbent_instance_id]
    );
    assert_eq!(rec_post.revived_grants, 0);

    let mut bad_journal = journal_post;
    bad_journal.commit_marker_written = false;
    assert_eq!(
        reconcile_handover_after_power_loss(&bad_journal, &[]),
        Err(LiveEvolutionError::JournalIntegrityFailed)
    );
}

#[test]
fn live_evolution_repeated_handovers_under_memory_pressure_and_support_table() {
    let mut svc = EvolutionServiceState::new(
        "compositor-live",
        EvolutionComponentClass::CompositorSession,
        true,
        "1.0.0",
        StateSchemaVersion::new(1, 0),
        b"compositor-scene-v1".to_vec(),
        100 * 1024,
    )
    .unwrap();
    svc.add_owned_resource(1);
    svc.add_owned_resource(2);
    svc.add_owned_surface(101);
    svc.add_owned_surface(102);
    svc.register_open_app("editor-1");
    svc.register_grant(ServiceGrantRecord {
        grant_id: 42,
        subject: "app:editor-1".into(),
        scope: "/ui/surface/101".into(),
        action: "ui.present".into(),
        expires_tick: 100_000,
        revoked: false,
    });

    let rev = PolicyGrantRevalidator::default();
    let too_tight = CandidateReleaseSpec {
        target_version: "1.0.1".into(),
        schema_version: StateSchemaVersion::new(1, 0),
        supported_import_range: SchemaCompatibilityRange::new(1, 0, 12),
        max_export_bytes: 4096,
        required_memory_bytes: 100 * 1024,
        quiesce_ticks: 3,
        drain_ticks: 4,
        cutover_ticks: 2,
        health_check_ticks: 2,
    };
    let r_tight = svc
        .execute_planned_handover(
            &too_tight,
            &rev,
            &[],
            1_000,
            HandoverFault::MemoryBudget {
                available_bytes: 150 * 1024,
            },
        )
        .unwrap();
    assert_eq!(
        r_tight.final_phase,
        HandoverPhase::MaintenanceWindowFallback
    );
    assert_eq!(r_tight.leaked_permissions, 0);
    assert_eq!(r_tight.leaked_surfaces, 0);
    assert_eq!(r_tight.leaked_resources, 0);

    let mut prev_gen = svc.handle_gen();
    for cycle in 1..=12u16 {
        let cand = CandidateReleaseSpec {
            target_version: format!("1.{cycle}.0"),
            schema_version: StateSchemaVersion::new(1, cycle),
            supported_import_range: SchemaCompatibilityRange::new(1, 0, cycle),
            max_export_bytes: 4096,
            required_memory_bytes: 100 * 1024,
            quiesce_ticks: 2,
            drain_ticks: 3,
            cutover_ticks: 2,
            health_check_ticks: 2,
        };
        let rep = svc
            .execute_planned_handover(
                &cand,
                &rev,
                &[],
                2_000 + u64::from(cycle) * 100,
                HandoverFault::MemoryBudget {
                    available_bytes: 200 * 1024,
                },
            )
            .unwrap();
        assert_eq!(rep.final_phase, HandoverPhase::Committed);
        assert!(rep.new_handle_gen > prev_gen);
        prev_gen = rep.new_handle_gen;
        assert_eq!(rep.leaked_permissions, 0);
        assert_eq!(rep.leaked_surfaces, 0);
        assert_eq!(rep.leaked_resources, 0);
        assert_eq!(rep.dropped_requests, 0);
        assert_eq!(rep.pause_duration_ticks, 9);
    }
    assert_eq!(svc.completed_handovers(), 12);
    assert_eq!(svc.resident_memory_bytes(), 100 * 1024);
    assert_eq!(svc.peak_memory_bytes(), 200 * 1024);
    assert_eq!(svc.total_pause_ticks(), 108);
    assert_eq!(svc.total_dropped_requests(), 0);

    let table = LiveEvolutionSupportTable::published();
    assert_eq!(table.schema_version, LIVE_EVOLUTION_SCHEMA_VERSION);
    assert_eq!(table.entries.len(), 7);
    assert_eq!(
        table
            .entry_for(EvolutionComponentClass::StatelessUserSpaceService)
            .unwrap()
            .mode,
        LiveHandoverMode::HotHandover
    );
    assert_eq!(
        table
            .entry_for(EvolutionComponentClass::StatefulUserSpaceService)
            .unwrap()
            .mode,
        LiveHandoverMode::VersionedStatefulHandover
    );
    assert_eq!(
        table
            .entry_for(EvolutionComponentClass::CompositorSession)
            .unwrap()
            .mode,
        LiveHandoverMode::CompositorSurfaceHandover
    );
    assert_eq!(
        table
            .entry_for(EvolutionComponentClass::FlrCapableDeviceDriver)
            .unwrap()
            .mode,
        LiveHandoverMode::FlrDeviceResetAndRebind
    );
    assert_eq!(
        table
            .entry_for(EvolutionComponentClass::CooperativeUserProcess)
            .unwrap()
            .mode,
        LiveHandoverMode::CooperativeProcessMigration
    );
    for reboot_cat in [
        EvolutionComponentClass::NonFlrHardwareDevice,
        EvolutionComponentClass::KernelAndFirmware,
    ] {
        let entry = table.entry_for(reboot_cat).unwrap();
        assert!(!entry.live_handover_supported);
        assert!(entry.requires_reboot);
        assert_eq!(entry.mode, LiveHandoverMode::PlannedRebootRequired);
    }

    let mut kernel_svc = EvolutionServiceState::new(
        "rustic-kernel",
        EvolutionComponentClass::KernelAndFirmware,
        false,
        "5.0.0",
        StateSchemaVersion::new(1, 0),
        Vec::new(),
        512 * 1024,
    )
    .unwrap();
    assert_eq!(
        kernel_svc.execute_planned_handover(&too_tight, &rev, &[], 5_000, HandoverFault::None),
        Err(LiveEvolutionError::RebootRequiredForComponent {
            component: EvolutionComponentClass::KernelAndFirmware,
        })
    );
}
