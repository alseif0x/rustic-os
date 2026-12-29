// SPDX-License-Identifier: Apache-2.0
//! `#274` Compatibility Doctor offline inventory, evidence matcher, app path matrix,
//! accessible report, redacted export, checklist, and live-boot observation diff tests.

use rustic_continuum::migration_doctor::{
    AppExecutionPath, COMPAT_DOCTOR_SCHEMA_VERSION, CapabilitySupport, ChecklistPriority,
    DoctorError, EvidenceEnvironmentKind, EvidenceStatus, HardwareComponentKind,
    LiveBootObservation, LiveBootObservedOutcome, NonCertifyingReason, ObservationTargetKind,
    PredictionAccuracyKind, StaleReason, collect_offline_inventory, compare_live_boot_observations,
    evaluate_compatibility, export_redacted_report,
};

use super::fixtures::{
    OS_BUILD_CURRENT, OS_BUILD_OLD, curated_manifest, full_nine_subsystem_raw_inventory,
};

#[test]
fn doctor_offline_inventory_covers_all_9_subsystems_and_strips_all_pii_and_markers() {
    let mut raw = full_nine_subsystem_raw_inventory(EvidenceEnvironmentKind::PhysicalHardware);
    let planted = vec![
        "SYNTHETIC_SECRET_DOCTOR_9911".into(),
        "CANARY_TOKEN_XYZ789".into(),
    ];
    raw.components[0]
        .label
        .push_str(" SYNTHETIC_SECRET_DOCTOR_9911");
    raw.apps[0].display_name.push_str(" CANARY_TOKEN_XYZ789");

    let inv = collect_offline_inventory(&raw, &planted).expect("offline inventory");
    assert_eq!(inv.schema_version, COMPAT_DOCTOR_SCHEMA_VERSION);
    assert_eq!(inv.covered_subsystems.len(), 9);
    assert!(inv.missing_subsystems.is_empty());
    assert!(inv.safety.pii_stripped);
    assert_eq!(inv.safety.network_calls, 0);
    assert_eq!(inv.safety.disk_writes, 0);
    assert_eq!(inv.safety.auto_uploads, 0);
    assert!(!inv.safety.ai_enabled);
    assert!(inv.safety.offline_capable);
    assert!(inv.safety.vm_cannot_certify_physical);
    assert_eq!(inv.redaction_audit.planted_markers_leaked, 0);
    assert!(inv.redaction_audit.stripped_serial_count >= 5);
    assert_eq!(inv.redaction_audit.stripped_account_count, 1);
    assert_eq!(inv.redaction_audit.stripped_hostname_count, 1);

    let canonical = inv.canonical_text();
    for forbidden in [
        "alice.smith",
        "ALICE-WORKSTATION-99",
        "PF4X987654321",
        "CPU-SN-00112233",
        "DIMM-SN-88997766",
        "S64GNE0R998877",
        "MAC-AA:BB:CC:DD:EE:FF",
        "taxes-2026.pdf",
        "/home/alice",
        "C:\\Users\\alice",
        "SYNTHETIC_SECRET_DOCTOR_9911",
        "CANARY_TOKEN_XYZ789",
    ] {
        assert!(!canonical.contains(forbidden), "leaked `{forbidden}`");
    }
}

#[test]
fn doctor_exact_matcher_separates_all_6_states_stale_near_model_and_vm_non_certification() {
    let raw = full_nine_subsystem_raw_inventory(EvidenceEnvironmentKind::PhysicalHardware);
    let inv = collect_offline_inventory(&raw, &[]).expect("inventory");
    let manifest = curated_manifest();
    let report = evaluate_compatibility(&inv, &manifest).expect("report");

    assert!(report.safety.vm_cannot_certify_physical);
    let by_kind = |k: HardwareComponentKind| {
        report
            .component_results
            .iter()
            .find(|r| r.kind == k)
            .unwrap()
    };
    assert_eq!(
        by_kind(HardwareComponentKind::Cpu).status,
        EvidenceStatus::Verified
    );
    assert_eq!(
        by_kind(HardwareComponentKind::Memory).status,
        EvidenceStatus::Verified
    );
    assert_eq!(
        by_kind(HardwareComponentKind::StorageController).status,
        EvidenceStatus::Verified
    );
    assert_eq!(
        by_kind(HardwareComponentKind::Graphics).status,
        EvidenceStatus::Partial
    );
    assert_eq!(
        by_kind(HardwareComponentKind::Network).status,
        EvidenceStatus::Experimental
    );
    assert_eq!(
        by_kind(HardwareComponentKind::Bluetooth).status,
        EvidenceStatus::KnownIncompatible
    );

    // Firmware changed 1.48 -> 1.52 => Stale
    let fw = by_kind(HardwareComponentKind::Firmware);
    assert_eq!(fw.status, EvidenceStatus::Stale);
    assert!(matches!(
        fw.stale_reasons.as_slice(),
        [StaleReason::FirmwareVersionChanged { recorded, observed }]
            if recorded == "1.48" && observed == "1.52"
    ));

    // Audio VM-only evidence MUST stay Unknown on physical hardware
    let audio = by_kind(HardwareComponentKind::Audio);
    assert_eq!(audio.status, EvidenceStatus::Unknown);
    assert!(audio.non_certifying_reasons.iter().any(|r| matches!(
        r,
        NonCertifyingReason::VmEvidenceCannotCertifyPhysical { record_id, .. }
            if record_id == "hw-audio-vm-only"
    )));

    // Input near-model ce79 vs ce78 MUST stay Unknown
    let input = by_kind(HardwareComponentKind::Input);
    assert_eq!(input.status, EvidenceStatus::Unknown);
    assert!(input.non_certifying_reasons.iter().any(|r| matches!(
        r,
        NonCertifyingReason::SimilarModelNotExact {
            evidence_device_id,
            observed_device_id,
            ..
        } if evidence_device_id == "ce79" && observed_device_id == "ce78"
    )));

    // OS build change marks previously Verified CPU evidence Stale
    let mut old_raw = raw.clone();
    old_raw.target_rusticos_build = OS_BUILD_OLD.into();
    let old_inv = collect_offline_inventory(&old_raw, &[]).unwrap();
    let old_report = evaluate_compatibility(&old_inv, &manifest).unwrap();
    let cpu_old = old_report
        .component_results
        .iter()
        .find(|r| r.kind == HardwareComponentKind::Cpu)
        .unwrap();
    assert_eq!(cpu_old.status, EvidenceStatus::Stale);
    assert!(
        cpu_old
            .stale_reasons
            .iter()
            .any(|r| matches!(r, StaleReason::OsBuildChanged { .. }))
    );

    // VM inventory CAN match VM audio evidence (environment symmetry)
    let vm_raw = full_nine_subsystem_raw_inventory(EvidenceEnvironmentKind::VirtualMachine);
    let vm_inv = collect_offline_inventory(&vm_raw, &[]).unwrap();
    let vm_report = evaluate_compatibility(&vm_inv, &manifest).unwrap();
    assert_eq!(
        vm_report
            .component_results
            .iter()
            .find(|r| r.kind == HardwareComponentKind::Audio)
            .unwrap()
            .status,
        EvidenceStatus::Verified
    );
}

#[test]
fn doctor_app_path_matrix_separates_5_paths_and_launch_from_capabilities() {
    let raw = full_nine_subsystem_raw_inventory(EvidenceEnvironmentKind::PhysicalHardware);
    let inv = collect_offline_inventory(&raw, &[]).unwrap();
    let report = evaluate_compatibility(&inv, &curated_manifest()).unwrap();

    let blender = report
        .app_matrix
        .iter()
        .find(|a| a.app_id == "blender")
        .unwrap();
    assert_eq!(
        blender.paths.iter().map(|p| p.path).collect::<Vec<_>>(),
        AppExecutionPath::ALL.to_vec()
    );

    let linux_guest = blender
        .paths
        .iter()
        .find(|p| p.path == AppExecutionPath::LinuxGuest)
        .unwrap();
    assert_eq!(linux_guest.launch_status, EvidenceStatus::Verified);
    assert_eq!(linux_guest.gpu_acceleration, CapabilitySupport::Unsupported);
    assert_eq!(linux_guest.plugins, CapabilitySupport::Verified);
    assert_eq!(linux_guest.peripherals, CapabilitySupport::Verified);
    assert_eq!(linux_guest.overall_status, EvidenceStatus::Partial);
    assert!(!linux_guest.capability_gaps.is_empty());

    let daw = report
        .app_matrix
        .iter()
        .find(|a| a.app_id == "daw-studio")
        .unwrap();
    let win = daw
        .paths
        .iter()
        .find(|p| p.path == AppExecutionPath::WindowsCompatible)
        .unwrap();
    assert_eq!(win.launch_status, EvidenceStatus::Stale);
    assert_eq!(win.low_latency_audio, CapabilitySupport::Stale);
    assert!(matches!(
        win.stale_reasons.as_slice(),
        [StaleReason::AppVersionChanged { recorded, observed }]
            if recorded == "11.5.0" && observed == "12.0.3"
    ));
}

#[test]
fn doctor_accessible_report_checklist_export_consent_and_live_boot_diff() {
    let raw = full_nine_subsystem_raw_inventory(EvidenceEnvironmentKind::PhysicalHardware);
    let inv = collect_offline_inventory(&raw, &[]).unwrap();
    let report = evaluate_compatibility(&inv, &curated_manifest()).unwrap();

    for pair in report.live_boot_checklist.windows(2) {
        assert!(pair[0].priority <= pair[1].priority);
    }
    assert_eq!(
        report.live_boot_checklist[0].priority,
        ChecklistPriority::Critical
    );
    assert!(
        report
            .accessible_summary_lines
            .iter()
            .any(|l| l.contains("[INCOMPATIBLE]"))
    );

    assert_eq!(
        export_redacted_report(&report, false, &[]),
        Err(DoctorError::ConsentRequired)
    );
    let exported = export_redacted_report(&report, true, &["SYNTHETIC_SECRET_X".into()]).unwrap();
    assert!(exported.pii_stripped);
    assert_eq!(exported.planted_markers_leaked, 0);
    assert_eq!(exported.auto_uploads, 0);
    assert_eq!(exported.network_calls, 0);
    assert_eq!(exported.disk_writes, 0);

    let key_of = |k: HardwareComponentKind| {
        report
            .component_results
            .iter()
            .find(|c| c.kind == k)
            .unwrap()
            .component_key
            .clone()
    };
    let obs = |k: HardwareComponentKind, outcome: LiveBootObservedOutcome| LiveBootObservation {
        target_id: key_of(k),
        kind: ObservationTargetKind::Hardware(k),
        observed_os_build: OS_BUILD_CURRENT.into(),
        observed_firmware_version: None,
        outcome,
        notes: "live-boot".into(),
    };
    let observations = vec![
        obs(HardwareComponentKind::Cpu, LiveBootObservedOutcome::Works),
        obs(
            HardwareComponentKind::StorageController,
            LiveBootObservedOutcome::Fails,
        ),
        obs(
            HardwareComponentKind::Bluetooth,
            LiveBootObservedOutcome::Works,
        ),
        obs(
            HardwareComponentKind::Firmware,
            LiveBootObservedOutcome::Works,
        ),
        obs(
            HardwareComponentKind::Audio,
            LiveBootObservedOutcome::WorksPartially,
        ),
    ];
    let cmp = compare_live_boot_observations(&report, &observations);
    assert_eq!(cmp.true_positives, 1);
    assert_eq!(cmp.false_positives, 1);
    assert_eq!(cmp.false_negatives, 1);
    assert_eq!(cmp.unknown_coverage.unknown_targets, 4);
    assert_eq!(cmp.unknown_coverage.resolved_unknowns, 2);
    assert_eq!(cmp.unknown_coverage.coverage_bps, 5_000);
    assert!((cmp.unknown_coverage.ratio() - 0.5).abs() < 1e-9);
    assert!(
        cmp.diffs
            .iter()
            .any(|d| d.classification == PredictionAccuracyKind::FalsePositive)
    );
    assert!(
        cmp.diffs
            .iter()
            .any(|d| d.classification == PredictionAccuracyKind::FalseNegative)
    );
}
