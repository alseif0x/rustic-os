// SPDX-License-Identifier: Apache-2.0
//! Integration acceptance tests for `#339` Sanitized Digital Twin (`crates/continuum/src/digital_twin*`).

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;

use rustic_continuum::digital_twin::{
    AllowlistedSettingEntry, ComponentKind, DIGITAL_TWIN_BUNDLE_SCHEMA,
    DIGITAL_TWIN_SNAPSHOT_SCHEMA, DeviceClassEntry, DigitalTwinEngine, DigitalTwinError,
    DigitalTwinStore, DisposableGuestProfile, DriverVersionEntry, EvidenceSource, FindingClass,
    FirmwareConstraintEntry, KnownGoodBaseline, PackageGraphEntry, PredictionValidity,
    ProposedChange, RawHostInput, RedactionReason, RerunInstruction, ResourceMeasurementEntry,
    ServiceHealthEntry, SnapshotSanitizer, UncertaintyNote, audit_leaked_markers, sha256_hex,
};

fn build_baseline_host_input(snapshot_id: &str) -> RawHostInput {
    let mut input = RawHostInput::new(snapshot_id, 1_767_000_123, "rusticos-5.0.0-m138-x86_64");
    input.device_classes = vec![
        DeviceClassEntry {
            pci_class_code: String::from("0x030000"),
            vendor_class: String::from("pci:1af4:virtio-gpu-2d"),
            device_role: String::from("primary_gpu"),
            driver_bound: String::from("virtio-gpu-drv"),
            evidence_source: EvidenceSource::HostInventoryProbe,
            uncertainty: UncertaintyNote::observed("PCI class/vendor from allowlisted ECAM table."),
        },
        DeviceClassEntry {
            pci_class_code: String::from("0x010802"),
            vendor_class: String::from("pci:nvme-gen4-generic"),
            device_role: String::from("root_storage"),
            driver_bound: String::from("nvme-drv"),
            evidence_source: EvidenceSource::HostInventoryProbe,
            uncertainty: UncertaintyNote::observed("Generic NVMe class without drive serial."),
        },
    ];
    input.firmware_constraints = vec![
        FirmwareConstraintEntry {
            constraint_key: String::from("uefi.above_4g_decoding"),
            value: String::from("enabled"),
            enforced_by: String::from("uefi-firmware"),
            evidence_source: EvidenceSource::FirmwareTableAllowlist,
            uncertainty: UncertaintyNote::host_unobserved(
                "Reported by firmware flag; physical BAR layout for unpopulated slots unobserved.",
            ),
        },
        FirmwareConstraintEntry {
            constraint_key: String::from("acpi.mcfg_ecam_segments"),
            value: String::from("1"),
            enforced_by: String::from("acpi-mcfg"),
            evidence_source: EvidenceSource::FirmwareTableAllowlist,
            uncertainty: UncertaintyNote::observed("Single PCIe ECAM segment enumerated."),
        },
    ];
    input.driver_versions = vec![
        DriverVersionEntry {
            driver_name: String::from("virtio-gpu-drv"),
            version: String::from("2.1.0"),
            domain: String::from("ring3-driver-vm"),
            evidence_source: EvidenceSource::HostInventoryProbe,
            uncertainty: UncertaintyNote::observed("Verified Ring-3 driver version."),
        },
        DriverVersionEntry {
            driver_name: String::from("gpu-discrete-drv"),
            version: String::from("5.2.0"),
            domain: String::from("ring3-driver-vm"),
            evidence_source: EvidenceSource::HostInventoryProbe,
            uncertainty: UncertaintyNote::observed("Installed secondary GPU driver baseline."),
        },
    ];
    input.package_graph = vec![
        PackageGraphEntry {
            package_name: String::from("gpu-discrete-drv"),
            version: String::from("5.2.0"),
            dependencies: vec![String::from("rustic-rt@2.2.0")],
            evidence_source: EvidenceSource::PackageLedger,
            uncertainty: UncertaintyNote::observed("Signed package ledger entry."),
        },
        PackageGraphEntry {
            package_name: String::from("net-srv"),
            version: String::from("3.4.1"),
            dependencies: vec![
                String::from("rustic-rt@2.2.0"),
                String::from("tls-ca@2026.12"),
            ],
            evidence_source: EvidenceSource::PackageLedger,
            uncertainty: UncertaintyNote::observed("Signed package ledger entry."),
        },
    ];
    input.candidate_settings = vec![
        AllowlistedSettingEntry {
            key: String::from("sys.display_scale_pct"),
            value: String::from("100"),
            evidence_source: EvidenceSource::HostInventoryProbe,
            uncertainty: UncertaintyNote::observed("Allowlisted display scale."),
        },
        AllowlistedSettingEntry {
            key: String::from("service.net_srv.dns_mode"),
            value: String::from("doh-strict"),
            evidence_source: EvidenceSource::HostInventoryProbe,
            uncertainty: UncertaintyNote::observed("Allowlisted DNS policy."),
        },
        AllowlistedSettingEntry {
            key: String::from("service.net_srv.max_conns"),
            value: String::from("64"),
            evidence_source: EvidenceSource::HostInventoryProbe,
            uncertainty: UncertaintyNote::observed("Allowlisted connection limit."),
        },
    ];
    input.resource_measurements = vec![
        ResourceMeasurementEntry {
            metric: String::from("ram_total_mib"),
            value: 16_384,
            unit: String::from("MiB"),
            evidence_source: EvidenceSource::ResourceTelemetry,
            uncertainty: UncertaintyNote::observed("Measured host physical memory."),
        },
        ResourceMeasurementEntry {
            metric: String::from("ram_free_mib"),
            value: 11_200,
            unit: String::from("MiB"),
            evidence_source: EvidenceSource::ResourceTelemetry,
            uncertainty: UncertaintyNote::observed("Point-in-time free memory."),
        },
    ];
    input.service_health = vec![ServiceHealthEntry {
        service_name: String::from("net-srv"),
        status: String::from("healthy"),
        restart_count: 0,
        last_error_code: None,
        evidence_source: EvidenceSource::ServiceHealthProbe,
        uncertainty: UncertaintyNote::observed("Live supervision counter."),
    }];
    input
}

/// Acceptance Scenario 1:
/// Model a second GPU + driver update; verify supported checks run in a disposable clean guest
/// while physical slot topology, PSU power delivery, UEFI/ACPI BAR firmware, and physical
/// display EDID/port-routing questions are explicitly flagged as `FindingClass::Unknown`
/// (`guest_cannot_validate == true`).
#[test]
fn second_gpu_and_driver_update_flags_physical_unknowns_honestly() {
    let sanitizer = SnapshotSanitizer::strict();
    let snapshot = sanitizer
        .sanitize(&build_baseline_host_input("snap-gpu-baseline"))
        .expect("baseline snapshot sanitizes cleanly");
    assert_eq!(snapshot.schema, DIGITAL_TWIN_SNAPSHOT_SCHEMA);
    assert_eq!(snapshot.canonical_digest_hex.len(), 64);

    let engine = DigitalTwinEngine::new();
    let profile = DisposableGuestProfile::clean_q35_default(&snapshot.build_id);
    let report = engine
        .evaluate_second_gpu_and_driver_update(
            &snapshot,
            "0x030000",
            "pci:10de:discrete-gpu-class",
            "gpu-discrete-drv",
            "5.4.0",
            320,
            2,
            &profile,
        )
        .expect("second GPU + driver evaluation succeeds");

    // Disposable guest ran supported checks and disposed itself cleanly.
    assert!(report.guest_run.guest_exit_ok);
    assert!(report.guest_run.disposed_after_run);
    assert!(report.guest_run.profile.network_isolated);
    assert!(report.guest_run.profile.synthetic_data_only);
    assert!(
        report
            .guest_run
            .executed_checks
            .iter()
            .any(|c| c.contains("driver_module_load(gpu-discrete-drv@5.4.0)"))
    );
    assert!(
        report
            .guest_run
            .executed_checks
            .iter()
            .any(|c| c.contains("virtual_pci_bind"))
    );

    // Verify all 4 epistemic classes are explicitly populated.
    assert!(report.finding_counts.observed >= 1);
    assert!(report.finding_counts.simulated >= 1);
    assert!(report.finding_counts.inferred >= 1);
    assert_eq!(report.finding_counts.unknown, 4);

    // Verify the 4 mandatory physical domains are explicitly `FindingClass::Unknown`
    // AND marked `guest_cannot_validate == true` + `host_only_unobserved == true`.
    for required_unknown_category in [
        "pci_slot_topology",
        "psu_power_delivery",
        "uefi_acpi_bar",
        "display_edid_routing",
    ] {
        let finding = report
            .findings
            .iter()
            .find(|f| f.category == required_unknown_category)
            .unwrap_or_else(|| panic!("missing physical unknown `{required_unknown_category}`"));
        assert_eq!(
            finding.class,
            FindingClass::Unknown,
            "{required_unknown_category} must be FindingClass::Unknown"
        );
        assert!(
            finding.guest_cannot_validate,
            "{required_unknown_category} must set guest_cannot_validate == true"
        );
        assert!(finding.uncertainty.host_only_unobserved);
        assert!(
            report
                .unknown_physical_blockers
                .iter()
                .any(|c| c == required_unknown_category)
        );
    }

    // Supported simulated driver binding finding must NOT claim guest_cannot_validate.
    let sim = report
        .findings
        .iter()
        .find(|f| f.category == "driver_binding")
        .expect("simulated driver binding finding");
    assert_eq!(sim.class, FindingClass::Simulated);
    assert!(!sim.guest_cannot_validate);

    // Also verify unified ProposedChange::SecondGpuWithDriverUpdate entry point matches.
    let via_enum = engine
        .compare_and_evaluate(
            &snapshot,
            &ProposedChange::SecondGpuWithDriverUpdate {
                gpu_pci_class: String::from("0x030000"),
                gpu_vendor_class: String::from("pci:10de:discrete-gpu-class"),
                driver_name: String::from("gpu-discrete-drv"),
                from_driver_version: String::from("5.2.0"),
                to_driver_version: String::from("5.4.0"),
                estimated_tdp_watts: 320,
                physical_outputs_requested: 2,
            },
            &profile,
        )
        .expect("enum dispatch matches");
    assert_eq!(via_enum.prediction_id, report.prediction_id);
    assert_eq!(via_enum.finding_counts, report.finding_counts);
}

/// Acceptance Scenario 2:
/// Reproduce a fixture service regression on a clean test machine profile, compare with a
/// known-good configuration, and verify published structured mismatches + deterministic
/// reproducible bundle with build IDs, fixture versions, SHA-256 snapshot digest, and
/// rerun instructions.
#[test]
fn service_regression_repro_publishes_mismatches_and_deterministic_bundle() {
    let mut raw = build_baseline_host_input("snap-net-regressed");
    // Introduce drifted config, package mismatch, and degraded service health.
    for st in &mut raw.candidate_settings {
        if st.key == "service.net_srv.dns_mode" {
            st.value = String::from("plaintext-fallback");
        }
        if st.key == "service.net_srv.max_conns" {
            st.value = String::from("4");
        }
    }
    raw.service_health[0].status = String::from("degraded");
    raw.service_health[0].restart_count = 7;
    raw.service_health[0].last_error_code = Some(String::from("ERR_DNS_TIMEOUT"));

    let snapshot = SnapshotSanitizer::strict()
        .sanitize(&raw)
        .expect("regressed snapshot sanitizes");
    let mut store = DigitalTwinStore::new();
    store
        .insert_snapshot(snapshot.clone())
        .expect("insert snapshot");

    let mut expected_settings = BTreeMap::new();
    expected_settings.insert(
        String::from("service.net_srv.dns_mode"),
        String::from("doh-strict"),
    );
    expected_settings.insert(
        String::from("service.net_srv.max_conns"),
        String::from("64"),
    );
    let mut expected_pkgs = BTreeMap::new();
    expected_pkgs.insert(String::from("net-srv"), String::from("3.4.0"));

    let known_good = KnownGoodBaseline {
        baseline_id: String::from("kg-net-srv-2026.12"),
        service_name: String::from("net-srv"),
        fixture_version: String::from("svc-fixture-v1.3"),
        expected_settings,
        expected_driver_versions: BTreeMap::new(),
        expected_package_versions: expected_pkgs,
        expected_health_status: String::from("healthy"),
    };

    let engine = DigitalTwinEngine::new();
    let profile = DisposableGuestProfile::clean_q35_default(&snapshot.build_id);
    let repro = engine
        .reproduce_service_regression(&snapshot, &known_good, &profile)
        .expect("service regression repro succeeds");

    assert!(repro.reproduced_in_clean_guest);
    assert!(repro.guest_run.disposed_after_run);
    assert_eq!(repro.mismatches.len(), 4);
    assert!(repro.mismatches.iter().any(|m| {
        m.field == "setting:service.net_srv.dns_mode"
            && m.known_good == "doh-strict"
            && m.regressed == "plaintext-fallback"
            && m.finding_class == FindingClass::Observed
    }));
    assert!(repro.mismatches.iter().any(|m| {
        m.field == "setting:service.net_srv.max_conns" && m.known_good == "64" && m.regressed == "4"
    }));
    assert!(repro.mismatches.iter().any(|m| {
        m.field == "package:net-srv" && m.known_good == "3.4.0" && m.regressed == "3.4.1"
    }));
    assert!(repro.mismatches.iter().any(|m| {
        m.field == "service_health:net-srv"
            && m.known_good == "healthy"
            && m.regressed == "degraded"
    }));

    store
        .record_service_regression(&repro)
        .expect("record regression");

    let fixture_versions = vec![
        (
            String::from("guest_profile"),
            profile.fixture_version.clone(),
        ),
        (
            String::from("service_baseline"),
            known_good.fixture_version.clone(),
        ),
    ];
    let rerun_instructions = vec![
        RerunInstruction {
            step_index: 1,
            command: String::from(
                "cargo test -p rustic-continuum --test digital_twin service_regression --locked",
            ),
            expected_artifact: String::from("mismatches=4,reproduced_in_clean_guest=true"),
        },
        RerunInstruction {
            step_index: 2,
            command: String::from(
                "rbus-call sys digital_twin_repro op=service_regression snapshot_id=snap-net-regressed",
            ),
            expected_artifact: String::from("rustic-digital-twin-bundle-v1"),
        },
    ];

    let bundle_a = store
        .build_repro_bundle(
            "bundle-net-01",
            &repro.prediction_id,
            fixture_versions.clone(),
            rerun_instructions.clone(),
        )
        .expect("build reproducible bundle");

    assert_eq!(bundle_a.schema, DIGITAL_TWIN_BUNDLE_SCHEMA);
    assert_eq!(bundle_a.build_id, "rusticos-5.0.0-m138-x86_64");
    assert_eq!(
        bundle_a.sanitized_snapshot_digest,
        snapshot.canonical_digest_hex
    );
    assert_eq!(
        bundle_a.sanitized_snapshot_digest,
        sha256_hex(snapshot.to_canonical_text().as_bytes())
    );
    assert_eq!(bundle_a.fixture_versions.len(), 2);
    assert_eq!(bundle_a.rerun_instructions.len(), 2);
    assert_eq!(bundle_a.config_mismatches.len(), 4);
    assert!(!bundle_a.residual_identification_risk.summary.is_empty());
    assert!(bundle_a.validity.is_valid());

    // Verify bundle digest determinism across independent stores.
    let mut store_b = DigitalTwinStore::new();
    store_b.insert_snapshot(snapshot).unwrap();
    store_b.record_service_regression(&repro).unwrap();
    let bundle_b = store_b
        .build_repro_bundle(
            "bundle-net-01",
            &repro.prediction_id,
            fixture_versions,
            rerun_instructions,
        )
        .unwrap();
    assert_eq!(bundle_a.bundle_digest_hex, bundle_b.bundle_digest_hex);
    assert_eq!(bundle_a.to_canonical_text(), bundle_b.to_canonical_text());
}

/// Acceptance Scenario 3:
/// Seed distinct private markers in logs, personal paths, credentials, machine UUID/MAC,
/// hardware serial, and raw docs; verify local `ExportPreview` and serialized `ReproBundle`
/// omit 100% of planted markers (`leaked_private_markers == 0`), include explicit residual
/// identification risk disclosure, and verify deleting the snapshot permanently removes ALL
/// derived previews, cached diffs, predictions, and bundles (`remaining_derived_artifacts == 0`).
#[test]
fn planted_private_markers_zero_leak_residual_risk_and_complete_snapshot_deletion() {
    let mut raw = build_baseline_host_input("snap-privacy-audit");

    // Plant 10 distinct private markers across every sensitive surface.
    let markers = [
        "MARKER_LOG_SECRET_991",
        "MARKER_HOME_USER_772",
        "MARKER_MACOS_PATH_773",
        "MARKER_WIN_PATH_774",
        "MARKER_API_KEY_551",
        "MARKER_BEARER_552",
        "MARKER_VAULT_553",
        "550e8400-e29b-41d4-a716-446655440000",
        "de:ad:be:ef:ca:fe",
        "MARKER_SERIAL_HW_881",
        "MARKER_RAW_DOC_441",
        "MARKER_UNALLOWLISTED_661",
    ];

    raw.raw_diagnostic_logs.push(String::from(
        "2026-12-29 ERR session=MARKER_LOG_SECRET_991 user=/home/alice/taxes.pdf",
    ));
    raw.raw_user_documents.push((
        String::from("/home/alice/private_diary.md"),
        String::from("Confidential medical text MARKER_RAW_DOC_441"),
    ));
    raw.machine_identifiers.push((
        String::from("smbios_uuid"),
        String::from("550e8400-e29b-41d4-a716-446655440000"),
    ));
    raw.machine_identifiers
        .push((String::from("nic_mac"), String::from("de:ad:be:ef:ca:fe")));

    // Also plant sensitive markers directly inside allowlisted sections to verify field-level defense.
    raw.device_classes.push(DeviceClassEntry {
        pci_class_code: String::from("0x020000"),
        vendor_class: String::from("nic mac=de:ad:be:ef:ca:fe serial=MARKER_SERIAL_HW_881"),
        device_role: String::from("primary_nic"),
        driver_bound: String::from("e1000e-drv"),
        evidence_source: EvidenceSource::HostInventoryProbe,
        uncertainty: UncertaintyNote::observed(
            "NIC entry with uuid=550e8400-e29b-41d4-a716-446655440000",
        ),
    });
    raw.candidate_settings.extend([
        AllowlistedSettingEntry {
            key: String::from("sys.recent_export_path"),
            value: String::from("/home/alice/MARKER_HOME_USER_772/docs"),
            evidence_source: EvidenceSource::HostInventoryProbe,
            uncertainty: UncertaintyNote::observed("Personal Linux path"),
        },
        AllowlistedSettingEntry {
            key: String::from("sys.import_mac_path"),
            value: String::from("/Users/bob/MARKER_MACOS_PATH_773/notes"),
            evidence_source: EvidenceSource::HostInventoryProbe,
            uncertainty: UncertaintyNote::observed("Personal macOS path"),
        },
        AllowlistedSettingEntry {
            key: String::from("sys.import_win_path"),
            value: String::from("C:\\Users\\carol\\MARKER_WIN_PATH_774\\ledger.xlsx"),
            evidence_source: EvidenceSource::HostInventoryProbe,
            uncertainty: UncertaintyNote::observed("Personal Windows path"),
        },
        AllowlistedSettingEntry {
            key: String::from("service.sync.auth"),
            value: String::from("api_key=sk-MARKER_API_KEY_551"),
            evidence_source: EvidenceSource::HostInventoryProbe,
            uncertainty: UncertaintyNote::observed("Credential token"),
        },
        AllowlistedSettingEntry {
            key: String::from("service.proxy.header"),
            value: String::from("Bearer MARKER_BEARER_552"),
            evidence_source: EvidenceSource::HostInventoryProbe,
            uncertainty: UncertaintyNote::observed("Bearer token"),
        },
        AllowlistedSettingEntry {
            key: String::from("sys.vault_backup"),
            value: String::from("/vault/MARKER_VAULT_553/keys.enc"),
            evidence_source: EvidenceSource::HostInventoryProbe,
            uncertainty: UncertaintyNote::observed("Vault path"),
        },
        AllowlistedSettingEntry {
            key: String::from("user.private_note"),
            value: String::from("MARKER_UNALLOWLISTED_661"),
            evidence_source: EvidenceSource::HostInventoryProbe,
            uncertainty: UncertaintyNote::observed("Unallowlisted key"),
        },
    ]);

    let snapshot = SnapshotSanitizer::strict()
        .sanitize(&raw)
        .expect("sanitizer strips/substitutes all private data");
    assert!(snapshot.synthetic_data_used);
    assert!(
        snapshot
            .redactions
            .iter()
            .any(|r| r.reason == RedactionReason::DiagnosticLogLine)
    );
    assert!(
        snapshot
            .redactions
            .iter()
            .any(|r| r.reason == RedactionReason::RawUserDocument)
    );
    assert!(
        snapshot
            .redactions
            .iter()
            .any(|r| r.reason == RedactionReason::HardwareUniqueId)
    );
    assert!(
        snapshot
            .redactions
            .iter()
            .any(|r| r.reason == RedactionReason::PersonalUserPath)
    );
    assert!(
        snapshot
            .redactions
            .iter()
            .any(|r| r.reason == RedactionReason::CredentialPattern)
    );
    assert!(
        snapshot
            .redactions
            .iter()
            .any(|r| r.reason == RedactionReason::VaultOrSecretPath)
    );
    assert!(
        snapshot
            .redactions
            .iter()
            .any(|r| r.reason == RedactionReason::UnallowlistedSettingKey)
    );

    let mut store = DigitalTwinStore::new();
    store.insert_snapshot(snapshot.clone()).unwrap();

    // 1. Inspect local ExportPreview BEFORE export.
    let preview = store
        .generate_export_preview("snap-privacy-audit")
        .expect("generate local export preview");
    assert!(preview.requires_local_review_before_export);
    assert!(preview.synthetic_data_used);
    assert!(preview.omitted_and_redacted_count >= 10);
    assert!(
        preview
            .residual_identification_risk
            .summary
            .contains("fingerprint")
    );
    assert!(
        !preview
            .residual_identification_risk
            .contributing_factors
            .is_empty()
    );

    let leaked_in_preview = audit_leaked_markers(&preview.sanitized_payload_preview, &markers);
    assert_eq!(
        leaked_in_preview, 0,
        "ExportPreview must omit 100% of planted markers"
    );

    // 2. Run evaluation and package ReproBundle, then verify 0 planted markers leak into bundle.
    let engine = DigitalTwinEngine::new();
    let profile = DisposableGuestProfile::clean_q35_default(&snapshot.build_id);
    let eval = engine
        .evaluate_second_gpu_and_driver_update(
            &snapshot,
            "0x030000",
            "pci:1002:discrete-gpu-class",
            "gpu-discrete-drv",
            "5.4.0",
            280,
            1,
            &profile,
        )
        .unwrap();
    store.record_change_evaluation(&eval).unwrap();
    let bundle = store
        .build_repro_bundle(
            "bundle-privacy-01",
            &eval.prediction_id,
            vec![(String::from("guest"), profile.fixture_version)],
            vec![RerunInstruction {
                step_index: 1,
                command: String::from(
                    "cargo test -p rustic-continuum --test digital_twin --locked",
                ),
                expected_artifact: String::from("leaked_private_markers=0"),
            }],
        )
        .unwrap();

    let bundle_text = bundle.to_canonical_text();
    let leaked_in_bundle = audit_leaked_markers(&bundle_text, &markers);
    assert_eq!(
        leaked_in_bundle, 0,
        "Serialized ReproBundle must omit 100% of planted markers"
    );
    assert!(bundle_text.contains("residual_risk.summary="));
    assert!(store.derived_artifact_count("snap-privacy-audit") >= 4);

    // 3. Delete the snapshot -> verify snapshot AND ALL derived previews/diffs/predictions/bundles are gone!
    let deletion = store
        .delete_snapshot("snap-privacy-audit")
        .expect("delete snapshot and derived artifacts");
    assert!(deletion.deleted_snapshot);
    assert_eq!(deletion.deleted_previews, 1);
    assert_eq!(deletion.deleted_predictions, 1);
    assert!(deletion.deleted_diffs >= 1);
    assert_eq!(deletion.deleted_bundles, 1);
    assert_eq!(deletion.remaining_derived_artifacts, 0);
    assert_eq!(store.derived_artifact_count("snap-privacy-audit"), 0);
    assert!(store.get_snapshot("snap-privacy-audit").is_none());
    assert!(store.get_prediction(&eval.prediction_id).is_none());
    assert!(store.get_bundle("bundle-privacy-01").is_none());
    assert_eq!(
        store.generate_export_preview("snap-privacy-audit"),
        Err(DigitalTwinError::SnapshotNotFound(String::from(
            "snap-privacy-audit"
        )))
    );
}

/// Acceptance Scenario 4:
/// Modify a relevant driver, firmware, or package component after generating predictions
/// and bundles -> verify automatic invalidation (`PredictionValidity::Invalidated`) and
/// refusal as fresh evidence until rerun on the updated baseline.
#[test]
fn relevant_component_change_invalidates_prior_predictions_until_rerun() {
    let sanitizer = SnapshotSanitizer::strict();
    let mut raw = build_baseline_host_input("snap-inval-test");
    let baseline = sanitizer.sanitize(&raw).unwrap();

    let mut store = DigitalTwinStore::new();
    store.insert_snapshot(baseline.clone()).unwrap();

    let engine = DigitalTwinEngine::new();
    let profile = DisposableGuestProfile::clean_q35_default(&baseline.build_id);
    let gpu_eval = engine
        .evaluate_second_gpu_and_driver_update(
            &baseline,
            "0x030000",
            "pci:10de:discrete-gpu-class",
            "gpu-discrete-drv",
            "5.4.0",
            300,
            2,
            &profile,
        )
        .unwrap();
    let pkg_eval = engine
        .compare_and_evaluate(
            &baseline,
            &ProposedChange::PackageUpgrade {
                package_name: String::from("net-srv"),
                from_version: String::from("3.4.1"),
                to_version: String::from("3.5.0"),
                required_deps: vec![(String::from("net-srv"), String::from("3.4.1"))],
            },
            &profile,
        )
        .unwrap();

    store.record_change_evaluation(&gpu_eval).unwrap();
    store.record_change_evaluation(&pkg_eval).unwrap();
    store
        .build_repro_bundle(
            "bundle-gpu-v1",
            &gpu_eval.prediction_id,
            vec![(String::from("guest"), profile.fixture_version.clone())],
            vec![],
        )
        .unwrap();

    // 1. Change an UNRELATED setting first -> neither prediction should be invalidated.
    raw.candidate_settings[0].value = String::from("125");
    let unrelated_update = sanitizer.sanitize(&raw).unwrap();
    let no_inval = store
        .invalidate_if_component_changed("snap-inval-test", &unrelated_update)
        .unwrap();
    assert!(no_inval.invalidated_prediction_ids.is_empty());
    assert_eq!(no_inval.remaining_valid_predictions, 2);
    assert!(
        store
            .require_fresh_prediction(&gpu_eval.prediction_id)
            .is_ok()
    );
    assert!(store.require_fresh_bundle("bundle-gpu-v1").is_ok());

    // 2. Bump relevant GPU driver version in host baseline -> GPU prediction & bundle MUST invalidate,
    //    while unrelated `net-srv` package prediction remains valid.
    raw.driver_versions[1].version = String::from("5.3.1");
    let driver_updated = sanitizer.sanitize(&raw).unwrap();
    let drv_inval = store
        .invalidate_if_component_changed("snap-inval-test", &driver_updated)
        .unwrap();
    assert_eq!(
        drv_inval.invalidated_prediction_ids,
        vec![gpu_eval.prediction_id.clone()]
    );
    assert_eq!(
        drv_inval.invalidated_bundle_ids,
        vec![String::from("bundle-gpu-v1")]
    );
    assert_eq!(drv_inval.remaining_valid_predictions, 1);

    let stored_gpu = store.get_prediction(&gpu_eval.prediction_id).unwrap();
    assert!(matches!(
        &stored_gpu.validity,
        PredictionValidity::Invalidated {
            changed_component,
            component_kind: ComponentKind::DriverVersion,
            previous_value,
            current_value,
            ..
        } if changed_component == "driver_version:gpu-discrete-drv"
            && previous_value == "5.2.0"
            && current_value == "5.3.1"
    ));

    // Stale prediction and bundle MUST be refused as fresh evidence.
    assert!(matches!(
        store.require_fresh_prediction(&gpu_eval.prediction_id),
        Err(DigitalTwinError::PredictionInvalidated { .. })
    ));
    assert!(matches!(
        store.require_fresh_bundle("bundle-gpu-v1"),
        Err(DigitalTwinError::PredictionInvalidated { .. })
    ));
    assert!(matches!(
        store.build_repro_bundle(
            "bundle-stale-reject",
            &gpu_eval.prediction_id,
            vec![],
            vec![]
        ),
        Err(DigitalTwinError::PredictionInvalidated { .. })
    ));

    // 3. Change relevant `net-srv` package version -> package prediction invalidates too!
    raw.package_graph[1].version = String::from("3.4.9");
    let pkg_updated = sanitizer.sanitize(&raw).unwrap();
    let pkg_inval = store
        .invalidate_if_component_changed("snap-inval-test", &pkg_updated)
        .unwrap();
    assert_eq!(
        pkg_inval.invalidated_prediction_ids,
        vec![pkg_eval.prediction_id.clone()]
    );
    assert_eq!(pkg_inval.remaining_valid_predictions, 0);

    // 4. Rerun on the updated baseline -> fresh prediction succeeds and passes freshness check!
    let rerun_eval = engine
        .evaluate_second_gpu_and_driver_update(
            &pkg_updated,
            "0x030000",
            "pci:10de:discrete-gpu-class",
            "gpu-discrete-drv",
            "5.4.0",
            300,
            2,
            &profile,
        )
        .unwrap();
    assert_ne!(rerun_eval.prediction_id, gpu_eval.prediction_id);
    store.record_change_evaluation(&rerun_eval).unwrap();
    assert!(
        store
            .require_fresh_prediction(&rerun_eval.prediction_id)
            .is_ok()
    );

    // 5. Modify a firmware constraint (`uefi.above_4g_decoding`) -> rerun prediction invalidates too!
    raw.firmware_constraints[0].value = String::from("disabled");
    let fw_updated = sanitizer.sanitize(&raw).unwrap();
    let fw_inval = store
        .invalidate_if_component_changed("snap-inval-test", &fw_updated)
        .unwrap();
    assert_eq!(
        fw_inval.invalidated_prediction_ids,
        vec![rerun_eval.prediction_id.clone()]
    );
    let stored_rerun = store.get_prediction(&rerun_eval.prediction_id).unwrap();
    assert!(matches!(
        &stored_rerun.validity,
        PredictionValidity::Invalidated {
            component_kind: ComponentKind::FirmwareConstraint,
            ..
        }
    ));
}

/// Negative & validation boundaries: malformed IDs, empty build IDs, duplicate snapshots,
/// driver ABI mismatch, and service config change evaluation.
#[test]
fn digital_twin_validation_errors_and_other_change_modes() {
    let sanitizer = SnapshotSanitizer::strict();
    let bad_id = RawHostInput::new("../escape", 100, "build-1");
    assert_eq!(
        sanitizer.sanitize(&bad_id),
        Err(DigitalTwinError::InvalidSnapshotId)
    );
    let empty_build = RawHostInput::new("snap-ok", 100, "   ");
    assert_eq!(
        sanitizer.sanitize(&empty_build),
        Err(DigitalTwinError::EmptyBuildId)
    );

    let snap = sanitizer
        .sanitize(&build_baseline_host_input("snap-modes"))
        .unwrap();
    let mut store = DigitalTwinStore::new();
    store.insert_snapshot(snap.clone()).unwrap();
    assert_eq!(
        store.insert_snapshot(snap.clone()),
        Err(DigitalTwinError::DuplicateSnapshotId(String::from(
            "snap-modes"
        )))
    );

    let engine = DigitalTwinEngine::new();
    let profile = DisposableGuestProfile::clean_q35_default(&snap.build_id);
    let drv_fail = engine
        .compare_and_evaluate(
            &snap,
            &ProposedChange::DriverUpdate {
                driver_name: String::from("virtio-gpu-drv"),
                from_version: String::from("2.1.0"),
                to_version: String::from("3.0.0-breaking"),
                abi_compatible: false,
            },
            &profile,
        )
        .unwrap();
    assert!(!drv_fail.guest_run.guest_exit_ok);
    assert!(
        drv_fail
            .findings
            .iter()
            .any(|f| f.class == FindingClass::Unknown && f.guest_cannot_validate)
    );

    let svc_cfg = engine
        .compare_and_evaluate(
            &snap,
            &ProposedChange::ServiceConfigChange {
                service_name: String::from("net-srv"),
                changed_settings: vec![(
                    String::from("service.net_srv.max_conns"),
                    String::from("128"),
                )],
            },
            &profile,
        )
        .unwrap();
    assert!(svc_cfg.guest_run.guest_exit_ok);
    assert_eq!(svc_cfg.baseline_diffs.len(), 1);
}
