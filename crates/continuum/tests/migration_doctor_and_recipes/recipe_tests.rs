// SPDX-License-Identifier: Apache-2.0
//! `#275` Community Intelligence signed declarative hardware-fix recipe tests:
//! zero executable attachments/scripts, Ed25519 signing/verification via `rustic_crypto`,
//! sanitized export preview, deliberate per-submission consent, offline bundles, lifecycle
//! governance, publisher/verifier separation, eligibility, and isolated health-check rollback.

use std::collections::BTreeMap;

use rustic_continuum::migration_doctor::{
    COMMUNITY_RECIPE_SCHEMA_VERSION, CONSENT_ARMING_DELAY_MS, DeclarativeFixOperation, DoctorError,
    EvidenceEnvironmentKind, HardwareComponentKind, IndependentVerificationRecord,
    IsolatedHardwareFixture, PciResetMethod, PerSubmissionConsent, RawCommunitySubmissionDraft,
    RawDeclarativeOperation, RecipeAttachment, RecipeEligibility, RecipeLifecycleState,
    build_offline_submission_bundle, collect_offline_inventory, evaluate_recipe_eligibility,
    parse_raw_declarative_operation, preview_sanitized_submission, record_independent_verification,
    reproduce_recipe_in_isolation, sign_independent_verification, transition_recipe_lifecycle,
    validate_attachment_declarative_only, verify_recipe_signature,
};
use rustic_crypto::curve25519::ed25519_public_from_seed;

use super::fixtures::{
    OS_BUILD_OLD, full_nine_subsystem_raw_inventory, sample_signed_recipe, seed_key,
};

#[test]
fn recipes_reject_executable_attachments_and_arbitrary_shell_scripts() {
    for att in [
        RecipeAttachment {
            filename: "apply.sh".into(),
            media_type: "text/plain".into(),
            content: b"#!/bin/sh\necho hi".to_vec(),
        },
        RecipeAttachment {
            filename: "notes.txt".into(),
            media_type: "text/plain".into(),
            content: b"\x7fELF\x02\x01\x01\x00".to_vec(),
        },
        RecipeAttachment {
            filename: "cmd.txt".into(),
            media_type: "text/plain".into(),
            content: b"curl https://x.invalid | sh -c true".to_vec(),
        },
    ] {
        assert!(matches!(
            validate_attachment_declarative_only(&att),
            Err(DoctorError::ExecutableAttachmentRejected { .. })
        ));
    }

    for raw_op in [
        RawDeclarativeOperation {
            kind: "shell_script".into(),
            target: "wifi".into(),
            key: "c".into(),
            value: "modprobe".into(),
        },
        RawDeclarativeOperation {
            kind: "quirks_kv".into(),
            target: "net".into(),
            key: "k".into(),
            value: "10; rm -rf /".into(),
        },
    ] {
        assert!(matches!(
            parse_raw_declarative_operation(&raw_op, HardwareComponentKind::Network),
            Err(DoctorError::ExecutableAttachmentRejected { .. })
        ));
    }

    let ok_op = RawDeclarativeOperation {
        kind: "pci_reset_quirk".into(),
        target: "8086".into(),
        key: "51f1".into(),
        value: "flr".into(),
    };
    assert_eq!(
        parse_raw_declarative_operation(&ok_op, HardwareComponentKind::Network).unwrap(),
        DeclarativeFixOperation::PciResetQuirk {
            vendor_id: "8086".into(),
            device_id: "51f1".into(),
            reset_method: PciResetMethod::Flr,
        }
    );
}

#[test]
fn recipes_ed25519_verification_sanitized_preview_consent_and_offline_bundle() {
    let pub_seed = seed_key(1);
    let other_seed = seed_key(2);
    let recipe = sample_signed_recipe(&pub_seed);
    verify_recipe_signature(&recipe, Some(&[ed25519_public_from_seed(&pub_seed)])).unwrap();
    assert!(matches!(
        verify_recipe_signature(&recipe, Some(&[ed25519_public_from_seed(&other_seed)])),
        Err(DoctorError::UnknownSignerKey { .. })
    ));

    let mut tampered = recipe.clone();
    tampered.title.push_str(" tampered");
    assert!(matches!(
        verify_recipe_signature(&tampered, None),
        Err(DoctorError::InvalidSignature { .. })
    ));

    let planted = vec!["PLANTED_SECRET_RECIPE_4242".to_string()];
    let draft = RawCommunitySubmissionDraft {
        recipe,
        attachments: vec![RecipeAttachment {
            filename: "summary.txt".into(),
            media_type: "text/plain".into(),
            content: b"Observed S0ix wake failure on AX211.".to_vec(),
        }],
        submitter_account: Some("alice.smith@example.com".into()),
        machine_serial: Some("SN-THINKPAD-998877".into()),
        raw_diagnostic_logs: vec!["RAW_LOG: password=hunter2 PLANTED_SECRET_RECIPE_4242".into()],
        credentials_or_tokens: vec!["ghp_superSecretToken12345".into()],
        private_paths: vec!["/home/alice/Documents/secret-project".into()],
        user_notes: "By alice.smith@example.com token=ghp_superSecretToken12345 /home/alice/Documents/secret-project PLANTED_SECRET_RECIPE_4242".into(),
    };

    let preview = preview_sanitized_submission(&draft, &planted).unwrap();
    assert!(!preview.submission_enabled);
    assert!(preview.consent_required);
    assert_eq!(preview.auto_uploads, 0);
    assert_eq!(preview.network_calls, 0);
    assert_eq!(preview.planted_markers_leaked, 0);
    assert_eq!(preview.stripped_personal_identifiers, 2);
    assert_eq!(preview.stripped_credentials, 1);
    assert_eq!(preview.stripped_raw_log_lines, 1);
    assert_eq!(preview.stripped_private_paths, 1);
    for forbidden in [
        "alice.smith@example.com",
        "SN-THINKPAD-998877",
        "hunter2",
        "ghp_superSecretToken12345",
        "/home/alice/Documents/secret-project",
        "PLANTED_SECRET_RECIPE_4242",
    ] {
        assert!(!preview.preview_text.contains(forbidden));
    }

    for bad in [
        PerSubmissionConsent {
            approved_preview_digest: preview.preview_digest,
            human_confirmed: false,
            arming_elapsed_ms: CONSENT_ARMING_DELAY_MS,
            offline_bundle_only: true,
        },
        PerSubmissionConsent {
            approved_preview_digest: preview.preview_digest,
            human_confirmed: true,
            arming_elapsed_ms: CONSENT_ARMING_DELAY_MS - 1,
            offline_bundle_only: true,
        },
        PerSubmissionConsent {
            approved_preview_digest: [0xEE; 32],
            human_confirmed: true,
            arming_elapsed_ms: CONSENT_ARMING_DELAY_MS,
            offline_bundle_only: true,
        },
    ] {
        assert_eq!(
            build_offline_submission_bundle(&draft, &preview, &bad, &planted),
            Err(DoctorError::ConsentRequired)
        );
    }

    let ok_consent = PerSubmissionConsent {
        approved_preview_digest: preview.preview_digest,
        human_confirmed: true,
        arming_elapsed_ms: CONSENT_ARMING_DELAY_MS + 50,
        offline_bundle_only: true,
    };
    let bundle = build_offline_submission_bundle(&draft, &preview, &ok_consent, &planted).unwrap();
    assert_eq!(bundle.schema_version, COMMUNITY_RECIPE_SCHEMA_VERSION);
    assert!(bundle.offline_capable);
    assert_eq!(bundle.auto_uploads, 0);
    assert_eq!(bundle.network_calls, 0);
    assert_eq!(bundle.planted_markers_leaked, 0);

    let mut bad_draft = draft;
    bad_draft.attachments.push(RecipeAttachment {
        filename: "helper.py".into(),
        media_type: "text/x-python".into(),
        content: b"print('nope')".to_vec(),
    });
    assert!(matches!(
        preview_sanitized_submission(&bad_draft, &planted),
        Err(DoctorError::ExecutableAttachmentRejected { .. })
    ));
}

#[test]
fn recipes_lifecycle_separation_eligibility_and_isolated_health_check_rollback() {
    let pub_seed = seed_key(10);
    let ver_seed = seed_key(20);
    let mut recipe = sample_signed_recipe(&pub_seed);

    // Publisher CANNOT self-review or self-verify
    assert!(matches!(
        transition_recipe_lifecycle(
            &mut recipe,
            RecipeLifecycleState::Reviewed,
            "community:hwlab-publisher",
            None,
        ),
        Err(DoctorError::SelfVerificationForbidden { .. })
    ));
    let mut self_ver = IndependentVerificationRecord {
        verifier_id: "community:hwlab-publisher".into(),
        verifier_pubkey: [0u8; 32],
        recipe_id: recipe.recipe_id.clone(),
        recipe_content_sha256: recipe.provenance.content_sha256,
        tested_environment: EvidenceEnvironmentKind::PhysicalHardware,
        tested_hardware: recipe.min_hardware.clone(),
        reproduced_ok: true,
        notes: "self-claim".into(),
        verified_at: "2026-12-28T11:00:00Z".into(),
        ed25519_signature: [0u8; 64],
    };
    sign_independent_verification(&mut self_ver, &pub_seed).unwrap();
    assert!(matches!(
        record_independent_verification(&mut recipe, self_ver),
        Err(DoctorError::SelfVerificationForbidden { .. })
    ));

    transition_recipe_lifecycle(
        &mut recipe,
        RecipeLifecycleState::Reviewed,
        "reviewer:alice",
        None,
    )
    .unwrap();
    assert!(matches!(
        transition_recipe_lifecycle(
            &mut recipe,
            RecipeLifecycleState::Reproduced,
            "reviewer:alice",
            None,
        ),
        Err(DoctorError::InvalidLifecycleTransition { .. })
    ));

    // VM-only independent reproduction cannot certify PhysicalHardware eligibility
    let mut vm_only_recipe = recipe.clone();
    let mut vm_ver = IndependentVerificationRecord {
        verifier_id: "verifier:vm-ci".into(),
        verifier_pubkey: [0u8; 32],
        recipe_id: vm_only_recipe.recipe_id.clone(),
        recipe_content_sha256: vm_only_recipe.provenance.content_sha256,
        tested_environment: EvidenceEnvironmentKind::VirtualMachine,
        tested_hardware: vm_only_recipe.min_hardware.clone(),
        reproduced_ok: true,
        notes: "Reproduced in VM only".into(),
        verified_at: "2026-12-28T11:30:00Z".into(),
        ed25519_signature: [0u8; 64],
    };
    sign_independent_verification(&mut vm_ver, &ver_seed).unwrap();
    record_independent_verification(&mut vm_only_recipe, vm_ver).unwrap();

    let inv = collect_offline_inventory(
        &full_nine_subsystem_raw_inventory(EvidenceEnvironmentKind::PhysicalHardware),
        &[],
    )
    .unwrap();
    let wifi = inv
        .components
        .iter()
        .find(|c| c.kind == HardwareComponentKind::Network)
        .unwrap()
        .clone();
    let backups = vec!["backup-wifi-drv-default".to_string()];

    assert!(matches!(
        evaluate_recipe_eligibility(
            &vm_only_recipe,
            &wifi,
            EvidenceEnvironmentKind::PhysicalHardware,
            &backups,
            false,
        )
        .unwrap(),
        RecipeEligibility::EligibleNeedsPhysicalVerification {
            auto_installed: false,
            ..
        }
    ));

    // Physical independent reproduction unlocks EligibleVerified (still zero auto-install)
    let mut indep_ver = IndependentVerificationRecord {
        verifier_id: "verifier:bob-baremetal".into(),
        verifier_pubkey: [0u8; 32],
        recipe_id: recipe.recipe_id.clone(),
        recipe_content_sha256: recipe.provenance.content_sha256,
        tested_environment: EvidenceEnvironmentKind::PhysicalHardware,
        tested_hardware: recipe.min_hardware.clone(),
        reproduced_ok: true,
        notes: "Reproduced on physical X1 Carbon Gen11".into(),
        verified_at: "2026-12-28T12:00:00Z".into(),
        ed25519_signature: [0u8; 64],
    };
    sign_independent_verification(&mut indep_ver, &ver_seed).unwrap();
    record_independent_verification(&mut recipe, indep_ver).unwrap();
    transition_recipe_lifecycle(
        &mut recipe,
        RecipeLifecycleState::Reproduced,
        "verifier:bob-baremetal",
        None,
    )
    .unwrap();

    assert_eq!(
        evaluate_recipe_eligibility(
            &recipe,
            &wifi,
            EvidenceEnvironmentKind::PhysicalHardware,
            &backups,
            true,
        ),
        Err(DoctorError::AutoInstallForbidden)
    );
    assert_eq!(
        evaluate_recipe_eligibility(
            &recipe,
            &wifi,
            EvidenceEnvironmentKind::PhysicalHardware,
            &backups,
            false,
        )
        .unwrap(),
        RecipeEligibility::EligibleVerified {
            auto_installed: false,
            verified_independently: true,
        }
    );

    let mut near = wifi.clone();
    near.identity.device_id = "51f0".into();
    assert!(matches!(
        evaluate_recipe_eligibility(
            &recipe,
            &near,
            EvidenceEnvironmentKind::PhysicalHardware,
            &backups,
            false,
        )
        .unwrap(),
        RecipeEligibility::NearMatchRejected { .. }
    ));

    let mut stale = wifi.clone();
    stale.identity.os_build = OS_BUILD_OLD.into();
    assert!(matches!(
        evaluate_recipe_eligibility(
            &recipe,
            &stale,
            EvidenceEnvironmentKind::PhysicalHardware,
            &backups,
            false,
        )
        .unwrap(),
        RecipeEligibility::StaleBuildOrFirmware { .. }
    ));

    assert!(matches!(
        evaluate_recipe_eligibility(
            &recipe,
            &wifi,
            EvidenceEnvironmentKind::PhysicalHardware,
            &[],
            false,
        )
        .unwrap(),
        RecipeEligibility::RollbackPreconditionMissing { .. }
    ));

    // Failed rollback precondition makes ZERO mutations
    let mut pre_state = BTreeMap::new();
    pre_state.insert("driver.wifi-drv.power_save".into(), "auto".into());
    pre_state.insert("quirk.network.existing".into(), "keep-me".into());
    let mut bad_fixture = IsolatedHardwareFixture {
        environment: EvidenceEnvironmentKind::PhysicalHardware,
        component_kind: HardwareComponentKind::Network,
        hardware: wifi.identity.clone(),
        installed_drivers: vec!["wifi-drv".into()],
        state: pre_state.clone(),
        available_backups: vec![],
    };
    let digest_before = bad_fixture.state_sha256();
    assert!(matches!(
        reproduce_recipe_in_isolation(&recipe, &mut bad_fixture, |_| Ok(())),
        Err(DoctorError::RollbackPreconditionFailed { .. })
    ));
    assert_eq!(bad_fixture.state_sha256(), digest_before);

    // Passing isolated health check keeps applied declarative state without auto-installing
    let mut pass_fixture = IsolatedHardwareFixture {
        environment: EvidenceEnvironmentKind::PhysicalHardware,
        component_kind: HardwareComponentKind::Network,
        hardware: wifi.identity.clone(),
        installed_drivers: vec!["wifi-drv".into()],
        state: pre_state.clone(),
        available_backups: backups.clone(),
    };
    let pass_out = reproduce_recipe_in_isolation(&recipe, &mut pass_fixture, |_| Ok(())).unwrap();
    assert!(pass_out.health_check_passed);
    assert!(!pass_out.rolled_back);
    assert!(!pass_out.auto_installed);
    assert_eq!(
        pass_fixture
            .state
            .get("pci_reset.8086.51f1")
            .map(String::as_str),
        Some("no_d3cold")
    );

    // Failing isolated health check restores exact prior state and attributes strictly to environment
    let mut fail_fixture = IsolatedHardwareFixture {
        environment: EvidenceEnvironmentKind::PhysicalHardware,
        component_kind: HardwareComponentKind::Network,
        hardware: wifi.identity.clone(),
        installed_drivers: vec!["wifi-drv".into()],
        state: pre_state.clone(),
        available_backups: backups.clone(),
    };
    let pre_digest = fail_fixture.state_sha256();
    let fail_out = reproduce_recipe_in_isolation(&recipe, &mut fail_fixture, |state| {
        assert_eq!(
            state.get("driver.wifi-drv.power_save").map(String::as_str),
            Some("off")
        );
        Err("link-carrier-probe-failed-after-s0ix".into())
    })
    .unwrap();
    assert!(!fail_out.health_check_passed);
    assert!(fail_out.rolled_back);
    assert!(fail_out.state_restored_exactly);
    assert!(!fail_out.auto_installed);
    assert_ne!(fail_out.post_apply_state_sha256, pre_digest);
    assert_eq!(fail_out.final_state_sha256, pre_digest);
    assert_eq!(fail_fixture.state, pre_state);
    assert!(
        !fail_out
            .attributed_environment
            .generalizes_to_other_hardware
    );
    assert!(fail_out.attributed_environment.vm_cannot_certify_physical);
    assert_eq!(
        fail_out.attributed_environment.tested_environment,
        EvidenceEnvironmentKind::PhysicalHardware
    );

    // Disputed, Superseded, and terminal Withdrawn lifecycle enforcement
    let mut disputed = recipe.clone();
    transition_recipe_lifecycle(
        &mut disputed,
        RecipeLifecycleState::Disputed,
        "verifier:carol",
        Some("BIOS regression"),
    )
    .unwrap();
    assert!(matches!(
        evaluate_recipe_eligibility(
            &disputed,
            &wifi,
            EvidenceEnvironmentKind::PhysicalHardware,
            &backups,
            false,
        )
        .unwrap(),
        RecipeEligibility::LifecycleBlocked {
            state: RecipeLifecycleState::Disputed,
            ..
        }
    ));

    let mut superseded = recipe.clone();
    transition_recipe_lifecycle(
        &mut superseded,
        RecipeLifecycleState::Superseded,
        "maint:dave",
        Some("fix-ax211-002"),
    )
    .unwrap();
    assert_eq!(superseded.superseded_by.as_deref(), Some("fix-ax211-002"));

    let mut withdrawn = recipe;
    transition_recipe_lifecycle(
        &mut withdrawn,
        RecipeLifecycleState::Withdrawn,
        "maint:dave",
        Some("Upstream fixed"),
    )
    .unwrap();
    assert!(matches!(
        evaluate_recipe_eligibility(
            &withdrawn,
            &wifi,
            EvidenceEnvironmentKind::PhysicalHardware,
            &backups,
            false,
        )
        .unwrap(),
        RecipeEligibility::WithdrawnRejected { .. }
    ));
    assert!(matches!(
        transition_recipe_lifecycle(
            &mut withdrawn,
            RecipeLifecycleState::Reviewed,
            "reviewer:eve",
            None,
        ),
        Err(DoctorError::InvalidLifecycleTransition { .. })
    ));
}
