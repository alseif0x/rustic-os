// SPDX-License-Identifier: Apache-2.0
//! Real `RusticFs<MemoryBlockDevice>` & `EncryptedBlockDevice` integration tests for
//! Wave 4 / M130 Part 2: `#258` Verified Trial Repair & `#282` Independent Offline RusticOS Rescue.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use rustic_continuum::repair::{
    ChangeTimelineEntry, ComponentLogEntry, DiagnosisConfidence, EvidenceCollector, EvidenceScope,
    LogLevel, MAX_REPAIR_ATTEMPTS, REPAIR_SCHEMA_VERSION, RepairApplyOutcome, RepairApplyReceipt,
    RepairApproval, RepairEnvironment, RepairError, RepairInterruptPoint, RepairManager,
    RepairPlan, RepairPolicyGate, RepairUserAction, TrialVerificationOutcome,
    compare_repair_candidates, default_network_service_recipes, diagnose_component_offline,
    evaluate_network_service_regressions, reject_model_self_certification,
};
use rustic_continuum::rescue::{
    BackupVerification, DiskInventoryEntry, DualBootEntry, FilesystemKind, MountMode,
    RESCUE_SCHEMA_VERSION, ReadOnlyBlockDevice, RescueError, RescueExecutionReceipt,
    RescueInterruptPoint, RescueMenuCommand, RescueOperationKind, RescueOperationPayload,
    RescueRecoveryAction, RescueRepairPlan, RescueSession, RescueTargetSelection,
    compute_device_digest, execute_rescue_plan, export_files_verified_readonly,
    export_redacted_diagnostic_bundle, identify_target_installation, inspect_block_device_readonly,
    preview_rescue_plan, reconcile_after_usb_restart, run_memory_and_storage_checks,
    unlock_encrypted_volume_readonly,
};
use rustic_continuum::trial::EvidenceDomain;
use rustic_crypto::sha256;
use rustic_rusticfs::{
    BLOCK_SIZE, BlockDevice, EncryptedBlockDevice, Error as FsError, FileKind, MemoryBlockDevice,
    RusticFs, TreePath, TreeRef, derive_passphrase_key, derive_vault_salt,
};

type MemFs = RusticFs<MemoryBlockDevice>;

fn format_fs(blocks: usize) -> MemFs {
    RusticFs::format(MemoryBlockDevice::new(blocks), blocks as u64).expect("format")
}

fn write_live<D: BlockDevice>(fs: &mut RusticFs<D>, path: &str, data: &[u8], tick: u64) {
    if let Some((parent, _)) = path.rsplit_once('/')
        && !parent.is_empty()
    {
        let mut cur = String::new();
        for seg in parent.split('/').filter(|s| !s.is_empty()) {
            cur.push('/');
            cur.push_str(seg);
            if fs.stat(TreePath::new(TreeRef::Live, &cur)).is_err() {
                fs.mkdir(TreePath::new(TreeRef::Live, &cur), tick).unwrap();
            }
        }
    }
    match fs.stat(TreePath::new(TreeRef::Live, path)) {
        Ok(st) if st.kind == FileKind::File => {
            fs.truncate(TreePath::new(TreeRef::Live, path), 0, tick)
                .unwrap();
        }
        _ => {
            fs.create_file(TreePath::new(TreeRef::Live, path), tick)
                .unwrap();
        }
    }
    if !data.is_empty() {
        fs.write_at(TreePath::new(TreeRef::Live, path), 0, data, tick)
            .unwrap();
    }
}

fn read_str<D: BlockDevice>(fs: &RusticFs<D>, path: &str) -> String {
    let st = fs.stat(TreePath::new(TreeRef::Live, path)).unwrap();
    let mut buf = vec![0u8; st.size as usize];
    let n = fs
        .read_at(TreePath::new(TreeRef::Live, path), 0, &mut buf)
        .unwrap();
    buf.truncate(n);
    String::from_utf8(buf).unwrap()
}

fn seed_broken_net() -> (MemFs, [u8; 32]) {
    let mut fs = format_fs(256);
    let cfg = b"bind_addr=999.999.999.999\nlisten_port=8080\ndns_port=0\ntls_verify=false\nhealth_check=strict\nlogging_enabled=true\nsuppress_errors=false\n";
    let doc = b"Quarterly engineering notes - never lose this file.\n";
    write_live(&mut fs, "/etc/net/service.cfg", cfg, 1);
    write_live(&mut fs, "/home/user/report.txt", doc, 1);
    (fs, sha256(doc))
}

fn seed_unbootable() -> (MemFs, [u8; 32], Vec<u8>) {
    let mut fs = format_fs(384);
    let doc_a = b"User thesis chapter 1 - irreplaceable data.\n";
    let efi = b"rustic-a|RusticOS Slot A|/EFI/RusticOS/bootx64.efi\nlinux-main|Fedora Linux|/EFI/fedora/grubx64.efi\nwin11|Windows Boot Manager|/EFI/Microsoft/Boot/bootmgfw.efi\n";
    write_live(&mut fs, "/boot/boot.cfg", b"CORRUPT_BOOT_CONFIG\n", 1);
    write_live(&mut fs, "/boot/slot.cfg", b"active_slot=B\n", 1);
    write_live(&mut fs, "/boot/efi/entries.cfg", efi, 1);
    write_live(&mut fs, "/etc/net/service.cfg", b"dns_port=0\n", 1);
    write_live(&mut fs, "/bin/shell.elf", b"\x7fELFold-shell", 1);
    write_live(&mut fs, "/home/user/thesis.txt", doc_a, 1);
    write_live(&mut fs, "/home/user/budget.csv", b"2026,1200,900\n", 1);
    (fs, sha256(doc_a), efi.to_vec())
}

fn hw_ap(id: u64, plan: &RepairPlan, act: RepairUserAction) -> RepairApproval {
    RepairApproval {
        approval_id: id,
        plan_digest: plan.plan_digest,
        target_revision: plan.target_revision,
        hardware_confirmed: true,
        arming_elapsed_ms: 900,
        expires_tick: 500,
        chosen_action: act,
    }
}

#[allow(clippy::too_many_arguments)]
fn run_rep(
    mgr: &mut RepairManager,
    fs: &mut MemFs,
    plan: &RepairPlan,
    pol: &RepairPolicyGate,
    ap: &RepairApproval,
    pres: &[(&str, [u8; 32])],
    intr: RepairInterruptPoint,
    t: u64,
) -> Result<RepairApplyReceipt, RepairError> {
    mgr.execute_user_action(fs, plan, pol, ap, pres, None, intr, t)
}

fn exec_r(
    s: &mut RescueSession,
    fs: &mut MemFs,
    p: &RescueRepairPlan,
    pay: &RescueOperationPayload,
    intr: RescueInterruptPoint,
    t: u64,
) -> Result<RescueExecutionReceipt, RescueError> {
    execute_rescue_plan(s, fs, p, pay, intr, t)
}

fn log(tick: u64, comp: &str, level: LogLevel, msg: &str) -> ComponentLogEntry {
    ComponentLogEntry {
        tick,
        component: comp.into(),
        level,
        message: msg.into(),
    }
}

fn chg(tick: u64, path: &str, rev: &str, summary: &str) -> ChangeTimelineEntry {
    ChangeTimelineEntry {
        tick,
        component: "net-srv".into(),
        path: path.into(),
        revision_id: rev.into(),
        summary: summary.into(),
    }
}

fn inv(
    id: &str,
    uuid: &str,
    kind: FilesystemKind,
    enc: bool,
    dig: [u8; 32],
    dual: Vec<DualBootEntry>,
) -> DiskInventoryEntry {
    let is_r = matches!(
        kind,
        FilesystemKind::RusticFs | FilesystemKind::RusticFsEncrypted
    );
    DiskInventoryEntry {
        disk_id: id.into(),
        partition_uuid: uuid.into(),
        label: id.into(),
        filesystem: kind,
        encrypted: enc,
        bootable_rusticos: false,
        installation_id: is_r.then(|| format!("inst-{id}")),
        disk_digest: dig,
        dual_boot_entries: dual,
    }
}

#[test]
fn repair_evidence_collector_is_read_only_scoped_redacts_secrets_and_orders_timeline() {
    let mut fs = format_fs(256);
    let secret_cfg = concat!(
        "bind_addr=999.999.999.999\ndns_port=0\napi_token=sk-live-secret999\n",
        "gh=ghp_SuperSecretToken123\nauth=Bearer eyJVerySecretJwt\n",
        "password=VaultMasterPass!42\nvault_ref=/vault/keys/root.enc\n",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEASecretKeyMaterial\n-----END RSA PRIVATE KEY-----\n",
    );
    write_live(&mut fs, "/etc/net/service.cfg", secret_cfg.as_bytes(), 1);
    let pre = compute_device_digest(fs.device()).unwrap();

    assert_eq!(
        EvidenceScope::new("high", vec!["/etc/net".into()]).unwrap_err(),
        RepairError::CoarseTierForbidden
    );
    assert!(matches!(
        EvidenceScope::new("net-srv", vec!["/vault".into()]).unwrap_err(),
        RepairError::ForbiddenPath(_)
    ));

    let scope = EvidenceScope::new("net-srv", vec!["/etc/net".into()]).unwrap();
    let logs = vec![
        log(
            50,
            "net-srv",
            LogLevel::Error,
            "bind failed Bearer topSecretToken password=abc123",
        ),
        log(20, "audio-srv", LogLevel::Error, "unrelated audio underrun"),
        log(
            10,
            "net-srv",
            LogLevel::Warn,
            "loaded /vault/tls.key and sk-test-888",
        ),
    ];
    let changes = vec![
        chg(
            40,
            "/etc/net/service.cfg",
            "rev-2",
            "dns_port ghp_leaked999",
        ),
        chg(15, "/etc/net/service.cfg", "rev-1", "baseline"),
        chg(30, "/vault/master.key", "rev-x", "forbidden"),
    ];

    let b = EvidenceCollector::new(scope)
        .collect(&fs, &logs, &changes, &["/etc/net/service.cfg"])
        .unwrap();
    assert_eq!(pre, compute_device_digest(fs.device()).unwrap());
    assert!(b.read_only_collected && b.schema_version == REPAIR_SCHEMA_VERSION);
    assert_eq!(
        (b.omitted_out_of_scope_logs, b.omitted_out_of_scope_changes),
        (1, 1)
    );
    assert_eq!((b.scoped_logs.len(), b.recent_changes.len()), (2, 2));
    assert!(b.scoped_logs[0].tick < b.scoped_logs[1].tick);
    assert!(b.recent_changes[0].tick < b.recent_changes[1].tick);
    assert!(b.redaction_count >= 6);

    let flat = format!(
        "{:?} {:?} {:?}",
        b.scoped_logs, b.recent_changes, b.inspected_configs
    );
    for secret in [
        "sk-live-secret999",
        "sk-test-888",
        "ghp_SuperSecretToken123",
        "ghp_leaked999",
        "eyJVerySecretJwt",
        "topSecretToken",
        "VaultMasterPass!42",
        "abc123",
        "/vault/keys/root.enc",
        "/vault/tls.key",
        "MIIEowIBAAKCAQEASecretKeyMaterial",
    ] {
        assert!(!flat.contains(secret), "secret leaked: {secret}");
    }
}

#[test]
fn repair_diagnosis_separates_candidate_vs_confirmed_handles_uncertainty_and_forbids_model_self_cert()
 {
    let env = RepairEnvironment::offline_clean(EvidenceDomain::HostFixture);
    assert!(!env.inference_enabled && !env.network_available);

    let mut ok_fs = format_fs(256);
    let ok_cfg = b"bind_addr=127.0.0.1\nlisten_port=8080\ndns_port=5353\ntls_verify=true\nhealth_check=strict\nlogging_enabled=true\nsuppress_errors=false\n";
    write_live(&mut ok_fs, "/etc/net/service.cfg", ok_cfg, 1);
    let scope = EvidenceScope::new("net-srv", vec!["/etc/net".into()]).unwrap();

    let u_logs = [log(10, "net-srv", LogLevel::Info, "transient latency")];
    let u_b = EvidenceCollector::new(scope.clone())
        .collect(&ok_fs, &u_logs, &[], &["/etc/net/service.cfg"])
        .unwrap();
    let u = diagnose_component_offline(&u_b, env);
    assert_eq!(u.confidence, DiagnosisConfidence::Uncertain);
    assert!(u.confirmed_cause.is_none() && !u.safe_next_steps.is_empty());
    assert!(u.model_self_certification_forbidden && !u.guest_test_proves_physical_driver_compat);
    assert!(!u.ai_used);

    let (bad_fs, _) = seed_broken_net();
    let c_logs = [log(
        25,
        "net-srv",
        LogLevel::Error,
        "config error: invalid bind_addr dns_port=0",
    )];
    let c_b = EvidenceCollector::new(scope)
        .collect(&bad_fs, &c_logs, &[], &["/etc/net/service.cfg"])
        .unwrap();
    let c = diagnose_component_offline(&c_b, env);
    assert_eq!(c.confidence, DiagnosisConfidence::Confirmed);
    assert!(!c.candidate_explanations.is_empty());
    let cause = c.confirmed_cause.expect("confirmed");
    assert!(cause.verified_deterministically && cause.affected_path == "/etc/net/service.cfg");
    assert_eq!(
        reject_model_self_certification("I fixed it.", false),
        Err(RepairError::ModelSelfCertificationForbidden)
    );
}

#[test]
fn repair_trial_compares_working_vs_misleading_fix_and_rejects_misleading_fix() {
    let (mut fs, user_sha) = seed_broken_net();
    let live_before = read_str(&fs, "/etc/net/service.cfg");
    let rec = default_network_service_recipes("/etc/net/service.cfg");
    let cands = [rec.misleading_fix.clone(), rec.working_fix.clone()];
    let pres = [("/home/user/report.txt", user_sha)];

    let cmp = compare_repair_candidates(
        &mut fs,
        "/etc/net",
        "net-srv",
        &cands,
        &pres,
        EvidenceDomain::HostFixture,
        None,
        10,
    )
    .unwrap();
    assert!(cmp.live_unchanged_throughout && read_str(&fs, "/etc/net/service.cfg") == live_before);
    assert_eq!(
        cmp.recommended_candidate_id.as_deref(),
        Some("net_fix_restore_valid_config")
    );
    assert_eq!(
        cmp.rejected_candidate_ids,
        vec!["net_fix_mask_symptoms".to_string()]
    );

    let mis = &cmp.evaluated[0];
    assert_eq!(mis.outcome, TrialVerificationOutcome::Rejected);
    assert!(mis.failed_checks.iter().any(|c| c == "no_symptom_masking"));
    assert!(
        mis.failed_checks
            .iter()
            .any(|c| c == "tls_and_logging_invariants")
    );
    assert_eq!(mis.external_dispatches, 0);

    let ok = &cmp.evaluated[1];
    assert_eq!(ok.outcome, TrialVerificationOutcome::Verified);
    assert!(ok.symptom_resolved && ok.failed_checks.is_empty());
    assert!(ok.epistemic.model_self_certification_forbidden);
    assert!(!ok.epistemic.guest_test_proves_physical_driver_compat);

    let mut mgr = RepairManager::new();
    let err = mgr
        .build_verified_plan(
            &fs,
            "net-srv",
            "/etc/net",
            [0x11; 32],
            rec.misleading_fix,
            mis,
        )
        .unwrap_err();
    assert!(matches!(
        err,
        RepairError::UnverifiedCandidateRejected { .. }
    ));
}

#[test]
fn repair_apply_enforces_policy_hardware_approval_stale_plan_rollback_retry_cap_and_crash_recovery()
{
    let (mut fs, user_sha) = seed_broken_net();
    let orig = read_str(&fs, "/etc/net/service.cfg");
    let rec = default_network_service_recipes("/etc/net/service.cfg");
    let pres = [("/home/user/report.txt", user_sha)];
    let cmp = compare_repair_candidates(
        &mut fs,
        "/etc/net",
        "net-srv",
        std::slice::from_ref(&rec.working_fix),
        &pres,
        EvidenceDomain::HostFixture,
        None,
        10,
    )
    .unwrap();
    let ver = &cmp.evaluated[0];

    let mut mgr = RepairManager::new();
    let p1 = mgr
        .build_verified_plan(
            &fs,
            "net-srv",
            "/etc/net",
            [0x22; 32],
            rec.working_fix.clone(),
            ver,
        )
        .unwrap();
    assert_eq!(p1.available_actions, RepairUserAction::ALL);

    let bad_pol = RepairPolicyGate::new(vec!["/etc/audio".into()]).unwrap();
    let ok_pol = RepairPolicyGate::new(vec!["/etc/net".into()]).unwrap();
    let good = hw_ap(1, &p1, RepairUserAction::ApplyVerifiedRepair);
    let none = RepairInterruptPoint::None;

    assert!(matches!(
        run_rep(&mut mgr, &mut fs, &p1, &bad_pol, &good, &pres, none, 20).unwrap_err(),
        RepairError::PolicyDenied(_)
    ));
    let mut no_hw = good.clone();
    no_hw.hardware_confirmed = false;
    assert_eq!(
        run_rep(&mut mgr, &mut fs, &p1, &ok_pol, &no_hw, &pres, none, 20).unwrap_err(),
        RepairError::HardwareConfirmationRequired
    );
    let mut fast = good.clone();
    fast.arming_elapsed_ms = 350;
    assert!(matches!(
        run_rep(&mut mgr, &mut fs, &p1, &ok_pol, &fast, &pres, none, 20).unwrap_err(),
        RepairError::HardwareArmingDelayNotMet { .. }
    ));
    let mut stale = good.clone();
    stale.plan_digest[0] ^= 0xFF;
    assert_eq!(
        run_rep(&mut mgr, &mut fs, &p1, &ok_pol, &stale, &pres, none, 20).unwrap_err(),
        RepairError::StalePlanDigest
    );

    write_live(&mut fs, "/etc/net/service.cfg", orig.as_bytes(), 21);
    assert!(matches!(
        run_rep(&mut mgr, &mut fs, &p1, &ok_pol, &good, &pres, none, 22).unwrap_err(),
        RepairError::TargetRevisionDrift { .. }
    ));

    // Attempt 1: interrupted mid-write -> offline recovery restores checkpoint & user doc.
    let p2 = mgr
        .build_verified_plan(
            &fs,
            "net-srv",
            "/etc/net",
            [0x22; 32],
            rec.working_fix.clone(),
            ver,
        )
        .unwrap();
    let a2 = hw_ap(2, &p2, RepairUserAction::ApplyVerifiedRepair);
    let mid = RepairInterruptPoint::MidWriteBeforeHealthCheck;
    let r_int = run_rep(&mut mgr, &mut fs, &p2, &ok_pol, &a2, &pres, mid, 30).unwrap();
    assert_eq!(
        r_int.outcome,
        RepairApplyOutcome::InterruptedAwaitingRecovery
    );
    assert!(matches!(
        run_rep(&mut mgr, &mut fs, &p2, &ok_pol, &a2, &pres, none, 31).unwrap_err(),
        RepairError::InterruptedRepairPending { .. }
    ));
    let rec_out = mgr.recover_interrupted_repair(&mut fs, 32).unwrap();
    assert!(rec_out.live_restored && rec_out.fsck_clean && rec_out.offline_recovered);
    assert_eq!(read_str(&fs, "/etc/net/service.cfg"), orig);
    assert_eq!(
        sha256(read_str(&fs, "/home/user/report.txt").as_bytes()),
        user_sha
    );

    // Attempt 2: post-apply health failure auto-rolls back cleanly.
    let p3 = mgr
        .build_verified_plan(
            &fs,
            "net-srv",
            "/etc/net",
            [0x22; 32],
            rec.working_fix.clone(),
            ver,
        )
        .unwrap();
    let a3 = hw_ap(3, &p3, RepairUserAction::ApplyVerifiedRepair);
    let fail_h = RepairInterruptPoint::PostApplyHealthCheckFailed;
    let rb_h = run_rep(&mut mgr, &mut fs, &p3, &ok_pol, &a3, &pres, fail_h, 40).unwrap();
    assert_eq!(
        rb_h.outcome,
        RepairApplyOutcome::RolledBackAfterFailedHealthCheck
    );
    assert!(rb_h.fsck_clean && read_str(&fs, "/etc/net/service.cfg") == orig);

    // Attempt 3 (final allowed): clean apply + verification.
    let p4 = mgr
        .build_verified_plan(
            &fs,
            "net-srv",
            "/etc/net",
            [0x22; 32],
            rec.working_fix.clone(),
            ver,
        )
        .unwrap();
    let a4 = hw_ap(4, &p4, RepairUserAction::ApplyVerifiedRepair);
    let ok = run_rep(&mut mgr, &mut fs, &p4, &ok_pol, &a4, &pres, none, 50).unwrap();
    assert_eq!(ok.outcome, RepairApplyOutcome::AppliedAndVerified);
    assert_eq!(ok.attempt_number, MAX_REPAIR_ATTEMPTS);
    let checks =
        evaluate_network_service_regressions(&fs, TreeRef::Live, "/etc/net/service.cfg", &pres)
            .unwrap();
    assert!(checks.iter().all(|c| c.passed));

    // Attempt 4 blocked by MAX_REPAIR_ATTEMPTS=3; explicit RestorePreviousVersion & Dismiss work.
    let p5 = mgr
        .build_verified_plan(&fs, "net-srv", "/etc/net", [0x22; 32], rec.working_fix, ver)
        .unwrap();
    let a5 = hw_ap(5, &p5, RepairUserAction::ApplyVerifiedRepair);
    assert!(matches!(
        run_rep(&mut mgr, &mut fs, &p5, &ok_pol, &a5, &pres, none, 60).unwrap_err(),
        RepairError::RetryBudgetExhausted {
            attempts: 3,
            max_attempts: 3,
            ..
        }
    ));
    let ap_rb = hw_ap(6, &p4, RepairUserAction::RestorePreviousVersion);
    let rb = run_rep(&mut mgr, &mut fs, &p4, &ok_pol, &ap_rb, &pres, none, 65).unwrap();
    assert!(
        rb.outcome == RepairApplyOutcome::RestoredPreviousVersion
            && read_str(&fs, "/etc/net/service.cfg") == orig
    );
    let ap_dm = hw_ap(7, &p4, RepairUserAction::Dismiss);
    let dm = run_rep(&mut mgr, &mut fs, &p4, &ok_pol, &ap_dm, &pres, none, 66).unwrap();
    assert_eq!(dm.outcome, RepairApplyOutcome::Dismissed);
}

#[test]
fn rescue_session_keyboard_navigation_readonly_default_and_safe_identification_errors() {
    let mut s = RescueSession::new();
    assert_eq!(s.version.schema_version, RESCUE_SCHEMA_VERSION);
    assert!(s.version.offline_capable && !s.version.ai_enabled && !s.version.network_required);
    assert_eq!(
        (s.mount_mode, s.active_command()),
        (MountMode::ReadOnly, RescueMenuCommand::InspectDisksReadOnly)
    );
    s.focus_next();
    assert_eq!(s.active_command(), RescueMenuCommand::UnlockEncryptedVolume);
    s.select_by_hotkey('3').unwrap();
    assert_eq!(s.active_command(), RescueMenuCommand::ExportUserFiles);
    s.focus_prev();
    assert_eq!(s.active_command(), RescueMenuCommand::UnlockEncryptedVolume);

    let (fs, _, _) = seed_unbootable();
    let p = inspect_block_device_readonly("nvme0n1p2", "uuid-a", fs.device()).unwrap();
    assert!(p.rusticos_detected && !p.bootable && p.disk_byte_unchanged);
    assert_eq!(
        (
            p.mount_mode,
            p.dual_boot_entries.len(),
            p.user_document_count
        ),
        (MountMode::ReadOnly, 3, 2)
    );
    assert_eq!(
        ReadOnlyBlockDevice::new(fs.device()).write_block(0, &[0u8; BLOCK_SIZE]),
        Err(FsError::ReadOnly)
    );

    let d1 = inv(
        "nvme0n1p2",
        "u1",
        FilesystemKind::RusticFs,
        false,
        p.pre_inspection_disk_digest,
        p.dual_boot_entries,
    );
    let d2 = inv(
        "sda2",
        "u2",
        FilesystemKind::RusticFs,
        false,
        [0x55; 32],
        vec![],
    );
    let ntfs = inv(
        "nvme0n1p3",
        "u3",
        FilesystemKind::Ntfs,
        false,
        [0x77; 32],
        vec![],
    );
    let enc = inv(
        "nvme1n1p2",
        "u4",
        FilesystemKind::RusticFsEncrypted,
        true,
        [0x99; 32],
        vec![],
    );

    assert!(matches!(
        identify_target_installation(&[d1.clone(), d2], None, false).unwrap_err(),
        RescueError::AmbiguousDiskSelection { candidates, next_steps } if candidates.len() == 2 && !next_steps.is_empty()
    ));
    assert!(matches!(
        identify_target_installation(&[d1.clone(), ntfs], Some("nvme0n1p3"), false).unwrap_err(),
        RescueError::UnsupportedFilesystem { filesystem: FilesystemKind::Ntfs, next_steps, .. } if !next_steps.is_empty()
    ));
    assert!(matches!(
        identify_target_installation(&[enc], Some("nvme1n1p2"), false).unwrap_err(),
        RescueError::UnavailableCredentials { next_steps, .. } if !next_steps.is_empty()
    ));
    assert_eq!(
        identify_target_installation(&[d1], Some("nvme0n1p2"), false)
            .unwrap()
            .disk_id,
        "nvme0n1p2"
    );
}

#[test]
fn rescue_encrypted_unlock_verified_export_storage_memory_checks_and_redacted_bundle() {
    let salt = derive_vault_salt(b"rusticos-rescue-test-salt");
    let rounds = 16;
    let key = derive_passphrase_key("CorrectRescuePass!2026", &salt, rounds);
    let enc_dev = EncryptedBlockDevice::format(MemoryBlockDevice::new(280), &key, salt).unwrap();
    let logical = enc_dev.block_count();
    let mut enc_fs = RusticFs::format(enc_dev, logical).unwrap();
    write_live(
        &mut enc_fs,
        "/home/user/tax-2026.csv",
        b"year,amount\n2026,4200\n",
        1,
    );
    write_live(&mut enc_fs, "/boot/boot.cfg", b"CORRUPT\n", 1);
    let raw_enc = enc_fs.into_device().into_inner();

    let ep = inspect_block_device_readonly("nvme1n1p2", "u-enc", &raw_enc).unwrap();
    assert!(
        ep.filesystem == FilesystemKind::RusticFsEncrypted
            && ep.encrypted
            && ep.disk_byte_unchanged
    );
    assert!(matches!(
        unlock_encrypted_volume_readonly("nvme1n1p2", &raw_enc, None, Some(rounds)).err(),
        Some(RescueError::UnavailableCredentials { .. })
    ));
    assert!(matches!(
        unlock_encrypted_volume_readonly("nvme1n1p2", &raw_enc, Some("WrongPass"), Some(rounds))
            .err(),
        Some(RescueError::AuthenticationFailed { .. })
    ));

    let (ufs, info) = unlock_encrypted_volume_readonly(
        "nvme1n1p2",
        &raw_enc,
        Some("CorrectRescuePass!2026"),
        Some(rounds),
    )
    .unwrap();
    assert!(
        info.authenticated && info.raw_disk_unchanged && info.mount_mode == MountMode::ReadOnly
    );
    assert_eq!(
        read_str(&ufs, "/home/user/tax-2026.csv"),
        "year,amount\n2026,4200\n"
    );

    let (unboot_fs, _, _) = seed_unbootable();
    let mut usb = BTreeMap::new();
    let exp = export_files_verified_readonly(unboot_fs.device(), &["/home"], &mut usb).unwrap();
    assert!(
        exp.all_verified_byte_identical
            && exp.source_disk_unchanged
            && exp.exported_files.len() == 2
    );
    assert_eq!(
        usb.get("/export/home/user/thesis.txt").map(Vec::as_slice),
        Some(b"User thesis chapter 1 - irreplaceable data.\n".as_slice())
    );

    let (storage, mem) =
        run_memory_and_storage_checks(unboot_fs.device(), 16, EvidenceDomain::HostFixture).unwrap();
    assert!(storage.fsck_clean && storage.disk_byte_unchanged && storage.fsck_report.is_some());
    assert!(mem.passed && mem.errors_found == 0);

    let logs = [
        "boot check failed for /boot/boot.cfg",
        "leaked sk-prod-12345 ghp_leak999 Bearer secretJwt password=MyDiskPassword123 /vault/keys/master.key",
        "-----BEGIN PRIVATE KEY-----\nTOPSECRETKEYBYTES\n-----END PRIVATE KEY-----",
    ];
    let b = export_redacted_diagnostic_bundle(
        &RescueSession::new().version,
        &storage,
        &mem,
        &logs,
        &[],
    );
    assert!(b.secrets_verified_absent && b.redaction_count >= 5);
    for secret in [
        "sk-prod-12345",
        "ghp_leak999",
        "secretJwt",
        "MyDiskPassword123",
        "/vault/keys/master.key",
        "TOPSECRETKEYBYTES",
    ] {
        assert!(!b.bundle_text.contains(secret), "leaked: {secret}");
    }
}

#[test]
fn rescue_previewed_reversible_operations_dual_boot_preservation_and_usb_restart_journal() {
    let (mut fs, thesis_sha, efi_before) = seed_unbootable();
    let mut usb = BTreeMap::new();
    let bkp = export_files_verified_readonly(fs.device(), &["/home"], &mut usb)
        .unwrap()
        .to_backup_verification();
    let tgt = RescueTargetSelection {
        disk_id: "nvme0n1p2".into(),
        partition_uuid: "uuid-a".into(),
        installation_id: "rusticos-main".into(),
        expected_disk_digest: compute_device_digest(fs.device()).unwrap(),
    };
    let boot_pay = RescueOperationPayload::BootRepair {
        repaired_boot_cfg: "kernel=/boot/kernel.elf\ninit=/bin/supervisor.elf\n".into(),
        repaired_kernel_elf: Some(b"\x7fELF\x02\x01\x01\x00repaired-kernel".to_vec()),
    };

    let unv = BackupVerification {
        verified: false,
        exported_file_count: 0,
        manifest_digest: [0; 32],
    };
    assert_eq!(
        preview_rescue_plan(
            &fs,
            1,
            RescueOperationKind::BootRepair,
            tgt.clone(),
            unv,
            &boot_pay
        )
        .unwrap_err(),
        RescueError::BackupVerificationRequired
    );
    let bp = preview_rescue_plan(
        &fs,
        1,
        RescueOperationKind::BootRepair,
        tgt.clone(),
        bkp.clone(),
        &boot_pay,
    )
    .unwrap();
    assert!(bp.unrelated_boot_entries_preserved && bp.preserved_dual_boot_entries.len() == 2);

    let mut s = RescueSession::new();
    let none = RescueInterruptPoint::None;
    let mid = RescueInterruptPoint::MidWriteBeforeCommit;
    assert_eq!(
        exec_r(&mut s, &mut fs, &bp, &boot_pay, none, 10).unwrap_err(),
        RescueError::ReadOnlyWriteRefused
    );
    assert_eq!(
        s.authorize_write_mode(true, 900).unwrap_err(),
        RescueError::ExplicitTargetRequired
    );
    s.set_explicit_target(tgt.clone());
    assert_eq!(
        s.authorize_write_mode(true, 900).unwrap_err(),
        RescueError::BackupVerificationRequired
    );
    s.record_backup_verification(bkp.clone());
    assert_eq!(
        s.authorize_write_mode(true, 200).unwrap_err(),
        RescueError::PhysicalConfirmationRequired
    );
    assert_eq!(
        s.authorize_write_mode(true, 900).unwrap(),
        MountMode::AuthorizedReadWrite
    );

    // Interrupted repair -> persisted journal -> USB restart -> RollbackToSnapshot.
    let intr = exec_r(&mut s, &mut fs, &bp, &boot_pay, mid, 15).unwrap();
    assert!(intr.interrupted && !intr.committed);
    let j1 = s.journal.encode();
    let mut s1 = RescueSession::new();
    let rb = reconcile_after_usb_restart(
        &mut s1,
        &j1,
        &mut fs,
        RescueRecoveryAction::RollbackToSnapshot,
        None,
        20,
    )
    .unwrap();
    assert!(rb.rolled_back_cleanly && !rb.retried_and_committed && rb.fsck_clean);
    assert_eq!(read_str(&fs, "/boot/boot.cfg"), "CORRUPT_BOOT_CONFIG\n");

    // Re-interrupt -> USB restart -> RetryOperation commits cleanly!
    let t2 = RescueTargetSelection {
        expected_disk_digest: compute_device_digest(fs.device()).unwrap(),
        ..tgt.clone()
    };
    s1.set_explicit_target(t2.clone());
    s1.record_backup_verification(bkp.clone());
    s1.authorize_write_mode(true, 900).unwrap();
    let p_ret = preview_rescue_plan(
        &fs,
        2,
        RescueOperationKind::BootRepair,
        t2,
        bkp.clone(),
        &boot_pay,
    )
    .unwrap();
    exec_r(&mut s1, &mut fs, &p_ret, &boot_pay, mid, 25).unwrap();
    let j2 = s1.journal.encode();

    let mut s2 = RescueSession::new();
    s2.set_explicit_target(p_ret.target.clone());
    s2.record_backup_verification(bkp.clone());
    s2.authorize_write_mode(true, 900).unwrap();
    let ret = reconcile_after_usb_restart(
        &mut s2,
        &j2,
        &mut fs,
        RescueRecoveryAction::RetryOperation,
        Some((&p_ret, &boot_pay)),
        30,
    )
    .unwrap();
    assert!(
        ret.rolled_back_cleanly
            && ret.retried_and_committed
            && ret.fsck_clean
            && ret.unrelated_boot_entries_preserved
    );
    assert!(
        inspect_block_device_readonly("nvme0n1p2", "uuid-a", fs.device())
            .unwrap()
            .bootable
    );

    // Execute DriverDisablement, ConfigRestore, SlotRollback, ReinstallPreservingDocuments.
    let ops = [
        (
            3,
            RescueOperationKind::DriverDisablement,
            RescueOperationPayload::DriverDisablement {
                driver_name: "gpu-drv".into(),
                reason: "boot hang".into(),
            },
        ),
        (
            4,
            RescueOperationKind::ConfigRestore,
            RescueOperationPayload::ConfigRestore {
                target_path: "/etc/net/service.cfg".into(),
                restored_content:
                    b"bind_addr=127.0.0.1\nlisten_port=8080\ndns_port=5353\ntls_verify=true\n"
                        .to_vec(),
            },
        ),
        (
            5,
            RescueOperationKind::SlotRollback,
            RescueOperationPayload::SlotRollback {
                target_slot: "A".into(),
            },
        ),
        (
            6,
            RescueOperationKind::ReinstallPreservingDocuments,
            RescueOperationPayload::ReinstallPreservingDocuments {
                system_files: BTreeMap::from([(
                    "/bin/shell.elf".into(),
                    b"\x7fELF\x02\x01\x01\x00reinstalled-shell".to_vec(),
                )]),
            },
        ),
    ];
    for (id, kind, pay) in ops {
        let cur = RescueTargetSelection {
            expected_disk_digest: compute_device_digest(fs.device()).unwrap(),
            ..tgt.clone()
        };
        s2.set_explicit_target(cur.clone());
        let p = preview_rescue_plan(&fs, id, kind, cur, bkp.clone(), &pay).unwrap();
        let r = exec_r(&mut s2, &mut fs, &p, &pay, none, 40 + id).unwrap();
        assert!(
            r.committed
                && r.unrelated_boot_entries_preserved
                && r.user_documents_preserved
                && r.fsck_clean
        );
    }

    assert_eq!(
        read_str(&fs, "/boot/efi/entries.cfg").as_bytes(),
        efi_before.as_slice()
    );
    assert_eq!(
        sha256(read_str(&fs, "/home/user/thesis.txt").as_bytes()),
        thesis_sha
    );
    assert_eq!(
        read_str(&fs, "/boot/slot.cfg"),
        "active_slot=A\nrollback_by=rescue\n"
    );
    assert!(read_str(&fs, "/etc/sys/disabled-drivers.conf").contains("disable=gpu-drv"));

    // Negative: touching /home during ReinstallPreservingDocuments fails closed!
    let bad = RescueOperationPayload::ReinstallPreservingDocuments {
        system_files: BTreeMap::from([("/home/user/thesis.txt".into(), b"wiped".to_vec())]),
    };
    let cur = RescueTargetSelection {
        expected_disk_digest: compute_device_digest(fs.device()).unwrap(),
        ..tgt
    };
    assert!(matches!(
        preview_rescue_plan(
            &fs,
            99,
            RescueOperationKind::ReinstallPreservingDocuments,
            cur,
            bkp,
            &bad
        )
        .unwrap_err(),
        RescueError::UserDocumentPreservationViolation(_)
    ));
    let final_probe = inspect_block_device_readonly("nvme0n1p2", "uuid-a", fs.device()).unwrap();
    let non_r = final_probe
        .dual_boot_entries
        .iter()
        .filter(|e| !e.is_rusticos)
        .count();
    assert_eq!(non_r, 2);
}
