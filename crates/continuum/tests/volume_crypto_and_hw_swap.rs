// SPDX-License-Identifier: Apache-2.0
//! Real `RusticFs<EncryptedBlockDevice<MemoryBlockDevice>>` integration tests for
//! Wave 4 / M133 Part 1 (Issue `#288`, `ADR-0010`): Full-Volume Encryption multi-keyslot
//! header, zero-re-encrypt rotation & TPM re-enrollment, unavailable TPM fallback,
//! cancelled enrollment, interrupted migration LKG preservation, permanent data-loss
//! reporting, and guided HW-swap offline recovery rehearsal.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use rustic_continuum::rescue::ReadOnlyBlockDevice;
use rustic_continuum::volume_crypto::{
    CipherSuite, CoverageStatus, DataBoundaryInventory, DataBoundaryKind, EnrollmentDecision,
    HardwareIdentity, KdfAlgorithm, KeySlotKind, LiveMigrationConfig, LiveMigrationSession,
    MigrationInterruptPoint, MigrationStage, OfflineRecoveryKey, PERMISSIONS_MANIFEST_PATH,
    UnlockCredential, VOLUME_CRYPTO_SCHEMA_VERSION, VolumeCryptoError, VolumeEntryKind,
    VolumeHeader, capture_encrypted_volume_backup, compute_raw_device_digest,
    encode_permissions_manifest, format_encrypted_volume, open_encrypted_volume,
    parse_permissions_manifest, restore_backup_to_fresh_encrypted_volume,
    run_guided_hw_swap_rehearsal, run_guided_rehearsal_from_plaintext,
};
use rustic_crypto::sha256;
use rustic_rusticfs::{
    BlockDevice, EncryptedBlockDevice, FileKind, MemoryBlockDevice, RusticFs, TreePath, TreeRef,
};

fn live(path: &str) -> TreePath<'_> {
    TreePath::new(TreeRef::Live, path)
}

fn proceed(arming_elapsed_ms: u64) -> EnrollmentDecision {
    EnrollmentDecision::Proceed {
        hardware_confirmed: true,
        arming_elapsed_ms,
    }
}

fn write_live<D: BlockDevice>(fs: &mut RusticFs<D>, path: &str, data: &[u8], tick: u64) {
    if let Some((parent, _)) = path.rsplit_once('/')
        && !parent.is_empty()
    {
        let mut cur = String::new();
        for seg in parent.split('/').filter(|s| !s.is_empty()) {
            cur.push('/');
            cur.push_str(seg);
            if fs.lstat(live(&cur)).is_err() {
                fs.mkdir(live(&cur), tick).unwrap();
            }
        }
    }
    match fs.lstat(live(path)) {
        Ok(st) if st.kind == FileKind::File => fs.truncate(live(path), 0, tick).unwrap(),
        _ => {
            fs.create_file(live(path), tick).unwrap();
        }
    }
    if !data.is_empty() {
        fs.write_at(live(path), 0, data, tick).unwrap();
    }
}

fn seed_realistic_tree<D: BlockDevice>(fs: &mut RusticFs<D>) -> BTreeMap<String, u32> {
    write_live(
        fs,
        "/home/alice/thesis.md",
        b"# RusticOS Thesis\nDeterministic recovery without vendor lock-in.\n",
        1,
    );
    write_live(
        fs,
        "/home/alice/bin/backup.sh",
        b"#!/bin/sh\necho offline-verified\n",
        2,
    );
    write_live(
        fs,
        "/etc/app/private.cfg",
        b"mode=strict\nnetwork=offline\n",
        3,
    );
    write_live(
        fs,
        "/home/alice/binary.dat",
        &[0x00, 0xFF, 0xA5, 0x5A, 0xDE, 0xAD, 0xBE, 0xEF, 0x13, 0x37],
        4,
    );
    fs.symlink(
        live("/home/alice/latest-thesis.md"),
        "/home/alice/thesis.md",
        5,
    )
    .unwrap();

    let mut perms = BTreeMap::new();
    perms.insert("/etc/app/private.cfg".to_string(), 0o600);
    perms.insert("/home/alice/bin/backup.sh".to_string(), 0o755);
    perms.insert("/home/alice/thesis.md".to_string(), 0o640);
    perms.insert("/home/alice/binary.dat".to_string(), 0o644);
    write_live(
        fs,
        PERMISSIONS_MANIFEST_PATH,
        &encode_permissions_manifest(&perms),
        6,
    );
    fs.sync().unwrap();
    perms
}

fn sample_dek(seed: u8) -> [u8; 32] {
    sha256(&[seed, 0x42, 0x99, 0xF1])
}

fn sample_salt(seed: u8) -> [u8; 32] {
    sha256(&[0xAA, seed, 0x55, 0x11])
}

#[test]
fn data_boundary_inventory_separates_vault_from_fde_and_reports_honest_coverage() {
    let inv = DataBoundaryInventory::rustic_os_default();
    assert_eq!(inv.schema_version, VOLUME_CRYPTO_SCHEMA_VERSION);
    assert!(
        inv.clean_edition_offline_only
            && !inv.vendor_account_required
            && !inv.vendor_backdoor_present
    );
    assert!(inv.is_vault_separate_from_fde());

    for kind in [
        DataBoundaryKind::BootEsp,
        DataBoundaryKind::RootVolumeFde,
        DataBoundaryKind::HomeVolumeFde,
        DataBoundaryKind::VaultAndKeyring,
        DataBoundaryKind::Swap,
        DataBoundaryKind::Hibernation,
        DataBoundaryKind::AuditAndDiagnosticLogs,
        DataBoundaryKind::EncryptedBackups,
        DataBoundaryKind::OfflineRescueMedia,
    ] {
        assert!(inv.entry(kind).is_some(), "missing boundary {:?}", kind);
    }

    let vault = inv.entry(DataBoundaryKind::VaultAndKeyring).unwrap();
    assert!(vault.separate_from_fde && vault.confidentiality_covered_today);
    assert_eq!(vault.status, CoverageStatus::EncryptedAndImplemented);
    assert!(vault.paths_or_scope.iter().any(|p| p == "/vault"));
    assert!(vault.paths_or_scope.iter().any(|p| p == "service:keyring"));

    let root = inv.entry(DataBoundaryKind::RootVolumeFde).unwrap();
    assert!(!root.separate_from_fde);
    assert_eq!(
        root.status,
        CoverageStatus::Tier1ImplementedBootIntegrationPending
    );

    let boot = inv.entry(DataBoundaryKind::BootEsp).unwrap();
    assert_eq!(boot.status, CoverageStatus::IntegrityMeasuredUnencrypted);
    assert!(!boot.confidentiality_covered_today);

    assert_eq!(
        inv.entry(DataBoundaryKind::Swap).unwrap().status,
        CoverageStatus::NotImplementedPolicyReserved
    );
    assert_eq!(
        inv.entry(DataBoundaryKind::Hibernation).unwrap().status,
        CoverageStatus::NotImplementedPolicyReserved
    );

    let pending = inv.unencrypted_or_pending_boundaries();
    assert!(pending.contains(&DataBoundaryKind::BootEsp));
    assert!(pending.contains(&DataBoundaryKind::Swap));
    assert!(pending.contains(&DataBoundaryKind::Hibernation));
    assert!(!pending.contains(&DataBoundaryKind::VaultAndKeyring));
}

#[test]
fn offline_recovery_key_formatting_checksum_and_typo_rejection() {
    assert_eq!(
        OfflineRecoveryKey::from_bytes([0u8; 32]).unwrap_err(),
        VolumeCryptoError::EmptyCredential
    );

    let key = OfflineRecoveryKey::derive_from_entropy(b"hw-rng-entropy-sample-m133").unwrap();
    let formatted = key.to_formatted_string();
    assert!(formatted.starts_with("RUSTIC-REC1-"));

    let parsed =
        OfflineRecoveryKey::parse_formatted(&format!("  {}  ", formatted.to_lowercase())).unwrap();
    assert_eq!(parsed, key);

    let mut typo = formatted.into_bytes();
    let idx = "RUSTIC-REC1-".len();
    typo[idx] = if typo[idx] == b'0' { b'1' } else { b'0' };
    assert_eq!(
        OfflineRecoveryKey::parse_formatted(&String::from_utf8(typo).unwrap()).unwrap_err(),
        VolumeCryptoError::RecoveryKeyChecksumMismatch
    );
    assert_eq!(
        OfflineRecoveryKey::parse_formatted("BAD-PREFIX-1234").unwrap_err(),
        VolumeCryptoError::MalformedRecoveryKey
    );
    assert_eq!(
        OfflineRecoveryKey::parse_formatted("RUSTIC-REC1-ABCD").unwrap_err(),
        VolumeCryptoError::MalformedRecoveryKey
    );
}

#[test]
fn multi_keyslot_rotation_and_tpm_reenrollment_require_zero_volume_reencryption() {
    let dek = sample_dek(1);
    let vol_salt = sample_salt(1);
    let rec_key = OfflineRecoveryKey::derive_from_entropy(b"rec-seed-rotation").unwrap();
    let old_hw = HardwareIdentity::with_tpm("board-alpha-01", sha256(b"pcr0-board-alpha"));
    let new_hw = HardwareIdentity::with_tpm("board-beta-99", sha256(b"pcr0-board-beta"));

    let (mut fs, mut header) = format_encrypted_volume(
        "vol-root-alpha",
        MemoryBlockDevice::new(384),
        dek,
        vol_salt,
        "initial-passphrase-2026",
        16,
        &rec_key,
        10,
    )
    .unwrap();
    assert_eq!(header.cipher_suite, CipherSuite::ChaCha20Poly1305);
    seed_realistic_tree(&mut fs);
    let raw_dev = fs.into_device().into_inner();
    let raw_digest_initial = compute_raw_device_digest(&raw_dev).unwrap();

    let old_tpm_slot = header
        .enroll_tpm_slot(
            UnlockCredential::Passphrase("initial-passphrase-2026"),
            &old_hw,
            None,
            11,
        )
        .unwrap();
    assert!(
        header
            .slot_ids_of_kind(KeySlotKind::Tpm2Pcr0Sealed)
            .contains(&old_tpm_slot)
    );

    // Binary codec round-trip + fail-closed tamper & unimplemented KDF checks.
    assert_eq!(VolumeHeader::decode(&header.encode()).unwrap(), header);

    let mut bad_mac = header.clone();
    bad_mac.header_mac[0] ^= 0xFF;
    assert_eq!(
        bad_mac
            .unlock(UnlockCredential::Passphrase("initial-passphrase-2026"))
            .unwrap_err(),
        VolumeCryptoError::HeaderAuthenticationFailed
    );

    let mut bad_gen = header.clone();
    bad_gen.header_generation += 77;
    assert_eq!(
        bad_gen
            .unlock(UnlockCredential::Passphrase("initial-passphrase-2026"))
            .unwrap_err(),
        VolumeCryptoError::HeaderAuthenticationFailed
    );

    let mut future_kdf = header.clone();
    future_kdf.slots[0].kdf = KdfAlgorithm::Argon2idPlanned;
    assert_eq!(
        VolumeHeader::decode(&future_kdf.encode()).unwrap_err(),
        VolumeCryptoError::UnsupportedKdfAlgorithm
    );

    // 1. Passphrase rotation preserves identical DEK & volume_salt -> ZERO re-encryption.
    let orig_fp = header.dek_fingerprint;
    let new_pass_slot = header
        .rotate_passphrase(
            UnlockCredential::Passphrase("initial-passphrase-2026"),
            "rotated-passphrase-2027!",
            24,
            12,
        )
        .unwrap();
    assert_eq!(
        (header.dek_fingerprint, header.volume_salt),
        (orig_fp, vol_salt)
    );
    assert!(
        header
            .slot_ids_of_kind(KeySlotKind::Passphrase)
            .contains(&new_pass_slot)
    );
    assert_eq!(
        header
            .unlock(UnlockCredential::Passphrase("initial-passphrase-2026"))
            .unwrap_err(),
        VolumeCryptoError::AuthenticationFailed
    );

    let (fs_rot, rot_rec) = open_encrypted_volume(
        &header,
        ReadOnlyBlockDevice::new(&raw_dev),
        UnlockCredential::Passphrase("rotated-passphrase-2027!"),
    )
    .unwrap();
    assert_eq!(rot_rec.dek_fingerprint, orig_fp);
    assert!(fs_rot.fsck().is_ok());
    assert_eq!(
        fs_rot.read_all(live("/home/alice/thesis.md")).unwrap(),
        b"# RusticOS Thesis\nDeterministic recovery without vendor lock-in.\n"
    );
    drop(fs_rot);
    assert_eq!(
        compute_raw_device_digest(&raw_dev).unwrap(),
        raw_digest_initial
    );

    // 2. Recovery key rotation preserves DEK -> old key rejected, new key unlocks untouched volume.
    let rec_key_2 = OfflineRecoveryKey::derive_from_entropy(b"rec-seed-rotation-v2").unwrap();
    header
        .rotate_recovery_key(
            UnlockCredential::OfflineRecoveryKey(&rec_key),
            &rec_key_2,
            13,
        )
        .unwrap();
    assert_eq!(
        header
            .unlock(UnlockCredential::OfflineRecoveryKey(&rec_key))
            .unwrap_err(),
        VolumeCryptoError::AuthenticationFailed
    );
    assert_eq!(
        header
            .unlock(UnlockCredential::OfflineRecoveryKey(&rec_key_2))
            .unwrap()
            .dek_fingerprint,
        orig_fp
    );

    // 3. Motherboard swap -> old TPM rejected, fallback succeeds, new TPM re-enrolled with ZERO re-encryption.
    let tpm_err = header
        .unlock(UnlockCredential::Tpm2Pcr0 {
            hw: &new_hw,
            pin: None,
        })
        .unwrap_err();
    assert!(matches!(
        tpm_err,
        VolumeCryptoError::TpmPcr0Mismatch {
            ref expected_board_id,
            ref actual_board_id,
            ref fallback_slots,
        } if expected_board_id == "board-alpha-01" && actual_board_id == "board-beta-99" && fallback_slots.len() == 2
    ));

    let (fb_rec, fb_reason) = header
        .unlock_with_fallback(
            UnlockCredential::Tpm2Pcr0 {
                hw: &new_hw,
                pin: None,
            },
            Some(UnlockCredential::OfflineRecoveryKey(&rec_key_2)),
        )
        .unwrap();
    assert_eq!(fb_rec.matched_kind, KeySlotKind::OfflineRecoveryKey);
    assert!(matches!(
        fb_reason,
        Some(VolumeCryptoError::TpmPcr0Mismatch { .. })
    ));

    header
        .enroll_tpm_slot(
            UnlockCredential::OfflineRecoveryKey(&rec_key_2),
            &new_hw,
            None,
            14,
        )
        .unwrap();
    assert!(matches!(
        header.unlock(UnlockCredential::Tpm2Pcr0 {
            hw: &old_hw,
            pin: None
        }),
        Err(VolumeCryptoError::TpmPcr0Mismatch { .. })
    ));

    let (fs_new_tpm, new_tpm_rec) = open_encrypted_volume(
        &header,
        ReadOnlyBlockDevice::new(&raw_dev),
        UnlockCredential::Tpm2Pcr0 {
            hw: &new_hw,
            pin: None,
        },
    )
    .unwrap();
    assert_eq!(new_tpm_rec.matched_kind, KeySlotKind::Tpm2Pcr0Sealed);
    assert!(fs_new_tpm.fsck().is_ok());
    drop(fs_new_tpm);
    assert_eq!(
        compute_raw_device_digest(&raw_dev).unwrap(),
        raw_digest_initial
    );

    // 4. Revoking the last hardware-independent recovery path must fail closed.
    let pass_id = header.slot_ids_of_kind(KeySlotKind::Passphrase)[0];
    header
        .revoke_slot(UnlockCredential::OfflineRecoveryKey(&rec_key_2), pass_id)
        .unwrap();
    let rec_id = header.slot_ids_of_kind(KeySlotKind::OfflineRecoveryKey)[0];
    assert_eq!(
        header
            .revoke_slot(UnlockCredential::OfflineRecoveryKey(&rec_key_2), rec_id)
            .unwrap_err(),
        VolumeCryptoError::CannotRevokeLastRecoveryPath
    );
}

#[test]
fn unavailable_tpm_falls_back_cleanly_without_data_loss() {
    let rec_key = OfflineRecoveryKey::derive_from_entropy(b"no-tpm-rec-seed").unwrap();
    let no_tpm_hw = HardwareIdentity::without_tpm("legacy-board-no-tpm");

    let (mut fs, mut header) = format_encrypted_volume(
        "vol-no-tpm",
        MemoryBlockDevice::new(384),
        sample_dek(2),
        sample_salt(2),
        "offline-passphrase",
        12,
        &rec_key,
        20,
    )
    .unwrap();
    write_live(&mut fs, "/home/user/notes.txt", b"safe without TPM\n", 1);
    fs.sync().unwrap();
    let raw_dev = fs.into_device().into_inner();
    let raw_digest = compute_raw_device_digest(&raw_dev).unwrap();

    let header_before = header.clone();
    let err = header
        .enroll_tpm_slot(
            UnlockCredential::Passphrase("offline-passphrase"),
            &no_tpm_hw,
            None,
            21,
        )
        .unwrap_err();
    assert!(
        matches!(err, VolumeCryptoError::TpmUnavailable { ref fallback_slots } if fallback_slots.len() == 2)
    );
    assert_eq!(header, header_before);

    let (receipt, reason) = header
        .unlock_with_fallback(
            UnlockCredential::Tpm2Pcr0 {
                hw: &no_tpm_hw,
                pin: None,
            },
            Some(UnlockCredential::Passphrase("offline-passphrase")),
        )
        .unwrap();
    assert_eq!(receipt.matched_kind, KeySlotKind::Passphrase);
    assert!(matches!(
        reason,
        Some(VolumeCryptoError::TpmUnavailable { .. })
    ));

    let (ro_fs, _) = open_encrypted_volume(
        &header,
        ReadOnlyBlockDevice::new(&raw_dev),
        UnlockCredential::OfflineRecoveryKey(&rec_key),
    )
    .unwrap();
    assert!(ro_fs.fsck().is_ok());
    assert_eq!(
        ro_fs.read_all(live("/home/user/notes.txt")).unwrap(),
        b"safe without TPM\n"
    );
    drop(ro_fs);
    assert_eq!(compute_raw_device_digest(&raw_dev).unwrap(), raw_digest);
}

#[test]
fn real_rusticfs_hw_swap_offline_recovery_rehearsal_verifies_fsck_files_and_permissions() {
    let rec_key = OfflineRecoveryKey::derive_from_entropy(b"hw-swap-recovery-seed").unwrap();
    let printed_rec_key = rec_key.to_formatted_string();
    let old_hw = HardwareIdentity::with_tpm("mb-orig-x13", sha256(b"pcr0-orig-x13"));
    let new_hw = HardwareIdentity::with_tpm("mb-replacement-t14", sha256(b"pcr0-repl-t14"));

    let (mut fs, mut source_header) = format_encrypted_volume(
        "vol-workstation-home",
        MemoryBlockDevice::new(512),
        sample_dek(3),
        sample_salt(3),
        "workstation-pass-99",
        16,
        &rec_key,
        30,
    )
    .unwrap();
    let expected_perms = seed_realistic_tree(&mut fs);
    let source_raw_dev = fs.into_device().into_inner();
    source_header
        .enroll_tpm_slot(
            UnlockCredential::Passphrase("workstation-pass-99"),
            &old_hw,
            None,
            31,
        )
        .unwrap();
    let pre_source_digest = compute_raw_device_digest(&source_raw_dev).unwrap();

    let parsed_rec = OfflineRecoveryKey::parse_formatted(&printed_rec_key).unwrap();
    let (restored_raw_dev, restored_header, receipt) = run_guided_hw_swap_rehearsal(
        &source_header,
        &source_raw_dev,
        &old_hw,
        &new_hw,
        &parsed_rec,
        512,
        40,
    )
    .unwrap();

    assert_eq!(receipt.schema_version, VOLUME_CRYPTO_SCHEMA_VERSION);
    assert!(
        receipt.passed
            && receipt.old_tpm_rejected_on_new_hw
            && !receipt.fallback_slots_reported.is_empty()
    );
    assert!(
        receipt.offline_recovery_succeeded && !receipt.vendor_account_used && receipt.offline_only
    );
    assert!(
        receipt.fsck_clean && receipt.all_files_byte_identical && receipt.all_permissions_identical
    );
    assert!(receipt.new_tpm_re_enrolled && receipt.new_tpm_unlock_verified);
    assert_eq!(
        (receipt.old_board_id.as_str(), receipt.new_board_id.as_str()),
        ("mb-orig-x13", "mb-replacement-t14")
    );
    assert_eq!(
        compute_raw_device_digest(&source_raw_dev).unwrap(),
        pre_source_digest
    );

    // Independently mount restored encrypted RusticFS via new board's TPM and verify bytes + modes + perms.
    let (restored_fs, tpm_unlock) = open_encrypted_volume(
        &restored_header,
        ReadOnlyBlockDevice::new(&restored_raw_dev),
        UnlockCredential::Tpm2Pcr0 {
            hw: &new_hw,
            pin: None,
        },
    )
    .unwrap();
    assert_eq!(tpm_unlock.matched_kind, KeySlotKind::Tpm2Pcr0Sealed);
    assert!(restored_fs.fsck().is_ok());
    assert_eq!(
        restored_fs.read_all(live("/home/alice/thesis.md")).unwrap(),
        b"# RusticOS Thesis\nDeterministic recovery without vendor lock-in.\n"
    );
    assert_eq!(
        restored_fs
            .read_all(live("/home/alice/binary.dat"))
            .unwrap(),
        &[0x00, 0xFF, 0xA5, 0x5A, 0xDE, 0xAD, 0xBE, 0xEF, 0x13, 0x37]
    );
    assert_eq!(
        restored_fs
            .readlink(live("/home/alice/latest-thesis.md"))
            .unwrap(),
        "/home/alice/thesis.md"
    );
    assert_eq!(
        restored_fs
            .lstat(live("/home/alice/thesis.md"))
            .unwrap()
            .mode,
        0o644
    );
    assert_eq!(restored_fs.lstat(live("/home/alice")).unwrap().mode, 0o755);
    assert_eq!(
        restored_fs
            .lstat(live("/home/alice/latest-thesis.md"))
            .unwrap()
            .mode,
        0o777
    );

    let restored_perms = parse_permissions_manifest(
        &restored_fs
            .read_all(live(PERMISSIONS_MANIFEST_PATH))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(restored_perms, expected_perms);

    let priv_meta = receipt
        .restore_verification
        .verified_entries
        .iter()
        .find(|e| e.path == "/etc/app/private.cfg")
        .unwrap();
    assert_eq!(
        (priv_meta.kind, priv_meta.logical_permissions),
        (VolumeEntryKind::File, 0o600)
    );

    // Tampered backup ciphertext must fail closed before writing a target volume.
    let mut backup = capture_encrypted_volume_backup(
        &source_header,
        &source_raw_dev,
        UnlockCredential::OfflineRecoveryKey(&parsed_rec),
        sample_salt(99),
        [0x77u8; 12],
    )
    .unwrap();
    backup.ciphertext[0] ^= 0x01;
    let err = restore_backup_to_fresh_encrypted_volume(
        &backup,
        UnlockCredential::OfflineRecoveryKey(&parsed_rec),
        &new_hw,
        512,
        "tampered-restore",
        sample_dek(88),
        sample_salt(88),
        "p",
        4,
        &parsed_rec,
        false,
        45,
    )
    .unwrap_err();
    assert!(matches!(err, VolumeCryptoError::BackupIntegrityMismatch(_)));
}

#[test]
fn live_migration_enforces_rehearsal_handles_cancel_and_preserves_lkg_across_all_interrupts() {
    let mut lkg_fs = RusticFs::format(MemoryBlockDevice::new(384), 384).unwrap();
    let expected_perms = seed_realistic_tree(&mut lkg_fs);
    let lkg_dev = lkg_fs.into_device();
    let lkg_digest_before = compute_raw_device_digest(&lkg_dev).unwrap();

    let rec_key = OfflineRecoveryKey::derive_from_entropy(b"live-migration-rec-seed").unwrap();
    let old_hw = HardwareIdentity::with_tpm("mb-lkg-old", sha256(b"pcr0-lkg-old"));
    let new_hw = HardwareIdentity::with_tpm("mb-lkg-new", sha256(b"pcr0-lkg-new"));
    let no_tpm_hw = HardwareIdentity::without_tpm("mb-lkg-no-tpm");

    let config = LiveMigrationConfig {
        volume_id: "vol-root-live".to_string(),
        target_phys_blocks: 512,
        dek: sample_dek(50),
        volume_salt: sample_salt(50),
        passphrase: "migration-passphrase!".to_string(),
        passphrase_rounds: 16,
        recovery_key: rec_key.clone(),
        optional_tpm: Some((no_tpm_hw, None)),
        epoch: 100,
    };

    // 1. Live migration blocked before rehearsal completes.
    let mut session = LiveMigrationSession::new();
    assert_eq!(
        session
            .execute_plaintext_to_encrypted(
                &lkg_dev,
                &config,
                proceed(900),
                MigrationInterruptPoint::None
            )
            .unwrap_err(),
        VolumeCryptoError::RehearsalRequiredBeforeMigration
    );
    assert_eq!(
        compute_raw_device_digest(&lkg_dev).unwrap(),
        lkg_digest_before
    );

    // 2. Guided disposable rehearsal passes without mutating plaintext LKG.
    let rehearsal = run_guided_rehearsal_from_plaintext(
        "vol-root-live",
        &lkg_dev,
        &old_hw,
        &new_hw,
        "rehearsal-pass",
        8,
        &rec_key,
        512,
        90,
    )
    .unwrap();
    assert!(rehearsal.passed);
    assert_eq!(
        compute_raw_device_digest(&lkg_dev).unwrap(),
        lkg_digest_before
    );

    // 3. Cancelled enrollment leaves existing LKG volume untouched.
    let mut cancel_s = LiveMigrationSession::new();
    cancel_s
        .attach_verified_rehearsal(rehearsal.clone())
        .unwrap();
    assert_eq!(
        cancel_s
            .execute_plaintext_to_encrypted(
                &lkg_dev,
                &config,
                EnrollmentDecision::Cancel,
                MigrationInterruptPoint::None
            )
            .unwrap_err(),
        VolumeCryptoError::EnrollmentCancelled
    );
    assert_eq!(cancel_s.stage(), MigrationStage::Cancelled);
    assert!(cancel_s.last_lkg_preserved());
    assert_eq!(
        compute_raw_device_digest(&lkg_dev).unwrap(),
        lkg_digest_before
    );

    // 4. Insufficient ADR-0007 arming delay (< 800 ms) rejected without touching LKG.
    let mut confirm_s = LiveMigrationSession::new();
    confirm_s
        .attach_verified_rehearsal(rehearsal.clone())
        .unwrap();
    assert_eq!(
        confirm_s
            .execute_plaintext_to_encrypted(
                &lkg_dev,
                &config,
                proceed(400),
                MigrationInterruptPoint::None
            )
            .unwrap_err(),
        VolumeCryptoError::PhysicalConfirmationRequired
    );
    assert_eq!(
        compute_raw_device_digest(&lkg_dev).unwrap(),
        lkg_digest_before
    );

    // 5. Interrupted migration across BeforeCopy, DuringCopy, and BeforeHeaderFlip preserves LKG.
    for point in [
        MigrationInterruptPoint::BeforeCopy,
        MigrationInterruptPoint::DuringCopy,
        MigrationInterruptPoint::BeforeHeaderFlip,
    ] {
        let mut intr_s = LiveMigrationSession::new();
        intr_s.attach_verified_rehearsal(rehearsal.clone()).unwrap();
        let err = intr_s
            .execute_plaintext_to_encrypted(&lkg_dev, &config, proceed(850), point)
            .unwrap_err();
        assert_eq!(
            err,
            VolumeCryptoError::MigrationInterrupted {
                stage: point,
                lkg_preserved: true,
                lkg_digest: lkg_digest_before,
            }
        );
        assert_eq!(intr_s.stage(), MigrationStage::RolledBackPreservingLkg);
        assert!(intr_s.last_lkg_preserved());
        assert_eq!(
            compute_raw_device_digest(&lkg_dev).unwrap(),
            lkg_digest_before
        );

        let lkg_check = RusticFs::mount(ReadOnlyBlockDevice::new(&lkg_dev)).unwrap();
        assert!(lkg_check.fsck().is_ok());
        assert_eq!(
            lkg_check.read_all(live("/etc/app/private.cfg")).unwrap(),
            b"mode=strict\nnetwork=offline\n"
        );
    }

    // 6. Full migration completes cleanly with unavailable TPM fallback & verified parity.
    let mut ok_s = LiveMigrationSession::new();
    ok_s.attach_verified_rehearsal(rehearsal).unwrap();
    let outcome = ok_s
        .execute_plaintext_to_encrypted(
            &lkg_dev,
            &config,
            proceed(900),
            MigrationInterruptPoint::None,
        )
        .unwrap();
    assert_eq!(
        (outcome.schema_version.as_str(), outcome.stage),
        (VOLUME_CRYPTO_SCHEMA_VERSION, MigrationStage::Completed)
    );
    assert!(outcome.rehearsal_verified && outcome.lkg_preserved && outcome.fsck_clean);
    assert_eq!(
        (outcome.lkg_digest_before, outcome.lkg_digest_after),
        (lkg_digest_before, lkg_digest_before)
    );
    assert!(!outcome.tpm_enrolled && outcome.tpm_fallback_notice.is_some());

    let (migrated_fs, _) = open_encrypted_volume(
        &outcome.encrypted_header,
        ReadOnlyBlockDevice::new(&outcome.encrypted_target_device),
        UnlockCredential::OfflineRecoveryKey(&rec_key),
    )
    .unwrap();
    assert!(migrated_fs.fsck().is_ok());
    let migrated_perms = parse_permissions_manifest(
        &migrated_fs
            .read_all(live(PERMISSIONS_MANIFEST_PATH))
            .unwrap(),
    )
    .unwrap();
    assert_eq!(migrated_perms, expected_perms);
}

#[test]
fn all_recovery_methods_lost_reports_honest_permanent_data_loss_with_zero_backdoor() {
    let true_rec = OfflineRecoveryKey::derive_from_entropy(b"true-recovery-secret").unwrap();
    let wrong_rec = OfflineRecoveryKey::derive_from_entropy(b"wrong-recovery-guess").unwrap();
    let old_hw = HardwareIdentity::with_tpm("mb-lost-orig", sha256(b"pcr0-lost-orig"));
    let repl_hw = HardwareIdentity::with_tpm("mb-lost-repl", sha256(b"pcr0-lost-repl"));

    let (mut fs, mut header) = format_encrypted_volume(
        "vol-zero-backdoor",
        MemoryBlockDevice::new(384),
        sample_dek(7),
        sample_salt(7),
        "forgotten-passphrase",
        12,
        &true_rec,
        70,
    )
    .unwrap();
    write_live(&mut fs, "/home/alice/secret.txt", b"irreplaceable\n", 1);
    fs.sync().unwrap();
    let raw_dev = fs.into_device().into_inner();
    header
        .enroll_tpm_slot(
            UnlockCredential::Passphrase("forgotten-passphrase"),
            &old_hw,
            None,
            71,
        )
        .unwrap();

    let err = header
        .attempt_unlock_all_known(
            Some((&repl_hw, None)),
            Some("wrong-passphrase"),
            Some(&wrong_rec),
        )
        .unwrap_err();
    match err {
        VolumeCryptoError::AllRecoveryMethodsLostPermanentDataLoss {
            ref volume_id,
            ref notice,
        } => {
            assert_eq!(volume_id, "vol-zero-backdoor");
            assert!(notice.contains("zero vendor account"));
            assert!(notice.contains("zero recovery backdoor"));
            assert!(notice.contains("permanent"));
        }
        other => panic!("expected AllRecoveryMethodsLostPermanentDataLoss, got {other:?}"),
    }
    assert_eq!(
        err.code(),
        "volume_crypto_all_recovery_methods_lost_permanent_data_loss"
    );

    assert!(EncryptedBlockDevice::open(ReadOnlyBlockDevice::new(&raw_dev), &[0u8; 32]).is_err());
    assert!(
        EncryptedBlockDevice::open(
            ReadOnlyBlockDevice::new(&raw_dev),
            &sha256(b"vendor-master-backdoor-does-not-exist"),
        )
        .is_err()
    );
}
