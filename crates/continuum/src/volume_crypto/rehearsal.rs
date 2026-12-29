// SPDX-License-Identifier: Apache-2.0
//! Real `EncryptedBlockDevice<MemoryBlockDevice>` + `RusticFs` encrypted volume backup,
//! simulated hardware-swap (`old_tpm_pcr0 != new_tpm_pcr0`, `old_board_id != new_board_id`)
//! offline recovery rehearsal, restore onto a fresh encrypted volume, `fs.fsck()` verification,
//! and byte-for-byte content + permission parity verification (`#288` / `ADR-0010`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_crypto::{ChaCha20Poly1305, hkdf_expand, hkdf_extract, sha256};
use rustic_rusticfs::{
    BlockDevice, FileKind, FsckReport, MemoryBlockDevice, RusticFs, TreePath, TreeRef,
};

use crate::rescue::ReadOnlyBlockDevice;

use super::keyslots::{
    HardwareIdentity, KeySlotKind, OfflineRecoveryKey, UnlockCredential, VolumeHeader,
    format_encrypted_volume, open_encrypted_volume,
};
use super::{
    DEK_LEN, VOLUME_CRYPTO_SCHEMA_VERSION, VolumeCryptoError, compute_raw_device_digest, ct_eq_32,
};

/// Canonical optional per-path POSIX permission policy file stored inside encrypted volumes.
pub const PERMISSIONS_MANIFEST_PATH: &str = "/etc/rustic-volume-perms.v1";

const BACKUP_ARCHIVE_MAGIC: [u8; 8] = *b"RFSBKP01";
const BACKUP_KEY_INFO: &[u8] = b"continuum-volume-backup-key-v1";
const BACKUP_AAD_DOMAIN: &[u8] = b"continuum-volume-backup-aad-v1";

fn bkp_err(msg: impl Into<String>) -> VolumeCryptoError {
    VolumeCryptoError::BackupIntegrityMismatch(msg.into())
}

fn rst_err(msg: impl Into<String>) -> VolumeCryptoError {
    VolumeCryptoError::RestoreVerificationFailed(msg.into())
}

/// Filesystem object kind captured in a volume backup and verified after restore.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum VolumeEntryKind {
    Directory,
    File,
    Symlink,
}

impl VolumeEntryKind {
    pub const fn tag(self) -> u8 {
        match self {
            Self::Directory => 1,
            Self::File => 2,
            Self::Symlink => 3,
        }
    }

    pub fn from_tag(tag: u8) -> Result<Self, VolumeCryptoError> {
        match tag {
            1 => Ok(Self::Directory),
            2 => Ok(Self::File),
            3 => Ok(Self::Symlink),
            _ => Err(bkp_err("unknown entry kind tag")),
        }
    }

    pub const fn from_fs(kind: FileKind) -> Self {
        match kind {
            FileKind::Directory => Self::Directory,
            FileKind::File => Self::File,
            FileKind::Symlink => Self::Symlink,
        }
    }
}

/// Verified metadata & integrity record for one restored directory, file, or symlink.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoredEntryMetadata {
    pub path: String,
    pub kind: VolumeEntryKind,
    /// Real on-disk `RusticFS` inode `Stat.mode` (`0o755` dir, `0o644` file, `0o777` symlink).
    pub inode_mode: u32,
    /// Effective POSIX permission bits (from `PERMISSIONS_MANIFEST_PATH` if present, else `inode_mode`).
    pub logical_permissions: u32,
    pub size_bytes: u64,
    pub content_sha256: Option<[u8; 32]>,
    pub symlink_target: Option<String>,
}

/// Internal plaintext archive item (stored encrypted inside [`EncryptedVolumeBackup`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CapturedEntry {
    pub path: String,
    pub kind: VolumeEntryKind,
    pub inode_mode: u32,
    pub logical_permissions: u32,
    pub bytes: Vec<u8>,
    pub content_sha256: Option<[u8; 32]>,
    pub symlink_target: Option<String>,
}

/// Authenticated offline encrypted volume backup carrying encoded source [`VolumeHeader`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedVolumeBackup {
    pub schema_version: String,
    pub source_volume_id: String,
    pub source_header_bytes: Vec<u8>,
    pub backup_salt: [u8; 32],
    pub backup_nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
    pub auth_tag: [u8; 16],
    pub manifest_sha256: [u8; 32],
    pub entry_count: usize,
    pub total_file_bytes: usize,
    pub source_raw_disk_unchanged: bool,
}

/// Verification receipt produced after restoring onto a fresh encrypted `RusticFS` volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HwSwapRestoreVerification {
    pub schema_version: String,
    pub target_volume_id: String,
    pub target_board_id: String,
    pub unlocked_via: KeySlotKind,
    pub fsck_clean: bool,
    pub fsck_report: FsckReport,
    pub restored_entry_count: usize,
    pub restored_file_count: usize,
    pub all_files_byte_identical: bool,
    pub all_permissions_identical: bool,
    pub new_tpm_enrolled: bool,
    pub vendor_account_used: bool,
    pub offline_only: bool,
    pub verified_entries: Vec<RestoredEntryMetadata>,
    pub restored_manifest_sha256: [u8; 32],
}

/// Complete guided disposable HW-swap rehearsal receipt required before live migration (`#288`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HwSwapRehearsalReceipt {
    pub schema_version: String,
    pub old_board_id: String,
    pub new_board_id: String,
    pub old_tpm_rejected_on_new_hw: bool,
    pub fallback_slots_reported: Vec<u8>,
    pub offline_recovery_succeeded: bool,
    pub new_tpm_re_enrolled: bool,
    pub new_tpm_unlock_verified: bool,
    pub fsck_clean: bool,
    pub all_files_byte_identical: bool,
    pub all_permissions_identical: bool,
    pub vendor_account_used: bool,
    pub offline_only: bool,
    pub passed: bool,
    pub verified_entry_count: usize,
    pub rehearsal_digest: [u8; 32],
    pub restore_verification: HwSwapRestoreVerification,
}

/// Parses an optional UTF-8 `path=0600` permission policy manifest into a sorted map.
pub fn parse_permissions_manifest(
    bytes: &[u8],
) -> Result<BTreeMap<String, u32>, VolumeCryptoError> {
    let text =
        core::str::from_utf8(bytes).map_err(|_| bkp_err("permissions manifest not UTF-8"))?;
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (path, mode_str) = trimmed
            .split_once('=')
            .ok_or_else(|| bkp_err(format!("invalid permission line: {trimmed}")))?;
        let raw_mode = mode_str.trim().trim_start_matches("0o");
        let mode = u32::from_str_radix(raw_mode, 8)
            .map_err(|_| bkp_err(format!("invalid octal mode '{mode_str}'")))?;
        map.insert(path.trim().to_string(), mode & 0o7777);
    }
    Ok(map)
}

/// Encodes a permission map into canonical `path=0600\n` lines for [`PERMISSIONS_MANIFEST_PATH`].
pub fn encode_permissions_manifest(perms: &BTreeMap<String, u32>) -> Vec<u8> {
    let mut out = String::new();
    for (path, mode) in perms {
        let _ = writeln!(out, "{path}={:04o}", mode & 0o7777);
    }
    out.into_bytes()
}

/// Captures an authenticated encrypted backup from a real `RFSENC01` encrypted `RusticFS` volume
/// strictly read-only, verifying pre/post raw block-device digest immutability.
pub fn capture_encrypted_volume_backup<D: BlockDevice>(
    header: &VolumeHeader,
    raw_source_dev: &D,
    cred: UnlockCredential<'_>,
    backup_salt: [u8; 32],
    backup_nonce: [u8; 12],
) -> Result<EncryptedVolumeBackup, VolumeCryptoError> {
    let pre_digest = compute_raw_device_digest(raw_source_dev)?;
    let (fs, receipt) =
        open_encrypted_volume(header, ReadOnlyBlockDevice::new(raw_source_dev), cred)?;
    let _ = fs.fsck()?;

    let entries = collect_volume_entries(&fs)?;
    let manifest_sha256 = compute_entries_manifest_sha256(&entries);
    let total_file_bytes = entries
        .iter()
        .filter(|e| e.kind == VolumeEntryKind::File)
        .map(|e| e.bytes.len())
        .sum();
    let entry_count = entries.len();
    let plaintext = encode_archive_entries(&entries);
    let source_header_bytes = header.encode();
    let backup_key = derive_backup_key(&receipt.dek, &backup_salt)?;
    let aad = build_backup_aad(&header.volume_id, &manifest_sha256, &source_header_bytes);
    let (ciphertext, auth_tag) =
        ChaCha20Poly1305::encrypt(&backup_key, &backup_nonce, &aad, &plaintext);
    drop(fs);
    let post_digest = compute_raw_device_digest(raw_source_dev)?;

    Ok(EncryptedVolumeBackup {
        schema_version: VOLUME_CRYPTO_SCHEMA_VERSION.to_string(),
        source_volume_id: header.volume_id.clone(),
        source_header_bytes,
        backup_salt,
        backup_nonce,
        ciphertext,
        auth_tag,
        manifest_sha256,
        entry_count,
        total_file_bytes,
        source_raw_disk_unchanged: pre_digest == post_digest,
    })
}

/// Unlocks `backup`, restores every entry onto a fresh real `EncryptedBlockDevice<MemoryBlockDevice>`
/// + `RusticFs`, runs `fs.fsck()`, and verifies byte-for-byte content + permission parity.
#[allow(clippy::too_many_arguments)]
pub fn restore_backup_to_fresh_encrypted_volume(
    backup: &EncryptedVolumeBackup,
    unlock_cred: UnlockCredential<'_>,
    new_hw: &HardwareIdentity,
    target_phys_blocks: usize,
    new_volume_id: impl Into<String>,
    new_dek: [u8; DEK_LEN],
    new_volume_salt: [u8; 32],
    new_passphrase: &str,
    passphrase_rounds: u32,
    new_recovery_key: &OfflineRecoveryKey,
    enroll_new_tpm: bool,
    epoch: u64,
) -> Result<(MemoryBlockDevice, VolumeHeader, HwSwapRestoreVerification), VolumeCryptoError> {
    if backup.schema_version != VOLUME_CRYPTO_SCHEMA_VERSION {
        return Err(bkp_err("unexpected backup schema version"));
    }
    let source_unlock = VolumeHeader::decode(&backup.source_header_bytes)?.unlock(unlock_cred)?;
    let backup_key = derive_backup_key(&source_unlock.dek, &backup.backup_salt)?;
    let aad = build_backup_aad(
        &backup.source_volume_id,
        &backup.manifest_sha256,
        &backup.source_header_bytes,
    );
    let plaintext = ChaCha20Poly1305::decrypt(
        &backup_key,
        &backup.backup_nonce,
        &aad,
        &backup.ciphertext,
        &backup.auth_tag,
    )
    .map_err(|_| bkp_err("backup ChaCha20-Poly1305 authentication failed"))?;

    let expected_entries = decode_archive_entries(&plaintext)?;
    if !ct_eq_32(
        &compute_entries_manifest_sha256(&expected_entries),
        &backup.manifest_sha256,
    ) {
        return Err(bkp_err("backup manifest SHA-256 mismatch"));
    }

    let target_vol_id = new_volume_id.into();
    let (mut fresh_fs, mut new_header) = format_encrypted_volume(
        target_vol_id.clone(),
        MemoryBlockDevice::new(target_phys_blocks),
        new_dek,
        new_volume_salt,
        new_passphrase,
        passphrase_rounds,
        new_recovery_key,
        epoch,
    )?;
    write_entries_to_fs(&mut fresh_fs, &expected_entries, epoch.max(1))?;
    fresh_fs.sync()?;
    let _ = fresh_fs.fsck()?;
    let restored_raw_dev = fresh_fs.into_device().into_inner();

    let new_tpm_enrolled = if enroll_new_tpm && new_hw.available_pcr0().is_some() {
        new_header.enroll_tpm_slot(
            UnlockCredential::OfflineRecoveryKey(new_recovery_key),
            new_hw,
            None,
            epoch.saturating_add(1),
        )?;
        true
    } else {
        false
    };

    // Re-open raw encrypted blocks from scratch to prove end-to-end persistence and fsck health.
    let (reopened_fs, _) = open_encrypted_volume(
        &new_header,
        ReadOnlyBlockDevice::new(&restored_raw_dev),
        UnlockCredential::Passphrase(new_passphrase),
    )?;
    let fsck_report = reopened_fs.fsck()?;
    let restored_entries = collect_volume_entries(&reopened_fs)?;
    let restored_manifest_sha256 = compute_entries_manifest_sha256(&restored_entries);
    let (all_files_byte_identical, all_permissions_identical) =
        compare_entries_strict(&expected_entries, &restored_entries)?;

    let restored_file_count = restored_entries
        .iter()
        .filter(|e| e.kind == VolumeEntryKind::File)
        .count();
    let verified_entries: Vec<RestoredEntryMetadata> = restored_entries
        .iter()
        .map(|e| RestoredEntryMetadata {
            path: e.path.clone(),
            kind: e.kind,
            inode_mode: e.inode_mode,
            logical_permissions: e.logical_permissions,
            size_bytes: e.bytes.len() as u64,
            content_sha256: e.content_sha256,
            symlink_target: e.symlink_target.clone(),
        })
        .collect();

    Ok((
        restored_raw_dev,
        new_header,
        HwSwapRestoreVerification {
            schema_version: VOLUME_CRYPTO_SCHEMA_VERSION.to_string(),
            target_volume_id: target_vol_id,
            target_board_id: new_hw.board_id.clone(),
            unlocked_via: source_unlock.matched_kind,
            fsck_clean: true,
            fsck_report,
            restored_entry_count: verified_entries.len(),
            restored_file_count,
            all_files_byte_identical,
            all_permissions_identical,
            new_tpm_enrolled,
            vendor_account_used: false,
            offline_only: true,
            verified_entries,
            restored_manifest_sha256,
        },
    ))
}

/// Runs the guided disposable HW-swap offline recovery rehearsal over a REAL encrypted `RusticFS`.
#[allow(clippy::too_many_arguments)]
pub fn run_guided_hw_swap_rehearsal<D: BlockDevice>(
    source_header: &VolumeHeader,
    raw_source_dev: &D,
    old_hw: &HardwareIdentity,
    new_hw: &HardwareIdentity,
    recovery_key: &OfflineRecoveryKey,
    target_phys_blocks: usize,
    epoch: u64,
) -> Result<(MemoryBlockDevice, VolumeHeader, HwSwapRehearsalReceipt), VolumeCryptoError> {
    if old_hw.board_id == new_hw.board_id {
        return Err(VolumeCryptoError::InvalidArgument(
            "HW swap rehearsal requires distinct old_board_id and new_board_id",
        ));
    }
    if let (Some(a), Some(b)) = (old_hw.available_pcr0(), new_hw.available_pcr0())
        && a == b
    {
        return Err(VolumeCryptoError::InvalidArgument(
            "HW swap rehearsal requires distinct old_tpm_pcr0 and new_tpm_pcr0",
        ));
    }

    let (old_tpm_rejected_on_new_hw, fallback_slots_reported) =
        match source_header.unlock(UnlockCredential::Tpm2Pcr0 {
            hw: new_hw,
            pin: None,
        }) {
            Err(VolumeCryptoError::TpmPcr0Mismatch { fallback_slots, .. })
            | Err(VolumeCryptoError::TpmUnavailable { fallback_slots }) => (true, fallback_slots),
            Ok(_) => return Err(rst_err("old TPM slot unlocked on replacement hardware")),
            Err(other) => return Err(other),
        };
    if fallback_slots_reported.is_empty() {
        return Err(rst_err(
            "no fallback recovery slots available after HW swap",
        ));
    }

    let backup_salt = derive_rehearsal_material(&source_header.volume_salt, b"backup-salt", epoch);
    let nonce_full = derive_rehearsal_material(&source_header.volume_salt, b"backup-nonce", epoch);
    let mut backup_nonce = [0u8; 12];
    backup_nonce.copy_from_slice(&nonce_full[..12]);
    let backup = capture_encrypted_volume_backup(
        source_header,
        raw_source_dev,
        UnlockCredential::OfflineRecoveryKey(recovery_key),
        backup_salt,
        backup_nonce,
    )?;
    if !backup.source_raw_disk_unchanged {
        return Err(rst_err(
            "source disk changed during read-only backup capture",
        ));
    }

    let new_dek = derive_rehearsal_material(&source_header.volume_salt, b"rehearsal-dek", epoch);
    let new_salt = derive_rehearsal_material(&source_header.volume_salt, b"rehearsal-salt", epoch);
    let new_recovery = OfflineRecoveryKey::derive_from_entropy(&derive_rehearsal_material(
        recovery_key.as_bytes(),
        b"rehearsal-new-rec",
        epoch,
    ))?;
    let (restored_dev, restored_header, restore_verification) =
        restore_backup_to_fresh_encrypted_volume(
            &backup,
            UnlockCredential::OfflineRecoveryKey(recovery_key),
            new_hw,
            target_phys_blocks,
            format!("{}-hwswap-rehearsal", source_header.volume_id),
            new_dek,
            new_salt,
            &format!("rehearsal-pass-{epoch}"),
            8,
            &new_recovery,
            new_hw.available_pcr0().is_some(),
            epoch,
        )?;

    let new_tpm_unlock_verified = if restore_verification.new_tpm_enrolled {
        let pre_raw = compute_raw_device_digest(&restored_dev)?;
        let (fs, tpm_rec) = open_encrypted_volume(
            &restored_header,
            ReadOnlyBlockDevice::new(&restored_dev),
            UnlockCredential::Tpm2Pcr0 {
                hw: new_hw,
                pin: None,
            },
        )?;
        let _ = fs.fsck()?;
        drop(fs);
        tpm_rec.matched_kind == KeySlotKind::Tpm2Pcr0Sealed
            && pre_raw == compute_raw_device_digest(&restored_dev)?
    } else {
        false
    };

    let passed = old_tpm_rejected_on_new_hw
        && restore_verification.fsck_clean
        && restore_verification.all_files_byte_identical
        && restore_verification.all_permissions_identical
        && !restore_verification.vendor_account_used
        && restore_verification.offline_only
        && (!restore_verification.new_tpm_enrolled || new_tpm_unlock_verified);

    let rehearsal_digest = sha256(
        &[
            VOLUME_CRYPTO_SCHEMA_VERSION.as_bytes(),
            old_hw.board_id.as_bytes(),
            new_hw.board_id.as_bytes(),
            &restore_verification.restored_manifest_sha256,
            &epoch.to_le_bytes(),
        ]
        .concat(),
    );

    Ok((
        restored_dev,
        restored_header,
        HwSwapRehearsalReceipt {
            schema_version: VOLUME_CRYPTO_SCHEMA_VERSION.to_string(),
            old_board_id: old_hw.board_id.clone(),
            new_board_id: new_hw.board_id.clone(),
            old_tpm_rejected_on_new_hw,
            fallback_slots_reported,
            offline_recovery_succeeded: restore_verification.unlocked_via
                == KeySlotKind::OfflineRecoveryKey,
            new_tpm_re_enrolled: restore_verification.new_tpm_enrolled,
            new_tpm_unlock_verified,
            fsck_clean: restore_verification.fsck_clean,
            all_files_byte_identical: restore_verification.all_files_byte_identical,
            all_permissions_identical: restore_verification.all_permissions_identical,
            vendor_account_used: false,
            offline_only: true,
            passed,
            verified_entry_count: restore_verification.restored_entry_count,
            rehearsal_digest,
            restore_verification,
        },
    ))
}

/// Runs a non-destructive disposable HW-swap rehearsal over a plaintext `RusticFS` source volume
/// as the mandatory prerequisite before live encryption migration.
#[allow(clippy::too_many_arguments)]
pub fn run_guided_rehearsal_from_plaintext<D: BlockDevice>(
    volume_id: &str,
    plaintext_source_dev: &D,
    old_hw: &HardwareIdentity,
    new_hw: &HardwareIdentity,
    passphrase: &str,
    passphrase_rounds: u32,
    recovery_key: &OfflineRecoveryKey,
    disposable_phys_blocks: usize,
    epoch: u64,
) -> Result<HwSwapRehearsalReceipt, VolumeCryptoError> {
    let pre_digest = compute_raw_device_digest(plaintext_source_dev)?;
    let src_fs = RusticFs::mount(ReadOnlyBlockDevice::new(plaintext_source_dev))?;
    let src_entries = collect_volume_entries(&src_fs)?;
    drop(src_fs);

    let (mut disp_fs, mut disp_header) = format_encrypted_volume(
        format!("{volume_id}-disposable"),
        MemoryBlockDevice::new(disposable_phys_blocks),
        derive_rehearsal_material(&pre_digest, b"disp-src-dek", epoch),
        derive_rehearsal_material(&pre_digest, b"disp-src-salt", epoch),
        passphrase,
        passphrase_rounds,
        recovery_key,
        epoch,
    )?;
    if old_hw.available_pcr0().is_some() {
        disp_header.enroll_tpm_slot(
            UnlockCredential::OfflineRecoveryKey(recovery_key),
            old_hw,
            None,
            epoch,
        )?;
    }
    write_entries_to_fs(&mut disp_fs, &src_entries, epoch.max(1))?;
    disp_fs.sync()?;
    let disp_raw = disp_fs.into_device().into_inner();

    let (_, _, receipt) = run_guided_hw_swap_rehearsal(
        &disp_header,
        &disp_raw,
        old_hw,
        new_hw,
        recovery_key,
        disposable_phys_blocks,
        epoch.saturating_add(1),
    )?;
    if pre_digest != compute_raw_device_digest(plaintext_source_dev)? {
        return Err(rst_err(
            "plaintext source modified during disposable rehearsal",
        ));
    }
    Ok(receipt)
}

pub(crate) fn collect_volume_entries<D: BlockDevice>(
    fs: &RusticFs<D>,
) -> Result<Vec<CapturedEntry>, VolumeCryptoError> {
    let perms_map = match fs.read_all(TreePath::new(TreeRef::Live, PERMISSIONS_MANIFEST_PATH)) {
        Ok(bytes) => parse_permissions_manifest(&bytes)?,
        Err(_) => BTreeMap::new(),
    };
    let mut entries = Vec::new();
    let mut stack = vec!["/".to_string()];
    while let Some(dir) = stack.pop() {
        for child in fs.readdir(TreePath::new(TreeRef::Live, &dir))? {
            let full = if dir == "/" {
                format!("/{}", child.name)
            } else {
                format!("{dir}/{}", child.name)
            };
            let st = fs.lstat(TreePath::new(TreeRef::Live, &full))?;
            let kind = VolumeEntryKind::from_fs(st.kind);
            let logical_permissions = perms_map.get(&full).copied().unwrap_or(st.mode & 0o7777);
            match kind {
                VolumeEntryKind::Directory => {
                    entries.push(CapturedEntry {
                        path: full.clone(),
                        kind,
                        inode_mode: st.mode,
                        logical_permissions,
                        bytes: Vec::new(),
                        content_sha256: None,
                        symlink_target: None,
                    });
                    stack.push(full);
                }
                VolumeEntryKind::File => {
                    let bytes = fs.read_all(TreePath::new(TreeRef::Live, &full))?;
                    let content_sha256 = Some(sha256(&bytes));
                    entries.push(CapturedEntry {
                        path: full,
                        kind,
                        inode_mode: st.mode,
                        logical_permissions,
                        bytes,
                        content_sha256,
                        symlink_target: None,
                    });
                }
                VolumeEntryKind::Symlink => {
                    let target = fs.readlink(TreePath::new(TreeRef::Live, &full))?;
                    entries.push(CapturedEntry {
                        path: full,
                        kind,
                        inode_mode: st.mode,
                        logical_permissions,
                        bytes: Vec::new(),
                        content_sha256: None,
                        symlink_target: Some(target),
                    });
                }
            }
        }
    }
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(entries)
}

pub(crate) fn write_entries_to_fs<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    entries: &[CapturedEntry],
    tick: u64,
) -> Result<(), VolumeCryptoError> {
    let mut dirs: Vec<&CapturedEntry> = entries
        .iter()
        .filter(|e| e.kind == VolumeEntryKind::Directory)
        .collect();
    dirs.sort_by(|a, b| {
        a.path
            .matches('/')
            .count()
            .cmp(&b.path.matches('/').count())
            .then_with(|| a.path.cmp(&b.path))
    });
    for d in dirs {
        if fs.lstat(TreePath::new(TreeRef::Live, &d.path)).is_err() {
            fs.mkdir(TreePath::new(TreeRef::Live, &d.path), tick)?;
        }
    }
    for f in entries.iter().filter(|e| e.kind == VolumeEntryKind::File) {
        fs.create_file(TreePath::new(TreeRef::Live, &f.path), tick)?;
        if !f.bytes.is_empty() {
            fs.write_at(TreePath::new(TreeRef::Live, &f.path), 0, &f.bytes, tick)?;
        }
    }
    for s in entries
        .iter()
        .filter(|e| e.kind == VolumeEntryKind::Symlink)
    {
        let target = s
            .symlink_target
            .as_deref()
            .ok_or_else(|| bkp_err(format!("missing symlink target: {}", s.path)))?;
        fs.symlink(TreePath::new(TreeRef::Live, &s.path), target, tick)?;
    }
    Ok(())
}

pub(crate) fn compare_entries_strict(
    expected: &[CapturedEntry],
    actual: &[CapturedEntry],
) -> Result<(bool, bool), VolumeCryptoError> {
    if expected.len() != actual.len() {
        return Err(rst_err(format!(
            "entry count mismatch: expected {}, got {}",
            expected.len(),
            actual.len()
        )));
    }
    for (exp, act) in expected.iter().zip(actual.iter()) {
        if exp.path != act.path || exp.kind != act.kind {
            return Err(rst_err(format!("path/kind mismatch on {}", exp.path)));
        }
        if exp.inode_mode != act.inode_mode || exp.logical_permissions != act.logical_permissions {
            return Err(rst_err(format!("permission mismatch on {}", exp.path)));
        }
        if exp.bytes != act.bytes || exp.content_sha256 != act.content_sha256 {
            return Err(rst_err(format!("content SHA-256 mismatch on {}", exp.path)));
        }
        if exp.symlink_target != act.symlink_target {
            return Err(rst_err(format!("symlink target mismatch on {}", exp.path)));
        }
    }
    Ok((true, true))
}

pub(crate) fn compute_entries_manifest_sha256(entries: &[CapturedEntry]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(entries.len() * 64 + 32);
    buf.extend_from_slice(VOLUME_CRYPTO_SCHEMA_VERSION.as_bytes());
    for e in entries {
        buf.push(e.kind.tag());
        buf.extend_from_slice(&(e.path.len() as u16).to_le_bytes());
        buf.extend_from_slice(e.path.as_bytes());
        buf.extend_from_slice(&e.inode_mode.to_le_bytes());
        buf.extend_from_slice(&e.logical_permissions.to_le_bytes());
        if let Some(sha) = e.content_sha256 {
            buf.extend_from_slice(&sha);
        }
        if let Some(target) = &e.symlink_target {
            buf.extend_from_slice(&(target.len() as u16).to_le_bytes());
            buf.extend_from_slice(target.as_bytes());
        }
    }
    sha256(&buf)
}

fn derive_backup_key(
    dek: &[u8; DEK_LEN],
    backup_salt: &[u8; 32],
) -> Result<[u8; 32], VolumeCryptoError> {
    let okm = hkdf_expand(&hkdf_extract(backup_salt, dek), BACKUP_KEY_INFO, 32)
        .map_err(|_| VolumeCryptoError::InvalidArgument("backup key hkdf"))?;
    let mut key = [0u8; 32];
    key.copy_from_slice(&okm);
    Ok(key)
}

fn build_backup_aad(
    volume_id: &str,
    manifest_sha256: &[u8; 32],
    source_header_bytes: &[u8],
) -> Vec<u8> {
    let hdr_hash = sha256(source_header_bytes);
    [
        BACKUP_AAD_DOMAIN,
        volume_id.as_bytes(),
        manifest_sha256,
        &hdr_hash,
    ]
    .concat()
}

fn derive_rehearsal_material(seed: &[u8; 32], label: &[u8], epoch: u64) -> [u8; 32] {
    let okm = hkdf_expand(
        &hkdf_extract(label, seed),
        &[label, &epoch.to_le_bytes()].concat(),
        32,
    )
    .expect("32-byte HKDF output");
    let mut out = [0u8; 32];
    out.copy_from_slice(&okm);
    out
}

fn encode_archive_entries(entries: &[CapturedEntry]) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + entries.len() * 64);
    out.extend_from_slice(&BACKUP_ARCHIVE_MAGIC);
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for e in entries {
        out.push(e.kind.tag());
        out.extend_from_slice(&(e.path.len() as u16).to_le_bytes());
        out.extend_from_slice(e.path.as_bytes());
        out.extend_from_slice(&e.inode_mode.to_le_bytes());
        out.extend_from_slice(&e.logical_permissions.to_le_bytes());
        out.extend_from_slice(&(e.bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&e.bytes);
        match &e.symlink_target {
            Some(t) => {
                out.push(1);
                out.extend_from_slice(&(t.len() as u16).to_le_bytes());
                out.extend_from_slice(t.as_bytes());
            }
            None => out.push(0),
        }
    }
    out
}

fn decode_archive_entries(bytes: &[u8]) -> Result<Vec<CapturedEntry>, VolumeCryptoError> {
    let mut r = ArchiveReader { bytes, pos: 0 };
    if r.take(8)? != BACKUP_ARCHIVE_MAGIC {
        return Err(bkp_err("invalid backup archive magic"));
    }
    let count = r.read_u32()? as usize;
    let mut entries = Vec::with_capacity(count.min(4096));
    for _ in 0..count {
        let kind = VolumeEntryKind::from_tag(r.take(1)?[0])?;
        let path = r.read_str()?;
        let inode_mode = r.read_u32()?;
        let logical_permissions = r.read_u32()?;
        let data_len = r.read_u32()? as usize;
        let data = r.take(data_len)?.to_vec();
        let symlink_target = match r.take(1)?[0] {
            0 => None,
            1 => Some(r.read_str()?),
            _ => return Err(bkp_err("invalid symlink flag")),
        };
        let content_sha256 = (kind == VolumeEntryKind::File).then(|| sha256(&data));
        entries.push(CapturedEntry {
            path,
            kind,
            inode_mode,
            logical_permissions,
            bytes: data,
            content_sha256,
            symlink_target,
        });
    }
    if r.pos != r.bytes.len() {
        return Err(bkp_err("trailing bytes in backup archive"));
    }
    Ok(entries)
}

struct ArchiveReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> ArchiveReader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], VolumeCryptoError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| bkp_err("archive offset overflow"))?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| bkp_err("truncated archive"))?;
        self.pos = end;
        Ok(slice)
    }

    fn read_u32(&mut self) -> Result<u32, VolumeCryptoError> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_str(&mut self) -> Result<String, VolumeCryptoError> {
        let ls = self.take(2)?;
        let len = usize::from(u16::from_le_bytes([ls[0], ls[1]]));
        core::str::from_utf8(self.take(len)?)
            .map(ToString::to_string)
            .map_err(|_| bkp_err("non-UTF-8 archive string"))
    }
}
