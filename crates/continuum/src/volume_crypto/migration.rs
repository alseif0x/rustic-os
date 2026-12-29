// SPDX-License-Identifier: Apache-2.0
//! Safe live-encryption migration & rollback state machine (`#288` / `ADR-0010`).
//!
//! Guarantees:
//! - Mandatory guided disposable HW-swap rehearsal prerequisite before any live migration.
//! - Hardware confirmation (`ADR-0007`, `>= 800 ms` arming delay) before flipping the header.
//! - Safe enrollment cancellation (`EnrollmentCancelled`) leaving existing volume untouched.
//! - Optional TPM 2.0: unavailable TPM falls back cleanly to passphrase + recovery key without
//!   corrupting or aborting the volume.
//! - Deterministic interruption handling across `BeforeCopy`, `DuringCopy`, and `BeforeHeaderFlip`
//!   always fails safely WITHOUT deleting or mutating the last known-good (LKG) source copy
//!   (`lkg_preserved == true`, exact block-device SHA-256 digest verified).

use alloc::format;
use alloc::string::{String, ToString};

use rustic_rusticfs::{BlockDevice, MemoryBlockDevice, RusticFs, TreePath, TreeRef};

use crate::rescue::ReadOnlyBlockDevice;

use super::keyslots::{
    HardwareIdentity, OfflineRecoveryKey, UnlockCredential, VolumeHeader, format_encrypted_volume,
    open_encrypted_volume,
};
use super::rehearsal::{
    HwSwapRehearsalReceipt, collect_volume_entries, compare_entries_strict, write_entries_to_fs,
};
use super::{
    DEK_LEN, MIGRATION_CONFIRM_ARMING_DELAY_MS, VOLUME_CRYPTO_SCHEMA_VERSION, VolumeCryptoError,
    compute_raw_device_digest,
};

/// Lifecycle stage of a [`LiveMigrationSession`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MigrationStage {
    Idle,
    RehearsalVerified,
    Copying,
    StagedVerified,
    HeaderFlipped,
    Completed,
    Cancelled,
    RolledBackPreservingLkg,
}

impl MigrationStage {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::RehearsalVerified => "rehearsal_verified",
            Self::Copying => "copying",
            Self::StagedVerified => "staged_verified",
            Self::HeaderFlipped => "header_flipped",
            Self::Completed => "completed",
            Self::Cancelled => "cancelled",
            Self::RolledBackPreservingLkg => "rolled_back_preserving_lkg",
        }
    }
}

/// Fault-injection / power-loss interruption point during live migration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MigrationInterruptPoint {
    None,
    BeforeCopy,
    DuringCopy,
    BeforeHeaderFlip,
}

impl MigrationInterruptPoint {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::BeforeCopy => "before_copy",
            Self::DuringCopy => "during_copy",
            Self::BeforeHeaderFlip => "before_header_flip",
        }
    }
}

/// User decision at enrollment confirmation time (`ADR-0007` physical-console confirmation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnrollmentDecision {
    Proceed {
        hardware_confirmed: bool,
        arming_elapsed_ms: u64,
    },
    Cancel,
}

/// Configuration for migrating an existing last known-good `RusticFS` volume to FDE.
#[derive(Clone)]
pub struct LiveMigrationConfig {
    pub volume_id: String,
    pub target_phys_blocks: usize,
    pub dek: [u8; DEK_LEN],
    pub volume_salt: [u8; 32],
    pub passphrase: String,
    pub passphrase_rounds: u32,
    pub recovery_key: OfflineRecoveryKey,
    pub optional_tpm: Option<(HardwareIdentity, Option<String>)>,
    pub epoch: u64,
}

impl core::fmt::Debug for LiveMigrationConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LiveMigrationConfig")
            .field("volume_id", &self.volume_id)
            .field("target_phys_blocks", &self.target_phys_blocks)
            .field("dek", &"[REDACTED]")
            .field("passphrase", &"[REDACTED]")
            .field("passphrase_rounds", &self.passphrase_rounds)
            .field("recovery_key", &self.recovery_key)
            .field("optional_tpm", &self.optional_tpm.is_some())
            .field("epoch", &self.epoch)
            .finish()
    }
}

/// Complete auditable outcome of a live migration execution.
#[derive(Clone, Debug)]
pub struct MigrationAuditOutcome {
    pub schema_version: String,
    pub stage: MigrationStage,
    pub rehearsal_verified: bool,
    pub lkg_digest_before: [u8; 32],
    pub lkg_digest_after: [u8; 32],
    pub lkg_preserved: bool,
    pub tpm_enrolled: bool,
    pub tpm_fallback_notice: Option<String>,
    pub migrated_entry_count: usize,
    pub migrated_file_count: usize,
    pub fsck_clean: bool,
    pub encrypted_header: VolumeHeader,
    pub encrypted_target_device: MemoryBlockDevice,
}

/// Safe live-encryption migration coordinator enforcing rehearsal prerequisite, enrollment
/// cancellation safety, optional TPM fallback, and non-destructive LKG rollback.
#[derive(Clone, Debug)]
pub struct LiveMigrationSession {
    stage: MigrationStage,
    rehearsal_receipt: Option<HwSwapRehearsalReceipt>,
    last_lkg_digest: Option<[u8; 32]>,
    last_lkg_preserved: bool,
}

impl Default for LiveMigrationSession {
    fn default() -> Self {
        Self::new()
    }
}

impl LiveMigrationSession {
    /// Creates a new migration session in [`MigrationStage::Idle`].
    pub const fn new() -> Self {
        Self {
            stage: MigrationStage::Idle,
            rehearsal_receipt: None,
            last_lkg_digest: None,
            last_lkg_preserved: true,
        }
    }

    pub const fn stage(&self) -> MigrationStage {
        self.stage
    }

    pub const fn last_lkg_digest(&self) -> Option<[u8; 32]> {
        self.last_lkg_digest
    }

    pub const fn last_lkg_preserved(&self) -> bool {
        self.last_lkg_preserved
    }

    /// Attaches a completed guided disposable HW-swap rehearsal receipt, verifying all required
    /// rehearsal invariants before transitioning to [`MigrationStage::RehearsalVerified`].
    pub fn attach_verified_rehearsal(
        &mut self,
        receipt: HwSwapRehearsalReceipt,
    ) -> Result<(), VolumeCryptoError> {
        let valid = receipt.schema_version == VOLUME_CRYPTO_SCHEMA_VERSION
            && receipt.passed
            && receipt.fsck_clean
            && receipt.all_files_byte_identical
            && receipt.all_permissions_identical
            && receipt.old_tpm_rejected_on_new_hw
            && receipt.offline_recovery_succeeded
            && !receipt.vendor_account_used
            && receipt.offline_only;
        if !valid {
            return Err(VolumeCryptoError::RehearsalRequiredBeforeMigration);
        }
        self.rehearsal_receipt = Some(receipt);
        self.stage = MigrationStage::RehearsalVerified;
        Ok(())
    }

    /// Migrates a last known-good plaintext `RusticFS` source volume into a fresh authenticated
    /// `RFSENC01` encrypted `RusticFS` volume + [`VolumeHeader`].
    ///
    /// Never mutates `lkg_source_dev`: reads strictly via [`ReadOnlyBlockDevice`] and checks
    /// pre/post SHA-256 digests on every path (success, cancel, or interruption).
    pub fn execute_plaintext_to_encrypted<D: BlockDevice>(
        &mut self,
        lkg_source_dev: &D,
        config: &LiveMigrationConfig,
        decision: EnrollmentDecision,
        interrupt: MigrationInterruptPoint,
    ) -> Result<MigrationAuditOutcome, VolumeCryptoError> {
        let lkg_before = compute_raw_device_digest(lkg_source_dev)?;
        self.last_lkg_digest = Some(lkg_before);

        if self.stage != MigrationStage::RehearsalVerified || self.rehearsal_receipt.is_none() {
            let lkg_after = compute_raw_device_digest(lkg_source_dev)?;
            self.last_lkg_preserved = lkg_before == lkg_after;
            return Err(VolumeCryptoError::RehearsalRequiredBeforeMigration);
        }

        match decision {
            EnrollmentDecision::Cancel => {
                self.stage = MigrationStage::Cancelled;
                let lkg_after = compute_raw_device_digest(lkg_source_dev)?;
                self.last_lkg_preserved = lkg_before == lkg_after;
                return Err(VolumeCryptoError::EnrollmentCancelled);
            }
            EnrollmentDecision::Proceed {
                hardware_confirmed,
                arming_elapsed_ms,
            } => {
                if !hardware_confirmed || arming_elapsed_ms < MIGRATION_CONFIRM_ARMING_DELAY_MS {
                    let lkg_after = compute_raw_device_digest(lkg_source_dev)?;
                    self.last_lkg_preserved = lkg_before == lkg_after;
                    return Err(VolumeCryptoError::PhysicalConfirmationRequired);
                }
            }
        }

        // Interrupt Point 1: BeforeCopy — abort cleanly before formatting or copying anything.
        if interrupt == MigrationInterruptPoint::BeforeCopy {
            return Err(self.abort_preserving_lkg(
                lkg_source_dev,
                lkg_before,
                MigrationInterruptPoint::BeforeCopy,
            )?);
        }

        // Read LKG source strictly read-only.
        let ro_lkg = ReadOnlyBlockDevice::new(lkg_source_dev);
        let lkg_fs = RusticFs::mount(ro_lkg)?;
        let _ = lkg_fs.fsck()?;
        let source_entries = collect_volume_entries(&lkg_fs)?;
        drop(lkg_fs);

        // Stage into a separate fresh encrypted RusticFS target.
        self.stage = MigrationStage::Copying;
        let staging_mem = MemoryBlockDevice::new(config.target_phys_blocks);
        let (mut staged_fs, mut header) = format_encrypted_volume(
            config.volume_id.clone(),
            staging_mem,
            config.dek,
            config.volume_salt,
            &config.passphrase,
            config.passphrase_rounds,
            &config.recovery_key,
            config.epoch,
        )?;

        // Interrupt Point 2: DuringCopy — simulate mid-copy power loss after writing a partial prefix.
        if interrupt == MigrationInterruptPoint::DuringCopy {
            if let Some(first_dir) = source_entries
                .iter()
                .find(|e| e.kind == super::rehearsal::VolumeEntryKind::Directory)
            {
                let _ = staged_fs.mkdir(
                    TreePath::new(TreeRef::Live, &first_dir.path),
                    config.epoch.max(1),
                );
            }
            drop(staged_fs);
            return Err(self.abort_preserving_lkg(
                lkg_source_dev,
                lkg_before,
                MigrationInterruptPoint::DuringCopy,
            )?);
        }

        write_entries_to_fs(&mut staged_fs, &source_entries, config.epoch.max(1))?;
        staged_fs.sync()?;
        let _ = staged_fs.fsck()?;
        let staged_raw = staged_fs.into_device().into_inner();

        // Optional TPM 2.0 enrollment: unavailable TPM NEVER aborts or corrupts the migration.
        let (tpm_enrolled, tpm_fallback_notice) = match &config.optional_tpm {
            Some((hw, pin)) => match header.enroll_tpm_slot(
                UnlockCredential::OfflineRecoveryKey(&config.recovery_key),
                hw,
                pin.as_deref(),
                config.epoch.saturating_add(1),
            ) {
                Ok(_) => (true, None),
                Err(VolumeCryptoError::TpmUnavailable { fallback_slots }) => (
                    false,
                    Some(format!(
                        "TPM 2.0 unavailable on board '{}'; proceeding safely with hardware-independent fallback slots {:?}.",
                        hw.board_id, fallback_slots
                    )),
                ),
                Err(other) => return Err(other),
            },
            None => (false, None),
        };

        // Re-open the staged encrypted target from raw blocks and verify fsck + full parity.
        let ro_staged = ReadOnlyBlockDevice::new(&staged_raw);
        let (verified_fs, _) = open_encrypted_volume(
            &header,
            ro_staged,
            UnlockCredential::Passphrase(&config.passphrase),
        )?;
        let _ = verified_fs.fsck()?;
        let staged_entries = collect_volume_entries(&verified_fs)?;
        compare_entries_strict(&source_entries, &staged_entries)?;
        drop(verified_fs);
        self.stage = MigrationStage::StagedVerified;

        // Interrupt Point 3: BeforeHeaderFlip — abort before promoting the new header.
        if interrupt == MigrationInterruptPoint::BeforeHeaderFlip {
            drop(staged_raw);
            return Err(self.abort_preserving_lkg(
                lkg_source_dev,
                lkg_before,
                MigrationInterruptPoint::BeforeHeaderFlip,
            )?);
        }

        // Atomic header flip & completion (LKG copy remains intact until post-boot confirmation).
        self.stage = MigrationStage::HeaderFlipped;
        let lkg_after = compute_raw_device_digest(lkg_source_dev)?;
        let lkg_preserved = lkg_before == lkg_after;
        self.last_lkg_preserved = lkg_preserved;
        if !lkg_preserved {
            return Err(VolumeCryptoError::InvalidMigrationState(
                "LKG source digest changed unexpectedly during migration",
            ));
        }

        self.stage = MigrationStage::Completed;
        let migrated_file_count = staged_entries
            .iter()
            .filter(|e| e.kind == super::rehearsal::VolumeEntryKind::File)
            .count();

        Ok(MigrationAuditOutcome {
            schema_version: VOLUME_CRYPTO_SCHEMA_VERSION.to_string(),
            stage: self.stage,
            rehearsal_verified: true,
            lkg_digest_before: lkg_before,
            lkg_digest_after: lkg_after,
            lkg_preserved,
            tpm_enrolled,
            tpm_fallback_notice,
            migrated_entry_count: staged_entries.len(),
            migrated_file_count,
            fsck_clean: true,
            encrypted_header: header,
            encrypted_target_device: staged_raw,
        })
    }

    fn abort_preserving_lkg<D: BlockDevice>(
        &mut self,
        lkg_source_dev: &D,
        lkg_before: [u8; 32],
        stage: MigrationInterruptPoint,
    ) -> Result<VolumeCryptoError, VolumeCryptoError> {
        self.stage = MigrationStage::RolledBackPreservingLkg;
        let lkg_after = compute_raw_device_digest(lkg_source_dev)?;
        let lkg_preserved = lkg_before == lkg_after;
        self.last_lkg_preserved = lkg_preserved;
        self.last_lkg_digest = Some(lkg_after);
        Ok(VolumeCryptoError::MigrationInterrupted {
            stage,
            lkg_preserved,
            lkg_digest: lkg_after,
        })
    }
}
