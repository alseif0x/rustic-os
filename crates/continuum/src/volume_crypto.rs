// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Full-Volume Encryption (`ADR-0010`, Issue `#288`), multi-keyslot DEK header
//! management, safe live migration with LKG rollback, and guided HW-swap offline recovery
//! rehearsal over real `rustic_rusticfs::EncryptedBlockDevice` (`continuum-volume-crypto-v1`).
//!
//! Architectural invariants (`ADR-0002`, `ADR-0004`, `ADR-0005`, `ADR-0007`, Clean Edition):
//! - Zero AI (`0% AI`), 100% offline-capable, zero mandatory vendor account, zero vendor backdoor.
//! - Zero `RusticFS` on-disk layout changes (`ADR-0005`): wraps a random 256-bit DEK directly over
//!   `RFSENC01` (`EncryptedBlockDevice`) so credential rotation and TPM re-enrollment after
//!   motherboard replacement NEVER require re-encrypting the volume.
//! - `/vault` and per-user keyrings are explicitly inventoried SEPARATELY from full-volume FDE.
//! - Optional TPM 2.0 `PCR0` unlock is NEVER mandatory: unavailable TPM or HW swap falls back
//!   cleanly to `Passphrase` or `OfflineRecoveryKey` with zero data loss.
//! - Live migration enforces a mandatory guided disposable rehearsal prerequisite, hardware
//!   confirmation (`>= 800 ms`), safe cancellation, and LKG preservation across interruptions.

pub mod keyslots;
pub mod migration;
pub mod rehearsal;

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use rustic_crypto::TpmError;
use rustic_crypto::sha256;
use rustic_rusticfs::{BLOCK_SIZE, BlockDevice, Error as FsError};

pub use keyslots::{
    OfflineRecoveryKey, VolumeHeader, format_encrypted_volume, open_encrypted_volume,
};
pub use migration::{
    EnrollmentDecision, LiveMigrationConfig, LiveMigrationSession, MigrationAuditOutcome,
    MigrationInterruptPoint, MigrationStage,
};
pub use rehearsal::{
    EncryptedVolumeBackup, HwSwapRehearsalReceipt, HwSwapRestoreVerification,
    PERMISSIONS_MANIFEST_PATH, RestoredEntryMetadata, VolumeEntryKind,
    capture_encrypted_volume_backup, encode_permissions_manifest, parse_permissions_manifest,
    restore_backup_to_fresh_encrypted_volume, run_guided_hw_swap_rehearsal,
    run_guided_rehearsal_from_plaintext,
};

/// Stable versioned schema identifier for `#288` / `ADR-0010` full-volume crypto & recovery.
pub const VOLUME_CRYPTO_SCHEMA_VERSION: &str = "continuum-volume-crypto-v1";

/// 8-byte binary header magic identifying a multi-keyslot RusticOS volume header.
pub const VOLUME_HEADER_MAGIC: [u8; 8] = *b"RFSHDR01";

/// Binary header wire format version.
pub const VOLUME_HEADER_VERSION: u32 = 1;

/// Data Encryption Key (DEK) size in bytes (256-bit key passed to `RFSENC01`).
pub const DEK_LEN: usize = 32;

/// Maximum number of keyslots supported inside one authenticated [`VolumeHeader`].
pub const MAX_KEYSLOTS: usize = 8;

/// Minimum `ADR-0007` hardware-confirmation arming delay (ms) before flipping an active header.
pub const MIGRATION_CONFIRM_ARMING_DELAY_MS: u64 = 800;

/// Authenticated block cipher suite recorded in [`VolumeHeader`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CipherSuite {
    /// RFC 8439 ChaCha20-Poly1305 over 4 KiB blocks (`RFSENC01`).
    ChaCha20Poly1305,
}

impl CipherSuite {
    pub const fn tag(self) -> u8 {
        match self {
            Self::ChaCha20Poly1305 => 1,
        }
    }

    pub const fn from_tag(tag: u8) -> Result<Self, VolumeCryptoError> {
        match tag {
            1 => Ok(Self::ChaCha20Poly1305),
            _ => Err(VolumeCryptoError::InvalidHeaderFormat),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ChaCha20Poly1305 => "chacha20-poly1305-rfsenc01",
        }
    }
}

/// Algorithm-agile KDF identifier stored per [`KeySlot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KdfAlgorithm {
    /// Iterated RFC 5869 HKDF-SHA256 stretching (`crates/rusticfs/src/crypto_dev.rs`).
    IteratedHkdfSha256,
    /// Reserved for future reviewed pure-Rust RFC 9106 Argon2id (fails closed in v1).
    Argon2idPlanned,
}

impl KdfAlgorithm {
    pub const fn tag(self) -> u8 {
        match self {
            Self::IteratedHkdfSha256 => 1,
            Self::Argon2idPlanned => 2,
        }
    }

    pub const fn from_tag(tag: u8) -> Result<Self, VolumeCryptoError> {
        match tag {
            1 => Ok(Self::IteratedHkdfSha256),
            2 => Ok(Self::Argon2idPlanned),
            _ => Err(VolumeCryptoError::InvalidHeaderFormat),
        }
    }
}

/// Kind of unlock factor stored in one [`KeySlot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeySlotKind {
    Passphrase,
    Tpm2Pcr0Sealed,
    OfflineRecoveryKey,
}

impl KeySlotKind {
    pub const fn tag(self) -> u8 {
        match self {
            Self::Passphrase => 1,
            Self::Tpm2Pcr0Sealed => 2,
            Self::OfflineRecoveryKey => 3,
        }
    }

    pub const fn from_tag(tag: u8) -> Result<Self, VolumeCryptoError> {
        match tag {
            1 => Ok(Self::Passphrase),
            2 => Ok(Self::Tpm2Pcr0Sealed),
            3 => Ok(Self::OfflineRecoveryKey),
            _ => Err(VolumeCryptoError::InvalidHeaderFormat),
        }
    }

    /// Returns `true` for hardware-independent unlock paths (`Passphrase`, `OfflineRecoveryKey`).
    pub const fn is_hardware_independent(self) -> bool {
        matches!(self, Self::Passphrase | Self::OfflineRecoveryKey)
    }
}

/// Platform hardware and optional TPM 2.0 identity observed at enrollment or unlock time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HardwareIdentity {
    pub board_id: String,
    pub tpm_present: bool,
    pub tpm_pcr0: Option<[u8; 32]>,
}

impl HardwareIdentity {
    pub fn with_tpm(board_id: impl Into<String>, pcr0: [u8; 32]) -> Self {
        Self {
            board_id: board_id.into(),
            tpm_present: true,
            tpm_pcr0: Some(pcr0),
        }
    }

    pub fn without_tpm(board_id: impl Into<String>) -> Self {
        Self {
            board_id: board_id.into(),
            tpm_present: false,
            tpm_pcr0: None,
        }
    }

    pub const fn available_pcr0(&self) -> Option<&[u8; 32]> {
        if self.tpm_present {
            self.tpm_pcr0.as_ref()
        } else {
            None
        }
    }
}

/// One authenticated keyslot wrapping the volume's 256-bit DEK.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeySlot {
    pub slot_id: u8,
    pub kind: KeySlotKind,
    pub kdf: KdfAlgorithm,
    pub kdf_rounds: u32,
    pub salt: [u8; 32],
    pub nonce: [u8; 12],
    pub wrapped_dek: [u8; DEK_LEN],
    pub wrap_tag: [u8; 16],
    pub bound_board_id: Option<String>,
    pub created_epoch: u64,
}

/// Credential supplied to unlock a [`VolumeHeader`].
#[derive(Clone, Copy)]
pub enum UnlockCredential<'a> {
    Passphrase(&'a str),
    OfflineRecoveryKey(&'a OfflineRecoveryKey),
    Tpm2Pcr0 {
        hw: &'a HardwareIdentity,
        pin: Option<&'a str>,
    },
}

/// Proven result of authenticating a [`VolumeHeader`] and unwrapping the 256-bit DEK.
#[derive(Clone, PartialEq, Eq)]
pub struct UnlockReceipt {
    pub volume_id: String,
    pub matched_slot_id: u8,
    pub matched_kind: KeySlotKind,
    pub dek: [u8; DEK_LEN],
    pub dek_fingerprint: [u8; 32],
    pub header_generation: u64,
}

impl core::fmt::Debug for UnlockReceipt {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UnlockReceipt")
            .field("volume_id", &self.volume_id)
            .field("matched_slot_id", &self.matched_slot_id)
            .field("matched_kind", &self.matched_kind)
            .field("dek", &"[REDACTED]")
            .field("dek_fingerprint", &self.dek_fingerprint)
            .field("header_generation", &self.header_generation)
            .finish()
    }
}

/// Distinct persistent or transient data boundaries tracked in [`DataBoundaryInventory`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DataBoundaryKind {
    BootEsp,
    RootVolumeFde,
    HomeVolumeFde,
    VaultAndKeyring,
    Swap,
    Hibernation,
    AuditAndDiagnosticLogs,
    EncryptedBackups,
    OfflineRescueMedia,
}

impl DataBoundaryKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BootEsp => "boot_esp",
            Self::RootVolumeFde => "root_volume_fde",
            Self::HomeVolumeFde => "home_volume_fde",
            Self::VaultAndKeyring => "vault_and_keyring",
            Self::Swap => "swap",
            Self::Hibernation => "hibernation",
            Self::AuditAndDiagnosticLogs => "audit_and_diagnostic_logs",
            Self::EncryptedBackups => "encrypted_backups",
            Self::OfflineRescueMedia => "offline_rescue_media",
        }
    }
}

/// Honest protection status for each boundary in [`DataBoundaryInventory`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CoverageStatus {
    /// Integrity-measured (e.g., TPM2 PCR0 / signed artifacts), unencrypted by platform spec.
    IntegrityMeasuredUnencrypted,
    /// Block cipher + multi-keyslot & recovery implemented in Tier-1; early-boot unlock pending.
    Tier1ImplementedBootIntegrationPending,
    /// Confidentiality mechanism implemented and active today.
    EncryptedAndImplemented,
    /// Feature not implemented today; security policy defined before future enablement.
    NotImplementedPolicyReserved,
    /// Protected at rest when FDE is active and always redacted on export.
    EncryptedUnderFdePlusRedactedExport,
    /// Offline read-only rescue media carrying zero target keys.
    ReadOnlyZeroTargetKeys,
}

impl CoverageStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IntegrityMeasuredUnencrypted => "integrity_measured_unencrypted",
            Self::Tier1ImplementedBootIntegrationPending => {
                "tier1_implemented_boot_integration_pending"
            }
            Self::EncryptedAndImplemented => "encrypted_and_implemented",
            Self::NotImplementedPolicyReserved => "not_implemented_policy_reserved",
            Self::EncryptedUnderFdePlusRedactedExport => "encrypted_under_fde_plus_redacted_export",
            Self::ReadOnlyZeroTargetKeys => "read_only_zero_target_keys",
        }
    }
}

/// One inventoried storage or runtime data boundary per `ADR-0010` Section 1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataBoundaryEntry {
    pub kind: DataBoundaryKind,
    pub name: String,
    pub paths_or_scope: Vec<String>,
    /// Explicitly `true` for boundaries isolated from FDE (especially `/vault` & keyrings).
    pub separate_from_fde: bool,
    pub confidentiality_covered_today: bool,
    pub status: CoverageStatus,
    pub cryptographic_mechanism: String,
    pub honest_limitation: String,
}

/// Complete `ADR-0010` data-boundary inventory explicitly separating `/vault` + keyrings from FDE.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataBoundaryInventory {
    pub schema_version: String,
    pub entries: Vec<DataBoundaryEntry>,
    pub clean_edition_offline_only: bool,
    pub vendor_account_required: bool,
    pub vendor_backdoor_present: bool,
}

impl DataBoundaryInventory {
    /// Constructs the authoritative `ADR-0010` RusticOS data-boundary inventory.
    pub fn rustic_os_default() -> Self {
        Self {
            schema_version: VOLUME_CRYPTO_SCHEMA_VERSION.to_string(),
            entries: vec![
                DataBoundaryEntry {
                    kind: DataBoundaryKind::BootEsp,
                    name: "Boot / UEFI ESP".to_string(),
                    paths_or_scope: vec!["/boot".to_string(), "/EFI/RusticOS".to_string()],
                    separate_from_fde: true,
                    confidentiality_covered_today: false,
                    status: CoverageStatus::IntegrityMeasuredUnencrypted,
                    cryptographic_mechanism:
                        "TPM 2.0 PCR0 measured boot + signed boot artifacts (unencrypted FAT32)"
                            .to_string(),
                    honest_limitation:
                        "UEFI firmware requires readable ESP payloads; never stores DEKs or secrets."
                            .to_string(),
                },
                DataBoundaryEntry {
                    kind: DataBoundaryKind::RootVolumeFde,
                    name: "Root Encrypted Volume (/)".to_string(),
                    paths_or_scope: vec!["/".to_string(), "/etc".to_string(), "/var".to_string()],
                    separate_from_fde: false,
                    confidentiality_covered_today: false,
                    status: CoverageStatus::Tier1ImplementedBootIntegrationPending,
                    cryptographic_mechanism:
                        "RFSENC01 ChaCha20-Poly1305 + RFSHDR01 multi-keyslot DEK header"
                            .to_string(),
                    honest_limitation:
                        "Tier-1 RFSENC01, keyslots, migration, and HW-swap rehearsal are implemented; early-boot UEFI/initramfs interactive root unlock remains a separate Tier-2 milestone."
                            .to_string(),
                },
                DataBoundaryEntry {
                    kind: DataBoundaryKind::HomeVolumeFde,
                    name: "Home Encrypted Volume (/home)".to_string(),
                    paths_or_scope: vec!["/home".to_string(), "/var/data".to_string()],
                    separate_from_fde: false,
                    confidentiality_covered_today: false,
                    status: CoverageStatus::Tier1ImplementedBootIntegrationPending,
                    cryptographic_mechanism:
                        "RFSENC01 ChaCha20-Poly1305 + RFSHDR01 multi-keyslot DEK header"
                            .to_string(),
                    honest_limitation:
                        "Tier-1 encrypted RusticFS backup/restore & migration implemented; live login/initramfs mount wiring remains Tier-2."
                            .to_string(),
                },
                DataBoundaryEntry {
                    kind: DataBoundaryKind::VaultAndKeyring,
                    name: "/vault & Per-User Keyrings".to_string(),
                    paths_or_scope: vec![
                        "/vault".to_string(),
                        "/var/vault.rfsenc".to_string(),
                        "/etc/keyring".to_string(),
                        "service:keyring".to_string(),
                    ],
                    separate_from_fde: true,
                    confidentiality_covered_today: true,
                    status: CoverageStatus::EncryptedAndImplemented,
                    cryptographic_mechanism:
                        "Independent RFSENC01 ChaCha20-Poly1305 container + ADR-0002/0007 hard exclusion"
                            .to_string(),
                    honest_limitation:
                        "Explicitly separated from FDE as defense-in-depth against live-session or agent compromise; does not encrypt general /home or /etc files."
                            .to_string(),
                },
                DataBoundaryEntry {
                    kind: DataBoundaryKind::Swap,
                    name: "Swap".to_string(),
                    paths_or_scope: vec!["swap:disabled".to_string()],
                    separate_from_fde: true,
                    confidentiality_covered_today: false,
                    status: CoverageStatus::NotImplementedPolicyReserved,
                    cryptographic_mechanism:
                        "Reserved policy: ephemeral per-boot 256-bit AEAD key only (never plaintext swap)"
                            .to_string(),
                    honest_limitation:
                        "Disk swap is not implemented today; RAM pressure uses per-process quotas and OOM containment."
                            .to_string(),
                },
                DataBoundaryEntry {
                    kind: DataBoundaryKind::Hibernation,
                    name: "Hibernation (Suspend-to-Disk)".to_string(),
                    paths_or_scope: vec!["hibernation:disabled".to_string()],
                    separate_from_fde: true,
                    confidentiality_covered_today: false,
                    status: CoverageStatus::NotImplementedPolicyReserved,
                    cryptographic_mechanism:
                        "Disabled by policy until AEAD-encrypted, authenticated resume images exist"
                            .to_string(),
                    honest_limitation:
                        "Not implemented today (ACPI S5 poweroff/reset only); disabled to prevent offline RAM image extraction."
                            .to_string(),
                },
                DataBoundaryEntry {
                    kind: DataBoundaryKind::AuditAndDiagnosticLogs,
                    name: "Audit & Diagnostic Logs".to_string(),
                    paths_or_scope: vec!["/var/log".to_string(), "audit:chain".to_string()],
                    separate_from_fde: false,
                    confidentiality_covered_today: false,
                    status: CoverageStatus::EncryptedUnderFdePlusRedactedExport,
                    cryptographic_mechanism:
                        "Encrypted at rest under Root FDE + mandatory secret redaction on export"
                            .to_string(),
                    honest_limitation:
                        "At-rest confidentiality depends on Root FDE activation; exported bundles always redact tokens/keys and exclude /vault."
                            .to_string(),
                },
                DataBoundaryEntry {
                    kind: DataBoundaryKind::EncryptedBackups,
                    name: "Encrypted Volume Backups".to_string(),
                    paths_or_scope: vec!["backup:continuum-volume-crypto-v1".to_string()],
                    separate_from_fde: true,
                    confidentiality_covered_today: true,
                    status: CoverageStatus::EncryptedAndImplemented,
                    cryptographic_mechanism:
                        "DEK-derived HKDF-SHA256 + ChaCha20-Poly1305 authenticated archive with embedded VolumeHeader"
                            .to_string(),
                    honest_limitation:
                        "Offline-only recovery requires preserving the passphrase or offline recovery key; zero cloud escrow."
                            .to_string(),
                },
                DataBoundaryEntry {
                    kind: DataBoundaryKind::OfflineRescueMedia,
                    name: "Independent Offline Rescue Media (#282)".to_string(),
                    paths_or_scope: vec!["profile:rescue".to_string()],
                    separate_from_fde: true,
                    confidentiality_covered_today: true,
                    status: CoverageStatus::ReadOnlyZeroTargetKeys,
                    cryptographic_mechanism:
                        "Read-only default, 0% AI, holds zero target keys; requires valid user credential to unlock"
                            .to_string(),
                    honest_limitation:
                        "Cannot bypass FDE or recover volumes when all user credentials and recovery keys are lost."
                            .to_string(),
                },
            ],
            clean_edition_offline_only: true,
            vendor_account_required: false,
            vendor_backdoor_present: false,
        }
    }

    /// Looks up a boundary entry by [`DataBoundaryKind`].
    pub fn entry(&self, kind: DataBoundaryKind) -> Option<&DataBoundaryEntry> {
        self.entries.iter().find(|e| e.kind == kind)
    }

    /// Verifies that `/vault` and per-user keyrings are explicitly inventoried separately from FDE.
    pub fn is_vault_separate_from_fde(&self) -> bool {
        let vault_sep = self
            .entry(DataBoundaryKind::VaultAndKeyring)
            .is_some_and(|e| e.separate_from_fde && e.confidentiality_covered_today);
        let root_fde = self
            .entry(DataBoundaryKind::RootVolumeFde)
            .is_some_and(|e| !e.separate_from_fde);
        let home_fde = self
            .entry(DataBoundaryKind::HomeVolumeFde)
            .is_some_and(|e| !e.separate_from_fde);
        vault_sep && root_fde && home_fde
    }

    /// Returns all boundaries that are unencrypted or awaiting future boot/runtime integration.
    pub fn unencrypted_or_pending_boundaries(&self) -> Vec<DataBoundaryKind> {
        self.entries
            .iter()
            .filter(|e| !e.confidentiality_covered_today)
            .map(|e| e.kind)
            .collect()
    }
}

/// Fail-closed errors returned by `#288` / `ADR-0010` keyslot, migration, and rehearsal flows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VolumeCryptoError {
    InvalidArgument(&'static str),
    EmptyCredential,
    MalformedRecoveryKey,
    RecoveryKeyChecksumMismatch,
    InvalidHeaderFormat,
    UnsupportedKdfAlgorithm,
    HeaderAuthenticationFailed,
    SlotTableFull,
    SlotNotFound(u8),
    AuthenticationFailed,
    TpmUnavailable {
        fallback_slots: Vec<u8>,
    },
    TpmPcr0Mismatch {
        expected_board_id: String,
        actual_board_id: String,
        fallback_slots: Vec<u8>,
    },
    CannotRevokeLastRecoveryPath,
    EnrollmentCancelled,
    PhysicalConfirmationRequired,
    RehearsalRequiredBeforeMigration,
    MigrationInterrupted {
        stage: MigrationInterruptPoint,
        lkg_preserved: bool,
        lkg_digest: [u8; 32],
    },
    InvalidMigrationState(&'static str),
    BackupIntegrityMismatch(String),
    RestoreVerificationFailed(String),
    AllRecoveryMethodsLostPermanentDataLoss {
        volume_id: String,
        notice: String,
    },
    Filesystem(FsError),
    Tpm(TpmError),
}

impl VolumeCryptoError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidArgument(_) => "volume_crypto_invalid_argument",
            Self::EmptyCredential => "volume_crypto_empty_credential",
            Self::MalformedRecoveryKey => "volume_crypto_malformed_recovery_key",
            Self::RecoveryKeyChecksumMismatch => "volume_crypto_recovery_key_checksum_mismatch",
            Self::InvalidHeaderFormat => "volume_crypto_invalid_header_format",
            Self::UnsupportedKdfAlgorithm => "volume_crypto_unsupported_kdf_algorithm",
            Self::HeaderAuthenticationFailed => "volume_crypto_header_auth_failed",
            Self::SlotTableFull => "volume_crypto_slot_table_full",
            Self::SlotNotFound(_) => "volume_crypto_slot_not_found",
            Self::AuthenticationFailed => "volume_crypto_authentication_failed",
            Self::TpmUnavailable { .. } => "volume_crypto_tpm_unavailable",
            Self::TpmPcr0Mismatch { .. } => "volume_crypto_tpm_pcr0_mismatch",
            Self::CannotRevokeLastRecoveryPath => "volume_crypto_cannot_revoke_last_recovery_path",
            Self::EnrollmentCancelled => "volume_crypto_enrollment_cancelled",
            Self::PhysicalConfirmationRequired => "volume_crypto_physical_confirmation_required",
            Self::RehearsalRequiredBeforeMigration => {
                "volume_crypto_rehearsal_required_before_migration"
            }
            Self::MigrationInterrupted { .. } => "volume_crypto_migration_interrupted",
            Self::InvalidMigrationState(_) => "volume_crypto_invalid_migration_state",
            Self::BackupIntegrityMismatch(_) => "volume_crypto_backup_integrity_mismatch",
            Self::RestoreVerificationFailed(_) => "volume_crypto_restore_verification_failed",
            Self::AllRecoveryMethodsLostPermanentDataLoss { .. } => {
                "volume_crypto_all_recovery_methods_lost_permanent_data_loss"
            }
            Self::Filesystem(_) => "volume_crypto_filesystem_error",
            Self::Tpm(_) => "volume_crypto_tpm_error",
        }
    }
}

impl From<FsError> for VolumeCryptoError {
    fn from(err: FsError) -> Self {
        Self::Filesystem(err)
    }
}

impl From<TpmError> for VolumeCryptoError {
    fn from(err: TpmError) -> Self {
        Self::Tpm(err)
    }
}

/// Computes a deterministic SHA-256 digest across every 4 KiB physical block of `dev`.
pub fn compute_raw_device_digest<D: BlockDevice>(dev: &D) -> Result<[u8; 32], VolumeCryptoError> {
    let count = dev.block_count();
    let mut hashes = Vec::with_capacity((count as usize).saturating_mul(32));
    let mut buf = [0u8; BLOCK_SIZE];
    for lba in 0..count {
        dev.read_block(lba, &mut buf)?;
        hashes.extend_from_slice(&sha256(&buf));
    }
    Ok(sha256(&hashes))
}

/// Constant-time equality over two 32-byte digests or keys.
pub(crate) fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
