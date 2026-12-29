// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` RusticOS Passport staged workspace importer (`#283`) and
//! VM / Live-USB Personal Migration Trial rehearsal engine (`#320`).
//!
//! Architectural invariants (`ADR-0002`, `ADR-0005`, `ADR-0007`, Clean Edition):
//! - Zero AI (`0% AI`), zero network calls (`network_calls == 0`), 100% offline.
//! - Zero kernel changes and zero `RusticFS` on-disk layout changes (`ADR-0005`).
//! - Read-only OS adapters (`Windows`, `MacOs`, `Linux`) never mutate source fixtures
//!   (`source_digest_unchanged == true`) and never copy raw credentials
//!   (`raw_credentials_copied == 0`).
//! - Application inventory never promises compatibility (`inventory_promises_compatibility == false`).
//! - Personal Migration Trials default to synthetic sample documents, keep existing disks strictly
//!   read-only (`existing_disks_read_only == true`), separate disposable media preparation behind
//!   explicit `ADR-0007` hardware confirmation (`>= 800 ms`), and forbid automatic installation
//!   (`auto_install_forbidden == true`).

pub mod adapters;
pub mod staged_import;
pub mod trial_rehearsal;

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_rusticfs::Error as FsError;

pub use adapters::{
    AppInventoryEntry, AppInventoryReport, AppMigrationStatus, CollisionReason, CollisionRecord,
    ExcludedSecretRecord, LinuxSourceAdapter, MacOsSourceAdapter, MigrationManifest,
    PassportPlanOptions, PermissionHandlingNote, PlannedImportItem, ReadOnlySourceAdapter,
    SourceEntry, SourceEntryKind, SourceExportFixture, SymlinkDisposition, SymlinkHandlingNote,
    UnicodeHandlingNote, UnsupportedAppReport, UnsupportedMetadataNote, WindowsSourceAdapter,
    build_migration_manifest,
};
pub use staged_import::{
    ConflictReasonKind, ImportConflict, PASSPORT_MANIFEST_FILE, PASSPORT_PERMS_FILE,
    PassportStageSession, ReimportReport, SelectiveUndoReport, StageStepOutcome, StageStepReport,
    StagedItemReceipt,
};
pub use trial_rehearsal::{
    CriticalBlockerSummary, CrossBuildComparison, ExistingDiskRecord, ExistingSystemSnapshot,
    InventoryDeletionReceipt, LiveUsbHardwareModel, MediaPreparationReceipt,
    MediaWriteConfirmation, MinimizationReceipt, PortableTrialPlan, RepresentativeTask, RetestPlan,
    RetestPlanItem, SampleDocumentPolicy, SyntheticSampleFile, TaskDelta, TaskObservation,
    TaskTrialResult, TrialAppNeed, TrialDeviceNeed, TrialInterruptionReport, TrialInventory,
    TrialReport, TrialSessionKind, VmHardwareModel, compare_trial_reports, execute_trial_rehearsal,
    run_interrupted_trial_and_cleanup,
};

/// How the user populated their Personal Migration Trial inventory (`#320`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InventorySource {
    ManualSelection,
    ConsentedLocalScan {
        consent_recorded: bool,
        consent_tick: u64,
    },
}

/// Device category separating virtual equivalents from physical hardware testing (`#320`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TrialDeviceClass {
    UsbAudioInterface,
    Keyboard,
    Display,
    NetworkNic,
    StorageDisk,
    Printer,
    BluetoothAudio,
    GpuAccelerator,
    Other,
}

/// Per-task trial verdict (`#320`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskStatus {
    Verified,
    Partial,
    Blocked,
    Unknown,
}

impl TaskStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Partial => "partial",
            Self::Blocked => "blocked",
            Self::Unknown => "unknown",
        }
    }

    pub(crate) const fn rank(self) -> u8 {
        match self {
            Self::Blocked => 0,
            Self::Unknown => 1,
            Self::Partial => 2,
            Self::Verified => 3,
        }
    }
}

/// Hardware validation status kept distinct from virtual-device equivalence (`#320`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HardwareTestStatus {
    PhysicalVerified,
    Untested,
    NotRequired,
}

impl HardwareTestStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PhysicalVerified => "physical_verified",
            Self::Untested => "untested",
            Self::NotRequired => "not_required",
        }
    }
}

/// Direction of change for one task across two RusticOS builds (`#320`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TaskChangeKind {
    Improved,
    Regressed,
    Unchanged,
    Added,
    Removed,
}

/// Stable versioned schema identifier for `#283` RusticOS Passport staged import.
pub const PASSPORT_SCHEMA_VERSION: &str = "continuum-passport-v1";

/// Stable versioned schema identifier for `#320` Personal Migration Trial rehearsal.
pub const MIGRATION_TRIAL_SCHEMA_VERSION: &str = "continuum-migration-trial-v1";

/// Minimum `ADR-0007` hardware-confirmation arming delay (ms) before preparing disposable media.
pub const MEDIA_PREP_ARMING_DELAY_MS: u64 = 800;

/// Supported foreign operating systems for read-only Passport export fixtures (`#283`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SourceOs {
    Windows,
    MacOs,
    Linux,
}

impl SourceOs {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Windows => "windows",
            Self::MacOs => "macos",
            Self::Linux => "linux",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "windows" | "Windows" | "win" => Some(Self::Windows),
            "macos" | "macOS" | "MacOs" | "mac" => Some(Self::MacOs),
            "linux" | "Linux" => Some(Self::Linux),
            _ => None,
        }
    }

    /// Windows NTFS and macOS APFS default to case-insensitive lookups; Linux ext4/btrfs is case-sensitive.
    pub const fn is_case_insensitive_default(self) -> bool {
        matches!(self, Self::Windows | Self::MacOs)
    }
}

/// Data categories supported by RusticOS Passport adapters (`#283`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ItemCategory {
    Documents,
    Photos,
    Bookmarks,
    ProjectTrees,
    Contacts,
    Calendars,
    CompatibleSettings,
    ApplicationInventory,
    SecretCredential,
}

impl ItemCategory {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Documents => "documents",
            Self::Photos => "photos",
            Self::Bookmarks => "bookmarks",
            Self::ProjectTrees => "projects",
            Self::Contacts => "contacts",
            Self::Calendars => "calendars",
            Self::CompatibleSettings => "settings",
            Self::ApplicationInventory => "app_inventory",
            Self::SecretCredential => "secret_credential",
        }
    }

    pub const fn default_subdir(self) -> &'static str {
        match self {
            Self::Documents => "Documents",
            Self::Photos => "Photos",
            Self::Bookmarks => "Bookmarks",
            Self::ProjectTrees => "Projects",
            Self::Contacts => "Contacts",
            Self::Calendars => "Calendars",
            Self::CompatibleSettings => "Settings",
            Self::ApplicationInventory => "Inventory",
            Self::SecretCredential => "ExcludedSecrets",
        }
    }
}

/// Structured dual-boot safety guidance surfaced in [`MigrationManifest`] (`#283`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DualBootGuidance {
    pub detected: bool,
    pub source_os: SourceOs,
    pub mount_foreign_os_readonly: bool,
    pub disable_fast_startup_or_hibernation: bool,
    pub preserve_foreign_efi_entries: bool,
    pub shared_workspace_recommendation: String,
    pub steps: Vec<String>,
}

/// Explicit guidance for unavailable cloud-synced placeholder files (OneDrive / iCloud / Dropbox).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloudPlaceholderGuidance {
    pub source_path: String,
    pub provider: String,
    pub remote_size_bytes: u64,
    pub copied: bool,
    pub action_required: String,
}

/// Explicit guidance for encrypted or locked source volumes (BitLocker / FileVault / LUKS).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedVolumeGuidance {
    pub volume_id: String,
    pub source_os: SourceOs,
    pub encryption_kind: String,
    pub raw_partition_import_blocked: bool,
    pub portable_export_fallback: bool,
    pub bypass_attempted: bool,
    pub steps: Vec<String>,
}

/// Fail-closed error type for `#283` RusticOS Passport and `#320` Personal Migration Trial.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PassportError {
    InvalidArgument(&'static str),
    ForbiddenWorkspacePath(String),
    EncryptedOrLockedVolume {
        volume_id: String,
        encryption_kind: String,
        portable_export_fallback: bool,
        guidance: Box<EncryptedVolumeGuidance>,
    },
    SourceModifiedDuringImport,
    DigestVerificationFailed {
        path: String,
    },
    ConsentRequired,
    ExistingDisksMustStayReadOnly,
    AutoInstallForbidden,
    MediaPrepConfirmationRequired(&'static str),
    TargetIsNotDisposableMedium(String),
    ForbiddenSampleSourcePath(String),
    ItemNotManagedBySession(String),
    Filesystem(FsError),
}

impl PassportError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidArgument(_) => "passport_invalid_argument",
            Self::ForbiddenWorkspacePath(_) => "passport_forbidden_workspace_path",
            Self::EncryptedOrLockedVolume { .. } => "passport_encrypted_or_locked_volume",
            Self::SourceModifiedDuringImport => "passport_source_modified_during_import",
            Self::DigestVerificationFailed { .. } => "passport_digest_verification_failed",
            Self::ConsentRequired => "trial_consent_required",
            Self::ExistingDisksMustStayReadOnly => "trial_existing_disks_must_stay_read_only",
            Self::AutoInstallForbidden => "trial_auto_install_forbidden",
            Self::MediaPrepConfirmationRequired(_) => "trial_media_prep_confirmation_required",
            Self::TargetIsNotDisposableMedium(_) => "trial_target_not_disposable_medium",
            Self::ForbiddenSampleSourcePath(_) => "trial_forbidden_sample_source_path",
            Self::ItemNotManagedBySession(_) => "passport_item_not_managed_by_session",
            Self::Filesystem(_) => "passport_filesystem_error",
        }
    }
}

impl From<FsError> for PassportError {
    fn from(err: FsError) -> Self {
        Self::Filesystem(err)
    }
}

/// Normalizes and validates that a Passport staging workspace stays in a dedicated user workspace,
/// never targeting `/`, `/boot`, `/etc`, `/vault`, `/bin`, `/lib`, or path traversal segments.
pub fn validate_staging_workspace(raw: &str) -> Result<String, PassportError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.starts_with('/') || trimmed.contains('\0') {
        return Err(PassportError::ForbiddenWorkspacePath(trimmed.to_string()));
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." || seg.contains('\\') {
            return Err(PassportError::ForbiddenWorkspacePath(trimmed.to_string()));
        }
        parts.push(seg);
    }
    if parts.len() < 2 {
        return Err(PassportError::ForbiddenWorkspacePath(trimmed.to_string()));
    }
    let norm = format!("/{}", parts.join("/"));
    if is_forbidden_system_path(&norm) {
        return Err(PassportError::ForbiddenWorkspacePath(norm));
    }
    Ok(norm)
}

/// Returns `true` for protected system, vault, or boot roots that Passport/Trial must never target.
pub fn is_forbidden_system_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower == "/"
        || lower == "/vault"
        || lower.starts_with("/vault/")
        || lower == "/var/vault.rfsenc"
        || lower == "/etc"
        || lower.starts_with("/etc/")
        || lower == "/boot"
        || lower.starts_with("/boot/")
        || lower == "/efi"
        || lower.starts_with("/efi/")
        || lower == "/bin"
        || lower.starts_with("/bin/")
        || lower == "/lib"
        || lower.starts_with("/lib/")
}

/// Formats a 32-byte SHA-256 digest as lowercase hexadecimal.
pub fn hex_digest(digest: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}
