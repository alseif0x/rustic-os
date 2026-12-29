// SPDX-License-Identifier: Apache-2.0
//! Independent Offline RusticOS Rescue (`#282`) core (`continuum-rescue-v1`).
//!
//! Architectural invariants (`ADR-0002`, `ADR-0005`, `ADR-0007`, Clean Edition):
//! - Zero AI (`ai_enabled == false`), zero network required (`offline_capable == true`),
//!   keyboard-navigable rescue console workflow carrying independent [`RescueVersionInfo`].
//! - Strictly defaults to **read-only discovery** ([`MountMode::ReadOnly`]) using a
//!   non-writable [`ReadOnlyBlockDevice`] wrapper and pre/post disk SHA-256 digests proving
//!   source installations stay byte-unchanged during inspection and export.
//! - Unambiguous disk & installation identification: fails closed with actionable next steps on
//!   [`RescueError::AmbiguousDiskSelection`], [`RescueError::UnsupportedFilesystem`], and
//!   [`RescueError::UnavailableCredentials`] (encryption & authentication strictly enforced).
//! - Authorized encrypted volume unlock (`EncryptedBlockDevice`), SHA-256 verified file export
//!   from unbootable installations, real `RusticFs::fsck` storage & memory diagnostics, and
//!   secret-redacted diagnostic bundle export.
//! - Previewed explicit-target reversible operations (`BootRepair`, `DriverDisablement`,
//!   `ConfigRestore`, `SlotRollback`, `ReinstallPreservingDocuments`) requiring explicit target
//!   selection + backup verification + recovery plan before ANY write, preserving unrelated
//!   dual-boot entries (`unrelated_boot_entries_preserved == true`), and maintaining a bounded
//!   serialized [`RescueJournal`] surviving interrupted repair + USB restart.

pub mod discovery;
pub mod export;
pub mod journal;
pub mod repair_plan;

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use rustic_rusticfs::Error as FsError;

pub use discovery::{
    DiskInventoryEntry, DiskProbeReport, DualBootEntry, FilesystemKind, InstallationCandidate,
    ReadOnlyBlockDevice, ReadOnlyEncryptedFs, UnlockedVolumeInfo, compute_device_digest,
    identify_target_installation, inspect_block_device_readonly, unlock_encrypted_volume_readonly,
};
pub use export::{
    DiagnosticBundleExport, ExportedFileRecord, FileExportReport, MemoryCheckReport,
    StorageHealthReport, export_files_verified_readonly, export_redacted_diagnostic_bundle,
    run_memory_and_storage_checks,
};
pub use journal::{
    MAX_RESCUE_JOURNAL_ENTRIES, RescueJournal, RescueJournalEntry, RescueJournalPhase,
    RescueRecoveryAction, RescueUsbRestartRecovery, reconcile_after_usb_restart,
};
pub use repair_plan::{
    BackupVerification, RescueExecutionReceipt, RescueInterruptPoint, RescueOperationKind,
    RescueOperationPayload, RescueRepairPlan, RescueTargetSelection, execute_rescue_plan,
    preview_rescue_plan,
};

/// Stable versioned schema identifier for `#282` Independent Offline RusticOS Rescue.
pub const RESCUE_SCHEMA_VERSION: &str = "continuum-rescue-v1";

/// Minimum `ADR-0007` physical-console confirmation hold time (ms) before enabling write ops.
pub const RESCUE_CONFIRM_ARMING_DELAY_MS: u64 = 800;

/// Mount discipline for target volumes inside a rescue session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MountMode {
    /// Strict read-only inspection and export (default for every rescue session).
    ReadOnly,
    /// Explicit write elevation authorized only after target selection, backup verification,
    /// previewed recovery plan, and physical confirmation.
    AuthorizedReadWrite,
}

impl MountMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::AuthorizedReadWrite => "authorized_read_write",
        }
    }
}

/// Independent identity carried by every RusticOS Rescue media/session (`#282`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RescueVersionInfo {
    pub schema_version: String,
    pub rescue_build_version: String,
    pub profile_id: String,
    pub image_identity: String,
    pub offline_capable: bool,
    pub ai_enabled: bool,
    pub network_required: bool,
}

impl RescueVersionInfo {
    pub fn independent_default() -> Self {
        Self {
            schema_version: RESCUE_SCHEMA_VERSION.to_string(),
            rescue_build_version: "rusticos-rescue-2026.4-offline".to_string(),
            profile_id: "rescue".to_string(),
            image_identity: "rustic-image-profile-v1:rescue:0pct-ai".to_string(),
            offline_capable: true,
            ai_enabled: false,
            network_required: false,
        }
    }
}

/// Keyboard-navigable top-level commands exposed by the offline Rescue console.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RescueMenuCommand {
    InspectDisksReadOnly,
    UnlockEncryptedVolume,
    ExportUserFiles,
    RunStorageAndMemoryChecks,
    ExportDiagnosticBundle,
    PreviewAndApplyRepair,
    InspectRecoveryJournal,
    RebootSafely,
}

impl RescueMenuCommand {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InspectDisksReadOnly => "inspect_disks_read_only",
            Self::UnlockEncryptedVolume => "unlock_encrypted_volume",
            Self::ExportUserFiles => "export_user_files",
            Self::RunStorageAndMemoryChecks => "run_storage_and_memory_checks",
            Self::ExportDiagnosticBundle => "export_diagnostic_bundle",
            Self::PreviewAndApplyRepair => "preview_and_apply_repair",
            Self::InspectRecoveryJournal => "inspect_recovery_journal",
            Self::RebootSafely => "reboot_safely",
        }
    }
}

/// Single accessible keyboard-navigable menu entry in the Rescue console.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RescueMenuItem {
    pub index: usize,
    pub hotkey: char,
    pub command: RescueMenuCommand,
    pub label: String,
    pub read_only_safe: bool,
    pub screen_reader_hint: String,
}

/// Pure `#![no_std]` keyboard-first Rescue session model (works with zero mouse, zero GPU
/// compositor, zero network, and 0% AI).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RescueSession {
    pub version: RescueVersionInfo,
    pub mount_mode: MountMode,
    pub selected_index: usize,
    pub menu_items: Vec<RescueMenuItem>,
    pub selected_target: Option<RescueTargetSelection>,
    pub backup_verification: Option<BackupVerification>,
    pub journal: RescueJournal,
}

impl Default for RescueSession {
    fn default() -> Self {
        Self::new()
    }
}

impl RescueSession {
    /// Creates a new offline 0% AI rescue session defaulting strictly to [`MountMode::ReadOnly`].
    pub fn new() -> Self {
        let menu_items = vec![
            RescueMenuItem {
                index: 0,
                hotkey: '1',
                command: RescueMenuCommand::InspectDisksReadOnly,
                label: "Inspect disks and RusticOS installations (read-only)".to_string(),
                read_only_safe: true,
                screen_reader_hint: "Press 1 or Enter to scan disks strictly read-only."
                    .to_string(),
            },
            RescueMenuItem {
                index: 1,
                hotkey: '2',
                command: RescueMenuCommand::UnlockEncryptedVolume,
                label: "Unlock encrypted RusticFS volume with passphrase".to_string(),
                read_only_safe: true,
                screen_reader_hint: "Press 2 to authenticate an encrypted volume read-only."
                    .to_string(),
            },
            RescueMenuItem {
                index: 2,
                hotkey: '3',
                command: RescueMenuCommand::ExportUserFiles,
                label: "Export user documents with SHA-256 verification".to_string(),
                read_only_safe: true,
                screen_reader_hint: "Press 3 to copy user documents read-only and verify SHA-256."
                    .to_string(),
            },
            RescueMenuItem {
                index: 3,
                hotkey: '4',
                command: RescueMenuCommand::RunStorageAndMemoryChecks,
                label: "Run storage (fsck) and memory health diagnostics".to_string(),
                read_only_safe: true,
                screen_reader_hint: "Press 4 to run read-only storage fsck and memory diagnostics."
                    .to_string(),
            },
            RescueMenuItem {
                index: 4,
                hotkey: '5',
                command: RescueMenuCommand::ExportDiagnosticBundle,
                label: "Export redacted diagnostic bundle".to_string(),
                read_only_safe: true,
                screen_reader_hint: "Press 5 to generate a secret-redacted diagnostic bundle."
                    .to_string(),
            },
            RescueMenuItem {
                index: 5,
                hotkey: '6',
                command: RescueMenuCommand::PreviewAndApplyRepair,
                label: "Preview reversible repair plan (explicit target + backup required)"
                    .to_string(),
                read_only_safe: false,
                screen_reader_hint:
                    "Press 6 to preview a reversible repair; writes stay blocked until verified."
                        .to_string(),
            },
            RescueMenuItem {
                index: 6,
                hotkey: '7',
                command: RescueMenuCommand::InspectRecoveryJournal,
                label: "Inspect or reconcile interrupted rescue journal".to_string(),
                read_only_safe: true,
                screen_reader_hint: "Press 7 to view or recover interrupted rescue operations."
                    .to_string(),
            },
            RescueMenuItem {
                index: 7,
                hotkey: '8',
                command: RescueMenuCommand::RebootSafely,
                label: "Flush and reboot safely".to_string(),
                read_only_safe: true,
                screen_reader_hint: "Press 8 to cleanly reboot.".to_string(),
            },
        ];

        Self {
            version: RescueVersionInfo::independent_default(),
            mount_mode: MountMode::ReadOnly,
            selected_index: 0,
            menu_items,
            selected_target: None,
            backup_verification: None,
            journal: RescueJournal::new(),
        }
    }

    pub fn focus_next(&mut self) -> &RescueMenuItem {
        if !self.menu_items.is_empty() {
            self.selected_index = (self.selected_index + 1) % self.menu_items.len();
        }
        &self.menu_items[self.selected_index]
    }

    pub fn focus_prev(&mut self) -> &RescueMenuItem {
        if !self.menu_items.is_empty() {
            self.selected_index = if self.selected_index == 0 {
                self.menu_items.len() - 1
            } else {
                self.selected_index - 1
            };
        }
        &self.menu_items[self.selected_index]
    }

    pub fn select_by_hotkey(&mut self, key: char) -> Option<&RescueMenuItem> {
        let pos = self.menu_items.iter().position(|item| item.hotkey == key)?;
        self.selected_index = pos;
        self.menu_items.get(pos)
    }

    pub fn active_command(&self) -> RescueMenuCommand {
        self.menu_items[self.selected_index].command
    }

    pub fn set_explicit_target(&mut self, target: RescueTargetSelection) {
        self.selected_target = Some(target);
    }

    pub fn record_backup_verification(&mut self, verification: BackupVerification) {
        self.backup_verification = Some(verification);
    }

    /// Authorizes read-write elevation ONLY when an explicit target has been selected, backup
    /// verification succeeded, and physical console confirmation completed the arming delay.
    pub fn authorize_write_mode(
        &mut self,
        physical_confirmed: bool,
        arming_elapsed_ms: u64,
    ) -> Result<MountMode, RescueError> {
        if self.selected_target.is_none() {
            return Err(RescueError::ExplicitTargetRequired);
        }
        let backup_ok = self
            .backup_verification
            .as_ref()
            .is_some_and(|b| b.verified);
        if !backup_ok {
            return Err(RescueError::BackupVerificationRequired);
        }
        if !physical_confirmed || arming_elapsed_ms < RESCUE_CONFIRM_ARMING_DELAY_MS {
            return Err(RescueError::PhysicalConfirmationRequired);
        }
        self.mount_mode = MountMode::AuthorizedReadWrite;
        Ok(self.mount_mode)
    }

    /// Drops back to strict [`MountMode::ReadOnly`].
    pub fn return_to_read_only(&mut self) {
        self.mount_mode = MountMode::ReadOnly;
    }
}

/// Fail-closed errors returned by `#282` Rescue discovery, unlock, export, and repair flows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RescueError {
    ReadOnlyWriteRefused,
    ExplicitTargetRequired,
    BackupVerificationRequired,
    PhysicalConfirmationRequired,
    AmbiguousDiskSelection {
        candidates: Vec<String>,
        next_steps: Vec<String>,
    },
    UnsupportedFilesystem {
        disk_id: String,
        filesystem: FilesystemKind,
        next_steps: Vec<String>,
    },
    UnavailableCredentials {
        disk_id: String,
        next_steps: Vec<String>,
    },
    AuthenticationFailed {
        disk_id: String,
        next_steps: Vec<String>,
    },
    TargetNotFound(String),
    TargetDigestMismatch,
    PlanDigestMismatch,
    DualBootPreservationViolation(String),
    UserDocumentPreservationViolation(String),
    ExportVerificationFailed(String),
    InvalidJournalFormat,
    InterruptedOperationPending {
        op_id: u64,
        snapshot_name: String,
    },
    NoInterruptedOperation,
    Filesystem(FsError),
}

impl RescueError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::ReadOnlyWriteRefused => "rescue_read_only_write_refused",
            Self::ExplicitTargetRequired => "rescue_explicit_target_required",
            Self::BackupVerificationRequired => "rescue_backup_verification_required",
            Self::PhysicalConfirmationRequired => "rescue_physical_confirmation_required",
            Self::AmbiguousDiskSelection { .. } => "rescue_ambiguous_disk_selection",
            Self::UnsupportedFilesystem { .. } => "rescue_unsupported_filesystem",
            Self::UnavailableCredentials { .. } => "rescue_unavailable_credentials",
            Self::AuthenticationFailed { .. } => "rescue_authentication_failed",
            Self::TargetNotFound(_) => "rescue_target_not_found",
            Self::TargetDigestMismatch => "rescue_target_digest_mismatch",
            Self::PlanDigestMismatch => "rescue_plan_digest_mismatch",
            Self::DualBootPreservationViolation(_) => "rescue_dual_boot_preservation_violation",
            Self::UserDocumentPreservationViolation(_) => {
                "rescue_user_document_preservation_violation"
            }
            Self::ExportVerificationFailed(_) => "rescue_export_verification_failed",
            Self::InvalidJournalFormat => "rescue_invalid_journal_format",
            Self::InterruptedOperationPending { .. } => "rescue_interrupted_operation_pending",
            Self::NoInterruptedOperation => "rescue_no_interrupted_operation",
            Self::Filesystem(_) => "rescue_filesystem_error",
        }
    }
}

impl From<FsError> for RescueError {
    fn from(err: FsError) -> Self {
        Self::Filesystem(err)
    }
}
