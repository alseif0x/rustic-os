// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` RusticOS Portability Engine:
//! - Issue `#323`: No Vendor Lock-in Open Workspace Exit Export (`rustic-exit-export-v1`)
//!   and separate authenticated `ChaCha20Poly1305` `ProtectedCredentialHandoff`
//!   (`rustic-cred-handoff-v1`) with explicit `NonExportableHardwareBound` TPM/FIDO2 guidance.
//! - Issue `#305`: Reproducible App Environment Transfer (`.rcapsule`, `rustic-rcapsule-v1`)
//!   distinguishing `PortableRecipe` vs `CompleteOfflineBundle`, enforcing bounded pre-execution
//!   inspection, license compliance, and isolated `RusticFS` staging.
//!
//! Architectural invariants (`ADR-0002`, `ADR-0005`, `ADR-0007`, Clean Edition):
//! - ONE unified [`SecretGrantScrubber`] strips active sessions, authority grants, tokens,
//!   private keys, API keys, live processes, and permissions from BOTH ordinary exit exports
//!   and default `.rcapsule` archives (`leaked_secret_count == 0`, `leaked_grant_count == 0`).
//! - Zero kernel changes and zero `RusticFS` on-disk layout changes (`ADR-0005`).
//! - Zero exported `ADR-0002` grants; imported environments require brand-new target grants
//!   (`imported_grants_from_source == 0`) and all exported automations carry
//!   `enabled_on_import: false`.
//! - Protected credential handoff is strictly separate from ordinary exit export, requires
//!   explicit `ADR-0007` hardware confirmation (`>= 800 ms`), and never attempts to extract
//!   hardware-bound TPM/FIDO2 private keys.
//! - Clean Edition safe: 0% AI, 100% offline-capable, zero new third-party crates.

pub mod cred_handoff;
pub mod exit_export;
pub mod manifest;
pub mod rcapsule;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use rustic_rusticfs::{Error as FsError, FsckReport};

pub use cred_handoff::{
    CRED_HANDOFF_MAGIC, CredentialHandoffApproval, CredentialPortabilityClass,
    CredentialSourceItem, HardwareBoundKind, HardwareBoundReplacementGuide,
    PortableCredentialEntry, ProtectedCredentialHandoff, create_protected_credential_handoff,
    open_protected_credential_handoff, read_protected_handoff_from_fs,
    write_protected_handoff_to_fs,
};
pub use exit_export::{
    ExitExportSession, migrate_exit_manifest_v0_to_v1, preview_exit_export,
    verify_exit_export_archive,
};
pub use manifest::{
    ScrubAudit, ScrubDecision, ScrubFinding, ScrubReason, ScrubSummary, ScrubbedItem,
    SecretGrantScrubber, compute_fs_snapshot_digest, hex_digest, parse_hex_digest,
    validate_archive_rel_path, validate_workspace_root,
};
pub use rcapsule::{
    CapsuleDependency, CapsuleMode, CapsulePackOptions, CapsuleProvenance, CapsuleResumeRecord,
    InspectionFinding, InspectionSeverity, RcapsuleArchive, RcapsuleInspectionReport,
    RcapsuleManifest, RcapsulePackReport, RcapsuleSource, RcapsuleStageOptions,
    RcapsuleStageReport, TargetHostProfile, inspect_rcapsule, pack_rcapsule, read_rcapsule_from_fs,
    stage_rcapsule_into_workspace, write_rcapsule_to_fs,
};

/// Stable versioned schema identifier for `#323` Open Workspace Exit Export (`v1`).
pub const EXIT_EXPORT_SCHEMA_V1: &str = "rustic-exit-export-v1";
/// Legacy schema identifier accepted for deterministic `v0 -> v1` migration mapping.
pub const EXIT_EXPORT_SCHEMA_V0: &str = "rustic-exit-export-v0";
/// Stable versioned schema identifier for `#305` `.rcapsule` App Environment Archive.
pub const RCAPSULE_SCHEMA_V1: &str = "rustic-rcapsule-v1";
/// Stable versioned schema identifier for `#323` separate protected credential handoff.
pub const CRED_HANDOFF_SCHEMA_V1: &str = "rustic-cred-handoff-v1";
/// Hard upper bound on `.rcapsule` unpacked payload bytes enforced by pre-execution inspection.
pub const MAX_CAPSULE_UNPACK_BYTES: u64 = 64 * 1024 * 1024;
/// Minimum `ADR-0007` hardware-confirmation arming delay (ms) for protected credential handoff.
pub const PORTABILITY_CONFIRM_ARMING_DELAY_MS: u64 = 800;
/// Default chunk size in bytes for resumable chunked `RusticFS` exit exports.
pub const DEFAULT_EXPORT_CHUNK_BYTES: usize = 4096;

/// Sensitivity tier surfaced in pre-export previews.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SensitivityLevel {
    Public,
    Personal,
    Sensitive,
    RestrictedExcluded,
}

impl SensitivityLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Personal => "personal",
            Self::Sensitive => "sensitive",
            Self::RestrictedExcluded => "restricted_excluded",
        }
    }
}

/// Canonical manifest record for one exported or bundled payload file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveEntryDigest {
    pub archive_path: String,
    pub sha256_hex: String,
    pub size_bytes: u64,
    pub media_type: String,
    pub category: String,
}

/// Explicit documentation of any lossy open-format conversion during export.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LossyConversionNote {
    pub source_path: String,
    pub exported_path: String,
    pub source_format: String,
    pub exported_format: String,
    pub lost_features: Vec<String>,
    pub mitigation: String,
}

/// Third-party licensing or DRM restriction surfaced in pre-export preview.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThirdPartyRestriction {
    pub item_path: String,
    pub vendor_or_owner: String,
    pub reason: String,
    pub exportable: bool,
}

/// Shared-ownership disclosure surfaced in pre-export preview.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedOwnershipNote {
    pub item_path: String,
    pub primary_owner: String,
    pub collaborators: Vec<String>,
    pub scope_note: String,
}

/// Dangling or external link surfaced in pre-export preview without failing valid files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnresolvedReference {
    pub source_path: String,
    pub target_reference: String,
    pub reason: String,
}

/// One workspace document or binary attachment stored on real `RusticFS`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocumentSourceSpec {
    pub fs_path: String,
    pub export_rel_path: String,
    pub media_type: String,
    pub is_binary_attachment: bool,
    pub sensitivity: SensitivityLevel,
    pub explicit_secret_or_grant: bool,
    pub proprietary_format: Option<String>,
    pub lost_features_on_open_export: Vec<String>,
    pub third_party_restriction: Option<ThirdPartyRestriction>,
    pub shared_ownership: Option<SharedOwnershipNote>,
    pub linked_fs_paths: Vec<String>,
}

/// Open vCard-exportable contact record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactRecord {
    pub uid: String,
    pub full_name: String,
    pub emails: Vec<String>,
    pub phones: Vec<String>,
    pub organization: Option<String>,
    pub note: Option<String>,
}

/// Open ICS-exportable calendar event with explicit IANA timezone (`TZID`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CalendarEventRecord {
    pub uid: String,
    pub summary: String,
    pub iana_timezone: String,
    pub dtstart_local: String,
    pub dtend_local: String,
    pub location: Option<String>,
    pub description: Option<String>,
}

/// Open JSON-exportable project history record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectHistoryEntry {
    pub project_id: String,
    pub revision: u64,
    pub timestamp_utc: String,
    pub summary: String,
    pub changed_paths: Vec<String>,
}

/// Memory record: exported ONLY when `authorized_for_export == true` and secret-clean.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizedMemoryRecord {
    pub memory_id: String,
    pub scope: String,
    pub authorized_for_export: bool,
    pub content: String,
    pub created_utc: String,
}

/// Reusable skill record exported in open Markdown + JSON index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SkillExportRecord {
    pub skill_id: String,
    pub name: String,
    pub version: String,
    pub spdx_license: String,
    pub definition_markdown: String,
}

/// Automation workflow record — ALWAYS serialized with `enabled_on_import: false`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutomationExportRecord {
    pub automation_id: String,
    pub name: String,
    pub trigger_spec: String,
    pub action_spec: String,
    pub was_enabled_on_source: bool,
}

/// Model configuration record (API keys/tokens scrubbed; cleanly empty on 0% AI Clean Edition).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelSettingsRecord {
    pub profile_name: String,
    pub provider_kind: String,
    pub model_id: String,
    pub local_only: bool,
    pub parameters: BTreeMap<String, String>,
}

/// Compatible third-party or native app record exported in open JSON.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompatibleAppRecord {
    pub app_id: String,
    pub app_version: String,
    pub open_format: String,
    pub payload_json: String,
    pub proprietary_extensions_dropped: Vec<String>,
}

/// Complete workspace export specification referencing real files on `source_fs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceExportSource {
    pub workspace_id: String,
    pub source_root: String,
    pub created_utc: String,
    pub clean_edition: bool,
    pub documents: Vec<DocumentSourceSpec>,
    pub preferences: BTreeMap<String, String>,
    pub contacts: Vec<ContactRecord>,
    pub calendars: Vec<CalendarEventRecord>,
    pub project_history: Vec<ProjectHistoryEntry>,
    pub memories: Vec<AuthorizedMemoryRecord>,
    pub skills: Vec<SkillExportRecord>,
    pub automations: Vec<AutomationExportRecord>,
    pub model_settings: Vec<ModelSettingsRecord>,
    pub compatible_apps: Vec<CompatibleAppRecord>,
    pub runtime_state_paths: Vec<String>,
}

/// Options configuring chunked resumable export behavior.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceExportOptions {
    pub export_root: String,
    pub chunk_size_bytes: usize,
    pub verify_readback_digests: bool,
}

impl WorkspaceExportOptions {
    pub fn for_dest(export_root: impl Into<String>) -> Self {
        Self {
            export_root: export_root.into(),
            chunk_size_bytes: DEFAULT_EXPORT_CHUNK_BYTES,
            verify_readback_digests: true,
        }
    }
}

/// Explicit preview exclusion record shown to the user before export begins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreviewExclusion {
    pub source_ref: String,
    pub category: String,
    pub reason: String,
}

/// Read-only pre-export preview reporting size, sensitivity, exclusions, third-party
/// restrictions, shared ownership, unresolved references, and lossy conversions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitExportPreview {
    pub schema_version: String,
    pub workspace_id: String,
    pub estimated_total_bytes: u64,
    pub included_entry_count: usize,
    pub category_counts: BTreeMap<String, usize>,
    pub sensitivity_breakdown: BTreeMap<String, usize>,
    pub exclusions: Vec<PreviewExclusion>,
    pub third_party_restrictions: Vec<ThirdPartyRestriction>,
    pub shared_ownership_notes: Vec<SharedOwnershipNote>,
    pub unresolved_references: Vec<UnresolvedReference>,
    pub lossy_conversions: Vec<LossyConversionNote>,
    pub automations_disabled_on_import: usize,
    pub scrub_summary: ScrubSummary,
    pub source_digest: [u8; 32],
}

/// Result status of one chunked export or resume invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExitExportOutcome {
    Completed {
        exported_entries: usize,
        newly_written: usize,
        resumed_skipped: usize,
        total_bytes_written: u64,
        chunks_written: usize,
        fsck_clean: bool,
    },
    Interrupted {
        checkpoint_id: String,
        completed_entries: usize,
        remaining_entries: usize,
        bytes_written_so_far: u64,
        fsck_clean: bool,
    },
}

/// Full auditable report returned by [`ExitExportSession`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitExportReport {
    pub schema_version: String,
    pub export_root: String,
    pub outcome: ExitExportOutcome,
    pub source_digest_before: [u8; 32],
    pub source_digest_after: [u8; 32],
    pub source_unchanged: bool,
    pub leaked_secret_count: usize,
    pub leaked_grant_count: usize,
    pub imported_automations_disabled: bool,
    pub scrub_summary: ScrubSummary,
    pub lossy_conversions: Vec<LossyConversionNote>,
    pub fsck_report: FsckReport,
}

/// Result of independently verifying an exported `rustic-exit-export-v1` directory on `RusticFS`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitArchiveVerification {
    pub schema_version: String,
    pub status: String,
    pub verified_file_count: usize,
    pub leaked_secret_count: usize,
    pub leaked_grant_count: usize,
    pub automations_disabled_on_import: bool,
    pub clean_edition_compatible: bool,
}

/// Output of deterministic `rustic-exit-export-v0` -> `rustic-exit-export-v1` schema mapping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigratedExitManifest {
    pub migrated_from: String,
    pub target_schema: String,
    pub workspace_id: String,
    pub automations_enabled_on_import: bool,
    pub stripped_legacy_grants: usize,
    pub default_timezone_mapped: String,
    pub migration_notes: Vec<String>,
    pub upgraded_manifest_json: String,
}

/// Fail-closed error type shared across `#323` Exit Export, Protected Credential Handoff,
/// and `#305` `.rcapsule` packing, inspection, and isolated staging.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PortabilityError {
    InvalidArgument(&'static str),
    ForbiddenPath(String),
    PathTraversalDetected(String),
    SecretOrGrantLeakDetected {
        path: String,
        reason: ScrubReason,
    },
    DestinationOutOfSpace {
        dest_path: String,
        required_bytes: u64,
        available_bytes: u64,
    },
    SourceModifiedDuringExport,
    UnsupportedSchemaVersion(String),
    DigestMismatch {
        path: String,
    },
    UnpackSizeLimitExceeded {
        required_bytes: u64,
        max_bytes: u64,
    },
    IncompatibleArchitecture {
        expected: String,
        found: String,
    },
    IncompatibleAbiVersion {
        expected: String,
        found: String,
    },
    UnavailableDependency {
        name: String,
        version: String,
        reason: String,
    },
    MalformedArchive(String),
    SourceGrantsForbidden,
    CredentialAuthFailed,
    HardwareConfirmationRequired(&'static str),
    NonExportableCredentialRequested(String),
    Interrupted {
        checkpoint_id: String,
        completed_entries: usize,
        remaining_entries: usize,
    },
    Filesystem(FsError),
}

impl PortabilityError {
    /// Stable machine-readable error code for diagnostics, audit logs, and broker responses.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidArgument(_) => "portability_invalid_argument",
            Self::ForbiddenPath(_) => "portability_forbidden_path",
            Self::PathTraversalDetected(_) => "portability_path_traversal_detected",
            Self::SecretOrGrantLeakDetected { .. } => "portability_secret_or_grant_leak_detected",
            Self::DestinationOutOfSpace { .. } => "portability_destination_out_of_space",
            Self::SourceModifiedDuringExport => "portability_source_modified_during_export",
            Self::UnsupportedSchemaVersion(_) => "portability_unsupported_schema_version",
            Self::DigestMismatch { .. } => "portability_digest_mismatch",
            Self::UnpackSizeLimitExceeded { .. } => "portability_unpack_size_limit_exceeded",
            Self::IncompatibleArchitecture { .. } => "portability_incompatible_architecture",
            Self::IncompatibleAbiVersion { .. } => "portability_incompatible_abi_version",
            Self::UnavailableDependency { .. } => "portability_unavailable_dependency",
            Self::MalformedArchive(_) => "portability_malformed_archive",
            Self::SourceGrantsForbidden => "portability_source_grants_forbidden",
            Self::CredentialAuthFailed => "portability_credential_auth_failed",
            Self::HardwareConfirmationRequired(_) => "portability_hardware_confirmation_required",
            Self::NonExportableCredentialRequested(_) => "portability_non_exportable_credential",
            Self::Interrupted { .. } => "portability_export_interrupted",
            Self::Filesystem(_) => "portability_filesystem_error",
        }
    }
}

impl fmt::Display for PortabilityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(msg) => write!(f, "invalid portability argument: {msg}"),
            Self::ForbiddenPath(p) => write!(f, "forbidden path: {p}"),
            Self::PathTraversalDetected(p) => write!(f, "path traversal rejected: {p}"),
            Self::SecretOrGrantLeakDetected { path, reason } => {
                write!(
                    f,
                    "secret/grant leak blocked at '{path}' ({})",
                    reason.as_str()
                )
            }
            Self::DestinationOutOfSpace {
                dest_path,
                required_bytes,
                available_bytes,
            } => write!(
                f,
                "destination out of space at '{dest_path}': need {required_bytes} B, have {available_bytes} B"
            ),
            Self::SourceModifiedDuringExport => {
                f.write_str("source workspace changed during read-only export")
            }
            Self::UnsupportedSchemaVersion(v) => write!(f, "unsupported schema version: {v}"),
            Self::DigestMismatch { path } => write!(f, "SHA-256 digest mismatch for '{path}'"),
            Self::UnpackSizeLimitExceeded {
                required_bytes,
                max_bytes,
            } => write!(
                f,
                "capsule unpack size {required_bytes} exceeds limit {max_bytes}"
            ),
            Self::IncompatibleArchitecture { expected, found } => {
                write!(f, "incompatible arch: host='{expected}', capsule='{found}'")
            }
            Self::IncompatibleAbiVersion { expected, found } => {
                write!(f, "incompatible ABI: host='{expected}', capsule='{found}'")
            }
            Self::UnavailableDependency {
                name,
                version,
                reason,
            } => write!(f, "unavailable dependency '{name}@{version}': {reason}"),
            Self::MalformedArchive(msg) => write!(f, "malformed archive: {msg}"),
            Self::SourceGrantsForbidden => {
                f.write_str("ADR-0002 violation: source-machine grants cannot be imported")
            }
            Self::CredentialAuthFailed => {
                f.write_str("protected credential handoff authentication failed")
            }
            Self::HardwareConfirmationRequired(msg) => {
                write!(f, "ADR-0007 hardware confirmation required: {msg}")
            }
            Self::NonExportableCredentialRequested(id) => {
                write!(f, "hardware-bound credential '{id}' cannot be exported")
            }
            Self::Interrupted {
                checkpoint_id,
                completed_entries,
                remaining_entries,
            } => write!(
                f,
                "interrupted at '{checkpoint_id}' ({completed_entries} done, {remaining_entries} remaining)"
            ),
            Self::Filesystem(err) => write!(f, "filesystem error: {err}"),
        }
    }
}

impl core::error::Error for PortabilityError {}

impl From<FsError> for PortabilityError {
    fn from(err: FsError) -> Self {
        Self::Filesystem(err)
    }
}
