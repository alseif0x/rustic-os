// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Continuum Privacy, Bounded History Retention, Revocation Invalidation,
//! and Crash-Safe Compaction Recovery (`#357`).
//!
//! Architectural invariants:
//! - **`ADR-0002` (Concrete Authority, Zero Coarse Tiers):** Per-space explicit scope lists
//!   and current [`CallerAuthView`] enforcement across graph traversal, UI listings, derived
//!   cache lookups, promotions, and diagnostic exports. Revoked sources invalidate immediately
//!   and never revive across reboots.
//! - **`ADR-0005` (Clean Storage Separation):** Strictly in-memory `#![no_std]` engine with
//!   zero writes into `RusticFS` metadata sectors and strict 3-plane separation between
//!   optional recovery journal metadata, reference-counted pinned revisions, and immutable
//!   required `audit_chain` obligation links.
//! - **`ADR-0007` (Hardware-Only Protected Boundaries & Non-AI Local Recovery):** Protected
//!   prompts (`TRUSTED_PROMPT_*`, `LOGIN_AUTH_*`), `/vault/...`, `/etc/shadow`, `/etc/keyring`,
//!   raw input streams, credentials, and unrelated app data are structurally excluded and can
//!   never be overridden. Local recovery stays strictly independent of agent memory
//!   (`independent_of_agent_memory == true`), and manual file operations remain available even
//!   when `capture_enabled == false`.

mod auth;
mod compaction;
mod policy;
mod store;

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

pub use auth::{
    CallerAuthView, CausalGraphNode, DerivedCacheView, JournalViewEntry, PinnedRevisionView,
    RedactedDiagnosticsExport, RevisionExpirationReport, RevocationInvalidationReport,
};
pub use compaction::{
    CompactInterruptPoint, CompactionPhase, CompactionReport, RebootRecoveryReport,
};
pub use policy::{
    ContinuumPrivacyPolicy, contains_sensitive_marker, evaluate_capture_eligibility,
    execute_manual_file_op_allowed, is_hard_excluded_path, redact_continuum_text,
};
pub use store::{
    CaptureEventInput, CaptureOutcome, ContinuumPrivacyStore, DerivedCacheInput,
    ManualFileOpReceipt, ManualFileOpRequest, NewRecoveryPlanParams, PinRevisionRequest,
};

/// Stable schema identifier for Continuum privacy policies, snapshots, and redacted exports.
pub const CONTINUUM_PRIVACY_SCHEMA_VERSION: &str = "rustic-continuum-privacy-v1";
/// Maximum UTF-8 bytes allowed in a space identifier.
pub const MAX_SPACE_ID_LEN: usize = 64;
/// Maximum UTF-8 characters retained in a single-line metadata note (never raw file content).
pub const MAX_METADATA_NOTE_LEN: usize = 96;
/// Maximum included or excluded scope entries per [`ContinuumPrivacyPolicy`].
pub const MAX_SCOPES_PER_POLICY: usize = 64;
/// Maximum custom synthetic secret markers configurable per policy.
pub const MAX_SYNTHETIC_MARKERS: usize = 32;
/// Maximum retained [`EvidenceGap`] records per store.
pub const MAX_EVIDENCE_GAPS: usize = 256;
/// Fixed conservative metadata accounting overhead per [`JournalEntry`].
pub const JOURNAL_ENTRY_OVERHEAD_BYTES: usize = 96;
/// Fixed conservative metadata accounting overhead per [`PinnedRevision`].
pub const PINNED_REVISION_OVERHEAD_BYTES: usize = 64;

/// Fail-closed validation and operation errors for Continuum privacy & retention.
///
/// Error codes and static messages intentionally omit rejected paths, restricted filenames,
/// relationships, and hidden record counts so error channels never leak excluded data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PrivacyError {
    InvalidSpaceId,
    CoarseTierForbidden,
    AgentMemoryCouplingForbidden,
    InvalidScope,
    WildcardScopeForbidden,
    HardExcludedScopeForbidden,
    TooManyScopes,
    TooManySyntheticMarkers,
    InvalidSyntheticMarker,
    InvalidPath,
    InvalidRevisionId,
    InvalidAuditHash,
    SpaceMismatch,
    PlanNotFound,
    DuplicatePlanId,
    PlanNotActive,
    ExcludedOrRevokedTarget,
    SensitiveMarkerRejected,
    QuotaExceeded,
}

impl PrivacyError {
    /// Stable machine-readable error code containing zero sensitive paths or counts.
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidSpaceId => "continuum_invalid_space_id",
            Self::CoarseTierForbidden => "continuum_coarse_tier_forbidden",
            Self::AgentMemoryCouplingForbidden => "continuum_agent_memory_coupling_forbidden",
            Self::InvalidScope => "continuum_invalid_scope",
            Self::WildcardScopeForbidden => "continuum_wildcard_scope_forbidden",
            Self::HardExcludedScopeForbidden => "continuum_hard_excluded_scope_forbidden",
            Self::TooManyScopes => "continuum_too_many_scopes",
            Self::TooManySyntheticMarkers => "continuum_too_many_synthetic_markers",
            Self::InvalidSyntheticMarker => "continuum_invalid_synthetic_marker",
            Self::InvalidPath => "continuum_invalid_path",
            Self::InvalidRevisionId => "continuum_invalid_revision_id",
            Self::InvalidAuditHash => "continuum_invalid_audit_hash",
            Self::SpaceMismatch => "continuum_space_mismatch",
            Self::PlanNotFound => "continuum_plan_not_found",
            Self::DuplicatePlanId => "continuum_duplicate_plan_id",
            Self::PlanNotActive => "continuum_plan_not_active",
            Self::ExcludedOrRevokedTarget => "continuum_excluded_or_revoked_target",
            Self::SensitiveMarkerRejected => "continuum_sensitive_marker_rejected",
            Self::QuotaExceeded => "continuum_quota_exceeded",
        }
    }

    /// Safe static opaque diagnostic message guaranteed free of restricted data.
    pub const fn opaque_message(self) -> &'static str {
        match self {
            Self::InvalidSpaceId => "Continuum space identifier is invalid.",
            Self::CoarseTierForbidden => "Coarse permission tier identifiers are forbidden.",
            Self::AgentMemoryCouplingForbidden => {
                "Local recovery must remain strictly independent of agent memory."
            }
            Self::InvalidScope => "Policy scope path is invalid.",
            Self::WildcardScopeForbidden => "Wildcard or root-wide capture scopes are forbidden.",
            Self::HardExcludedScopeForbidden => {
                "Protected system or credential scopes cannot be included in capture."
            }
            Self::TooManyScopes => "Policy scope count exceeds configured limit.",
            Self::TooManySyntheticMarkers => "Synthetic marker count exceeds configured limit.",
            Self::InvalidSyntheticMarker => "Synthetic secret marker is empty or invalid.",
            Self::InvalidPath => "Target path is invalid.",
            Self::InvalidRevisionId => "Revision identifier is invalid.",
            Self::InvalidAuditHash => "Audit obligation hash must be a 64-char hex SHA-256.",
            Self::SpaceMismatch => "Caller space does not match target Continuum space.",
            Self::PlanNotFound => "Recovery plan was not found.",
            Self::DuplicatePlanId => "Recovery plan identifier already exists.",
            Self::PlanNotActive => "Recovery plan is not active.",
            Self::ExcludedOrRevokedTarget => {
                "Target is outside authorized or non-excluded recovery scope."
            }
            Self::SensitiveMarkerRejected => {
                "Input rejected because a sensitive secret pattern was detected."
            }
            Self::QuotaExceeded => "Retained recovery storage quota was exceeded.",
        }
    }
}

/// Origin classification of a candidate event submitted to Continuum capture.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CaptureSourceKind {
    /// Regular workspace file metadata event eligible for per-space policy evaluation.
    WorkspaceFile,
    /// `ADR-0007` hardware-only Trusted System Prompt or login prompt (always excluded).
    ProtectedPrompt,
    /// Raw keyboard/pointer/HID input stream (always excluded).
    RawInputStream,
    /// Credential or keyring material (always excluded).
    CredentialStore,
    /// Unrelated application private data outside workspace scopes (always excluded).
    UnrelatedAppData,
}

impl CaptureSourceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WorkspaceFile => "workspace_file",
            Self::ProtectedPrompt => "protected_prompt",
            Self::RawInputStream => "raw_input_stream",
            Self::CredentialStore => "credential_store",
            Self::UnrelatedAppData => "unrelated_app_data",
        }
    }
}

/// Static opaque reason why a capture event was excluded from Continuum.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExclusionReason {
    ProtectedVaultPath,
    ProtectedSystemSecretPath,
    ProtectedPrompt,
    RawInputStream,
    CredentialMaterial,
    UnrelatedAppData,
    SensitiveSecretMarker,
    CaptureDisabled,
    SourceRevoked,
    UserExcludedScope,
    OutsideIncludedScope,
    InvalidPath,
}

impl ExclusionReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProtectedVaultPath => "protected_vault_path",
            Self::ProtectedSystemSecretPath => "protected_system_secret_path",
            Self::ProtectedPrompt => "protected_prompt",
            Self::RawInputStream => "raw_input_stream",
            Self::CredentialMaterial => "credential_material",
            Self::UnrelatedAppData => "unrelated_app_data",
            Self::SensitiveSecretMarker => "sensitive_secret_marker",
            Self::CaptureDisabled => "capture_disabled",
            Self::SourceRevoked => "source_revoked",
            Self::UserExcludedScope => "user_excluded_scope",
            Self::OutsideIncludedScope => "outside_included_scope",
            Self::InvalidPath => "invalid_path",
        }
    }

    /// Safe static message that never echoes rejected paths, payloads, or counts.
    pub const fn opaque_message(self) -> &'static str {
        match self {
            Self::ProtectedVaultPath => "Capture skipped: protected vault boundary excluded.",
            Self::ProtectedSystemSecretPath => {
                "Capture skipped: protected system secret path excluded."
            }
            Self::ProtectedPrompt => "Capture skipped: protected ADR-0007 prompt excluded.",
            Self::RawInputStream => "Capture skipped: raw input stream excluded.",
            Self::CredentialMaterial => "Capture skipped: credential source excluded.",
            Self::UnrelatedAppData => "Capture skipped: unrelated application data excluded.",
            Self::SensitiveSecretMarker => {
                "Capture skipped: sensitive secret pattern detected and dropped."
            }
            Self::CaptureDisabled => "Capture skipped: space capture is disabled.",
            Self::SourceRevoked => "Capture skipped: source scope is revoked.",
            Self::UserExcludedScope => "Capture skipped: path matches user-excluded scope.",
            Self::OutsideIncludedScope => "Capture skipped: path is outside included scopes.",
            Self::InvalidPath => "Capture skipped: path failed canonical validation.",
        }
    }
}

/// Manual user file operations that must ALWAYS remain available even when capture is off.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ManualFileOpKind {
    Create,
    Read,
    Write,
    Rename,
    Delete,
    Copy,
    ManualRestore,
}

impl ManualFileOpKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Read => "read",
            Self::Write => "write",
            Self::Rename => "rename",
            Self::Delete => "delete",
            Self::Copy => "copy",
            Self::ManualRestore => "manual_restore",
        }
    }
}

/// Minimal metadata operation kind recorded in Plane 1 ([`JournalEntry`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum JournalOpKind {
    Create,
    Modify,
    Rename,
    Delete,
    SnapshotRef,
    PlanPreview,
}

impl JournalOpKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Modify => "modify",
            Self::Rename => "rename",
            Self::Delete => "delete",
            Self::SnapshotRef => "snapshot_ref",
            Self::PlanPreview => "plan_preview",
        }
    }
}

/// Plane 1: Optional, quota-bounded, minimal-metadata recovery journal record.
///
/// Strictly stores metadata only (object ref, normalized path, revision id, SHA-256 content
/// digest, causal parent sequence, and bounded note) — NEVER raw file content dumps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalEntry {
    pub seq: u64,
    pub space_id: String,
    pub object_ref: String,
    pub path: String,
    pub revision_id: String,
    pub content_digest: [u8; 32],
    pub operation: JournalOpKind,
    pub tick: u64,
    pub causal_parent_seq: Option<u64>,
    pub audit_seq: Option<u64>,
    pub metadata_note: String,
    pub estimated_bytes: usize,
}

/// Plane 2: Quota-bounded historical revision pinned by active [`RecoveryPlan`] references.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedRevision {
    pub revision_id: String,
    pub space_id: String,
    pub scope_path: String,
    pub content_digest: [u8; 32],
    pub pinned_bytes: usize,
    pub pinned_at_tick: u64,
    pub expires_at_tick: u64,
    pub active_plan_ids: BTreeSet<u64>,
}

impl PinnedRevision {
    /// Number of active plans currently referencing this pinned revision.
    pub fn ref_count(&self) -> usize {
        self.active_plan_ids.len()
    }

    /// Returns `true` when zero active plans still reference this pin (reclaimable).
    pub fn is_abandoned(&self) -> bool {
        self.active_plan_ids.is_empty()
    }
}

/// Event kind linked into Plane 3 (`audit_chain` immutable obligation references).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AuditObligationKind {
    PolicyUpdated,
    CaptureToggled,
    PlanCreated,
    PlanPromoted,
    PlanCompleted,
    PlanCancelled,
    SourceRevoked,
    RevisionExpired,
    CompactionCompleted,
    RebootRecovered,
    ManualFileOp,
    ExternalAuditLink,
}

impl AuditObligationKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PolicyUpdated => "policy_updated",
            Self::CaptureToggled => "capture_toggled",
            Self::PlanCreated => "plan_created",
            Self::PlanPromoted => "plan_promoted",
            Self::PlanCompleted => "plan_completed",
            Self::PlanCancelled => "plan_cancelled",
            Self::SourceRevoked => "source_revoked",
            Self::RevisionExpired => "revision_expired",
            Self::CompactionCompleted => "compaction_completed",
            Self::RebootRecovered => "reboot_recovered",
            Self::ManualFileOp => "manual_file_op",
            Self::ExternalAuditLink => "external_audit_link",
        }
    }
}

/// Plane 3: Immutable reference to the OS `audit_chain` sequence and SHA-256 entry hash.
///
/// Strictly independent of Plane 1 and Plane 2: recovery cleanup, quota compaction, expiry,
/// capture disablement, and reboot reconciliation NEVER delete an [`AuditObligationLink`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditObligationLink {
    pub link_id: u64,
    pub audit_seq: u64,
    pub audit_entry_hash: String,
    pub space_id: String,
    pub event_kind: AuditObligationKind,
    pub plan_id: Option<u64>,
    pub tick: u64,
    pub opaque_summary: String,
}

/// Lifecycle state of a tracked Continuum recovery plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RecoveryPlanState {
    Preview,
    Active,
    Promoted,
    Completed,
    Cancelled,
    Expired,
    Invalidated,
}

impl RecoveryPlanState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Preview => "preview",
            Self::Active => "active",
            Self::Promoted => "promoted",
            Self::Completed => "completed",
            Self::Cancelled => "cancelled",
            Self::Expired => "expired",
            Self::Invalidated => "invalidated",
        }
    }

    /// Returns `true` when the plan holds active revision pin references.
    pub const fn holds_pins(self) -> bool {
        matches!(self, Self::Preview | Self::Active)
    }
}

/// Active or historical recovery plan referencing pinned revisions and source scopes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryPlan {
    pub plan_id: u64,
    pub space_id: String,
    pub label: String,
    pub state: RecoveryPlanState,
    pub source_scopes: Vec<String>,
    pub required_revisions: Vec<String>,
    pub created_tick: u64,
    pub expires_at_tick: u64,
    pub coverage_loss: Option<CoverageLossReason>,
}

/// Explicit reason why a recovery plan cannot be promoted due to coverage or authority loss.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CoverageLossReason {
    SourceRevoked,
    RequiredRevisionExpired,
    RequiredRevisionQuotaEvicted,
    CallerUnauthorized,
    PlanNotActive,
    CompactionRecoveryPending,
}

impl CoverageLossReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SourceRevoked => "source_revoked",
            Self::RequiredRevisionExpired => "required_revision_expired",
            Self::RequiredRevisionQuotaEvicted => "required_revision_quota_evicted",
            Self::CallerUnauthorized => "caller_unauthorized",
            Self::PlanNotActive => "plan_not_active",
            Self::CompactionRecoveryPending => "compaction_recovery_pending",
        }
    }

    /// Safe static explanation guaranteed NEVER to leak restricted paths, relationships,
    /// or hidden record counts.
    pub const fn opaque_explanation(self) -> &'static str {
        match self {
            Self::SourceRevoked => {
                "Recovery promotion rejected: required source coverage is no longer authorized; regenerate preview from currently authorized sources."
            }
            Self::RequiredRevisionExpired => {
                "Recovery promotion rejected: a required historical revision has expired and is no longer retained."
            }
            Self::RequiredRevisionQuotaEvicted => {
                "Recovery promotion rejected: a required historical revision was evicted under configured retention quota."
            }
            Self::CallerUnauthorized => {
                "Recovery promotion rejected: caller lacks current authorization for the plan scope."
            }
            Self::PlanNotActive => {
                "Recovery promotion rejected: recovery plan is no longer in an active preview state."
            }
            Self::CompactionRecoveryPending => {
                "Recovery promotion rejected: interrupted retention compaction must be reconciled first."
            }
        }
    }
}

/// Outcome of validating whether a [`RecoveryPlan`] may be promoted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PromotionCheckResult {
    Allowed {
        plan_id: u64,
        verified_revisions: usize,
    },
    Rejected {
        plan_id: u64,
        reason: CoverageLossReason,
        opaque_explanation: String,
    },
}

/// Machine-readable cause recorded in an explicit [`EvidenceGap`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum GapReason {
    RevisionExpired,
    QuotaEvicted,
    SourceRevoked,
    CaptureDisabled,
    CompactionInterrupted,
}

impl GapReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RevisionExpired => "revision_expired",
            Self::QuotaEvicted => "quota_evicted",
            Self::SourceRevoked => "source_revoked",
            Self::CaptureDisabled => "capture_disabled",
            Self::CompactionInterrupted => "compaction_interrupted",
        }
    }

    /// Safe static gap description free of restricted paths, relationships, or hidden counts.
    pub const fn opaque_detail(self) -> &'static str {
        match self {
            Self::RevisionExpired => {
                "Historical revision expired and is unavailable for full causal reconstruction."
            }
            Self::QuotaEvicted => {
                "Retained history trimmed to enforce configured space quota bounds."
            }
            Self::SourceRevoked => {
                "Source authorization was revoked; dependent preview coverage was invalidated."
            }
            Self::CaptureDisabled => {
                "Continuum capture was disabled for this space; manual operations were not journaled."
            }
            Self::CompactionInterrupted => {
                "Retention compaction was interrupted and reconciled across recovery."
            }
        }
    }
}

/// Explicit, non-leaking honesty record noting incomplete historical recovery coverage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceGap {
    pub gap_id: u64,
    pub plan_id: Option<u64>,
    pub reason: GapReason,
    pub recorded_tick: u64,
    pub opaque_detail: String,
}

/// Live workspace file metadata tracked strictly outside Continuum's 3 recovery planes so
/// manual operations and compaction/crash recovery prove unrelated live files stay 100% intact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveWorkspaceFile {
    pub path: String,
    pub revision_id: String,
    pub content_digest: [u8; 32],
    pub size_bytes: usize,
    pub updated_tick: u64,
}
