// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` 2PC Revision-Aware Causal Journal (`#353`).
//!
//! Architectural invariants:
//! - **Metadata-only, opt-in recording:** When `capture_enabled == false`, zero bytes are
//!   written and zero operations are stored. When enabled, only minimal metadata and
//!   revision digests are stored — NEVER raw file payload copies (`ADR-0005`).
//! - **Explicit 2PC & startup crash reconciliation:** Every operation transitions explicitly
//!   through `Prepared -> Committed | Aborted | Uncertain`. `reconcile_on_startup` reconciles
//!   crashes before/after filesystem commit so zero phantom successful operations exist,
//!   zero unrecorded gaps are classified as independent, and idempotency retries are never
//!   double-attributed.
//! - **Conservative causality & `ADR-0002` privacy:** Never treats chronological order as
//!   causal dependence; explicitly records `MissingObservationGap` and
//!   `UninstrumentedWriteMarker`; enforces live `CallerAuthView` scoping with zero `/vault`,
//!   secret-marker, or cross-workspace leaks.

mod codec;
mod reconcile;

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_agent::{
    contains_forbidden_secret_or_grant, contains_sensitive_marker, fnv1a_64, is_coarse_tier_token,
    is_hard_excluded_path,
};
use rustic_rbus::{is_valid_service_name, normalize_workspace_path};

pub use codec::{parse_journal, serialize_journal};

/// Versioned schema identifier for persisted causal journal snapshots (`#353`).
pub const CAUSAL_JOURNAL_SCHEMA_VERSION: &str = "rustic-causal-journal-v1";
/// Maximum operations retained in a bounded in-memory [`CausalJournal`].
pub const MAX_JOURNAL_OPERATIONS: usize = 2_048;
/// Maximum input revision references recorded on a single [`JournalOperation`].
pub const MAX_INPUT_REVISIONS_PER_OP: usize = 32;
/// Maximum [`MissingObservationGap`] records retained per journal.
pub const MAX_JOURNAL_GAPS: usize = 512;
/// Maximum [`UninstrumentedWriteMarker`] records retained per journal.
pub const MAX_UNINSTRUMENTED_MARKERS: usize = 512;
/// Maximum UTF-8 bytes allowed for a short metadata note (strictly no payload copies).
pub const MAX_JOURNAL_NOTE_LEN: usize = 160;
/// Maximum UTF-8 bytes allowed for identifiers and digest strings.
pub const MAX_JOURNAL_IDENT_LEN: usize = 128;

const BASE_OP_MEM_BYTES: usize = 160;
const BASE_GAP_MEM_BYTES: usize = 96;
const BASE_MARKER_MEM_BYTES: usize = 128;

/// Fail-closed validation and 2PC lifecycle errors for [`CausalJournal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum JournalError {
    InvalidWorkspaceId,
    InvalidService,
    InvalidActor,
    InvalidObjectId,
    InvalidPath,
    InvalidField,
    ExcludedOrSecretForbidden,
    CoarseTierForbidden,
    TooManyInputs,
    OperationNotFound,
    DuplicateOpId,
    InvalidTransition,
    StoreFull,
    CodecBadVersion,
    CodecMalformed,
    CodecForbiddenField,
}

impl JournalError {
    /// Stable opaque error code safe for RBus error payloads and logs.
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidWorkspaceId => "journal_invalid_workspace_id",
            Self::InvalidService => "journal_invalid_service",
            Self::InvalidActor => "journal_invalid_actor",
            Self::InvalidObjectId => "journal_invalid_object_id",
            Self::InvalidPath => "journal_invalid_path",
            Self::InvalidField => "journal_invalid_field",
            Self::ExcludedOrSecretForbidden => "journal_excluded_or_secret_forbidden",
            Self::CoarseTierForbidden => "journal_coarse_tier_forbidden",
            Self::TooManyInputs => "journal_too_many_inputs",
            Self::OperationNotFound => "journal_operation_not_found",
            Self::DuplicateOpId => "journal_duplicate_op_id",
            Self::InvalidTransition => "journal_invalid_transition",
            Self::StoreFull => "journal_store_full",
            Self::CodecBadVersion => "journal_codec_bad_version",
            Self::CodecMalformed => "journal_codec_malformed",
            Self::CodecForbiddenField => "journal_codec_forbidden_field",
        }
    }
}

/// Supported user-space operation kinds captured by [`CausalJournal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum JournalActionKind {
    DependencySelection,
    DocumentEdit,
    ArtifactGeneration,
    Rename,
    Deletion,
}

impl JournalActionKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DependencySelection => "dependency_selection",
            Self::DocumentEdit => "document_edit",
            Self::ArtifactGeneration => "artifact_generation",
            Self::Rename => "rename",
            Self::Deletion => "deletion",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "dependency_selection" => Some(Self::DependencySelection),
            "document_edit" => Some(Self::DocumentEdit),
            "artifact_generation" => Some(Self::ArtifactGeneration),
            "rename" => Some(Self::Rename),
            "deletion" => Some(Self::Deletion),
            _ => None,
        }
    }
}

/// Seven `ADR-0008` recovery/effect classes with fail-closed [`EffectClass::Unknown`] default.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum EffectClass {
    DirectInverse,
    ScopedSnapshotRestore,
    DeterministicReplay,
    CompensatingAction,
    HumanReview,
    Irreversible,
    #[default]
    Unknown,
}

impl EffectClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DirectInverse => "direct_inverse",
            Self::ScopedSnapshotRestore => "scoped_snapshot_restore",
            Self::DeterministicReplay => "deterministic_replay",
            Self::CompensatingAction => "compensating_action",
            Self::HumanReview => "human_review",
            Self::Irreversible => "irreversible",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "direct_inverse" => Some(Self::DirectInverse),
            "scoped_snapshot_restore" => Some(Self::ScopedSnapshotRestore),
            "deterministic_replay" => Some(Self::DeterministicReplay),
            "compensating_action" | "separate_compensating_action" => {
                Some(Self::CompensatingAction)
            }
            "human_review" => Some(Self::HumanReview),
            "irreversible" => Some(Self::Irreversible),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// Trust classification distinguishing authoritative service-boundary observations from
/// untrusted self-reported dependency hints.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AttestationKind {
    AuthoritativeBoundary,
    SelfReportedDependency,
}

impl AttestationKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AuthoritativeBoundary => "authoritative_boundary",
            Self::SelfReportedDependency => "self_reported_dependency",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "authoritative_boundary" => Some(Self::AuthoritativeBoundary),
            "self_reported_dependency" => Some(Self::SelfReportedDependency),
            _ => None,
        }
    }
}

/// Explicit 2PC commit lifecycle state for a [`JournalOperation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CommitPhase {
    Prepared,
    Committed,
    Aborted,
    Uncertain,
}

impl CommitPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Prepared => "prepared",
            Self::Committed => "committed",
            Self::Aborted => "aborted",
            Self::Uncertain => "uncertain",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "prepared" => Some(Self::Prepared),
            "committed" => Some(Self::Committed),
            "aborted" => Some(Self::Aborted),
            "uncertain" => Some(Self::Uncertain),
            _ => None,
        }
    }
}

/// Revision-pinned metadata reference to an object (zero payload bytes stored).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectRevRef {
    pub object_id: String,
    pub path: String,
    pub revision: u64,
    pub content_sha256: String,
}

impl ObjectRevRef {
    fn estimated_bytes(&self) -> usize {
        32 + self.object_id.len() + self.path.len() + self.content_sha256.len()
    }
}

/// Computes a deterministic object identifier unique across workspaces AND file
/// replacements at the same path (by binding `workspace_id`, `path`, `inode`, and `birth_gen`).
pub fn derive_unique_object_id(
    workspace_id: &str,
    path: &str,
    inode: u64,
    birth_gen: u64,
) -> String {
    let norm = normalize_workspace_path(path).unwrap_or_else(|_| String::from(path));
    let key = format!("{workspace_id}\0{norm}\0{inode}\0{birth_gen}");
    format!("obj_{:016x}_{inode}_{birth_gen}", fnv1a_64(key.as_bytes()))
}

/// Metadata-only causal journal operation record (`#353`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalOperation {
    pub op_id: u64,
    pub intent_id: Option<u64>,
    pub mission_id: Option<u64>,
    pub attempt_id: Option<u64>,
    pub service: String,
    pub actor: String,
    pub workspace_id: String,
    pub object_id: String,
    pub path: String,
    pub old_path: Option<String>,
    pub action_kind: JournalActionKind,
    pub input_revisions: Vec<ObjectRevRef>,
    pub output_revision: Option<ObjectRevRef>,
    pub preimage_revision: Option<ObjectRevRef>,
    pub planned_output_revision: Option<ObjectRevRef>,
    pub effect_class: EffectClass,
    pub verifier_ref: Option<String>,
    pub receipt_id: Option<String>,
    pub attestation: AttestationKind,
    pub commit_phase: CommitPhase,
    pub tick: u64,
    pub idempotency_key: Option<String>,
    pub note: Option<String>,
}

impl JournalOperation {
    fn estimated_mem_bytes(&self) -> usize {
        BASE_OP_MEM_BYTES
            + self.service.len()
            + self.actor.len()
            + self.workspace_id.len()
            + self.object_id.len()
            + self.path.len()
            + self.old_path.as_ref().map_or(0, String::len)
            + self
                .input_revisions
                .iter()
                .map(ObjectRevRef::estimated_bytes)
                .sum::<usize>()
            + self
                .output_revision
                .as_ref()
                .map_or(0, ObjectRevRef::estimated_bytes)
            + self
                .preimage_revision
                .as_ref()
                .map_or(0, ObjectRevRef::estimated_bytes)
            + self
                .planned_output_revision
                .as_ref()
                .map_or(0, ObjectRevRef::estimated_bytes)
            + self.verifier_ref.as_ref().map_or(0, String::len)
            + self.receipt_id.as_ref().map_or(0, String::len)
            + self.idempotency_key.as_ref().map_or(0, String::len)
            + self.note.as_ref().map_or(0, String::len)
    }
}

/// Explicit honesty marker noting missing or uncertain observation coverage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MissingObservationGap {
    pub gap_id: u64,
    pub workspace_id: String,
    pub path: String,
    pub object_id: Option<String>,
    pub related_op_id: Option<u64>,
    pub reason: String,
    pub tick: u64,
}

impl MissingObservationGap {
    fn estimated_mem_bytes(&self) -> usize {
        BASE_GAP_MEM_BYTES
            + self.workspace_id.len()
            + self.path.len()
            + self.object_id.as_ref().map_or(0, String::len)
            + self.reason.len()
    }
}

/// Explicit marker recorded whenever filesystem state diverges from the last journaled revision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UninstrumentedWriteMarker {
    pub marker_id: u64,
    pub workspace_id: String,
    pub path: String,
    pub object_id: Option<String>,
    pub previous_revision: Option<ObjectRevRef>,
    pub observed_revision: Option<ObjectRevRef>,
    pub detail: String,
    pub tick: u64,
}

impl UninstrumentedWriteMarker {
    fn estimated_mem_bytes(&self) -> usize {
        BASE_MARKER_MEM_BYTES
            + self.workspace_id.len()
            + self.path.len()
            + self.object_id.as_ref().map_or(0, String::len)
            + self
                .previous_revision
                .as_ref()
                .map_or(0, ObjectRevRef::estimated_bytes)
            + self
                .observed_revision
                .as_ref()
                .map_or(0, ObjectRevRef::estimated_bytes)
            + self.detail.len()
    }
}

/// Parameters for [`CausalJournal::prepare_op`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrepareOpRequest {
    pub explicit_op_id: Option<u64>,
    pub intent_id: Option<u64>,
    pub mission_id: Option<u64>,
    pub attempt_id: Option<u64>,
    pub service: String,
    pub actor: String,
    pub workspace_id: String,
    pub object_id: String,
    pub path: String,
    pub old_path: Option<String>,
    pub action_kind: JournalActionKind,
    pub input_revisions: Vec<ObjectRevRef>,
    pub preimage_revision: Option<ObjectRevRef>,
    pub planned_output_revision: Option<ObjectRevRef>,
    pub effect_class: EffectClass,
    pub verifier_ref: Option<String>,
    pub receipt_id: Option<String>,
    pub attestation: AttestationKind,
    pub tick: u64,
    pub idempotency_key: Option<String>,
    pub note: Option<String>,
}

/// Outcome of [`CausalJournal::prepare_op`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrepareOutcome {
    Prepared { op_id: u64, deduplicated: bool },
    CaptureDisabled,
}

impl PrepareOutcome {
    pub const fn op_id(self) -> Option<u64> {
        match self {
            Self::Prepared { op_id, .. } => Some(op_id),
            Self::CaptureDisabled => None,
        }
    }
}

/// Outcome of [`CausalJournal::commit_op`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitOutcome {
    pub op_id: u64,
    pub already_committed: bool,
}

/// Authoritative live filesystem state returned by [`FsStateOracle`] during startup recovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FsObjectSnapshot {
    pub object_id: String,
    pub revision: u64,
    pub content_sha256: String,
}

/// Read-only filesystem oracle consulted by [`CausalJournal::reconcile_on_startup`].
pub trait FsStateOracle {
    fn inspect(&self, workspace_id: &str, path: &str) -> Option<FsObjectSnapshot>;
}

/// Summary returned by [`CausalJournal::reconcile_on_startup`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StartupReconcileReport {
    pub finalized_committed_ops: Vec<u64>,
    pub aborted_ops: Vec<u64>,
    pub marked_uncertain_ops: Vec<u64>,
    pub recorded_gap_ids: Vec<u64>,
    pub recorded_uninstrumented_ids: Vec<u64>,
}

/// Causal relationship classification between two journal operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CausalRelation {
    DataFlow {
        via: ObjectRevRef,
        attestation: AttestationKind,
    },
    UnknownDueToGap {
        gap_ids: Vec<u64>,
        uninstrumented_ids: Vec<u64>,
    },
    ChronologicalOnly,
}

/// Scoped query parameters for [`CausalJournal::query_operations`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JournalQuery {
    pub workspace_id: Option<String>,
    pub path_prefix: Option<String>,
    pub commit_phase: Option<CommitPhase>,
    pub intent_id: Option<u64>,
    pub mission_id: Option<u64>,
    pub limit: Option<usize>,
}

/// Capture-off vs capture-on overhead telemetry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JournalMetrics {
    pub bytes_written: u64,
    pub op_count: u64,
    pub memory_estimate_bytes: usize,
    pub skipped_when_disabled: u64,
    pub gap_count: u64,
    pub uninstrumented_write_count: u64,
}

/// Opt-in 2PC revision-aware causal journal (`#353`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CausalJournal {
    pub(super) capture_enabled: bool,
    pub(super) next_op_id: u64,
    pub(super) next_gap_id: u64,
    pub(super) next_marker_id: u64,
    pub(super) operations: Vec<JournalOperation>,
    pub(super) gaps: Vec<MissingObservationGap>,
    pub(super) uninstrumented_writes: Vec<UninstrumentedWriteMarker>,
    pub(super) revoked_scopes: BTreeSet<String>,
    pub(super) bytes_written: u64,
    pub(super) skipped_when_disabled: u64,
}

impl Default for CausalJournal {
    fn default() -> Self {
        Self::new(false)
    }
}

impl CausalJournal {
    /// Creates a new causal journal with explicit opt-in `capture_enabled` control.
    pub fn new(capture_enabled: bool) -> Self {
        Self {
            capture_enabled,
            next_op_id: 1,
            next_gap_id: 1,
            next_marker_id: 1,
            operations: Vec::new(),
            gaps: Vec::new(),
            uninstrumented_writes: Vec::new(),
            revoked_scopes: BTreeSet::new(),
            bytes_written: 0,
            skipped_when_disabled: 0,
        }
    }

    pub const fn capture_enabled(&self) -> bool {
        self.capture_enabled
    }

    pub fn set_capture_enabled(&mut self, enabled: bool) {
        self.capture_enabled = enabled;
    }

    /// Revokes a scope path so subsequent `CallerAuthView` queries never disclose matching records.
    pub fn revoke_scope(&mut self, scope: &str) -> Result<(), JournalError> {
        let norm = normalize_workspace_path(scope).map_err(|_| JournalError::InvalidPath)?;
        self.revoked_scopes.insert(norm);
        Ok(())
    }

    /// Returns current overhead telemetry (`bytes_written`, `op_count`, `memory_estimate_bytes`).
    pub fn metrics(&self) -> JournalMetrics {
        let mem = self
            .operations
            .iter()
            .map(JournalOperation::estimated_mem_bytes)
            .sum::<usize>()
            .saturating_add(
                self.gaps
                    .iter()
                    .map(MissingObservationGap::estimated_mem_bytes)
                    .sum::<usize>(),
            )
            .saturating_add(
                self.uninstrumented_writes
                    .iter()
                    .map(UninstrumentedWriteMarker::estimated_mem_bytes)
                    .sum::<usize>(),
            );
        JournalMetrics {
            bytes_written: self.bytes_written,
            op_count: self.operations.len() as u64,
            memory_estimate_bytes: mem,
            skipped_when_disabled: self.skipped_when_disabled,
            gap_count: self.gaps.len() as u64,
            uninstrumented_write_count: self.uninstrumented_writes.len() as u64,
        }
    }

    /// Phase 1 of 2PC: validates metadata, deduplicates retries, and records `CommitPhase::Prepared`.
    pub fn prepare_op(&mut self, req: PrepareOpRequest) -> Result<PrepareOutcome, JournalError> {
        if !self.capture_enabled {
            self.skipped_when_disabled = self.skipped_when_disabled.saturating_add(1);
            return Ok(PrepareOutcome::CaptureDisabled);
        }

        let workspace_id = validate_ident(&req.workspace_id, JournalError::InvalidWorkspaceId)?;
        if !is_valid_service_name(req.service.trim()) {
            return Err(JournalError::InvalidService);
        }
        let service = validate_ident(&req.service, JournalError::InvalidService)?;
        let actor = validate_ident(&req.actor, JournalError::InvalidActor)?;
        let object_id = validate_ident(&req.object_id, JournalError::InvalidObjectId)?;
        let path = validate_safe_path(&req.path)?;
        let old_path = match req.old_path.as_deref() {
            Some(p) if !p.trim().is_empty() => Some(validate_safe_path(p)?),
            _ => None,
        };

        if req.input_revisions.len() > MAX_INPUT_REVISIONS_PER_OP {
            return Err(JournalError::TooManyInputs);
        }
        let mut input_revisions = Vec::with_capacity(req.input_revisions.len());
        for rev in &req.input_revisions {
            input_revisions.push(validate_rev_ref(rev)?);
        }
        let preimage_revision = req
            .preimage_revision
            .as_ref()
            .map(validate_rev_ref)
            .transpose()?;
        let planned_output_revision = req
            .planned_output_revision
            .as_ref()
            .map(validate_rev_ref)
            .transpose()?;
        let verifier_ref = validate_opt_ident(req.verifier_ref.as_deref())?;
        let receipt_id = validate_opt_ident(req.receipt_id.as_deref())?;
        let idempotency_key = validate_opt_ident(req.idempotency_key.as_deref())?;
        let note = validate_opt_note(req.note.as_deref())?;

        if let Some(ref key) = idempotency_key
            && let Some(existing) = self.operations.iter().find(|op| {
                op.workspace_id == workspace_id && op.idempotency_key.as_deref() == Some(key)
            })
        {
            return Ok(PrepareOutcome::Prepared {
                op_id: existing.op_id,
                deduplicated: true,
            });
        }

        if let Some(explicit_id) = req.explicit_op_id {
            if explicit_id == 0 {
                return Err(JournalError::InvalidField);
            }
            if let Some(existing) = self.operations.iter().find(|op| op.op_id == explicit_id) {
                if existing.workspace_id == workspace_id
                    && existing.object_id == object_id
                    && existing.path == path
                    && existing.actor == actor
                    && existing.action_kind == req.action_kind
                {
                    return Ok(PrepareOutcome::Prepared {
                        op_id: existing.op_id,
                        deduplicated: true,
                    });
                }
                return Err(JournalError::DuplicateOpId);
            }
        }

        if self.operations.len() >= MAX_JOURNAL_OPERATIONS {
            return Err(JournalError::StoreFull);
        }

        let op_id = match req.explicit_op_id {
            Some(id) => {
                self.next_op_id = self.next_op_id.max(id.saturating_add(1));
                id
            }
            None => {
                let id = self.next_op_id;
                self.next_op_id = self.next_op_id.saturating_add(1);
                id
            }
        };

        let op = JournalOperation {
            op_id,
            intent_id: req.intent_id,
            mission_id: req.mission_id,
            attempt_id: req.attempt_id,
            service,
            actor,
            workspace_id,
            object_id,
            path,
            old_path,
            action_kind: req.action_kind,
            input_revisions,
            output_revision: None,
            preimage_revision,
            planned_output_revision,
            effect_class: req.effect_class,
            verifier_ref,
            receipt_id,
            attestation: req.attestation,
            commit_phase: CommitPhase::Prepared,
            tick: req.tick,
            idempotency_key,
            note,
        };
        self.bytes_written = self
            .bytes_written
            .saturating_add(op.estimated_mem_bytes() as u64);
        self.operations.push(op);
        Ok(PrepareOutcome::Prepared {
            op_id,
            deduplicated: false,
        })
    }

    /// Phase 2 of 2PC: commits a `Prepared` operation idempotently with authoritative output revision.
    pub fn commit_op(
        &mut self,
        op_id: u64,
        output_revision: Option<ObjectRevRef>,
        receipt_id: Option<String>,
        verifier_ref: Option<String>,
        tick: u64,
    ) -> Result<CommitOutcome, JournalError> {
        let validated_out = output_revision.as_ref().map(validate_rev_ref).transpose()?;
        let validated_receipt = validate_opt_ident(receipt_id.as_deref())?;
        let validated_verifier = validate_opt_ident(verifier_ref.as_deref())?;

        let op = self
            .operations
            .iter_mut()
            .find(|o| o.op_id == op_id)
            .ok_or(JournalError::OperationNotFound)?;

        match op.commit_phase {
            CommitPhase::Committed => {
                if op.output_revision == validated_out {
                    return Ok(CommitOutcome {
                        op_id,
                        already_committed: true,
                    });
                }
                return Err(JournalError::InvalidTransition);
            }
            CommitPhase::Aborted | CommitPhase::Uncertain => {
                return Err(JournalError::InvalidTransition);
            }
            CommitPhase::Prepared => {}
        }

        op.commit_phase = CommitPhase::Committed;
        op.output_revision = validated_out;
        if validated_receipt.is_some() {
            op.receipt_id = validated_receipt;
        }
        if validated_verifier.is_some() {
            op.verifier_ref = validated_verifier;
        }
        op.tick = op.tick.max(tick);
        let delta = op
            .output_revision
            .as_ref()
            .map_or(24, ObjectRevRef::estimated_bytes) as u64;
        self.bytes_written = self.bytes_written.saturating_add(delta);
        Ok(CommitOutcome {
            op_id,
            already_committed: false,
        })
    }

    /// Aborts a `Prepared` operation (idempotent if already `Aborted`).
    pub fn abort_op(
        &mut self,
        op_id: u64,
        reason: Option<&str>,
        tick: u64,
    ) -> Result<(), JournalError> {
        let safe_reason = validate_opt_note(reason)?;
        let op = self
            .operations
            .iter_mut()
            .find(|o| o.op_id == op_id)
            .ok_or(JournalError::OperationNotFound)?;
        match op.commit_phase {
            CommitPhase::Aborted => return Ok(()),
            CommitPhase::Committed | CommitPhase::Uncertain => {
                return Err(JournalError::InvalidTransition);
            }
            CommitPhase::Prepared => {}
        }
        op.commit_phase = CommitPhase::Aborted;
        op.output_revision = None;
        op.tick = op.tick.max(tick);
        if safe_reason.is_some() {
            op.note = safe_reason;
        }
        self.bytes_written = self.bytes_written.saturating_add(24);
        Ok(())
    }

    /// Marks a `Prepared` operation `Uncertain` and appends an explicit [`MissingObservationGap`].
    pub fn mark_uncertain(
        &mut self,
        op_id: u64,
        reason: &str,
        tick: u64,
    ) -> Result<u64, JournalError> {
        let safe_reason = validate_required_note(reason)?;
        let (workspace_id, path, object_id) = {
            let op = self
                .operations
                .iter_mut()
                .find(|o| o.op_id == op_id)
                .ok_or(JournalError::OperationNotFound)?;
            match op.commit_phase {
                CommitPhase::Committed | CommitPhase::Aborted => {
                    return Err(JournalError::InvalidTransition);
                }
                CommitPhase::Prepared | CommitPhase::Uncertain => {
                    op.commit_phase = CommitPhase::Uncertain;
                    op.effect_class = EffectClass::Unknown;
                    op.tick = op.tick.max(tick);
                    op.note = Some(safe_reason.clone());
                    (
                        op.workspace_id.clone(),
                        op.path.clone(),
                        op.object_id.clone(),
                    )
                }
            }
        };
        self.push_gap(
            workspace_id,
            path,
            Some(object_id),
            Some(op_id),
            safe_reason,
            tick,
        )
    }

    /// Records an explicit [`MissingObservationGap`] without fabricating causal links.
    pub fn record_missing_observation_gap(
        &mut self,
        workspace_id: &str,
        path: &str,
        object_id: Option<&str>,
        related_op_id: Option<u64>,
        reason: &str,
        tick: u64,
    ) -> Result<u64, JournalError> {
        let ws = validate_ident(workspace_id, JournalError::InvalidWorkspaceId)?;
        let norm_path = validate_safe_path(path)?;
        let obj = validate_opt_ident(object_id)?;
        let safe_reason = validate_required_note(reason)?;
        self.push_gap(ws, norm_path, obj, related_op_id, safe_reason, tick)
    }

    /// Records an explicit [`UninstrumentedWriteMarker`] whenever out-of-band storage drift is detected.
    #[allow(clippy::too_many_arguments)]
    pub fn record_uninstrumented_write(
        &mut self,
        workspace_id: &str,
        path: &str,
        object_id: Option<&str>,
        previous_revision: Option<ObjectRevRef>,
        observed_revision: Option<ObjectRevRef>,
        detail: &str,
        tick: u64,
    ) -> Result<u64, JournalError> {
        let ws = validate_ident(workspace_id, JournalError::InvalidWorkspaceId)?;
        let norm_path = validate_safe_path(path)?;
        let obj = validate_opt_ident(object_id)?;
        let prev = previous_revision
            .as_ref()
            .map(validate_rev_ref)
            .transpose()?;
        let obs = observed_revision
            .as_ref()
            .map(validate_rev_ref)
            .transpose()?;
        let safe_detail = validate_required_note(detail)?;
        self.push_uninstrumented(ws, norm_path, obj, prev, obs, safe_detail, tick)
    }

    pub fn get_operation(&self, op_id: u64) -> Option<&JournalOperation> {
        self.operations.iter().find(|o| o.op_id == op_id)
    }

    pub fn committed_op_ids(&self) -> Vec<u64> {
        self.operations
            .iter()
            .filter(|o| o.commit_phase == CommitPhase::Committed)
            .map(|o| o.op_id)
            .collect()
    }

    pub(super) fn push_gap(
        &mut self,
        workspace_id: String,
        path: String,
        object_id: Option<String>,
        related_op_id: Option<u64>,
        reason: String,
        tick: u64,
    ) -> Result<u64, JournalError> {
        if self.gaps.len() >= MAX_JOURNAL_GAPS {
            return Err(JournalError::StoreFull);
        }
        let gap_id = self.next_gap_id;
        self.next_gap_id = self.next_gap_id.saturating_add(1);
        let gap = MissingObservationGap {
            gap_id,
            workspace_id,
            path,
            object_id,
            related_op_id,
            reason,
            tick,
        };
        self.bytes_written = self
            .bytes_written
            .saturating_add(gap.estimated_mem_bytes() as u64);
        self.gaps.push(gap);
        Ok(gap_id)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn push_uninstrumented(
        &mut self,
        workspace_id: String,
        path: String,
        object_id: Option<String>,
        previous_revision: Option<ObjectRevRef>,
        observed_revision: Option<ObjectRevRef>,
        detail: String,
        tick: u64,
    ) -> Result<u64, JournalError> {
        if self.uninstrumented_writes.len() >= MAX_UNINSTRUMENTED_MARKERS {
            return Err(JournalError::StoreFull);
        }
        let marker_id = self.next_marker_id;
        self.next_marker_id = self.next_marker_id.saturating_add(1);
        let marker = UninstrumentedWriteMarker {
            marker_id,
            workspace_id,
            path,
            object_id,
            previous_revision,
            observed_revision,
            detail,
            tick,
        };
        self.bytes_written = self
            .bytes_written
            .saturating_add(marker.estimated_mem_bytes() as u64);
        self.uninstrumented_writes.push(marker);
        Ok(marker_id)
    }
}

fn has_secret(raw: &str) -> bool {
    contains_sensitive_marker(raw, &[]) || contains_forbidden_secret_or_grant(raw)
}

pub(super) fn validate_ident(raw: &str, err: JournalError) -> Result<String, JournalError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_JOURNAL_IDENT_LEN
        || trimmed.chars().any(char::is_control)
    {
        return Err(err);
    }
    if is_coarse_tier_token(trimmed) {
        return Err(JournalError::CoarseTierForbidden);
    }
    if has_secret(trimmed) {
        return Err(JournalError::ExcludedOrSecretForbidden);
    }
    Ok(String::from(trimmed))
}

pub(super) fn validate_opt_ident(raw: Option<&str>) -> Result<Option<String>, JournalError> {
    match raw {
        None => Ok(None),
        Some(s) if s.trim().is_empty() => Ok(None),
        Some(s) => validate_ident(s, JournalError::InvalidField).map(Some),
    }
}

pub(super) fn validate_safe_path(raw: &str) -> Result<String, JournalError> {
    let trimmed = raw.trim();
    if is_coarse_tier_token(trimmed) {
        return Err(JournalError::CoarseTierForbidden);
    }
    let norm = normalize_workspace_path(trimmed).map_err(|_| JournalError::InvalidPath)?;
    if norm == "/" {
        return Err(JournalError::InvalidPath);
    }
    if is_hard_excluded_path(&norm).is_some() || has_secret(&norm) {
        return Err(JournalError::ExcludedOrSecretForbidden);
    }
    Ok(norm)
}

pub(super) fn validate_rev_ref(rev: &ObjectRevRef) -> Result<ObjectRevRef, JournalError> {
    Ok(ObjectRevRef {
        object_id: validate_ident(&rev.object_id, JournalError::InvalidObjectId)?,
        path: validate_safe_path(&rev.path)?,
        revision: rev.revision,
        content_sha256: validate_ident(&rev.content_sha256, JournalError::InvalidField)?,
    })
}

pub(super) fn validate_opt_note(raw: Option<&str>) -> Result<Option<String>, JournalError> {
    match raw {
        None => Ok(None),
        Some(s) if s.trim().is_empty() => Ok(None),
        Some(s) => validate_required_note(s).map(Some),
    }
}

pub(super) fn validate_required_note(raw: &str) -> Result<String, JournalError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_JOURNAL_NOTE_LEN
        || trimmed.chars().any(char::is_control)
    {
        return Err(JournalError::InvalidField);
    }
    if has_secret(trimmed) {
        return Err(JournalError::ExcludedOrSecretForbidden);
    }
    Ok(String::from(trimmed))
}
