// SPDX-License-Identifier: Apache-2.0
//! Conservative revision-indexed Impact Graph and bounded [`RecoveryPlan`] planner (`#354`).
//!
//! Architectural invariants (`ADR-0002`, `ADR-0005`, `ADR-0008`):
//! - Indexes producer/consumer edges strictly by stable `(object_id, revision)` ([`ObjectRevKey`]),
//!   explicit control dependencies, and tool/environment version strings.
//! - Never conflates chronological order (`seq`) or shared mission parentage (`mission_id`)
//!   with causal dependence.
//! - Fails closed on later overwrites, renames, multiple producers, deleted/expired revisions,
//!   missing read edges, cycles, traversal-limit exhaustion, scope escapes, and base drift.
//! - Enforces current [`CallerAuthView`] boundaries without leaking restricted paths, operation
//!   identifiers, or contents, while never silently treating restricted dependencies as safe.

mod classify;
mod graph;
mod report;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::{CallerAuthView, is_hard_excluded_path, path_within_scope};
use rustic_crypto::sha256;
use rustic_rbus::normalize_workspace_path;
use rustic_rusticfs::{BlockDevice, Error as FsError, RusticFs, TreePath, TreeRef};

pub use graph::ImpactGraph;
pub use report::{
    ImpactEvaluationReport, compute_plan_digest, evaluate_against_labels, render_impact_summary,
};

/// Stable versioned schema identifier for [`RecoveryPlan`] records (`#354`).
pub const RECOVERY_PLAN_SCHEMA_VERSION: &str = "continuum-recovery-plan-v1";

/// Default conservative traversal node budget.
pub const DEFAULT_MAX_TRAVERSAL_NODES: usize = 512;
/// Default conservative traversal depth budget.
pub const DEFAULT_MAX_TRAVERSAL_DEPTH: usize = 32;
/// Default conservative traversal step budget.
pub const DEFAULT_MAX_TRAVERSAL_STEPS: usize = 4_096;

/// Stable revision-bound identity of a workspace object (`inode` / stable ID + generation).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectRevKey {
    pub object_id: u64,
    pub revision: u64,
}

impl ObjectRevKey {
    pub const fn new(object_id: u64, revision: u64) -> Self {
        Self {
            object_id,
            revision,
        }
    }
}

/// Retention availability of a historical revision or preimage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum PinAvailability {
    #[default]
    Available,
    Expired,
    Deleted,
}

impl PinAvailability {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Expired => "expired",
            Self::Deleted => "deleted",
        }
    }

    pub const fn is_available(self) -> bool {
        matches!(self, Self::Available)
    }
}

/// Seven `ADR-0008` recovery classes with mandatory fail-closed [`RecoveryClass::Unknown`] default.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum RecoveryClass {
    DirectInverse,
    ScopedSnapshotRestore,
    DeterministicReplay,
    SeparateCompensatingAction,
    HumanReview,
    Irreversible,
    #[default]
    Unknown,
}

impl RecoveryClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DirectInverse => "direct_inverse",
            Self::ScopedSnapshotRestore => "scoped_snapshot_restore",
            Self::DeterministicReplay => "deterministic_replay",
            Self::SeparateCompensatingAction => "separate_compensating_action",
            Self::HumanReview => "human_review",
            Self::Irreversible => "irreversible",
            Self::Unknown => "unknown",
        }
    }
}

/// Causal dependency axis (strictly excluding chronological order and shared mission parentage).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DependencyAxis {
    DataFlow,
    ControlDependency,
    ToolEnvVersion,
    SameObjectConflict,
}

impl DependencyAxis {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DataFlow => "data_flow",
            Self::ControlDependency => "control_dependency",
            Self::ToolEnvVersion => "tool_env_version",
            Self::SameObjectConflict => "same_object_conflict",
        }
    }
}

/// Revision-pinned object reference read or produced by an [`OperationRecord`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectRevRef {
    pub key: ObjectRevKey,
    pub path: String,
    pub digest: [u8; 32],
    pub before_rev: Option<ObjectRevKey>,
    pub before_digest: Option<[u8; 32]>,
    pub renamed_from: Option<String>,
    pub deleted: bool,
    pub pin_state: PinAvailability,
    pub read_edge_complete: bool,
}

impl ObjectRevRef {
    /// Creates an observed input revision reference with complete instrumentation.
    pub fn input(key: ObjectRevKey, path: impl Into<String>, digest: [u8; 32]) -> Self {
        Self {
            key,
            path: path.into(),
            digest,
            before_rev: None,
            before_digest: None,
            renamed_from: None,
            deleted: false,
            pin_state: PinAvailability::Available,
            read_edge_complete: true,
        }
    }

    /// Creates an observed output revision reference recording its preimage if modified.
    pub fn output(
        key: ObjectRevKey,
        path: impl Into<String>,
        digest: [u8; 32],
        before_rev: Option<ObjectRevKey>,
        before_digest: Option<[u8; 32]>,
    ) -> Self {
        Self {
            key,
            path: path.into(),
            digest,
            before_rev,
            before_digest,
            renamed_from: None,
            deleted: false,
            pin_state: PinAvailability::Available,
            read_edge_complete: true,
        }
    }
}

/// Explicit control dependency linking an upstream operation to a downstream consumer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlDependency {
    pub upstream_op_id: String,
    pub reason: String,
}

/// Committed operation indexed by [`ImpactGraph`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationRecord {
    pub op_id: String,
    pub seq: u64,
    pub space_id: String,
    pub intent_id: Option<String>,
    /// Administrative mission grouping (strictly NOT a causal dependency edge).
    pub mission_id: Option<String>,
    pub attempt_id: String,
    pub actor: String,
    pub action_kind: String,
    pub recovery_class: RecoveryClass,
    pub adapter_id: Option<String>,
    pub adapter_version: Option<String>,
    /// Tool or environment version string produced/altered by this operation, if any.
    pub produced_tool_env: Option<String>,
    /// Tool or environment version strings consumed by this operation.
    pub consumed_tool_envs: Vec<String>,
    pub inputs: Vec<ObjectRevRef>,
    pub outputs: Vec<ObjectRevRef>,
    pub control_deps: Vec<ControlDependency>,
    pub missing_read_edges: bool,
    pub evidence_ref: String,
    pub external_destination: Option<String>,
    pub description: String,
}

/// Bounded traversal limits for [`ImpactGraph::plan_recovery`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraversalLimits {
    pub max_nodes: usize,
    pub max_depth: usize,
    pub max_steps: usize,
    pub scope: String,
}

impl TraversalLimits {
    pub fn new(scope: impl Into<String>) -> Self {
        Self {
            max_nodes: DEFAULT_MAX_TRAVERSAL_NODES,
            max_depth: DEFAULT_MAX_TRAVERSAL_DEPTH,
            max_steps: DEFAULT_MAX_TRAVERSAL_STEPS,
            scope: scope.into(),
        }
    }
}

/// Recovery classification assigned to each operation in a [`RecoveryPlan`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ImpactClass {
    Preserve,
    Remove,
    Recompute,
    ResolveConflict,
    Review,
    Blocked,
}

impl ImpactClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Preserve => "preserve",
            Self::Remove => "remove",
            Self::Recompute => "recompute",
            Self::ResolveConflict => "resolve_conflict",
            Self::Review => "review",
            Self::Blocked => "blocked",
        }
    }

    /// Returns `true` when this classification prevents automatic promotion.
    pub const fn blocks_auto_promotion(self) -> bool {
        matches!(self, Self::ResolveConflict | Self::Review | Self::Blocked)
    }
}

/// Specific safety or evidence diagnostic recorded on a [`RecoveryPlan`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DiagnosticKind {
    LaterOverwriteConflict,
    RenameConflict,
    MultipleProducers,
    ExpiredOrDeletedRevision,
    MissingReadEdge,
    UninstrumentedWrite,
    CycleDetected,
    TraversalLimitExceeded,
    RestrictedDependency,
    OutsideTraversalScope,
    IrreversibleExternalEffect,
    UnknownRecoveryClass,
    MissingDeterministicAdapter,
}

impl DiagnosticKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LaterOverwriteConflict => "later_overwrite_conflict",
            Self::RenameConflict => "rename_conflict",
            Self::MultipleProducers => "multiple_producers",
            Self::ExpiredOrDeletedRevision => "expired_or_deleted_revision",
            Self::MissingReadEdge => "missing_read_edge",
            Self::UninstrumentedWrite => "uninstrumented_write",
            Self::CycleDetected => "cycle_detected",
            Self::TraversalLimitExceeded => "traversal_limit_exceeded",
            Self::RestrictedDependency => "restricted_dependency",
            Self::OutsideTraversalScope => "outside_traversal_scope",
            Self::IrreversibleExternalEffect => "irreversible_external_effect",
            Self::UnknownRecoveryClass => "unknown_recovery_class",
            Self::MissingDeterministicAdapter => "missing_deterministic_adapter",
        }
    }
}

/// Structured diagnostic explaining why an entry was escalated or blocked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanDiagnostic {
    pub kind: DiagnosticKind,
    pub op_id: String,
    pub detail: String,
    pub opaque_restricted: bool,
}

/// One classified entry inside a [`RecoveryPlan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanEntry {
    pub op_id: String,
    pub seq: u64,
    pub classification: ImpactClass,
    pub recovery_class: RecoveryClass,
    pub adapter_id: Option<String>,
    pub adapter_version: Option<String>,
    pub affected_paths: Vec<String>,
    pub restore_targets: Vec<RestoreTarget>,
    pub recompute_inputs: Vec<PinnedObjectState>,
    pub recompute_outputs: Vec<String>,
    pub external_destination: Option<String>,
    pub reason: String,
    pub evidence_ref: String,
    pub opaque_restricted: bool,
}

/// Preimage restoration instruction for a [`ImpactClass::Remove`] operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreTarget {
    pub path: String,
    pub object_id: u64,
    pub removed_revision: u64,
    pub preimage_key: Option<ObjectRevKey>,
    pub preimage_digest: Option<[u8; 32]>,
}

/// Authoritative object revision pinned at planning time for drift verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedObjectState {
    pub path: String,
    pub object_id: u64,
    pub revision: u64,
    pub digest: [u8; 32],
}

/// Traversal counters demonstrating bounded causal query complexity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct TraversalStats {
    pub visited_nodes: usize,
    pub max_depth_reached: usize,
    pub steps_taken: usize,
    pub total_graph_ops: usize,
}

/// Deterministic, content-hashed conservative recovery plan (`#354`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryPlan {
    pub schema_version: String,
    pub plan_id: u64,
    pub space_id: String,
    pub scope: String,
    pub target_ops: Vec<String>,
    pub entries: Vec<PlanEntry>,
    pub diagnostics: Vec<PlanDiagnostic>,
    pub pinned_base_revisions: BTreeMap<String, PinnedObjectState>,
    pub stats: TraversalStats,
    pub complete: bool,
    pub truncated: bool,
    pub has_restricted_dependency: bool,
    pub auto_promotable: bool,
    pub plan_digest: [u8; 32],
}

impl RecoveryPlan {
    /// Looks up a classified entry by `op_id`.
    pub fn entry(&self, op_id: &str) -> Option<&PlanEntry> {
        self.entries.iter().find(|e| e.op_id == op_id)
    }

    /// Returns the classification for `op_id`, if present.
    pub fn class_of(&self, op_id: &str) -> Option<ImpactClass> {
        self.entry(op_id).map(|e| e.classification)
    }

    /// Counts entries matching `class`.
    pub fn count_class(&self, class: ImpactClass) -> usize {
        self.entries
            .iter()
            .filter(|e| e.classification == class)
            .count()
    }
}

/// Reason a pinned base object drifted between planning and replay/promotion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DriftKind {
    MissingAfterPlan,
    ReplacedInode,
    RevisionChanged,
    DigestChanged,
}

impl DriftKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingAfterPlan => "missing_after_plan",
            Self::ReplacedInode => "replaced_inode",
            Self::RevisionChanged => "revision_changed",
            Self::DigestChanged => "digest_changed",
        }
    }
}

/// Single object drift entry returned by [`detect_base_drift`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriftEntry {
    pub path: String,
    pub kind: DriftKind,
    pub expected_object_id: u64,
    pub expected_revision: u64,
    pub observed_object_id: Option<u64>,
    pub observed_revision: Option<u64>,
}

/// Result of comparing a [`RecoveryPlan`]'s pinned base state against current live state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaseDriftReport {
    pub drifted: bool,
    pub entries: Vec<DriftEntry>,
}

/// Fail-closed validation and query errors for [`ImpactGraph`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImpactError {
    InvalidSpaceId,
    InvalidOpId,
    DuplicateOpId,
    CoarseTierForbidden,
    InvalidScope,
    InvalidTarget,
    TargetOperationNotFound,
    CallerSpaceMismatch,
    ZeroTraversalBudget,
    FsError(FsError),
}

impl From<FsError> for ImpactError {
    fn from(err: FsError) -> Self {
        Self::FsError(err)
    }
}

/// Checks whether `caller` is authorized to observe `path` under `ADR-0002` rules.
pub fn caller_authorizes_path(
    caller: &CallerAuthView,
    space_id: &str,
    path: &str,
    revoked_scopes: &BTreeSet<String>,
) -> bool {
    if caller.space_id != space_id {
        return false;
    }
    let Ok(norm) = normalize_workspace_path(path) else {
        return false;
    };
    if is_hard_excluded_path(&norm).is_some() {
        return false;
    }
    if revoked_scopes
        .iter()
        .any(|rev| path_within_scope(&norm, rev))
    {
        return false;
    }
    if caller.is_admin && caller.authorized_scopes.is_empty() {
        return true;
    }
    caller.authorized_scopes.iter().any(|raw| {
        normalize_workspace_path(raw)
            .ok()
            .is_some_and(|scope| scope != "/" && path_within_scope(&norm, &scope))
    })
}

/// Compares `plan`'s pinned base revisions against a live workspace snapshot map.
pub fn detect_base_drift(
    plan: &RecoveryPlan,
    current_live: &BTreeMap<String, PinnedObjectState>,
) -> BaseDriftReport {
    let mut entries = Vec::new();
    for (path, pinned) in &plan.pinned_base_revisions {
        match current_live.get(path) {
            None => entries.push(DriftEntry {
                path: path.clone(),
                kind: DriftKind::MissingAfterPlan,
                expected_object_id: pinned.object_id,
                expected_revision: pinned.revision,
                observed_object_id: None,
                observed_revision: None,
            }),
            Some(live) => {
                let kind = if live.object_id != pinned.object_id {
                    Some(DriftKind::ReplacedInode)
                } else if live.revision != pinned.revision {
                    Some(DriftKind::RevisionChanged)
                } else if live.digest != pinned.digest {
                    Some(DriftKind::DigestChanged)
                } else {
                    None
                };
                if let Some(kind) = kind {
                    entries.push(DriftEntry {
                        path: path.clone(),
                        kind,
                        expected_object_id: pinned.object_id,
                        expected_revision: pinned.revision,
                        observed_object_id: Some(live.object_id),
                        observed_revision: Some(live.revision),
                    });
                }
            }
        }
    }
    BaseDriftReport {
        drifted: !entries.is_empty(),
        entries,
    }
}

/// Checks `plan`'s pinned base revisions directly against the live tree of a `RusticFs<D>`.
pub fn detect_base_drift_on_fs<D: BlockDevice>(
    plan: &RecoveryPlan,
    fs: &RusticFs<D>,
) -> Result<BaseDriftReport, ImpactError> {
    let mut live_map = BTreeMap::new();
    for path in plan.pinned_base_revisions.keys() {
        match fs.stat(TreePath::new(TreeRef::Live, path)) {
            Ok(stat) => {
                let mut buf = vec![0u8; stat.size as usize];
                let mut offset = 0u64;
                while (offset as usize) < buf.len() {
                    let read = fs.read_at(
                        TreePath::new(TreeRef::Live, path),
                        offset,
                        &mut buf[offset as usize..],
                    )?;
                    if read == 0 {
                        break;
                    }
                    offset += read as u64;
                }
                live_map.insert(
                    path.clone(),
                    PinnedObjectState {
                        path: path.clone(),
                        object_id: stat.ino,
                        revision: stat.generation,
                        digest: sha256(&buf),
                    },
                );
            }
            Err(FsError::NotFound) => {}
            Err(err) => return Err(ImpactError::FsError(err)),
        }
    }
    Ok(detect_base_drift(plan, &live_map))
}
