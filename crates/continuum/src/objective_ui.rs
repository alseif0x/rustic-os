// SPDX-License-Identifier: Apache-2.0
//! Desktop Objective View, searchable causal timeline, strict `CallerAuthView` space-switch
//! redaction, interactive "Rebuild without this change" controller, and CLI parity renderer (`#358`).
//!
//! Architectural invariants (`ADR-0002`, `ADR-0005`, `ADR-0007`, `ADR-0008`):
//! - Preserves existing `WorkspaceViewMode::Process` view alongside `WorkspaceViewMode::Objective`.
//! - Drives every inspection, search, navigation, preview, discard, and apply action purely via
//!   keyboard/API with zero mouse requirement and zero AI/LLM dependencies (Clean Edition safe).
//! - Marks every affected item with an explicit text evidence label (`[OBSERVED]`, `[INFERRED]`,
//!   `[UNKNOWN]`, `[UNAVAILABLE]`) and plain-language explanation.
//! - Enforces strict `CallerAuthView` space-switch redaction so protected paths, IDs, contents,
//!   and resource names NEVER appear after switching spaces or in restricted views.

mod cli;
mod rebuild;
mod workspace;

use alloc::string::String;
use alloc::vec::Vec;

use crate::impact::ImpactClass;

pub use cli::{
    ContinuumCliCommand, ScriptedHandoffTranscript, populate_timeline_from_graph,
    render_continuum_cli_command, scripted_worker_handoff_example,
};
pub use rebuild::{
    AffectedItemExplanation, CleanupCostEstimate, LiveFixtureSession, RebuildController,
    RebuildPhase, RebuildPreviewModel, TestComparisonSummary, compute_approval_digest,
};
pub use workspace::ObjectiveWorkspace;

/// Stable versioned schema identifier for `#358` Desktop Objective View models.
pub const OBJECTIVE_UI_SCHEMA_VERSION: &str = "continuum-objective-ui-v1";

/// Dual-mode workspace switcher preserving existing Process view alongside Objective view.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum WorkspaceViewMode {
    Process,
    #[default]
    Objective,
}

impl WorkspaceViewMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Process => "process",
            Self::Objective => "objective",
        }
    }
}

/// Explicit text evidence labels rendered in both GUI and CLI (`#358`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EvidenceLabel {
    Observed,
    Inferred,
    Unknown,
    Unavailable,
}

impl EvidenceLabel {
    pub const fn tag(self) -> &'static str {
        match self {
            Self::Observed => "[OBSERVED]",
            Self::Inferred => "[INFERRED]",
            Self::Unknown => "[UNKNOWN]",
            Self::Unavailable => "[UNAVAILABLE]",
        }
    }
}

/// Lifecycle state of an objective in the Desktop Objective View.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ObjectiveStatus {
    Planned,
    Running,
    Paused,
    Waiting,
    Stopped,
    ManualTakeover,
    Completed,
    Failed,
}

impl ObjectiveStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::Running => "running",
            Self::Paused => "paused",
            Self::Waiting => "waiting",
            Self::Stopped => "stopped",
            Self::ManualTakeover => "manual_takeover",
            Self::Completed => "completed",
            Self::Failed => "failed",
        }
    }
}

/// Existing process-view entry preserved when switching to [`WorkspaceViewMode::Process`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessSummary {
    pub pid: u64,
    pub name: String,
    pub state: String,
    pub space_id: String,
    pub scope: String,
}

/// Recorded execution attempt under an objective.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectiveAttemptRef {
    pub attempt_id: String,
    pub worker: String,
    pub status: String,
    pub started_tick: u64,
    pub grant_id: u64,
}

/// Attribution for a workspace resource shared across multiple objectives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedResourceAttribution {
    pub resource_path: String,
    pub shared_with_objectives: Vec<String>,
    pub isolation_boundary: String,
}

/// Verified outcome badge tied to a deterministic receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedOutcomeBadge {
    pub receipt_id: u64,
    pub label: String,
    pub passed: bool,
    pub evidence_label: EvidenceLabel,
}

/// Objective summary rendered in [`WorkspaceViewMode::Objective`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectiveSummary {
    pub objective_id: String,
    pub space_id: String,
    pub project_id: String,
    pub title: String,
    pub owner: String,
    pub status: ObjectiveStatus,
    pub blockers: Vec<String>,
    pub attempts: Vec<ObjectiveAttemptRef>,
    pub workers: Vec<String>,
    pub authorized_scopes: Vec<String>,
    pub shared_resources: Vec<SharedResourceAttribution>,
    pub verified_outcomes: Vec<VerifiedOutcomeBadge>,
    pub active_worker_leases: usize,
    pub redacted: bool,
}

/// Result of stopping an objective while preserving shared resources and sibling objectives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StopObjectiveReport {
    pub stopped_objective_id: String,
    pub revoked_worker_leases: usize,
    pub preserved_shared_resources: Vec<String>,
    pub unaffected_sibling_objectives: Vec<String>,
    pub explanation: String,
}

/// Result of an explicit human-reauthorized worker replacement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerReplacementRecord {
    pub objective_id: String,
    pub previous_worker: String,
    pub new_worker: String,
    pub fresh_grant_id: u64,
    pub revived_prior_grants: usize,
    pub attempt_id: String,
    pub explanation: String,
}

/// One keyboard-navigable entry in the searchable per-project causal timeline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimelineEntry {
    pub index: usize,
    pub entry_id: String,
    pub seq: u64,
    pub space_id: String,
    pub project_id: String,
    pub objective_id: Option<String>,
    pub actor: String,
    pub action_kind: String,
    pub evidence_label: EvidenceLabel,
    pub affected_paths: Vec<String>,
    pub explanation: String,
    pub redacted: bool,
}

/// One keyboard-navigable dependency row paired with plain-language explanation & evidence tag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DependencyRow {
    pub index: usize,
    pub op_id: String,
    pub classification: ImpactClass,
    pub evidence_label: EvidenceLabel,
    pub paths: Vec<String>,
    pub explanation: String,
    pub evidence_ref: String,
    pub redacted: bool,
}

/// Pure keyboard focus index controller (`0` mouse requirement).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyboardNavState {
    pub selected_index: usize,
    pub item_count: usize,
}

impl KeyboardNavState {
    pub fn set_count(&mut self, count: usize) {
        self.item_count = count;
        if count == 0 {
            self.selected_index = 0;
        } else if self.selected_index >= count {
            self.selected_index = count - 1;
        }
    }

    pub fn move_by(&mut self, delta: isize) -> usize {
        if self.item_count == 0 {
            self.selected_index = 0;
            return 0;
        }
        let max_idx = (self.item_count - 1) as isize;
        self.selected_index = (self.selected_index as isize + delta).clamp(0, max_idx) as usize;
        self.selected_index
    }

    pub fn select(&mut self, index: usize) -> usize {
        if self.item_count == 0 {
            self.selected_index = 0;
        } else {
            self.selected_index = index.min(self.item_count - 1);
        }
        self.selected_index
    }
}

/// Fail-closed errors for Desktop Objective View & interactive Rebuild controller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ObjectiveUiError {
    ObjectiveNotFound,
    Unauthorized,
    InvalidInput(&'static str),
    CoarseTierForbidden,
    ReauthorizationRequired,
    HardwareConfirmationRequired,
    NoActivePreview,
    PreviewNotAutoPromotable(String),
    ApprovalDigestMismatch,
    ComparisonStaleNeedsFreshReview(String),
    Impact(crate::impact::ImpactError),
    Replay(crate::replay::ReplayError),
    Promotion(crate::promotion::PromotionError),
    Fixture(crate::fixture5::FixtureError),
    Fs(rustic_rusticfs::Error),
}

impl From<crate::impact::ImpactError> for ObjectiveUiError {
    fn from(err: crate::impact::ImpactError) -> Self {
        Self::Impact(err)
    }
}
impl From<crate::replay::ReplayError> for ObjectiveUiError {
    fn from(err: crate::replay::ReplayError) -> Self {
        Self::Replay(err)
    }
}
impl From<crate::promotion::PromotionError> for ObjectiveUiError {
    fn from(err: crate::promotion::PromotionError) -> Self {
        Self::Promotion(err)
    }
}
impl From<crate::fixture5::FixtureError> for ObjectiveUiError {
    fn from(err: crate::fixture5::FixtureError) -> Self {
        Self::Fixture(err)
    }
}
impl From<rustic_rusticfs::Error> for ObjectiveUiError {
    fn from(err: rustic_rusticfs::Error) -> Self {
        Self::Fs(err)
    }
}
