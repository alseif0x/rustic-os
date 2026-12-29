// SPDX-License-Identifier: Apache-2.0
//! Verified Trial Repair (`#258`) over real `RusticFs<D>` CoW [`crate::trial::TrialSession`]s.
//!
//! Architectural invariants (`ADR-0002`, `ADR-0005`, `ADR-0007`, `ADR-0008`):
//! - Read-only scoped evidence collection (`EvidenceCollector`) strictly limited to the affected
//!   component, redacting secrets (`sk-`, `ghp_`, `Bearer `, `password=`, `/vault`, private keys)
//!   and producing a time-ordered account of recent changes.
//! - Strict epistemic separation between [`CandidateExplanation`] and [`ConfirmedCause`];
//!   insufficient evidence returns [`DiagnosisConfidence::Uncertain`] with concrete safe next
//!   steps. Enforces `model_self_certification_forbidden == true` and
//!   `guest_test_proves_physical_driver_compat == false`.
//! - Offline deterministic repair recipes work with AI disabled (`inference_enabled == false`,
//!   `network_available == false`), reproducing failures and verifying candidate fixes inside
//!   isolated `RusticFs<D>` CoW trial branches so misleading fixes are rejected by independent
//!   regression checks before any live mutation.
//! - Exposes explicit user actions ([`RepairUserAction`]), independent policy + `ADR-0007`
//!   hardware trusted approval (with 800 ms arming check), stale plan/revision refusal,
//!   pre-apply rollback checkpoint, post-apply health verification, bounded retries
//!   (`MAX_REPAIR_ATTEMPTS = 3`), and clean offline recovery after interrupted repair without
//!   losing user data.

pub mod diagnose;
pub mod evidence;
pub mod verify;

use alloc::string::String;
use alloc::vec::Vec;

use rustic_rusticfs::Error as FsError;

use crate::trial::{EvidenceDomain, PlannedAction, TrialError, TrialPreviewReport};

pub use diagnose::{
    CandidateExplanation, ConfirmedCause, DiagnosisConfidence, DiagnosisReport, RepairEnvironment,
    diagnose_component_offline, reject_model_self_certification,
};
pub use evidence::{
    ChangeTimelineEntry, ComponentLogEntry, EvidenceBundle, EvidenceCollector, EvidenceScope,
    LogLevel, redact_repair_text,
};
pub use verify::{
    RepairManager, RepairPolicyGate, compare_repair_candidates, default_network_service_recipes,
    evaluate_network_service_regressions,
};

/// Stable versioned schema identifier for `#258` Verified Trial Repair artifacts.
pub const REPAIR_SCHEMA_VERSION: &str = "continuum-repair-v1";

/// Maximum bounded repair attempts per component before stopping repeated repair loops.
pub const MAX_REPAIR_ATTEMPTS: u32 = 3;

/// `ADR-0007` minimum anti-clickjacking hardware arming delay required for sensitive applies.
pub const REPAIR_HARDWARE_ARMING_DELAY_MS: u64 = 800;

/// Maximum log entries retained in a single scoped [`EvidenceBundle`].
pub const MAX_EVIDENCE_LOG_ENTRIES: usize = 256;

/// Maximum recent change entries retained in a single scoped [`EvidenceBundle`].
pub const MAX_RECENT_CHANGE_ENTRIES: usize = 128;

/// Explicit user-facing actions surfaced for every diagnosed repair plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RepairUserAction {
    ReviewDetails,
    ApplyVerifiedRepair,
    RestorePreviousVersion,
    Dismiss,
}

impl RepairUserAction {
    pub const ALL: [Self; 4] = [
        Self::ReviewDetails,
        Self::ApplyVerifiedRepair,
        Self::RestorePreviousVersion,
        Self::Dismiss,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReviewDetails => "review_details",
            Self::ApplyVerifiedRepair => "apply_verified_repair",
            Self::RestorePreviousVersion => "restore_previous_version",
            Self::Dismiss => "dismiss",
        }
    }
}

/// Fail-closed validation, verification, policy, approval, and recovery errors for `#258`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RepairError {
    InvalidComponent,
    InvalidScope,
    CoarseTierForbidden,
    ForbiddenPath(String),
    ModelSelfCertificationForbidden,
    UnverifiedCandidateRejected {
        candidate_id: String,
        failed_checks: Vec<String>,
    },
    PolicyDenied(String),
    HardwareConfirmationRequired,
    HardwareArmingDelayNotMet {
        elapsed_ms: u64,
        required_ms: u64,
    },
    ApprovalExpired,
    StalePlanDigest,
    TargetRevisionDrift {
        expected_revision: u64,
        current_revision: u64,
    },
    RetryBudgetExhausted {
        component: String,
        attempts: u32,
        max_attempts: u32,
    },
    InterruptedRepairPending {
        plan_id: u64,
        checkpoint_snapshot: String,
    },
    NoRollbackCheckpoint,
    PlanNotFound(u64),
    Trial(TrialError),
    Filesystem(FsError),
}

impl RepairError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidComponent => "repair_invalid_component",
            Self::InvalidScope => "repair_invalid_scope",
            Self::CoarseTierForbidden => "repair_coarse_tier_forbidden",
            Self::ForbiddenPath(_) => "repair_forbidden_path",
            Self::ModelSelfCertificationForbidden => "repair_model_self_certification_forbidden",
            Self::UnverifiedCandidateRejected { .. } => "repair_unverified_candidate_rejected",
            Self::PolicyDenied(_) => "repair_policy_denied",
            Self::HardwareConfirmationRequired => "repair_hardware_confirmation_required",
            Self::HardwareArmingDelayNotMet { .. } => "repair_hardware_arming_delay_not_met",
            Self::ApprovalExpired => "repair_approval_expired",
            Self::StalePlanDigest => "repair_stale_plan_digest",
            Self::TargetRevisionDrift { .. } => "repair_target_revision_drift",
            Self::RetryBudgetExhausted { .. } => "repair_retry_budget_exhausted",
            Self::InterruptedRepairPending { .. } => "repair_interrupted_repair_pending",
            Self::NoRollbackCheckpoint => "repair_no_rollback_checkpoint",
            Self::PlanNotFound(_) => "repair_plan_not_found",
            Self::Trial(_) => "repair_trial_error",
            Self::Filesystem(_) => "repair_filesystem_error",
        }
    }
}

impl From<TrialError> for RepairError {
    fn from(err: TrialError) -> Self {
        Self::Trial(err)
    }
}

impl From<FsError> for RepairError {
    fn from(err: FsError) -> Self {
        Self::Filesystem(err)
    }
}

/// Honest boundary declaration embedded in every `#258` repair report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RepairEpistemicGuarantees {
    pub model_self_certification_forbidden: bool,
    pub guest_test_proves_physical_driver_compat: bool,
    pub evidence_domain: EvidenceDomain,
}

impl RepairEpistemicGuarantees {
    pub const fn for_domain(domain: EvidenceDomain) -> Self {
        Self {
            model_self_certification_forbidden: true,
            guest_test_proves_physical_driver_compat: false,
            evidence_domain: domain,
        }
    }
}

/// Classification of a candidate repair recipe evaluated in an isolated CoW trial.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RepairCandidateKind {
    WorkingFix,
    MisleadingFix,
    Custom,
}

/// Deterministic offline candidate fix evaluated in a disposable CoW [`crate::trial::TrialSession`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepairCandidate {
    pub candidate_id: String,
    pub description: String,
    pub kind: RepairCandidateKind,
    pub target_path: String,
    pub actions: Vec<PlannedAction>,
    pub sensitive_change: bool,
    pub model_self_certified_only: bool,
}

/// Built-in deterministic network-service fixture recipe pair (working vs misleading fix).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkServiceRecipe {
    pub working_fix: RepairCandidate,
    pub misleading_fix: RepairCandidate,
}

/// Independent check result executed against a CoW candidate branch or live tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegressionCheckResult {
    pub check_name: String,
    pub passed: bool,
    pub detail: String,
}

/// Verdict of verifying a candidate repair in an isolated CoW [`crate::trial::TrialSession`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TrialVerificationOutcome {
    Verified,
    Rejected,
}

/// Complete verification report for one candidate repair evaluated in an isolated CoW branch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrialVerificationReport {
    pub schema_version: String,
    pub candidate_id: String,
    pub candidate_kind: RepairCandidateKind,
    pub outcome: TrialVerificationOutcome,
    pub symptom_resolved: bool,
    pub regression_checks: Vec<RegressionCheckResult>,
    pub failed_checks: Vec<String>,
    pub live_unchanged_during_trial: bool,
    pub external_dispatches: u64,
    pub preview_report: TrialPreviewReport,
    pub epistemic: RepairEpistemicGuarantees,
    pub verification_digest: [u8; 32],
}

/// Side-by-side comparison of candidate fixes showing working vs rejected misleading fixes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CandidateComparisonReport {
    pub schema_version: String,
    pub evaluated: Vec<TrialVerificationReport>,
    pub recommended_candidate_id: Option<String>,
    pub rejected_candidate_ids: Vec<String>,
    pub live_unchanged_throughout: bool,
}

/// `ADR-0007` hardware-confirmed approval bound to exact plan digest and target revision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepairApproval {
    pub approval_id: u64,
    pub plan_digest: [u8; 32],
    pub target_revision: u64,
    pub hardware_confirmed: bool,
    pub arming_elapsed_ms: u64,
    pub expires_tick: u64,
    pub chosen_action: RepairUserAction,
}

/// Digest-pinned, revision-pinned verified repair plan ready for user review and execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepairPlan {
    pub schema_version: String,
    pub plan_id: u64,
    pub component: String,
    pub scope: String,
    pub target_path: String,
    pub target_revision: u64,
    pub evidence_digest: [u8; 32],
    pub verification_digest: [u8; 32],
    pub candidate: RepairCandidate,
    pub rollback_snapshot_name: String,
    pub available_actions: [RepairUserAction; 4],
    pub epistemic: RepairEpistemicGuarantees,
    pub plan_digest: [u8; 32],
}

/// Deterministic fault injection points for interrupted-repair offline recovery tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RepairInterruptPoint {
    None,
    AfterCheckpointBeforeWrite,
    MidWriteBeforeHealthCheck,
    PostApplyHealthCheckFailed,
}

/// Transaction state enabling clean recovery after an interrupted repair.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RepairTransactionState {
    CheckpointCreated,
    Applying,
    Committed,
    RolledBack,
    Dismissed,
}

/// Record of an active or completed repair apply transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepairTransactionRecord {
    pub plan_id: u64,
    pub component: String,
    pub target_path: String,
    pub checkpoint_snapshot: String,
    pub state: RepairTransactionState,
    pub started_tick: u64,
    pub finished_tick: Option<u64>,
    pub attempt_number: u32,
}

/// Outcome of applying a verified [`RepairPlan`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RepairApplyOutcome {
    AppliedAndVerified,
    RolledBackAfterFailedHealthCheck,
    InterruptedAwaitingRecovery,
    Dismissed,
    RestoredPreviousVersion,
}

/// Receipt returned when executing a [`RepairUserAction`] on a [`RepairPlan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepairApplyReceipt {
    pub schema_version: String,
    pub plan_id: u64,
    pub component: String,
    pub action: RepairUserAction,
    pub outcome: RepairApplyOutcome,
    pub checkpoint_snapshot: Option<String>,
    pub post_apply_checks: Vec<RegressionCheckResult>,
    pub attempt_number: u32,
    pub fsck_clean: bool,
    pub epistemic: RepairEpistemicGuarantees,
}

/// Outcome of offline crash/interruption recovery via [`RepairManager::recover_interrupted_repair`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepairRecoveryOutcome {
    pub recovered_plan_id: u64,
    pub checkpoint_snapshot: String,
    pub live_restored: bool,
    pub fsck_clean: bool,
    pub offline_recovered: bool,
}
