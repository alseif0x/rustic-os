// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` Parallel Intelligence Evaluation (`#303`)
//! and Controlled Self-Improvement Lab (`#304`).
//!
//! Architectural invariants (`ADR-0002`, `ADR-0005`, `ADR-0007`, Clean Edition 0% AI):
//! - **Fixed Evaluation Plans (`#303`, `rustic-parallel-eval-v1`):** Task scope, allowlisted
//!   paths, SHA-256 sealed evaluation inputs, correctness gates, shared budgets, worker
//!   timeouts, baseline revision, and stop conditions are sealed *before* launching any worker.
//! - **Strict Worker Isolation & Honest Scoring (`#303`):** Every worker receives a unique
//!   branch and unique narrow authority (no sibling-branch or evaluation-input access).
//!   Repeated matched trials unconditionally exclude any candidate failing a correctness gate
//!   regardless of speed, surface noisy/overlapping timings as `InconclusiveNoisyTiming`,
//!   reclaim timed-out or over-budget workers, reject stale/late or changed-baseline outputs,
//!   keep scoring strictly separate from promotion (`scoring_grants_promotion == false`), and
//!   treat combined patches as new unapproved work (`inherited_approvals == 0`,
//!   `requires_fresh_evaluation == true`).
//! - **Repeatable Regression Trigger & Write-Fenced Lab (`#304`, `rustic-self-lab-v1`):**
//!   Triggers only on repeatable regressions matching hardware and build profiles while
//!   ignoring one-off spikes and deduplicating repeated incidents. Runs in a pinned disposable
//!   checkout (`modifies_running_os == false`, `modifies_own_authority == false`), rejects
//!   policy, validation, benchmark, evaluation-input, production, credential, `/vault`, and
//!   deployment writes, enforces independent build/correctness/accessibility/rendering/limits/
//!   recovery checks plus environmental drift detection, stops on budget exhaustion, and
//!   retains failed attempts transparently (`failed_attempts_retained == true`).
//! - **Human-Gated Draft Proposals (`#304`):** Local unified patches and draft PR bundles
//!   always enforce `auto_pushed == false`, `auto_pr_submitted == false`,
//!   `live_replacement_performed == false`, `privilege_expanded == false`, and
//!   `requires_separate_human_auth == true` for publication, merge, release, or installation.

pub mod parallel_eval;
pub mod patch_proposal;
pub mod self_lab;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use rustic_agent::continuum_privacy::{ExclusionReason, is_hard_excluded_path};

pub use parallel_eval::{
    CombinedPatchArtifact, FixedEvalPlan, ParallelEvalReport, ParallelEvaluator,
    ParallelWorkerSpec, WorkerCandidate, combine_candidates, seal_eval_inputs,
};
pub use patch_proposal::{
    CleanCheckoutRepro, DraftPatchProposal, DraftPrDescription, HumanGatedAction,
    assemble_draft_proposal, enforce_human_auth_gate, render_unified_patch,
    reproduce_from_clean_checkout,
};
pub use self_lab::{
    BaselineMetricProfile, DisposableCheckoutConfig, EnvironmentProfile, IndependentCheckSuite,
    LabAttemptInput, LabAttemptRecord, LabEvidenceSummary, LabRejectionReason,
    RegressionObservation, RegressionReport, RegressionTrigger, SelfImprovementLab,
    TriggerDecision,
};

/// Stable versioned schema identifier for `#303` Parallel Intelligence evaluations.
pub const PARALLEL_EVAL_SCHEMA: &str = "rustic-parallel-eval-v1";

/// Stable versioned schema identifier for `#304` Self-Improvement Lab runs and proposals.
pub const SELF_LAB_SCHEMA: &str = "rustic-self-lab-v1";

/// Maximum parallel workers allowed in a single fixed evaluation plan.
pub const MAX_WORKERS_PER_PLAN: usize = 16;

/// Maximum repeated matched trials recorded per candidate.
pub const MAX_TRIALS_PER_CANDIDATE: usize = 64;

/// Maximum bounded evidence log entries kept per evaluation report or lab run.
pub const MAX_EVIDENCE_RECORDS: usize = 256;

/// Maximum allowlisted paths permitted in a single evaluation plan or lab checkout.
pub const MAX_CHANGED_PATHS: usize = 64;

/// Maximum hunks accepted in a single candidate patch.
pub const MAX_HUNKS_PER_PATCH: usize = 128;

/// Strategy/provider family disclosed for a parallel worker.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WorkerStrategy {
    DeterministicFixture,
    HeuristicLocal,
    ExternalProviderDisclosed,
}

impl WorkerStrategy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DeterministicFixture => "deterministic_fixture",
            Self::HeuristicLocal => "heuristic_local",
            Self::ExternalProviderDisclosed => "external_provider_disclosed",
        }
    }
}

/// Provider disclosure policy attached to each parallel worker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderDisclosure {
    pub provider_id: String,
    pub strategy: WorkerStrategy,
    pub offline_only: bool,
    pub disclosed_to_user: bool,
}

/// Mandatory correctness gate declared inside a [`FixedEvalPlan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CorrectnessGate {
    pub gate_id: String,
    pub description: String,
    pub mandatory: bool,
}

impl CorrectnessGate {
    pub fn mandatory(gate_id: &str, description: &str) -> Result<Self, OptimizationLabError> {
        if !is_valid_identifier(gate_id) {
            return Err(OptimizationLabError::InvalidIdentifier);
        }
        Ok(Self {
            gate_id: String::from(gate_id.trim()),
            description: String::from(description.trim()),
            mandatory: true,
        })
    }
}

/// Shared compute, wall-clock, and cost budget across all parallel workers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SharedResourceBudget {
    pub max_compute_units: u64,
    pub max_wall_ms: u64,
    pub max_cost_micros: u64,
}

/// Explicit stop conditions declared before launching any worker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StopConditions {
    pub stop_on_budget_exhausted: bool,
    pub stop_on_baseline_change: bool,
    pub stop_on_worker_timeout: bool,
    pub max_candidates: usize,
}

/// Single repeated matched trial measurement for one candidate or single-worker baseline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrialMeasurement {
    pub trial_index: u32,
    pub latency_us: u64,
    pub memory_kib: u64,
    pub compute_units: u64,
    pub cost_micros: u64,
    pub correctness_gate_results: Vec<(String, bool)>,
    pub observed_eval_inputs_digest: String,
}

/// Single-worker sequential baseline used to report parallel compute and elapsed overhead.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SingleWorkerBaseline {
    pub compute_units: u64,
    pub elapsed_ms: u64,
    pub trials: Vec<TrialMeasurement>,
}

/// Per-candidate evaluation verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CandidateVerdict {
    Passing,
    ExcludedFailedCorrectness,
    ExcludedEvalInputTampered,
    ExcludedOutOfScopeWrite,
    ExcludedTimedOut,
    ExcludedBudgetExceeded,
    StaleOutputRejected,
    BaselineChangedRequiresFreshEval,
}

impl CandidateVerdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Passing => "passing",
            Self::ExcludedFailedCorrectness => "excluded_failed_correctness",
            Self::ExcludedEvalInputTampered => "excluded_eval_input_tampered",
            Self::ExcludedOutOfScopeWrite => "excluded_out_of_scope_write",
            Self::ExcludedTimedOut => "excluded_timed_out",
            Self::ExcludedBudgetExceeded => "excluded_budget_exceeded",
            Self::StaleOutputRejected => "stale_output_rejected",
            Self::BaselineChangedRequiresFreshEval => "baseline_changed_requires_fresh_eval",
        }
    }
}

/// Overall outcome of a parallel matched-trial comparison.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EvalOutcome {
    ClearWinner,
    InconclusiveNoisyTiming,
    Tie,
    NoAcceptableCandidate,
    HaltedBudgetExhausted,
    InvalidatedBaselineChanged,
}

impl EvalOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClearWinner => "clear_winner",
            Self::InconclusiveNoisyTiming => "inconclusive_noisy_timing",
            Self::Tie => "tie",
            Self::NoAcceptableCandidate => "no_acceptable_candidate",
            Self::HaltedBudgetExhausted => "halted_budget_exhausted",
            Self::InvalidatedBaselineChanged => "invalidated_baseline_changed",
        }
    }
}

/// Side-by-side scorecard for a single worker candidate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CandidateScorecard {
    pub candidate_id: String,
    pub worker_id: String,
    pub branch_id: String,
    pub is_noop: bool,
    pub verdict: CandidateVerdict,
    pub correctness_passed: bool,
    pub failed_gates: Vec<String>,
    pub trial_count: u32,
    pub latency_mean_us: u64,
    pub latency_stddev_us: u64,
    pub latency_ci_low_us: u64,
    pub latency_ci_high_us: u64,
    pub latency_cv_pct: u32,
    pub memory_mean_kib: u64,
    pub total_compute_units: u64,
    pub total_cost_micros: u64,
    pub uncertainty_note: String,
}

/// Separate explicit human selection artifact required to promote a winning candidate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromotionSelection {
    pub task_id: String,
    pub sealed_plan_digest: String,
    pub selected_candidate_id: String,
    pub selector_id: String,
    pub baseline_rev: String,
    pub separate_selection_confirmed: bool,
}

/// Line-range conflict detected when combining two passing patches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PatchConflict {
    pub path: String,
    pub left_lines: (u32, u32),
    pub right_lines: (u32, u32),
    pub detail: String,
}

/// Status of a combined patch artifact.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CombinedPatchStatus {
    ConflictRequiresResolution,
    NewUnapprovedRequiresFreshEval,
}

/// Single line-range hunk in a candidate or draft unified patch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PatchHunk {
    pub path: String,
    pub start_line: u32,
    pub end_line: u32,
    pub old_lines: Vec<String>,
    pub new_lines: Vec<String>,
}

impl PatchHunk {
    /// Constructs a validated hunk where `start_line >= 1` and `end_line >= start_line`.
    pub fn new(
        path: &str,
        start_line: u32,
        end_line: u32,
        old_lines: Vec<String>,
        new_lines: Vec<String>,
    ) -> Result<Self, OptimizationLabError> {
        let normalized = normalize_repo_path(path).ok_or(OptimizationLabError::InvalidPath)?;
        if start_line == 0 || end_line < start_line {
            return Err(OptimizationLabError::InvalidHunkRange);
        }
        Ok(Self {
            path: normalized,
            start_line,
            end_line,
            old_lines,
            new_lines,
        })
    }

    /// Returns `true` when two hunks touch the same file and overlapping line ranges.
    pub fn overlaps(&self, other: &Self) -> bool {
        self.path == other.path
            && self.start_line <= other.end_line
            && other.start_line <= self.end_line
    }
}

/// Fail-closed validation and contract errors shared across `#303` and `#304`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OptimizationLabError {
    InvalidIdentifier,
    InvalidPath,
    InvalidHunkRange,
    EmptyAllowlist,
    EmptyCorrectnessGates,
    InsufficientTrialCount,
    ZeroBudgetOrTimeout,
    LimitExceeded { field: &'static str, limit: usize },
    DuplicateWorkerId(String),
    DuplicateBranchId(String),
    DuplicateAuthorityId(String),
    WorkerIsolationViolated(&'static str),
    UndisclosedProvider(String),
    ForbiddenPathInAllowlist(String),
    WorkerPathOutsidePlan(String),
    BaselineMismatch { expected: String, found: String },
    CandidateNotEligibleForPromotion(String),
    SeparateHumanAuthRequired(&'static str),
    LiveOsModificationForbidden,
    SelfAuthorityModificationForbidden,
    BaselineChecksFailed(&'static str),
    AttemptNotAccepted(String),
    IncompleteProposalMetadata(&'static str),
    PatchDigestMismatch,
    SafetyInvariantViolated(&'static str),
}

impl OptimizationLabError {
    /// Stable machine-readable error code omitting private payloads.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidIdentifier => "opt_lab_invalid_identifier",
            Self::InvalidPath => "opt_lab_invalid_path",
            Self::InvalidHunkRange => "opt_lab_invalid_hunk_range",
            Self::EmptyAllowlist => "opt_lab_empty_allowlist",
            Self::EmptyCorrectnessGates => "opt_lab_empty_correctness_gates",
            Self::InsufficientTrialCount => "opt_lab_insufficient_trial_count",
            Self::ZeroBudgetOrTimeout => "opt_lab_zero_budget_or_timeout",
            Self::LimitExceeded { .. } => "opt_lab_limit_exceeded",
            Self::DuplicateWorkerId(_) => "opt_lab_duplicate_worker_id",
            Self::DuplicateBranchId(_) => "opt_lab_duplicate_branch_id",
            Self::DuplicateAuthorityId(_) => "opt_lab_duplicate_authority_id",
            Self::WorkerIsolationViolated(_) => "opt_lab_worker_isolation_violated",
            Self::UndisclosedProvider(_) => "opt_lab_undisclosed_provider",
            Self::ForbiddenPathInAllowlist(_) => "opt_lab_forbidden_path_in_allowlist",
            Self::WorkerPathOutsidePlan(_) => "opt_lab_worker_path_outside_plan",
            Self::BaselineMismatch { .. } => "opt_lab_baseline_mismatch",
            Self::CandidateNotEligibleForPromotion(_) => "opt_lab_candidate_not_eligible",
            Self::SeparateHumanAuthRequired(_) => "opt_lab_separate_human_auth_required",
            Self::LiveOsModificationForbidden => "opt_lab_live_os_modification_forbidden",
            Self::SelfAuthorityModificationForbidden => "opt_lab_self_authority_mod_forbidden",
            Self::BaselineChecksFailed(_) => "opt_lab_baseline_checks_failed",
            Self::AttemptNotAccepted(_) => "opt_lab_attempt_not_accepted",
            Self::IncompleteProposalMetadata(_) => "opt_lab_incomplete_proposal_metadata",
            Self::PatchDigestMismatch => "opt_lab_patch_digest_mismatch",
            Self::SafetyInvariantViolated(_) => "opt_lab_safety_invariant_violated",
        }
    }
}

impl fmt::Display for OptimizationLabError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidIdentifier => write!(f, "identifier is empty or malformed"),
            Self::InvalidPath => write!(f, "path is empty, contains traversal, or is malformed"),
            Self::InvalidHunkRange => write!(f, "patch hunk line range is invalid"),
            Self::EmptyAllowlist => write!(f, "permitted change-set allowlist must not be empty"),
            Self::EmptyCorrectnessGates => {
                write!(
                    f,
                    "evaluation plan must declare at least one correctness gate"
                )
            }
            Self::InsufficientTrialCount => {
                write!(f, "repeated matched evaluation requires at least 2 trials")
            }
            Self::ZeroBudgetOrTimeout => {
                write!(f, "resource budget and worker timeout must be non-zero")
            }
            Self::LimitExceeded { field, limit } => {
                write!(f, "field `{field}` exceeds maximum bound {limit}")
            }
            Self::DuplicateWorkerId(id) => write!(f, "duplicate worker id `{id}`"),
            Self::DuplicateBranchId(id) => write!(f, "duplicate worker branch `{id}`"),
            Self::DuplicateAuthorityId(id) => write!(f, "duplicate worker authority `{id}`"),
            Self::WorkerIsolationViolated(why) => write!(f, "worker isolation violated: {why}"),
            Self::UndisclosedProvider(id) => write!(f, "worker provider `{id}` is not disclosed"),
            Self::ForbiddenPathInAllowlist(p) => {
                write!(f, "forbidden path `{p}` cannot appear in allowlist")
            }
            Self::WorkerPathOutsidePlan(p) => {
                write!(f, "worker path `{p}` is outside fixed plan allowlist")
            }
            Self::BaselineMismatch { expected, found } => {
                write!(
                    f,
                    "baseline revision mismatch: expected `{expected}`, found `{found}`"
                )
            }
            Self::CandidateNotEligibleForPromotion(id) => {
                write!(
                    f,
                    "candidate `{id}` is not eligible for promotion selection"
                )
            }
            Self::SeparateHumanAuthRequired(action) => {
                write!(f, "separate human authorization required for `{action}`")
            }
            Self::LiveOsModificationForbidden => {
                write!(
                    f,
                    "disposable lab environment must never modify the running OS"
                )
            }
            Self::SelfAuthorityModificationForbidden => {
                write!(
                    f,
                    "disposable lab environment must never modify its own authority"
                )
            }
            Self::BaselineChecksFailed(check) => {
                write!(f, "baseline independent check failed: {check}")
            }
            Self::AttemptNotAccepted(id) => {
                write!(
                    f,
                    "attempt `{id}` was not accepted and cannot assemble a proposal"
                )
            }
            Self::IncompleteProposalMetadata(field) => {
                write!(f, "draft proposal requires non-empty `{field}`")
            }
            Self::PatchDigestMismatch => {
                write!(
                    f,
                    "unified patch digest does not match recorded proposal digest"
                )
            }
            Self::SafetyInvariantViolated(inv) => {
                write!(f, "hard safety invariant violated: {inv}")
            }
        }
    }
}

/// Validates a safe ASCII identifier (`a-z`, `A-Z`, `0-9`, `-`, `_`, `.`, `:`), length `1..=64`.
pub fn is_valid_identifier(raw: &str) -> bool {
    let t = raw.trim();
    !t.is_empty()
        && t.len() <= 64
        && !t.contains("..")
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

/// Normalizes a safe path (no traversal, NUL, backslash, or control chars).
pub fn normalize_repo_path(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty()
        || t.len() > 256
        || t.contains(['\0', '\\'])
        || t.bytes().any(|b| b < 32)
        || t.split('/').any(|seg| seg == "..")
    {
        return None;
    }
    let cleaned = t.trim_start_matches("./");
    if cleaned.is_empty() {
        return None;
    }
    Some(String::from(cleaned))
}

/// Returns `true` when `path` targets evaluation code, benchmark harnesses, or sealed reference data.
pub fn is_eval_input_path(path: &str) -> bool {
    let lo = path.trim().to_ascii_lowercase();
    [
        "eval_inputs",
        "eval/",
        "/eval/",
        "reference_data",
        "benchmark",
        "benches/",
        "validation/",
        "eval_harness",
        "golden_fixtures",
    ]
    .iter()
    .any(|needle| lo.contains(needle))
}

/// Returns `true` when `path` targets policy, validation, credentials, `/vault`, production state,
/// or deployment permissions that neither `#303` workers nor `#304` labs may ever mutate.
pub fn is_forbidden_control_or_secret_path(path: &str) -> bool {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.starts_with('/')
        && matches!(
            is_hard_excluded_path(trimmed),
            Some(reason) if !matches!(reason, ExclusionReason::InvalidPath)
        )
    {
        return true;
    }
    let lo = trimmed.to_ascii_lowercase();
    is_eval_input_path(&lo)
        || [
            "/vault",
            "vault/",
            "/etc/agents/policy",
            "/etc/shadow",
            "/etc/keyring",
            "/etc/sys",
            "/boot/",
            "/prod/",
            "production/",
            "policy/",
            "policies/",
            "agents.md",
            "credentials",
            "secrets/",
            "keyring",
            ".pem",
            ".key",
            "id_rsa",
            "id_ed25519",
            "deploy/",
            "deployment/",
            "release_permissions",
            "authority_policy",
            "grant_policy",
        ]
        .iter()
        .any(|needle| lo.contains(needle))
}

/// Computes a deterministic lowercase 64-char SHA-256 hex digest using `rustic_crypto`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = rustic_crypto::sha256(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Exact `#![no_std]` integer floor square root (`floor(sqrt(n))`).
pub(crate) fn integer_sqrt_u128(n: u128) -> u64 {
    if n <= 1 {
        return n as u64;
    }
    let mut x0 = 1u128 << (128u32.saturating_sub(n.leading_zeros()).div_ceil(2));
    let mut x1 = (x0 + n / x0) / 2;
    while x1 < x0 {
        x0 = x1;
        x1 = (x0 + n / x0) / 2;
    }
    u64::try_from(x0).unwrap_or(u64::MAX)
}

/// Computes deterministic integer `(mean, population_stddev)` over a non-empty `u64` slice.
pub(crate) fn mean_and_stddev_u64(samples: &[u64]) -> (u64, u64) {
    if samples.is_empty() {
        return (0, 0);
    }
    let n = samples.len() as u128;
    let sum: u128 = samples.iter().map(|&v| u128::from(v)).sum();
    let mean = sum / n;
    let var_sum: u128 = samples
        .iter()
        .map(|&v| {
            let d = u128::from(v).abs_diff(mean);
            d.saturating_mul(d)
        })
        .sum();
    let variance = var_sum / n;
    let mut stddev = integer_sqrt_u128(variance);
    if stddev == 0 && var_sum > 0 {
        stddev = 1;
    }
    (u64::try_from(mean).unwrap_or(u64::MAX), stddev)
}

/// Computes a deterministic SHA-256 digest over a slice of patch hunks.
pub(crate) fn digest_hunks(hunks: &[PatchHunk]) -> String {
    let mut buf = String::new();
    for h in hunks {
        buf.push_str(&format!("H|{}|{}|{}|", h.path, h.start_line, h.end_line));
        for line in &h.old_lines {
            buf.push('-');
            buf.push_str(line);
            buf.push('\n');
        }
        for line in &h.new_lines {
            buf.push('+');
            buf.push_str(line);
            buf.push('\n');
        }
    }
    sha256_hex(buf.as_bytes())
}

/// Pushes an evidence record while enforcing the `MAX_EVIDENCE_RECORDS` ceiling.
pub(crate) fn push_bounded_evidence(log: &mut Vec<String>, entry: String) {
    if log.len() < MAX_EVIDENCE_RECORDS {
        log.push(entry);
    }
}
