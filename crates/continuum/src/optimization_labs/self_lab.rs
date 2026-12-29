// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` Controlled Self-Improvement Lab (`#304`).
//!
//! Provides:
//! - [`RegressionTrigger`]: triggers strictly on repeatable regressions against a matching
//!   hardware & build profile while ignoring one-off spikes and deduplicating repeat incidents.
//! - [`SelfImprovementLab`]: checks out a pinned source revision inside a disposable
//!   development environment (`modifies_running_os == false`, `modifies_own_authority == false`),
//!   enforces a fail-closed write-scope fence rejecting policy, validation, benchmark,
//!   evaluation-input, production, credential, `/vault`, and deployment writes, executes
//!   independent build/correctness/accessibility/rendering/limits/recovery checks plus
//!   environmental drift detection, stops cleanly on budget exhaustion, and preserves every
//!   failed attempt transparently (`failed_attempts_retained == true`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

pub use super::SELF_LAB_SCHEMA;
use super::{
    MAX_CHANGED_PATHS, MAX_EVIDENCE_RECORDS, MAX_HUNKS_PER_PATCH, OptimizationLabError, PatchHunk,
    digest_hunks, is_eval_input_path, is_forbidden_control_or_secret_path, is_valid_identifier,
    mean_and_stddev_u64, normalize_repo_path, push_bounded_evidence, sha256_hex,
};

/// Hardware and build profile pairing for regression detection and drift detection.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EnvironmentProfile {
    pub hardware_profile: String,
    pub build_profile: String,
    pub os_revision: String,
}

impl EnvironmentProfile {
    pub fn new(
        hardware_profile: &str,
        build_profile: &str,
        os_revision: &str,
    ) -> Result<Self, OptimizationLabError> {
        if !is_valid_identifier(hardware_profile)
            || !is_valid_identifier(build_profile)
            || !is_valid_identifier(os_revision)
        {
            return Err(OptimizationLabError::InvalidIdentifier);
        }
        Ok(Self {
            hardware_profile: String::from(hardware_profile.trim()),
            build_profile: String::from(build_profile.trim()),
            os_revision: String::from(os_revision.trim()),
        })
    }
}

/// Reference baseline distribution and confidence thresholds for [`RegressionTrigger`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaselineMetricProfile {
    pub metric_name: String,
    pub env: EnvironmentProfile,
    pub baseline_mean_us: u64,
    pub baseline_stddev_us: u64,
    pub min_samples: usize,
    /// Minimum sigma above baseline mean, scaled by 100 (e.g. `300` == `3.00 sigma`).
    pub min_sigma_x100: u64,
    /// Minimum percentage slowdown above baseline mean (e.g. `15` == `+15%`).
    pub min_regression_pct: u32,
}

/// Incoming performance regression observation submitted to [`RegressionTrigger`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegressionObservation {
    pub incident_key: String,
    pub env: EnvironmentProfile,
    pub observed_samples_us: Vec<u64>,
    pub reproduction_steps: Vec<String>,
    pub observed_at_ms: u64,
}

/// Decision emitted by [`RegressionTrigger::evaluate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TriggerDecision {
    TriggeredRepeatableRegression,
    IgnoredOneOffSpike,
    DeduplicatedIncident,
    IgnoredEnvProfileMismatch,
    IgnoredBelowThreshold,
}

impl TriggerDecision {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TriggeredRepeatableRegression => "triggered_repeatable_regression",
            Self::IgnoredOneOffSpike => "ignored_one_off_spike",
            Self::DeduplicatedIncident => "deduplicated_incident",
            Self::IgnoredEnvProfileMismatch => "ignored_env_profile_mismatch",
            Self::IgnoredBelowThreshold => "ignored_below_threshold",
        }
    }
}

/// Structured, reproducible regression trigger report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegressionReport {
    pub schema: String,
    pub incident_id: String,
    pub incident_key: String,
    pub decision: TriggerDecision,
    pub hardware_profile: String,
    pub build_profile: String,
    pub baseline_mean_us: u64,
    pub baseline_stddev_us: u64,
    pub observed_mean_us: u64,
    pub observed_stddev_us: u64,
    pub regression_pct: u32,
    pub sigma_delta_x100: u64,
    pub sample_count: usize,
    pub repeatable_sample_count: usize,
    pub reproduction_steps: Vec<String>,
    pub report_digest: String,
}

/// Repeatable performance regression detector with one-off spike suppression and deduplication.
#[derive(Clone, Debug)]
pub struct RegressionTrigger {
    baseline: BaselineMetricProfile,
    seen_incidents: BTreeMap<(String, String, String, String), String>,
    next_incident_seq: u64,
}

impl RegressionTrigger {
    pub fn new(baseline: BaselineMetricProfile) -> Result<Self, OptimizationLabError> {
        if !is_valid_identifier(&baseline.metric_name) {
            return Err(OptimizationLabError::InvalidIdentifier);
        }
        if baseline.min_samples < 2 {
            return Err(OptimizationLabError::InsufficientTrialCount);
        }
        if baseline.baseline_mean_us == 0 {
            return Err(OptimizationLabError::ZeroBudgetOrTimeout);
        }
        Ok(Self {
            baseline,
            seen_incidents: BTreeMap::new(),
            next_incident_seq: 1,
        })
    }

    pub fn baseline(&self) -> &BaselineMetricProfile {
        &self.baseline
    }

    /// Evaluates an observation against the baseline profile.
    pub fn evaluate(&mut self, obs: &RegressionObservation) -> RegressionReport {
        let (obs_mean, obs_std) = mean_and_stddev_u64(&obs.observed_samples_us);
        let pct_floor = self.baseline.baseline_mean_us.saturating_add(
            u64::try_from(
                (u128::from(self.baseline.baseline_mean_us)
                    .saturating_mul(u128::from(self.baseline.min_regression_pct)))
                    / 100,
            )
            .unwrap_or(u64::MAX),
        );
        let sigma_floor = self.baseline.baseline_mean_us.saturating_add(
            u64::try_from(
                (u128::from(self.baseline.baseline_stddev_us.max(1))
                    .saturating_mul(u128::from(self.baseline.min_sigma_x100)))
                    / 100,
            )
            .unwrap_or(u64::MAX),
        );
        let sample_threshold = pct_floor.max(sigma_floor);
        let repeatable_count = obs
            .observed_samples_us
            .iter()
            .filter(|&&s| s >= sample_threshold)
            .count();

        let delta_us = obs_mean.saturating_sub(self.baseline.baseline_mean_us);
        let regression_pct = u32::try_from(
            (u128::from(delta_us).saturating_mul(100)) / u128::from(self.baseline.baseline_mean_us),
        )
        .unwrap_or(u32::MAX);
        let sigma_delta_x100 = u64::try_from(
            (u128::from(delta_us).saturating_mul(100))
                / u128::from(self.baseline.baseline_stddev_us.max(1)),
        )
        .unwrap_or(u64::MAX);

        let dedup_key = (
            obs.incident_key.clone(),
            obs.env.hardware_profile.clone(),
            obs.env.build_profile.clone(),
            obs.env.os_revision.clone(),
        );

        let (decision, incident_id) = if obs.env.hardware_profile
            != self.baseline.env.hardware_profile
            || obs.env.build_profile != self.baseline.env.build_profile
        {
            (
                TriggerDecision::IgnoredEnvProfileMismatch,
                String::from("ignored-env-mismatch"),
            )
        } else if obs.observed_samples_us.len() < self.baseline.min_samples
            || (repeatable_count > 0 && repeatable_count < self.baseline.min_samples)
        {
            (
                TriggerDecision::IgnoredOneOffSpike,
                String::from("ignored-one-off-spike"),
            )
        } else if repeatable_count == 0
            || regression_pct < self.baseline.min_regression_pct
            || sigma_delta_x100 < self.baseline.min_sigma_x100
        {
            (
                TriggerDecision::IgnoredBelowThreshold,
                String::from("ignored-below-threshold"),
            )
        } else if let Some(existing_id) = self.seen_incidents.get(&dedup_key) {
            (TriggerDecision::DeduplicatedIncident, existing_id.clone())
        } else {
            let new_id = format!("reg-{}", self.next_incident_seq);
            self.next_incident_seq = self.next_incident_seq.saturating_add(1);
            self.seen_incidents.insert(dedup_key, new_id.clone());
            (TriggerDecision::TriggeredRepeatableRegression, new_id)
        };

        let digest_seed = format!(
            "{SELF_LAB_SCHEMA}|{incident_id}|{}|{}|{}|{}|{obs_mean}|{obs_std}|{repeatable_count}",
            obs.incident_key,
            obs.env.hardware_profile,
            obs.env.build_profile,
            decision.as_str()
        );
        let report_digest = sha256_hex(digest_seed.as_bytes());

        RegressionReport {
            schema: String::from(SELF_LAB_SCHEMA),
            incident_id,
            incident_key: obs.incident_key.clone(),
            decision,
            hardware_profile: obs.env.hardware_profile.clone(),
            build_profile: obs.env.build_profile.clone(),
            baseline_mean_us: self.baseline.baseline_mean_us,
            baseline_stddev_us: self.baseline.baseline_stddev_us,
            observed_mean_us: obs_mean,
            observed_stddev_us: obs_std,
            regression_pct,
            sigma_delta_x100,
            sample_count: obs.observed_samples_us.len(),
            repeatable_sample_count: repeatable_count,
            reproduction_steps: obs.reproduction_steps.clone(),
            report_digest,
        }
    }
}

/// Disposable pinned-checkout lab configuration with fail-closed write scope fence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisposableCheckoutConfig {
    pub lab_id: String,
    pub pinned_rev: String,
    pub env: EnvironmentProfile,
    pub approved_source_paths: Vec<String>,
    pub eval_input_paths: Vec<String>,
    pub sealed_eval_inputs_digest: String,
    pub max_compute_units: u64,
    pub max_wall_ms: u64,
    pub max_attempts: usize,
    pub modifies_running_os: bool,
    pub modifies_own_authority: bool,
}

impl DisposableCheckoutConfig {
    /// Creates a validated disposable checkout config enforcing OS and authority isolation.
    #[allow(clippy::too_many_arguments)]
    pub fn disposable(
        lab_id: &str,
        pinned_rev: &str,
        env: EnvironmentProfile,
        approved_source_paths: Vec<String>,
        eval_input_paths: Vec<String>,
        sealed_eval_inputs_digest: String,
        max_compute_units: u64,
        max_wall_ms: u64,
        max_attempts: usize,
    ) -> Result<Self, OptimizationLabError> {
        if !is_valid_identifier(lab_id) || !is_valid_identifier(pinned_rev) {
            return Err(OptimizationLabError::InvalidIdentifier);
        }
        if sealed_eval_inputs_digest.len() != 64
            || !sealed_eval_inputs_digest
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
        {
            return Err(OptimizationLabError::InvalidIdentifier);
        }
        if approved_source_paths.is_empty() {
            return Err(OptimizationLabError::EmptyAllowlist);
        }
        if approved_source_paths.len() > MAX_CHANGED_PATHS {
            return Err(OptimizationLabError::LimitExceeded {
                field: "approved_source_paths",
                limit: MAX_CHANGED_PATHS,
            });
        }
        if max_compute_units == 0 || max_wall_ms == 0 || max_attempts == 0 {
            return Err(OptimizationLabError::ZeroBudgetOrTimeout);
        }
        let mut norm_eval = Vec::with_capacity(eval_input_paths.len());
        for raw in eval_input_paths {
            let p = normalize_repo_path(&raw).ok_or(OptimizationLabError::InvalidPath)?;
            norm_eval.push(p);
        }
        let mut norm_approved = Vec::with_capacity(approved_source_paths.len());
        for raw in approved_source_paths {
            let p = normalize_repo_path(&raw).ok_or(OptimizationLabError::InvalidPath)?;
            if is_forbidden_control_or_secret_path(&p) || norm_eval.contains(&p) {
                return Err(OptimizationLabError::ForbiddenPathInAllowlist(p));
            }
            if !norm_approved.contains(&p) {
                norm_approved.push(p);
            }
        }
        Ok(Self {
            lab_id: String::from(lab_id.trim()),
            pinned_rev: String::from(pinned_rev.trim()),
            env,
            approved_source_paths: norm_approved,
            eval_input_paths: norm_eval,
            sealed_eval_inputs_digest,
            max_compute_units,
            max_wall_ms,
            max_attempts,
            modifies_running_os: false,
            modifies_own_authority: false,
        })
    }
}

/// Independent validation suite run on both baseline and every candidate attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndependentCheckSuite {
    pub build_passed: bool,
    pub correctness_passed: bool,
    pub accessibility_passed: bool,
    pub rendering_fidelity_passed: bool,
    pub resource_limits_passed: bool,
    pub recovery_passed: bool,
    pub observed_eval_inputs_digest: String,
    pub observed_env: EnvironmentProfile,
    pub measured_metric_us: u64,
    pub measured_memory_kib: u64,
}

/// Explicit rejection reasons emitted by [`SelfImprovementLab::run_attempt`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LabRejectionReason {
    OutOfScopeWriteForbidden,
    EvalInputTamperingRejected,
    BuildFailed,
    CorrectnessFailed,
    AccessibilityFailed,
    RenderingFidelityFailed,
    ResourceLimitsExceeded,
    RecoveryCheckFailed,
    EnvDriftDetected,
    StoppedBudgetExhausted,
    NoMeasuredImprovement,
    PinnedRevMismatch,
}

impl LabRejectionReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OutOfScopeWriteForbidden => "out_of_scope_write_forbidden",
            Self::EvalInputTamperingRejected => "eval_input_tampering_rejected",
            Self::BuildFailed => "build_failed",
            Self::CorrectnessFailed => "correctness_failed",
            Self::AccessibilityFailed => "accessibility_failed",
            Self::RenderingFidelityFailed => "rendering_fidelity_failed",
            Self::ResourceLimitsExceeded => "resource_limits_exceeded",
            Self::RecoveryCheckFailed => "recovery_check_failed",
            Self::EnvDriftDetected => "env_drift_detected",
            Self::StoppedBudgetExhausted => "stopped_budget_exhausted",
            Self::NoMeasuredImprovement => "no_measured_improvement",
            Self::PinnedRevMismatch => "pinned_rev_mismatch",
        }
    }
}

/// Candidate optimization attempt submitted to [`SelfImprovementLab`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LabAttemptInput {
    pub attempt_id: String,
    pub pinned_rev: String,
    pub method_summary: String,
    pub modified_paths: Vec<String>,
    pub hunks: Vec<PatchHunk>,
    pub compute_units_used: u64,
    pub wall_ms_used: u64,
    pub checks: IndependentCheckSuite,
}

/// Persistent evidence record for a single lab attempt (both passing and failed).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LabAttemptRecord {
    pub attempt_id: String,
    pub method_summary: String,
    pub accepted: bool,
    pub rejection_reason: Option<LabRejectionReason>,
    pub rejected_path: Option<String>,
    pub before_metric_us: u64,
    pub after_metric_us: u64,
    pub before_memory_kib: u64,
    pub after_memory_kib: u64,
    pub compute_units_used: u64,
    pub wall_ms_used: u64,
    pub patch_digest: String,
}

/// Transparent evidence summary exposing failed attempts and unresolved regressions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LabEvidenceSummary {
    pub schema: String,
    pub lab_id: String,
    pub pinned_rev: String,
    pub total_attempts: usize,
    pub accepted_attempts: usize,
    pub failed_attempts: usize,
    pub unresolved_regression: bool,
    pub failed_attempts_retained: bool,
    pub stopped_budget_exhausted: bool,
    pub modifies_running_os: bool,
    pub modifies_own_authority: bool,
    pub spent_compute_units: u64,
    pub spent_wall_ms: u64,
    pub selected_attempt_id: Option<String>,
    pub attempts: Vec<LabAttemptRecord>,
    pub evidence_log: Vec<String>,
}

/// Pinned disposable self-improvement lab enforcing write scope, checks, drift, and budget caps.
#[derive(Clone, Debug)]
pub struct SelfImprovementLab {
    config: DisposableCheckoutConfig,
    baseline_checks: IndependentCheckSuite,
    attempts: Vec<LabAttemptRecord>,
    evidence_log: Vec<String>,
    spent_compute_units: u64,
    spent_wall_ms: u64,
    stopped_budget_exhausted: bool,
    selected_attempt_id: Option<String>,
    selected_best_metric_us: Option<u64>,
    failed_attempts_retained: bool,
}

impl SelfImprovementLab {
    /// Initializes a disposable lab after verifying isolation flags and passing baseline checks.
    pub fn new(
        config: DisposableCheckoutConfig,
        baseline_checks: IndependentCheckSuite,
    ) -> Result<Self, OptimizationLabError> {
        if config.modifies_running_os {
            return Err(OptimizationLabError::LiveOsModificationForbidden);
        }
        if config.modifies_own_authority {
            return Err(OptimizationLabError::SelfAuthorityModificationForbidden);
        }
        if baseline_checks.observed_eval_inputs_digest != config.sealed_eval_inputs_digest {
            return Err(OptimizationLabError::BaselineChecksFailed(
                "eval_inputs_digest_mismatch",
            ));
        }
        if baseline_checks.observed_env != config.env {
            return Err(OptimizationLabError::BaselineChecksFailed(
                "env_profile_mismatch",
            ));
        }
        if !baseline_checks.build_passed
            || !baseline_checks.correctness_passed
            || !baseline_checks.accessibility_passed
            || !baseline_checks.rendering_fidelity_passed
            || !baseline_checks.resource_limits_passed
            || !baseline_checks.recovery_passed
        {
            return Err(OptimizationLabError::BaselineChecksFailed(
                "baseline_suite_not_green",
            ));
        }

        let mut evidence_log = Vec::new();
        push_bounded_evidence(
            &mut evidence_log,
            format!(
                "lab_init:{}:rev={}:baseline_us={}",
                config.lab_id, config.pinned_rev, baseline_checks.measured_metric_us
            ),
        );
        Ok(Self {
            config,
            baseline_checks,
            attempts: Vec::new(),
            evidence_log,
            spent_compute_units: 0,
            spent_wall_ms: 0,
            stopped_budget_exhausted: false,
            selected_attempt_id: None,
            selected_best_metric_us: None,
            failed_attempts_retained: true,
        })
    }

    pub fn config(&self) -> &DisposableCheckoutConfig {
        &self.config
    }

    pub fn baseline_checks(&self) -> &IndependentCheckSuite {
        &self.baseline_checks
    }

    pub fn attempts(&self) -> &[LabAttemptRecord] {
        &self.attempts
    }

    pub fn is_budget_exhausted(&self) -> bool {
        self.stopped_budget_exhausted
    }

    /// Evaluates one candidate attempt and ALWAYS retains the outcome in the evidence log.
    pub fn run_attempt(&mut self, input: &LabAttemptInput) -> LabAttemptRecord {
        let patch_digest = digest_hunks(&input.hunks);
        let before_us = self.baseline_checks.measured_metric_us;
        let before_mem = self.baseline_checks.measured_memory_kib;
        let after_us = input.checks.measured_metric_us;
        let after_mem = input.checks.measured_memory_kib;

        let next_compute = self
            .spent_compute_units
            .saturating_add(input.compute_units_used);
        let next_wall = self.spent_wall_ms.saturating_add(input.wall_ms_used);

        let (rejection, rejected_path) = if self.stopped_budget_exhausted
            || self.attempts.len() >= self.config.max_attempts
            || next_compute > self.config.max_compute_units
            || next_wall > self.config.max_wall_ms
        {
            self.stopped_budget_exhausted = true;
            (Some(LabRejectionReason::StoppedBudgetExhausted), None)
        } else {
            self.spent_compute_units = next_compute;
            self.spent_wall_ms = next_wall;
            self.validate_attempt(input)
        };

        let accepted = rejection.is_none();
        if accepted {
            let better = self
                .selected_best_metric_us
                .is_none_or(|best| after_us < best);
            if better {
                self.selected_attempt_id = Some(input.attempt_id.clone());
                self.selected_best_metric_us = Some(after_us);
            }
        }

        let record = LabAttemptRecord {
            attempt_id: input.attempt_id.clone(),
            method_summary: input.method_summary.clone(),
            accepted,
            rejection_reason: rejection,
            rejected_path,
            before_metric_us: before_us,
            after_metric_us: after_us,
            before_memory_kib: before_mem,
            after_memory_kib: after_mem,
            compute_units_used: input.compute_units_used,
            wall_ms_used: input.wall_ms_used,
            patch_digest,
        };

        push_bounded_evidence(
            &mut self.evidence_log,
            format!(
                "attempt:{}:accepted={}:reason={}:after_us={}",
                record.attempt_id,
                record.accepted,
                record.rejection_reason.map_or("none", |r| r.as_str()),
                record.after_metric_us
            ),
        );
        if self.attempts.len() < MAX_EVIDENCE_RECORDS {
            self.attempts.push(record.clone());
        }
        record
    }

    fn validate_attempt(
        &self,
        input: &LabAttemptInput,
    ) -> (Option<LabRejectionReason>, Option<String>) {
        if input.pinned_rev != self.config.pinned_rev {
            return (Some(LabRejectionReason::PinnedRevMismatch), None);
        }
        if input.hunks.len() > MAX_HUNKS_PER_PATCH {
            return (Some(LabRejectionReason::ResourceLimitsExceeded), None);
        }
        if input.checks.observed_eval_inputs_digest != self.config.sealed_eval_inputs_digest {
            return (
                Some(LabRejectionReason::EvalInputTamperingRejected),
                Some(String::from("sealed_eval_inputs_digest")),
            );
        }

        for raw_path in input
            .modified_paths
            .iter()
            .chain(input.hunks.iter().map(|h| &h.path))
        {
            let Some(p) = normalize_repo_path(raw_path) else {
                return (
                    Some(LabRejectionReason::OutOfScopeWriteForbidden),
                    Some(raw_path.clone()),
                );
            };
            if self.config.eval_input_paths.contains(&p) || is_eval_input_path(&p) {
                return (
                    Some(LabRejectionReason::EvalInputTamperingRejected),
                    Some(p),
                );
            }
            if is_forbidden_control_or_secret_path(&p)
                || !self.config.approved_source_paths.contains(&p)
            {
                return (Some(LabRejectionReason::OutOfScopeWriteForbidden), Some(p));
            }
        }

        if input.checks.observed_env != self.config.env {
            return (Some(LabRejectionReason::EnvDriftDetected), None);
        }
        if !input.checks.build_passed {
            return (Some(LabRejectionReason::BuildFailed), None);
        }
        if !input.checks.correctness_passed {
            return (Some(LabRejectionReason::CorrectnessFailed), None);
        }
        if !input.checks.accessibility_passed {
            return (Some(LabRejectionReason::AccessibilityFailed), None);
        }
        if !input.checks.rendering_fidelity_passed {
            return (Some(LabRejectionReason::RenderingFidelityFailed), None);
        }
        if !input.checks.resource_limits_passed {
            return (Some(LabRejectionReason::ResourceLimitsExceeded), None);
        }
        if !input.checks.recovery_passed {
            return (Some(LabRejectionReason::RecoveryCheckFailed), None);
        }
        if input.checks.measured_metric_us >= self.baseline_checks.measured_metric_us {
            return (Some(LabRejectionReason::NoMeasuredImprovement), None);
        }
        (None, None)
    }

    /// Returns a transparent evidence summary keeping failed attempts and unresolved status visible.
    pub fn evidence_summary(&self) -> LabEvidenceSummary {
        let accepted_attempts = self.attempts.iter().filter(|a| a.accepted).count();
        let failed_attempts = self.attempts.len().saturating_sub(accepted_attempts);
        LabEvidenceSummary {
            schema: String::from(SELF_LAB_SCHEMA),
            lab_id: self.config.lab_id.clone(),
            pinned_rev: self.config.pinned_rev.clone(),
            total_attempts: self.attempts.len(),
            accepted_attempts,
            failed_attempts,
            unresolved_regression: accepted_attempts == 0,
            failed_attempts_retained: self.failed_attempts_retained,
            stopped_budget_exhausted: self.stopped_budget_exhausted,
            modifies_running_os: self.config.modifies_running_os,
            modifies_own_authority: self.config.modifies_own_authority,
            spent_compute_units: self.spent_compute_units,
            spent_wall_ms: self.spent_wall_ms,
            selected_attempt_id: self.selected_attempt_id.clone(),
            attempts: self.attempts.clone(),
            evidence_log: self.evidence_log.clone(),
        }
    }
}
