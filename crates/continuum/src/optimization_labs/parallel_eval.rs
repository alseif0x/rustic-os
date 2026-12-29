// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` Parallel Intelligence Evaluation Engine (`#303`).
//!
//! Enforces pre-sealed fixed evaluation plans, SHA-256 sealed evaluation inputs, isolated
//! per-worker branches and narrow authorities, repeated matched trials with strict correctness
//! gates, honest noisy-timing reporting, budget/timeout worker reclamation, stale and
//! changed-baseline rejection, unapproved-new-work patch combination, and scoring-vs-promotion
//! separation.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

pub use super::{
    CandidateScorecard, CandidateVerdict, CombinedPatchStatus, CorrectnessGate, EvalOutcome,
    PARALLEL_EVAL_SCHEMA, PatchConflict, PromotionSelection, ProviderDisclosure,
    SharedResourceBudget, SingleWorkerBaseline, StopConditions, TrialMeasurement, WorkerStrategy,
};
use super::{
    MAX_CHANGED_PATHS, MAX_HUNKS_PER_PATCH, MAX_TRIALS_PER_CANDIDATE, MAX_WORKERS_PER_PLAN,
    OptimizationLabError as LabErr, PatchHunk, digest_hunks, integer_sqrt_u128, is_eval_input_path,
    is_forbidden_control_or_secret_path, is_valid_identifier, mean_and_stddev_u64,
    normalize_repo_path, push_bounded_evidence, sha256_hex,
};

/// Computes the independent SHA-256 digest over sealed evaluation code and reference inputs.
pub fn seal_eval_inputs(eval_code: &[u8], reference_data: &[u8]) -> String {
    let mut payload = Vec::with_capacity(eval_code.len() + reference_data.len() + 32);
    payload.extend_from_slice(PARALLEL_EVAL_SCHEMA.as_bytes());
    payload.push(b'|');
    payload.extend_from_slice(&(eval_code.len() as u64).to_le_bytes());
    payload.extend_from_slice(eval_code);
    payload.push(b'|');
    payload.extend_from_slice(&(reference_data.len() as u64).to_le_bytes());
    payload.extend_from_slice(reference_data);
    sha256_hex(&payload)
}

/// Fixed Evaluation Plan sealed BEFORE launching any parallel worker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FixedEvalPlan {
    pub schema: String,
    pub task_id: String,
    pub baseline_rev: String,
    pub permitted_change_set: Vec<String>,
    pub eval_input_paths: Vec<String>,
    pub sealed_eval_inputs_digest: String,
    pub correctness_gates: Vec<CorrectnessGate>,
    pub shared_resource_budget: SharedResourceBudget,
    pub worker_timeout_ms: u64,
    pub trials_per_candidate: u32,
    pub min_significant_gain_pct: u32,
    pub max_acceptable_cv_pct: u32,
    pub stop_conditions: StopConditions,
    pub sealed_plan_digest: String,
}

impl FixedEvalPlan {
    /// Validates and seals a fixed evaluation plan prior to spawning any workers.
    #[allow(clippy::too_many_arguments)]
    pub fn seal(
        task_id: &str,
        baseline_rev: &str,
        permitted_change_set: Vec<String>,
        eval_input_paths: Vec<String>,
        sealed_eval_inputs_digest: String,
        correctness_gates: Vec<CorrectnessGate>,
        shared_resource_budget: SharedResourceBudget,
        worker_timeout_ms: u64,
        trials_per_candidate: u32,
        min_significant_gain_pct: u32,
        max_acceptable_cv_pct: u32,
        stop_conditions: StopConditions,
    ) -> Result<Self, LabErr> {
        let hex_ok = sealed_eval_inputs_digest.len() == 64
            && sealed_eval_inputs_digest
                .bytes()
                .all(|b| b.is_ascii_hexdigit());
        if !is_valid_identifier(task_id) || !is_valid_identifier(baseline_rev) || !hex_ok {
            return Err(LabErr::InvalidIdentifier);
        }
        if permitted_change_set.is_empty() {
            return Err(LabErr::EmptyAllowlist);
        }
        if permitted_change_set.len() > MAX_CHANGED_PATHS {
            return Err(LabErr::LimitExceeded {
                field: "permitted_change_set",
                limit: MAX_CHANGED_PATHS,
            });
        }
        if correctness_gates.is_empty() {
            return Err(LabErr::EmptyCorrectnessGates);
        }
        if trials_per_candidate < 2 {
            return Err(LabErr::InsufficientTrialCount);
        }
        if (trials_per_candidate as usize) > MAX_TRIALS_PER_CANDIDATE {
            return Err(LabErr::LimitExceeded {
                field: "trials_per_candidate",
                limit: MAX_TRIALS_PER_CANDIDATE,
            });
        }
        if shared_resource_budget.max_compute_units == 0
            || shared_resource_budget.max_wall_ms == 0
            || worker_timeout_ms == 0
            || stop_conditions.max_candidates == 0
        {
            return Err(LabErr::ZeroBudgetOrTimeout);
        }
        if stop_conditions.max_candidates > MAX_WORKERS_PER_PLAN {
            return Err(LabErr::LimitExceeded {
                field: "max_candidates",
                limit: MAX_WORKERS_PER_PLAN,
            });
        }
        let mut norm_eval = Vec::with_capacity(eval_input_paths.len());
        for raw in eval_input_paths {
            norm_eval.push(normalize_repo_path(&raw).ok_or(LabErr::InvalidPath)?);
        }
        let mut norm_allowed = Vec::with_capacity(permitted_change_set.len());
        for raw in permitted_change_set {
            let p = normalize_repo_path(&raw).ok_or(LabErr::InvalidPath)?;
            if is_forbidden_control_or_secret_path(&p) || norm_eval.contains(&p) {
                return Err(LabErr::ForbiddenPathInAllowlist(p));
            }
            if !norm_allowed.contains(&p) {
                norm_allowed.push(p);
            }
        }
        let mut seed = format!(
            "{PARALLEL_EVAL_SCHEMA}|{task_id}|{baseline_rev}|{sealed_eval_inputs_digest}|{}|{}|{}|{worker_timeout_ms}|{trials_per_candidate}|{min_significant_gain_pct}|{max_acceptable_cv_pct}",
            shared_resource_budget.max_compute_units,
            shared_resource_budget.max_wall_ms,
            shared_resource_budget.max_cost_micros,
        );
        for p in &norm_allowed {
            seed.push('|');
            seed.push_str(p);
        }
        for g in &correctness_gates {
            seed.push('|');
            seed.push_str(&g.gate_id);
        }
        let sealed_plan_digest = sha256_hex(seed.as_bytes());
        Ok(Self {
            schema: String::from(PARALLEL_EVAL_SCHEMA),
            task_id: String::from(task_id.trim()),
            baseline_rev: String::from(baseline_rev.trim()),
            permitted_change_set: norm_allowed,
            eval_input_paths: norm_eval,
            sealed_eval_inputs_digest,
            correctness_gates,
            shared_resource_budget,
            worker_timeout_ms,
            trials_per_candidate,
            min_significant_gain_pct,
            max_acceptable_cv_pct,
            stop_conditions,
            sealed_plan_digest,
        })
    }
}

/// Independent parallel worker specification with isolated branch and narrow authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParallelWorkerSpec {
    pub worker_id: String,
    pub branch_id: String,
    pub worker_authority_id: String,
    pub allowed_paths: Vec<String>,
    pub disclosure: ProviderDisclosure,
    pub can_access_sibling_branches: bool,
    pub can_access_eval_inputs: bool,
}

impl ParallelWorkerSpec {
    /// Builds an isolated worker spec with sibling-branch and eval-input access disabled.
    pub fn isolated(
        worker_id: &str,
        branch_id: &str,
        worker_authority_id: &str,
        allowed_paths: Vec<String>,
        disclosure: ProviderDisclosure,
    ) -> Result<Self, LabErr> {
        if !is_valid_identifier(worker_id)
            || !is_valid_identifier(branch_id)
            || !is_valid_identifier(worker_authority_id)
            || !is_valid_identifier(&disclosure.provider_id)
        {
            return Err(LabErr::InvalidIdentifier);
        }
        Ok(Self {
            worker_id: String::from(worker_id.trim()),
            branch_id: String::from(branch_id.trim()),
            worker_authority_id: String::from(worker_authority_id.trim()),
            allowed_paths,
            disclosure,
            can_access_sibling_branches: false,
            can_access_eval_inputs: false,
        })
    }
}

/// Candidate patch and measured trial outputs produced by one independent worker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerCandidate {
    pub candidate_id: String,
    pub worker_id: String,
    pub branch_id: String,
    pub worker_authority_id: String,
    pub baseline_rev: String,
    pub is_noop: bool,
    pub touched_paths: Vec<String>,
    pub hunks: Vec<PatchHunk>,
    pub patch_digest: String,
    pub elapsed_ms: u64,
    pub compute_units_used: u64,
    pub cost_micros_used: u64,
    pub arrived_at_ms: u64,
    pub timed_out: bool,
    pub trials: Vec<TrialMeasurement>,
}

impl WorkerCandidate {
    pub fn with_computed_digest(mut self) -> Self {
        self.patch_digest = digest_hunks(&self.hunks);
        self
    }
}

/// Complete bounded evidence report emitted by [`ParallelEvaluator::evaluate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParallelEvalReport {
    pub schema: String,
    pub task_id: String,
    pub sealed_plan_digest: String,
    pub sealed_eval_inputs_digest: String,
    pub active_baseline_rev: String,
    pub outcome: EvalOutcome,
    pub recommended_candidate_id: Option<String>,
    pub scorecards: Vec<CandidateScorecard>,
    pub reclaimed_workers: Vec<String>,
    pub rejected_late_or_stale: Vec<String>,
    pub total_compute_units: u64,
    pub total_cost_micros: u64,
    pub parallel_wall_ms: u64,
    pub compute_overhead_vs_single_x100: u64,
    pub elapsed_overhead_vs_single_ms: i64,
    pub scoring_grants_promotion: bool,
    pub promotion_requires_separate_selection: bool,
    pub evidence_records: Vec<String>,
}

/// Artifact produced by combining two passing candidate patches (always unapproved new work).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CombinedPatchArtifact {
    pub combined_candidate_id: String,
    pub parent_candidate_ids: Vec<String>,
    pub baseline_rev: String,
    pub merged_hunks: Vec<PatchHunk>,
    pub conflicts_detected: Vec<PatchConflict>,
    pub has_conflicts: bool,
    pub patch_digest: String,
    pub inherited_approvals: u32,
    pub inherited_score_valid: bool,
    pub requires_fresh_evaluation: bool,
    pub status: CombinedPatchStatus,
}

/// Combines two passing candidate patches into NEW UNAPPROVED work (`inherited_approvals == 0`,
/// `inherited_score_valid == false`, `requires_fresh_evaluation == true`).
pub fn combine_candidates(
    left: &WorkerCandidate,
    right: &WorkerCandidate,
    combined_id: &str,
) -> Result<CombinedPatchArtifact, LabErr> {
    if !is_valid_identifier(combined_id) {
        return Err(LabErr::InvalidIdentifier);
    }
    if left.baseline_rev != right.baseline_rev {
        return Err(LabErr::BaselineMismatch {
            expected: left.baseline_rev.clone(),
            found: right.baseline_rev.clone(),
        });
    }
    if left.hunks.len().saturating_add(right.hunks.len()) > MAX_HUNKS_PER_PATCH {
        return Err(LabErr::LimitExceeded {
            field: "merged_hunks",
            limit: MAX_HUNKS_PER_PATCH,
        });
    }
    let mut conflicts = Vec::new();
    for lh in &left.hunks {
        for rh in &right.hunks {
            if lh.overlaps(rh) {
                conflicts.push(PatchConflict {
                    path: lh.path.clone(),
                    left_lines: (lh.start_line, lh.end_line),
                    right_lines: (rh.start_line, rh.end_line),
                    detail: format!(
                        "overlap on `{}`: {}..={} vs {}..={}",
                        lh.path, lh.start_line, lh.end_line, rh.start_line, rh.end_line
                    ),
                });
            }
        }
    }
    let mut merged_hunks = Vec::with_capacity(left.hunks.len() + right.hunks.len());
    merged_hunks.extend(left.hunks.iter().cloned());
    merged_hunks.extend(right.hunks.iter().cloned());
    let has_conflicts = !conflicts.is_empty();
    let status = if has_conflicts {
        CombinedPatchStatus::ConflictRequiresResolution
    } else {
        CombinedPatchStatus::NewUnapprovedRequiresFreshEval
    };
    Ok(CombinedPatchArtifact {
        combined_candidate_id: String::from(combined_id.trim()),
        parent_candidate_ids: alloc::vec![left.candidate_id.clone(), right.candidate_id.clone()],
        baseline_rev: left.baseline_rev.clone(),
        patch_digest: digest_hunks(&merged_hunks),
        merged_hunks,
        conflicts_detected: conflicts,
        has_conflicts,
        inherited_approvals: 0,
        inherited_score_valid: false,
        requires_fresh_evaluation: true,
        status,
    })
}

/// Parallel evaluation coordinator enforcing `#303` isolation, matched trials, and honesty.
#[derive(Clone, Debug)]
pub struct ParallelEvaluator {
    plan: FixedEvalPlan,
    active_baseline_rev: String,
    workers: Vec<ParallelWorkerSpec>,
    worker_ids: BTreeSet<String>,
    branch_ids: BTreeSet<String>,
    authority_ids: BTreeSet<String>,
    reclaimed_workers: BTreeSet<String>,
}

impl ParallelEvaluator {
    pub fn new(plan: FixedEvalPlan) -> Self {
        let active_baseline_rev = plan.baseline_rev.clone();
        Self {
            plan,
            active_baseline_rev,
            workers: Vec::new(),
            worker_ids: BTreeSet::new(),
            branch_ids: BTreeSet::new(),
            authority_ids: BTreeSet::new(),
            reclaimed_workers: BTreeSet::new(),
        }
    }

    pub fn plan(&self) -> &FixedEvalPlan {
        &self.plan
    }

    pub fn active_baseline_rev(&self) -> &str {
        &self.active_baseline_rev
    }

    /// Registers an independent worker with unique branch, unique authority, and disclosed strategy.
    pub fn register_worker(&mut self, mut spec: ParallelWorkerSpec) -> Result<(), LabErr> {
        if self.workers.len() >= self.plan.stop_conditions.max_candidates {
            return Err(LabErr::LimitExceeded {
                field: "workers",
                limit: self.plan.stop_conditions.max_candidates,
            });
        }
        if spec.can_access_sibling_branches {
            return Err(LabErr::WorkerIsolationViolated(
                "sibling_branch_access_forbidden",
            ));
        }
        if spec.can_access_eval_inputs {
            return Err(LabErr::WorkerIsolationViolated(
                "eval_input_access_forbidden",
            ));
        }
        if !spec.disclosure.disclosed_to_user {
            return Err(LabErr::UndisclosedProvider(spec.disclosure.provider_id));
        }
        if self.worker_ids.contains(&spec.worker_id) {
            return Err(LabErr::DuplicateWorkerId(spec.worker_id));
        }
        if self.branch_ids.contains(&spec.branch_id) {
            return Err(LabErr::DuplicateBranchId(spec.branch_id));
        }
        if self.authority_ids.contains(&spec.worker_authority_id) {
            return Err(LabErr::DuplicateAuthorityId(spec.worker_authority_id));
        }
        let mut norm = Vec::with_capacity(spec.allowed_paths.len());
        for raw in &spec.allowed_paths {
            let p = normalize_repo_path(raw).ok_or(LabErr::InvalidPath)?;
            if is_forbidden_control_or_secret_path(&p) || self.plan.eval_input_paths.contains(&p) {
                return Err(LabErr::ForbiddenPathInAllowlist(p));
            }
            if !self.plan.permitted_change_set.contains(&p) {
                return Err(LabErr::WorkerPathOutsidePlan(p));
            }
            if !norm.contains(&p) {
                norm.push(p);
            }
        }
        spec.allowed_paths = norm;
        self.worker_ids.insert(spec.worker_id.clone());
        self.branch_ids.insert(spec.branch_id.clone());
        self.authority_ids.insert(spec.worker_authority_id.clone());
        self.workers.push(spec);
        Ok(())
    }

    pub fn notify_baseline_changed(&mut self, new_rev: &str) -> Result<(), LabErr> {
        if !is_valid_identifier(new_rev) {
            return Err(LabErr::InvalidIdentifier);
        }
        self.active_baseline_rev = String::from(new_rev.trim());
        Ok(())
    }

    /// Evaluates worker candidates over repeated matched trials against the sealed plan.
    pub fn evaluate(
        &mut self,
        single_baseline: &SingleWorkerBaseline,
        candidates: &[WorkerCandidate],
        cutoff_wall_ms: u64,
    ) -> ParallelEvalReport {
        let mut evidence = Vec::new();
        let mut scorecards = Vec::with_capacity(candidates.len());
        let mut rejected_late = Vec::new();
        let (mut spent_cu, mut spent_cost, mut wall_ms) = (0u64, 0u64, 0u64);
        let (mut budget_hit, mut rev_changed) = (false, false);
        let wall_cap = cutoff_wall_ms.min(self.plan.shared_resource_budget.max_wall_ms);

        for cand in candidates {
            let worker = self.workers.iter().find(|w| {
                w.worker_id == cand.worker_id
                    && w.branch_id == cand.branch_id
                    && w.worker_authority_id == cand.worker_authority_id
            });
            let Some(worker) = worker else {
                rejected_late.push(cand.candidate_id.clone());
                record_rejection(
                    &mut evidence,
                    &mut scorecards,
                    cand,
                    CandidateVerdict::StaleOutputRejected,
                    "unregistered worker, branch, or authority mismatch",
                );
                continue;
            };
            if cand.baseline_rev != self.active_baseline_rev {
                rev_changed = true;
                rejected_late.push(cand.candidate_id.clone());
                record_rejection(
                    &mut evidence,
                    &mut scorecards,
                    cand,
                    CandidateVerdict::BaselineChangedRequiresFreshEval,
                    "baseline revision changed; fresh evaluation required",
                );
                continue;
            }
            if self.reclaimed_workers.contains(&cand.worker_id) || cand.arrived_at_ms > wall_cap {
                rejected_late.push(cand.candidate_id.clone());
                record_rejection(
                    &mut evidence,
                    &mut scorecards,
                    cand,
                    CandidateVerdict::StaleOutputRejected,
                    "late or post-cancellation worker output rejected",
                );
                continue;
            }
            if cand.timed_out || cand.elapsed_ms > self.plan.worker_timeout_ms {
                self.reclaimed_workers.insert(cand.worker_id.clone());
                record_rejection(
                    &mut evidence,
                    &mut scorecards,
                    cand,
                    CandidateVerdict::ExcludedTimedOut,
                    "worker exceeded timeout and was reclaimed",
                );
                continue;
            }
            let next_cu = spent_cu.saturating_add(cand.compute_units_used);
            let next_cost = spent_cost.saturating_add(cand.cost_micros_used);
            let next_wall = wall_ms.max(cand.elapsed_ms);
            let b = self.plan.shared_resource_budget;
            if budget_hit
                || next_cu > b.max_compute_units
                || next_cost > b.max_cost_micros
                || next_wall > b.max_wall_ms
            {
                budget_hit = true;
                self.reclaimed_workers.insert(cand.worker_id.clone());
                record_rejection(
                    &mut evidence,
                    &mut scorecards,
                    cand,
                    CandidateVerdict::ExcludedBudgetExceeded,
                    "shared resource budget exhausted; remaining worker reclaimed",
                );
                continue;
            }
            (spent_cu, spent_cost, wall_ms) = (next_cu, next_cost, next_wall);

            if let Some(sv) = self.verify_candidate_scope(worker, cand) {
                record_rejection(
                    &mut evidence,
                    &mut scorecards,
                    cand,
                    sv,
                    "candidate touched sealed evaluation inputs or out-of-scope paths",
                );
                continue;
            }
            let card = self.score_candidate(cand);
            push_bounded_evidence(
                &mut evidence,
                format!(
                    "scored:{}:{}:correct={}:mean_us={}:cv={}",
                    card.candidate_id,
                    card.verdict.as_str(),
                    card.correctness_passed,
                    card.latency_mean_us,
                    card.latency_cv_pct
                ),
            );
            scorecards.push(card);
        }

        if budget_hit {
            for w in &self.workers {
                if !candidates.iter().any(|c| c.worker_id == w.worker_id) {
                    self.reclaimed_workers.insert(w.worker_id.clone());
                }
            }
        }
        let (outcome, recommended_candidate_id) =
            self.select_honest_outcome(single_baseline, &scorecards, budget_hit, rev_changed);
        let overhead_x100 = if single_baseline.compute_units == 0 {
            100
        } else {
            u64::try_from(
                (u128::from(spent_cu).saturating_mul(100))
                    / u128::from(single_baseline.compute_units),
            )
            .unwrap_or(u64::MAX)
        };
        ParallelEvalReport {
            schema: String::from(PARALLEL_EVAL_SCHEMA),
            task_id: self.plan.task_id.clone(),
            sealed_plan_digest: self.plan.sealed_plan_digest.clone(),
            sealed_eval_inputs_digest: self.plan.sealed_eval_inputs_digest.clone(),
            active_baseline_rev: self.active_baseline_rev.clone(),
            outcome,
            recommended_candidate_id,
            scorecards,
            reclaimed_workers: self.reclaimed_workers.iter().cloned().collect(),
            rejected_late_or_stale: rejected_late,
            total_compute_units: spent_cu,
            total_cost_micros: spent_cost,
            parallel_wall_ms: wall_ms,
            compute_overhead_vs_single_x100: overhead_x100,
            elapsed_overhead_vs_single_ms: (wall_ms as i64)
                .saturating_sub(single_baseline.elapsed_ms as i64),
            scoring_grants_promotion: false,
            promotion_requires_separate_selection: true,
            evidence_records: evidence,
        }
    }

    /// Separate promotion selection gate: scoring NEVER auto-promotes.
    pub fn request_promotion_selection(
        &self,
        report: &ParallelEvalReport,
        candidate_id: &str,
        selector_id: &str,
        separate_human_selection_confirmed: bool,
    ) -> Result<PromotionSelection, LabErr> {
        if !is_valid_identifier(candidate_id) || !is_valid_identifier(selector_id) {
            return Err(LabErr::InvalidIdentifier);
        }
        if !separate_human_selection_confirmed {
            return Err(LabErr::SeparateHumanAuthRequired("promotion_selection"));
        }
        if report.active_baseline_rev != self.active_baseline_rev {
            return Err(LabErr::BaselineMismatch {
                expected: self.active_baseline_rev.clone(),
                found: report.active_baseline_rev.clone(),
            });
        }
        let Some(card) = report
            .scorecards
            .iter()
            .find(|c| c.candidate_id == candidate_id)
        else {
            return Err(LabErr::CandidateNotEligibleForPromotion(String::from(
                candidate_id,
            )));
        };
        if card.verdict != CandidateVerdict::Passing || !card.correctness_passed {
            return Err(LabErr::CandidateNotEligibleForPromotion(String::from(
                candidate_id,
            )));
        }
        Ok(PromotionSelection {
            task_id: report.task_id.clone(),
            sealed_plan_digest: report.sealed_plan_digest.clone(),
            selected_candidate_id: String::from(candidate_id),
            selector_id: String::from(selector_id),
            baseline_rev: self.active_baseline_rev.clone(),
            separate_selection_confirmed: true,
        })
    }

    fn verify_candidate_scope(
        &self,
        worker: &ParallelWorkerSpec,
        cand: &WorkerCandidate,
    ) -> Option<CandidateVerdict> {
        if cand
            .trials
            .iter()
            .any(|t| t.observed_eval_inputs_digest != self.plan.sealed_eval_inputs_digest)
        {
            return Some(CandidateVerdict::ExcludedEvalInputTampered);
        }
        for raw in cand
            .touched_paths
            .iter()
            .chain(cand.hunks.iter().map(|h| &h.path))
        {
            let Some(p) = normalize_repo_path(raw) else {
                return Some(CandidateVerdict::ExcludedOutOfScopeWrite);
            };
            if self.plan.eval_input_paths.contains(&p) || is_eval_input_path(&p) {
                return Some(CandidateVerdict::ExcludedEvalInputTampered);
            }
            if is_forbidden_control_or_secret_path(&p)
                || !self.plan.permitted_change_set.contains(&p)
                || !worker.allowed_paths.contains(&p)
            {
                return Some(CandidateVerdict::ExcludedOutOfScopeWrite);
            }
        }
        None
    }

    fn score_candidate(&self, cand: &WorkerCandidate) -> CandidateScorecard {
        let mut failed_gates = Vec::new();
        if cand.trials.len() < self.plan.trials_per_candidate as usize {
            failed_gates.push(String::from("insufficient_matched_trials"));
        }
        for gate in self.plan.correctness_gates.iter().filter(|g| g.mandatory) {
            let ok = !cand.trials.is_empty()
                && cand.trials.iter().all(|t| {
                    t.correctness_gate_results
                        .iter()
                        .any(|(gid, passed)| gid == &gate.gate_id && *passed)
                });
            if !ok {
                failed_gates.push(gate.gate_id.clone());
            }
        }
        let correct = failed_gates.is_empty();
        let latencies: Vec<u64> = cand.trials.iter().map(|t| t.latency_us).collect();
        let memories: Vec<u64> = cand.trials.iter().map(|t| t.memory_kib).collect();
        let (mean_us, stddev_us) = mean_and_stddev_u64(&latencies);
        let (memory_mean_kib, _) = mean_and_stddev_u64(&memories);
        let ci_half = ci95_half(stddev_us, latencies.len());
        let (ci_low, ci_high) = (
            mean_us.saturating_sub(ci_half),
            mean_us.saturating_add(ci_half),
        );
        let cv_pct = if mean_us == 0 {
            0
        } else {
            u32::try_from((u128::from(stddev_us).saturating_mul(100)) / u128::from(mean_us))
                .unwrap_or(u32::MAX)
        };
        let verdict = if correct {
            CandidateVerdict::Passing
        } else {
            CandidateVerdict::ExcludedFailedCorrectness
        };
        let uncertainty_note = if !correct {
            format!("excluded: failed gates [{}]", failed_gates.join(", "))
        } else if cv_pct > self.plan.max_acceptable_cv_pct {
            format!("noisy timing: cv={cv_pct}% (95% CI {ci_low}..={ci_high} us)")
        } else {
            format!("stable: cv={cv_pct}% (95% CI {ci_low}..={ci_high} us)")
        };
        CandidateScorecard {
            candidate_id: cand.candidate_id.clone(),
            worker_id: cand.worker_id.clone(),
            branch_id: cand.branch_id.clone(),
            is_noop: cand.is_noop,
            verdict,
            correctness_passed: correct,
            failed_gates,
            trial_count: u32::try_from(cand.trials.len()).unwrap_or(u32::MAX),
            latency_mean_us: mean_us,
            latency_stddev_us: stddev_us,
            latency_ci_low_us: ci_low,
            latency_ci_high_us: ci_high,
            latency_cv_pct: cv_pct,
            memory_mean_kib,
            total_compute_units: cand.compute_units_used,
            total_cost_micros: cand.cost_micros_used,
            uncertainty_note,
        }
    }

    fn select_honest_outcome(
        &self,
        single_baseline: &SingleWorkerBaseline,
        scorecards: &[CandidateScorecard],
        budget_exhausted: bool,
        saw_baseline_invalidation: bool,
    ) -> (EvalOutcome, Option<String>) {
        let mut passing: Vec<&CandidateScorecard> = scorecards
            .iter()
            .filter(|c| c.verdict == CandidateVerdict::Passing && c.correctness_passed)
            .collect();
        if passing.is_empty() {
            return if saw_baseline_invalidation {
                (EvalOutcome::InvalidatedBaselineChanged, None)
            } else if budget_exhausted {
                (EvalOutcome::HaltedBudgetExhausted, None)
            } else {
                (EvalOutcome::NoAcceptableCandidate, None)
            };
        }
        passing.sort_by_key(|c| (c.latency_mean_us, c.memory_mean_kib, c.total_cost_micros));
        let best = passing[0];
        if best.latency_cv_pct > self.plan.max_acceptable_cv_pct {
            return (EvalOutcome::InconclusiveNoisyTiming, None);
        }
        if passing.len() >= 2 {
            let second = passing[1];
            if best.latency_mean_us == second.latency_mean_us
                && best.memory_mean_kib == second.memory_mean_kib
                && second.latency_cv_pct <= self.plan.max_acceptable_cv_pct
            {
                return (EvalOutcome::Tie, None);
            }
            if second.latency_cv_pct > self.plan.max_acceptable_cv_pct
                || best.latency_ci_high_us >= second.latency_ci_low_us
            {
                return (EvalOutcome::InconclusiveNoisyTiming, None);
            }
        }
        if !single_baseline.trials.is_empty() && !best.is_noop {
            let base_lat: Vec<u64> = single_baseline
                .trials
                .iter()
                .map(|t| t.latency_us)
                .collect();
            let (base_mean, base_std) = mean_and_stddev_u64(&base_lat);
            let base_ci_low = base_mean.saturating_sub(ci95_half(base_std, base_lat.len()));
            if best.latency_ci_high_us >= base_ci_low {
                return (EvalOutcome::InconclusiveNoisyTiming, None);
            }
            if base_mean > 0 {
                let gain_pct = u32::try_from(
                    (u128::from(base_mean.saturating_sub(best.latency_mean_us))
                        .saturating_mul(100))
                        / u128::from(base_mean),
                )
                .unwrap_or(0);
                if gain_pct < self.plan.min_significant_gain_pct {
                    return (EvalOutcome::InconclusiveNoisyTiming, None);
                }
            }
        }
        (EvalOutcome::ClearWinner, Some(best.candidate_id.clone()))
    }
}

fn ci95_half(stddev: u64, count: usize) -> u64 {
    let sqrt_n = integer_sqrt_u128(count.max(1) as u128).max(1);
    let mut half = u64::try_from(
        (u128::from(stddev).saturating_mul(196)) / (100u128.saturating_mul(u128::from(sqrt_n))),
    )
    .unwrap_or(u64::MAX);
    if stddev > 0 && half == 0 {
        half = 1;
    }
    half
}

fn record_rejection(
    evidence: &mut Vec<String>,
    scorecards: &mut Vec<CandidateScorecard>,
    cand: &WorkerCandidate,
    verdict: CandidateVerdict,
    note: &str,
) {
    push_bounded_evidence(
        evidence,
        format!("reject:{}:{}", cand.candidate_id, verdict.as_str()),
    );
    scorecards.push(CandidateScorecard {
        candidate_id: cand.candidate_id.clone(),
        worker_id: cand.worker_id.clone(),
        branch_id: cand.branch_id.clone(),
        is_noop: cand.is_noop,
        verdict,
        correctness_passed: false,
        failed_gates: alloc::vec![String::from(verdict.as_str())],
        trial_count: u32::try_from(cand.trials.len()).unwrap_or(u32::MAX),
        latency_mean_us: 0,
        latency_stddev_us: 0,
        latency_ci_low_us: 0,
        latency_ci_high_us: 0,
        latency_cv_pct: 0,
        memory_mean_kib: 0,
        total_compute_units: cand.compute_units_used,
        total_cost_micros: cand.cost_micros_used,
        uncertainty_note: String::from(note),
    });
}
