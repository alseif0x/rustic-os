// SPDX-License-Identifier: Apache-2.0
//! Upfront Plan-Question Extractor (`#318`) and non-blocking independent branch scheduler.
//!
//! Analyzes an [`ExecutionPlan`] (or structured [`PlanQuestionFixtures`]) for missing inputs,
//! ambiguous targets, consent boundaries, and dependencies:
//! - Strictly separates [`QuestionTiming::AnswerableUpfront`] from
//!   [`QuestionTiming::RequiresExactContentLater`] (zero blanket future approvals!).
//! - Pins every answer to the exact SHA-256 digest and revision of the planned draft/content
//!   so editing a draft after planning fails closed with
//!   [`AttentionError::DraftChangedAfterPlanning`].
//! - Tracks independent vs dependent work branches ([`BranchWorkScheduler`]) so only
//!   branches depending on an unanswered question or surprise mid-run blocker pause while
//!   independent authorized branches run to completion.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_crypto::sha256;

use crate::approval::hex_encode_digest;
use crate::intent_planner::{ActionEffectKind, ExecutionPlan};

use super::{ATTENTION_ROUTER_SCHEMA, AttentionError, clean_attention_text, clean_list};

/// Whether a question can be resolved before execution starts or MUST wait for exact content.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum QuestionTiming {
    /// Safe to ask once before work starts (missing inputs, target disambiguation, ordering).
    AnswerableUpfront,
    /// Consent boundary requiring exact final content, recipient, and SHA-256 digest at
    /// execution time — NEVER eligible for blanket future approval!
    RequiresExactContentLater,
}

impl QuestionTiming {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AnswerableUpfront => "answerable_upfront",
            Self::RequiresExactContentLater => "requires_exact_content_later",
        }
    }
}

/// Source classification explaining why a plan question was extracted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum QuestionCategory {
    MissingInput,
    AmbiguousTarget,
    ConsentBoundary,
    StepDependency,
    MidRunSurprise,
}

impl QuestionCategory {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingInput => "missing_input",
            Self::AmbiguousTarget => "ambiguous_target",
            Self::ConsentBoundary => "consent_boundary",
            Self::StepDependency => "step_dependency",
            Self::MidRunSurprise => "mid_run_surprise",
        }
    }
}

/// Exact draft/content pin bound to upfront questions and answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DraftPin {
    pub draft_id: String,
    pub revision: String,
    pub content_digest: [u8; 32],
    pub content_digest_hex: String,
}

impl DraftPin {
    /// Computes an exact SHA-256 [`DraftPin`] over raw draft bytes and revision label.
    pub fn from_bytes(draft_id: &str, revision: &str, content: &[u8]) -> Self {
        let digest = sha256(content);
        Self {
            draft_id: clean_attention_text(draft_id),
            revision: clean_attention_text(revision),
            content_digest: digest,
            content_digest_hex: hex_encode_digest(&digest),
        }
    }
}

/// One structured question extracted before execution (`#318`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpfrontQuestion {
    pub question_id: String,
    pub step_id: Option<String>,
    pub prompt: String,
    pub category: QuestionCategory,
    pub timing: QuestionTiming,
    pub candidate_options: Vec<String>,
    pub dependent_branch_ids: Vec<String>,
    pub pinned_draft: Option<DraftPin>,
    /// Structural invariant: `true` for `RequiresExactContentLater` questions; blanket
    /// pre-approval is forbidden.
    pub requires_exact_content_verification: bool,
}

/// Recorded human answer to an [`UpfrontQuestion`], pinned to exact draft/plan state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpfrontAnswer {
    pub question_id: String,
    pub selected_value: String,
    pub answered_tick: u64,
    pub pinned_draft: Option<DraftPin>,
    pub invalidated_by_draft_change: bool,
}

/// Additional structured context passed alongside an [`ExecutionPlan`] into
/// [`extract_upfront_questions`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlanQuestionContext {
    /// Known missing input slots `(input_name, prompt, dependent_branches)`.
    pub missing_inputs: Vec<(String, String, Vec<String>)>,
    /// Ambiguous target choices `(target_name, prompt, options, dependent_branches)`.
    pub ambiguous_targets: Vec<(String, String, Vec<String>, Vec<String>)>,
    /// Dependency clarifications `(dep_name, prompt, options, dependent_branches)`.
    pub dependency_choices: Vec<(String, String, Vec<String>, Vec<String>)>,
    /// Drafts pinned at planning time (by `draft_id` or step ID).
    pub draft_pins: Vec<DraftPin>,
    /// Explicit consent-boundary steps requiring exact content later `(step_id, prompt, draft_id, branches)`.
    pub explicit_consent_boundaries: Vec<(String, String, Option<String>, Vec<String>)>,
}

/// Standalone structured plan fixture when extracting questions without building a full
/// [`ExecutionPlan`] graph (100% offline, zero inference required).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanQuestionFixtures {
    pub plan_id: String,
    pub plan_digest: [u8; 32],
    pub context: PlanQuestionContext,
}

/// Result returned by [`extract_upfront_questions`] and [`extract_upfront_questions_from_fixture`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpfrontQuestionPlan {
    pub schema_version: String,
    pub plan_id: String,
    pub plan_digest: [u8; 32],
    pub upfront_questions: Vec<UpfrontQuestion>,
    pub deferred_exact_consent_questions: Vec<UpfrontQuestion>,
    pub answers: BTreeMap<String, UpfrontAnswer>,
    /// Structural invariant: blanket future approval is ALWAYS `false`.
    pub blanket_future_approval_allowed: bool,
}

impl UpfrontQuestionPlan {
    /// Records an answer for an [`QuestionTiming::AnswerableUpfront`] question.
    ///
    /// Strictly rejects attempting to pre-approve any [`QuestionTiming::RequiresExactContentLater`]
    /// question (`AttentionError::BlanketFutureApprovalForbidden`)!
    pub fn record_upfront_answer(
        &mut self,
        question_id: &str,
        selected_value: &str,
        now_tick: u64,
    ) -> Result<&UpfrontAnswer, AttentionError> {
        let qid = clean_attention_text(question_id);
        if self
            .deferred_exact_consent_questions
            .iter()
            .any(|q| q.question_id == qid)
        {
            return Err(AttentionError::BlanketFutureApprovalForbidden { question_id: qid });
        }
        let question = self
            .upfront_questions
            .iter()
            .find(|q| q.question_id == qid)
            .ok_or_else(|| AttentionError::QuestionNotFound {
                question_id: qid.clone(),
            })?;
        let val = clean_attention_text(selected_value);
        if val.is_empty() {
            return Err(AttentionError::InvalidField {
                detail: String::from("selected_value must not be empty"),
            });
        }
        self.answers.insert(
            qid.clone(),
            UpfrontAnswer {
                question_id: qid.clone(),
                selected_value: val,
                answered_tick: now_tick,
                pinned_draft: question.pinned_draft.clone(),
                invalidated_by_draft_change: false,
            },
        );
        Ok(self.answers.get(&qid).expect("inserted answer"))
    }

    /// Revalidates recorded upfront answers against current draft revision and raw bytes.
    ///
    /// If ANY draft pinned at planning time was modified after planning, marks affected
    /// answers invalidated and fails closed with [`AttentionError::DraftChangedAfterPlanning`]!
    pub fn revalidate_draft(
        &mut self,
        draft_id: &str,
        current_revision: &str,
        current_bytes: &[u8],
    ) -> Result<(), AttentionError> {
        let target_id = clean_attention_text(draft_id);
        let current_rev = clean_attention_text(current_revision);
        let current_digest = sha256(current_bytes);
        let current_hex = hex_encode_digest(&current_digest);

        let mut first_violation: Option<(String, String)> = None;
        for ans in self.answers.values_mut() {
            if let Some(ref pin) = ans.pinned_draft
                && pin.draft_id == target_id
                && (pin.content_digest != current_digest || pin.revision != current_rev)
            {
                ans.invalidated_by_draft_change = true;
                if first_violation.is_none() {
                    first_violation =
                        Some((ans.question_id.clone(), pin.content_digest_hex.clone()));
                }
            }
        }
        if let Some((question_id, expected_digest_hex)) = first_violation {
            return Err(AttentionError::DraftChangedAfterPlanning {
                question_id,
                expected_digest_hex,
                actual_digest_hex: current_hex,
            });
        }
        Ok(())
    }

    /// Injects a genuinely unpredictable mid-run surprise question without resetting
    /// unrelated upfront answers or pausing independent branches.
    pub fn add_mid_run_surprise(
        &mut self,
        question_id: &str,
        prompt: &str,
        dependent_branch_ids: Vec<String>,
        requires_exact_content: bool,
        pinned_draft: Option<DraftPin>,
    ) -> UpfrontQuestion {
        let q = UpfrontQuestion {
            question_id: clean_attention_text(question_id),
            step_id: None,
            prompt: clean_attention_text(prompt),
            category: QuestionCategory::MidRunSurprise,
            timing: if requires_exact_content {
                QuestionTiming::RequiresExactContentLater
            } else {
                QuestionTiming::AnswerableUpfront
            },
            candidate_options: Vec::new(),
            dependent_branch_ids: clean_list(&dependent_branch_ids),
            pinned_draft,
            requires_exact_content_verification: requires_exact_content,
        };
        if requires_exact_content {
            self.deferred_exact_consent_questions.push(q.clone());
        } else {
            self.upfront_questions.push(q.clone());
        }
        q
    }
}

/// Analyzes an [`ExecutionPlan`] and optional [`PlanQuestionContext`] to extract
/// upfront-answerable questions cleanly separated from `RequiresExactContentLater`
/// consent boundaries (zero blanket future approvals).
pub fn extract_upfront_questions(
    plan: &ExecutionPlan,
    ctx: &PlanQuestionContext,
) -> UpfrontQuestionPlan {
    let mut upfront = Vec::new();
    let mut deferred_consent = Vec::new();
    let default_pin = ctx.draft_pins.first().cloned();

    // 1. Detect missing input revisions from the plan itself.
    for (idx, (path, rev)) in plan.input_revisions.iter().enumerate() {
        if rev.trim().is_empty() || rev == "rev-0" {
            upfront.push(UpfrontQuestion {
                question_id: format!("upfront-input-rev-{}", idx + 1),
                step_id: plan.steps.first().map(|s| s.step_id.clone()),
                prompt: format!("Confirm exact input revision or source version for '{path}'"),
                category: QuestionCategory::MissingInput,
                timing: QuestionTiming::AnswerableUpfront,
                candidate_options: vec![
                    String::from("use-current-head"),
                    String::from("pin-snapshot"),
                ],
                dependent_branch_ids: vec![plan.goal_id.clone()],
                pinned_draft: default_pin.clone(),
                requires_exact_content_verification: false,
            });
        }
    }

    // 2. Inspect every ExecutionPlan step for consent boundaries vs ordering dependencies.
    for step in &plan.steps {
        let needs_exact_consent = step.confirmation_required
            || step.effect_kind.requires_separate_send_approval()
            || matches!(
                step.effect_kind,
                ActionEffectKind::ExternalSend
                    | ActionEffectKind::ExternalUpload
                    | ActionEffectKind::AccountingWrite
            )
            || step.information_flow.leaves_device;

        if needs_exact_consent {
            let pin = find_pin(&ctx.draft_pins, &step.step_id).or_else(|| default_pin.clone());
            deferred_consent.push(UpfrontQuestion {
                question_id: format!("exact-consent-{}", step.step_id),
                step_id: Some(step.step_id.clone()),
                prompt: format!(
                    "Review exact final content & destination '{}' before executing '{}'",
                    step.information_flow.destination, step.label
                ),
                category: QuestionCategory::ConsentBoundary,
                timing: QuestionTiming::RequiresExactContentLater,
                candidate_options: vec![String::from("approve_exact"), String::from("reject")],
                dependent_branch_ids: vec![step.step_id.clone()],
                pinned_draft: pin,
                requires_exact_content_verification: true,
            });
        } else if step.depends_on.len() > 1 {
            upfront.push(UpfrontQuestion {
                question_id: format!("upfront-dep-{}", step.step_id),
                step_id: Some(step.step_id.clone()),
                prompt: format!(
                    "Confirm dependency handling for '{}' ({} upstream steps)",
                    step.label,
                    step.depends_on.len()
                ),
                category: QuestionCategory::StepDependency,
                timing: QuestionTiming::AnswerableUpfront,
                candidate_options: vec![
                    String::from("wait_all_dependencies"),
                    String::from("abort_if_any_blocked"),
                ],
                dependent_branch_ids: vec![step.step_id.clone()],
                pinned_draft: default_pin.clone(),
                requires_exact_content_verification: false,
            });
        }
    }

    append_context_questions(ctx, &mut upfront, &mut deferred_consent, &default_pin);

    UpfrontQuestionPlan {
        schema_version: String::from(ATTENTION_ROUTER_SCHEMA),
        plan_id: plan.plan_id.clone(),
        plan_digest: plan.plan_digest,
        upfront_questions: upfront,
        deferred_exact_consent_questions: deferred_consent,
        answers: BTreeMap::new(),
        blanket_future_approval_allowed: false,
    }
}

/// Extracts upfront vs exact-content-later questions from a standalone offline fixture.
pub fn extract_upfront_questions_from_fixture(
    fixture: &PlanQuestionFixtures,
) -> UpfrontQuestionPlan {
    let mut upfront = Vec::new();
    let mut deferred_consent = Vec::new();
    let default_pin = fixture.context.draft_pins.first().cloned();
    append_context_questions(
        &fixture.context,
        &mut upfront,
        &mut deferred_consent,
        &default_pin,
    );
    UpfrontQuestionPlan {
        schema_version: String::from(ATTENTION_ROUTER_SCHEMA),
        plan_id: clean_attention_text(&fixture.plan_id),
        plan_digest: fixture.plan_digest,
        upfront_questions: upfront,
        deferred_exact_consent_questions: deferred_consent,
        answers: BTreeMap::new(),
        blanket_future_approval_allowed: false,
    }
}

/// Verifies a slice of recorded [`UpfrontAnswer`]s against the current revision and bytes
/// of `draft_id`, failing closed with [`AttentionError::DraftChangedAfterPlanning`] on drift.
pub fn verify_answers_against_draft(
    answers: &[UpfrontAnswer],
    draft_id: &str,
    current_revision: &str,
    current_bytes: &[u8],
) -> Result<(), AttentionError> {
    let target_id = clean_attention_text(draft_id);
    let current_rev = clean_attention_text(current_revision);
    let current_digest = sha256(current_bytes);
    let current_hex = hex_encode_digest(&current_digest);

    for ans in answers {
        if let Some(ref pin) = ans.pinned_draft
            && pin.draft_id == target_id
            && (pin.content_digest != current_digest || pin.revision != current_rev)
        {
            return Err(AttentionError::DraftChangedAfterPlanning {
                question_id: ans.question_id.clone(),
                expected_digest_hex: pin.content_digest_hex.clone(),
                actual_digest_hex: current_hex,
            });
        }
    }
    Ok(())
}

fn find_pin(pins: &[DraftPin], id: &str) -> Option<DraftPin> {
    pins.iter().find(|p| p.draft_id == id).cloned()
}

fn append_context_questions(
    ctx: &PlanQuestionContext,
    upfront: &mut Vec<UpfrontQuestion>,
    deferred_consent: &mut Vec<UpfrontQuestion>,
    default_pin: &Option<DraftPin>,
) {
    for (name, prompt, branches) in &ctx.missing_inputs {
        let clean_name = clean_attention_text(name);
        upfront.push(UpfrontQuestion {
            question_id: format!("missing-input-{clean_name}"),
            step_id: None,
            prompt: clean_attention_text(prompt),
            category: QuestionCategory::MissingInput,
            timing: QuestionTiming::AnswerableUpfront,
            candidate_options: Vec::new(),
            dependent_branch_ids: clean_list(branches),
            pinned_draft: default_pin.clone(),
            requires_exact_content_verification: false,
        });
    }
    for (name, prompt, opts, branches) in &ctx.ambiguous_targets {
        let clean_name = clean_attention_text(name);
        upfront.push(UpfrontQuestion {
            question_id: format!("ambiguous-target-{clean_name}"),
            step_id: None,
            prompt: clean_attention_text(prompt),
            category: QuestionCategory::AmbiguousTarget,
            timing: QuestionTiming::AnswerableUpfront,
            candidate_options: clean_list(opts),
            dependent_branch_ids: clean_list(branches),
            pinned_draft: default_pin.clone(),
            requires_exact_content_verification: false,
        });
    }
    for (name, prompt, opts, branches) in &ctx.dependency_choices {
        let clean_name = clean_attention_text(name);
        upfront.push(UpfrontQuestion {
            question_id: format!("dependency-{clean_name}"),
            step_id: None,
            prompt: clean_attention_text(prompt),
            category: QuestionCategory::StepDependency,
            timing: QuestionTiming::AnswerableUpfront,
            candidate_options: clean_list(opts),
            dependent_branch_ids: clean_list(branches),
            pinned_draft: default_pin.clone(),
            requires_exact_content_verification: false,
        });
    }
    for (step_id, prompt, draft_id, branches) in &ctx.explicit_consent_boundaries {
        let clean_step = clean_attention_text(step_id);
        let pin = draft_id
            .as_deref()
            .and_then(|did| find_pin(&ctx.draft_pins, did))
            .or_else(|| default_pin.clone());
        deferred_consent.push(UpfrontQuestion {
            question_id: format!("exact-consent-{clean_step}"),
            step_id: Some(clean_step),
            prompt: clean_attention_text(prompt),
            category: QuestionCategory::ConsentBoundary,
            timing: QuestionTiming::RequiresExactContentLater,
            candidate_options: vec![String::from("approve_exact"), String::from("reject")],
            dependent_branch_ids: clean_list(branches),
            pinned_draft: pin,
            requires_exact_content_verification: true,
        });
    }
}

/// Execution status of one work branch in [`BranchWorkScheduler`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BranchStatus {
    Ready,
    Running,
    PausedWaitingInput,
    Completed,
    Skipped,
}

impl BranchStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Running => "running",
            Self::PausedWaitingInput => "paused_waiting_input",
            Self::Completed => "completed",
            Self::Skipped => "skipped",
        }
    }
}

/// Authorized work branch tracked independently so blocking one question or decision never
/// stalls unrelated authorized work.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkBranch {
    pub branch_id: String,
    pub title: String,
    pub mission_id: Option<u64>,
    pub depends_on_questions: Vec<String>,
    pub depends_on_decisions: Vec<u64>,
    pub status: BranchStatus,
    pub blocked_reason: Option<String>,
    pub completed_tick: Option<u64>,
}

/// Deterministic scheduler separating independent authorized branches from blocked work.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BranchWorkScheduler {
    branches: Vec<WorkBranch>,
}

impl BranchWorkScheduler {
    pub const fn new() -> Self {
        Self {
            branches: Vec::new(),
        }
    }

    pub fn branches(&self) -> &[WorkBranch] {
        &self.branches
    }

    pub fn register_branch(
        &mut self,
        branch_id: &str,
        title: &str,
        mission_id: Option<u64>,
        depends_on_questions: Vec<String>,
        depends_on_decisions: Vec<u64>,
    ) {
        let bid = clean_attention_text(branch_id);
        if bid.is_empty() || self.branches.iter().any(|b| b.branch_id == bid) {
            return;
        }
        self.branches.push(WorkBranch {
            branch_id: bid,
            title: clean_attention_text(title),
            mission_id,
            depends_on_questions: clean_list(&depends_on_questions),
            depends_on_decisions,
            status: BranchStatus::Ready,
            blocked_reason: None,
            completed_tick: None,
        });
    }

    /// Attaches a mid-run surprise blocker to ONLY the specified dependent branches.
    pub fn attach_surprise_blocker(&mut self, branch_ids: &[String], question_id: &str) {
        let qid = clean_attention_text(question_id);
        for branch in &mut self.branches {
            if branch_ids.iter().any(|id| id == &branch.branch_id)
                && branch.status != BranchStatus::Completed
                && branch.status != BranchStatus::Skipped
            {
                if !branch.depends_on_questions.contains(&qid) {
                    branch.depends_on_questions.push(qid.clone());
                }
                branch.status = BranchStatus::PausedWaitingInput;
                branch.blocked_reason = Some(format!("waiting for '{qid}'"));
            }
        }
    }

    /// Advances all branches whose question & decision dependencies are satisfied,
    /// completing independent authorized branches while pausing ONLY dependent branches.
    pub fn advance_independent_work(
        &mut self,
        answered_questions: &[String],
        resolved_decisions: &[u64],
        now_tick: u64,
    ) -> Vec<String> {
        let mut newly_completed = Vec::new();
        for branch in &mut self.branches {
            if matches!(
                branch.status,
                BranchStatus::Completed | BranchStatus::Skipped
            ) {
                continue;
            }
            let missing_q = branch
                .depends_on_questions
                .iter()
                .find(|q| !answered_questions.iter().any(|a| a == *q));
            let missing_d = branch
                .depends_on_decisions
                .iter()
                .find(|d| !resolved_decisions.contains(d));
            if let Some(q) = missing_q {
                branch.status = BranchStatus::PausedWaitingInput;
                branch.blocked_reason = Some(format!("waiting for question '{q}'"));
            } else if let Some(d) = missing_d {
                branch.status = BranchStatus::PausedWaitingInput;
                branch.blocked_reason = Some(format!("waiting for decision #{d}"));
            } else {
                branch.status = BranchStatus::Completed;
                branch.blocked_reason = None;
                branch.completed_tick = Some(now_tick);
                newly_completed.push(branch.branch_id.clone());
            }
        }
        newly_completed
    }

    pub fn mark_skipped(&mut self, branch_id: &str, reason: &str) -> Result<(), AttentionError> {
        let bid = clean_attention_text(branch_id);
        let branch = self
            .branches
            .iter_mut()
            .find(|b| b.branch_id == bid)
            .ok_or(AttentionError::BranchNotFound { branch_id: bid })?;
        branch.status = BranchStatus::Skipped;
        branch.blocked_reason = Some(clean_attention_text(reason));
        Ok(())
    }
}
