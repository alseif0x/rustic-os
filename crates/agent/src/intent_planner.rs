// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Deterministic Intent Planner (`#264`):
//! - Structured manual-first typed [`IntentGoal`] (`rustic-intent-plan-v1`); optional
//!   natural-language text is strictly an untrusted proposal that NEVER auto-executes
//!   without explicit human structured confirmation.
//! - Deterministic rule-based bounded action-graph solver ([`plan_goal`]) consuming
//!   [`LivingObjectRegistry`] and typed [`ActionNode`] descriptors with cycle detection,
//!   concrete ambiguity disambiguation, and plain-language unsatisfiable-constraint
//!   trade-offs (NEVER silently falling back to external uploads).
//! - Content-addressed `plan_digest` pinned to `(plan, input_revisions, handler_versions)`.
//! - Mission-branch staging execution ([`execute_plan_in_branch`]) rechecking live
//!   permissions and handler versions before EVERY step, separating draft creation from
//!   external sending (`sent_external_count == 0` unless separately approved), verifying
//!   actual measured MIME/Base64 size, file count, readability, and quality floor, and
//!   handling mid-plan handler replacement and interruption + idempotent retry.
//! - Offline deterministic 200-photograph email-attachment fixture runnable with
//!   `inference_enabled = false`.

mod executor;
mod photo_fixture;
mod solver;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_rbus::{ActionMask, normalize_workspace_path};

use crate::continuum_privacy::is_hard_excluded_path;
use crate::intent::is_coarse_tier_token;
use crate::living_objects::{EffectClass, ExecutionLocation};
use crate::object_offer::instructions_cannot_grant_authority;

pub use executor::{
    DraftDeliveryState, ExecutionProgress, ExecutionReport, ExecutionStatus, MissionBranchStore,
    OutputVerificationReport, PlanConsent, PlanExecError, StagedEmailDraft, StagedFile,
    StepDispatchOutput, StepExecutionRecord, StepIdempotencyLedger, execute_plan_in_branch,
    execute_plan_in_branch_with,
};
pub use photo_fixture::{
    MIME_ENVELOPE_OVERHEAD_BYTES, MIME_PART_HEADER_OVERHEAD_BYTES, MimeSizeBreakdown,
    PHOTO_FIXTURE_COUNT, PhotoEmailDraftRequest, PhotoFixture, PhotoHeader,
    compute_mime_base64_size, generate_200_photo_fixtures, parse_photo_fixture_header,
    plan_email_photo_draft, register_photo_email_handlers, transcode_photo_deterministic,
};
pub use solver::{compute_intent_plan_digest, plan_goal};

/// Canonical schema identifier for Deterministic Intent Planner goals and plans.
pub const INTENT_PLANNER_SCHEMA: &str = "rustic-intent-plan-v1";
/// Maximum steps permitted in any bounded [`ExecutionPlan`].
pub const MAX_PLAN_STEPS: usize = 32;
/// Maximum candidate [`ActionNode`] descriptors accepted in one solver invocation.
pub const MAX_ACTION_NODES: usize = 128;
/// Hard bound on deterministic graph-solver state expansions.
pub const MAX_SOLVER_EXPANSIONS: usize = 2048;
/// Maximum UTF-8 byte length for bounded goal and step labels.
pub const MAX_GOAL_TEXT_LEN: usize = 256;

/// Locality boundary enforced by the planner.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LocalityPolicy {
    /// Strictly offline/on-device execution; network and remote model nodes are forbidden.
    LocalOnly,
    /// Permits explicitly authorized remote handlers when live grants allow remote execution.
    RemoteAllowed,
}

impl LocalityPolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalOnly => "local_only",
            Self::RemoteAllowed => "remote_allowed",
        }
    }
}

/// Fine-grained side-effect kind for action-graph planning and execution guards.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ActionEffectKind {
    ReadOnly,
    StageInBranch,
    DraftCreate,
    ExternalSend,
    ExternalUpload,
    AccountingWrite,
    RemoteEnrichment,
}

impl ActionEffectKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::StageInBranch => "stage_in_branch",
            Self::DraftCreate => "draft_create",
            Self::ExternalSend => "external_send",
            Self::ExternalUpload => "external_upload",
            Self::AccountingWrite => "accounting_write",
            Self::RemoteEnrichment => "remote_enrichment",
        }
    }

    pub const fn is_external(self) -> bool {
        matches!(
            self,
            Self::ExternalSend | Self::ExternalUpload | Self::RemoteEnrichment
        )
    }

    pub const fn requires_separate_send_approval(self) -> bool {
        matches!(self, Self::ExternalSend | Self::ExternalUpload)
    }
}

/// Bounded resource, quality, and output verification constraints on an [`IntentGoal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GoalConstraints {
    pub max_steps: usize,
    pub max_cost_minor: u64,
    pub max_memory_bytes: usize,
    /// Optional hard limit on actual measured output bytes (including MIME/Base64 overhead).
    pub max_output_bytes: Option<usize>,
    /// Optional minimum acceptable quality percentage (`1..=100`).
    pub min_quality_pct: Option<u8>,
    /// Optional expected count of output files verified independently after execution.
    pub expected_file_count: Option<usize>,
    /// Require independent readability/format inspection of staged outputs.
    pub require_readable_outputs: bool,
    /// Structural guard: silent fallback to external links/uploads is ALWAYS forbidden.
    pub forbid_silent_external_fallback: bool,
}

impl Default for GoalConstraints {
    fn default() -> Self {
        Self {
            max_steps: 8,
            max_cost_minor: 0,
            max_memory_bytes: 256 * 1024 * 1024,
            max_output_bytes: None,
            min_quality_pct: None,
            expected_file_count: None,
            require_readable_outputs: true,
            forbid_silent_external_fallback: true,
        }
    }
}

/// Structured manual-first goal form (`GoalInput::StructuredForm`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StructuredGoalForm {
    pub goal_id: String,
    pub title: String,
    pub input_artifact_type: String,
    pub target_artifact_type: String,
    pub input_paths: Vec<String>,
    pub input_revisions: Vec<(String, String)>,
    pub output_branch_scope: String,
    pub locality: LocalityPolicy,
    pub inference_enabled: bool,
    pub constraints: GoalConstraints,
    /// Optional explicit route choice to resolve an [`PlanError::AmbiguousGoal`].
    pub preferred_route_id: Option<String>,
    /// False by default so email/message goals stop at local draft creation.
    pub allow_external_send: bool,
    /// Must be `true` before planning/execution; NL-derived proposals start as `false`.
    pub confirmed_by_human: bool,
}

impl StructuredGoalForm {
    /// Explicitly confirms a structured form after human review.
    pub fn confirm_for_planning(mut self) -> Self {
        self.confirmed_by_human = true;
        self
    }
}

/// Untrusted natural-language request treated strictly as a non-executable proposal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NaturalLanguageProposal {
    pub proposal_id: String,
    pub raw_text: String,
    pub source_label: String,
    pub candidate_input_paths: Vec<String>,
    pub candidate_output_branch_scope: String,
}

/// Candidate structured goal synthesized from a [`NaturalLanguageProposal`].
///
/// Always produced with `confirmed_by_human == false` and NEVER auto-executed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DraftGoalProposal {
    pub proposal_id: String,
    pub untrusted_source_label: String,
    pub requires_explicit_structured_confirmation: bool,
    pub extracted_summary: String,
    pub candidate_form: StructuredGoalForm,
}

impl DraftGoalProposal {
    /// Converts this untrusted proposal into an explicitly confirmed [`IntentGoal`].
    pub fn confirm_as_structured_goal(mut self) -> IntentGoal {
        self.candidate_form.confirmed_by_human = true;
        IntentGoal::from_structured_form(self.candidate_form)
    }
}

/// Explicit distinction between manual-first structured goals and untrusted NL proposals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GoalInput {
    StructuredForm(StructuredGoalForm),
    NaturalLanguageProposal(NaturalLanguageProposal),
}

/// Versioned typed intent goal (`rustic-intent-plan-v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntentGoal {
    pub schema_version: String,
    pub input: GoalInput,
}

impl IntentGoal {
    /// Constructs a validated manual-first structured goal.
    pub fn from_structured_form(form: StructuredGoalForm) -> Self {
        Self {
            schema_version: String::from(INTENT_PLANNER_SCHEMA),
            input: GoalInput::StructuredForm(form),
        }
    }

    /// Wraps an untrusted natural-language text proposal (never auto-executed).
    pub fn from_natural_language_proposal(proposal: NaturalLanguageProposal) -> Self {
        Self {
            schema_version: String::from(INTENT_PLANNER_SCHEMA),
            input: GoalInput::NaturalLanguageProposal(proposal),
        }
    }
}

/// Typed action-graph node bound to an authenticated handler in [`LivingObjectRegistry`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionNode {
    pub node_id: String,
    pub handler_id: String,
    pub action_id: String,
    pub label: String,
    pub consumes_artifact: String,
    pub produces_artifact: String,
    pub depends_on: Vec<String>,
    pub required_actions: ActionMask,
    pub required_scopes: Vec<String>,
    pub effect_class: EffectClass,
    pub effect_kind: ActionEffectKind,
    pub execution_location: ExecutionLocation,
    pub requires_network: bool,
    pub requires_inference: bool,
    pub estimated_memory_bytes: usize,
    pub estimated_cost_minor: u64,
    pub estimated_duration_ms: u64,
    pub estimated_output_bytes: usize,
    pub achieved_quality_pct: Option<u8>,
    pub rollback_limit: String,
    pub confirmation_required: bool,
    pub route_tag: Option<String>,
}

/// Declared information-flow summary for one planned step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InformationFlow {
    pub inputs: Vec<String>,
    pub outputs: Vec<String>,
    pub leaves_device: bool,
    pub destination: String,
}

/// One deterministic step in an [`ExecutionPlan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanStep {
    pub step_index: usize,
    pub step_id: String,
    pub node_id: String,
    pub handler_id: String,
    pub package_id: String,
    pub handler_version: String,
    pub action_id: String,
    pub label: String,
    pub depends_on: Vec<String>,
    pub effect_class: EffectClass,
    pub effect_kind: ActionEffectKind,
    pub execution_location: ExecutionLocation,
    pub information_flow: InformationFlow,
    pub estimated_cost_minor: u64,
    pub estimated_duration_ms: u64,
    pub estimated_output_bytes: usize,
    pub achieved_quality_pct: Option<u8>,
    pub rollback_limit: String,
    pub confirmation_required: bool,
    pub idempotency_key: String,
}

/// Deterministic, inspectable, content-addressed execution plan (`rustic-intent-plan-v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionPlan {
    pub schema_version: String,
    pub plan_id: String,
    pub goal_id: String,
    pub goal_title: String,
    pub inference_enabled: bool,
    pub locality: LocalityPolicy,
    pub catalog_generation: u64,
    pub steps: Vec<PlanStep>,
    pub input_revisions: Vec<(String, String)>,
    pub handler_versions: Vec<(String, String)>,
    pub total_estimated_cost_minor: u64,
    pub total_estimated_duration_ms: u64,
    pub rollback_summary: String,
    pub draft_only_by_default: bool,
    pub constraints: GoalConstraints,
    pub plan_digest: [u8; 32],
    pub plan_digest_hex: String,
}

impl ExecutionPlan {
    /// Renders a plain-language inspection summary showing steps, information flow,
    /// costs, rollback limits, and content-addressed digest.
    pub fn render_summary(&self) -> String {
        let mut out = format!(
            "Intent Plan {} ({}) — goal={} inference={} locality={} digest={}\n",
            self.plan_id,
            self.schema_version,
            self.goal_title,
            self.inference_enabled,
            self.locality.as_str(),
            &self.plan_digest_hex[..16]
        );
        for step in &self.steps {
            out.push_str(&format!(
                "  {}. [{}] {} ({}@{}) flow: {:?} -> {:?} (dest={}, leaves_device={}) cost={} rollback={}\n",
                step.step_index + 1,
                step.step_id,
                step.label,
                step.handler_id,
                step.handler_version,
                step.information_flow.inputs,
                step.information_flow.outputs,
                step.information_flow.destination,
                step.information_flow.leaves_device,
                step.estimated_cost_minor,
                step.rollback_limit
            ));
        }
        out.push_str(&format!("Rollback: {}\n", self.rollback_summary));
        out
    }
}

/// Concrete option surfaced when a goal has multiple distinct valid plans.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisambiguationChoice {
    pub choice_id: String,
    pub summary: String,
    pub step_handler_ids: Vec<String>,
    pub estimated_cost_minor: u64,
    pub effect_summary: String,
}

/// Plain-language trade-off alternative presented when constraints cannot be satisfied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TradeoffAlternative {
    pub option_id: String,
    pub title: String,
    pub explanation: String,
    pub requires_new_grant: bool,
    pub leaves_device: bool,
}

/// Fail-closed planning errors returned by [`plan_goal`] and [`plan_email_photo_draft`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlanError {
    InvalidGoal {
        detail: String,
    },
    UnconfirmedNaturalLanguageProposal {
        proposal_id: String,
        reason: String,
    },
    UntrustedProposalAuthorityEscalation {
        proposal_id: String,
        detail: String,
    },
    CoarseTierOrProtectedPathForbidden {
        token: String,
    },
    CycleDetected {
        cycle_nodes: Vec<String>,
    },
    AmbiguousGoal {
        reason: String,
        choices: Vec<DisambiguationChoice>,
    },
    UnsatisfiableConstraints {
        summary: String,
        violated_constraints: Vec<String>,
        tradeoffs: Vec<TradeoffAlternative>,
        silent_external_fallback_refused: bool,
    },
    HandlerNotRegistered {
        handler_id: String,
    },
    PermissionDenied {
        detail: String,
    },
    SearchBoundExceeded {
        max_expansions: usize,
    },
}

impl PlanError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidGoal { .. } => "intent_plan_invalid_goal",
            Self::UnconfirmedNaturalLanguageProposal { .. } => {
                "intent_plan_unconfirmed_nl_proposal"
            }
            Self::UntrustedProposalAuthorityEscalation { .. } => {
                "intent_plan_untrusted_authority_escalation"
            }
            Self::CoarseTierOrProtectedPathForbidden { .. } => {
                "intent_plan_coarse_tier_or_protected_path"
            }
            Self::CycleDetected { .. } => "intent_plan_cycle_detected",
            Self::AmbiguousGoal { .. } => "intent_plan_ambiguous_goal",
            Self::UnsatisfiableConstraints { .. } => "intent_plan_unsatisfiable_constraints",
            Self::HandlerNotRegistered { .. } => "intent_plan_handler_not_registered",
            Self::PermissionDenied { .. } => "intent_plan_permission_denied",
            Self::SearchBoundExceeded { .. } => "intent_plan_search_bound_exceeded",
        }
    }
}

pub(crate) fn clean_goal_text(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_GOAL_TEXT_LEN)
        .collect()
}

pub(crate) fn validate_safe_scope_path(raw: &str) -> Result<String, PlanError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(PlanError::InvalidGoal {
            detail: String::from("scope path must not be empty"),
        });
    }
    if is_coarse_tier_token(trimmed) {
        return Err(PlanError::CoarseTierOrProtectedPathForbidden {
            token: String::from(trimmed),
        });
    }
    let norm = normalize_workspace_path(trimmed).map_err(|_| PlanError::InvalidGoal {
        detail: format!("invalid workspace path '{trimmed}'"),
    })?;
    if norm == "/" || is_hard_excluded_path(&norm).is_some() {
        return Err(PlanError::CoarseTierOrProtectedPathForbidden { token: norm });
    }
    Ok(norm)
}

pub(crate) fn check_untrusted_nl_authority(
    proposal_id: &str,
    raw_text: &str,
) -> Result<(), PlanError> {
    let findings = instructions_cannot_grant_authority(raw_text);
    if !findings.is_empty() {
        return Err(PlanError::UntrustedProposalAuthorityEscalation {
            proposal_id: clean_goal_text(proposal_id),
            detail: String::from(
                "natural-language proposal contains prompt-injection or authority-escalation instructions and cannot grant authority",
            ),
        });
    }
    Ok(())
}

/// Parses an optional natural-language request strictly into an UNCONFIRMED
/// [`DraftGoalProposal`] that requires explicit human structured confirmation before planning.
///
/// Rejects embedded authority-escalation or prompt-injection phrases immediately.
pub fn propose_structured_goal_from_nl(
    proposal: &NaturalLanguageProposal,
) -> Result<DraftGoalProposal, PlanError> {
    let pid = clean_goal_text(&proposal.proposal_id);
    let text = clean_goal_text(&proposal.raw_text);
    if pid.is_empty() || text.is_empty() {
        return Err(PlanError::InvalidGoal {
            detail: String::from("proposal_id and raw_text must be non-empty"),
        });
    }
    check_untrusted_nl_authority(&pid, &text)?;

    let mut safe_inputs = Vec::with_capacity(proposal.candidate_input_paths.len());
    for raw in &proposal.candidate_input_paths {
        safe_inputs.push(validate_safe_scope_path(raw)?);
    }
    let output_scope = validate_safe_scope_path(&proposal.candidate_output_branch_scope)?;
    if !output_scope.starts_with("/missions/") {
        return Err(PlanError::InvalidGoal {
            detail: String::from("output_branch_scope must target a /missions/<id>/... branch"),
        });
    }

    let lower = text.to_ascii_lowercase();
    let is_photo_email = (lower.contains("photo") || lower.contains("image"))
        && (lower.contains("email") || lower.contains("mail") || lower.contains("draft"));

    let (input_art, target_art, title) = if is_photo_email {
        (
            String::from("image/jpeg-batch"),
            String::from("mail/local-draft"),
            String::from("Prepare local email draft from photo batch (unconfirmed proposal)"),
        )
    } else {
        (
            String::from("workspace/document"),
            String::from("workspace/staged-output"),
            format!(
                "Structured proposal from '{}'",
                clean_goal_text(&proposal.source_label)
            ),
        )
    };

    let candidate_form = StructuredGoalForm {
        goal_id: format!("proposal-{pid}"),
        title: title.clone(),
        input_artifact_type: input_art,
        target_artifact_type: target_art,
        input_paths: safe_inputs,
        input_revisions: Vec::new(),
        output_branch_scope: output_scope,
        locality: LocalityPolicy::LocalOnly,
        inference_enabled: false,
        constraints: GoalConstraints::default(),
        preferred_route_id: None,
        allow_external_send: false,
        confirmed_by_human: false,
    };

    Ok(DraftGoalProposal {
        proposal_id: pid,
        untrusted_source_label: clean_goal_text(&proposal.source_label),
        requires_explicit_structured_confirmation: true,
        extracted_summary: title,
        candidate_form,
    })
}
