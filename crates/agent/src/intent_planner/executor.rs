// SPDX-License-Identifier: Apache-2.0
//! Mission-branch staging execution, per-step live permission & handler-version rechecks,
//! strict draft-vs-send separation, independent MIME/Base64/readability/quality output
//! verification, mid-plan handler replacement invalidation, and idempotent retry (`#264`).

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_crypto::sha256;
use rustic_rbus::ActionMask;

use crate::living_objects::{ExecutionLocation, LivingActionGrant, LivingObjectRegistry};

use super::photo_fixture::{
    builtin_step_runner, compute_mime_base64_size, parse_photo_fixture_header,
};
use super::solver::compute_intent_plan_digest;
use super::{ActionEffectKind, ExecutionPlan, PlanStep};

/// One file stored in the mission-branch staging store (originals vs branch-staged outputs).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedFile {
    pub path: String,
    pub revision_id: String,
    pub bytes: Vec<u8>,
    pub quality_pct: Option<u8>,
}

/// Local email draft created strictly inside the mission branch (NEVER auto-sent).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedEmailDraft {
    pub draft_id: String,
    pub branch_path: String,
    pub to: String,
    pub subject: String,
    pub body: String,
    pub attachment_paths: Vec<String>,
    pub raw_attachment_bytes: usize,
    pub measured_mime_base64_bytes: usize,
    pub delivery_state: DraftDeliveryState,
}

/// Explicit separation between local draft creation and external transmission.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DraftDeliveryState {
    DraftCreatedOnly,
    SentAfterSeparateApproval,
}

/// In-memory mission-branch staging store keeping originals strictly immutable.
#[derive(Clone, Debug, Default)]
pub struct MissionBranchStore {
    pub mission_id: u64,
    pub branch_prefix: String,
    originals: BTreeMap<String, StagedFile>,
    branch_files: BTreeMap<String, StagedFile>,
    drafts: Vec<StagedEmailDraft>,
    sent_external_count: u64,
    dispatch_counts: BTreeMap<String, u32>,
}

impl MissionBranchStore {
    pub fn new(mission_id: u64) -> Self {
        Self {
            mission_id,
            branch_prefix: format!("/missions/{mission_id}/"),
            originals: BTreeMap::new(),
            branch_files: BTreeMap::new(),
            drafts: Vec::new(),
            sent_external_count: 0,
            dispatch_counts: BTreeMap::new(),
        }
    }

    /// Inserts an immutable original source file prior to plan execution.
    pub fn seed_original(&mut self, file: StagedFile) {
        self.originals.insert(file.path.clone(), file);
    }

    pub fn originals(&self) -> &BTreeMap<String, StagedFile> {
        &self.originals
    }

    pub fn branch_files(&self) -> &BTreeMap<String, StagedFile> {
        &self.branch_files
    }

    pub fn drafts(&self) -> &[StagedEmailDraft] {
        &self.drafts
    }

    pub const fn sent_external_count(&self) -> u64 {
        self.sent_external_count
    }

    /// Computes a deterministic SHA-256 digest over all original files (paths, revisions, bytes).
    pub fn originals_digest(&self) -> [u8; 32] {
        let mut buf = Vec::new();
        for (path, f) in &self.originals {
            buf.extend_from_slice(path.as_bytes());
            buf.push(0);
            buf.extend_from_slice(f.revision_id.as_bytes());
            buf.push(0);
            buf.extend_from_slice(&(f.bytes.len() as u64).to_le_bytes());
            buf.extend_from_slice(&f.bytes);
        }
        sha256(&buf)
    }

    /// Stages a new or updated file strictly inside `self.branch_prefix` (never mutating originals).
    pub fn write_branch_file(&mut self, file: StagedFile) -> Result<(), PlanExecError> {
        if !file.path.starts_with(&self.branch_prefix) || self.originals.contains_key(&file.path) {
            return Err(PlanExecError::BranchScopeViolation { path: file.path });
        }
        self.branch_files.insert(file.path.clone(), file);
        Ok(())
    }

    /// Records a staged local email draft (`DraftDeliveryState::DraftCreatedOnly`).
    pub fn record_draft(&mut self, draft: StagedEmailDraft) -> Result<(), PlanExecError> {
        if !draft.branch_path.starts_with(&self.branch_prefix) {
            return Err(PlanExecError::BranchScopeViolation {
                path: draft.branch_path,
            });
        }
        if draft.delivery_state != DraftDeliveryState::DraftCreatedOnly {
            return Err(PlanExecError::SeparateSendApprovalRequired {
                step_id: draft.draft_id,
                progress: Box::new(ExecutionProgress::default()),
            });
        }
        self.drafts.push(draft);
        Ok(())
    }

    /// Records one step dispatch count for duplicate-dispatch detection.
    pub(crate) fn note_dispatch(&mut self, step_id: &str) -> u32 {
        let entry = self
            .dispatch_counts
            .entry(String::from(step_id))
            .or_insert(0);
        *entry = entry.saturating_add(1);
        *entry
    }

    /// Total number of duplicate dispatches (dispatches beyond the first per step).
    pub fn duplicate_dispatches(&self) -> u32 {
        self.dispatch_counts
            .values()
            .fold(0u32, |acc, &c| acc.saturating_add(c.saturating_sub(1)))
    }
}

/// Human approval record pinned to exact `plan_digest`, `catalog_generation`, and handler versions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanConsent {
    pub plan_digest: [u8; 32],
    pub catalog_generation: u64,
    pub pinned_handler_versions: Vec<(String, String)>,
    pub approved_by_human: bool,
    pub separate_send_approved: bool,
}

impl PlanConsent {
    /// Creates an explicit draft-only human consent pinned to `plan`.
    pub fn approve_plan(plan: &ExecutionPlan) -> Self {
        Self {
            plan_digest: plan.plan_digest,
            catalog_generation: plan.catalog_generation,
            pinned_handler_versions: plan.handler_versions.clone(),
            approved_by_human: true,
            separate_send_approved: false,
        }
    }

    pub fn with_separate_send_approval(mut self, approved: bool) -> Self {
        self.separate_send_approved = approved;
        self
    }
}

/// Independent post-step output verification report.
///
/// Explicitly separates `tool_call_accepted` from `verified_outcome` so an accepted tool
/// call is NEVER equated with a verified outcome!
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputVerificationReport {
    pub tool_call_accepted: bool,
    pub verified_outcome: bool,
    pub observed_file_count: usize,
    pub expected_file_count: Option<usize>,
    pub all_outputs_readable: bool,
    pub unreadable_paths: Vec<String>,
    pub min_observed_quality_pct: Option<u8>,
    pub required_min_quality_pct: Option<u8>,
    pub raw_output_bytes: usize,
    pub measured_mime_base64_bytes: usize,
    pub max_output_bytes: Option<usize>,
    pub failure_reasons: Vec<String>,
}

/// Raw result returned by a step runner before independent verification runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepDispatchOutput {
    pub tool_call_accepted: bool,
    pub produced_paths: Vec<String>,
    pub draft_subject_len: usize,
    pub draft_body_len: usize,
    pub draft_created_only: bool,
}

/// Recorded state of one completed step in [`StepIdempotencyLedger`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepExecutionRecord {
    pub step_id: String,
    pub idempotency_key: String,
    pub handler_id: String,
    pub handler_version: String,
    pub produced_paths: Vec<String>,
    pub verification: OutputVerificationReport,
}

/// Idempotency ledger guaranteeing zero duplicate step side effects across retries.
#[derive(Clone, Debug, Default)]
pub struct StepIdempotencyLedger {
    completed: BTreeMap<String, StepExecutionRecord>,
}

impl StepIdempotencyLedger {
    pub fn new() -> Self {
        Self {
            completed: BTreeMap::new(),
        }
    }

    pub fn is_completed(&self, idempotency_key: &str) -> bool {
        self.completed.contains_key(idempotency_key)
    }

    pub fn record_verified(&mut self, rec: StepExecutionRecord) {
        self.completed.insert(rec.idempotency_key.clone(), rec);
    }

    pub fn get(&self, idempotency_key: &str) -> Option<&StepExecutionRecord> {
        self.completed.get(idempotency_key)
    }

    pub fn completed_step_ids(&self, plan: &ExecutionPlan) -> Vec<String> {
        plan.steps
            .iter()
            .filter(|s| self.is_completed(&s.idempotency_key))
            .map(|s| s.step_id.clone())
            .collect()
    }

    pub fn pending_step_ids(&self, plan: &ExecutionPlan) -> Vec<String> {
        plan.steps
            .iter()
            .filter(|s| !self.is_completed(&s.idempotency_key))
            .map(|s| s.step_id.clone())
            .collect()
    }
}

/// High-level execution outcome status.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExecutionStatus {
    VerifiedComplete,
}

/// Detailed execution report returned upon verified completion of [`execute_plan_in_branch`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionReport {
    pub plan_id: String,
    pub plan_digest: [u8; 32],
    pub status: ExecutionStatus,
    pub delivery_state: DraftDeliveryState,
    pub sent_external_count: u64,
    pub originals_untouched: bool,
    pub duplicate_dispatches: u32,
    pub completed_steps: Vec<String>,
    pub pending_steps: Vec<String>,
    pub step_verifications: Vec<(String, OutputVerificationReport)>,
}

/// Snapshot of completed vs pending step IDs reported on mid-plan error or interruption.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExecutionProgress {
    pub completed_steps: Vec<String>,
    pub pending_steps: Vec<String>,
}

/// Fail-closed execution, consent-invalidation, permission, interruption, and verification errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlanExecError {
    ConsentNotApproved,
    PlanDigestMismatch,
    StaleConsentAfterHandlerChange {
        step_id: String,
        handler_id: String,
        expected_version: String,
        observed_version: Option<String>,
        progress: Box<ExecutionProgress>,
    },
    LivePermissionRevoked {
        step_id: String,
        handler_id: String,
        progress: Box<ExecutionProgress>,
    },
    SeparateSendApprovalRequired {
        step_id: String,
        progress: Box<ExecutionProgress>,
    },
    OutcomeVerificationFailed {
        step_id: String,
        tool_call_accepted: bool,
        reason: String,
        verification: Box<OutputVerificationReport>,
        progress: Box<ExecutionProgress>,
    },
    Interrupted {
        after_step_id: String,
        progress: Box<ExecutionProgress>,
        duplicate_dispatches: u32,
    },
    OriginalIntegrityViolation {
        detail: String,
    },
    BranchScopeViolation {
        path: String,
    },
    StepExecutionFailed {
        step_id: String,
        detail: String,
        progress: Box<ExecutionProgress>,
    },
}

impl PlanExecError {
    pub fn completed_steps(&self) -> &[String] {
        match self {
            Self::StaleConsentAfterHandlerChange { progress, .. }
            | Self::LivePermissionRevoked { progress, .. }
            | Self::SeparateSendApprovalRequired { progress, .. }
            | Self::OutcomeVerificationFailed { progress, .. }
            | Self::Interrupted { progress, .. }
            | Self::StepExecutionFailed { progress, .. } => &progress.completed_steps,
            _ => &[],
        }
    }

    pub fn pending_steps(&self) -> &[String] {
        match self {
            Self::StaleConsentAfterHandlerChange { progress, .. }
            | Self::LivePermissionRevoked { progress, .. }
            | Self::SeparateSendApprovalRequired { progress, .. }
            | Self::OutcomeVerificationFailed { progress, .. }
            | Self::Interrupted { progress, .. }
            | Self::StepExecutionFailed { progress, .. } => &progress.pending_steps,
            _ => &[],
        }
    }
    pub const fn code(&self) -> &'static str {
        match self {
            Self::ConsentNotApproved => "plan_exec_consent_not_approved",
            Self::PlanDigestMismatch => "plan_exec_digest_mismatch",
            Self::StaleConsentAfterHandlerChange { .. } => "plan_exec_stale_consent_handler_change",
            Self::LivePermissionRevoked { .. } => "plan_exec_live_permission_revoked",
            Self::SeparateSendApprovalRequired { .. } => {
                "plan_exec_separate_send_approval_required"
            }
            Self::OutcomeVerificationFailed { .. } => "plan_exec_outcome_verification_failed",
            Self::Interrupted { .. } => "plan_exec_interrupted",
            Self::OriginalIntegrityViolation { .. } => "plan_exec_original_integrity_violation",
            Self::BranchScopeViolation { .. } => "plan_exec_branch_scope_violation",
            Self::StepExecutionFailed { .. } => "plan_exec_step_failed",
        }
    }
}

/// Executes `plan` inside `branch_store` using the built-in deterministic offline step runtime
/// (supports the 200-photo resize + local email draft pipeline and standard branch staging steps).
pub fn execute_plan_in_branch(
    plan: &ExecutionPlan,
    consent: &PlanConsent,
    registry: &LivingObjectRegistry,
    live_grant: &LivingActionGrant,
    branch_store: &mut MissionBranchStore,
    ledger: &mut StepIdempotencyLedger,
    interrupt_after_step: Option<&str>,
) -> Result<ExecutionReport, PlanExecError> {
    execute_plan_in_branch_with(
        plan,
        consent,
        registry,
        live_grant,
        branch_store,
        ledger,
        interrupt_after_step,
        builtin_step_runner,
    )
}

/// Executes `plan` inside `branch_store` with a caller-supplied step runner, enforcing:
/// - Plan digest + consent validation;
/// - Per-step live permission and handler-version rechecks BEFORE EVERY dispatch;
/// - Step idempotency ledger (`duplicate_dispatches == 0` across interruption + retry);
/// - Strict draft-vs-send separation (`sent_external_count == 0` unless separately approved);
/// - Independent output verification (never equating `tool_call_accepted` with verified outcome);
/// - Byte-identical immutability check on all original files.
#[allow(clippy::too_many_arguments)]
pub fn execute_plan_in_branch_with<F>(
    plan: &ExecutionPlan,
    consent: &PlanConsent,
    registry: &LivingObjectRegistry,
    live_grant: &LivingActionGrant,
    branch_store: &mut MissionBranchStore,
    ledger: &mut StepIdempotencyLedger,
    interrupt_after_step: Option<&str>,
    mut runner: F,
) -> Result<ExecutionReport, PlanExecError>
where
    F: FnMut(
        &PlanStep,
        &ExecutionPlan,
        &mut MissionBranchStore,
    ) -> Result<StepDispatchOutput, String>,
{
    if !consent.approved_by_human {
        return Err(PlanExecError::ConsentNotApproved);
    }
    let recomputed = compute_intent_plan_digest(
        &plan.goal_id,
        &plan.goal_title,
        plan.locality,
        plan.inference_enabled,
        &plan.steps,
        &plan.input_revisions,
        &plan.handler_versions,
    );
    if recomputed != plan.plan_digest || plan.plan_digest != consent.plan_digest {
        return Err(PlanExecError::PlanDigestMismatch);
    }

    let originals_before = branch_store.originals_digest();
    let mut step_verifications = Vec::with_capacity(plan.steps.len());

    for step in &plan.steps {
        // 1. Idempotency check: previously verified steps NEVER dispatch a second time!
        if let Some(prev) = ledger.get(&step.idempotency_key) {
            step_verifications.push((step.step_id.clone(), prev.verification.clone()));
            continue;
        }

        // 2. Recheck handler version & catalog generation BEFORE EVERY step dispatch.
        recheck_handler_version(step, plan, consent, registry, ledger)?;

        // 3. Recheck live ADR-0002 permissions BEFORE EVERY step dispatch.
        recheck_live_permissions(step, plan, registry, live_grant, ledger)?;

        // 4. Enforce strict draft-vs-send separation.
        if step.effect_kind.requires_separate_send_approval() && !consent.separate_send_approved {
            return Err(PlanExecError::SeparateSendApprovalRequired {
                step_id: step.step_id.clone(),
                progress: Box::new(snapshot_progress(ledger, plan)),
            });
        }

        // 5. Dispatch the step once into the branch store.
        branch_store.note_dispatch(&step.step_id);
        let dispatch_out = runner(step, plan, branch_store).map_err(|detail| {
            PlanExecError::StepExecutionFailed {
                step_id: step.step_id.clone(),
                detail,
                progress: Box::new(snapshot_progress(ledger, plan)),
            }
        })?;

        // 6. Verify originals remain byte-identical after every step!
        if branch_store.originals_digest() != originals_before {
            return Err(PlanExecError::OriginalIntegrityViolation {
                detail: format!("step '{}' mutated original input files", step.step_id),
            });
        }

        // 7. Independently verify actual staged outputs (never trust tool_call_accepted alone!).
        let verification = verify_step_outputs(step, plan, &dispatch_out, branch_store);
        if !verification.verified_outcome {
            let reason = verification.failure_reasons.join("; ");
            return Err(PlanExecError::OutcomeVerificationFailed {
                step_id: step.step_id.clone(),
                tool_call_accepted: dispatch_out.tool_call_accepted,
                reason,
                verification: Box::new(verification),
                progress: Box::new(snapshot_progress(ledger, plan)),
            });
        }

        ledger.record_verified(StepExecutionRecord {
            step_id: step.step_id.clone(),
            idempotency_key: step.idempotency_key.clone(),
            handler_id: step.handler_id.clone(),
            handler_version: step.handler_version.clone(),
            produced_paths: dispatch_out.produced_paths,
            verification: verification.clone(),
        });
        step_verifications.push((step.step_id.clone(), verification));

        // 8. Optional deterministic interruption hook for crash/retry testing.
        if interrupt_after_step.is_some_and(|target| target == step.step_id) {
            return Err(PlanExecError::Interrupted {
                after_step_id: step.step_id.clone(),
                progress: Box::new(snapshot_progress(ledger, plan)),
                duplicate_dispatches: branch_store.duplicate_dispatches(),
            });
        }
    }

    let originals_untouched = branch_store.originals_digest() == originals_before;
    let delivery_state = if branch_store.sent_external_count() == 0 {
        DraftDeliveryState::DraftCreatedOnly
    } else {
        DraftDeliveryState::SentAfterSeparateApproval
    };

    Ok(ExecutionReport {
        plan_id: plan.plan_id.clone(),
        plan_digest: plan.plan_digest,
        status: ExecutionStatus::VerifiedComplete,
        delivery_state,
        sent_external_count: branch_store.sent_external_count(),
        originals_untouched,
        duplicate_dispatches: branch_store.duplicate_dispatches(),
        completed_steps: ledger.completed_step_ids(plan),
        pending_steps: ledger.pending_step_ids(plan),
        step_verifications,
    })
}

fn snapshot_progress(ledger: &StepIdempotencyLedger, plan: &ExecutionPlan) -> ExecutionProgress {
    ExecutionProgress {
        completed_steps: ledger.completed_step_ids(plan),
        pending_steps: ledger.pending_step_ids(plan),
    }
}

fn recheck_handler_version(
    step: &PlanStep,
    plan: &ExecutionPlan,
    consent: &PlanConsent,
    registry: &LivingObjectRegistry,
    ledger: &StepIdempotencyLedger,
) -> Result<(), PlanExecError> {
    let pinned_ver = consent
        .pinned_handler_versions
        .iter()
        .find(|(hid, _)| hid == &step.handler_id)
        .map(|(_, ver)| ver.as_str())
        .unwrap_or(step.handler_version.as_str());

    let observed = registry
        .get_handler(&step.handler_id)
        .map(|h| h.package_version.clone());

    let gen_changed = registry.catalog_generation() != consent.catalog_generation;
    let ver_mismatch = observed.as_deref() != Some(pinned_ver)
        || observed.as_deref() != Some(step.handler_version.as_str());

    if gen_changed || ver_mismatch {
        return Err(PlanExecError::StaleConsentAfterHandlerChange {
            step_id: step.step_id.clone(),
            handler_id: step.handler_id.clone(),
            expected_version: String::from(pinned_ver),
            observed_version: observed,
            progress: Box::new(snapshot_progress(ledger, plan)),
        });
    }
    Ok(())
}

fn recheck_live_permissions(
    step: &PlanStep,
    plan: &ExecutionPlan,
    registry: &LivingObjectRegistry,
    live_grant: &LivingActionGrant,
    ledger: &StepIdempotencyLedger,
) -> Result<(), PlanExecError> {
    let Some(handler) = registry.get_handler(&step.handler_id) else {
        return Err(PlanExecError::StaleConsentAfterHandlerChange {
            step_id: step.step_id.clone(),
            handler_id: step.handler_id.clone(),
            expected_version: step.handler_version.clone(),
            observed_version: None,
            progress: Box::new(snapshot_progress(ledger, plan)),
        });
    };
    if handler.execution_location == ExecutionLocation::RemoteModelEnrichment
        && !live_grant.remote_enrichment_authorized
    {
        return Err(PlanExecError::LivePermissionRevoked {
            step_id: step.step_id.clone(),
            handler_id: step.handler_id.clone(),
            progress: Box::new(snapshot_progress(ledger, plan)),
        });
    }
    for scope in &handler.required_scopes {
        if !live_grant.authorizes_extra_scope(scope) {
            return Err(PlanExecError::LivePermissionRevoked {
                step_id: step.step_id.clone(),
                handler_id: step.handler_id.clone(),
                progress: Box::new(snapshot_progress(ledger, plan)),
            });
        }
    }
    for (input_path, _) in &plan.input_revisions {
        if input_path.starts_with('/')
            && !live_grant.authorizes_object(input_path, ActionMask::READ)
        {
            return Err(PlanExecError::LivePermissionRevoked {
                step_id: step.step_id.clone(),
                handler_id: step.handler_id.clone(),
                progress: Box::new(snapshot_progress(ledger, plan)),
            });
        }
    }
    for input in &step.information_flow.inputs {
        if input.starts_with('/') && !live_grant.authorizes_object(input, ActionMask::READ) {
            return Err(PlanExecError::LivePermissionRevoked {
                step_id: step.step_id.clone(),
                handler_id: step.handler_id.clone(),
                progress: Box::new(snapshot_progress(ledger, plan)),
            });
        }
    }
    let write_bits = handler
        .required_actions
        .intersection(ActionMask::WRITE | ActionMask::CREATE);
    for output in &step.information_flow.outputs {
        if output.starts_with('/')
            && !write_bits.is_empty()
            && !live_grant.authorizes_object(output, write_bits)
        {
            return Err(PlanExecError::LivePermissionRevoked {
                step_id: step.step_id.clone(),
                handler_id: step.handler_id.clone(),
                progress: Box::new(snapshot_progress(ledger, plan)),
            });
        }
    }
    Ok(())
}

fn verify_step_outputs(
    step: &PlanStep,
    plan: &ExecutionPlan,
    out: &StepDispatchOutput,
    branch_store: &MissionBranchStore,
) -> OutputVerificationReport {
    let mut failure_reasons = Vec::new();
    if !out.tool_call_accepted {
        failure_reasons.push(String::from("tool call was not accepted"));
    }

    let mut unreadable_paths = Vec::new();
    let mut raw_sizes = Vec::new();
    let mut raw_total = 0usize;
    let mut min_quality: Option<u8> = None;
    let mut observed_count = 0usize;

    for path in &out.produced_paths {
        let Some(file) = branch_store.branch_files().get(path) else {
            unreadable_paths.push(path.clone());
            failure_reasons.push(format!("staged output '{}' missing from branch", path));
            continue;
        };
        observed_count += 1;
        raw_sizes.push(file.bytes.len());
        raw_total = raw_total.saturating_add(file.bytes.len());

        if plan.constraints.require_readable_outputs {
            let readable = if path.ends_with(".jpg") || path.ends_with(".jpeg") {
                if let Some(hdr) = parse_photo_fixture_header(&file.bytes) {
                    min_quality = Some(match min_quality {
                        Some(cur) => cur.min(hdr.quality_pct),
                        None => hdr.quality_pct,
                    });
                    true
                } else {
                    false
                }
            } else {
                !file.bytes.is_empty() && core::str::from_utf8(&file.bytes).is_ok()
            };
            if !readable {
                unreadable_paths.push(path.clone());
            }
        }
        if let Some(q) = file.quality_pct {
            min_quality = Some(match min_quality {
                Some(cur) => cur.min(q),
                None => q,
            });
        }
    }

    if !unreadable_paths.is_empty() {
        failure_reasons.push(format!(
            "{} staged output(s) failed readability verification",
            unreadable_paths.len()
        ));
    }

    // Check expected file count on batch-processing and draft steps.
    let expected_file_count = if matches!(
        step.effect_kind,
        ActionEffectKind::StageInBranch | ActionEffectKind::DraftCreate
    ) {
        plan.constraints.expected_file_count
    } else {
        None
    };

    if let Some(expected) = expected_file_count {
        let actual_attachment_count = if step.effect_kind == ActionEffectKind::DraftCreate {
            branch_store
                .drafts()
                .last()
                .map_or(observed_count, |d| d.attachment_paths.len())
        } else {
            observed_count
        };
        if actual_attachment_count != expected {
            failure_reasons.push(format!(
                "expected {expected} output files, independently observed {actual_attachment_count}"
            ));
        }
    }

    // Measure actual MIME/Base64 size (including +33% Base64 & envelope overhead!).
    let measured_mime_bytes = if step.effect_kind == ActionEffectKind::DraftCreate {
        if let Some(draft) = branch_store.drafts().last() {
            let att_sizes: Vec<usize> = draft
                .attachment_paths
                .iter()
                .filter_map(|p| branch_store.branch_files().get(p).map(|f| f.bytes.len()))
                .collect();
            compute_mime_base64_size(&att_sizes, draft.subject.len(), draft.body.len())
                .total_mime_bytes
        } else {
            compute_mime_base64_size(&raw_sizes, out.draft_subject_len, out.draft_body_len)
                .total_mime_bytes
        }
    } else if !raw_sizes.is_empty() {
        compute_mime_base64_size(&raw_sizes, out.draft_subject_len, out.draft_body_len)
            .total_mime_bytes
    } else {
        0
    };

    if let Some(max_bytes) = plan.constraints.max_output_bytes
        && measured_mime_bytes > max_bytes
    {
        failure_reasons.push(format!(
            "measured MIME/Base64 encoded size {measured_mime_bytes} bytes exceeds limit {max_bytes} bytes"
        ));
    }

    if let Some(min_q) = plan.constraints.min_quality_pct
        && let Some(obs_q) = min_quality
        && obs_q < min_q
    {
        failure_reasons.push(format!(
            "measured minimum quality {obs_q}% is below required floor {min_q}%"
        ));
    }

    if step.effect_kind == ActionEffectKind::DraftCreate && !out.draft_created_only {
        failure_reasons.push(String::from(
            "draft creation step did not enforce DraftCreatedOnly separation",
        ));
    }

    let verified_outcome = out.tool_call_accepted && failure_reasons.is_empty();

    OutputVerificationReport {
        tool_call_accepted: out.tool_call_accepted,
        verified_outcome,
        observed_file_count: observed_count,
        expected_file_count,
        all_outputs_readable: unreadable_paths.is_empty(),
        unreadable_paths,
        min_observed_quality_pct: min_quality,
        required_min_quality_pct: plan.constraints.min_quality_pct,
        raw_output_bytes: raw_total,
        measured_mime_base64_bytes: measured_mime_bytes,
        max_output_bytes: plan.constraints.max_output_bytes,
        failure_reasons,
    }
}
