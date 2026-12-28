// SPDX-License-Identifier: Apache-2.0
//! Exact-Approval Atomic 3-Way Promotion & Crash Recovery (`#356`).
//!
//! Commits an approved Continuum candidate CoW branch into the live `RusticFS` workspace via
//! single-superblock scoped 3-way merge (`RusticFs::branch_seal` + `RusticFs::branch_merge`),
//! strictly preserving:
//! - `ADR-0002` concrete authority & zero coarse tiers
//! - `ADR-0005` untouched `RusticFS` on-disk format & existing `branch_undo`
//! - `ADR-0007` exact-content hardware-confirmed single-use approvals & `/vault` exclusion
//! - `ADR-0008` crash-safe restart reconciliation, idempotency, and immutable original history

mod fs_ops;
mod recovery;

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use rustic_agent::continuum_privacy::CallerAuthView;
use rustic_rusticfs::{
    BlockDevice, BranchId, BranchState, Conflict, Error as FsError, MergeOutcome, RusticFs, TreeRef,
};

pub use fs_ops::{compute_reviewed_diff_digest, compute_tree_digest};
pub use recovery::{
    CorrectionOpRecord, HistoricalOpRecord, PromotionJournal, PromotionPhase, PromotionTxRecord,
    ReconciledTxOutcome, ReconciliationReport, reconcile_promotion_after_restart,
};

use fs_ops::{
    check_authority_for_path, sanitize_short_id, snapshot_planned_outputs, stat_generation_or_zero,
    validate_promotion_scope, validate_scoped_path,
};
use recovery::verify_live_matches_expected;

/// Stable schema identifier for Continuum promotion approvals, journals, and reports.
pub const PROMOTION_SCHEMA_VERSION: &str = "continuum-promotion-v1";

/// Maximum transaction records retained in a single [`PromotionJournal`].
pub const MAX_PROMOTION_JOURNAL_ENTRIES: usize = 512;

/// Maximum UTF-8 bytes allowed in a promotion `idempotency_key`.
pub const MAX_IDEMPOTENCY_KEY_LEN: usize = 128;

/// Maximum input or output revision pins accepted per [`PromotionApproval`].
pub const MAX_AFFECTED_REVISIONS: usize = 1_024;

/// Deterministic crash-injection boundaries for testing atomic commit & restart recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitCrashPoint {
    /// Normal uninterrupted execution.
    None,
    /// Crash after recording `Preparing` in the journal, before `fs.branch_seal`.
    BeforeSeal,
    /// Crash after `fs.branch_seal`, before `fs.branch_merge` commits the superblock.
    BeforeMerge,
    /// Crash immediately after `fs.branch_merge` commits on `RusticFS`, before finalizing
    /// the post-commit journal and `CorrectionOpRecord`.
    AfterMergeBeforeJournal,
}

/// Live caller authorization context verified before every promotion commit (`ADR-0002`, `ADR-0007`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromotionAuthority {
    pub caller: CallerAuthView,
    pub authority_valid: bool,
    pub revoked_scopes: Vec<String>,
    pub hardware_confirmed: bool,
}

impl PromotionAuthority {
    /// Constructs a valid hardware-confirmed authority view for `caller`.
    pub fn hardware_confirmed(caller: CallerAuthView) -> Self {
        Self {
            caller,
            authority_valid: true,
            revoked_scopes: Vec::new(),
            hardware_confirmed: true,
        }
    }
}

/// Exact-content approval binding a reviewed candidate branch, required live input revisions,
/// reviewed candidate output revisions, diff/tree digests, verification receipt, scope, and TTL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromotionApproval {
    pub approval_id: u64,
    pub plan_id: u64,
    pub plan_digest: [u8; 32],
    pub affected_input_revisions: Vec<(String, u64)>,
    pub affected_output_revisions: Vec<(String, u64)>,
    pub reviewed_diff_digest: [u8; 32],
    pub candidate_tree_digest: [u8; 32],
    pub test_evidence_receipt_id: u64,
    pub scope: String,
    pub expires_tick: u64,
    pub plan_complete: bool,
}

impl PromotionApproval {
    /// Captures a complete, digest-bound [`PromotionApproval`] directly from a live `RusticFS`
    /// volume and candidate CoW `branch_id`.
    #[allow(clippy::too_many_arguments)]
    pub fn capture_from_branch<D: BlockDevice>(
        fs: &RusticFs<D>,
        approval_id: u64,
        plan_id: u64,
        plan_digest: [u8; 32],
        branch_id: BranchId,
        required_input_paths: &[&str],
        test_evidence_receipt_id: u64,
        expires_tick: u64,
        plan_complete: bool,
    ) -> Result<Self, PromotionError> {
        let info = fs
            .branch_info(branch_id)
            .map_err(PromotionError::Filesystem)?;
        let norm_scope = validate_promotion_scope(&info.scope)?;

        let mut affected_input_revisions = Vec::with_capacity(required_input_paths.len());
        for raw_path in required_input_paths {
            let norm = validate_scoped_path(raw_path, &norm_scope)?;
            let generation = stat_generation_or_zero(fs, TreeRef::Live, &norm)?;
            if !affected_input_revisions.iter().any(|(p, _)| p == &norm) {
                affected_input_revisions.push((norm, generation));
            }
        }
        affected_input_revisions.sort_by(|a, b| a.0.cmp(&b.0));

        let changes = fs
            .branch_changes(branch_id)
            .map_err(PromotionError::Filesystem)?;
        let mut affected_output_revisions = Vec::with_capacity(changes.len());
        for ch in &changes {
            let norm = validate_scoped_path(&ch.path, &norm_scope)?;
            let generation = stat_generation_or_zero(fs, TreeRef::Branch(branch_id), &norm)?;
            if !affected_output_revisions.iter().any(|(p, _)| p == &norm) {
                affected_output_revisions.push((norm, generation));
            }
        }
        affected_output_revisions.sort_by(|a, b| a.0.cmp(&b.0));

        let reviewed_diff_digest = compute_reviewed_diff_digest(fs, branch_id)?;
        let candidate_tree_digest =
            compute_tree_digest(fs, TreeRef::Branch(branch_id), &norm_scope)?;

        Ok(Self {
            approval_id,
            plan_id,
            plan_digest,
            affected_input_revisions,
            affected_output_revisions,
            reviewed_diff_digest,
            candidate_tree_digest,
            test_evidence_receipt_id,
            scope: norm_scope,
            expires_tick,
            plan_complete,
        })
    }
}

/// Explicitly recorded external or non-revertible side effect attached to a promotion record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NonRevertibleEffect {
    pub effect_id: String,
    pub destination: String,
    pub summary: String,
}

/// Pre-commit and expected post-commit SHA-256 digests for one planned output path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedOutputExpectation {
    pub path: String,
    pub pre_commit_sha256: Option<[u8; 32]>,
    pub expected_sha256: Option<[u8; 32]>,
}

/// Request to execute an exact-approval atomic 3-way promotion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromotionRequest {
    pub idempotency_key: String,
    pub branch_id: BranchId,
    pub caused_by_op_id: u64,
    pub approval: PromotionApproval,
    pub non_revertible_effects: Vec<NonRevertibleEffect>,
}

/// Result of an atomic promotion request or restart reconciliation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PromotionOutcome {
    /// Scoped 3-way merge committed atomically, verified, and recorded as one causal correction op.
    Committed {
        tx_id: u64,
        correction_op_id: u64,
        caused_by_op_id: u64,
        branch_id: BranchId,
        merge_generation: u64,
        revertible_paths: Vec<String>,
        non_revertible_effects: Vec<NonRevertibleEffect>,
        replayed_idempotently: bool,
    },
    /// Touched-path conflict detected by `RusticFS` 3-way merge; live tree left untouched.
    ConflictAborted {
        tx_id: u64,
        conflicts: Vec<Conflict>,
    },
    /// Explicitly cancelled before commit; live tree left untouched.
    Cancelled { tx_id: u64, reason: String },
    /// Interrupted before commit and reconciled cleanly at pre-commit live state.
    Aborted { tx_id: u64, reason: String },
    /// Post-commit verification or crash reconciliation detected mismatch/failed invariant.
    /// Transaction is NOT silently replayed; explicit human review is required.
    UncertainRequiresReview {
        tx_id: u64,
        reason: String,
        mismatched_paths: Vec<String>,
    },
}

/// Fail-closed validation, authority, idempotency, and crash errors for `#356` promotion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PromotionError {
    IncompletePlan,
    InvalidApproval,
    MissingTestEvidence,
    ApprovalExpired,
    ApprovalAlreadyConsumed,
    ApprovalCancelled,
    AuthorityRevoked,
    HardwareConfirmationRequired,
    CoarseTierForbidden,
    InvalidScope,
    ForbiddenTargetPath,
    PathOutsideScope,
    ScopeMismatch,
    BranchAlreadyMerged,
    EmptyCandidateDiff,
    TooManyRevisions,
    StaleInputRevision {
        path: String,
        expected: u64,
        actual: u64,
    },
    CandidateOutputModified {
        path: String,
        expected: u64,
        actual: u64,
    },
    ReviewedDiffMismatch,
    CandidateDigestMismatch,
    CandidateHeadMoved {
        generation: u64,
    },
    InvalidIdempotencyKey,
    IdempotencyConflict,
    AlreadyCommitted,
    JournalFull,
    SimulatedCrash(CommitCrashPoint),
    Filesystem(FsError),
}

impl PromotionError {
    /// Stable machine-readable code omitting any restricted `/vault` path details.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::IncompletePlan => "promotion_incomplete_plan",
            Self::InvalidApproval => "promotion_invalid_approval",
            Self::MissingTestEvidence => "promotion_missing_test_evidence",
            Self::ApprovalExpired => "promotion_approval_expired",
            Self::ApprovalAlreadyConsumed => "promotion_approval_already_consumed",
            Self::ApprovalCancelled => "promotion_approval_cancelled",
            Self::AuthorityRevoked => "promotion_authority_revoked",
            Self::HardwareConfirmationRequired => "promotion_hardware_confirmation_required",
            Self::CoarseTierForbidden => "promotion_coarse_tier_forbidden",
            Self::InvalidScope => "promotion_invalid_scope",
            Self::ForbiddenTargetPath => "promotion_forbidden_target_path",
            Self::PathOutsideScope => "promotion_path_outside_scope",
            Self::ScopeMismatch => "promotion_scope_mismatch",
            Self::BranchAlreadyMerged => "promotion_branch_already_merged",
            Self::EmptyCandidateDiff => "promotion_empty_candidate_diff",
            Self::TooManyRevisions => "promotion_too_many_revisions",
            Self::StaleInputRevision { .. } => "promotion_stale_input_revision",
            Self::CandidateOutputModified { .. } => "promotion_candidate_output_modified",
            Self::ReviewedDiffMismatch => "promotion_reviewed_diff_mismatch",
            Self::CandidateDigestMismatch => "promotion_candidate_digest_mismatch",
            Self::CandidateHeadMoved { .. } => "promotion_candidate_head_moved",
            Self::InvalidIdempotencyKey => "promotion_invalid_idempotency_key",
            Self::IdempotencyConflict => "promotion_idempotency_conflict",
            Self::AlreadyCommitted => "promotion_already_committed",
            Self::JournalFull => "promotion_journal_full",
            Self::SimulatedCrash(_) => "promotion_simulated_crash",
            Self::Filesystem(_) => "promotion_filesystem_error",
        }
    }
}

/// Validates ALL pre-commit exact-approval preconditions fail-closed before touching `RusticFS`.
///
/// Rejects:
/// - Incomplete plans (`!plan_complete`) or missing test evidence (`test_evidence_receipt_id == 0`)
/// - Expired approvals (`now_tick >= expires_tick`)
/// - Revoked or non-hardware-confirmed authority (`CallerAuthView` / `authority_valid == false`)
/// - Coarse permission tier tokens (`ADR-0002`)
/// - `/vault` or hard-excluded paths in scope, inputs, outputs, or branch diff
/// - Stale required live input revisions (`affected_input_revisions`)
/// - Modified reviewed candidate outputs (`affected_output_revisions`, `reviewed_diff_digest`,
///   or `candidate_tree_digest`)
pub fn validate_promotion_preconditions<D: BlockDevice>(
    fs: &RusticFs<D>,
    approval: &PromotionApproval,
    branch_id: BranchId,
    authority: &PromotionAuthority,
    now_tick: u64,
) -> Result<(), PromotionError> {
    if !approval.plan_complete {
        return Err(PromotionError::IncompletePlan);
    }
    if approval.approval_id == 0 || approval.plan_id == 0 {
        return Err(PromotionError::InvalidApproval);
    }
    if approval.test_evidence_receipt_id == 0 {
        return Err(PromotionError::MissingTestEvidence);
    }
    if now_tick >= approval.expires_tick {
        return Err(PromotionError::ApprovalExpired);
    }
    if approval.affected_input_revisions.len() > MAX_AFFECTED_REVISIONS
        || approval.affected_output_revisions.len() > MAX_AFFECTED_REVISIONS
    {
        return Err(PromotionError::TooManyRevisions);
    }

    let norm_scope = validate_promotion_scope(&approval.scope)?;
    check_authority_for_path(authority, &norm_scope)?;

    let branch_info = fs
        .branch_info(branch_id)
        .map_err(PromotionError::Filesystem)?;
    if branch_info.state == BranchState::Merged {
        return Err(PromotionError::BranchAlreadyMerged);
    }
    let branch_scope = validate_promotion_scope(&branch_info.scope)?;
    if branch_scope != norm_scope {
        return Err(PromotionError::ScopeMismatch);
    }

    // Verify all branch changes stay within scope, avoid /vault/excluded targets, and are authorized.
    let changes = fs
        .branch_changes(branch_id)
        .map_err(PromotionError::Filesystem)?;
    if changes.is_empty() {
        return Err(PromotionError::EmptyCandidateDiff);
    }
    for change in &changes {
        let norm_path = validate_scoped_path(&change.path, &norm_scope)?;
        check_authority_for_path(authority, &norm_path)?;
        if let Some(old_path) = &change.old_path {
            let norm_old = validate_scoped_path(old_path, &norm_scope)?;
            check_authority_for_path(authority, &norm_old)?;
        }
    }

    // Verify required live input revisions have not drifted since preview.
    for (raw_path, expected_gen) in &approval.affected_input_revisions {
        let norm_path = validate_scoped_path(raw_path, &norm_scope)?;
        check_authority_for_path(authority, &norm_path)?;
        let actual_gen = stat_generation_or_zero(fs, TreeRef::Live, &norm_path)?;
        if actual_gen != *expected_gen {
            return Err(PromotionError::StaleInputRevision {
                path: norm_path,
                expected: *expected_gen,
                actual: actual_gen,
            });
        }
    }

    // Verify reviewed candidate output revisions have not been modified since approval.
    for (raw_path, expected_gen) in &approval.affected_output_revisions {
        let norm_path = validate_scoped_path(raw_path, &norm_scope)?;
        check_authority_for_path(authority, &norm_path)?;
        let actual_gen = stat_generation_or_zero(fs, TreeRef::Branch(branch_id), &norm_path)?;
        if actual_gen != *expected_gen {
            return Err(PromotionError::CandidateOutputModified {
                path: norm_path,
                expected: *expected_gen,
                actual: actual_gen,
            });
        }
    }

    // Verify exact reviewed diff digest and candidate tree digest.
    let current_diff_digest = compute_reviewed_diff_digest(fs, branch_id)?;
    if current_diff_digest != approval.reviewed_diff_digest {
        return Err(PromotionError::ReviewedDiffMismatch);
    }
    let current_tree_digest = compute_tree_digest(fs, TreeRef::Branch(branch_id), &norm_scope)?;
    if current_tree_digest != approval.candidate_tree_digest {
        return Err(PromotionError::CandidateDigestMismatch);
    }

    Ok(())
}

/// Executes an exact-approval atomic 3-way promotion over `RusticFs<D>` with default
/// post-commit output + `fsck` verification and no injected crash.
pub fn promote_candidate<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    journal: &mut PromotionJournal,
    req: &PromotionRequest,
    authority: &PromotionAuthority,
    now_tick: u64,
) -> Result<PromotionOutcome, PromotionError> {
    promote_candidate_with_hooks(
        fs,
        journal,
        req,
        authority,
        now_tick,
        CommitCrashPoint::None,
        |_| true,
    )
}

/// Executes an exact-approval atomic 3-way promotion with explicit crash-boundary injection
/// (`CommitCrashPoint`) and a custom post-commit invariant verifier closure.
///
/// Guarantees:
/// - Exact idempotent retry: repeating the same `idempotency_key` for the same plan/branch returns
///   the recorded outcome with `replayed_idempotently = true` without re-applying.
/// - Preserves unrelated concurrent human edits in `Live` via `RusticFs::branch_merge`.
/// - Fails closed with explicit `Conflict` entries on touched-path conflicts.
/// - Keeps the merged branch in `BranchState::Merged` so existing `RusticFs::branch_undo` works.
/// - Never silently replays an uncertain post-commit state (`UncertainRequiresReview`).
pub fn promote_candidate_with_hooks<D, F>(
    fs: &mut RusticFs<D>,
    journal: &mut PromotionJournal,
    req: &PromotionRequest,
    authority: &PromotionAuthority,
    now_tick: u64,
    crash_point: CommitCrashPoint,
    mut post_commit_verifier: F,
) -> Result<PromotionOutcome, PromotionError>
where
    D: BlockDevice,
    F: FnMut(&RusticFs<D>) -> bool,
{
    let key = sanitize_short_id(&req.idempotency_key, MAX_IDEMPOTENCY_KEY_LEN)
        .ok_or(PromotionError::InvalidIdempotencyKey)?;

    // 1. Idempotency check BEFORE preconditions so repeating an identical committed/terminal
    // request returns the exact recorded outcome without re-applying or mutating RusticFS.
    if let Some(existing) = journal.find_by_idempotency_key(&key) {
        if existing.plan_id != req.approval.plan_id
            || existing.plan_digest != req.approval.plan_digest
            || existing.branch_id != req.branch_id
        {
            return Err(PromotionError::IdempotencyConflict);
        }
        if let Some(mut outcome) = existing.to_outcome() {
            if let PromotionOutcome::Committed {
                ref mut replayed_idempotently,
                ..
            } = outcome
            {
                *replayed_idempotently = true;
            }
            return Ok(outcome);
        }
        // An unfinished prior transaction must be reconciled via `reconcile_promotion_after_restart`
        // rather than silently replayed.
        return Err(PromotionError::IdempotencyConflict);
    }

    // 2. Single-use approval & cancellation guards.
    if journal.is_approval_cancelled(req.approval.approval_id) {
        return Err(PromotionError::ApprovalCancelled);
    }
    if journal.is_approval_consumed(req.approval.approval_id) {
        return Err(PromotionError::ApprovalAlreadyConsumed);
    }

    // 3. Full pre-commit validation (authority, expiry, completeness, /vault, inputs, outputs, digests).
    validate_promotion_preconditions(fs, &req.approval, req.branch_id, authority, now_tick)?;

    let norm_scope = validate_promotion_scope(&req.approval.scope)?;
    let (planned_outputs, revertible_paths) =
        snapshot_planned_outputs(fs, req.branch_id, &norm_scope)?;

    // 4. Write Preparing journal entry BEFORE touching RusticFS branch state.
    let tx_id = journal.alloc_tx_id()?;
    let tx_idx = journal.transactions.len();
    journal.transactions.push(PromotionTxRecord {
        tx_id,
        idempotency_key: key,
        approval_id: req.approval.approval_id,
        plan_id: req.approval.plan_id,
        plan_digest: req.approval.plan_digest,
        branch_id: req.branch_id,
        caused_by_op_id: req.caused_by_op_id,
        scope: norm_scope,
        planned_outputs: planned_outputs.clone(),
        revertible_paths: revertible_paths.clone(),
        non_revertible_effects: req.non_revertible_effects.clone(),
        phase: PromotionPhase::Preparing,
        started_tick: now_tick,
        finalized_tick: None,
        injected_crash: crash_point,
    });

    if crash_point == CommitCrashPoint::BeforeSeal {
        return Err(PromotionError::SimulatedCrash(CommitCrashPoint::BeforeSeal));
    }

    // 5. Seal candidate branch on RusticFS (or reuse already-sealed generation).
    let branch_info = fs
        .branch_info(req.branch_id)
        .map_err(PromotionError::Filesystem)?;
    let sealed_gen = match branch_info.state {
        BranchState::Open => fs
            .branch_seal(req.branch_id)
            .map_err(PromotionError::Filesystem)?,
        BranchState::Sealed => branch_info.generation,
        BranchState::Merged => return Err(PromotionError::BranchAlreadyMerged),
    };
    journal.transactions[tx_idx].phase = PromotionPhase::Sealed { sealed_gen };

    if crash_point == CommitCrashPoint::BeforeMerge {
        return Err(PromotionError::SimulatedCrash(
            CommitCrashPoint::BeforeMerge,
        ));
    }

    // 6. Execute single-superblock atomic scoped 3-way merge on RusticFS.
    let merge_generation = match fs
        .branch_merge(req.branch_id, sealed_gen, now_tick)
        .map_err(PromotionError::Filesystem)?
    {
        MergeOutcome::Applied { generation, .. } => generation,
        MergeOutcome::Conflicts(conflicts) => {
            journal.transactions[tx_idx].phase = PromotionPhase::ConflictAborted {
                conflicts: conflicts.clone(),
            };
            journal.transactions[tx_idx].finalized_tick = Some(now_tick);
            return Ok(PromotionOutcome::ConflictAborted { tx_id, conflicts });
        }
        MergeOutcome::HeadMoved { generation } => {
            journal.transactions[tx_idx].phase = PromotionPhase::Aborted {
                reason: "candidate branch head moved before merge".to_string(),
            };
            journal.transactions[tx_idx].finalized_tick = Some(now_tick);
            return Err(PromotionError::CandidateHeadMoved { generation });
        }
    };

    if crash_point == CommitCrashPoint::AfterMergeBeforeJournal {
        return Err(PromotionError::SimulatedCrash(
            CommitCrashPoint::AfterMergeBeforeJournal,
        ));
    }

    // 7. Post-commit verification (planned outputs + fsck + caller invariant verifier).
    let mismatched = verify_live_matches_expected(fs, &planned_outputs)?;
    let fsck_ok = fs.fsck().is_ok();
    let invariant_ok = mismatched.is_empty() && fsck_ok && post_commit_verifier(fs);
    if !invariant_ok {
        let reason = if !mismatched.is_empty() {
            "post-commit live file digests disagreed with planned outputs; manual review required"
                .to_string()
        } else if !fsck_ok {
            "post-commit RusticFS fsck verification failed; manual review required".to_string()
        } else {
            "post-commit invariant verification failed; manual review required (no silent replay)"
                .to_string()
        };
        journal.mark_approval_consumed(req.approval.approval_id);
        journal.transactions[tx_idx].phase = PromotionPhase::UncertainRequiresReview {
            reason: reason.clone(),
            mismatched_paths: mismatched.clone(),
        };
        journal.transactions[tx_idx].finalized_tick = Some(now_tick);
        return Ok(PromotionOutcome::UncertainRequiresReview {
            tx_id,
            reason,
            mismatched_paths: mismatched,
        });
    }

    // 8. Finalize journal ONCE as a new causal CorrectionOpRecord (original op stays visible).
    let correction_op_id = journal.record_correction_for_tx(tx_idx, merge_generation, now_tick);
    journal.mark_approval_consumed(req.approval.approval_id);
    journal.transactions[tx_idx].phase = PromotionPhase::Committed {
        correction_op_id,
        merge_generation,
    };
    journal.transactions[tx_idx].finalized_tick = Some(now_tick);

    Ok(PromotionOutcome::Committed {
        tx_id,
        correction_op_id,
        caused_by_op_id: req.caused_by_op_id,
        branch_id: req.branch_id,
        merge_generation,
        revertible_paths,
        non_revertible_effects: req.non_revertible_effects.clone(),
        replayed_idempotently: false,
    })
}

/// Explicitly cancels an unmerged promotion before commit, recording `Cancelled` in `journal`,
/// invalidating `approval_id`, and optionally dropping the unmerged candidate CoW branch while
/// leaving the live workspace 100% untouched.
#[allow(clippy::too_many_arguments)]
pub fn cancel_promotion<D: BlockDevice>(
    fs: &mut RusticFs<D>,
    journal: &mut PromotionJournal,
    idempotency_key: &str,
    approval_id: u64,
    plan_id: u64,
    plan_digest: [u8; 32],
    branch_id: BranchId,
    caused_by_op_id: u64,
    scope: &str,
    reason: &str,
    drop_branch: bool,
    now_tick: u64,
) -> Result<PromotionOutcome, PromotionError> {
    let key = sanitize_short_id(idempotency_key, MAX_IDEMPOTENCY_KEY_LEN)
        .ok_or(PromotionError::InvalidIdempotencyKey)?;

    if let Some(existing) = journal.find_by_idempotency_key(&key) {
        return match &existing.phase {
            PromotionPhase::Committed { .. } => Err(PromotionError::AlreadyCommitted),
            PromotionPhase::Cancelled { reason } => Ok(PromotionOutcome::Cancelled {
                tx_id: existing.tx_id,
                reason: reason.clone(),
            }),
            _ => Err(PromotionError::IdempotencyConflict),
        };
    }

    let norm_scope = validate_promotion_scope(scope)?;
    if drop_branch {
        match fs.branch_info(branch_id) {
            Ok(info) if info.state == BranchState::Merged => {
                return Err(PromotionError::AlreadyCommitted);
            }
            Ok(_) => {
                fs.branch_drop(branch_id)
                    .map_err(PromotionError::Filesystem)?;
            }
            Err(FsError::NotFound) => {}
            Err(err) => return Err(PromotionError::Filesystem(err)),
        }
    }

    journal.mark_approval_cancelled(approval_id);
    let tx_id = journal.alloc_tx_id()?;
    let cancel_reason = if reason.trim().is_empty() {
        "cancelled by operator before commit".to_string()
    } else {
        reason.trim().to_string()
    };
    journal.transactions.push(PromotionTxRecord {
        tx_id,
        idempotency_key: key,
        approval_id,
        plan_id,
        plan_digest,
        branch_id,
        caused_by_op_id,
        scope: norm_scope,
        planned_outputs: Vec::new(),
        revertible_paths: Vec::new(),
        non_revertible_effects: Vec::new(),
        phase: PromotionPhase::Cancelled {
            reason: cancel_reason.clone(),
        },
        started_tick: now_tick,
        finalized_tick: Some(now_tick),
        injected_crash: CommitCrashPoint::None,
    });

    Ok(PromotionOutcome::Cancelled {
        tx_id,
        reason: cancel_reason,
    })
}
