// SPDX-License-Identifier: Apache-2.0
//! Durable promotion journal, crash-boundary reconciliation (`reconcile_promotion_after_restart`),
//! post-commit invariant verification, and `CorrectionOpRecord` history management (`#356`).

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use rustic_rusticfs::{
    BlockDevice, BranchId, BranchState, Conflict, Error as FsError, FsckReport, RusticFs, TreeRef,
};

use super::fs_ops::{file_sha256_opt, hex_digest};
use super::{
    CommitCrashPoint, MAX_PROMOTION_JOURNAL_ENTRIES, NonRevertibleEffect, PROMOTION_SCHEMA_VERSION,
    PlannedOutputExpectation, PromotionError, PromotionOutcome,
};

/// Durable phase of a Continuum promotion transaction across crash boundaries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PromotionPhase {
    /// Preconditions validated; journal record written before sealing candidate branch.
    Preparing,
    /// Candidate branch sealed on `RusticFS` (`sealed_gen`); awaiting atomic 3-way merge.
    Sealed { sealed_gen: u64 },
    /// Atomic 3-way merge succeeded, verified, and recorded once as a causal correction op.
    Committed {
        correction_op_id: u64,
        merge_generation: u64,
    },
    /// Atomic 3-way merge failed closed on touched-path conflicts; live tree untouched.
    ConflictAborted { conflicts: Vec<Conflict> },
    /// Explicitly cancelled before commit; live tree untouched.
    Cancelled { reason: String },
    /// Interrupted before commit and reconciled cleanly back to the intact old live state.
    Aborted { reason: String },
    /// Live state or post-commit invariants did not match planned outputs; requires human review
    /// without silent transaction replay.
    UncertainRequiresReview {
        reason: String,
        mismatched_paths: Vec<String>,
    },
}

impl PromotionPhase {
    pub const fn is_terminal(&self) -> bool {
        !matches!(self, Self::Preparing | Self::Sealed { .. })
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Preparing => "preparing",
            Self::Sealed { .. } => "sealed",
            Self::Committed { .. } => "committed",
            Self::ConflictAborted { .. } => "conflict_aborted",
            Self::Cancelled { .. } => "cancelled",
            Self::Aborted { .. } => "aborted",
            Self::UncertainRequiresReview { .. } => "uncertain_requires_review",
        }
    }
}

/// New causal operation recorded ONCE when a promotion commits, keeping the original
/// operation (`caused_by_op_id`) intact and visible in history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CorrectionOpRecord {
    pub correction_op_id: u64,
    pub caused_by_op_id: u64,
    pub tx_id: u64,
    pub plan_id: u64,
    pub branch_id: BranchId,
    pub merge_generation: u64,
    pub revertible_paths: Vec<String>,
    pub non_revertible_effects: Vec<NonRevertibleEffect>,
    pub recorded_tick: u64,
}

/// Summary of an original historical operation kept visible alongside corrections.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoricalOpRecord {
    pub op_id: u64,
    pub label: String,
    pub scope: String,
    pub tick: u64,
}

/// Durable transaction entry stored in [`PromotionJournal`] (ordinary user-space state,
/// strictly outside `RusticFS` metadata sectors per `ADR-0005`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromotionTxRecord {
    pub tx_id: u64,
    pub idempotency_key: String,
    pub approval_id: u64,
    pub plan_id: u64,
    pub plan_digest: [u8; 32],
    pub branch_id: BranchId,
    pub caused_by_op_id: u64,
    pub scope: String,
    pub planned_outputs: Vec<PlannedOutputExpectation>,
    pub revertible_paths: Vec<String>,
    pub non_revertible_effects: Vec<NonRevertibleEffect>,
    pub phase: PromotionPhase,
    pub started_tick: u64,
    pub finalized_tick: Option<u64>,
    pub injected_crash: CommitCrashPoint,
}

impl PromotionTxRecord {
    /// Converts a terminal transaction record into its idempotent [`PromotionOutcome`].
    pub fn to_outcome(&self) -> Option<PromotionOutcome> {
        match &self.phase {
            PromotionPhase::Committed {
                correction_op_id,
                merge_generation,
            } => Some(PromotionOutcome::Committed {
                tx_id: self.tx_id,
                correction_op_id: *correction_op_id,
                caused_by_op_id: self.caused_by_op_id,
                branch_id: self.branch_id,
                merge_generation: *merge_generation,
                revertible_paths: self.revertible_paths.clone(),
                non_revertible_effects: self.non_revertible_effects.clone(),
                replayed_idempotently: false,
            }),
            PromotionPhase::ConflictAborted { conflicts } => {
                Some(PromotionOutcome::ConflictAborted {
                    tx_id: self.tx_id,
                    conflicts: conflicts.clone(),
                })
            }
            PromotionPhase::Cancelled { reason } => Some(PromotionOutcome::Cancelled {
                tx_id: self.tx_id,
                reason: reason.clone(),
            }),
            PromotionPhase::Aborted { reason } => Some(PromotionOutcome::Aborted {
                tx_id: self.tx_id,
                reason: reason.clone(),
            }),
            PromotionPhase::UncertainRequiresReview {
                reason,
                mismatched_paths,
            } => Some(PromotionOutcome::UncertainRequiresReview {
                tx_id: self.tx_id,
                reason: reason.clone(),
                mismatched_paths: mismatched_paths.clone(),
            }),
            PromotionPhase::Preparing | PromotionPhase::Sealed { .. } => None,
        }
    }
}

/// Bounded in-memory/serializable journal for exact-approval promotions and causal corrections.
///
/// Never erases original operations (`historical_ops`); every committed promotion appends one
/// [`CorrectionOpRecord`] referencing `caused_by_op_id`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromotionJournal {
    pub schema_version: String,
    next_tx_id: u64,
    next_correction_op_id: u64,
    pub historical_ops: Vec<HistoricalOpRecord>,
    pub transactions: Vec<PromotionTxRecord>,
    pub correction_ops: Vec<CorrectionOpRecord>,
    consumed_approvals: BTreeSet<u64>,
    cancelled_approvals: BTreeSet<u64>,
}

impl Default for PromotionJournal {
    fn default() -> Self {
        Self::new()
    }
}

impl PromotionJournal {
    pub fn new() -> Self {
        Self {
            schema_version: PROMOTION_SCHEMA_VERSION.to_string(),
            next_tx_id: 1,
            next_correction_op_id: 1000,
            historical_ops: Vec::new(),
            transactions: Vec::new(),
            correction_ops: Vec::new(),
            consumed_approvals: BTreeSet::new(),
            cancelled_approvals: BTreeSet::new(),
        }
    }

    /// Registers an original historical operation so reconciliation proofs can verify it stays
    /// visible after any correction commit or crash recovery.
    pub fn record_historical_op(
        &mut self,
        op_id: u64,
        label: impl Into<String>,
        scope: impl Into<String>,
        tick: u64,
    ) {
        if !self.historical_ops.iter().any(|op| op.op_id == op_id) {
            self.historical_ops.push(HistoricalOpRecord {
                op_id,
                label: label.into(),
                scope: scope.into(),
                tick,
            });
        }
    }

    /// Returns `true` when `op_id` remains present and visible in historical records.
    pub fn has_historical_op(&self, op_id: u64) -> bool {
        self.historical_ops.iter().any(|op| op.op_id == op_id)
    }

    /// Looks up a transaction by `idempotency_key`.
    pub fn find_by_idempotency_key(&self, key: &str) -> Option<&PromotionTxRecord> {
        self.transactions.iter().find(|t| t.idempotency_key == key)
    }

    /// Looks up a transaction by `tx_id`.
    pub fn find_by_tx_id(&self, tx_id: u64) -> Option<&PromotionTxRecord> {
        self.transactions.iter().find(|t| t.tx_id == tx_id)
    }

    /// Returns all recorded [`CorrectionOpRecord`] entries referencing `caused_by_op_id`.
    pub fn corrections_for_cause(&self, caused_by_op_id: u64) -> Vec<&CorrectionOpRecord> {
        self.correction_ops
            .iter()
            .filter(|c| c.caused_by_op_id == caused_by_op_id)
            .collect()
    }

    pub fn is_approval_consumed(&self, approval_id: u64) -> bool {
        self.consumed_approvals.contains(&approval_id)
    }

    pub fn is_approval_cancelled(&self, approval_id: u64) -> bool {
        self.cancelled_approvals.contains(&approval_id)
    }

    pub(crate) fn mark_approval_consumed(&mut self, approval_id: u64) {
        self.consumed_approvals.insert(approval_id);
    }

    pub(crate) fn mark_approval_cancelled(&mut self, approval_id: u64) {
        self.cancelled_approvals.insert(approval_id);
    }

    pub(crate) fn alloc_tx_id(&mut self) -> Result<u64, PromotionError> {
        if self.transactions.len() >= MAX_PROMOTION_JOURNAL_ENTRIES {
            return Err(PromotionError::JournalFull);
        }
        let id = self.next_tx_id;
        self.next_tx_id = self.next_tx_id.saturating_add(1);
        Ok(id)
    }

    pub(crate) fn alloc_correction_op_id(&mut self) -> u64 {
        let id = self.next_correction_op_id;
        self.next_correction_op_id = self.next_correction_op_id.saturating_add(1);
        id
    }

    /// Records a [`CorrectionOpRecord`] strictly ONCE per `tx_id`.
    pub(crate) fn record_correction_for_tx(
        &mut self,
        tx_idx: usize,
        merge_generation: u64,
        tick: u64,
    ) -> u64 {
        let tx_id = self.transactions[tx_idx].tx_id;
        if let Some(existing) = self.correction_ops.iter().find(|c| c.tx_id == tx_id) {
            return existing.correction_op_id;
        }
        let correction_op_id = self.alloc_correction_op_id();
        let tx = &self.transactions[tx_idx];
        self.correction_ops.push(CorrectionOpRecord {
            correction_op_id,
            caused_by_op_id: tx.caused_by_op_id,
            tx_id,
            plan_id: tx.plan_id,
            branch_id: tx.branch_id,
            merge_generation,
            revertible_paths: tx.revertible_paths.clone(),
            non_revertible_effects: tx.non_revertible_effects.clone(),
            recorded_tick: tick,
        });
        correction_op_id
    }

    /// Renders a deterministic, secret-free diagnostic summary of promotion state.
    pub fn render_summary(&self) -> String {
        let mut out = format!(
            "schema={} historical_ops={} transactions={} corrections={}\n",
            self.schema_version,
            self.historical_ops.len(),
            self.transactions.len(),
            self.correction_ops.len()
        );
        for tx in &self.transactions {
            out.push_str(&format!(
                "tx={} key={} plan={} digest={} branch={} phase={}\n",
                tx.tx_id,
                tx.idempotency_key,
                tx.plan_id,
                &hex_digest(&tx.plan_digest)[..12],
                tx.branch_id,
                tx.phase.as_str()
            ));
        }
        out
    }
}

/// Resolution reported for a single interrupted promotion transaction on restart.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconciledTxOutcome {
    pub tx_id: u64,
    pub idempotency_key: String,
    pub branch_id: BranchId,
    pub outcome: PromotionOutcome,
    pub dropped_orphan_branch: bool,
}

/// Summary returned by [`reconcile_promotion_after_restart`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconciliationReport {
    pub schema_version: String,
    pub fsck_before: FsckReport,
    pub fsck_after: FsckReport,
    pub resolved: Vec<ReconciledTxOutcome>,
}

/// Checks every planned output path against `TreeRef::Live` and returns the list of paths whose
/// live digest does NOT match `expected_sha256`.
pub(crate) fn verify_live_matches_expected<D: BlockDevice>(
    fs: &RusticFs<D>,
    planned: &[PlannedOutputExpectation],
) -> Result<Vec<String>, PromotionError> {
    let mut mismatched = Vec::new();
    for item in planned {
        let live_digest = file_sha256_opt(fs, TreeRef::Live, &item.path)?;
        if live_digest != item.expected_sha256 {
            mismatched.push(item.path.clone());
        }
    }
    Ok(mismatched)
}

/// Checks whether every planned output path on `TreeRef::Live` still matches `pre_commit_sha256`.
pub(crate) fn verify_live_matches_pre_commit<D: BlockDevice>(
    fs: &RusticFs<D>,
    planned: &[PlannedOutputExpectation],
) -> Result<Vec<String>, PromotionError> {
    let mut mismatched = Vec::new();
    for item in planned {
        let live_digest = file_sha256_opt(fs, TreeRef::Live, &item.path)?;
        if live_digest != item.pre_commit_sha256 {
            mismatched.push(item.path.clone());
        }
    }
    Ok(mismatched)
}

/// Reconciles every interrupted promotion transaction in `journal` after a simulated crash or
/// reboot against the real remounted `RusticFS` volume:
///
/// - Verifies `fs.fsck()` before and after reconciliation.
/// - If `RusticFS` already committed the merge (`BranchState::Merged`) AND live planned outputs +
///   post-commit invariant verifier pass: finalizes ONCE as `Committed`, records a single
///   [`CorrectionOpRecord`] keeping original history intact, and preserves `BranchState::Merged`
///   so existing `RusticFs::branch_undo` continues to work.
/// - If `RusticFS` never committed the merge (`Open`/`Sealed`/absent) AND live matches the
///   pre-commit state: drops the unmerged orphan candidate branch and marks the tx `Aborted`.
/// - Otherwise (partial mismatch or failed post-commit invariant): marks the tx explicitly
///   `UncertainRequiresReview` without silently replaying the transaction.
pub fn reconcile_promotion_after_restart<D, F>(
    fs: &mut RusticFs<D>,
    journal: &mut PromotionJournal,
    now_tick: u64,
    mut post_commit_verifier: F,
) -> Result<ReconciliationReport, PromotionError>
where
    D: BlockDevice,
    F: FnMut(&RusticFs<D>) -> bool,
{
    let fsck_before = fs.fsck().map_err(PromotionError::Filesystem)?;
    let mut resolved = Vec::new();

    for idx in 0..journal.transactions.len() {
        if journal.transactions[idx].phase.is_terminal() {
            continue;
        }
        let tx_id = journal.transactions[idx].tx_id;
        let idempotency_key = journal.transactions[idx].idempotency_key.clone();
        let approval_id = journal.transactions[idx].approval_id;
        let branch_id = journal.transactions[idx].branch_id;
        let caused_by_op_id = journal.transactions[idx].caused_by_op_id;
        let planned = journal.transactions[idx].planned_outputs.clone();
        let revertible_paths = journal.transactions[idx].revertible_paths.clone();
        let non_revertible_effects = journal.transactions[idx].non_revertible_effects.clone();

        let branch_info = match fs.branch_info(branch_id) {
            Ok(info) => Some(info),
            Err(FsError::NotFound) => None,
            Err(err) => return Err(PromotionError::Filesystem(err)),
        };

        let expected_mismatches = verify_live_matches_expected(fs, &planned)?;
        let pre_commit_mismatches = verify_live_matches_pre_commit(fs, &planned)?;

        let mut dropped_orphan_branch = false;
        let outcome = match branch_info {
            Some(info) if info.state == BranchState::Merged => {
                if expected_mismatches.is_empty() && post_commit_verifier(fs) {
                    let merge_generation = info.generation;
                    let correction_op_id =
                        journal.record_correction_for_tx(idx, merge_generation, now_tick);
                    journal.mark_approval_consumed(approval_id);
                    journal.transactions[idx].phase = PromotionPhase::Committed {
                        correction_op_id,
                        merge_generation,
                    };
                    journal.transactions[idx].finalized_tick = Some(now_tick);
                    PromotionOutcome::Committed {
                        tx_id,
                        correction_op_id,
                        caused_by_op_id,
                        branch_id,
                        merge_generation,
                        revertible_paths,
                        non_revertible_effects,
                        replayed_idempotently: false,
                    }
                } else {
                    let reason = if expected_mismatches.is_empty() {
                        "post-commit invariant verification failed after restart; manual review required (no silent replay)".to_string()
                    } else {
                        "merged branch live outputs diverged from planned outputs after restart; manual review required".to_string()
                    };
                    journal.mark_approval_consumed(approval_id);
                    journal.transactions[idx].phase = PromotionPhase::UncertainRequiresReview {
                        reason: reason.clone(),
                        mismatched_paths: expected_mismatches.clone(),
                    };
                    journal.transactions[idx].finalized_tick = Some(now_tick);
                    PromotionOutcome::UncertainRequiresReview {
                        tx_id,
                        reason,
                        mismatched_paths: expected_mismatches,
                    }
                }
            }
            Some(_) | None if pre_commit_mismatches.is_empty() => {
                if branch_info.is_some() {
                    fs.branch_drop(branch_id)
                        .map_err(PromotionError::Filesystem)?;
                    dropped_orphan_branch = true;
                }
                let reason = "interrupted before RusticFS merge commit; live workspace intact at pre-commit state".to_string();
                journal.transactions[idx].phase = PromotionPhase::Aborted {
                    reason: reason.clone(),
                };
                journal.transactions[idx].finalized_tick = Some(now_tick);
                PromotionOutcome::Aborted { tx_id, reason }
            }
            _ => {
                let reason = "live tree matches neither pre-commit nor planned state after crash; manual review required (no silent replay)".to_string();
                journal.transactions[idx].phase = PromotionPhase::UncertainRequiresReview {
                    reason: reason.clone(),
                    mismatched_paths: expected_mismatches.clone(),
                };
                journal.transactions[idx].finalized_tick = Some(now_tick);
                PromotionOutcome::UncertainRequiresReview {
                    tx_id,
                    reason,
                    mismatched_paths: expected_mismatches,
                }
            }
        };

        resolved.push(ReconciledTxOutcome {
            tx_id,
            idempotency_key,
            branch_id,
            outcome,
            dropped_orphan_branch,
        });
    }

    let fsck_after = fs.fsck().map_err(PromotionError::Filesystem)?;
    Ok(ReconciliationReport {
        schema_version: PROMOTION_SCHEMA_VERSION.to_string(),
        fsck_before,
        fsck_after,
        resolved,
    })
}
