// SPDX-License-Identifier: Apache-2.0
//! Reconciliation between persisted `/var/agents/missions/*.meta` records and live RusticFS
//! branches on boot and after `snap rollback`.
//!
//! Safety invariants:
//! - On boot, every previously active (`Open` or `Submitted`) mission transitions to `Suspended`,
//!   and ephemeral grants NEVER revive across reboots.
//! - Mismatches (missing branches, state drift, scope drift, orphan branches) are explicitly
//!   surfaced in `ReconcileReport` and each record's `reconcile_status` / `reconcile_note`.
//! - Reconciliation NEVER auto-deletes records or branches and NEVER auto-merges branches.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_vfs::{BranchId, BranchInfo, BranchState};

use crate::mission::{MissionId, MissionRecord, MissionState, ReconcileStatus};

/// Event that initiated mission/branch reconciliation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReconcileTrigger {
    Boot,
    SnapRollback,
    Manual,
}

impl ReconcileTrigger {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Boot => "boot",
            Self::SnapRollback => "snap_rollback",
            Self::Manual => "manual",
        }
    }
}

/// Classification of a mismatch between a persisted mission record and live RusticFS state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MismatchKind {
    MissingBranch,
    StateDrift,
    ScopeMismatch,
    BranchReappeared,
}

impl MismatchKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingBranch => "missing_branch",
            Self::StateDrift => "state_drift",
            Self::ScopeMismatch => "scope_mismatch",
            Self::BranchReappeared => "branch_reappeared",
        }
    }
}

/// Explicit record-to-branch discrepancy surfaced to operators.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MissionMismatch {
    pub mission_id: MissionId,
    pub branch_id: BranchId,
    pub kind: MismatchKind,
    pub detail: String,
}

/// Live RusticFS branch that has no corresponding `/var/agents/missions/*.meta` record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrphanBranch {
    pub branch_id: BranchId,
    pub scope: String,
    pub state: BranchState,
    pub generation: u64,
    pub started_tick: u64,
}

/// Complete non-destructive summary emitted by [`reconcile_missions`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconcileReport {
    pub trigger: ReconcileTrigger,
    pub suspended_missions: Vec<MissionId>,
    pub dirty_missions: Vec<MissionId>,
    pub mismatches: Vec<MissionMismatch>,
    pub orphans: Vec<OrphanBranch>,
}

impl ReconcileReport {
    pub fn empty(trigger: ReconcileTrigger) -> Self {
        Self {
            trigger,
            suspended_missions: Vec::new(),
            dirty_missions: Vec::new(),
            mismatches: Vec::new(),
            orphans: Vec::new(),
        }
    }
}

const fn branch_state_str(state: BranchState) -> &'static str {
    match state {
        BranchState::Open => "open",
        BranchState::Sealed => "sealed",
        BranchState::Merged => "merged",
    }
}

/// Reconciles persisted mission `records` against `live_branches` without deleting or merging
/// anything. Returns a [`ReconcileReport`] including every mission ID whose metadata changed
/// (`dirty_missions`) so the caller can atomically persist updated `.meta` files.
pub fn reconcile_missions(
    records: &mut [MissionRecord],
    live_branches: &[BranchInfo],
    trigger: ReconcileTrigger,
    tick: u64,
) -> ReconcileReport {
    let mut report = ReconcileReport::empty(trigger);
    let mut by_branch: BTreeMap<BranchId, &BranchInfo> = BTreeMap::new();
    for info in live_branches {
        by_branch.insert(info.id, info);
    }
    let mut matched_branches: BTreeSet<BranchId> = BTreeSet::new();

    for rec in records.iter_mut() {
        let orig_state = rec.state.clone();
        let orig_status = rec.reconcile_status;
        let orig_note = rec.reconcile_note.clone();
        let mut boot_suspended = false;

        if trigger == ReconcileTrigger::Boot {
            // Grants never revive across reboots.
            rec.grant_ids.clear();
            rec.egress_applied = false;
            if rec.state.is_active() {
                rec.state = MissionState::Suspended;
                rec.updated_tick = tick;
                rec.reconcile_status = ReconcileStatus::BootSuspended;
                rec.reconcile_note = String::from("suspended on boot; prior grants not revived");
                report.suspended_missions.push(rec.id);
                boot_suspended = true;
            }
        }

        let live = by_branch.get(&rec.branch_id).copied();
        if live.is_some() {
            matched_branches.insert(rec.branch_id);
        }

        match (&rec.state, live) {
            (
                MissionState::Open
                | MissionState::Submitted { .. }
                | MissionState::Suspended
                | MissionState::Merged {
                    undo_available: true,
                },
                None,
            ) => {
                let detail = format!(
                    "branch {} missing from RusticFS (mission state={})",
                    rec.branch_id,
                    rec.state.as_str()
                );
                rec.reconcile_status = ReconcileStatus::MissingBranch;
                rec.reconcile_note = detail.clone();
                report.mismatches.push(MissionMismatch {
                    mission_id: rec.id,
                    branch_id: rec.branch_id,
                    kind: MismatchKind::MissingBranch,
                    detail,
                });
            }
            (state, Some(branch)) => {
                if branch.scope != rec.scope {
                    let detail =
                        format!("scope mismatch: meta={} branch={}", rec.scope, branch.scope);
                    rec.reconcile_status = ReconcileStatus::StateDrift;
                    rec.reconcile_note = detail.clone();
                    report.mismatches.push(MissionMismatch {
                        mission_id: rec.id,
                        branch_id: rec.branch_id,
                        kind: MismatchKind::ScopeMismatch,
                        detail,
                    });
                } else {
                    match state {
                        MissionState::Open => {
                            if branch.state != BranchState::Open {
                                let detail = format!(
                                    "state drift: mission=open branch={}",
                                    branch_state_str(branch.state)
                                );
                                rec.reconcile_status = ReconcileStatus::StateDrift;
                                rec.reconcile_note = detail.clone();
                                report.mismatches.push(MissionMismatch {
                                    mission_id: rec.id,
                                    branch_id: rec.branch_id,
                                    kind: MismatchKind::StateDrift,
                                    detail,
                                });
                            } else if rec.reconcile_status != ReconcileStatus::Ok {
                                rec.reconcile_status = ReconcileStatus::Ok;
                                rec.reconcile_note.clear();
                            }
                        }
                        MissionState::Submitted {
                            frozen_branch_generation,
                            ..
                        } => {
                            if branch.state != BranchState::Sealed
                                || branch.generation != *frozen_branch_generation
                            {
                                let detail = format!(
                                    "state drift: mission=submitted(gen={frozen_branch_generation}) branch={}(gen={})",
                                    branch_state_str(branch.state),
                                    branch.generation
                                );
                                rec.reconcile_status = ReconcileStatus::StateDrift;
                                rec.reconcile_note = detail.clone();
                                report.mismatches.push(MissionMismatch {
                                    mission_id: rec.id,
                                    branch_id: rec.branch_id,
                                    kind: MismatchKind::StateDrift,
                                    detail,
                                });
                            } else if rec.reconcile_status != ReconcileStatus::Ok {
                                rec.reconcile_status = ReconcileStatus::Ok;
                                rec.reconcile_note.clear();
                            }
                        }
                        MissionState::Suspended => {
                            if branch.state == BranchState::Merged {
                                let detail = String::from(
                                    "state drift: mission=suspended but branch=merged",
                                );
                                rec.reconcile_status = ReconcileStatus::StateDrift;
                                rec.reconcile_note = detail.clone();
                                report.mismatches.push(MissionMismatch {
                                    mission_id: rec.id,
                                    branch_id: rec.branch_id,
                                    kind: MismatchKind::StateDrift,
                                    detail,
                                });
                            } else if !boot_suspended
                                && matches!(
                                    rec.reconcile_status,
                                    ReconcileStatus::MissingBranch | ReconcileStatus::StateDrift
                                )
                            {
                                rec.reconcile_status = ReconcileStatus::Ok;
                                rec.reconcile_note.clear();
                            }
                        }
                        MissionState::Merged {
                            undo_available: true,
                        } => {
                            if branch.state != BranchState::Merged {
                                let detail = format!(
                                    "state drift: mission=merged branch={}",
                                    branch_state_str(branch.state)
                                );
                                rec.reconcile_status = ReconcileStatus::StateDrift;
                                rec.reconcile_note = detail.clone();
                                report.mismatches.push(MissionMismatch {
                                    mission_id: rec.id,
                                    branch_id: rec.branch_id,
                                    kind: MismatchKind::StateDrift,
                                    detail,
                                });
                            } else if rec.reconcile_status != ReconcileStatus::Ok {
                                rec.reconcile_status = ReconcileStatus::Ok;
                                rec.reconcile_note.clear();
                            }
                        }
                        MissionState::Undone
                        | MissionState::Discarded
                        | MissionState::Merged {
                            undo_available: false,
                        } => {
                            let detail = format!(
                                "branch {} still present in RusticFS ({}) for closed mission ({})",
                                rec.branch_id,
                                branch_state_str(branch.state),
                                state.as_str()
                            );
                            rec.reconcile_status = ReconcileStatus::StateDrift;
                            rec.reconcile_note = detail.clone();
                            report.mismatches.push(MissionMismatch {
                                mission_id: rec.id,
                                branch_id: rec.branch_id,
                                kind: MismatchKind::BranchReappeared,
                                detail,
                            });
                        }
                    }
                }
            }
            (
                MissionState::Undone
                | MissionState::Discarded
                | MissionState::Merged {
                    undo_available: false,
                },
                None,
            ) => {
                if rec.reconcile_status != ReconcileStatus::Ok {
                    rec.reconcile_status = ReconcileStatus::Ok;
                    rec.reconcile_note.clear();
                }
            }
        }

        if rec.state != orig_state
            || rec.reconcile_status != orig_status
            || rec.reconcile_note != orig_note
        {
            report.dirty_missions.push(rec.id);
        }
    }

    for branch in live_branches {
        if !matched_branches.contains(&branch.id) {
            report.orphans.push(OrphanBranch {
                branch_id: branch.id,
                scope: branch.scope.clone(),
                state: branch.state,
                generation: branch.generation,
                started_tick: branch.started_tick,
            });
        }
    }
    report.orphans.sort_by_key(|o| o.branch_id);
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mission::{MissionEgressPolicy, NewMissionParams, compute_review_digest};
    use alloc::vec;
    use rustic_rbus::{GrantId, SubjectId};

    fn mk_mission(id: MissionId, branch_id: BranchId) -> MissionRecord {
        MissionRecord::open(NewMissionParams {
            id,
            branch_id,
            name: format!("m-{id}"),
            scope: String::from("/work"),
            owner: SubjectId::new(1, 20 + id),
            session_id: None,
            created_tick: 10,
            expires_tick: None,
            max_steps: 16,
            egress_policy: MissionEgressPolicy::Deny,
            egress_applied: true,
            grant_ids: vec![GrantId(id)],
            comment: String::new(),
        })
        .unwrap()
    }

    fn mk_branch(id: BranchId, state: BranchState, generation: u64) -> BranchInfo {
        BranchInfo {
            id,
            state,
            scope: String::from("/work"),
            generation,
            started_tick: 10,
        }
    }

    #[test]
    fn boot_reconciliation_suspends_active_missions_drops_grants_and_keeps_orphans() {
        let mut open_m = mk_mission(1, 10);
        let mut submitted_m = mk_mission(2, 11);
        let digest = compute_review_digest(11, "/work", 5, &[]);
        submitted_m.submit(digest, 5, None, 15).unwrap();
        let mut merged_m = mk_mission(3, 12);
        merged_m.mark_merged(None, 20).unwrap();

        let mut records = vec![open_m.clone(), submitted_m, merged_m];
        let live = vec![
            mk_branch(10, BranchState::Open, 2),
            mk_branch(11, BranchState::Sealed, 5),
            mk_branch(12, BranchState::Merged, 8),
            mk_branch(99, BranchState::Open, 3), // orphan branch!
        ];

        let report = reconcile_missions(&mut records, &live, ReconcileTrigger::Boot, 100);
        assert_eq!(report.suspended_missions, vec![1, 2]);
        assert_eq!(report.dirty_missions, vec![1, 2]);
        assert!(report.mismatches.is_empty());
        assert_eq!(report.orphans.len(), 1);
        assert_eq!(report.orphans[0].branch_id, 99);

        // Active missions suspended, grants cleared, merged mission untouched.
        assert_eq!(records[0].state, MissionState::Suspended);
        assert_eq!(records[0].reconcile_status, ReconcileStatus::BootSuspended);
        assert!(records[0].grant_ids.is_empty());
        assert!(!records[0].egress_applied);

        assert_eq!(records[1].state, MissionState::Suspended);
        assert_eq!(records[1].reconcile_status, ReconcileStatus::BootSuspended);
        assert!(records[1].grant_ids.is_empty());

        assert_eq!(
            records[2].state,
            MissionState::Merged {
                undo_available: true
            }
        );
        // Ensure open_m fixture didn't get dropped or auto-merged.
        open_m.state = MissionState::Suspended;
        assert_eq!(records[0].branch_id, open_m.branch_id);
    }

    #[test]
    fn rollback_reconciliation_surfaces_missing_branches_state_drift_and_reappeared_branches() {
        // Scenario: snapshot rollback rewound disk so branch 20 vanished, branch 21 reverted
        // from Merged back to Open, and discarded mission 3's branch 22 reappeared.
        let m_missing = mk_mission(1, 20);
        let mut m_drift = mk_mission(2, 21);
        m_drift.mark_merged(None, 30).unwrap();
        let mut m_reappeared = mk_mission(3, 22);
        m_reappeared.discard(40).unwrap();

        let mut records = vec![m_missing, m_drift, m_reappeared];
        let live = vec![
            mk_branch(21, BranchState::Open, 4),
            mk_branch(22, BranchState::Open, 2),
        ];

        let report = reconcile_missions(&mut records, &live, ReconcileTrigger::SnapRollback, 200);
        assert!(report.suspended_missions.is_empty());
        assert_eq!(report.mismatches.len(), 3);
        assert_eq!(report.mismatches[0].kind, MismatchKind::MissingBranch);
        assert_eq!(report.mismatches[1].kind, MismatchKind::StateDrift);
        assert_eq!(report.mismatches[2].kind, MismatchKind::BranchReappeared);

        // No record deleted, no state auto-merged!
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].reconcile_status, ReconcileStatus::MissingBranch);
        assert_eq!(records[1].reconcile_status, ReconcileStatus::StateDrift);
        assert_eq!(records[2].reconcile_status, ReconcileStatus::StateDrift);
    }
}
