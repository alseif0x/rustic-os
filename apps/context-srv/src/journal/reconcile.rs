// SPDX-License-Identifier: Apache-2.0
//! Startup 2PC crash reconciliation and conservative causal-dependence analysis (`#353`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use rustic_agent::{
    CallerAuthView, contains_sensitive_marker, is_hard_excluded_path, path_within_scope,
    redact_intent_text,
};
use rustic_rbus::normalize_workspace_path;

use super::{
    CausalJournal, CausalRelation, CommitPhase, EffectClass, FsObjectSnapshot, FsStateOracle,
    JournalActionKind, JournalOperation, JournalQuery, MAX_JOURNAL_OPERATIONS,
    MissingObservationGap, ObjectRevRef, StartupReconcileReport, UninstrumentedWriteMarker,
};

impl CausalJournal {
    /// Reconciles interrupted 2PC boundaries and detects out-of-band uninstrumented writes
    /// against live filesystem state on startup/reboot.
    pub fn reconcile_on_startup<F: FsStateOracle>(
        &mut self,
        fs_oracle: &F,
        now_tick: u64,
    ) -> StartupReconcileReport {
        let mut report = StartupReconcileReport::default();
        let mut touched_paths: BTreeSet<(String, String)> = BTreeSet::new();

        let prepared_ids: Vec<u64> = self
            .operations
            .iter()
            .filter(|op| op.commit_phase == CommitPhase::Prepared)
            .map(|op| op.op_id)
            .collect();

        for op_id in prepared_ids {
            let Some(idx) = self.operations.iter().position(|o| o.op_id == op_id) else {
                continue;
            };
            let ws = self.operations[idx].workspace_id.clone();
            let path = self.operations[idx].path.clone();
            let obj_id = self.operations[idx].object_id.clone();
            let action_kind = self.operations[idx].action_kind;
            let preimage = self.operations[idx].preimage_revision.clone();
            let planned = self.operations[idx].planned_output_revision.clone();
            touched_paths.insert((ws.clone(), path.clone()));

            let live = fs_oracle.inspect(&ws, &path);

            let matches_preimage = match (&preimage, &live) {
                (None, None) => action_kind != JournalActionKind::Deletion,
                (Some(pre), Some(cur)) => snapshot_matches_rev(cur, pre),
                _ => false,
            };
            let matches_planned = match (&planned, &live) {
                (Some(plan), Some(cur)) => snapshot_matches_rev(cur, plan),
                (None, None) => action_kind == JournalActionKind::Deletion && preimage.is_some(),
                _ => false,
            };

            if matches_planned && !matches_preimage {
                let op = &mut self.operations[idx];
                op.commit_phase = CommitPhase::Committed;
                op.output_revision = planned;
                op.tick = op.tick.max(now_tick);
                report.finalized_committed_ops.push(op_id);
            } else if matches_preimage {
                let op = &mut self.operations[idx];
                op.commit_phase = CommitPhase::Aborted;
                op.output_revision = None;
                op.tick = op.tick.max(now_tick);
                report.aborted_ops.push(op_id);
            } else {
                let op = &mut self.operations[idx];
                op.commit_phase = CommitPhase::Uncertain;
                op.effect_class = EffectClass::Unknown;
                op.output_revision = None;
                op.tick = op.tick.max(now_tick);
                report.marked_uncertain_ops.push(op_id);

                if let Ok(gap_id) = self.push_gap(
                    ws.clone(),
                    path.clone(),
                    Some(obj_id.clone()),
                    Some(op_id),
                    String::from("crash_boundary_mismatch_between_journal_and_fs"),
                    now_tick,
                ) {
                    report.recorded_gap_ids.push(gap_id);
                }
                let observed_ref = live.map(|cur| ObjectRevRef {
                    object_id: cur.object_id,
                    path: path.clone(),
                    revision: cur.revision,
                    content_sha256: cur.content_sha256,
                });
                if let Ok(mid) = self.push_uninstrumented(
                    ws,
                    path,
                    Some(obj_id),
                    preimage,
                    observed_ref,
                    String::from("unexpected_fs_state_for_prepared_op"),
                    now_tick,
                ) {
                    report.recorded_uninstrumented_ids.push(mid);
                }
            }
        }

        let mut latest_committed: BTreeMap<(String, String), Option<ObjectRevRef>> =
            BTreeMap::new();
        for op in &self.operations {
            if op.commit_phase == CommitPhase::Committed {
                latest_committed.insert(
                    (op.workspace_id.clone(), op.path.clone()),
                    op.output_revision.clone(),
                );
            }
        }

        for ((ws, path), expected_rev) in latest_committed {
            if touched_paths.contains(&(ws.clone(), path.clone())) {
                continue;
            }
            let live = fs_oracle.inspect(&ws, &path);
            let matches_expected = match (&expected_rev, &live) {
                (None, None) => true,
                (Some(exp), Some(cur)) => snapshot_matches_rev(cur, exp),
                _ => false,
            };
            if matches_expected {
                continue;
            }
            let observed_ref = live.map(|cur| ObjectRevRef {
                object_id: cur.object_id,
                path: path.clone(),
                revision: cur.revision,
                content_sha256: cur.content_sha256,
            });
            let already_marked = self.uninstrumented_writes.iter().any(|m| {
                m.workspace_id == ws && m.path == path && m.observed_revision == observed_ref
            });
            if already_marked {
                continue;
            }
            let obj_hint = observed_ref
                .as_ref()
                .or(expected_rev.as_ref())
                .map(|r| r.object_id.clone());
            if let Ok(mid) = self.push_uninstrumented(
                ws.clone(),
                path.clone(),
                obj_hint.clone(),
                expected_rev,
                observed_ref,
                String::from("out_of_band_fs_drift_detected_on_startup"),
                now_tick,
            ) {
                report.recorded_uninstrumented_ids.push(mid);
            }
            if let Ok(gid) = self.push_gap(
                ws,
                path,
                obj_hint,
                None,
                String::from("unrecorded_fs_write_between_journal_commits"),
                now_tick,
            ) {
                report.recorded_gap_ids.push(gid);
            }
        }

        report
    }

    /// Evaluates conservative revision-bound causal dependence between `producer_op_id` and
    /// `consumer_op_id`, NEVER conflating chronological order or shared mission with causality,
    /// and NEVER classifying unrecorded gaps as independent.
    pub fn causal_dependence(&self, producer_op_id: u64, consumer_op_id: u64) -> CausalRelation {
        let Some(prod) = self.operations.iter().find(|o| o.op_id == producer_op_id) else {
            return CausalRelation::UnknownDueToGap {
                gap_ids: Vec::new(),
                uninstrumented_ids: Vec::new(),
            };
        };
        let Some(cons) = self.operations.iter().find(|o| o.op_id == consumer_op_id) else {
            return CausalRelation::UnknownDueToGap {
                gap_ids: Vec::new(),
                uninstrumented_ids: Vec::new(),
            };
        };

        let lo_tick = prod.tick.min(cons.tick);
        let overlapping_gaps: Vec<u64> = self
            .gaps
            .iter()
            .filter(|g| {
                g.workspace_id == prod.workspace_id
                    && (g.related_op_id == Some(prod.op_id)
                        || g.related_op_id == Some(cons.op_id)
                        || ((g.path == prod.path
                            || g.path == cons.path
                            || cons.input_revisions.iter().any(|r| r.path == g.path))
                            && g.tick >= lo_tick))
            })
            .map(|g| g.gap_id)
            .collect();
        let overlapping_uninst: Vec<u64> = self
            .uninstrumented_writes
            .iter()
            .filter(|m| {
                m.workspace_id == prod.workspace_id
                    && (m.path == prod.path
                        || m.path == cons.path
                        || cons.input_revisions.iter().any(|r| r.path == m.path))
                    && m.tick >= lo_tick
            })
            .map(|m| m.marker_id)
            .collect();

        if prod.commit_phase == CommitPhase::Uncertain
            || cons.commit_phase == CommitPhase::Uncertain
            || !overlapping_gaps.is_empty()
            || !overlapping_uninst.is_empty()
        {
            return CausalRelation::UnknownDueToGap {
                gap_ids: overlapping_gaps,
                uninstrumented_ids: overlapping_uninst,
            };
        }

        if prod.commit_phase == CommitPhase::Committed
            && cons.commit_phase == CommitPhase::Committed
            && let Some(ref prod_out) = prod.output_revision
            && cons.input_revisions.iter().any(|inp| inp == prod_out)
        {
            return CausalRelation::DataFlow {
                via: prod_out.clone(),
                attestation: cons.attestation,
            };
        }

        CausalRelation::ChronologicalOnly
    }

    /// Queries operations filtered strictly through `CallerAuthView` (zero `/vault`,
    /// secret-marker, revoked-scope, or cross-workspace leakage).
    pub fn query_operations(
        &self,
        query: &JournalQuery,
        caller: &CallerAuthView,
    ) -> Vec<JournalOperation> {
        let norm_prefix = query
            .path_prefix
            .as_deref()
            .and_then(|p| normalize_workspace_path(p).ok());
        let limit = query.limit.unwrap_or(MAX_JOURNAL_OPERATIONS);
        let mut out = Vec::new();

        for op in &self.operations {
            if out.len() >= limit {
                break;
            }
            if query
                .workspace_id
                .as_ref()
                .is_some_and(|ws| &op.workspace_id != ws)
                || query.commit_phase.is_some_and(|p| op.commit_phase != p)
                || query.intent_id.is_some_and(|id| op.intent_id != Some(id))
                || query.mission_id.is_some_and(|id| op.mission_id != Some(id))
                || norm_prefix
                    .as_ref()
                    .is_some_and(|pfx| !path_within_scope(&op.path, pfx))
            {
                continue;
            }
            if !caller_authorizes_path(caller, &op.workspace_id, &op.path, &self.revoked_scopes) {
                continue;
            }

            let mut visible = op.clone();
            visible.input_revisions.retain(|r| {
                caller_authorizes_path(caller, &op.workspace_id, &r.path, &self.revoked_scopes)
            });
            visible.old_path = visible.old_path.filter(|p| {
                caller_authorizes_path(caller, &op.workspace_id, p, &self.revoked_scopes)
            });
            visible.note = visible.note.as_deref().map(redact_journal_text);
            out.push(visible);
        }
        out
    }

    /// Queries [`MissingObservationGap`] records strictly visible under `CallerAuthView`.
    pub fn query_gaps(
        &self,
        workspace_id: Option<&str>,
        caller: &CallerAuthView,
    ) -> Vec<MissingObservationGap> {
        self.gaps
            .iter()
            .filter(|g| {
                workspace_id.is_none_or(|ws| ws == g.workspace_id)
                    && caller_authorizes_path(
                        caller,
                        &g.workspace_id,
                        &g.path,
                        &self.revoked_scopes,
                    )
            })
            .cloned()
            .collect()
    }

    /// Queries [`UninstrumentedWriteMarker`] records strictly visible under `CallerAuthView`.
    pub fn query_uninstrumented_writes(
        &self,
        workspace_id: Option<&str>,
        caller: &CallerAuthView,
    ) -> Vec<UninstrumentedWriteMarker> {
        self.uninstrumented_writes
            .iter()
            .filter(|m| {
                workspace_id.is_none_or(|ws| ws == m.workspace_id)
                    && caller_authorizes_path(
                        caller,
                        &m.workspace_id,
                        &m.path,
                        &self.revoked_scopes,
                    )
            })
            .cloned()
            .collect()
    }
}

fn caller_authorizes_path(
    caller: &CallerAuthView,
    workspace_id: &str,
    norm_path: &str,
    revoked_scopes: &BTreeSet<String>,
) -> bool {
    if caller.space_id != workspace_id || is_hard_excluded_path(norm_path).is_some() {
        return false;
    }
    if revoked_scopes
        .iter()
        .any(|rev| path_within_scope(norm_path, rev))
    {
        return false;
    }
    if caller.is_admin && caller.authorized_scopes.is_empty() {
        return true;
    }
    caller.authorized_scopes.iter().any(|raw| {
        normalize_workspace_path(raw)
            .ok()
            .is_some_and(|scope| scope != "/" && path_within_scope(norm_path, &scope))
    })
}

fn redact_journal_text(input: &str) -> String {
    let base = redact_intent_text(input);
    if contains_sensitive_marker(&base, &[]) {
        String::from("[REDACTED]")
    } else {
        base
    }
}

fn snapshot_matches_rev(cur: &FsObjectSnapshot, rev: &ObjectRevRef) -> bool {
    cur.object_id == rev.object_id
        && cur.revision == rev.revision
        && cur.content_sha256 == rev.content_sha256
}
