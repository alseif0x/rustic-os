// SPDX-License-Identifier: Apache-2.0
//! Conservative per-operation classification rules for [`super::ImpactGraph`].

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_agent::{CallerAuthView, path_within_scope};

use super::graph::ImpactGraph;
use super::{
    DependencyAxis, DiagnosticKind, ImpactClass, ObjectRevKey, OperationRecord, PinAvailability,
    PinnedObjectState, PlanDiagnostic, PlanEntry, RecoveryClass, RestoreTarget,
    caller_authorizes_path,
};

impl ImpactGraph {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn classify_authorized_op(
        &self,
        op: &OperationRecord,
        is_target: bool,
        is_reachable: bool,
        is_missing_read_ambiguous: bool,
        is_tainted_by_restricted: bool,
        cyclic_nodes: &BTreeSet<String>,
        conflict_ops: &BTreeMap<String, (DiagnosticKind, String)>,
        reach_reasons: &BTreeMap<String, Vec<(DependencyAxis, String)>>,
        target_set: &BTreeSet<String>,
        norm_scope: &str,
        diagnostics: &mut Vec<PlanDiagnostic>,
        pinned_base_revisions: &mut BTreeMap<String, PinnedObjectState>,
    ) -> PlanEntry {
        let affected_paths = collect_op_paths(op);

        // Non-affected, non-ambiguous operations are preserved cleanly.
        if !is_target && !is_reachable && !is_missing_read_ambiguous {
            let shared_mission = op.mission_id.as_ref().is_some_and(|m| {
                target_set.iter().any(|tid| {
                    self.ops_by_id.get(tid).and_then(|t| t.mission_id.as_ref()) == Some(m)
                })
            });
            let reason = if shared_mission {
                "Preserved: shares mission parentage with target but has zero causal data-flow, control, or tool-version dependency.".into()
            } else {
                "Preserved: independent operation with zero causal dependency on excluded operations.".into()
            };
            return PlanEntry {
                op_id: op.op_id.clone(),
                seq: op.seq,
                classification: ImpactClass::Preserve,
                recovery_class: op.recovery_class,
                adapter_id: op.adapter_id.clone(),
                adapter_version: op.adapter_version.clone(),
                affected_paths,
                restore_targets: Vec::new(),
                recompute_inputs: Vec::new(),
                recompute_outputs: Vec::new(),
                external_destination: op.external_destination.clone(),
                reason,
                evidence_ref: op.evidence_ref.clone(),
                opaque_restricted: false,
            };
        }

        // Pin all authorized input & output revisions of affected operations for drift checks.
        for r in op.inputs.iter().chain(op.outputs.iter()) {
            pinned_base_revisions
                .entry(r.path.clone())
                .or_insert_with(|| PinnedObjectState {
                    path: r.path.clone(),
                    object_id: r.key.object_id,
                    revision: r.key.revision,
                    digest: r.digest,
                });
        }
        for out in &op.outputs {
            pinned_base_revisions.insert(
                out.path.clone(),
                PinnedObjectState {
                    path: out.path.clone(),
                    object_id: out.key.object_id,
                    revision: out.key.revision,
                    digest: out.digest,
                },
            );
        }

        // Check scope containment for affected operations.
        if let Some(outside) = affected_paths
            .iter()
            .find(|p| !path_within_scope(p, norm_scope))
            .cloned()
        {
            diagnostics.push(PlanDiagnostic {
                kind: DiagnosticKind::OutsideTraversalScope,
                op_id: op.op_id.clone(),
                detail: format!(
                    "Operation {} touches {} outside traversal scope {}.",
                    op.op_id, outside, norm_scope
                ),
                opaque_restricted: false,
            });
            return make_entry(
                op,
                ImpactClass::Blocked,
                affected_paths,
                format!("Blocked: touches {outside} outside traversal scope {norm_scope}."),
            );
        }

        // Check restricted transitive dependency tainting (non-leaking).
        if is_tainted_by_restricted {
            diagnostics.push(PlanDiagnostic {
                kind: DiagnosticKind::RestrictedDependency,
                op_id: op.op_id.clone(),
                detail: "Operation depends on or conflicts with a restricted boundary; details omitted and automatic promotion refused.".into(),
                opaque_restricted: true,
            });
            return make_entry(
                op,
                ImpactClass::Blocked,
                affected_paths,
                "Blocked: causal chain traverses a restricted boundary; automatic promotion refused."
                    .into(),
            );
        }

        // Check cycle involvement.
        if cyclic_nodes.contains(&op.op_id) {
            return make_entry(
                op,
                ImpactClass::Blocked,
                affected_paths,
                "Blocked: participates in a causal dependency cycle; manual resolution required."
                    .into(),
            );
        }

        // Check uninstrumented out-of-band modifications on any touched path.
        if let Some((path, why)) = affected_paths.iter().find_map(|p| {
            self.uninstrumented_paths
                .get(p)
                .map(|w| (p.clone(), w.clone()))
        }) {
            diagnostics.push(PlanDiagnostic {
                kind: DiagnosticKind::UninstrumentedWrite,
                op_id: op.op_id.clone(),
                detail: format!("Uninstrumented modification on {path}: {why}"),
                opaque_restricted: false,
            });
            return make_entry(
                op,
                ImpactClass::Review,
                affected_paths,
                format!("Review: uninstrumented modification detected on {path} ({why})."),
            );
        }

        // Check missing read edges.
        if op.missing_read_edges || op.inputs.iter().any(|i| !i.read_edge_complete) {
            diagnostics.push(PlanDiagnostic {
                kind: DiagnosticKind::MissingReadEdge,
                op_id: op.op_id.clone(),
                detail: format!(
                    "Operation {} has incomplete read-edge instrumentation; independence cannot be proven.",
                    op.op_id
                ),
                opaque_restricted: false,
            });
            return make_entry(
                op,
                ImpactClass::Review,
                affected_paths,
                "Review: missing read-edge instrumentation prevents proving independence or safe replay.".into(),
            );
        }

        // Check conflicts (later overwrite, rename conflict, multiple producers).
        if let Some((kind, detail)) = conflict_ops.get(&op.op_id) {
            diagnostics.push(PlanDiagnostic {
                kind: *kind,
                op_id: op.op_id.clone(),
                detail: detail.clone(),
                opaque_restricted: false,
            });
            return make_entry(
                op,
                ImpactClass::ResolveConflict,
                affected_paths,
                format!("ResolveConflict: {detail}"),
            );
        }

        // Check multiple producers on any input revision consumed by this op.
        for inp in &op.inputs {
            if let Some(prods) = self.producers_by_obj_rev.get(&inp.key)
                && prods.len() > 1
            {
                let detail = format!(
                    "Input {} (object {} rev {}) has {} conflicting producers.",
                    inp.path,
                    inp.key.object_id,
                    inp.key.revision,
                    prods.len()
                );
                diagnostics.push(PlanDiagnostic {
                    kind: DiagnosticKind::MultipleProducers,
                    op_id: op.op_id.clone(),
                    detail: detail.clone(),
                    opaque_restricted: false,
                });
                return make_entry(
                    op,
                    ImpactClass::ResolveConflict,
                    affected_paths,
                    format!("ResolveConflict: {detail}"),
                );
            }
        }

        // Check irreversible external effects.
        if op.recovery_class == RecoveryClass::Irreversible {
            let dest = op
                .external_destination
                .as_deref()
                .unwrap_or("external_boundary");
            let detail = format!(
                "Irreversible effect ({dest}) cannot be rolled back or auto-replayed; propose a separate human-reviewed compensating action."
            );
            diagnostics.push(PlanDiagnostic {
                kind: DiagnosticKind::IrreversibleExternalEffect,
                op_id: op.op_id.clone(),
                detail: detail.clone(),
                opaque_restricted: false,
            });
            return make_entry(op, ImpactClass::Blocked, affected_paths, detail);
        }

        // Check Unknown or HumanReview recovery class (fail-closed default).
        if matches!(
            op.recovery_class,
            RecoveryClass::Unknown | RecoveryClass::HumanReview
        ) {
            let detail = format!(
                "Operation {} carries recovery class '{}'; refusing automatic reconstruction.",
                op.op_id,
                op.recovery_class.as_str()
            );
            diagnostics.push(PlanDiagnostic {
                kind: DiagnosticKind::UnknownRecoveryClass,
                op_id: op.op_id.clone(),
                detail: detail.clone(),
                opaque_restricted: false,
            });
            return make_entry(op, ImpactClass::Review, affected_paths, detail);
        }

        // Check target operation removal eligibility.
        if is_target {
            let mut restore_targets = Vec::new();
            for out in &op.outputs {
                if let Some(before) = out.before_rev {
                    let avail = self.effective_availability(before, PinAvailability::Available);
                    if !avail.is_available() {
                        let detail = format!(
                            "Required preimage for {} (object {} rev {}) is {}.",
                            out.path,
                            before.object_id,
                            before.revision,
                            avail.as_str()
                        );
                        diagnostics.push(PlanDiagnostic {
                            kind: DiagnosticKind::ExpiredOrDeletedRevision,
                            op_id: op.op_id.clone(),
                            detail: detail.clone(),
                            opaque_restricted: false,
                        });
                        return make_entry(
                            op,
                            ImpactClass::Blocked,
                            affected_paths,
                            format!("Blocked: {detail}"),
                        );
                    }
                }
                restore_targets.push(RestoreTarget {
                    path: out.path.clone(),
                    object_id: out.key.object_id,
                    removed_revision: out.key.revision,
                    preimage_key: out.before_rev,
                    preimage_digest: out.before_digest,
                });
            }
            return PlanEntry {
                op_id: op.op_id.clone(),
                seq: op.seq,
                classification: ImpactClass::Remove,
                recovery_class: op.recovery_class,
                adapter_id: op.adapter_id.clone(),
                adapter_version: op.adapter_version.clone(),
                affected_paths,
                restore_targets,
                recompute_inputs: Vec::new(),
                recompute_outputs: Vec::new(),
                external_destination: op.external_destination.clone(),
                reason: format!(
                    "Remove target operation via {}: restore pinned preimage without touching independent sibling operations.",
                    op.recovery_class.as_str()
                ),
                evidence_ref: op.evidence_ref.clone(),
                opaque_restricted: false,
            };
        }

        // Downstream causally affected operation: verify all required inputs are retained.
        for inp in &op.inputs {
            let avail = self.effective_availability(inp.key, inp.pin_state);
            if !avail.is_available() {
                let detail = format!(
                    "Required input revision {} (object {} rev {}) is {}.",
                    inp.path,
                    inp.key.object_id,
                    inp.key.revision,
                    avail.as_str()
                );
                diagnostics.push(PlanDiagnostic {
                    kind: DiagnosticKind::ExpiredOrDeletedRevision,
                    op_id: op.op_id.clone(),
                    detail: detail.clone(),
                    opaque_restricted: false,
                });
                return make_entry(
                    op,
                    ImpactClass::Blocked,
                    affected_paths,
                    format!("Blocked: {detail}"),
                );
            }
        }

        // Downstream recompute requires DeterministicReplay + declared adapter ID & version.
        if op.recovery_class == RecoveryClass::DeterministicReplay
            && op.adapter_id.is_some()
            && op.adapter_version.is_some()
        {
            let cause = reach_reasons
                .get(&op.op_id)
                .and_then(|v| v.first())
                .map(|(axis, msg)| format!("[{}] {}", axis.as_str(), msg))
                .unwrap_or_else(|| "Causal downstream dependency".into());
            let recompute_inputs = op
                .inputs
                .iter()
                .map(|i| PinnedObjectState {
                    path: i.path.clone(),
                    object_id: i.key.object_id,
                    revision: i.key.revision,
                    digest: i.digest,
                })
                .collect();
            let recompute_outputs = op.outputs.iter().map(|o| o.path.clone()).collect();
            return PlanEntry {
                op_id: op.op_id.clone(),
                seq: op.seq,
                classification: ImpactClass::Recompute,
                recovery_class: op.recovery_class,
                adapter_id: op.adapter_id.clone(),
                adapter_version: op.adapter_version.clone(),
                affected_paths,
                restore_targets: Vec::new(),
                recompute_inputs,
                recompute_outputs,
                external_destination: None,
                reason: format!(
                    "Recompute via allowlisted adapter {}@{}: {}",
                    op.adapter_id.as_deref().unwrap_or(""),
                    op.adapter_version.as_deref().unwrap_or(""),
                    cause
                ),
                evidence_ref: op.evidence_ref.clone(),
                opaque_restricted: false,
            };
        }

        let detail = format!(
            "Downstream affected operation {} lacks a deterministic replay adapter; escalating to human review.",
            op.op_id
        );
        diagnostics.push(PlanDiagnostic {
            kind: DiagnosticKind::MissingDeterministicAdapter,
            op_id: op.op_id.clone(),
            detail: detail.clone(),
            opaque_restricted: false,
        });
        make_entry(op, ImpactClass::Review, affected_paths, detail)
    }

    pub(super) fn effective_availability(
        &self,
        key: ObjectRevKey,
        record_state: PinAvailability,
    ) -> PinAvailability {
        match (record_state, self.revision_retention.get(&key).copied()) {
            (PinAvailability::Deleted, _) | (_, Some(PinAvailability::Deleted)) => {
                PinAvailability::Deleted
            }
            (PinAvailability::Expired, _) | (_, Some(PinAvailability::Expired)) => {
                PinAvailability::Expired
            }
            _ => PinAvailability::Available,
        }
    }

    pub(super) fn caller_authorizes_op(
        &self,
        caller: &CallerAuthView,
        op: &OperationRecord,
    ) -> bool {
        if caller.space_id != self.space_id {
            return false;
        }
        let paths = collect_op_paths(op);
        if paths.is_empty() {
            return true;
        }
        paths
            .iter()
            .all(|p| caller_authorizes_path(caller, &self.space_id, p, &self.revoked_scopes))
    }
}

fn collect_op_paths(op: &OperationRecord) -> Vec<String> {
    let mut set = BTreeSet::new();
    for i in &op.inputs {
        set.insert(i.path.clone());
    }
    for o in &op.outputs {
        set.insert(o.path.clone());
        if let Some(prev) = &o.renamed_from {
            set.insert(prev.clone());
        }
    }
    set.into_iter().collect()
}

fn make_entry(
    op: &OperationRecord,
    classification: ImpactClass,
    affected_paths: Vec<String>,
    reason: String,
) -> PlanEntry {
    PlanEntry {
        op_id: op.op_id.clone(),
        seq: op.seq,
        classification,
        recovery_class: op.recovery_class,
        adapter_id: op.adapter_id.clone(),
        adapter_version: op.adapter_version.clone(),
        affected_paths,
        restore_targets: Vec::new(),
        recompute_inputs: Vec::new(),
        recompute_outputs: Vec::new(),
        external_destination: op.external_destination.clone(),
        reason,
        evidence_ref: op.evidence_ref.clone(),
        opaque_restricted: false,
    }
}
