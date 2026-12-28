// SPDX-License-Identifier: Apache-2.0
//! Revision-indexed [`ImpactGraph`] storage, bounded causal traversal, and cycle detection.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use rustic_agent::{CallerAuthView, is_coarse_tier_token, is_hard_excluded_path};
use rustic_rbus::normalize_workspace_path;

use super::report::compute_plan_digest;
use super::{
    DependencyAxis, DiagnosticKind, ImpactClass, ImpactError, ObjectRevKey, OperationRecord,
    PinAvailability, PinnedObjectState, PlanDiagnostic, PlanEntry, RECOVERY_PLAN_SCHEMA_VERSION,
    RecoveryClass, RecoveryPlan, TraversalLimits, TraversalStats, caller_authorizes_path,
};

/// Revision-indexed conservative causal provenance graph (`#354`).
#[derive(Clone, Debug)]
pub struct ImpactGraph {
    pub(super) space_id: String,
    pub(super) ops_by_id: BTreeMap<String, OperationRecord>,
    pub(super) ops_in_order: Vec<String>,
    pub(super) producers_by_obj_rev: BTreeMap<ObjectRevKey, Vec<String>>,
    pub(super) consumers_by_obj_rev: BTreeMap<ObjectRevKey, Vec<String>>,
    pub(super) writers_by_object_id: BTreeMap<u64, Vec<(u64, String)>>,
    pub(super) writers_by_path: BTreeMap<String, Vec<(u64, String)>>,
    pub(super) control_consumers: BTreeMap<String, Vec<(String, String)>>,
    pub(super) tool_env_consumers: BTreeMap<String, Vec<String>>,
    pub(super) ops_with_missing_read_edges: Vec<String>,
    pub(super) revoked_scopes: BTreeSet<String>,
    pub(super) revision_retention: BTreeMap<ObjectRevKey, PinAvailability>,
    pub(super) uninstrumented_paths: BTreeMap<String, String>,
}

impl ImpactGraph {
    /// Creates an empty [`ImpactGraph`] scoped to `space_id`.
    pub fn new(space_id: impl Into<String>) -> Result<Self, ImpactError> {
        let space_id = space_id.into();
        if space_id.is_empty() || space_id.len() > 64 || is_coarse_tier_token(&space_id) {
            return Err(ImpactError::InvalidSpaceId);
        }
        Ok(Self {
            space_id,
            ops_by_id: BTreeMap::new(),
            ops_in_order: Vec::new(),
            producers_by_obj_rev: BTreeMap::new(),
            consumers_by_obj_rev: BTreeMap::new(),
            writers_by_object_id: BTreeMap::new(),
            writers_by_path: BTreeMap::new(),
            control_consumers: BTreeMap::new(),
            tool_env_consumers: BTreeMap::new(),
            ops_with_missing_read_edges: Vec::new(),
            revoked_scopes: BTreeSet::new(),
            revision_retention: BTreeMap::new(),
            uninstrumented_paths: BTreeMap::new(),
        })
    }

    pub fn space_id(&self) -> &str {
        &self.space_id
    }

    pub fn operation_count(&self) -> usize {
        self.ops_by_id.len()
    }

    pub fn operation(&self, op_id: &str) -> Option<&OperationRecord> {
        self.ops_by_id.get(op_id)
    }

    /// Marks `scope` revoked for subsequent authorization checks.
    pub fn revoke_scope(&mut self, scope: &str) -> Result<(), ImpactError> {
        let norm = normalize_workspace_path(scope).map_err(|_| ImpactError::InvalidScope)?;
        self.revoked_scopes.insert(norm);
        Ok(())
    }

    /// Overrides the retention availability (e.g. `Expired` or `Deleted`) of a revision.
    pub fn set_revision_availability(&mut self, key: ObjectRevKey, state: PinAvailability) {
        self.revision_retention.insert(key, state);
    }

    /// Marks `path` as having an out-of-band uninstrumented modification.
    pub fn mark_uninstrumented_write(
        &mut self,
        path: &str,
        reason: impl Into<String>,
    ) -> Result<(), ImpactError> {
        let norm = normalize_workspace_path(path).map_err(|_| ImpactError::InvalidScope)?;
        self.uninstrumented_paths.insert(norm, reason.into());
        Ok(())
    }

    /// Adds a committed [`OperationRecord`] and indexes all causal lookup tables.
    pub fn add_operation(&mut self, mut op: OperationRecord) -> Result<(), ImpactError> {
        if op.op_id.is_empty() || op.op_id.len() > 128 {
            return Err(ImpactError::InvalidOpId);
        }
        if op.space_id != self.space_id {
            return Err(ImpactError::InvalidSpaceId);
        }
        if is_coarse_tier_token(&op.action_kind) || is_coarse_tier_token(&op.actor) {
            return Err(ImpactError::CoarseTierForbidden);
        }
        if self.ops_by_id.contains_key(&op.op_id) {
            return Err(ImpactError::DuplicateOpId);
        }

        for input in &mut op.inputs {
            input.path =
                normalize_workspace_path(&input.path).map_err(|_| ImpactError::InvalidScope)?;
        }
        for output in &mut op.outputs {
            output.path =
                normalize_workspace_path(&output.path).map_err(|_| ImpactError::InvalidScope)?;
            if let Some(prev) = &output.renamed_from {
                output.renamed_from =
                    Some(normalize_workspace_path(prev).map_err(|_| ImpactError::InvalidScope)?);
            }
        }

        let op_id = op.op_id.clone();
        let seq = op.seq;
        let has_missing_read =
            op.missing_read_edges || op.inputs.iter().any(|i| !i.read_edge_complete);

        for input in &op.inputs {
            self.consumers_by_obj_rev
                .entry(input.key)
                .or_default()
                .push(op_id.clone());
            self.revision_retention
                .entry(input.key)
                .or_insert(input.pin_state);
        }

        for output in &op.outputs {
            self.producers_by_obj_rev
                .entry(output.key)
                .or_default()
                .push(op_id.clone());
            self.writers_by_object_id
                .entry(output.key.object_id)
                .or_default()
                .push((seq, op_id.clone()));
            self.writers_by_path
                .entry(output.path.clone())
                .or_default()
                .push((seq, op_id.clone()));
            if let Some(prev) = &output.renamed_from {
                self.writers_by_path
                    .entry(prev.clone())
                    .or_default()
                    .push((seq, op_id.clone()));
            }
            self.revision_retention
                .entry(output.key)
                .or_insert(output.pin_state);
            if let Some(before) = output.before_rev {
                self.revision_retention
                    .entry(before)
                    .or_insert(PinAvailability::Available);
            }
        }

        for ctrl in &op.control_deps {
            self.control_consumers
                .entry(ctrl.upstream_op_id.clone())
                .or_default()
                .push((op_id.clone(), ctrl.reason.clone()));
        }

        for tool_ver in &op.consumed_tool_envs {
            self.tool_env_consumers
                .entry(tool_ver.clone())
                .or_default()
                .push(op_id.clone());
        }

        if has_missing_read {
            self.ops_with_missing_read_edges.push(op_id.clone());
        }

        self.ops_in_order.push(op_id.clone());
        self.ops_by_id.insert(op_id, op);
        Ok(())
    }

    /// Computes a bounded, conservative [`RecoveryPlan`] for removing `target_op_ids`.
    pub fn plan_recovery(
        &self,
        plan_id: u64,
        target_op_ids: &[&str],
        caller: &CallerAuthView,
        limits: &TraversalLimits,
    ) -> Result<RecoveryPlan, ImpactError> {
        if caller.space_id != self.space_id {
            return Err(ImpactError::CallerSpaceMismatch);
        }
        if limits.max_nodes == 0 || limits.max_steps == 0 {
            return Err(ImpactError::ZeroTraversalBudget);
        }
        let norm_scope =
            normalize_workspace_path(&limits.scope).map_err(|_| ImpactError::InvalidScope)?;
        if norm_scope == "/" || is_hard_excluded_path(&norm_scope).is_some() {
            return Err(ImpactError::InvalidScope);
        }
        if target_op_ids.is_empty() {
            return Err(ImpactError::InvalidTarget);
        }

        let mut target_set = BTreeSet::new();
        let mut min_target_seq = u64::MAX;
        for &tid in target_op_ids {
            let op = self
                .ops_by_id
                .get(tid)
                .ok_or(ImpactError::TargetOperationNotFound)?;
            min_target_seq = min_target_seq.min(op.seq);
            target_set.insert(op.op_id.clone());
        }

        // Phase 1: Bounded causal traversal starting strictly from `target_set`.
        let mut queue: VecDeque<(String, usize)> = VecDeque::new();
        let mut visited: BTreeSet<String> = BTreeSet::new();
        let mut directed_edges: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut conflict_ops: BTreeMap<String, (DiagnosticKind, String)> = BTreeMap::new();
        let mut reach_reasons: BTreeMap<String, Vec<(DependencyAxis, String)>> = BTreeMap::new();
        let mut tainted_by_restricted: BTreeSet<String> = BTreeSet::new();
        let mut diagnostics: Vec<PlanDiagnostic> = Vec::new();
        let mut steps_taken: usize = 0;
        let mut max_depth_reached: usize = 0;
        let mut truncated = false;

        for tid in &target_set {
            if visited.len() >= limits.max_nodes || steps_taken >= limits.max_steps {
                truncated = true;
                break;
            }
            visited.insert(tid.clone());
            queue.push_back((tid.clone(), 0));
            steps_taken += 1;
        }

        while let Some((cur_id, depth)) = queue.pop_front() {
            max_depth_reached = max_depth_reached.max(depth);
            let Some(cur_op) = self.ops_by_id.get(&cur_id) else {
                continue;
            };
            let cur_restricted = !self.caller_authorizes_op(caller, cur_op)
                || tainted_by_restricted.contains(&cur_id);

            let discovered = self.discover_neighbors(
                &cur_id,
                cur_op,
                cur_restricted,
                caller,
                &target_set,
                &mut conflict_ops,
                &mut tainted_by_restricted,
            );

            for (next_id, axis, reason, conflict_kind, edge_restricted) in discovered {
                if steps_taken >= limits.max_steps {
                    truncated = true;
                    break;
                }
                steps_taken += 1;

                directed_edges
                    .entry(cur_id.clone())
                    .or_default()
                    .push(next_id.clone());
                reach_reasons
                    .entry(next_id.clone())
                    .or_default()
                    .push((axis, reason.clone()));
                if edge_restricted {
                    tainted_by_restricted.insert(next_id.clone());
                } else if let Some(ck) = conflict_kind {
                    conflict_ops.entry(next_id.clone()).or_insert((ck, reason));
                }

                if !visited.contains(&next_id) {
                    if depth + 1 > limits.max_depth || visited.len() >= limits.max_nodes {
                        truncated = true;
                        continue;
                    }
                    visited.insert(next_id.clone());
                    queue.push_back((next_id, depth + 1));
                }
            }
            if truncated {
                break;
            }
        }

        // Phase 2: Detect cycles over visited causal subgraph (distinguishing DAG diamonds).
        let cyclic_nodes = detect_cycles_in_subgraph(&visited, &directed_edges);
        for cid in &cyclic_nodes {
            let restricted = self
                .ops_by_id
                .get(cid)
                .is_none_or(|op| !self.caller_authorizes_op(caller, op));
            diagnostics.push(PlanDiagnostic {
                kind: DiagnosticKind::CycleDetected,
                op_id: if restricted {
                    "restricted_cycle_node".into()
                } else {
                    cid.clone()
                },
                detail: if restricted {
                    "Causal cycle detected across a restricted boundary; automatic promotion refused."
                        .into()
                } else {
                    format!(
                        "Causal dependency cycle detected involving {cid}; automatic promotion refused."
                    )
                },
                opaque_restricted: restricted,
            });
        }

        // Phase 3: Check pre-indexed missing-read-edge ops occurring after `min_target_seq`.
        let mut ambiguous_missing_read_ops: BTreeSet<String> = BTreeSet::new();
        for mid in &self.ops_with_missing_read_edges {
            if let Some(op) = self.ops_by_id.get(mid)
                && (op.seq > min_target_seq || visited.contains(mid))
            {
                ambiguous_missing_read_ops.insert(mid.clone());
            }
        }

        // Phase 4: Build conservative classified PlanEntry list with strict non-leaking privacy.
        let mut entries: Vec<PlanEntry> = Vec::new();
        let mut pinned_base_revisions: BTreeMap<String, PinnedObjectState> = BTreeMap::new();
        let mut has_restricted_dependency = false;
        let mut restricted_counter: usize = 0;

        for op_id in &self.ops_in_order {
            let Some(op) = self.ops_by_id.get(op_id) else {
                continue;
            };
            let is_target = target_set.contains(op_id);
            let is_reachable = visited.contains(op_id);
            let is_missing_read_ambiguous = ambiguous_missing_read_ops.contains(op_id);
            let is_authorized = self.caller_authorizes_op(caller, op);

            if !is_authorized {
                if is_target || is_reachable || is_missing_read_ambiguous {
                    restricted_counter += 1;
                    has_restricted_dependency = true;
                    let opaque_id = format!("restricted_dep_{restricted_counter}");
                    entries.push(PlanEntry {
                        op_id: opaque_id.clone(),
                        seq: 0,
                        classification: ImpactClass::Blocked,
                        recovery_class: RecoveryClass::Unknown,
                        adapter_id: None,
                        adapter_version: None,
                        affected_paths: Vec::new(),
                        restore_targets: Vec::new(),
                        recompute_inputs: Vec::new(),
                        recompute_outputs: Vec::new(),
                        external_destination: None,
                        reason: "Blocked: causal dependency crosses an unauthorized or restricted boundary; details omitted and automatic promotion refused.".into(),
                        evidence_ref: "restricted:opaque_boundary".into(),
                        opaque_restricted: true,
                    });
                    diagnostics.push(PlanDiagnostic {
                        kind: DiagnosticKind::RestrictedDependency,
                        op_id: opaque_id,
                        detail: "Unauthorized or restricted dependency blocked without disclosing restricted metadata.".into(),
                        opaque_restricted: true,
                    });
                }
                continue;
            }

            let entry = self.classify_authorized_op(
                op,
                is_target,
                is_reachable,
                is_missing_read_ambiguous,
                tainted_by_restricted.contains(op_id),
                &cyclic_nodes,
                &conflict_ops,
                &reach_reasons,
                &target_set,
                &norm_scope,
                &mut diagnostics,
                &mut pinned_base_revisions,
            );
            entries.push(entry);
        }

        if truncated {
            diagnostics.push(PlanDiagnostic {
                kind: DiagnosticKind::TraversalLimitExceeded,
                op_id: "traversal_limit".into(),
                detail: format!(
                    "Traversal hit configured limits (max_nodes={}, max_depth={}, max_steps={}); plan is incomplete and cannot auto-promote.",
                    limits.max_nodes, limits.max_depth, limits.max_steps
                ),
                opaque_restricted: false,
            });
            entries.push(PlanEntry {
                op_id: "traversal_limit_exceeded".into(),
                seq: u64::MAX,
                classification: ImpactClass::Blocked,
                recovery_class: RecoveryClass::Unknown,
                adapter_id: None,
                adapter_version: None,
                affected_paths: Vec::new(),
                restore_targets: Vec::new(),
                recompute_inputs: Vec::new(),
                recompute_outputs: Vec::new(),
                external_destination: None,
                reason: "Blocked: impact graph traversal exceeded configured bounds; automatic promotion refused.".into(),
                evidence_ref: "planner:traversal_limit".into(),
                opaque_restricted: false,
            });
        }

        let complete = !truncated;
        let has_blocking_entry = entries
            .iter()
            .any(|e| e.classification.blocks_auto_promotion());
        let auto_promotable =
            complete && !has_blocking_entry && !has_restricted_dependency && diagnostics.is_empty();

        let target_ops: Vec<String> = target_op_ids
            .iter()
            .filter_map(|&tid| {
                let op = self.ops_by_id.get(tid)?;
                if self.caller_authorizes_op(caller, op) {
                    Some(op.op_id.clone())
                } else {
                    Some("restricted_target".into())
                }
            })
            .collect();

        let stats = TraversalStats {
            visited_nodes: visited.len(),
            max_depth_reached,
            steps_taken,
            total_graph_ops: self.ops_by_id.len(),
        };

        let mut plan = RecoveryPlan {
            schema_version: RECOVERY_PLAN_SCHEMA_VERSION.to_string(),
            plan_id,
            space_id: self.space_id.clone(),
            scope: norm_scope,
            target_ops,
            entries,
            diagnostics,
            pinned_base_revisions,
            stats,
            complete,
            truncated,
            has_restricted_dependency,
            auto_promotable,
            plan_digest: [0u8; 32],
        };
        plan.plan_digest = compute_plan_digest(&plan);
        Ok(plan)
    }

    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn discover_neighbors(
        &self,
        cur_id: &str,
        cur_op: &OperationRecord,
        cur_restricted: bool,
        caller: &CallerAuthView,
        target_set: &BTreeSet<String>,
        conflict_ops: &mut BTreeMap<String, (DiagnosticKind, String)>,
        tainted_by_restricted: &mut BTreeSet<String>,
    ) -> Vec<(String, DependencyAxis, String, Option<DiagnosticKind>, bool)> {
        let mut discovered = Vec::new();

        for out in &cur_op.outputs {
            let path_restricted = cur_restricted
                || !caller_authorizes_path(caller, &self.space_id, &out.path, &self.revoked_scopes);
            if let Some(producers) = self.producers_by_obj_rev.get(&out.key)
                && producers.len() > 1
            {
                for prod in producers {
                    let msg = if path_restricted {
                        "Multiple producers recorded across a restricted boundary.".into()
                    } else {
                        format!(
                            "Multiple producers recorded for object {} rev {}",
                            out.key.object_id, out.key.revision
                        )
                    };
                    conflict_ops
                        .entry(prod.clone())
                        .or_insert_with(|| (DiagnosticKind::MultipleProducers, msg));
                }
            }
            if let Some(consumers) = self.consumers_by_obj_rev.get(&out.key) {
                for cons in consumers {
                    let reason = if path_restricted {
                        "Causal dependency crosses a restricted boundary.".into()
                    } else {
                        format!(
                            "Consumes {} (object {} rev {}) from {}",
                            out.path, out.key.object_id, out.key.revision, cur_id
                        )
                    };
                    discovered.push((
                        cons.clone(),
                        DependencyAxis::DataFlow,
                        reason,
                        None,
                        path_restricted,
                    ));
                }
            }
            if let Some(writers) = self.writers_by_object_id.get(&out.key.object_id) {
                for (w_seq, w_id) in writers {
                    if *w_seq > cur_op.seq && w_id != cur_id && !target_set.contains(w_id) {
                        let writer_restricted = path_restricted
                            || self
                                .ops_by_id
                                .get(w_id)
                                .is_none_or(|w| !self.caller_authorizes_op(caller, w));
                        let is_rename = self
                            .ops_by_id
                            .get(w_id)
                            .is_some_and(|w| w.outputs.iter().any(|o| o.renamed_from.is_some()));
                        let kind = if is_rename {
                            DiagnosticKind::RenameConflict
                        } else {
                            DiagnosticKind::LaterOverwriteConflict
                        };
                        let msg = if writer_restricted {
                            "Conflict with a later restricted modification; details omitted.".into()
                        } else if is_rename {
                            format!(
                                "Later rename in {} modifies object {} after {}",
                                w_id, out.key.object_id, cur_id
                            )
                        } else {
                            format!(
                                "Later overwrite in {} modifies {} (object {}) after {}",
                                w_id, out.path, out.key.object_id, cur_id
                            )
                        };
                        discovered.push((
                            w_id.clone(),
                            DependencyAxis::SameObjectConflict,
                            msg.clone(),
                            Some(kind),
                            writer_restricted,
                        ));
                        if writer_restricted {
                            tainted_by_restricted.insert(cur_id.to_string());
                        } else {
                            conflict_ops
                                .entry(cur_id.to_string())
                                .or_insert((kind, msg));
                        }
                    }
                }
            }
            if let Some(writers) = self.writers_by_path.get(&out.path) {
                for (w_seq, w_id) in writers {
                    if *w_seq > cur_op.seq && w_id != cur_id && !target_set.contains(w_id) {
                        let writer_restricted = path_restricted
                            || self
                                .ops_by_id
                                .get(w_id)
                                .is_none_or(|w| !self.caller_authorizes_op(caller, w));
                        let msg = if writer_restricted {
                            "Conflict with a later restricted path modification; details omitted."
                                .into()
                        } else {
                            format!(
                                "Later path write in {} overlaps {} after {}",
                                w_id, out.path, cur_id
                            )
                        };
                        discovered.push((
                            w_id.clone(),
                            DependencyAxis::SameObjectConflict,
                            msg.clone(),
                            Some(DiagnosticKind::LaterOverwriteConflict),
                            writer_restricted,
                        ));
                        if writer_restricted {
                            tainted_by_restricted.insert(cur_id.to_string());
                        } else {
                            conflict_ops
                                .entry(cur_id.to_string())
                                .or_insert((DiagnosticKind::LaterOverwriteConflict, msg));
                        }
                    }
                }
            }
        }

        if let Some(ctrl_list) = self.control_consumers.get(cur_id) {
            for (cons, why) in ctrl_list {
                let reason = if cur_restricted {
                    "Control dependency crosses a restricted boundary.".into()
                } else {
                    format!("Control dependency from {cur_id}: {why}")
                };
                discovered.push((
                    cons.clone(),
                    DependencyAxis::ControlDependency,
                    reason,
                    None,
                    cur_restricted,
                ));
            }
        }

        if let Some(tool_ver) = &cur_op.produced_tool_env
            && let Some(consumers) = self.tool_env_consumers.get(tool_ver)
        {
            for cons in consumers {
                let reason = if cur_restricted {
                    "Tool/environment dependency crosses a restricted boundary.".into()
                } else {
                    format!("Consumes tool/environment version '{tool_ver}' from {cur_id}")
                };
                discovered.push((
                    cons.clone(),
                    DependencyAxis::ToolEnvVersion,
                    reason,
                    None,
                    cur_restricted,
                ));
            }
        }

        discovered
    }
}

/// 3-color DFS detecting true cycles in the visited causal subgraph without flagging DAG diamonds.
fn detect_cycles_in_subgraph(
    visited: &BTreeSet<String>,
    edges: &BTreeMap<String, Vec<String>>,
) -> BTreeSet<String> {
    let mut color: BTreeMap<&str, u8> = BTreeMap::new();
    let mut cyclic: BTreeSet<String> = BTreeSet::new();
    let mut stack_path: Vec<&str> = Vec::new();

    for start in visited {
        if color.get(start.as_str()).copied().unwrap_or(0) != 0 {
            continue;
        }
        dfs_cycle(
            start.as_str(),
            visited,
            edges,
            &mut color,
            &mut stack_path,
            &mut cyclic,
        );
    }
    cyclic
}

fn dfs_cycle<'a>(
    node: &'a str,
    visited: &'a BTreeSet<String>,
    edges: &'a BTreeMap<String, Vec<String>>,
    color: &mut BTreeMap<&'a str, u8>,
    stack_path: &mut Vec<&'a str>,
    cyclic: &mut BTreeSet<String>,
) {
    color.insert(node, 1);
    stack_path.push(node);
    if let Some(neighbors) = edges.get(node) {
        for next in neighbors {
            if !visited.contains(next) {
                continue;
            }
            let next_str = next.as_str();
            match color.get(next_str).copied().unwrap_or(0) {
                0 => dfs_cycle(next_str, visited, edges, color, stack_path, cyclic),
                1 => {
                    if let Some(pos) = stack_path.iter().position(|&n| n == next_str) {
                        for &member in &stack_path[pos..] {
                            cyclic.insert(member.to_string());
                        }
                    }
                }
                _ => {}
            }
        }
    }
    stack_path.pop();
    color.insert(node, 2);
}
