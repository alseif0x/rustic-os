// SPDX-License-Identifier: Apache-2.0
//! [`ObjectiveWorkspace`] state machine: Process/Objective view mode switching, safe shared-resource
//! objective controls, searchable timeline, keyboard navigation, and strict `CallerAuthView` redaction.

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::{
    CallerAuthView, contains_forbidden_secret_or_grant, contains_sensitive_marker,
    is_coarse_tier_token, is_hard_excluded_path, path_within_scope,
};
use rustic_rbus::normalize_workspace_path;

use crate::impact::{
    ImpactClass, OperationRecord, RecoveryClass, RecoveryPlan, caller_authorizes_path,
};

use super::{
    DependencyRow, EvidenceLabel, KeyboardNavState, ObjectiveAttemptRef, ObjectiveStatus,
    ObjectiveSummary, ObjectiveUiError, ProcessSummary, SharedResourceAttribution,
    StopObjectiveReport, TimelineEntry, VerifiedOutcomeBadge, WorkerReplacementRecord,
    WorkspaceViewMode,
};

/// Desktop Objective View state machine (`#358`).
#[derive(Clone, Debug)]
pub struct ObjectiveWorkspace {
    pub view_mode: WorkspaceViewMode,
    pub active_space_id: String,
    pub search_query: String,
    pub nav: KeyboardNavState,
    processes: Vec<ProcessSummary>,
    objectives: Vec<ObjectiveSummary>,
    timeline: Vec<TimelineEntry>,
    revoked_scopes: BTreeSet<String>,
    next_attempt_seq: u64,
}

impl ObjectiveWorkspace {
    pub fn new(active_space_id: impl Into<String>) -> Self {
        Self {
            view_mode: WorkspaceViewMode::Objective,
            active_space_id: active_space_id.into(),
            search_query: String::new(),
            nav: KeyboardNavState::default(),
            processes: Vec::new(),
            objectives: Vec::new(),
            timeline: Vec::new(),
            revoked_scopes: BTreeSet::new(),
            next_attempt_seq: 1,
        }
    }

    pub fn set_view_mode(&mut self, mode: WorkspaceViewMode) {
        self.view_mode = mode;
    }

    pub fn toggle_view_mode(&mut self) -> WorkspaceViewMode {
        self.view_mode = match self.view_mode {
            WorkspaceViewMode::Process => WorkspaceViewMode::Objective,
            WorkspaceViewMode::Objective => WorkspaceViewMode::Process,
        };
        self.view_mode
    }

    /// Switches active space view, clearing cached search text and keyboard focus so zero
    /// protected strings from the previous space remain in view state.
    pub fn switch_space(&mut self, next_space_id: impl Into<String>) {
        self.active_space_id = next_space_id.into();
        self.search_query.clear();
        self.nav = KeyboardNavState::default();
    }

    pub fn revoke_scope(&mut self, scope: &str) -> Result<(), ObjectiveUiError> {
        let norm = normalize_workspace_path(scope)
            .map_err(|_| ObjectiveUiError::InvalidInput("invalid_scope"))?;
        self.revoked_scopes.insert(norm);
        Ok(())
    }

    pub fn register_process(&mut self, proc_item: ProcessSummary) {
        self.processes.retain(|p| p.pid != proc_item.pid);
        self.processes.push(proc_item);
    }

    pub fn register_objective(&mut self, obj: ObjectiveSummary) -> Result<(), ObjectiveUiError> {
        if obj.objective_id.trim().is_empty()
            || is_coarse_tier_token(&obj.owner)
            || obj.workers.iter().any(|w| is_coarse_tier_token(w))
        {
            return Err(ObjectiveUiError::CoarseTierForbidden);
        }
        self.objectives
            .retain(|o| o.objective_id != obj.objective_id);
        self.objectives.push(obj);
        Ok(())
    }

    pub fn ingest_operations(&mut self, project_id: &str, ops: &[OperationRecord]) {
        for op in ops {
            let evidence_label = match op.recovery_class {
                RecoveryClass::Unknown => EvidenceLabel::Unknown,
                RecoveryClass::DeterministicReplay if op.missing_read_edges => {
                    EvidenceLabel::Inferred
                }
                _ if op.missing_read_edges => EvidenceLabel::Unknown,
                _ => EvidenceLabel::Observed,
            };
            let mut paths = Vec::new();
            for out in &op.outputs {
                if !paths.contains(&out.path) {
                    paths.push(out.path.clone());
                }
            }
            let explanation = if op.description.is_empty() {
                format!(
                    "{} performed {} affecting {} path(s).",
                    op.actor,
                    op.action_kind,
                    paths.len()
                )
            } else {
                op.description.clone()
            };
            self.timeline.retain(|e| e.entry_id != op.op_id);
            self.timeline.push(TimelineEntry {
                index: 0,
                entry_id: op.op_id.clone(),
                seq: op.seq,
                space_id: op.space_id.clone(),
                project_id: project_id.to_string(),
                objective_id: op.intent_id.clone(),
                actor: op.actor.clone(),
                action_kind: op.action_kind.clone(),
                evidence_label,
                affected_paths: paths,
                explanation,
                redacted: false,
            });
        }
        self.timeline.sort_by_key(|e| e.seq);
    }

    pub fn push_timeline_entry(&mut self, entry: TimelineEntry) {
        self.timeline.push(entry);
        self.timeline.sort_by_key(|e| e.seq);
    }

    pub fn list_processes(&self, caller: &CallerAuthView) -> Vec<ProcessSummary> {
        self.processes
            .iter()
            .filter(|p| caller_authorizes_path(caller, &p.space_id, &p.scope, &self.revoked_scopes))
            .cloned()
            .collect()
    }

    /// Lists objectives under strict `CallerAuthView` redaction (zero leakage across spaces).
    pub fn list_objectives(
        &self,
        caller: &CallerAuthView,
        include_redacted_placeholders: bool,
    ) -> Vec<ObjectiveSummary> {
        let mut out = Vec::new();
        let mut red_idx = 0usize;
        for obj in &self.objectives {
            if self.caller_can_view_objective(caller, obj) {
                let mut clean = obj.clone();
                clean.shared_resources = obj
                    .shared_resources
                    .iter()
                    .map(|sr| {
                        let res_ok = caller_authorizes_path(
                            caller,
                            &obj.space_id,
                            &sr.resource_path,
                            &self.revoked_scopes,
                        );
                        let visible_siblings = sr
                            .shared_with_objectives
                            .iter()
                            .enumerate()
                            .map(|(i, sib_id)| {
                                let ok = self
                                    .objectives
                                    .iter()
                                    .find(|o| &o.objective_id == sib_id)
                                    .is_some_and(|o| self.caller_can_view_objective(caller, o));
                                if ok {
                                    sib_id.clone()
                                } else {
                                    format!("[UNAVAILABLE] restricted_objective_{}", i + 1)
                                }
                            })
                            .collect();
                        SharedResourceAttribution {
                            resource_path: if res_ok {
                                sr.resource_path.clone()
                            } else {
                                "[UNAVAILABLE]".into()
                            },
                            shared_with_objectives: visible_siblings,
                            isolation_boundary: if res_ok {
                                sr.isolation_boundary.clone()
                            } else {
                                "[UNAVAILABLE]".into()
                            },
                        }
                    })
                    .collect();
                out.push(clean);
            } else if include_redacted_placeholders {
                red_idx += 1;
                out.push(redacted_objective_summary(format!(
                    "restricted_objective_{red_idx}"
                )));
            }
        }
        out
    }

    pub fn inspect_objective(
        &self,
        objective_id: &str,
        caller: &CallerAuthView,
    ) -> Result<ObjectiveSummary, ObjectiveUiError> {
        let obj = self
            .objectives
            .iter()
            .find(|o| o.objective_id == objective_id)
            .ok_or(ObjectiveUiError::ObjectiveNotFound)?;
        if !self.caller_can_view_objective(caller, obj) {
            return Ok(redacted_objective_summary("restricted_objective".into()));
        }
        Ok(self
            .list_objectives(caller, false)
            .into_iter()
            .find(|o| o.objective_id == objective_id)
            .unwrap_or_else(|| obj.clone()))
    }

    pub fn pause(
        &mut self,
        objective_id: &str,
        reason: &str,
        caller: &CallerAuthView,
    ) -> Result<&ObjectiveSummary, ObjectiveUiError> {
        let idx = self.find_authorized_objective_idx(objective_id, caller)?;
        self.objectives[idx].status = ObjectiveStatus::Paused;
        if !reason.trim().is_empty() {
            let note = format!("Paused: {}", reason.trim());
            if !self.objectives[idx].blockers.contains(&note) {
                self.objectives[idx].blockers.push(note);
            }
        }
        Ok(&self.objectives[idx])
    }

    /// Stops an objective cleanly while preserving shared resources and sibling goals.
    pub fn stop(
        &mut self,
        objective_id: &str,
        reason: &str,
        caller: &CallerAuthView,
    ) -> Result<StopObjectiveReport, ObjectiveUiError> {
        let idx = self.find_authorized_objective_idx(objective_id, caller)?;
        let revoked_worker_leases = self.objectives[idx].active_worker_leases;
        self.objectives[idx].status = ObjectiveStatus::Stopped;
        self.objectives[idx].active_worker_leases = 0;
        self.objectives[idx].workers.clear();
        if !reason.trim().is_empty() {
            self.objectives[idx]
                .blockers
                .push(format!("Stopped: {}", reason.trim()));
        }

        let shared_list = self.objectives[idx].shared_resources.clone();
        let obj_space = self.objectives[idx].space_id.clone();
        let mut preserved_shared_resources = Vec::new();
        let mut unaffected_sibling_objectives = Vec::new();
        let mut redacted_sib_count = 0usize;

        for sr in &shared_list {
            let res_ok =
                caller_authorizes_path(caller, &obj_space, &sr.resource_path, &self.revoked_scopes);
            let res_label = if res_ok {
                sr.resource_path.clone()
            } else {
                "[UNAVAILABLE]".into()
            };
            if !preserved_shared_resources.contains(&res_label) {
                preserved_shared_resources.push(res_label);
            }
            for sib_id in &sr.shared_with_objectives {
                if let Some(sib) = self.objectives.iter().find(|o| &o.objective_id == sib_id) {
                    if self.caller_can_view_objective(caller, sib) {
                        if !unaffected_sibling_objectives.contains(&sib.objective_id) {
                            unaffected_sibling_objectives.push(sib.objective_id.clone());
                        }
                    } else {
                        redacted_sib_count += 1;
                        unaffected_sibling_objectives.push(format!(
                            "[UNAVAILABLE] restricted_sibling_{redacted_sib_count}"
                        ));
                    }
                }
            }
        }

        let explanation = format!(
            "Stopped objective {} (released {} worker lease(s)); preserved {} shared resource(s) so {} sibling goal(s) remain intact.",
            objective_id,
            revoked_worker_leases,
            preserved_shared_resources.len(),
            unaffected_sibling_objectives.len()
        );
        Ok(StopObjectiveReport {
            stopped_objective_id: objective_id.to_string(),
            revoked_worker_leases,
            preserved_shared_resources,
            unaffected_sibling_objectives,
            explanation,
        })
    }

    pub fn manual_takeover(
        &mut self,
        objective_id: &str,
        human_operator: &str,
        caller: &CallerAuthView,
        tick: u64,
    ) -> Result<&ObjectiveSummary, ObjectiveUiError> {
        if human_operator.trim().is_empty() || is_coarse_tier_token(human_operator) {
            return Err(ObjectiveUiError::InvalidInput("invalid_human_operator"));
        }
        let idx = self.find_authorized_objective_idx(objective_id, caller)?;
        self.objectives[idx].status = ObjectiveStatus::ManualTakeover;
        self.objectives[idx].workers.clear();
        self.objectives[idx].active_worker_leases = 0;
        let att_seq = self.next_attempt_seq;
        self.next_attempt_seq = self.next_attempt_seq.saturating_add(1);
        self.objectives[idx].attempts.push(ObjectiveAttemptRef {
            attempt_id: format!("att_manual_{att_seq}"),
            worker: format!("human:{}", human_operator.trim()),
            status: "active".into(),
            started_tick: tick,
            grant_id: 0,
        });
        Ok(&self.objectives[idx])
    }

    #[allow(clippy::too_many_arguments)]
    pub fn replace_worker_authorized(
        &mut self,
        objective_id: &str,
        old_worker: &str,
        new_worker: &str,
        fresh_grant_id: u64,
        reauthorized_by_human: bool,
        caller: &CallerAuthView,
        tick: u64,
    ) -> Result<WorkerReplacementRecord, ObjectiveUiError> {
        if !reauthorized_by_human || fresh_grant_id == 0 {
            return Err(ObjectiveUiError::ReauthorizationRequired);
        }
        if new_worker.trim().is_empty()
            || is_coarse_tier_token(new_worker)
            || contains_sensitive_marker(new_worker, &[])
            || contains_forbidden_secret_or_grant(new_worker)
        {
            return Err(ObjectiveUiError::CoarseTierForbidden);
        }
        let idx = self.find_authorized_objective_idx(objective_id, caller)?;
        self.objectives[idx].workers.retain(|w| w != old_worker);
        if !self.objectives[idx].workers.iter().any(|w| w == new_worker) {
            self.objectives[idx].workers.push(new_worker.to_string());
        }
        self.objectives[idx].status = ObjectiveStatus::Running;
        self.objectives[idx].active_worker_leases = 1;
        let att_seq = self.next_attempt_seq;
        self.next_attempt_seq = self.next_attempt_seq.saturating_add(1);
        let attempt_id = format!("att_handoff_{att_seq}");
        self.objectives[idx].attempts.push(ObjectiveAttemptRef {
            attempt_id: attempt_id.clone(),
            worker: new_worker.to_string(),
            status: "running".into(),
            started_tick: tick,
            grant_id: fresh_grant_id,
        });

        let explanation = format!(
            "[OBSERVED] Replaced worker '{}' with '{}' on objective {} under fresh grant #{} (0 prior grants revived).",
            old_worker, new_worker, objective_id, fresh_grant_id
        );
        Ok(WorkerReplacementRecord {
            objective_id: objective_id.to_string(),
            previous_worker: old_worker.to_string(),
            new_worker: new_worker.to_string(),
            fresh_grant_id,
            revived_prior_grants: 0,
            attempt_id,
            explanation,
        })
    }

    pub(super) fn push_verified_outcome(
        &mut self,
        objective_id: &str,
        caller: &CallerAuthView,
        badge: VerifiedOutcomeBadge,
    ) -> Result<(), ObjectiveUiError> {
        let idx = self.find_authorized_objective_idx(objective_id, caller)?;
        self.objectives[idx].verified_outcomes.push(badge);
        Ok(())
    }

    /// Searches the per-project timeline under strict `CallerAuthView` redaction.
    pub fn search_timeline(
        &mut self,
        project_id: Option<&str>,
        query: &str,
        caller: &CallerAuthView,
        include_redacted_placeholders: bool,
    ) -> Vec<TimelineEntry> {
        self.search_query = query.trim().to_string();
        let needle = self.search_query.to_ascii_lowercase();
        let mut results = Vec::new();
        let mut red_seq = 0usize;

        for raw in &self.timeline {
            if !self.caller_can_view_timeline_entry(caller, raw) {
                if include_redacted_placeholders && needle.is_empty() {
                    red_seq += 1;
                    results.push(TimelineEntry {
                        index: results.len(),
                        entry_id: format!("restricted_entry_{red_seq}"),
                        seq: 0,
                        space_id: "[UNAVAILABLE]".into(),
                        project_id: "[UNAVAILABLE]".into(),
                        objective_id: None,
                        actor: "[UNAVAILABLE]".into(),
                        action_kind: "redacted".into(),
                        evidence_label: EvidenceLabel::Unavailable,
                        affected_paths: Vec::new(),
                        explanation:
                            "[UNAVAILABLE] Entry belongs to a restricted space or revoked scope; protected details omitted."
                                .into(),
                        redacted: true,
                    });
                }
                continue;
            }
            if let Some(pid) = project_id
                && raw.project_id != pid
            {
                continue;
            }
            let matches = needle.is_empty()
                || raw.entry_id.to_ascii_lowercase().contains(&needle)
                || raw.action_kind.to_ascii_lowercase().contains(&needle)
                || raw.explanation.to_ascii_lowercase().contains(&needle)
                || raw.actor.to_ascii_lowercase().contains(&needle)
                || raw
                    .affected_paths
                    .iter()
                    .any(|p| p.to_ascii_lowercase().contains(&needle));
            if matches {
                let mut item = raw.clone();
                item.index = results.len();
                results.push(item);
            }
        }
        self.nav.set_count(results.len());
        results
    }

    /// Builds keyboard-accessible [`DependencyRow`] items with explicit evidence tags & redaction.
    pub fn dependency_rows(
        &self,
        plan: &RecoveryPlan,
        caller: &CallerAuthView,
    ) -> Vec<DependencyRow> {
        let mut rows = Vec::new();
        let mut red_counter = 0usize;
        for entry in &plan.entries {
            let paths_ok = caller.space_id == plan.space_id
                && !entry.opaque_restricted
                && entry.affected_paths.iter().all(|p| {
                    caller_authorizes_path(caller, &plan.space_id, p, &self.revoked_scopes)
                });
            if !paths_ok {
                red_counter += 1;
                rows.push(DependencyRow {
                    index: rows.len(),
                    op_id: format!("restricted_dep_{red_counter}"),
                    classification: ImpactClass::Blocked,
                    evidence_label: EvidenceLabel::Unavailable,
                    paths: Vec::new(),
                    explanation: "[UNAVAILABLE] Protected dependency unavailable in current space/view; automatic promotion refused.".into(),
                    evidence_ref: "[UNAVAILABLE]".into(),
                    redacted: true,
                });
                continue;
            }
            let evidence_label = match entry.recovery_class {
                RecoveryClass::Unknown => EvidenceLabel::Unknown,
                RecoveryClass::HumanReview => EvidenceLabel::Inferred,
                _ => EvidenceLabel::Observed,
            };
            rows.push(DependencyRow {
                index: rows.len(),
                op_id: entry.op_id.clone(),
                classification: entry.classification,
                evidence_label,
                paths: entry.affected_paths.clone(),
                explanation: format!("{} {}", evidence_label.tag(), entry.reason),
                evidence_ref: entry.evidence_ref.clone(),
                redacted: false,
            });
        }
        rows
    }

    fn find_authorized_objective_idx(
        &self,
        objective_id: &str,
        caller: &CallerAuthView,
    ) -> Result<usize, ObjectiveUiError> {
        let idx = self
            .objectives
            .iter()
            .position(|o| o.objective_id == objective_id)
            .ok_or(ObjectiveUiError::ObjectiveNotFound)?;
        if !self.caller_can_view_objective(caller, &self.objectives[idx]) {
            return Err(ObjectiveUiError::Unauthorized);
        }
        Ok(idx)
    }

    fn caller_can_view_objective(&self, caller: &CallerAuthView, obj: &ObjectiveSummary) -> bool {
        if caller.space_id != obj.space_id {
            return false;
        }
        if obj.authorized_scopes.is_empty() {
            return caller.is_admin;
        }
        obj.authorized_scopes.iter().any(|sc| {
            caller_authorizes_path(caller, &obj.space_id, sc, &self.revoked_scopes)
                && is_hard_excluded_path(sc).is_none()
        })
    }

    fn caller_can_view_timeline_entry(
        &self,
        caller: &CallerAuthView,
        entry: &TimelineEntry,
    ) -> bool {
        if caller.space_id != entry.space_id {
            return false;
        }
        if entry.affected_paths.is_empty() {
            return caller.is_admin || !caller.authorized_scopes.is_empty();
        }
        entry.affected_paths.iter().all(|p| {
            caller_authorizes_path(caller, &entry.space_id, p, &self.revoked_scopes)
                && (caller.is_admin
                    || caller.authorized_scopes.iter().any(|sc| {
                        normalize_workspace_path(sc)
                            .ok()
                            .is_some_and(|n| n != "/" && path_within_scope(p, &n))
                    }))
        })
    }
}

fn redacted_objective_summary(opaque_id: String) -> ObjectiveSummary {
    ObjectiveSummary {
        objective_id: opaque_id,
        space_id: "[UNAVAILABLE]".into(),
        project_id: "[UNAVAILABLE]".into(),
        title: "[UNAVAILABLE] Protected objective in another space".into(),
        owner: "[UNAVAILABLE]".into(),
        status: ObjectiveStatus::Stopped,
        blockers: vec!["[UNAVAILABLE] Protected details omitted".into()],
        attempts: Vec::new(),
        workers: Vec::new(),
        authorized_scopes: Vec::new(),
        shared_resources: Vec::new(),
        verified_outcomes: vec![VerifiedOutcomeBadge {
            receipt_id: 0,
            label: "[UNAVAILABLE]".into(),
            passed: false,
            evidence_label: EvidenceLabel::Unavailable,
        }],
        active_worker_leases: 0,
        redacted: true,
    }
}
