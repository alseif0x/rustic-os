// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Context Engine (`#252`) with epistemological provenance,
//! non-self-promotion enforcement, revision-based staleness invalidation, conflict
//! preservation, user correction hooks, and credential-free compact handoffs.

mod handoff;

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_agent::{
    CallerAuthView, contains_sensitive_marker, is_coarse_tier_token, is_hard_excluded_path,
    path_within_scope,
};
use rustic_rbus::normalize_workspace_path;

pub use handoff::{CompactHandoff, scrub_text};

/// Versioned schema identifier for Context Engine records and handoffs (`#252`).
pub const CONTEXT_ENGINE_SCHEMA_VERSION: &str = "rustic-context-engine-v1";
pub const MAX_PROJECTS: usize = 64;
pub const MAX_ACTIVITIES: usize = 512;
pub const MAX_DECISIONS: usize = 256;
pub const MAX_EVIDENCE_ITEMS: usize = 512;
pub const MAX_OPEN_QUESTIONS: usize = 256;
pub const MAX_NEXT_ACTIONS: usize = 256;
pub const MAX_CONTEXT_TEXT_LEN: usize = 384;
pub const MAX_HANDOFF_RENDER_BYTES: usize = 4_096;

/// Fail-closed validation and authority errors for [`ContextEngine`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ContextEngineError {
    InvalidField,
    ExcludedScopeForbidden,
    CoarseTierForbidden,
    ProjectNotFound,
    DuplicateProject,
    RecordNotFound,
    SelfPromotionForbidden,
    MissingVerifierProcedure,
    Unauthorized,
    StoreFull,
}

impl ContextEngineError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidField => "context_invalid_field",
            Self::ExcludedScopeForbidden => "context_excluded_scope_forbidden",
            Self::CoarseTierForbidden => "context_coarse_tier_forbidden",
            Self::ProjectNotFound => "context_project_not_found",
            Self::DuplicateProject => "context_duplicate_project",
            Self::RecordNotFound => "context_record_not_found",
            Self::SelfPromotionForbidden => "self_promotion_forbidden",
            Self::MissingVerifierProcedure => "context_missing_verifier_procedure",
            Self::Unauthorized => "context_unauthorized",
            Self::StoreFull => "context_store_full",
        }
    }
}

/// Epistemological classification strictly separating claims from independently verified truth.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EvidenceKind {
    UserStatement,
    Observation,
    Hypothesis,
    VerifiedResult,
}

impl EvidenceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UserStatement => "user_statement",
            Self::Observation => "observation",
            Self::Hypothesis => "hypothesis",
            Self::VerifiedResult => "verified_result",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "user_statement" => Some(Self::UserStatement),
            "observation" => Some(Self::Observation),
            "hypothesis" => Some(Self::Hypothesis),
            "verified_result" => Some(Self::VerifiedResult),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectRecord {
    pub schema_version: String,
    pub project_id: String,
    pub space_id: String,
    pub scope_path: String,
    pub title: String,
    pub original_goal: String,
    pub current_revision: String,
    pub created_tick: u64,
    pub updated_tick: u64,
    pub active: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivityRecord {
    pub schema_version: String,
    pub activity_id: u64,
    pub project_id: String,
    pub space_id: String,
    pub scope_path: String,
    pub actor: String,
    pub summary: String,
    pub affected_paths: Vec<String>,
    pub from_revision: Option<String>,
    pub to_revision: Option<String>,
    pub attempt_outcome: Option<String>,
    pub tick: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecisionRecord {
    pub schema_version: String,
    pub decision_id: u64,
    pub project_id: String,
    pub space_id: String,
    pub scope_path: String,
    pub actor: String,
    pub summary: String,
    pub rationale: String,
    pub plan_changing: bool,
    pub revision: String,
    pub tick: u64,
    pub superseded_by: Option<u64>,
    pub user_corrected: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceItem {
    pub schema_version: String,
    pub evidence_id: u64,
    pub project_id: String,
    pub space_id: String,
    pub kind: EvidenceKind,
    pub actor: String,
    pub claim: String,
    pub source_ref: String,
    pub revision: String,
    pub tick: u64,
    pub environment: String,
    pub verifier_procedure: Option<String>,
    pub verifier_actor: Option<String>,
    pub passed: Option<bool>,
    pub historical_stale: bool,
    pub rerun_requested: bool,
    pub invalidated_by_revision: Option<String>,
    pub disputed: bool,
    pub conflicting_evidence_ids: Vec<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenQuestion {
    pub schema_version: String,
    pub question_id: u64,
    pub project_id: String,
    pub space_id: String,
    pub scope_path: String,
    pub question: String,
    pub blocker: bool,
    pub resolved: bool,
    pub resolution: Option<String>,
    pub tick: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NextAction {
    pub schema_version: String,
    pub action_id: u64,
    pub project_id: String,
    pub space_id: String,
    pub scope_path: String,
    pub description: String,
    pub verification_step: Option<String>,
    pub completed: bool,
    pub tick: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewProjectRequest {
    pub project_id: String,
    pub space_id: String,
    pub scope_path: String,
    pub title: String,
    pub original_goal: String,
    pub current_revision: String,
    pub tick: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewActivityRequest {
    pub project_id: String,
    pub scope_path: String,
    pub actor: String,
    pub summary: String,
    pub affected_paths: Vec<String>,
    pub from_revision: Option<String>,
    pub to_revision: Option<String>,
    pub attempt_outcome: Option<String>,
    pub tick: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewDecisionRequest {
    pub project_id: String,
    pub scope_path: String,
    pub actor: String,
    pub summary: String,
    pub rationale: String,
    pub plan_changing: bool,
    pub revision: String,
    pub tick: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewEvidenceRequest {
    pub project_id: String,
    pub kind: EvidenceKind,
    pub actor: String,
    pub claim: String,
    pub source_ref: String,
    pub revision: String,
    pub tick: u64,
    pub environment: String,
    pub verifier_procedure: Option<String>,
    pub verifier_actor: Option<String>,
    pub passed: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewOpenQuestionRequest {
    pub project_id: String,
    pub scope_path: String,
    pub question: String,
    pub blocker: bool,
    pub tick: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewNextActionRequest {
    pub project_id: String,
    pub scope_path: String,
    pub description: String,
    pub verification_step: Option<String>,
    pub tick: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserCorrectionRequest {
    pub project_id: String,
    pub scope_path: String,
    pub user_actor: String,
    pub target_decision_id: Option<u64>,
    pub updated_goal: Option<String>,
    pub correction_summary: String,
    pub rationale: String,
    pub revision: String,
    pub tick: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidationReport {
    pub activity_id: u64,
    pub invalidated_evidence_ids: Vec<u64>,
    pub unaffected_evidence_ids: Vec<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectContextView {
    pub schema_version: String,
    pub project: ProjectRecord,
    pub activities: Vec<ActivityRecord>,
    pub decisions: Vec<DecisionRecord>,
    pub evidence: Vec<EvidenceItem>,
    pub open_questions: Vec<OpenQuestion>,
    pub next_actions: Vec<NextAction>,
}

/// Pure `#![no_std]` Context Engine managing provenance-bound project state (`#252`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContextEngine {
    next_activity_id: u64,
    next_decision_id: u64,
    next_evidence_id: u64,
    next_question_id: u64,
    next_action_id: u64,
    projects: Vec<ProjectRecord>,
    activities: Vec<ActivityRecord>,
    decisions: Vec<DecisionRecord>,
    evidence: Vec<EvidenceItem>,
    open_questions: Vec<OpenQuestion>,
    next_actions: Vec<NextAction>,
    revoked_scopes: BTreeSet<String>,
}

impl ContextEngine {
    pub const fn new() -> Self {
        Self {
            next_activity_id: 1,
            next_decision_id: 1,
            next_evidence_id: 1,
            next_question_id: 1,
            next_action_id: 1,
            projects: Vec::new(),
            activities: Vec::new(),
            decisions: Vec::new(),
            evidence: Vec::new(),
            open_questions: Vec::new(),
            next_actions: Vec::new(),
            revoked_scopes: BTreeSet::new(),
        }
    }

    pub fn create_project(&mut self, req: NewProjectRequest) -> Result<(), ContextEngineError> {
        if self.projects.len() >= MAX_PROJECTS {
            return Err(ContextEngineError::StoreFull);
        }
        let project_id = validate_ident(&req.project_id)?;
        let space_id = validate_ident(&req.space_id)?;
        let scope_path = validate_safe_scope(&req.scope_path)?;
        if self.projects.iter().any(|p| p.project_id == project_id) {
            return Err(ContextEngineError::DuplicateProject);
        }
        self.projects.push(ProjectRecord {
            schema_version: String::from(CONTEXT_ENGINE_SCHEMA_VERSION),
            project_id,
            space_id,
            scope_path,
            title: sanitize_required_text(&req.title)?,
            original_goal: sanitize_required_text(&req.original_goal)?,
            current_revision: sanitize_required_text(&req.current_revision)?,
            created_tick: req.tick,
            updated_tick: req.tick,
            active: true,
        });
        Ok(())
    }

    pub fn record_activity(&mut self, req: NewActivityRequest) -> Result<u64, ContextEngineError> {
        if self.activities.len() >= MAX_ACTIVITIES {
            return Err(ContextEngineError::StoreFull);
        }
        let space_id = self.project_space(&req.project_id)?;
        let scope_path = validate_safe_scope(&req.scope_path)?;
        let actor = validate_ident(&req.actor)?;
        let summary = sanitize_required_text(&req.summary)?;
        let affected_paths = req
            .affected_paths
            .iter()
            .map(|p| validate_safe_scope(p))
            .collect::<Result<Vec<_>, _>>()?;
        let from_revision = sanitize_opt_text(req.from_revision.as_deref())?;
        let to_revision = sanitize_opt_text(req.to_revision.as_deref())?;
        let attempt_outcome = sanitize_opt_text(req.attempt_outcome.as_deref())?;

        let id = alloc_id(&mut self.next_activity_id);
        self.activities.push(ActivityRecord {
            schema_version: String::from(CONTEXT_ENGINE_SCHEMA_VERSION),
            activity_id: id,
            project_id: req.project_id.clone(),
            space_id,
            scope_path,
            actor,
            summary,
            affected_paths,
            from_revision,
            to_revision: to_revision.clone(),
            attempt_outcome,
            tick: req.tick,
        });
        if let Some(proj) = self
            .projects
            .iter_mut()
            .find(|p| p.project_id == req.project_id)
        {
            if let Some(ref rev) = to_revision {
                proj.current_revision = rev.clone();
            }
            proj.updated_tick = proj.updated_tick.max(req.tick);
        }
        Ok(id)
    }

    pub fn record_decision(&mut self, req: NewDecisionRequest) -> Result<u64, ContextEngineError> {
        if self.decisions.len() >= MAX_DECISIONS {
            return Err(ContextEngineError::StoreFull);
        }
        let space_id = self.project_space(&req.project_id)?;
        let id = alloc_id(&mut self.next_decision_id);
        self.decisions.push(DecisionRecord {
            schema_version: String::from(CONTEXT_ENGINE_SCHEMA_VERSION),
            decision_id: id,
            project_id: req.project_id,
            space_id,
            scope_path: validate_safe_scope(&req.scope_path)?,
            actor: validate_ident(&req.actor)?,
            summary: sanitize_required_text(&req.summary)?,
            rationale: sanitize_required_text(&req.rationale)?,
            plan_changing: req.plan_changing,
            revision: sanitize_required_text(&req.revision)?,
            tick: req.tick,
            superseded_by: None,
            user_corrected: false,
        });
        Ok(id)
    }

    /// Records an [`EvidenceItem`], enforcing non-self-promotion and cross-worker conflict preservation.
    pub fn record_evidence(&mut self, req: NewEvidenceRequest) -> Result<u64, ContextEngineError> {
        if self.evidence.len() >= MAX_EVIDENCE_ITEMS {
            return Err(ContextEngineError::StoreFull);
        }
        let space_id = self.project_space(&req.project_id)?;
        let actor = validate_ident(&req.actor)?;
        let source_ref = validate_safe_scope(&req.source_ref)?;
        let claim = sanitize_required_text(&req.claim)?;
        let revision = sanitize_required_text(&req.revision)?;
        let environment = sanitize_required_text(&req.environment)?;
        let verifier_procedure = sanitize_opt_text(req.verifier_procedure.as_deref())?;
        let verifier_actor = req
            .verifier_actor
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(validate_ident)
            .transpose()?;

        if req.kind == EvidenceKind::VerifiedResult {
            match verifier_actor.as_deref() {
                None => return Err(ContextEngineError::SelfPromotionForbidden),
                Some(va) if va == actor => return Err(ContextEngineError::SelfPromotionForbidden),
                Some(_) => {}
            }
            if verifier_procedure.is_none() {
                return Err(ContextEngineError::MissingVerifierProcedure);
            }
        }

        let id = alloc_id(&mut self.next_evidence_id);
        let mut new_item = EvidenceItem {
            schema_version: String::from(CONTEXT_ENGINE_SCHEMA_VERSION),
            evidence_id: id,
            project_id: req.project_id.clone(),
            space_id,
            kind: req.kind,
            actor,
            claim,
            source_ref: source_ref.clone(),
            revision: revision.clone(),
            tick: req.tick,
            environment,
            verifier_procedure,
            verifier_actor,
            passed: req.passed,
            historical_stale: false,
            rerun_requested: false,
            invalidated_by_revision: None,
            disputed: false,
            conflicting_evidence_ids: Vec::new(),
        };

        if let Some(new_passed) = new_item.passed {
            for prev in &mut self.evidence {
                if prev.project_id == new_item.project_id
                    && prev.revision == revision
                    && !prev.historical_stale
                    && paths_overlap(&prev.source_ref, &source_ref)
                    && prev.passed.is_some_and(|p| p != new_passed)
                {
                    prev.disputed = true;
                    push_unique(&mut prev.conflicting_evidence_ids, id);
                    new_item.disputed = true;
                    push_unique(&mut new_item.conflicting_evidence_ids, prev.evidence_id);
                }
            }
        }

        self.evidence.push(new_item);
        Ok(id)
    }

    /// Promotes an existing record to `VerifiedResult`; forbids worker self-promotion.
    pub fn promote_evidence_to_verified(
        &mut self,
        evidence_id: u64,
        verifier_actor: &str,
        verifier_procedure: &str,
        environment: &str,
        passed: bool,
        tick: u64,
    ) -> Result<&EvidenceItem, ContextEngineError> {
        let v_actor = validate_ident(verifier_actor)?;
        let v_proc = sanitize_required_text(verifier_procedure)
            .map_err(|_| ContextEngineError::MissingVerifierProcedure)?;
        let env = sanitize_required_text(environment)?;

        let idx = self
            .evidence
            .iter()
            .position(|e| e.evidence_id == evidence_id)
            .ok_or(ContextEngineError::RecordNotFound)?;
        if self.evidence[idx].actor == v_actor {
            return Err(ContextEngineError::SelfPromotionForbidden);
        }

        let (project_id, source_ref, revision) = {
            let item = &mut self.evidence[idx];
            item.kind = EvidenceKind::VerifiedResult;
            item.verifier_actor = Some(v_actor);
            item.verifier_procedure = Some(v_proc);
            item.environment = env;
            item.passed = Some(passed);
            item.tick = item.tick.max(tick);
            (
                item.project_id.clone(),
                item.source_ref.clone(),
                item.revision.clone(),
            )
        };

        let mut peer_ids = Vec::new();
        for other in &mut self.evidence {
            if other.evidence_id != evidence_id
                && other.project_id == project_id
                && other.revision == revision
                && !other.historical_stale
                && paths_overlap(&other.source_ref, &source_ref)
                && other.passed.is_some_and(|p| p != passed)
            {
                other.disputed = true;
                push_unique(&mut other.conflicting_evidence_ids, evidence_id);
                peer_ids.push(other.evidence_id);
            }
        }
        if !peer_ids.is_empty() {
            let item = &mut self.evidence[idx];
            item.disputed = true;
            for pid in peer_ids {
                push_unique(&mut item.conflicting_evidence_ids, pid);
            }
        }

        Ok(&self.evidence[idx])
    }

    pub fn mark_evidence_conflict(
        &mut self,
        id_a: u64,
        id_b: u64,
    ) -> Result<(), ContextEngineError> {
        if id_a == id_b {
            return Err(ContextEngineError::InvalidField);
        }
        if !self.evidence.iter().any(|e| e.evidence_id == id_a)
            || !self.evidence.iter().any(|e| e.evidence_id == id_b)
        {
            return Err(ContextEngineError::RecordNotFound);
        }
        for e in &mut self.evidence {
            if e.evidence_id == id_a {
                e.disputed = true;
                push_unique(&mut e.conflicting_evidence_ids, id_b);
            } else if e.evidence_id == id_b {
                e.disputed = true;
                push_unique(&mut e.conflicting_evidence_ids, id_a);
            }
        }
        Ok(())
    }

    /// Advances revision `from_revision -> to_revision` over `affected_paths`, marking affected
    /// evidence `historical_stale: true` and `rerun_requested: true` while preserving independent evidence.
    #[allow(clippy::too_many_arguments)]
    pub fn record_relevant_edit(
        &mut self,
        project_id: &str,
        scope_path: &str,
        affected_paths: Vec<String>,
        from_revision: &str,
        to_revision: &str,
        actor: &str,
        summary: &str,
        tick: u64,
    ) -> Result<InvalidationReport, ContextEngineError> {
        if affected_paths.is_empty() {
            return Err(ContextEngineError::InvalidField);
        }
        let norm_affected = affected_paths
            .iter()
            .map(|p| validate_safe_scope(p))
            .collect::<Result<Vec<_>, _>>()?;
        let from_rev = sanitize_required_text(from_revision)?;
        let to_rev = sanitize_required_text(to_revision)?;

        let activity_id = self.record_activity(NewActivityRequest {
            project_id: String::from(project_id),
            scope_path: String::from(scope_path),
            actor: String::from(actor),
            summary: String::from(summary),
            affected_paths: norm_affected.clone(),
            from_revision: Some(from_rev.clone()),
            to_revision: Some(to_rev.clone()),
            attempt_outcome: Some(format!("revision_advanced:{from_rev}->{to_rev}")),
            tick,
        })?;

        let mut invalidated_evidence_ids = Vec::new();
        let mut unaffected_evidence_ids = Vec::new();
        for item in &mut self.evidence {
            if item.project_id != project_id {
                continue;
            }
            if norm_affected
                .iter()
                .any(|ap| paths_overlap(&item.source_ref, ap))
                && item.revision != to_rev
            {
                item.historical_stale = true;
                item.rerun_requested = true;
                item.invalidated_by_revision = Some(to_rev.clone());
                invalidated_evidence_ids.push(item.evidence_id);
            } else {
                unaffected_evidence_ids.push(item.evidence_id);
            }
        }

        Ok(InvalidationReport {
            activity_id,
            invalidated_evidence_ids,
            unaffected_evidence_ids,
        })
    }

    pub fn record_open_question(
        &mut self,
        req: NewOpenQuestionRequest,
    ) -> Result<u64, ContextEngineError> {
        if self.open_questions.len() >= MAX_OPEN_QUESTIONS {
            return Err(ContextEngineError::StoreFull);
        }
        let space_id = self.project_space(&req.project_id)?;
        let id = alloc_id(&mut self.next_question_id);
        self.open_questions.push(OpenQuestion {
            schema_version: String::from(CONTEXT_ENGINE_SCHEMA_VERSION),
            question_id: id,
            project_id: req.project_id,
            space_id,
            scope_path: validate_safe_scope(&req.scope_path)?,
            question: sanitize_required_text(&req.question)?,
            blocker: req.blocker,
            resolved: false,
            resolution: None,
            tick: req.tick,
        });
        Ok(id)
    }

    pub fn record_next_action(
        &mut self,
        req: NewNextActionRequest,
    ) -> Result<u64, ContextEngineError> {
        if self.next_actions.len() >= MAX_NEXT_ACTIONS {
            return Err(ContextEngineError::StoreFull);
        }
        let space_id = self.project_space(&req.project_id)?;
        let id = alloc_id(&mut self.next_action_id);
        self.next_actions.push(NextAction {
            schema_version: String::from(CONTEXT_ENGINE_SCHEMA_VERSION),
            action_id: id,
            project_id: req.project_id,
            space_id,
            scope_path: validate_safe_scope(&req.scope_path)?,
            description: sanitize_required_text(&req.description)?,
            verification_step: sanitize_opt_text(req.verification_step.as_deref())?,
            completed: false,
            tick: req.tick,
        });
        Ok(id)
    }

    pub fn apply_user_correction(
        &mut self,
        req: UserCorrectionRequest,
    ) -> Result<u64, ContextEngineError> {
        let space_id = self.project_space(&req.project_id)?;
        let scope_path = validate_safe_scope(&req.scope_path)?;
        let user_actor = validate_ident(&req.user_actor)?;
        let summary = sanitize_required_text(&req.correction_summary)?;
        let rationale = sanitize_required_text(&req.rationale)?;
        let revision = sanitize_required_text(&req.revision)?;

        if let Some(ref goal) = req.updated_goal {
            let safe_goal = sanitize_required_text(goal)?;
            if let Some(proj) = self
                .projects
                .iter_mut()
                .find(|p| p.project_id == req.project_id)
            {
                proj.original_goal = safe_goal;
                proj.updated_tick = proj.updated_tick.max(req.tick);
            }
        }

        if self.decisions.len() >= MAX_DECISIONS {
            return Err(ContextEngineError::StoreFull);
        }
        let new_id = alloc_id(&mut self.next_decision_id);
        if let Some(target_id) = req.target_decision_id {
            let target = self
                .decisions
                .iter_mut()
                .find(|d| d.decision_id == target_id && d.project_id == req.project_id)
                .ok_or(ContextEngineError::RecordNotFound)?;
            target.superseded_by = Some(new_id);
        }

        self.decisions.push(DecisionRecord {
            schema_version: String::from(CONTEXT_ENGINE_SCHEMA_VERSION),
            decision_id: new_id,
            project_id: req.project_id,
            space_id,
            scope_path,
            actor: user_actor,
            summary,
            rationale,
            plan_changing: true,
            revision,
            tick: req.tick,
            superseded_by: None,
            user_corrected: true,
        });
        Ok(new_id)
    }

    pub fn revoke_source(&mut self, scope: &str) -> Result<(), ContextEngineError> {
        let norm = normalize_workspace_path(scope).map_err(|_| ContextEngineError::InvalidField)?;
        self.revoked_scopes.insert(norm);
        Ok(())
    }

    pub fn forget_records(
        &mut self,
        project_id: Option<&str>,
        scope_path: Option<&str>,
        evidence_id: Option<u64>,
        decision_id: Option<u64>,
    ) -> Result<usize, ContextEngineError> {
        let mut removed = 0usize;
        if let Some(eid) = evidence_id {
            let before = self.evidence.len();
            self.evidence.retain(|e| e.evidence_id != eid);
            for e in &mut self.evidence {
                e.conflicting_evidence_ids.retain(|id| *id != eid);
                if e.conflicting_evidence_ids.is_empty() {
                    e.disputed = false;
                }
            }
            removed += before.saturating_sub(self.evidence.len());
        }
        if let Some(did) = decision_id {
            let before = self.decisions.len();
            self.decisions.retain(|d| d.decision_id != did);
            removed += before.saturating_sub(self.decisions.len());
        }
        if let Some(raw_scope) = scope_path {
            let norm = normalize_workspace_path(raw_scope)
                .map_err(|_| ContextEngineError::InvalidField)?;
            let match_proj = |pid: &str| project_id.is_none_or(|want| want == pid);
            removed += retain_count(&mut self.evidence, |e| {
                !(match_proj(&e.project_id) && path_within_scope(&e.source_ref, &norm))
            });
            removed += retain_count(&mut self.decisions, |d| {
                !(match_proj(&d.project_id) && path_within_scope(&d.scope_path, &norm))
            });
            removed += retain_count(&mut self.activities, |a| {
                !(match_proj(&a.project_id) && path_within_scope(&a.scope_path, &norm))
            });
            removed += retain_count(&mut self.open_questions, |q| {
                !(match_proj(&q.project_id) && path_within_scope(&q.scope_path, &norm))
            });
            removed += retain_count(&mut self.next_actions, |n| {
                !(match_proj(&n.project_id) && path_within_scope(&n.scope_path, &norm))
            });
        }
        Ok(removed)
    }

    pub fn query_project(
        &self,
        project_id: &str,
        caller: &CallerAuthView,
        include_stale: bool,
    ) -> Result<ProjectContextView, ContextEngineError> {
        let project = self.authorized_project(project_id, caller)?.clone();
        Ok(ProjectContextView {
            schema_version: String::from(CONTEXT_ENGINE_SCHEMA_VERSION),
            project,
            activities: self
                .activities
                .iter()
                .filter(|a| {
                    a.project_id == project_id
                        && caller_authorizes(
                            caller,
                            &a.space_id,
                            &a.scope_path,
                            &self.revoked_scopes,
                        )
                })
                .cloned()
                .collect(),
            decisions: self
                .decisions
                .iter()
                .filter(|d| {
                    d.project_id == project_id
                        && caller_authorizes(
                            caller,
                            &d.space_id,
                            &d.scope_path,
                            &self.revoked_scopes,
                        )
                })
                .cloned()
                .collect(),
            evidence: self
                .evidence
                .iter()
                .filter(|e| {
                    e.project_id == project_id
                        && (include_stale || !e.historical_stale)
                        && caller_authorizes(
                            caller,
                            &e.space_id,
                            &e.source_ref,
                            &self.revoked_scopes,
                        )
                })
                .cloned()
                .collect(),
            open_questions: self
                .open_questions
                .iter()
                .filter(|q| {
                    q.project_id == project_id
                        && caller_authorizes(
                            caller,
                            &q.space_id,
                            &q.scope_path,
                            &self.revoked_scopes,
                        )
                })
                .cloned()
                .collect(),
            next_actions: self
                .next_actions
                .iter()
                .filter(|n| {
                    n.project_id == project_id
                        && caller_authorizes(
                            caller,
                            &n.space_id,
                            &n.scope_path,
                            &self.revoked_scopes,
                        )
                })
                .cloned()
                .collect(),
        })
    }

    pub fn get_evidence(&self, evidence_id: u64) -> Option<&EvidenceItem> {
        self.evidence.iter().find(|e| e.evidence_id == evidence_id)
    }

    pub fn get_decision(&self, decision_id: u64) -> Option<&DecisionRecord> {
        self.decisions.iter().find(|d| d.decision_id == decision_id)
    }

    fn authorized_project(
        &self,
        project_id: &str,
        caller: &CallerAuthView,
    ) -> Result<&ProjectRecord, ContextEngineError> {
        let proj = self
            .projects
            .iter()
            .find(|p| p.project_id == project_id)
            .ok_or(ContextEngineError::ProjectNotFound)?;
        if !caller_authorizes(
            caller,
            &proj.space_id,
            &proj.scope_path,
            &self.revoked_scopes,
        ) {
            return Err(ContextEngineError::Unauthorized);
        }
        Ok(proj)
    }

    fn project_space(&self, project_id: &str) -> Result<String, ContextEngineError> {
        self.projects
            .iter()
            .find(|p| p.project_id == project_id)
            .map(|p| p.space_id.clone())
            .ok_or(ContextEngineError::ProjectNotFound)
    }
}

fn alloc_id(counter: &mut u64) -> u64 {
    let id = *counter;
    *counter = counter.saturating_add(1);
    id
}

fn push_unique(list: &mut Vec<u64>, val: u64) {
    if !list.contains(&val) {
        list.push(val);
    }
}

fn retain_count<T>(vec: &mut Vec<T>, pred: impl FnMut(&T) -> bool) -> usize {
    let before = vec.len();
    vec.retain(pred);
    before.saturating_sub(vec.len())
}

fn caller_authorizes(
    caller: &CallerAuthView,
    space_id: &str,
    norm_path: &str,
    revoked_scopes: &BTreeSet<String>,
) -> bool {
    if caller.space_id != space_id || is_hard_excluded_path(norm_path).is_some() {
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

fn paths_overlap(a: &str, b: &str) -> bool {
    path_within_scope(a, b) || path_within_scope(b, a)
}

fn validate_ident(raw: &str) -> Result<String, ContextEngineError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || trimmed.chars().any(char::is_control) {
        return Err(ContextEngineError::InvalidField);
    }
    if is_coarse_tier_token(trimmed) {
        return Err(ContextEngineError::CoarseTierForbidden);
    }
    if contains_sensitive_marker(trimmed, &[]) {
        return Err(ContextEngineError::ExcludedScopeForbidden);
    }
    Ok(String::from(trimmed))
}

fn validate_safe_scope(raw: &str) -> Result<String, ContextEngineError> {
    let trimmed = raw.trim();
    if is_coarse_tier_token(trimmed) {
        return Err(ContextEngineError::CoarseTierForbidden);
    }
    let norm = normalize_workspace_path(trimmed).map_err(|_| ContextEngineError::InvalidField)?;
    if norm == "/" {
        return Err(ContextEngineError::InvalidField);
    }
    if is_hard_excluded_path(&norm).is_some() || contains_sensitive_marker(&norm, &[]) {
        return Err(ContextEngineError::ExcludedScopeForbidden);
    }
    Ok(norm)
}

fn sanitize_required_text(raw: &str) -> Result<String, ContextEngineError> {
    let scrubbed = scrub_text(raw.trim(), MAX_CONTEXT_TEXT_LEN);
    if scrubbed.is_empty() {
        return Err(ContextEngineError::InvalidField);
    }
    Ok(scrubbed)
}

fn sanitize_opt_text(raw: Option<&str>) -> Result<Option<String>, ContextEngineError> {
    match raw {
        None => Ok(None),
        Some(s) if s.trim().is_empty() => Ok(None),
        Some(s) => sanitize_required_text(s).map(Some),
    }
}
