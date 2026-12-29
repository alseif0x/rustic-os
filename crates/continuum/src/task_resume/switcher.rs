// SPDX-License-Identifier: Apache-2.0
//! Offline [`ProjectSwitcher`] managing opt-in checkpoints, per-app/per-project opt-out,
//! duplicate-free staged restore execution, and human-requested scoped handoff (`#253`).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use rustic_agent::{CallerAuthView, path_within_scope};
use rustic_rbus::normalize_workspace_path;
use rustic_rusticfs::{BlockDevice, RusticFs};

use super::restore::{
    RestoreEnvironment, StagedRestoreExecution, StagedRestorePlan, build_staged_restore_plan,
};
use super::{
    MAX_RETAINED_CHECKPOINTS, OptOutReport, ProjectReviewReport, ProjectSwitchAction,
    ProjectSwitchCard, ScopedHandoffPacket, TASK_RESUME_SCHEMA_VERSION, TaskResumeCheckpoint,
    TaskResumeError, validate_checkpoint, validate_ident, validate_safe_text, validate_scope_path,
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct ProjectMeta {
    project_id: String,
    workspace_id: String,
    space_id: String,
    title: String,
    scope: String,
    locked: bool,
    dismissed: bool,
    changes_since_leaving: Vec<String>,
    stale_evidence_flags: Vec<String>,
    blockers: Vec<String>,
}

/// Offline Project Switcher & opt-in Task Resume store (`#253`).
#[derive(Clone, Debug, Default)]
pub struct ProjectSwitcher {
    projects: BTreeMap<String, ProjectMeta>,
    checkpoints: Vec<TaskResumeCheckpoint>,
    opted_out_apps: BTreeSet<String>,
    opted_out_projects: BTreeSet<String>,
    restored_window_ids: BTreeSet<(String, String)>,
    restored_doc_ids: BTreeSet<(String, String)>,
    next_checkpoint_id: u64,
}

impl ProjectSwitcher {
    pub fn new() -> Self {
        Self {
            projects: BTreeMap::new(),
            checkpoints: Vec::new(),
            opted_out_apps: BTreeSet::new(),
            opted_out_projects: BTreeSet::new(),
            restored_window_ids: BTreeSet::new(),
            restored_doc_ids: BTreeSet::new(),
            next_checkpoint_id: 1,
        }
    }

    /// Registers an offline project entry in the switcher.
    pub fn register_project(
        &mut self,
        project_id: impl Into<String>,
        workspace_id: impl Into<String>,
        space_id: impl Into<String>,
        title: impl Into<String>,
        scope: impl Into<String>,
    ) -> Result<(), TaskResumeError> {
        let project_id = validate_ident(&project_id.into())?;
        let workspace_id = validate_ident(&workspace_id.into())?;
        let space_id = validate_ident(&space_id.into())?;
        let title = validate_safe_text(&title.into())?;
        let norm_scope = validate_scope_path(&scope.into())?;
        self.projects.insert(
            project_id.clone(),
            ProjectMeta {
                project_id,
                workspace_id,
                space_id,
                title,
                scope: norm_scope,
                locked: false,
                dismissed: false,
                changes_since_leaving: Vec::new(),
                stale_evidence_flags: Vec::new(),
                blockers: Vec::new(),
            },
        );
        Ok(())
    }

    /// Marks a project locked or unlocked (locked projects refuse mutating restore cleanly).
    pub fn set_project_locked(
        &mut self,
        project_id: &str,
        locked: bool,
    ) -> Result<(), TaskResumeError> {
        let proj = self
            .projects
            .get_mut(project_id)
            .ok_or(TaskResumeError::ProjectNotFound)?;
        proj.locked = locked;
        Ok(())
    }

    /// Updates change-since-leaving notes, stale evidence flags, and blockers on a project card.
    pub fn update_project_signals(
        &mut self,
        project_id: &str,
        changes_since_leaving: Vec<String>,
        stale_evidence_flags: Vec<String>,
        blockers: Vec<String>,
    ) -> Result<(), TaskResumeError> {
        let proj = self
            .projects
            .get_mut(project_id)
            .ok_or(TaskResumeError::ProjectNotFound)?;
        for s in changes_since_leaving
            .iter()
            .chain(stale_evidence_flags.iter())
            .chain(blockers.iter())
        {
            validate_safe_text(s)?;
        }
        proj.changes_since_leaving = changes_since_leaving;
        proj.stale_evidence_flags = stale_evidence_flags;
        proj.blockers = blockers;
        Ok(())
    }

    /// Records an opt-in [`TaskResumeCheckpoint`], enforcing exclusions, inert terminal lines,
    /// schema validation, and `/vault`/secret rejection.
    pub fn record_checkpoint(
        &mut self,
        mut checkpoint: TaskResumeCheckpoint,
    ) -> Result<u64, TaskResumeError> {
        if !checkpoint.opt_in_confirmed {
            return Err(TaskResumeError::OptInRequired);
        }
        if checkpoint.schema_version != TASK_RESUME_SCHEMA_VERSION {
            return Err(TaskResumeError::InvalidSchemaVersion);
        }
        if self.opted_out_apps.contains(&checkpoint.app_id) {
            return Err(TaskResumeError::AppOptedOut(checkpoint.app_id));
        }
        if self.opted_out_projects.contains(&checkpoint.project_id) {
            return Err(TaskResumeError::ProjectOptedOut(checkpoint.project_id));
        }
        if self.checkpoints.len() >= MAX_RETAINED_CHECKPOINTS {
            return Err(TaskResumeError::StoreFull);
        }
        validate_checkpoint(&mut checkpoint)?;

        let id = if checkpoint.checkpoint_id > 0 {
            self.next_checkpoint_id = self
                .next_checkpoint_id
                .max(checkpoint.checkpoint_id.saturating_add(1));
            checkpoint.checkpoint_id
        } else {
            let assigned = self.next_checkpoint_id;
            self.next_checkpoint_id = self.next_checkpoint_id.saturating_add(1);
            checkpoint.checkpoint_id = assigned;
            assigned
        };

        let proj = self
            .projects
            .entry(checkpoint.project_id.clone())
            .or_insert_with(|| ProjectMeta {
                project_id: checkpoint.project_id.clone(),
                workspace_id: checkpoint.workspace_id.clone(),
                space_id: checkpoint.space_id.clone(),
                title: checkpoint.project_id.clone(),
                scope: checkpoint.workspace_scope.clone(),
                locked: false,
                dismissed: false,
                changes_since_leaving: Vec::new(),
                stale_evidence_flags: Vec::new(),
                blockers: Vec::new(),
            });
        proj.dismissed = false;
        for c in &checkpoint.changes_since_leaving {
            if !proj.changes_since_leaving.contains(c) {
                proj.changes_since_leaving.push(c.clone());
            }
        }
        for flag in &checkpoint.stale_evidence_flags {
            if !proj.stale_evidence_flags.contains(flag) {
                proj.stale_evidence_flags.push(flag.clone());
            }
        }
        for blk in &checkpoint.blockers {
            if !proj.blockers.contains(blk) {
                proj.blockers.push(blk.clone());
            }
        }

        self.checkpoints
            .retain(|c| !(c.project_id == checkpoint.project_id && c.app_id == checkpoint.app_id));
        self.checkpoints.push(checkpoint);
        Ok(id)
    }

    /// Opts an application out of task resume, excluding future capture and deleting checkpoints.
    pub fn opt_out_app(&mut self, app_id: &str) -> Result<OptOutReport, TaskResumeError> {
        let id = validate_ident(app_id)?;
        let before = self.checkpoints.len();
        self.checkpoints.retain(|c| c.app_id != id);
        let deleted = before.saturating_sub(self.checkpoints.len());
        self.opted_out_apps.insert(id.clone());
        Ok(OptOutReport {
            target: id,
            deleted_checkpoints: deleted,
            excluded_future_capture: true,
        })
    }

    /// Opts a project out of task resume, excluding future capture and deleting checkpoints.
    pub fn opt_out_project(&mut self, project_id: &str) -> Result<OptOutReport, TaskResumeError> {
        let id = validate_ident(project_id)?;
        let before = self.checkpoints.len();
        self.checkpoints.retain(|c| c.project_id != id);
        let deleted = before.saturating_sub(self.checkpoints.len());
        self.opted_out_projects.insert(id.clone());
        self.restored_window_ids.retain(|(p, _)| p != &id);
        self.restored_doc_ids.retain(|(p, _)| p != &id);
        Ok(OptOutReport {
            target: id,
            deleted_checkpoints: deleted,
            excluded_future_capture: true,
        })
    }

    pub fn project_checkpoints(&self, project_id: &str) -> Vec<&TaskResumeCheckpoint> {
        self.checkpoints
            .iter()
            .filter(|c| c.project_id == project_id)
            .collect()
    }

    pub fn all_checkpoints(&self) -> &[TaskResumeCheckpoint] {
        &self.checkpoints
    }

    /// Lists switcher cards visible to `caller` (strictly respecting `CallerAuthView`).
    pub fn list_cards(&self, caller: &CallerAuthView) -> Vec<ProjectSwitchCard> {
        let mut cards = Vec::new();
        for proj in self.projects.values() {
            if self.opted_out_projects.contains(&proj.project_id)
                || !caller_can_view_project(caller, proj)
            {
                continue;
            }
            let cps: Vec<&TaskResumeCheckpoint> = self
                .checkpoints
                .iter()
                .filter(|c| c.project_id == proj.project_id)
                .collect();
            let last_cp = cps.iter().max_by_key(|c| c.saved_tick);
            let available_actions = if proj.locked {
                vec![ProjectSwitchAction::Review, ProjectSwitchAction::Dismiss]
            } else {
                vec![
                    ProjectSwitchAction::Resume,
                    ProjectSwitchAction::Review,
                    ProjectSwitchAction::Dismiss,
                ]
            };
            cards.push(ProjectSwitchCard {
                project_id: proj.project_id.clone(),
                workspace_id: proj.workspace_id.clone(),
                space_id: proj.space_id.clone(),
                title: proj.title.clone(),
                scope: proj.scope.clone(),
                last_activity: last_cp
                    .map(|c| c.last_activity.clone())
                    .unwrap_or_else(|| "No saved task checkpoint".into()),
                last_activity_tick: last_cp.map_or(0, |c| c.saved_tick),
                changes_since_leaving: proj.changes_since_leaving.clone(),
                stale_evidence_flags: proj.stale_evidence_flags.clone(),
                blockers: proj.blockers.clone(),
                locked: proj.locked,
                dismissed: proj.dismissed,
                checkpoint_count: cps.len(),
                available_actions,
            });
        }
        cards.sort_by(|a, b| {
            b.last_activity_tick
                .cmp(&a.last_activity_tick)
                .then_with(|| a.project_id.cmp(&b.project_id))
        });
        cards
    }

    /// Read-only `Review` action on a project card (`0` live mutations, `0` revived grants).
    pub fn review_project(
        &self,
        project_id: &str,
        caller: &CallerAuthView,
    ) -> Result<ProjectReviewReport, TaskResumeError> {
        let proj = self
            .projects
            .get(project_id)
            .ok_or(TaskResumeError::ProjectNotFound)?;
        if !caller_can_view_project(caller, proj) {
            return Err(TaskResumeError::ScopeUnauthorized);
        }
        let cps = self.project_checkpoints(project_id);
        let last_activity = cps
            .iter()
            .max_by_key(|c| c.saved_tick)
            .map(|c| c.last_activity.clone())
            .unwrap_or_else(|| "No saved task checkpoint".into());
        let mut document_paths = Vec::new();
        let mut inert_terminal_count = 0usize;
        for cp in &cps {
            inert_terminal_count += cp.terminal_history.len();
            for d in &cp.documents {
                if !document_paths.contains(&d.canonical_path) {
                    document_paths.push(d.canonical_path.clone());
                }
            }
        }
        Ok(ProjectReviewReport {
            project_id: proj.project_id.clone(),
            space_id: proj.space_id.clone(),
            last_activity,
            changes_since_leaving: proj.changes_since_leaving.clone(),
            stale_evidence_flags: proj.stale_evidence_flags.clone(),
            blockers: proj.blockers.clone(),
            locked: proj.locked,
            document_paths,
            inert_terminal_count,
            revived_grants: 0,
            restarted_agent_processes: 0,
            executed_commands_on_restore: 0,
        })
    }

    /// `Dismiss` action on a project card (hides resume prompt without touching live files).
    pub fn dismiss_project(
        &mut self,
        project_id: &str,
        caller: &CallerAuthView,
    ) -> Result<(), TaskResumeError> {
        let proj = self
            .projects
            .get_mut(project_id)
            .ok_or(TaskResumeError::ProjectNotFound)?;
        if !caller_can_view_project(caller, proj) {
            return Err(TaskResumeError::ScopeUnauthorized);
        }
        proj.dismissed = true;
        Ok(())
    }

    /// Plans a staged restore for `project_id` against real `RusticFs<D>` and `env`.
    pub fn plan_staged_restore<D: BlockDevice>(
        &self,
        project_id: &str,
        caller: &CallerAuthView,
        fs: &RusticFs<D>,
        env: &RestoreEnvironment,
    ) -> Result<StagedRestorePlan, TaskResumeError> {
        let proj = self
            .projects
            .get(project_id)
            .ok_or(TaskResumeError::ProjectNotFound)?;
        if !caller_can_view_project(caller, proj) {
            return Err(TaskResumeError::ScopeUnauthorized);
        }
        let cps: Vec<TaskResumeCheckpoint> = self
            .project_checkpoints(project_id)
            .into_iter()
            .cloned()
            .collect();
        build_staged_restore_plan(
            &proj.project_id,
            &proj.space_id,
            &proj.scope,
            proj.locked,
            &cps,
            fs,
            env,
        )
    }

    /// Executes a staged restore plan idempotently without duplicating already-restored windows
    /// or documents, strictly enforcing `0` revived grants, `0` restarted agent processes, and
    /// `0` replayed shell commands.
    pub fn execute_staged_restore(
        &mut self,
        plan: &StagedRestorePlan,
    ) -> Result<StagedRestoreExecution, TaskResumeError> {
        if plan.blocked_by_lock {
            return Err(TaskResumeError::ProjectLocked);
        }
        if plan.executed_commands_on_restore != 0
            || plan.revived_grants != 0
            || plan.restarted_agent_processes != 0
            || plan.inert_terminal_lines.iter().any(|l| l.executable)
        {
            return Err(TaskResumeError::ExecutableTerminalHistoryForbidden);
        }

        let mut newly_opened_windows = Vec::new();
        let mut skipped_duplicate_windows = Vec::new();
        for win in &plan.restored_windows {
            if self
                .restored_window_ids
                .insert((plan.project_id.clone(), win.window_id.clone()))
            {
                newly_opened_windows.push(win.clone());
            } else {
                skipped_duplicate_windows.push(win.window_id.clone());
            }
        }

        let mut newly_restored_docs = Vec::new();
        let mut skipped_duplicate_docs = Vec::new();
        for doc in &plan.restored_documents {
            if self
                .restored_doc_ids
                .insert((plan.project_id.clone(), doc.doc_id.clone()))
            {
                newly_restored_docs.push(doc.clone());
            } else {
                skipped_duplicate_docs.push(doc.doc_id.clone());
            }
        }

        Ok(StagedRestoreExecution {
            project_id: plan.project_id.clone(),
            partial_restore: plan.partial_restore,
            newly_opened_windows,
            skipped_duplicate_windows,
            newly_restored_docs,
            skipped_duplicate_docs,
            duplicate_count: 0,
            inert_terminal_lines_displayed: plan.inert_terminal_lines.len(),
            executed_commands_on_restore: 0,
            revived_grants: 0,
            restarted_agent_processes: 0,
            conflict_previews: plan.conflict_previews.clone(),
            missing_app_states: plan.missing_app_states.clone(),
            issues: plan.issues.clone(),
        })
    }

    /// Resets in-memory active window/doc restore tracking (simulating an offline OS reboot).
    pub fn simulate_reboot_clear_runtime(&mut self) {
        self.restored_window_ids.clear();
        self.restored_doc_ids.clear();
    }

    /// Offers a credential-free scoped handoff packet to another model or worker STRICTLY when
    /// `human_requested == true`. Never revives grants or restarts background processes.
    pub fn request_scoped_handoff(
        &self,
        project_id: &str,
        target_worker: &str,
        requested_scopes: &[String],
        caller: &CallerAuthView,
        human_requested: bool,
        now_tick: u64,
    ) -> Result<ScopedHandoffPacket, TaskResumeError> {
        if !human_requested {
            return Err(TaskResumeError::ExplicitHumanRequestRequired);
        }
        let target_worker = validate_ident(target_worker)?;
        let proj = self
            .projects
            .get(project_id)
            .ok_or(TaskResumeError::ProjectNotFound)?;
        if !caller_can_view_project(caller, proj) {
            return Err(TaskResumeError::ScopeUnauthorized);
        }

        let mut allowed_scopes = Vec::new();
        if requested_scopes.is_empty() {
            allowed_scopes.push(proj.scope.clone());
        } else {
            for raw in requested_scopes {
                let norm = validate_scope_path(raw)?;
                if !path_within_scope(&norm, &proj.scope) {
                    return Err(TaskResumeError::ScopeUnauthorized);
                }
                if !allowed_scopes.contains(&norm) {
                    allowed_scopes.push(norm);
                }
            }
        }

        let mut document_paths = Vec::new();
        for cp in self.project_checkpoints(project_id) {
            for d in &cp.documents {
                if allowed_scopes
                    .iter()
                    .any(|sc| path_within_scope(&d.canonical_path, sc))
                    && !document_paths.contains(&d.canonical_path)
                {
                    document_paths.push(d.canonical_path.clone());
                }
            }
        }
        let summary = format!(
            "Human-requested scoped handoff for '{}' ({}) to '{}' covering {} doc(s); 0 grants revived, fresh authorization required.",
            proj.title,
            proj.project_id,
            target_worker,
            document_paths.len()
        );

        Ok(ScopedHandoffPacket {
            schema_version: TASK_RESUME_SCHEMA_VERSION.to_string(),
            project_id: proj.project_id.clone(),
            space_id: proj.space_id.clone(),
            target_worker,
            allowed_scopes,
            summary,
            document_paths,
            human_requested: true,
            revived_grants: 0,
            restarted_agent_processes: 0,
            requires_fresh_authorization: true,
            created_tick: now_tick,
        })
    }
}

fn caller_can_view_project(caller: &CallerAuthView, proj: &ProjectMeta) -> bool {
    if caller.space_id != proj.space_id {
        return false;
    }
    if caller.is_admin && caller.authorized_scopes.is_empty() {
        return true;
    }
    caller.authorized_scopes.iter().any(|raw| {
        normalize_workspace_path(raw)
            .ok()
            .is_some_and(|sc| sc != "/" && path_within_scope(&proj.scope, &sc))
    })
}
