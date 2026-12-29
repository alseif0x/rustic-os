// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Persisted Multi-Agent Task Graph Engine (`#249` WP3, `rustic-multi-agent-v1`).
//!
//! Enforces DAG cycle rejection, `MAX_TASK_DEPTH = 8`, intersection-only child authority,
//! independent writer branches, concurrent human-edit preservation, same-file conflict
//! detection, stale-review invalidation, cascading stop/expiry/revocation, reboot suspension
//! with `revived_grants == 0`, and clean resource reclamation across repeated runs.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_rbus::ActionMask;

pub use super::graph_persist::{restore_graph_after_reboot, serialize_task_graph};
pub use super::graph_types::{
    AgentRole, CascadeStopReport, GraphRebootReport, MAX_TASK_DEPTH, MULTI_AGENT_SCHEMA,
    MergeConflict, MergeResult, NewChildTaskParams, NewRootTaskParams, ResourceReclaimReport,
    ReviewVerdict, TaskAuthority, TaskNode, TaskRevisions, TaskState, WriterBranch,
};
use super::{
    MAX_GRAPH_TASKS, MultiAgentError, bounded_ma_text, validate_agent_ident,
    validate_workspace_scope,
};

/// Pure `#![no_std]` persisted parent/child multi-agent task graph (`rustic-multi-agent-v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskGraph {
    pub schema_version: String,
    pub mission_id: u64,
    pub nodes: BTreeMap<u64, TaskNode>,
    pub live_workspace: BTreeMap<String, String>,
    pub live_workspace_revision: u64,
    pub human_edited_paths: BTreeSet<String>,
}

impl TaskGraph {
    pub fn new(mission_id: u64, initial_files: BTreeMap<String, String>) -> Self {
        Self {
            schema_version: String::from(MULTI_AGENT_SCHEMA),
            mission_id,
            nodes: BTreeMap::new(),
            live_workspace: initial_files,
            live_workspace_revision: 1,
            human_edited_paths: BTreeSet::new(),
        }
    }

    /// Adds a root task (`depth = 0`) with validated concrete scopes and bounded lifetime.
    pub fn add_root_task(&mut self, params: NewRootTaskParams) -> Result<(), MultiAgentError> {
        if self.nodes.len() >= MAX_GRAPH_TASKS {
            return Err(MultiAgentError::CapacityExceeded);
        }
        if params.task_id == 0 || self.nodes.contains_key(&params.task_id) {
            return Err(MultiAgentError::DuplicateTaskId);
        }
        let actor_id = validate_agent_ident(&params.actor_id)?;
        if params.deadline_tick <= params.created_tick
            || params.grant_expires_tick <= params.created_tick
            || params.scopes.is_empty()
            || params.grant_ids.is_empty()
        {
            return Err(MultiAgentError::InvalidField);
        }
        if !params.role.max_actions().contains(params.allowed_actions) {
            return Err(MultiAgentError::RolePolicyViolation);
        }
        let mut scopes = Vec::with_capacity(params.scopes.len());
        for raw in &params.scopes {
            let norm = validate_workspace_scope(raw)?;
            if !scopes.contains(&norm) {
                scopes.push(norm);
            }
        }
        let branch = params
            .role
            .can_write_branch()
            .then(|| self.snapshot_branch(params.task_id));
        let node = TaskNode {
            task_id: params.task_id,
            parent_id: None,
            depth: 0,
            role: params.role,
            actor_id,
            title: bounded_ma_text(&params.title),
            dependencies: Vec::new(),
            revisions: TaskRevisions {
                input_revision: bounded_ma_text(&params.input_revision),
                base_revision: bounded_ma_text(&params.base_revision),
                tested_revision: None,
                branch_content_digest: None,
            },
            authority: TaskAuthority {
                grant_ids: params.grant_ids,
                scopes,
                allowed_actions: params.allowed_actions,
                expires_tick: params.grant_expires_tick,
                live: true,
            },
            created_tick: params.created_tick,
            deadline_tick: params.deadline_tick,
            retry_count: 0,
            max_retries: params.max_retries,
            state: TaskState::Pending,
            branch,
            queued_job_ids: Vec::new(),
            provider_stream_ids: Vec::new(),
            review_verdict: None,
        };
        self.nodes.insert(params.task_id, node);
        Ok(())
    }

    /// Adds a child task strictly enforcing `MAX_TASK_DEPTH = 8`, cycle rejection, and
    /// intersection-only authority derivation from parent.
    pub fn add_child_task(
        &mut self,
        params: NewChildTaskParams,
        now_tick: u64,
    ) -> Result<(), MultiAgentError> {
        if self.nodes.len() >= MAX_GRAPH_TASKS {
            return Err(MultiAgentError::CapacityExceeded);
        }
        if params.task_id == 0 || self.nodes.contains_key(&params.task_id) {
            return Err(MultiAgentError::DuplicateTaskId);
        }
        if params.task_id == params.parent_id {
            return Err(MultiAgentError::CycleDetected);
        }
        let Some(parent) = self.nodes.get(&params.parent_id) else {
            return Err(MultiAgentError::ParentNotFound);
        };
        if parent.state.is_terminal() || parent.state == TaskState::Suspended {
            return Err(MultiAgentError::TaskNotActive);
        }
        let child_depth = parent.depth.saturating_add(1);
        if child_depth > MAX_TASK_DEPTH {
            return Err(MultiAgentError::MaxDepthExceeded);
        }
        let actor_id = validate_agent_ident(&params.actor_id)?;
        if params.deadline_tick <= params.created_tick {
            return Err(MultiAgentError::DeadlineExceeded);
        }
        for &dep in &params.dependencies {
            if dep == params.task_id {
                return Err(MultiAgentError::CycleDetected);
            }
            if !self.nodes.contains_key(&dep) {
                return Err(MultiAgentError::DependencyNotFound);
            }
        }

        let authority = TaskAuthority::intersect_for_child(
            &parent.authority,
            params.role,
            &params.requested_scopes,
            params.requested_actions,
            params.requested_grant_expires_tick,
            &params.requested_grant_ids,
            now_tick,
        )?;
        let branch = params
            .role
            .can_write_branch()
            .then(|| self.snapshot_branch(params.task_id));

        let node = TaskNode {
            task_id: params.task_id,
            parent_id: Some(params.parent_id),
            depth: child_depth,
            role: params.role,
            actor_id,
            title: bounded_ma_text(&params.title),
            dependencies: params.dependencies,
            revisions: TaskRevisions {
                input_revision: bounded_ma_text(&params.input_revision),
                base_revision: bounded_ma_text(&params.base_revision),
                tested_revision: None,
                branch_content_digest: None,
            },
            authority,
            created_tick: params.created_tick,
            deadline_tick: params.deadline_tick,
            retry_count: 0,
            max_retries: params.max_retries,
            state: TaskState::Pending,
            branch,
            queued_job_ids: Vec::new(),
            provider_stream_ids: Vec::new(),
            review_verdict: None,
        };
        self.nodes.insert(params.task_id, node);
        Ok(())
    }

    /// Adds a DAG dependency `task_id -> depends_on`, rejecting any cycle fail-closed.
    pub fn add_dependency(&mut self, task_id: u64, depends_on: u64) -> Result<(), MultiAgentError> {
        if task_id == depends_on {
            return Err(MultiAgentError::CycleDetected);
        }
        if !self.nodes.contains_key(&task_id) {
            return Err(MultiAgentError::TaskNotFound);
        }
        if !self.nodes.contains_key(&depends_on) {
            return Err(MultiAgentError::DependencyNotFound);
        }
        if self.reaches(depends_on, task_id) {
            return Err(MultiAgentError::CycleDetected);
        }
        if let Some(node) = self.nodes.get_mut(&task_id)
            && !node.dependencies.contains(&depends_on)
        {
            node.dependencies.push(depends_on);
        }
        Ok(())
    }

    /// Starts a pending task once dependencies are completed and authority/deadline are valid.
    pub fn start_task(&mut self, task_id: u64, now_tick: u64) -> Result<(), MultiAgentError> {
        let deps = {
            let Some(node) = self.nodes.get(&task_id) else {
                return Err(MultiAgentError::TaskNotFound);
            };
            if node.state == TaskState::Suspended {
                return Err(MultiAgentError::TaskSuspendedAfterReboot);
            }
            if node.state != TaskState::Pending {
                return Err(MultiAgentError::InvalidTransition);
            }
            if !node.authority.live || node.authority.grant_ids.is_empty() {
                return Err(MultiAgentError::ReauthorizationRequired);
            }
            if now_tick >= node.deadline_tick || now_tick >= node.authority.expires_tick {
                return Err(MultiAgentError::DeadlineExceeded);
            }
            node.dependencies.clone()
        };
        for dep in deps {
            let dep_done = self
                .nodes
                .get(&dep)
                .is_some_and(|d| d.state == TaskState::Completed);
            if !dep_done {
                return Err(MultiAgentError::DependencyNotSatisfied);
            }
        }
        if let Some(node) = self.nodes.get_mut(&task_id) {
            node.state = TaskState::Running;
        }
        Ok(())
    }

    /// Attaches a queued job ID and/or provider stream ID to `task_id` for cascade cleanup.
    pub fn attach_runtime_handles(
        &mut self,
        task_id: u64,
        queued_job_id: Option<&str>,
        provider_stream_id: Option<u64>,
    ) -> Result<(), MultiAgentError> {
        let Some(node) = self.nodes.get_mut(&task_id) else {
            return Err(MultiAgentError::TaskNotFound);
        };
        if node.state.is_terminal() {
            return Err(MultiAgentError::TaskNotActive);
        }
        if let Some(jid) = queued_job_id
            && !node.queued_job_ids.iter().any(|x| x == jid)
        {
            node.queued_job_ids.push(String::from(jid));
        }
        if let Some(sid) = provider_stream_id
            && !node.provider_stream_ids.contains(&sid)
        {
            node.provider_stream_ids.push(sid);
        }
        Ok(())
    }

    /// Writes a file strictly inside a `Worker`'s isolated branch and invalidates prior reviews.
    pub fn write_in_branch(
        &mut self,
        task_id: u64,
        raw_path: &str,
        content: &str,
        now_tick: u64,
    ) -> Result<String, MultiAgentError> {
        let path = validate_workspace_scope(raw_path)?;
        let Some(node) = self.nodes.get_mut(&task_id) else {
            return Err(MultiAgentError::TaskNotFound);
        };
        if node.state == TaskState::Suspended {
            return Err(MultiAgentError::TaskSuspendedAfterReboot);
        }
        if node.state != TaskState::Running && node.state != TaskState::WaitingReview {
            return Err(MultiAgentError::TaskNotActive);
        }
        if !node.role.can_write_branch() {
            return Err(if node.role == AgentRole::ReadOnlyReviewer {
                MultiAgentError::ReadOnlyRoleCannotWrite
            } else {
                MultiAgentError::RolePolicyViolation
            });
        }
        if !node.authority.live || node.authority.grant_ids.is_empty() {
            return Err(MultiAgentError::ReauthorizationRequired);
        }
        if now_tick >= node.deadline_tick || now_tick >= node.authority.expires_tick {
            node.state = TaskState::TimedOut;
            return Err(MultiAgentError::DeadlineExceeded);
        }
        if !node.authority.allows_path(&path)
            || !node.authority.allowed_actions.contains(ActionMask::WRITE)
        {
            return Err(MultiAgentError::ScopeNotSubset);
        }

        let Some(ref mut branch) = node.branch else {
            return Err(MultiAgentError::RolePolicyViolation);
        };
        branch.edits.insert(path, String::from(content));
        let digest = branch.content_digest_hex();
        node.revisions.branch_content_digest = Some(digest.clone());
        if let Some(ref mut verdict) = node.review_verdict {
            verdict.stale = true;
        }
        Ok(digest)
    }

    /// Records a concurrent human edit directly in the live workspace without mutating branches.
    pub fn record_human_live_edit(
        &mut self,
        raw_path: &str,
        content: &str,
    ) -> Result<u64, MultiAgentError> {
        let path = validate_workspace_scope(raw_path)?;
        self.live_workspace
            .insert(path.clone(), String::from(content));
        self.human_edited_paths.insert(path);
        self.live_workspace_revision = self.live_workspace_revision.saturating_add(1);
        Ok(self.live_workspace_revision)
    }

    /// Records a verified test revision on a worker task and moves it to `WaitingReview`.
    pub fn record_tested_revision(
        &mut self,
        task_id: u64,
        tested_revision: &str,
    ) -> Result<(), MultiAgentError> {
        let Some(node) = self.nodes.get_mut(&task_id) else {
            return Err(MultiAgentError::TaskNotFound);
        };
        if node.state != TaskState::Running && node.state != TaskState::WaitingReview {
            return Err(MultiAgentError::TaskNotActive);
        }
        node.revisions.tested_revision = Some(bounded_ma_text(tested_revision));
        node.state = TaskState::WaitingReview;
        Ok(())
    }

    /// Submits a read-only review verdict pinned to the target's tested revision & content digest.
    pub fn submit_review(
        &mut self,
        review_task_id: u64,
        target_task_id: u64,
        approved: bool,
        notes: &str,
        now_tick: u64,
    ) -> Result<ReviewVerdict, MultiAgentError> {
        if review_task_id == target_task_id {
            return Err(MultiAgentError::SelfApprovalForbidden);
        }
        let (reviewer_actor, reviewer_live, reviewer_exp) = {
            let Some(rev) = self.nodes.get(&review_task_id) else {
                return Err(MultiAgentError::TaskNotFound);
            };
            if !rev.role.can_review() {
                return Err(MultiAgentError::RolePolicyViolation);
            }
            (
                rev.actor_id.clone(),
                rev.authority.live,
                rev.authority.expires_tick,
            )
        };
        if !reviewer_live {
            return Err(MultiAgentError::ReauthorizationRequired);
        }
        if now_tick >= reviewer_exp {
            return Err(MultiAgentError::DeadlineExceeded);
        }

        let verdict = {
            let Some(target) = self.nodes.get_mut(&target_task_id) else {
                return Err(MultiAgentError::TaskNotFound);
            };
            if target.actor_id == reviewer_actor {
                return Err(MultiAgentError::SelfApprovalForbidden);
            }
            let Some(ref tested_rev) = target.revisions.tested_revision else {
                return Err(MultiAgentError::InvalidTransition);
            };
            let Some(ref branch) = target.branch else {
                return Err(MultiAgentError::InvalidTransition);
            };
            let current_digest = branch.content_digest_hex();
            let v = ReviewVerdict {
                review_task_id,
                target_task_id,
                reviewer_actor,
                reviewed_revision: tested_rev.clone(),
                reviewed_content_digest: current_digest,
                approved,
                notes: bounded_ma_text(notes),
                issued_tick: now_tick,
                stale: false,
            };
            target.review_verdict = Some(v.clone());
            v
        };

        if let Some(rev) = self.nodes.get_mut(&review_task_id) {
            rev.state = TaskState::Completed;
        }
        Ok(verdict)
    }

    /// Surfaces same-file conflicts between two independent worker branches before merge.
    pub fn detect_worker_branch_conflicts(&self, task_a: u64, task_b: u64) -> Vec<MergeConflict> {
        let (Some(a), Some(b)) = (
            self.nodes.get(&task_a).and_then(|n| n.branch.as_ref()),
            self.nodes.get(&task_b).and_then(|n| n.branch.as_ref()),
        ) else {
            return Vec::new();
        };
        a.edits
            .keys()
            .filter(|path| b.edits.contains_key(*path))
            .map(|path| MergeConflict {
                path: path.clone(),
                task_a,
                task_b: Some(task_b),
                human_concurrent_edit: false,
                reason: String::from("two worker branches modified the same file"),
            })
            .collect()
    }

    /// Atomically merges an approved, non-stale worker branch while preserving concurrent human
    /// edits on unrelated files and rejecting same-file conflicts.
    pub fn merge_worker_branch(
        &mut self,
        task_id: u64,
        now_tick: u64,
    ) -> Result<MergeResult, MultiAgentError> {
        let (edits, base_files) = {
            let Some(node) = self.nodes.get(&task_id) else {
                return Err(MultiAgentError::TaskNotFound);
            };
            if node.state == TaskState::Suspended {
                return Err(MultiAgentError::TaskSuspendedAfterReboot);
            }
            if !node.authority.live || node.authority.grant_ids.is_empty() {
                return Err(MultiAgentError::ReauthorizationRequired);
            }
            if now_tick >= node.deadline_tick || now_tick >= node.authority.expires_tick {
                return Err(MultiAgentError::DeadlineExceeded);
            }
            let Some(ref verdict) = node.review_verdict else {
                return Err(MultiAgentError::ReviewRequiredBeforeMerge);
            };
            if !verdict.approved {
                return Err(MultiAgentError::ReviewRequiredBeforeMerge);
            }
            let Some(ref branch) = node.branch else {
                return Err(MultiAgentError::InvalidTransition);
            };
            let live_digest = branch.content_digest_hex();
            if verdict.stale
                || verdict.reviewed_content_digest != live_digest
                || node.revisions.tested_revision.as_deref()
                    != Some(verdict.reviewed_revision.as_str())
            {
                return Err(MultiAgentError::StaleReviewContentDrift);
            }
            (branch.edits.clone(), branch.base_files.clone())
        };

        for path in edits.keys() {
            if base_files.get(path) != self.live_workspace.get(path) {
                if let Some(node) = self.nodes.get_mut(&task_id) {
                    node.state = TaskState::ConflictPaused;
                }
                return Err(MultiAgentError::ConcurrentFileConflict);
            }
        }

        let mut merged_paths = Vec::with_capacity(edits.len());
        for (path, content) in edits {
            self.live_workspace.insert(path.clone(), content);
            merged_paths.push(path);
        }
        self.live_workspace_revision = self.live_workspace_revision.saturating_add(1);

        let preserved_human_edits: Vec<String> = self
            .human_edited_paths
            .iter()
            .filter(|p| !merged_paths.contains(*p))
            .cloned()
            .collect();

        if let Some(node) = self.nodes.get_mut(&task_id) {
            node.state = TaskState::Completed;
        }
        Ok(MergeResult {
            merged_paths,
            preserved_human_edits,
            new_live_revision: self.live_workspace_revision,
        })
    }

    /// Retries a failed/paused task within `max_retries` and deadline bounds.
    pub fn retry_task(&mut self, task_id: u64, now_tick: u64) -> Result<u32, MultiAgentError> {
        let Some(node) = self.nodes.get_mut(&task_id) else {
            return Err(MultiAgentError::TaskNotFound);
        };
        if node.state == TaskState::Suspended {
            return Err(MultiAgentError::TaskSuspendedAfterReboot);
        }
        if now_tick >= node.deadline_tick || now_tick >= node.authority.expires_tick {
            node.state = TaskState::TimedOut;
            return Err(MultiAgentError::DeadlineExceeded);
        }
        if node.retry_count >= node.max_retries {
            node.state = TaskState::Failed;
            return Err(MultiAgentError::RetryLimitExceeded);
        }
        node.retry_count = node.retry_count.saturating_add(1);
        node.state = TaskState::Running;
        Ok(node.retry_count)
    }

    /// Cascades stop (`Cancelled`), revocation (`Revoked`), or expiry (`TimedOut`) to
    /// `root_task_id` and every descendant, cancelling queued jobs and provider streams.
    pub fn cascade_terminate(
        &mut self,
        root_task_id: u64,
        terminal_state: TaskState,
    ) -> Result<CascadeStopReport, MultiAgentError> {
        if !self.nodes.contains_key(&root_task_id) {
            return Err(MultiAgentError::TaskNotFound);
        }
        let target_ids = self.collect_subtree(root_task_id);
        let mut report = CascadeStopReport::default();
        for tid in target_ids {
            if let Some(node) = self.nodes.get_mut(&tid) {
                if !node.state.is_terminal() {
                    node.state = terminal_state;
                    report.stopped_task_ids.push(tid);
                }
                report.revoked_grant_count = report
                    .revoked_grant_count
                    .saturating_add(node.authority.grant_ids.len());
                node.authority.grant_ids.clear();
                node.authority.live = false;
                report
                    .cancelled_queued_jobs
                    .append(&mut node.queued_job_ids);
                report
                    .cancelled_provider_streams
                    .append(&mut node.provider_stream_ids);
            }
        }
        Ok(report)
    }

    /// Cascades expiration to any task whose deadline or grant TTL has elapsed and all descendants.
    pub fn cascade_expiry(&mut self, now_tick: u64) -> CascadeStopReport {
        let expired_roots: Vec<u64> = self
            .nodes
            .values()
            .filter(|n| {
                !n.state.is_terminal()
                    && (now_tick >= n.deadline_tick || now_tick >= n.authority.expires_tick)
            })
            .map(|n| n.task_id)
            .collect();
        let mut combined = CascadeStopReport::default();
        for root in expired_roots {
            if let Ok(mut sub) = self.cascade_terminate(root, TaskState::TimedOut) {
                for id in sub.stopped_task_ids {
                    if !combined.stopped_task_ids.contains(&id) {
                        combined.stopped_task_ids.push(id);
                    }
                }
                combined
                    .cancelled_queued_jobs
                    .append(&mut sub.cancelled_queued_jobs);
                combined
                    .cancelled_provider_streams
                    .append(&mut sub.cancelled_provider_streams);
                combined.revoked_grant_count = combined
                    .revoked_grant_count
                    .saturating_add(sub.revoked_grant_count);
            }
        }
        combined
    }

    /// Explicitly reauthorizes a reboot-suspended task with fresh live grants.
    pub fn reauthorize_task(
        &mut self,
        task_id: u64,
        new_grant_ids: Vec<u64>,
        new_expires_tick: u64,
        now_tick: u64,
    ) -> Result<(), MultiAgentError> {
        if new_grant_ids.is_empty() || new_expires_tick <= now_tick {
            return Err(MultiAgentError::InvalidField);
        }
        let parent_exp = {
            let Some(node) = self.nodes.get(&task_id) else {
                return Err(MultiAgentError::TaskNotFound);
            };
            if node.state != TaskState::Suspended {
                return Err(MultiAgentError::InvalidTransition);
            }
            node.parent_id
                .and_then(|pid| self.nodes.get(&pid))
                .map(|p| (p.authority.live, p.authority.expires_tick))
        };
        if let Some((parent_live, pexp)) = parent_exp {
            if !parent_live {
                return Err(MultiAgentError::ReauthorizationRequired);
            }
            if new_expires_tick > pexp {
                return Err(MultiAgentError::ExpiryExceedsParent);
            }
        }
        if let Some(node) = self.nodes.get_mut(&task_id) {
            node.authority.grant_ids = new_grant_ids;
            node.authority.expires_tick = new_expires_tick;
            node.authority.live = true;
            node.state = TaskState::Pending;
        }
        Ok(())
    }

    /// Reclaims isolated writer branches and runtime handles from terminal tasks across runs.
    pub fn reclaim_completed_resources(&mut self) -> ResourceReclaimReport {
        let mut report = ResourceReclaimReport::default();
        for node in self.nodes.values_mut() {
            if node.state.is_terminal() {
                if node.branch.take().is_some() {
                    report.reclaimed_branches += 1;
                }
                report.reclaimed_queued_jobs += node.queued_job_ids.len();
                node.queued_job_ids.clear();
                report.reclaimed_streams += node.provider_stream_ids.len();
                node.provider_stream_ids.clear();
            } else {
                if node.branch.is_some() {
                    report.remaining_active_branches += 1;
                }
                report.remaining_queued_jobs += node.queued_job_ids.len();
            }
        }
        report
    }

    fn snapshot_branch(&self, task_id: u64) -> WriterBranch {
        WriterBranch {
            branch_id: format!("m{}-t{task_id}", self.mission_id),
            task_id,
            base_files: self.live_workspace.clone(),
            edits: BTreeMap::new(),
        }
    }

    fn reaches(&self, start: u64, target: u64) -> bool {
        let mut visited = BTreeSet::new();
        let mut queue = VecDeque::new();
        queue.push_back(start);
        while let Some(cur) = queue.pop_front() {
            if cur == target {
                return true;
            }
            if !visited.insert(cur) {
                continue;
            }
            if let Some(node) = self.nodes.get(&cur) {
                for &dep in &node.dependencies {
                    queue.push_back(dep);
                }
                if let Some(pid) = node.parent_id {
                    queue.push_back(pid);
                }
            }
        }
        false
    }

    fn collect_subtree(&self, root_id: u64) -> Vec<u64> {
        let mut result = Vec::new();
        let mut queue = VecDeque::new();
        queue.push_back(root_id);
        while let Some(cur) = queue.pop_front() {
            if result.contains(&cur) {
                continue;
            }
            result.push(cur);
            for node in self.nodes.values() {
                if node.parent_id == Some(cur) {
                    queue.push_back(node.task_id);
                }
            }
        }
        result
    }
}
