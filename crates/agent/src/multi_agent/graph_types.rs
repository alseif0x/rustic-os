// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Types & Authority Intersection Rules for [`super::graph::TaskGraph`]
//! (`#249` WP3, `rustic-multi-agent-v1`).

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_crypto::sha256;
use rustic_rbus::ActionMask;

use crate::approval::hex_encode_digest;
use crate::mission::path_within_scope;

use super::{MultiAgentError, validate_workspace_scope};

/// Canonical versioned schema identifier for persisted multi-agent task graphs.
pub const MULTI_AGENT_SCHEMA: &str = "rustic-multi-agent-v1";
/// Hard depth limit for nested parent/child task trees (`root = 0 ..= 8`).
pub const MAX_TASK_DEPTH: usize = 8;

/// Role assigned to a node inside a [`super::graph::TaskGraph`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AgentRole {
    /// Decomposes objectives and delegates narrower authority to children; cannot write files directly.
    Planner,
    /// Executes bounded edits inside an isolated writer branch; cannot self-approve.
    Worker,
    /// Strictly read-only reviewer inspecting tested revisions; cannot write or self-approve.
    ReadOnlyReviewer,
}

impl AgentRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Planner => "planner",
            Self::Worker => "worker",
            Self::ReadOnlyReviewer => "read_only_reviewer",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "planner" => Some(Self::Planner),
            "worker" => Some(Self::Worker),
            "read_only_reviewer" | "reviewer" => Some(Self::ReadOnlyReviewer),
            _ => None,
        }
    }

    /// Maximum `ADR-0002` action mask permitted by role policy (delegatable envelope for Planner,
    /// operational execution for Worker, strictly read-only for ReadOnlyReviewer).
    pub const fn max_actions(self) -> ActionMask {
        match self {
            Self::Planner | Self::Worker => ActionMask::DISCOVER
                .union(ActionMask::READ)
                .union(ActionMask::WRITE)
                .union(ActionMask::CREATE)
                .union(ActionMask::EXEC),
            Self::ReadOnlyReviewer => ActionMask::DISCOVER.union(ActionMask::READ),
        }
    }

    /// Only `Worker` nodes may directly mutate an isolated writer branch.
    pub const fn can_write_branch(self) -> bool {
        matches!(self, Self::Worker)
    }

    /// Only `ReadOnlyReviewer` nodes may submit review verdicts.
    pub const fn can_review(self) -> bool {
        matches!(self, Self::ReadOnlyReviewer)
    }
}

/// Lifecycle state of a [`TaskNode`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TaskState {
    Pending,
    Running,
    WaitingReview,
    Suspended,
    ConflictPaused,
    Completed,
    Failed,
    Cancelled,
    TimedOut,
    Revoked,
}

impl TaskState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::WaitingReview => "waiting_review",
            Self::Suspended => "suspended",
            Self::ConflictPaused => "conflict_paused",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::TimedOut => "timed_out",
            Self::Revoked => "revoked",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "pending" => Some(Self::Pending),
            "running" => Some(Self::Running),
            "waiting_review" => Some(Self::WaitingReview),
            "suspended" => Some(Self::Suspended),
            "conflict_paused" => Some(Self::ConflictPaused),
            "completed" => Some(Self::Completed),
            "failed" => Some(Self::Failed),
            "cancelled" => Some(Self::Cancelled),
            "timed_out" => Some(Self::TimedOut),
            "revoked" => Some(Self::Revoked),
            _ => None,
        }
    }

    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Failed | Self::Cancelled | Self::TimedOut | Self::Revoked
        )
    }
}

/// Narrowing-only delegated authority attached to a task node (`ADR-0002`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskAuthority {
    /// Live runtime grant IDs (strictly cleared on reboot -> `revived_grants == 0`).
    pub grant_ids: Vec<u64>,
    pub scopes: Vec<String>,
    pub allowed_actions: ActionMask,
    pub expires_tick: u64,
    pub live: bool,
}

impl TaskAuthority {
    /// Derives child authority strictly as the intersection of parent authority, role policy,
    /// and task scope, guaranteeing `child.expires_tick <= parent.expires_tick`.
    pub fn intersect_for_child(
        parent: &Self,
        role: AgentRole,
        requested_scopes: &[String],
        requested_actions: ActionMask,
        requested_expires_tick: u64,
        requested_grant_ids: &[u64],
        now_tick: u64,
    ) -> Result<Self, MultiAgentError> {
        if !parent.live || parent.grant_ids.is_empty() {
            return Err(MultiAgentError::ReauthorizationRequired);
        }
        if now_tick >= parent.expires_tick {
            return Err(MultiAgentError::DeadlineExceeded);
        }
        if requested_expires_tick > parent.expires_tick {
            return Err(MultiAgentError::ExpiryExceedsParent);
        }
        if requested_expires_tick <= now_tick {
            return Err(MultiAgentError::DeadlineExceeded);
        }
        if requested_scopes.is_empty() {
            return Err(MultiAgentError::ScopeNotSubset);
        }

        let mut normalized_scopes = Vec::with_capacity(requested_scopes.len());
        for raw in requested_scopes {
            let norm = validate_workspace_scope(raw)?;
            if !parent.scopes.iter().any(|ps| path_within_scope(&norm, ps)) {
                return Err(MultiAgentError::ScopeNotSubset);
            }
            if !normalized_scopes.contains(&norm) {
                normalized_scopes.push(norm);
            }
        }

        let write_bits = ActionMask::WRITE
            .union(ActionMask::CREATE)
            .union(ActionMask::DELETE);
        if role == AgentRole::ReadOnlyReviewer
            && !requested_actions.intersection(write_bits).is_empty()
        {
            return Err(MultiAgentError::ReadOnlyRoleCannotWrite);
        }
        if !role.max_actions().contains(requested_actions) {
            return Err(MultiAgentError::RolePolicyViolation);
        }
        if !parent.allowed_actions.contains(requested_actions) {
            return Err(MultiAgentError::AuthorityExceedsParent);
        }

        let effective_actions = parent
            .allowed_actions
            .intersection(role.max_actions())
            .intersection(requested_actions);
        if effective_actions.is_empty() {
            return Err(MultiAgentError::AuthorityExceedsParent);
        }

        let mut intersected_grants = Vec::new();
        for &gid in requested_grant_ids {
            if parent.grant_ids.contains(&gid) && !intersected_grants.contains(&gid) {
                intersected_grants.push(gid);
            }
        }
        if intersected_grants.is_empty() {
            return Err(MultiAgentError::AuthorityExceedsParent);
        }

        Ok(Self {
            grant_ids: intersected_grants,
            scopes: normalized_scopes,
            allowed_actions: effective_actions,
            expires_tick: requested_expires_tick.min(parent.expires_tick),
            live: true,
        })
    }

    pub fn allows_path(&self, path: &str) -> bool {
        self.scopes.iter().any(|s| path_within_scope(path, s))
    }
}

/// Revision pins tracked across planning, writing, testing, and review.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskRevisions {
    pub input_revision: String,
    pub base_revision: String,
    pub tested_revision: Option<String>,
    pub branch_content_digest: Option<String>,
}

/// Isolated writer branch owned by a `Worker` task (never mutates live workspace directly).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriterBranch {
    pub branch_id: String,
    pub task_id: u64,
    pub base_files: BTreeMap<String, String>,
    pub edits: BTreeMap<String, String>,
}

impl WriterBranch {
    /// Deterministic SHA-256 over all edited paths and contents in this branch.
    pub fn content_digest_hex(&self) -> String {
        let mut canonical = String::new();
        let _ = writeln!(canonical, "{MULTI_AGENT_SCHEMA}\nbranch={}", self.branch_id);
        for (path, content) in &self.edits {
            let _ = writeln!(canonical, "file={path} len={}\n{content}", content.len());
        }
        hex_encode_digest(&sha256(canonical.as_bytes()))
    }
}

/// Immutable review verdict pinned to a tested revision and exact branch content digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewVerdict {
    pub review_task_id: u64,
    pub target_task_id: u64,
    pub reviewer_actor: String,
    pub reviewed_revision: String,
    pub reviewed_content_digest: String,
    pub approved: bool,
    pub notes: String,
    pub issued_tick: u64,
    pub stale: bool,
}

/// Conflict record surfaced when two workers or a concurrent human edit touch the same file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeConflict {
    pub path: String,
    pub task_a: u64,
    pub task_b: Option<u64>,
    pub human_concurrent_edit: bool,
    pub reason: String,
}

/// Outcome of merging an approved, non-stale worker branch into the live workspace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeResult {
    pub merged_paths: Vec<String>,
    pub preserved_human_edits: Vec<String>,
    pub new_live_revision: u64,
}

/// Report produced by cascading stop, expiry, or revocation across a subtree.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CascadeStopReport {
    pub stopped_task_ids: Vec<u64>,
    pub cancelled_queued_jobs: Vec<String>,
    pub cancelled_provider_streams: Vec<u64>,
    pub revoked_grant_count: usize,
}

/// Report returned when restoring a persisted task graph after reboot (`revived_grants == 0`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GraphRebootReport {
    pub restored_task_count: usize,
    pub suspended_task_ids: Vec<u64>,
    /// Structural invariant (`ADR-0002`): ALWAYS `0` across reboot.
    pub revived_grants: usize,
    pub requires_reauthorization: bool,
}

/// Report returned by [`super::graph::TaskGraph::reclaim_completed_resources`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResourceReclaimReport {
    pub reclaimed_branches: usize,
    pub reclaimed_queued_jobs: usize,
    pub reclaimed_streams: usize,
    pub remaining_active_branches: usize,
    pub remaining_queued_jobs: usize,
}

/// Input parameters for creating a root task in [`super::graph::TaskGraph`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewRootTaskParams {
    pub task_id: u64,
    pub role: AgentRole,
    pub actor_id: String,
    pub title: String,
    pub input_revision: String,
    pub base_revision: String,
    pub scopes: Vec<String>,
    pub allowed_actions: ActionMask,
    pub grant_ids: Vec<u64>,
    pub created_tick: u64,
    pub deadline_tick: u64,
    pub grant_expires_tick: u64,
    pub max_retries: u32,
}

/// Input parameters for creating a narrowed child task in [`super::graph::TaskGraph`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewChildTaskParams {
    pub task_id: u64,
    pub parent_id: u64,
    pub role: AgentRole,
    pub actor_id: String,
    pub title: String,
    pub dependencies: Vec<u64>,
    pub input_revision: String,
    pub base_revision: String,
    pub requested_scopes: Vec<String>,
    pub requested_actions: ActionMask,
    pub requested_grant_ids: Vec<u64>,
    pub created_tick: u64,
    pub deadline_tick: u64,
    pub requested_grant_expires_tick: u64,
    pub max_retries: u32,
}

/// Persisted node in a multi-agent [`super::graph::TaskGraph`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskNode {
    pub task_id: u64,
    pub parent_id: Option<u64>,
    pub depth: usize,
    pub role: AgentRole,
    pub actor_id: String,
    pub title: String,
    pub dependencies: Vec<u64>,
    pub revisions: TaskRevisions,
    pub authority: TaskAuthority,
    pub created_tick: u64,
    pub deadline_tick: u64,
    pub retry_count: u32,
    pub max_retries: u32,
    pub state: TaskState,
    pub branch: Option<WriterBranch>,
    pub queued_job_ids: Vec<String>,
    pub provider_stream_ids: Vec<u64>,
    pub review_verdict: Option<ReviewVerdict>,
}
