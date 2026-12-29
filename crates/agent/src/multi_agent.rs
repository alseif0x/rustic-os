// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Multi-Agent Persisted Task Graph (`rustic-multi-agent-v1`, `#249` WP3),
//! Inspectable Scoped Memory (`rustic-memory-v1`, WP4), and Event-Driven Automation
//! (`rustic-automation-v1`, WP5).
//!
//! Architectural invariants (`ADR-0002`, `ADR-0005`, `ADR-0007`):
//! - **Intersection-only delegation:** Every child task authority is strictly the intersection
//!   of parent authority, role policy (`Planner`, `Worker`, `ReadOnlyReviewer`), and task scope
//!   with `child.expires_tick <= parent.expires_tick` and structural anti-self-approval.
//! - **Zero revived grants across reboot:** Both persisted task graphs and persisted automation
//!   rules restore with `revived_grants == 0`, suspending active work until fresh authorization.
//! - **Untrusted memory invariant:** Live ACL filtering executes BEFORE retrieval & ranking,
//!   `retrieved_text_cannot_grant_authority == true`, prompt injection never grants tools or
//!   changes policy, and `forget` persists across reboot and full index rebuild.
//! - **Safe automation boundaries:** Bounded queues, event deduplication, write debouncing,
//!   anti-self-trigger loop guard, idempotency keys, and uncertain external effect reconciliation.

pub mod automation;
mod automation_persist;
mod automation_types;
pub mod graph;
mod graph_persist;
mod graph_types;
pub mod memory;

use alloc::string::String;

use rustic_rbus::{RBusError, normalize_workspace_path};

use crate::continuum_privacy::is_hard_excluded_path;
use crate::intent::is_coarse_tier_token;

pub use automation::{
    AUTOMATION_SCHEMA, AutomationEngine, AutomationEnvironment, AutomationEvent,
    AutomationEventSource, AutomationGrant, AutomationRebootReport, AutomationResourceLimits,
    AutomationRule, AutomationRunOutcome, AutomationRunRecord, AutomationSchedule,
    ConfirmationRequirement, ExternalEffectStatus, MissedSchedulePolicy, PilotWorkflowKind,
    restore_automation_after_reboot, serialize_automation_rules,
};
pub use graph::{
    AgentRole, CascadeStopReport, GraphRebootReport, MAX_TASK_DEPTH, MULTI_AGENT_SCHEMA,
    MergeConflict, MergeResult, NewChildTaskParams, NewRootTaskParams, ResourceReclaimReport,
    ReviewVerdict, TaskAuthority, TaskGraph, TaskNode, TaskRevisions, TaskState, WriterBranch,
    restore_graph_after_reboot, serialize_task_graph,
};
pub use memory::{
    MEMORY_SCHEMA, MemoryCallerContext, MemoryQuery, MemoryQueryResult, MemoryRecord,
    MemoryRetention, MemoryScope, MemorySensitivity, MemoryStore, NewMemoryParams,
    RETRIEVED_TEXT_CANNOT_GRANT_AUTHORITY, RetrievedMemoryItem, restore_memory_after_reboot,
    serialize_memory_store,
};

/// Maximum UTF-8 byte length for bounded multi-agent metadata strings.
pub const MAX_MULTI_AGENT_TEXT_LEN: usize = 256;
/// Maximum persisted tasks in a single [`TaskGraph`].
pub const MAX_GRAPH_TASKS: usize = 256;
/// Maximum retained memory records in a [`MemoryStore`].
pub const MAX_MEMORY_RECORDS: usize = 512;
/// Maximum retained automation rules in an [`AutomationEngine`].
pub const MAX_AUTOMATION_RULES: usize = 128;
/// Default bounded event queue capacity in an [`AutomationEngine`].
pub const DEFAULT_AUTOMATION_QUEUE_CAP: usize = 64;

/// Unified fail-closed error codes across task graph, scoped memory, and automation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MultiAgentError {
    InvalidSchemaVersion,
    InvalidField,
    CoarseTierForbidden,
    ProtectedPathForbidden,
    TaskNotFound,
    DuplicateTaskId,
    ParentNotFound,
    DependencyNotFound,
    DependencyNotSatisfied,
    CycleDetected,
    MaxDepthExceeded,
    AuthorityExceedsParent,
    ExpiryExceedsParent,
    RolePolicyViolation,
    ScopeNotSubset,
    SelfApprovalForbidden,
    ReadOnlyRoleCannotWrite,
    ConcurrentFileConflict,
    StaleReviewContentDrift,
    ReviewRequiredBeforeMerge,
    DeadlineExceeded,
    RetryLimitExceeded,
    TaskNotActive,
    TaskSuspendedAfterReboot,
    ReauthorizationRequired,
    InvalidTransition,
    MemoryNotFound,
    DuplicateMemoryId,
    CrossProjectSharingDenied,
    AclDenied,
    UntrustedMemoryCannotGrantAuthority,
    SourceRevoked,
    MemoryForgotten,
    RetentionExpired,
    SensitivityBlocked,
    RuleNotFound,
    DuplicateRuleId,
    QueueFull,
    SelfTriggerLoopBlocked,
    RulePaused,
    RuleExpired,
    RuleNotAuthorizedAfterReboot,
    ConfirmationRequired,
    ResourceLimitExceeded,
    OfflineBlocked,
    SessionLockedBlocked,
    DuplicateIdempotencyKey,
    UncertainEffectReconciliationRequired,
    ExternalTransmissionForbidden,
    OriginalFileMutationForbidden,
    ParseError,
    CapacityExceeded,
}

impl MultiAgentError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidSchemaVersion => "ma_invalid_schema_version",
            Self::InvalidField => "ma_invalid_field",
            Self::CoarseTierForbidden => "ma_coarse_tier_forbidden",
            Self::ProtectedPathForbidden => "ma_protected_path_forbidden",
            Self::TaskNotFound => "ma_task_not_found",
            Self::DuplicateTaskId => "ma_duplicate_task_id",
            Self::ParentNotFound => "ma_parent_not_found",
            Self::DependencyNotFound => "ma_dependency_not_found",
            Self::DependencyNotSatisfied => "ma_dependency_not_satisfied",
            Self::CycleDetected => "ma_cycle_detected",
            Self::MaxDepthExceeded => "ma_max_depth_exceeded",
            Self::AuthorityExceedsParent => "ma_authority_exceeds_parent",
            Self::ExpiryExceedsParent => "ma_expiry_exceeds_parent",
            Self::RolePolicyViolation => "ma_role_policy_violation",
            Self::ScopeNotSubset => "ma_scope_not_subset",
            Self::SelfApprovalForbidden => "ma_self_approval_forbidden",
            Self::ReadOnlyRoleCannotWrite => "ma_read_only_role_cannot_write",
            Self::ConcurrentFileConflict => "ma_concurrent_file_conflict",
            Self::StaleReviewContentDrift => "ma_stale_review_content_drift",
            Self::ReviewRequiredBeforeMerge => "ma_review_required_before_merge",
            Self::DeadlineExceeded => "ma_deadline_exceeded",
            Self::RetryLimitExceeded => "ma_retry_limit_exceeded",
            Self::TaskNotActive => "ma_task_not_active",
            Self::TaskSuspendedAfterReboot => "ma_task_suspended_after_reboot",
            Self::ReauthorizationRequired => "ma_reauthorization_required",
            Self::InvalidTransition => "ma_invalid_transition",
            Self::MemoryNotFound => "ma_memory_not_found",
            Self::DuplicateMemoryId => "ma_duplicate_memory_id",
            Self::CrossProjectSharingDenied => "ma_cross_project_sharing_denied",
            Self::AclDenied => "ma_acl_denied",
            Self::UntrustedMemoryCannotGrantAuthority => {
                "ma_untrusted_memory_cannot_grant_authority"
            }
            Self::SourceRevoked => "ma_source_revoked",
            Self::MemoryForgotten => "ma_memory_forgotten",
            Self::RetentionExpired => "ma_retention_expired",
            Self::SensitivityBlocked => "ma_sensitivity_blocked",
            Self::RuleNotFound => "ma_rule_not_found",
            Self::DuplicateRuleId => "ma_duplicate_rule_id",
            Self::QueueFull => "ma_queue_full",
            Self::SelfTriggerLoopBlocked => "ma_self_trigger_loop_blocked",
            Self::RulePaused => "ma_rule_paused",
            Self::RuleExpired => "ma_rule_expired",
            Self::RuleNotAuthorizedAfterReboot => "ma_rule_not_authorized_after_reboot",
            Self::ConfirmationRequired => "ma_confirmation_required",
            Self::ResourceLimitExceeded => "ma_resource_limit_exceeded",
            Self::OfflineBlocked => "ma_offline_blocked",
            Self::SessionLockedBlocked => "ma_session_locked_blocked",
            Self::DuplicateIdempotencyKey => "ma_duplicate_idempotency_key",
            Self::UncertainEffectReconciliationRequired => {
                "ma_uncertain_effect_reconciliation_required"
            }
            Self::ExternalTransmissionForbidden => "ma_external_transmission_forbidden",
            Self::OriginalFileMutationForbidden => "ma_original_file_mutation_forbidden",
            Self::ParseError => "ma_parse_error",
            Self::CapacityExceeded => "ma_capacity_exceeded",
        }
    }

    pub const fn rbus_error(self) -> RBusError {
        match self {
            Self::TaskNotFound
            | Self::ParentNotFound
            | Self::DependencyNotFound
            | Self::MemoryNotFound
            | Self::RuleNotFound => RBusError::NotFound,
            Self::CoarseTierForbidden
            | Self::ProtectedPathForbidden
            | Self::AuthorityExceedsParent
            | Self::ExpiryExceedsParent
            | Self::RolePolicyViolation
            | Self::ScopeNotSubset
            | Self::SelfApprovalForbidden
            | Self::ReadOnlyRoleCannotWrite
            | Self::ReviewRequiredBeforeMerge
            | Self::TaskSuspendedAfterReboot
            | Self::ReauthorizationRequired
            | Self::CrossProjectSharingDenied
            | Self::AclDenied
            | Self::UntrustedMemoryCannotGrantAuthority
            | Self::SourceRevoked
            | Self::MemoryForgotten
            | Self::SensitivityBlocked
            | Self::SelfTriggerLoopBlocked
            | Self::RuleNotAuthorizedAfterReboot
            | Self::ConfirmationRequired
            | Self::SessionLockedBlocked
            | Self::OfflineBlocked
            | Self::ExternalTransmissionForbidden
            | Self::OriginalFileMutationForbidden => RBusError::Denied,
            Self::DeadlineExceeded | Self::RetentionExpired | Self::RuleExpired => {
                RBusError::Expired
            }
            Self::DuplicateTaskId
            | Self::CycleDetected
            | Self::DependencyNotSatisfied
            | Self::ConcurrentFileConflict
            | Self::StaleReviewContentDrift
            | Self::TaskNotActive
            | Self::InvalidTransition
            | Self::DuplicateMemoryId
            | Self::DuplicateRuleId
            | Self::RulePaused
            | Self::DuplicateIdempotencyKey
            | Self::UncertainEffectReconciliationRequired => RBusError::Conflict,
            Self::MaxDepthExceeded
            | Self::RetryLimitExceeded
            | Self::QueueFull
            | Self::ResourceLimitExceeded
            | Self::CapacityExceeded => RBusError::Full,
            Self::InvalidSchemaVersion | Self::InvalidField | Self::ParseError => {
                RBusError::Invalid
            }
        }
    }
}

pub(crate) fn validate_workspace_scope(raw: &str) -> Result<String, MultiAgentError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || is_coarse_tier_token(trimmed) {
        return Err(MultiAgentError::CoarseTierForbidden);
    }
    let norm = normalize_workspace_path(trimmed).map_err(|_| MultiAgentError::InvalidField)?;
    if norm == "/" || is_hard_excluded_path(&norm).is_some() {
        return Err(MultiAgentError::ProtectedPathForbidden);
    }
    Ok(norm)
}

pub(crate) fn validate_agent_ident(raw: &str) -> Result<String, MultiAgentError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(MultiAgentError::InvalidField);
    }
    if is_coarse_tier_token(trimmed) {
        return Err(MultiAgentError::CoarseTierForbidden);
    }
    if trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(MultiAgentError::InvalidField);
    }
    Ok(String::from(trimmed))
}

pub(crate) fn bounded_ma_text(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        let safe = if ch.is_control() { ' ' } else { ch };
        if out.len() + safe.len_utf8() > MAX_MULTI_AGENT_TEXT_LEN {
            break;
        }
        out.push(safe);
    }
    out
}

pub(crate) fn encode_escaped(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '|' => out.push_str("\\p"),
            _ => out.push(ch),
        }
    }
    out
}

pub(crate) fn decode_escaped(raw: &str) -> Result<String, MultiAgentError> {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('p') => out.push('|'),
                _ => return Err(MultiAgentError::ParseError),
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}
