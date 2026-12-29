// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Consolidated `#250` Agent Ecosystem primitives:
//! - Outbound MCP Client (`connector`): explicit registration, identity pinning, capability
//!   negotiation, grant drift invalidation, strict inbound/outbound isolation, and zero
//!   silent multi-account fallback.
//! - Bidirectional Privacy Release Gate (`privacy_gate`): destination-aware outbound & inbound
//!   inspection before serialization/streaming with zero protected bytes released on denial.
//! - Portable Skills (`skills`): `System`/`User`/`Project` catalog collision defense, separate
//!   install/trust/execution grants, cycle & version validation, permission-expansion pause,
//!   document-preserving rollback, and multi-executor portability.
//! - Visual History & Teach/Replay (`timeline`): effect reversibility taxonomy, user-edit
//!   preservation during recovery, honest irreversible-send reporting, idempotent recovery,
//!   and explicit opt-in semantic recording with manual alternatives.

mod connector;
mod privacy_gate;
mod skills;
mod timeline;

use alloc::string::String;
use rustic_crypto::sha256;

use crate::approval::hex_encode_digest;

pub use connector::{
    CallerBoundary, ConfigOrigin, McpCallOutcome, McpCallRequest, McpConnectorGrant,
    McpConnectorManager, McpServerRegistration, McpToolSpec, McpTransport, UntrustedToolText,
};
pub use privacy_gate::{
    GateDirection, PrivacyAuditRecord, PrivacyClassificationStatus, PrivacyDecision,
    PrivacyDecisionKind, PrivacyPolicyRule, PrivacyReleaseGate, PrivacyRuleAction,
    ReleaseDestination, ReleasePayload, StreamReleaseDecision,
};
pub use skills::{
    CallerAttribution, CollisionPolicy, SkillCatalog, SkillExecutionReport, SkillExecutorKind,
    SkillGrantSet, SkillManifest, SkillRegistry, SkillRollbackReport, SkillStatus, SkillStep,
    SkillUpdateOutcome,
};
pub use timeline::{
    EffectReversibility, ExternalSendRecord, ExternalSendStatus, MissionTimeline,
    RecordedSemanticStep, RecoveryOutcome, SemanticRecorder, TimelineEvent,
};

/// Canonical schema version identifier for `#250` ecosystem records and reports.
pub const MCP_ECOSYSTEM_SCHEMA: &str = "rustic-mcp-ecosystem-v1";
/// Maximum bounded UTF-8 bytes allowed in short identifiers and descriptions.
pub const MAX_ECOSYSTEM_TEXT_LEN: usize = 256;
/// Default response byte cap for outbound MCP connector calls (32 KiB).
pub const DEFAULT_CONNECTOR_MAX_RESPONSE_BYTES: usize = 32 * 1024;
/// Default timeout ceiling in milliseconds for outbound MCP connector calls.
pub const DEFAULT_CONNECTOR_MAX_TIMEOUT_MS: u64 = 15_000;

/// Fail-closed error taxonomy for `#250` MCP connectors, privacy gate, skills, and timeline.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum McpEcosystemError {
    InvalidInput,
    DuplicateServer,
    ServerNotFound,
    ProjectConfigCommandBlocked,
    ServerIdentityMismatch,
    CapabilityNotNegotiated,
    ToolNotFound,
    AccountDisconnected,
    GrantRequired,
    GrantExpired,
    GrantRevoked,
    GrantInvalidatedIdentityDrift,
    GrantInvalidatedSchemaDrift,
    GrantScopeMismatch,
    InboundOutboundIsolationViolation,
    CallTimedOut,
    CallCancelled,
    ResponseExceedsBound,
    PrivacyReleaseDenied,
    PrivacyApprovalRequired,
    PrivacyClassificationIncomplete,
    PrivacyRedactionFailed,
    DuplicateSkill,
    SkillNotFound,
    SilentProjectShadowBlocked,
    InstallGrantRequired,
    TrustGrantRequired,
    ExecutionGrantRequired,
    SkillScopeUnauthorized,
    DependencyCycleDetected,
    IncompatibleSkillVersion,
    UpdatePausedPermissionExpansion,
    NoPriorSkillVersion,
    TimelineEventNotFound,
    RecorderOptInRequired,
    ProtectedSurfaceExcluded,
}

impl McpEcosystemError {
    /// Stable machine-readable error code free of raw secret content.
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidInput => "mcp_eco_invalid_input",
            Self::DuplicateServer => "mcp_eco_duplicate_server",
            Self::ServerNotFound => "mcp_eco_server_not_found",
            Self::ProjectConfigCommandBlocked => "mcp_eco_project_config_command_blocked",
            Self::ServerIdentityMismatch => "mcp_eco_server_identity_mismatch",
            Self::CapabilityNotNegotiated => "mcp_eco_capability_not_negotiated",
            Self::ToolNotFound => "mcp_eco_tool_not_found",
            Self::AccountDisconnected => "mcp_eco_account_disconnected",
            Self::GrantRequired => "mcp_eco_grant_required",
            Self::GrantExpired => "mcp_eco_grant_expired",
            Self::GrantRevoked => "mcp_eco_grant_revoked",
            Self::GrantInvalidatedIdentityDrift => "mcp_eco_grant_invalidated_identity_drift",
            Self::GrantInvalidatedSchemaDrift => "mcp_eco_grant_invalidated_schema_drift",
            Self::GrantScopeMismatch => "mcp_eco_grant_scope_mismatch",
            Self::InboundOutboundIsolationViolation => "mcp_eco_inbound_outbound_isolation",
            Self::CallTimedOut => "mcp_eco_call_timed_out",
            Self::CallCancelled => "mcp_eco_call_cancelled",
            Self::ResponseExceedsBound => "mcp_eco_response_exceeds_bound",
            Self::PrivacyReleaseDenied => "mcp_eco_privacy_release_denied",
            Self::PrivacyApprovalRequired => "mcp_eco_privacy_approval_required",
            Self::PrivacyClassificationIncomplete => "mcp_eco_privacy_classification_incomplete",
            Self::PrivacyRedactionFailed => "mcp_eco_privacy_redaction_failed",
            Self::DuplicateSkill => "mcp_eco_duplicate_skill",
            Self::SkillNotFound => "mcp_eco_skill_not_found",
            Self::SilentProjectShadowBlocked => "mcp_eco_silent_project_shadow_blocked",
            Self::InstallGrantRequired => "mcp_eco_install_grant_required",
            Self::TrustGrantRequired => "mcp_eco_trust_grant_required",
            Self::ExecutionGrantRequired => "mcp_eco_execution_grant_required",
            Self::SkillScopeUnauthorized => "mcp_eco_skill_scope_unauthorized",
            Self::DependencyCycleDetected => "mcp_eco_dependency_cycle_detected",
            Self::IncompatibleSkillVersion => "mcp_eco_incompatible_skill_version",
            Self::UpdatePausedPermissionExpansion => "mcp_eco_update_paused_permission_expansion",
            Self::NoPriorSkillVersion => "mcp_eco_no_prior_skill_version",
            Self::TimelineEventNotFound => "mcp_eco_timeline_event_not_found",
            Self::RecorderOptInRequired => "mcp_eco_recorder_opt_in_required",
            Self::ProtectedSurfaceExcluded => "mcp_eco_protected_surface_excluded",
        }
    }
}

pub(crate) fn valid_token(raw: &str) -> bool {
    let t = raw.trim();
    !t.is_empty() && t.len() <= MAX_ECOSYSTEM_TEXT_LEN && !t.bytes().any(|b| b < 0x20 || b == 0x7f)
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex_encode_digest(&sha256(bytes))
}
