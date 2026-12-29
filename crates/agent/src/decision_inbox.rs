// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Unified N-Way Decision Inbox (`#295`).
//!
//! Core guarantees:
//! - Versioned SDK [`DecisionRequest`] (`rustic-decision-inbox-v1`) with authenticated
//!   [`SubjectId`] origin, typed N-way [`DecisionChoice`]s, pinned `revision_pin`, and
//!   exact SHA-256 `content_digest`.
//! - Explicit routing across [`DecisionRoute::AgentAdvice`], [`DecisionRoute::PolicyRoutine`]
//!   (backed by concrete `ADR-0002` [`AgentPolicy`] rules), and [`DecisionRoute::HumanProtected`]
//!   (backed by `ADR-0007` hardware-confirmed human review).
//! - Strict separation of recommendation (`is_recommended`) from authorization
//!   (`recommendation_grants_authority == false`).
//! - Structural prohibition of self-approval ([`DecisionError::SelfApprovalForbidden`]),
//!   timeout auto-grant ([`DecisionError::TimeoutNeverGrantsAccess`]), and bulk-grant
//!   merging across grouped decisions (`grouped_never_merges_grants == true`).
//! - Race-safe single-winner resolution, idempotent terminal delivery (`delivery_count == 1`),
//!   revision/content drift rejection, and zero revived authority across reboot.

mod inbox;
mod persist;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use rustic_crypto::sha256;
use rustic_rbus::{
    ActionMask, RBusError, SubjectId, is_valid_service_name, normalize_workspace_path,
};

use crate::approval::{hex_encode_digest, sanitize_approval_text};
use crate::continuum_privacy::is_hard_excluded_path;
use crate::intent::is_coarse_tier_token;
use crate::policy::PolicyScope;
use crate::receipts::redact_sensitive_text;
use crate::session::AgentKind;

pub use inbox::{
    CancelDecisionReport, DecisionInbox, DeliveryResult, ExecuteChoiceReport, PolicyRoutineCheck,
    RebootInboxReport, ResolutionOutcome, ResolveDecisionInput, SubmitDecisionOutcome,
};
pub use persist::{parse_inbox, serialize_inbox};

/// Canonical versioned schema identifier for Unified N-Way Decision Inbox records.
pub const DECISION_INBOX_SCHEMA: &str = "rustic-decision-inbox-v1";
/// Compile-time invariant: an agent/UI recommendation NEVER grants authority on its own.
pub const RECOMMENDATION_GRANTS_AUTHORITY: bool = false;
/// Compile-time invariant: grouping decisions NEVER merges grants or enables bulk approval.
pub const GROUPED_NEVER_MERGES_GRANTS: bool = true;
/// Maximum retained decision requests inside a bounded [`DecisionInbox`].
pub const MAX_DECISION_REQUESTS: usize = 256;
/// Maximum typed choices allowed on a single [`DecisionRequest`].
pub const MAX_DECISION_CHOICES: usize = 16;
/// Maximum retained [`DecisionGroup`] entries inside a [`DecisionInbox`].
pub const MAX_DECISION_GROUPS: usize = 64;
/// Maximum UTF-8 byte length for bounded decision text fields.
pub const MAX_DECISION_TEXT_LEN: usize = 256;
/// Maximum serialized inbox document size in bytes (128 KiB).
pub const MAX_INBOX_PERSIST_BYTES: usize = 128 * 1024;

/// Routing lane for a [`DecisionRequest`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DecisionRoute {
    /// Non-authoritative advisory feedback routed to authorized agents.
    AgentAdvice,
    /// Routine low-risk decision covered by an explicit `ADR-0002` `AgentPolicy` rule.
    PolicyRoutine,
    /// Human-only decision routed strictly to the protected `ADR-0007` confirmation flow.
    HumanProtected,
}

impl DecisionRoute {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AgentAdvice => "agent_advice",
            Self::PolicyRoutine => "policy_routine",
            Self::HumanProtected => "human_protected",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "agent_advice" => Some(Self::AgentAdvice),
            "policy_routine" => Some(Self::PolicyRoutine),
            "human_protected" => Some(Self::HumanProtected),
            _ => None,
        }
    }

    /// Monotonic safety rank used to guarantee escalation never downgrades trust requirements.
    pub const fn safety_rank(self) -> u8 {
        match self {
            Self::AgentAdvice => 0,
            Self::PolicyRoutine => 1,
            Self::HumanProtected => 2,
        }
    }
}

/// Risk classification metadata on a [`DecisionRequest`] (not a coarse permission tier).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DecisionRiskLevel {
    Low,
    Moderate,
    High,
    Critical,
}

impl DecisionRiskLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Moderate => "moderate",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "low" => Some(Self::Low),
            "moderate" => Some(Self::Moderate),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }

    pub const fn requires_human_route(self) -> bool {
        matches!(self, Self::High | Self::Critical)
    }
}

/// Deterministic safe behavior applied if a pending [`DecisionRequest`] is cancelled.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CancelBehavior {
    /// Abort all blocked dependent work while leaving unrelated branches untouched.
    AbortBlockedWork,
    /// Preserve staged local drafts cleanly with zero external side effects.
    KeepDraftsSafe,
    /// Fail closed with zero action and mark dependent work unexecuted.
    FailClosedZeroAction,
}

impl CancelBehavior {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AbortBlockedWork => "abort_blocked_work",
            Self::KeepDraftsSafe => "keep_drafts_safe",
            Self::FailClosedZeroAction => "fail_closed_zero_action",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "abort_blocked_work" => Some(Self::AbortBlockedWork),
            "keep_drafts_safe" => Some(Self::KeepDraftsSafe),
            "fail_closed_zero_action" => Some(Self::FailClosedZeroAction),
            _ => None,
        }
    }
}

/// Principal allowed to respond to a [`DecisionRequest`].
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AllowedResponder {
    /// Authenticated human reviewer identity (must use hardware-confirmed `ADR-0007` path).
    HumanPrincipal(String),
    /// Specific authenticated OS subject.
    Subject(SubjectId),
    /// Named authorized agent actor (advisory lane only; never human-only actions).
    AgentActor(String),
    /// Explicit `ADR-0002` policy rule label (routine lane only).
    PolicyRule(String),
}

impl AllowedResponder {
    pub fn encode_token(&self) -> String {
        match self {
            Self::HumanPrincipal(id) => format!("human:{id}"),
            Self::Subject(s) => format!("subject:{}:{}", s.boot_gen, s.pid),
            Self::AgentActor(name) => format!("agent:{name}"),
            Self::PolicyRule(label) => format!("policy:{label}"),
        }
    }

    pub fn parse_token(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if let Some(rest) = trimmed.strip_prefix("human:") {
            let clean = clean_text(rest);
            return (!clean.is_empty()).then_some(Self::HumanPrincipal(clean));
        }
        if let Some(rest) = trimmed.strip_prefix("subject:") {
            let (bg, pid) = rest.split_once(':')?;
            let boot_gen = bg.parse::<u64>().ok()?;
            let pid_num = pid.parse::<u64>().ok()?;
            return (pid_num > 0).then_some(Self::Subject(SubjectId::new(boot_gen, pid_num)));
        }
        if let Some(rest) = trimmed.strip_prefix("agent:") {
            let clean = clean_text(rest);
            return (!clean.is_empty()).then_some(Self::AgentActor(clean));
        }
        if let Some(rest) = trimmed.strip_prefix("policy:") {
            let clean = clean_text(rest);
            return (!clean.is_empty()).then_some(Self::PolicyRule(clean));
        }
        None
    }
}

/// Authenticated identity presenting a resolution to [`DecisionInbox::resolve`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResponderKind {
    /// Human reviewer via protected `ADR-0007` confirmation UI or CLI.
    Human {
        principal: String,
        subject: SubjectId,
        hardware_confirmed: bool,
    },
    /// Authorized non-human agent responder (advisory lane only).
    Agent {
        actor: String,
        subject: SubjectId,
        kind: AgentKind,
    },
    /// Deterministic `ADR-0002` policy evaluator executing an explicit routine rule.
    PolicyEngine {
        rule_label: String,
        subject: SubjectId,
    },
}

impl ResponderKind {
    pub const fn subject(&self) -> SubjectId {
        match self {
            Self::Human { subject, .. }
            | Self::Agent { subject, .. }
            | Self::PolicyEngine { subject, .. } => *subject,
        }
    }

    pub fn display_id(&self) -> String {
        match self {
            Self::Human { principal, .. } => format!("human:{principal}"),
            Self::Agent { actor, .. } => format!("agent:{actor}"),
            Self::PolicyEngine { rule_label, .. } => format!("policy:{rule_label}"),
        }
    }

    pub fn matches_allowed(&self, allowed: &AllowedResponder) -> bool {
        match (self, allowed) {
            (Self::Human { principal, .. }, AllowedResponder::HumanPrincipal(p)) => principal == p,
            (Self::Agent { actor, .. }, AllowedResponder::AgentActor(a)) => actor == a,
            (Self::PolicyEngine { rule_label, .. }, AllowedResponder::PolicyRule(r)) => {
                rule_label == r
            }
            (responder, AllowedResponder::Subject(sid)) => responder.subject() == *sid,
            _ => false,
        }
    }
}

/// One typed N-way choice inside a [`DecisionRequest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecisionChoice {
    pub choice_id: String,
    pub label: String,
    pub consequences: String,
    /// Advisory hint only — strictly separated from authorization.
    pub is_recommended: bool,
    /// When `true`, selecting this choice MUST pass through human-only `ADR-0007` review.
    pub requires_human_only: bool,
}

impl DecisionChoice {
    /// Structural invariant: an `is_recommended` hint NEVER grants authority.
    pub const fn recommendation_grants_authority(&self) -> bool {
        RECOMMENDATION_GRANTS_AUTHORITY
    }
}

/// Lifecycle state of a [`DecisionRequest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecisionState {
    Pending,
    Deferred {
        until_tick: u64,
    },
    Escalated {
        to_route: DecisionRoute,
        reason: String,
    },
    Resolved,
    Cancelled,
    Expired,
    Invalidated,
}

impl DecisionState {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Deferred { .. } => "deferred",
            Self::Escalated { .. } => "escalated",
            Self::Resolved => "resolved",
            Self::Cancelled => "cancelled",
            Self::Expired => "expired",
            Self::Invalidated => "invalidated",
        }
    }

    pub const fn is_active(&self) -> bool {
        matches!(
            self,
            Self::Pending | Self::Deferred { .. } | Self::Escalated { .. }
        )
    }

    pub const fn is_terminal(&self) -> bool {
        !self.is_active()
    }
}

/// Single-winner terminal resolution attached to a resolved [`DecisionRequest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecisionResolution {
    pub winning_choice_id: String,
    pub responder_id: String,
    pub responder_subject: SubjectId,
    pub resolved_tick: u64,
    pub hardware_confirmed: bool,
    pub comment: Option<String>,
    pub recommendation_grants_authority: bool,
}

/// Logical grouping of related decisions for UI/CLI clarity.
///
/// Structural invariant: `grouped_never_merges_grants` is ALWAYS `true`; each grouped
/// request must be reviewed and authorized individually with zero blanket approval.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecisionGroup {
    pub group_id: String,
    pub title: String,
    pub mission_id: Option<u64>,
    pub request_ids: Vec<u64>,
    pub grouped_never_merges_grants: bool,
}

/// Input parameters for submitting a new [`DecisionRequest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewDecisionRequestParams {
    pub origin_subject: SubjectId,
    pub title: String,
    pub summary: String,
    pub choices: Vec<DecisionChoice>,
    pub evidence_refs: Vec<String>,
    pub affected_resources: Vec<String>,
    pub blocked_work_ids: Vec<String>,
    pub risk_level: DecisionRiskLevel,
    pub requested_route: DecisionRoute,
    pub created_tick: u64,
    pub deadline_tick: u64,
    pub allowed_responders: Vec<AllowedResponder>,
    pub cancel_behavior: CancelBehavior,
    pub revision_pin: String,
    /// Exact payload/diff/package-set bytes bound into `content_digest` via SHA-256.
    pub bound_content: Vec<u8>,
    pub group_id: Option<String>,
    pub group_title: Option<String>,
    pub mission_id: Option<u64>,
    pub dedup_key: Option<String>,
    /// Optional explicit `ADR-0002` policy check required before allowing `PolicyRoutine`.
    pub policy_routine_scope: Option<(String, AgentKind, PolicyScope, ActionMask)>,
}

impl NewDecisionRequestParams {
    /// Constructs a [`NewDecisionRequestParams`] with fail-closed `HumanProtected` defaults.
    pub fn new(
        origin_subject: SubjectId,
        title: String,
        summary: String,
        choices: Vec<DecisionChoice>,
        revision_pin: String,
        created_tick: u64,
        deadline_tick: u64,
    ) -> Self {
        Self {
            origin_subject,
            title,
            summary,
            choices,
            evidence_refs: Vec::new(),
            affected_resources: Vec::new(),
            blocked_work_ids: Vec::new(),
            risk_level: DecisionRiskLevel::Moderate,
            requested_route: DecisionRoute::HumanProtected,
            created_tick,
            deadline_tick,
            allowed_responders: Vec::new(),
            cancel_behavior: CancelBehavior::KeepDraftsSafe,
            revision_pin,
            bound_content: Vec::new(),
            group_id: None,
            group_title: None,
            mission_id: None,
            dedup_key: None,
            policy_routine_scope: None,
        }
    }
}

/// Versioned SDK Unified N-Way Decision Request (`rustic-decision-inbox-v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecisionRequest {
    pub schema_version: String,
    pub request_id: u64,
    pub origin_subject: SubjectId,
    pub title: String,
    pub summary: String,
    pub choices: Vec<DecisionChoice>,
    pub evidence_refs: Vec<String>,
    pub affected_resources: Vec<String>,
    pub blocked_work_ids: Vec<String>,
    pub risk_level: DecisionRiskLevel,
    pub route: DecisionRoute,
    pub created_tick: u64,
    pub deadline_tick: u64,
    pub allowed_responders: Vec<AllowedResponder>,
    pub cancel_behavior: CancelBehavior,
    pub revision_pin: String,
    pub content_digest: [u8; 32],
    pub content_digest_hex: String,
    pub group_id: Option<String>,
    pub dedup_key: Option<String>,
    pub state: DecisionState,
    pub resolution: Option<DecisionResolution>,
    /// Structural invariant: recommendation NEVER grants authority (`false`).
    pub recommendation_grants_authority: bool,
    /// Idempotent terminal delivery counter (strictly `0` until delivered, then `1`).
    pub delivery_count: u64,
    /// Number of actions executed for the winning choice (`0` on timeout/cancel/drift, `<= 1`).
    pub executed_actions: u64,
    /// Cleared to `false` on reboot reconciliation so zero authority revives across restart.
    pub authority_live: bool,
}

impl DecisionRequest {
    /// Returns `true` when `now_tick` has reached or passed `deadline_tick`.
    pub const fn is_expired_at(&self, now_tick: u64) -> bool {
        now_tick >= self.deadline_tick
    }

    /// Returns the winning choice record if this request is in [`DecisionState::Resolved`].
    pub fn winning_choice(&self) -> Option<&DecisionChoice> {
        let res = self.resolution.as_ref()?;
        self.choices
            .iter()
            .find(|c| c.choice_id == res.winning_choice_id)
    }
}

/// Fail-closed error variants for [`DecisionInbox`] operations and persistence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecisionError {
    BadSchemaVersion,
    InvalidField {
        detail: String,
    },
    TooFewChoices,
    TooManyChoices,
    DuplicateChoiceId {
        choice_id: String,
    },
    InvalidDeadline,
    ForbiddenResourceOrTier {
        token: String,
    },
    InboxFull,
    GroupLimitExceeded,
    RequestNotFound {
        request_id: u64,
    },
    ChoiceNotFound {
        choice_id: String,
    },
    /// Responder equals authenticated `origin_subject` on a restricted/human-only decision.
    SelfApprovalForbidden,
    /// Choice or route requires a verified human principal (agents cannot approve).
    HumanOnlyRequired,
    /// `ADR-0007` protected confirmation requires hardware-origin human confirmation.
    TrustedPromptHardwareRequired,
    /// Responder is not in `allowed_responders` or lacks explicit `ADR-0002` policy backing.
    UnauthorizedResponder,
    /// Recommendation (`is_recommended`) cannot be treated as authorization.
    RecommendationCannotGrantAuthority,
    /// Deadline expired; timeout strictly NEVER grants access (`executed_actions == 0`).
    TimeoutNeverGrantsAccess,
    /// Revision pin or SHA-256 content digest changed while waiting.
    StaleRevisionOrContent,
    /// Race-safe single-winner lock: another reviewer already resolved this decision.
    AlreadyResolved {
        winning_choice_id: String,
        winning_responder: String,
    },
    /// Request is already cancelled, expired, or invalidated.
    RequestNotActive {
        state: &'static str,
    },
    /// Single-shot execution already ran for the winning choice.
    AlreadyExecuted,
    /// Grouping decisions never merges grants; bulk approval is structurally forbidden.
    BulkGrantMergeForbidden,
    /// Escalation must move strictly to a higher-safety route.
    RouteDowngradeForbidden,
    /// Caller lacks authority to cancel this request.
    CancelUnauthorized,
    /// Reboot cleared live authority; fresh live grant/revalidation is required.
    AuthorityNotLiveAfterReboot,
    /// Cannot deliver a terminal result while the decision is still active.
    NotTerminal,
    /// Persisted inbox exceeds size bound or failed fail-closed parsing.
    PersistTooLarge,
    ParseError {
        line: usize,
        detail: String,
    },
}

impl DecisionError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::BadSchemaVersion => "decision_bad_schema_version",
            Self::InvalidField { .. } => "decision_invalid_field",
            Self::TooFewChoices => "decision_too_few_choices",
            Self::TooManyChoices => "decision_too_many_choices",
            Self::DuplicateChoiceId { .. } => "decision_duplicate_choice_id",
            Self::InvalidDeadline => "decision_invalid_deadline",
            Self::ForbiddenResourceOrTier { .. } => "decision_forbidden_resource_or_tier",
            Self::InboxFull => "decision_inbox_full",
            Self::GroupLimitExceeded => "decision_group_limit_exceeded",
            Self::RequestNotFound { .. } => "decision_request_not_found",
            Self::ChoiceNotFound { .. } => "decision_choice_not_found",
            Self::SelfApprovalForbidden => "decision_self_approval_forbidden",
            Self::HumanOnlyRequired => "decision_human_only_required",
            Self::TrustedPromptHardwareRequired => "decision_trusted_prompt_hardware_required",
            Self::UnauthorizedResponder => "decision_unauthorized_responder",
            Self::RecommendationCannotGrantAuthority => {
                "decision_recommendation_cannot_grant_authority"
            }
            Self::TimeoutNeverGrantsAccess => "decision_timeout_never_grants_access",
            Self::StaleRevisionOrContent => "decision_stale_revision_or_content",
            Self::AlreadyResolved { .. } => "decision_already_resolved",
            Self::RequestNotActive { .. } => "decision_request_not_active",
            Self::AlreadyExecuted => "decision_already_executed",
            Self::BulkGrantMergeForbidden => "decision_bulk_grant_merge_forbidden",
            Self::RouteDowngradeForbidden => "decision_route_downgrade_forbidden",
            Self::CancelUnauthorized => "decision_cancel_unauthorized",
            Self::AuthorityNotLiveAfterReboot => "decision_authority_not_live_after_reboot",
            Self::NotTerminal => "decision_not_terminal",
            Self::PersistTooLarge => "decision_persist_too_large",
            Self::ParseError { .. } => "decision_parse_error",
        }
    }

    pub const fn rbus_error(&self) -> RBusError {
        match self {
            Self::RequestNotFound { .. } | Self::ChoiceNotFound { .. } => RBusError::NotFound,
            Self::SelfApprovalForbidden
            | Self::HumanOnlyRequired
            | Self::TrustedPromptHardwareRequired
            | Self::UnauthorizedResponder
            | Self::RecommendationCannotGrantAuthority
            | Self::BulkGrantMergeForbidden
            | Self::CancelUnauthorized
            | Self::ForbiddenResourceOrTier { .. }
            | Self::AuthorityNotLiveAfterReboot => RBusError::Denied,
            Self::AlreadyResolved { .. }
            | Self::AlreadyExecuted
            | Self::StaleRevisionOrContent
            | Self::TimeoutNeverGrantsAccess
            | Self::RequestNotActive { .. } => RBusError::Conflict,
            Self::InboxFull | Self::GroupLimitExceeded => RBusError::Full,
            _ => RBusError::Invalid,
        }
    }
}

/// Computes the deterministic SHA-256 `content_digest` binding exact request content,
/// origin subject, choices, affected resources, revision pin, and raw payload bytes.
pub fn compute_decision_content_digest(
    origin_subject: SubjectId,
    title: &str,
    summary: &str,
    choices: &[DecisionChoice],
    affected_resources: &[String],
    revision_pin: &str,
    bound_content: &[u8],
) -> [u8; 32] {
    let mut canonical = Vec::with_capacity(256 + bound_content.len());
    let mut header = String::new();
    let _ = writeln!(
        header,
        "{DECISION_INBOX_SCHEMA}\norigin={}:{}\ntitle={}\nsummary={}\nrevision_pin={}\nchoices={}",
        origin_subject.boot_gen,
        origin_subject.pid,
        clean_text(title),
        clean_text(summary),
        clean_text(revision_pin),
        choices.len()
    );
    for ch in choices {
        let _ = writeln!(
            header,
            "choice:id={} label={} consequences={} rec={} human_only={}",
            clean_text(&ch.choice_id),
            clean_text(&ch.label),
            clean_text(&ch.consequences),
            ch.is_recommended,
            ch.requires_human_only
        );
    }
    let mut sorted_res = affected_resources.to_vec();
    sorted_res.sort();
    for r in &sorted_res {
        let _ = writeln!(header, "resource:{r}");
    }
    let _ = writeln!(header, "payload_len={}", bound_content.len());
    canonical.extend_from_slice(header.as_bytes());
    canonical.extend_from_slice(bound_content);
    sha256(&canonical)
}

/// Parses semicolon-delimited N-way choice specifications of the form
/// `choice_id|label|consequences|is_recommended|requires_human_only`.
pub fn parse_decision_choices_spec(raw: &str) -> Result<Vec<DecisionChoice>, DecisionError> {
    let mut out = Vec::new();
    for entry in raw.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let parts: Vec<&str> = entry.split('|').map(str::trim).collect();
        if parts.len() < 2 || parts[0].is_empty() || parts[1].is_empty() {
            return Err(DecisionError::InvalidField {
                detail: String::from("choice requires at least choice_id|label"),
            });
        }
        let cons = parts
            .get(2)
            .copied()
            .filter(|s| !s.is_empty())
            .unwrap_or(parts[1]);
        out.push(DecisionChoice {
            choice_id: String::from(parts[0]),
            label: String::from(parts[1]),
            consequences: String::from(cons),
            is_recommended: parts.get(3).is_some_and(|s| *s == "true" || *s == "1"),
            requires_human_only: parts.get(4).is_some_and(|s| *s == "true" || *s == "1"),
        });
    }
    Ok(out)
}

/// Parses wire/CLI responder tokens (`human:<id>`, `subject:<boot>:<pid>`, `agent:<name>`, `policy:<label>`).
pub fn parse_allowed_responders(tokens: &[String]) -> Result<Vec<AllowedResponder>, DecisionError> {
    tokens
        .iter()
        .map(|t| {
            AllowedResponder::parse_token(t).ok_or_else(|| DecisionError::InvalidField {
                detail: format!("invalid allowed_responder token '{t}'"),
            })
        })
        .collect()
}

pub(crate) fn clean_text(raw: &str) -> String {
    sanitize_approval_text(raw, MAX_DECISION_TEXT_LEN)
}

pub(crate) fn clean_redacted_text(raw: &str) -> String {
    redact_sensitive_text(&clean_text(raw))
}

pub(crate) fn validate_resource_ref(raw: &str) -> Result<String, DecisionError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DecisionError::InvalidField {
            detail: String::from("affected resource reference must not be empty"),
        });
    }
    if is_coarse_tier_token(trimmed) {
        return Err(DecisionError::ForbiddenResourceOrTier {
            token: String::from(trimmed),
        });
    }
    if let Some(svc) = trimmed.strip_prefix("service:") {
        if !is_valid_service_name(svc) {
            return Err(DecisionError::InvalidField {
                detail: format!("invalid service resource '{trimmed}'"),
            });
        }
        return Ok(format!("service:{svc}"));
    }
    if trimmed.starts_with('/') {
        let norm = normalize_workspace_path(trimmed).map_err(|_| DecisionError::InvalidField {
            detail: format!("invalid workspace path '{trimmed}'"),
        })?;
        if norm == "/" || is_hard_excluded_path(&norm).is_some() {
            return Err(DecisionError::ForbiddenResourceOrTier { token: norm });
        }
        return Ok(norm);
    }
    let clean = clean_text(trimmed);
    if clean.is_empty() || is_coarse_tier_token(&clean) {
        return Err(DecisionError::ForbiddenResourceOrTier {
            token: String::from(trimmed),
        });
    }
    Ok(clean)
}

pub(crate) fn format_digest_hex(digest: &[u8; 32]) -> String {
    hex_encode_digest(digest)
}
