// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#311` Autonomy Profiles / Policy Presets engine.
//!
//! Strictly enforces `ADR-0002`:
//! - Zero coarse permission tiers (`Low`/`Medium`/`High`/`Total` structurally forbidden).
//! - Every preset compiles exclusively into concrete [`PolicyRule`] entries compatible
//!   with `/etc/agents/policy` (`render_policy` / `parse_policy`).
//! - Layered precedence evaluation (`ManualOverride`, `GlobalPolicy`, `OrgPolicy`,
//!   `MissionLimit`, `ParentGrant`, `AutonomyPreset`) defaults strictly to `Deny`.
//! - Scoped recommendations carry explicit sample size + uncertainty notes, NEVER
//!   auto-expand privileges, and persist declines across reboot round-trips.
//! - Switching to `Manual` mode, expiring a parent grant, or changing provider/tool/skill
//!   immediately cancels/blocks queued jobs with zero stale dispatch.

mod evaluator;
mod lifecycle;
mod persist;
mod recommend;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_rbus::{
    ActionMask, ConfirmationPolicy, is_valid_service_name, normalize_workspace_path,
};

use crate::policy::{AgentPolicy, MAX_POLICY_RULES, MAX_RULE_LABEL_LEN, PolicyRule, PolicyScope};
use crate::session::{
    AgentKind, MAX_AGENT_TTL, MAX_AGENT_TTL_TICKS, ms_to_ticks, validate_agent_name,
};

pub use evaluator::{
    DecisionContext, DecisionSource, DecisionVerdict, EffectiveDecision, OperationRequest,
    OperationTarget, PolicyLayerEntry, evaluate_file_operation, resolve_effective_decision,
};
pub use lifecycle::{
    AutonomyState, ExpirationReport, JobCancelReason, PresetPreview, PresetRuleDiff, QueuedJob,
    QueuedJobQueue, QueuedJobState, RevocationReport, RuleDiffKind, SupplyChainChange,
    SupplyChainChangeReport, SupplyChainComponent, SupplyChainFingerprint,
    detect_supply_chain_changes, preview_preset,
};
pub use persist::{parse_autonomy_state, serialize_autonomy_state};
pub use recommend::{
    AutonomyRecommendation, DeclinedRecommendation, OutcomeSample, RecommendationRequest,
    generate_recommendation,
};

/// Canonical version tag for serialized and compiled autonomy presets.
pub const AUTONOMY_PRESET_SCHEMA_VERSION: &str = "rustic-autonomy-preset-v1";
/// Canonical version tag for persisted autonomy profile state (presets + declines).
pub const AUTONOMY_STATE_SCHEMA_VERSION: &str = "rustic-autonomy-state-v1";
/// Maximum rules allowed in one [`AutonomyPreset`].
pub const MAX_PRESET_RULES: usize = MAX_POLICY_RULES;
/// Maximum persisted presets inside one [`AutonomyState`].
pub const MAX_STORED_PRESETS: usize = 32;
/// Maximum retained declined recommendation records.
pub const MAX_DECLINED_RECOMMENDATIONS: usize = 128;
/// Maximum queued jobs tracked in [`QueuedJobQueue`].
pub const MAX_QUEUED_JOBS: usize = 128;
/// Maximum serialized state document size (64 KiB).
pub const MAX_STATE_BYTES: usize = 64 * 1024;
/// Maximum length of a preset identifier or recommendation identifier.
pub const MAX_PRESET_ID_LEN: usize = 64;
pub(crate) const MAX_TEXT_FIELD_LEN: usize = 256;

/// Fail-closed validation, compilation, and persistence errors for autonomy presets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PresetError {
    BadSchemaVersion,
    InvalidIdentifier,
    CoarseTierForbidden,
    InvalidActor,
    InvalidScope,
    VaultScopeForbidden,
    TargetScopeMismatch,
    WildcardForbidden,
    EmptyActions,
    InvalidTtl,
    InvalidDestination,
    ConfirmationBypassForbidden,
    OriginalDeletionForbidden,
    DuplicateRuleId,
    TooManyRules,
    TooManyPresets,
    PresetNotFound,
    PresetExpired,
    QueueFull,
    DuplicateJobId,
    TooManyDeclines,
    StateTooLarge,
    ParseError { line: usize },
}

impl PresetError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::BadSchemaVersion => "preset_bad_schema_version",
            Self::InvalidIdentifier => "preset_invalid_identifier",
            Self::CoarseTierForbidden => "preset_coarse_tier_forbidden",
            Self::InvalidActor => "preset_invalid_actor",
            Self::InvalidScope => "preset_invalid_scope",
            Self::VaultScopeForbidden => "preset_vault_scope_forbidden",
            Self::TargetScopeMismatch => "preset_target_scope_mismatch",
            Self::WildcardForbidden => "preset_wildcard_forbidden",
            Self::EmptyActions => "preset_empty_actions",
            Self::InvalidTtl => "preset_invalid_ttl",
            Self::InvalidDestination => "preset_invalid_destination",
            Self::ConfirmationBypassForbidden => "preset_confirmation_bypass_forbidden",
            Self::OriginalDeletionForbidden => "preset_original_deletion_forbidden",
            Self::DuplicateRuleId => "preset_duplicate_rule_id",
            Self::TooManyRules => "preset_too_many_rules",
            Self::TooManyPresets => "preset_too_many_presets",
            Self::PresetNotFound => "preset_not_found",
            Self::PresetExpired => "preset_expired",
            Self::QueueFull => "preset_queue_full",
            Self::DuplicateJobId => "preset_duplicate_job_id",
            Self::TooManyDeclines => "preset_too_many_declines",
            Self::StateTooLarge => "preset_state_too_large",
            Self::ParseError { .. } => "preset_state_parse_error",
        }
    }
}

/// Concrete target classification enforced by an [`AutonomyRule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TargetKind {
    /// Only mission CoW branch paths (`/missions/<id>/...`) are permitted.
    BranchOnly,
    /// Original live workspace paths (non-branch) only.
    OriginalOnly,
    /// Concrete workspace path scope (original or branch under that scope).
    WorkspacePath,
    /// Named RBus service scope (`service:<name>`).
    Service,
}

impl TargetKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BranchOnly => "branch_only",
            Self::OriginalOnly => "original_only",
            Self::WorkspacePath => "workspace_path",
            Self::Service => "service",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "branch_only" => Some(Self::BranchOnly),
            "original_only" => Some(Self::OriginalOnly),
            "workspace_path" => Some(Self::WorkspacePath),
            "service" => Some(Self::Service),
            _ => None,
        }
    }
}

/// Concrete effect classification used to enforce safety invariants on sensitive actions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EffectKind {
    DownloadSort,
    BranchCodeEdit,
    DraftCreate,
    ExternalSend,
    OriginalDelete,
    Custom,
}

impl EffectKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DownloadSort => "download_sort",
            Self::BranchCodeEdit => "branch_code_edit",
            Self::DraftCreate => "draft_create",
            Self::ExternalSend => "external_send",
            Self::OriginalDelete => "original_delete",
            Self::Custom => "custom",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "download_sort" => Some(Self::DownloadSort),
            "branch_code_edit" => Some(Self::BranchCodeEdit),
            "draft_create" => Some(Self::DraftCreate),
            "external_send" => Some(Self::ExternalSend),
            "original_delete" => Some(Self::OriginalDelete),
            "custom" => Some(Self::Custom),
            _ => None,
        }
    }

    pub const fn requires_exact_confirmation(self) -> bool {
        matches!(self, Self::ExternalSend)
    }

    pub const fn is_forbidden_for_agents(self) -> bool {
        matches!(self, Self::OriginalDelete)
    }
}

/// Confirmation / hard-deny policy for an [`AutonomyRule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RuleConfirmation {
    /// Allowed without per-call prompt (compiles to [`ConfirmationPolicy::None`]).
    None,
    /// Exact-content human approval required (compiles to [`ConfirmationPolicy::Required`]).
    Required,
    /// Explicitly forbidden / human-only hard-deny (emits no allowing [`PolicyRule`]).
    Forbidden,
}

impl RuleConfirmation {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Required => "required",
            Self::Forbidden => "forbidden",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "none" => Some(Self::None),
            "required" => Some(Self::Required),
            "forbidden" => Some(Self::Forbidden),
            _ => None,
        }
    }

    pub const fn to_confirmation_policy(self) -> Option<ConfirmationPolicy> {
        match self {
            Self::None => Some(ConfirmationPolicy::None),
            Self::Required => Some(ConfirmationPolicy::Required),
            Self::Forbidden => None,
        }
    }
}

impl From<ConfirmationPolicy> for RuleConfirmation {
    fn from(value: ConfirmationPolicy) -> Self {
        match value {
            ConfirmationPolicy::None => Self::None,
            ConfirmationPolicy::Required => Self::Required,
        }
    }
}

/// Reusable concrete autonomy rule inside an [`AutonomyPreset`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutonomyRule {
    pub rule_id: String,
    pub actor: Option<String>,
    pub actor_kind: Option<AgentKind>,
    pub resource_scope: PolicyScope,
    pub target_kind: TargetKind,
    pub actions: ActionMask,
    pub destination: Option<String>,
    pub effect_kind: EffectKind,
    pub max_ttl_ms: u64,
    pub confirmation: RuleConfirmation,
}

impl AutonomyRule {
    /// Returns `true` when this rule applies to `(actor_name, actor_kind)`.
    pub fn matches_actor(&self, actor_name: &str, actor_kind: AgentKind) -> bool {
        let name_ok = self
            .actor
            .as_deref()
            .is_none_or(|expected| expected == actor_name);
        let kind_ok = self
            .actor_kind
            .is_none_or(|expected| expected == actor_kind);
        name_ok && kind_ok
    }

    /// Returns `true` when this rule matches the target, action, and optional destination.
    pub fn matches_operation(&self, req: &OperationRequest) -> bool {
        if !self.matches_actor(&req.actor, req.actor_kind) {
            return false;
        }
        if !self.actions.contains(req.action) || req.action.is_empty() {
            return false;
        }
        if let Some(ref allowed_dest) = self.destination
            && req.destination.as_deref() != Some(allowed_dest.as_str())
        {
            return false;
        }
        evaluator::target_matches_scope(&self.resource_scope, self.target_kind, &req.target)
    }
}

/// Versioned editable autonomy profile containing concrete [`AutonomyRule`] entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutonomyPreset {
    pub schema_version: String,
    pub preset_id: String,
    pub title: String,
    pub description: String,
    pub revision: u64,
    pub created_tick: u64,
    pub expires_tick: u64,
    pub rules: Vec<AutonomyRule>,
}

impl AutonomyPreset {
    /// Returns `true` once `now_tick` reaches or exceeds `expires_tick`.
    pub const fn is_expired_at(&self, now_tick: u64) -> bool {
        now_tick >= self.expires_tick
    }

    /// Inserts or replaces a concrete rule by `rule_id` and bumps `revision`.
    pub fn upsert_rule(&mut self, rule: AutonomyRule) -> Result<(), PresetError> {
        validate_rule(&rule)?;
        if let Some(existing) = self.rules.iter_mut().find(|r| r.rule_id == rule.rule_id) {
            *existing = rule;
        } else {
            if self.rules.len() >= MAX_PRESET_RULES {
                return Err(PresetError::TooManyRules);
            }
            self.rules.push(rule);
        }
        self.revision = self.revision.saturating_add(1);
        Ok(())
    }

    /// Removes a rule by `rule_id`, bumping `revision` if removed.
    pub fn remove_rule(&mut self, rule_id: &str) -> bool {
        let before = self.rules.len();
        self.rules.retain(|r| r.rule_id != rule_id);
        if self.rules.len() != before {
            self.revision = self.revision.saturating_add(1);
            true
        } else {
            false
        }
    }
}

/// Built-in editable starter preset demonstrating the `#311` daily-workspace outcome:
/// automatic download sorting (`/work/downloads`), branch-only code edits (`/missions/...`),
/// draft creation (`/work/drafts`), exact-content approval for external sends, and
/// explicit prohibition of original-file deletion.
pub fn starter_daily_workspace_preset(now_tick: u64) -> AutonomyPreset {
    let four_hours_ms = 4 * 60 * 60 * 1000;
    let two_hours_ms = 2 * 60 * 60 * 1000;
    let one_hour_ms = 60 * 60 * 1000;
    AutonomyPreset {
        schema_version: String::from(AUTONOMY_PRESET_SCHEMA_VERSION),
        preset_id: String::from("daily-workspace-assistant"),
        title: String::from("Daily Workspace Assistant"),
        description: String::from(
            "Auto-sorts /work/downloads, edits code on mission branches only, creates drafts, \
             requires exact approval for external sends, and forbids deleting originals.",
        ),
        revision: 1,
        created_tick: now_tick,
        expires_tick: now_tick.saturating_add(ms_to_ticks(four_hours_ms)),
        rules: vec![
            AutonomyRule {
                rule_id: String::from("download-sort"),
                actor: None,
                actor_kind: Some(AgentKind::InternalAssistant),
                resource_scope: PolicyScope::Workspace(String::from("/work/downloads")),
                target_kind: TargetKind::WorkspacePath,
                actions: ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE,
                destination: None,
                effect_kind: EffectKind::DownloadSort,
                max_ttl_ms: four_hours_ms,
                confirmation: RuleConfirmation::None,
            },
            AutonomyRule {
                rule_id: String::from("branch-code-edits"),
                actor: None,
                actor_kind: Some(AgentKind::InternalAssistant),
                resource_scope: PolicyScope::Workspace(String::from("/work")),
                target_kind: TargetKind::BranchOnly,
                actions: ActionMask::READ
                    | ActionMask::WRITE
                    | ActionMask::CREATE
                    | ActionMask::SNAPSHOT,
                destination: None,
                effect_kind: EffectKind::BranchCodeEdit,
                max_ttl_ms: four_hours_ms,
                confirmation: RuleConfirmation::None,
            },
            AutonomyRule {
                rule_id: String::from("draft-create"),
                actor: None,
                actor_kind: Some(AgentKind::InternalAssistant),
                resource_scope: PolicyScope::Workspace(String::from("/work/drafts")),
                target_kind: TargetKind::WorkspacePath,
                actions: ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE,
                destination: None,
                effect_kind: EffectKind::DraftCreate,
                max_ttl_ms: two_hours_ms,
                confirmation: RuleConfirmation::None,
            },
            AutonomyRule {
                rule_id: String::from("external-send-exact"),
                actor: None,
                actor_kind: Some(AgentKind::InternalAssistant),
                resource_scope: PolicyScope::Service(String::from("net")),
                target_kind: TargetKind::Service,
                actions: ActionMask::WRITE,
                destination: Some(String::from("mail.example.org")),
                effect_kind: EffectKind::ExternalSend,
                max_ttl_ms: one_hour_ms,
                confirmation: RuleConfirmation::Required,
            },
            AutonomyRule {
                rule_id: String::from("forbid-original-delete"),
                actor: None,
                actor_kind: Some(AgentKind::InternalAssistant),
                resource_scope: PolicyScope::Workspace(String::from("/work")),
                target_kind: TargetKind::OriginalOnly,
                actions: ActionMask::DELETE,
                destination: None,
                effect_kind: EffectKind::OriginalDelete,
                max_ttl_ms: one_hour_ms,
                confirmation: RuleConfirmation::Forbidden,
            },
        ],
    }
}

/// Built-in editable starter preset for external coding agents (`ExternalMcp`):
/// branch-only code edits, read-only inspection of `/work`, exact-content approval for
/// outbound sends, and hard-deny on original-file deletion.
pub fn starter_branch_coding_preset(now_tick: u64) -> AutonomyPreset {
    let four_hours_ms = 4 * 60 * 60 * 1000;
    let one_hour_ms = 60 * 60 * 1000;
    AutonomyPreset {
        schema_version: String::from(AUTONOMY_PRESET_SCHEMA_VERSION),
        preset_id: String::from("branch-coding-agent"),
        title: String::from("Branch-Only Coding Agent"),
        description: String::from(
            "Allows read inspection of /work and edits inside /missions/<id>/work branches only; \
             blocks original writes/deletes and requires exact approval for external sends.",
        ),
        revision: 1,
        created_tick: now_tick,
        expires_tick: now_tick.saturating_add(ms_to_ticks(four_hours_ms)),
        rules: vec![
            AutonomyRule {
                rule_id: String::from("mcp-branch-edits"),
                actor: None,
                actor_kind: Some(AgentKind::ExternalMcp),
                resource_scope: PolicyScope::Workspace(String::from("/work")),
                target_kind: TargetKind::BranchOnly,
                actions: ActionMask::READ
                    | ActionMask::WRITE
                    | ActionMask::CREATE
                    | ActionMask::SNAPSHOT,
                destination: None,
                effect_kind: EffectKind::BranchCodeEdit,
                max_ttl_ms: four_hours_ms,
                confirmation: RuleConfirmation::None,
            },
            AutonomyRule {
                rule_id: String::from("mcp-workspace-read"),
                actor: None,
                actor_kind: Some(AgentKind::ExternalMcp),
                resource_scope: PolicyScope::Workspace(String::from("/work")),
                target_kind: TargetKind::WorkspacePath,
                actions: ActionMask::READ,
                destination: None,
                effect_kind: EffectKind::Custom,
                max_ttl_ms: four_hours_ms,
                confirmation: RuleConfirmation::None,
            },
            AutonomyRule {
                rule_id: String::from("mcp-external-send-exact"),
                actor: None,
                actor_kind: Some(AgentKind::ExternalMcp),
                resource_scope: PolicyScope::Service(String::from("net")),
                target_kind: TargetKind::Service,
                actions: ActionMask::WRITE,
                destination: Some(String::from("api.example.org")),
                effect_kind: EffectKind::ExternalSend,
                max_ttl_ms: one_hour_ms,
                confirmation: RuleConfirmation::Required,
            },
            AutonomyRule {
                rule_id: String::from("mcp-forbid-original-delete"),
                actor: None,
                actor_kind: Some(AgentKind::ExternalMcp),
                resource_scope: PolicyScope::Workspace(String::from("/work")),
                target_kind: TargetKind::OriginalOnly,
                actions: ActionMask::DELETE,
                destination: None,
                effect_kind: EffectKind::OriginalDelete,
                max_ttl_ms: one_hour_ms,
                confirmation: RuleConfirmation::Forbidden,
            },
        ],
    }
}

/// Returns all built-in editable starter presets initialized at `now_tick`.
pub fn built_in_starter_presets(now_tick: u64) -> Vec<AutonomyPreset> {
    vec![
        starter_daily_workspace_preset(now_tick),
        starter_branch_coding_preset(now_tick),
    ]
}

/// Returns `true` when `path` is a canonical mission CoW branch path (`/missions/<id>` or
/// `/missions/<id>/...`) with positive numeric `<id>` and non-`/vault` logical subpath.
pub fn is_branch_target(path: &str) -> bool {
    extract_branch_logical_path(path).is_some()
}

/// Extracts `(branch_id, logical_workspace_path)` from a canonical mission branch path
/// such as `/missions/7/work/main.rs` -> `Some((7, "/work/main.rs"))`.
///
/// Returns `None` for non-branch paths, malformed branch IDs, path traversals, or `/vault`.
pub fn extract_branch_logical_path(path: &str) -> Option<(u64, String)> {
    let norm = normalize_workspace_path(path).ok()?;
    let rest = norm.strip_prefix("/missions/")?;
    let (id_part, tail) = match rest.split_once('/') {
        Some((id, sub)) => (id, Some(sub)),
        None => (rest, None),
    };
    if id_part.is_empty()
        || (id_part.len() > 1 && id_part.starts_with('0'))
        || !id_part.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let branch_id = id_part.parse::<u64>().ok()?;
    if branch_id == 0 {
        return None;
    }
    let logical = match tail {
        None | Some("") => String::from("/"),
        Some(sub) => format!("/{sub}"),
    };
    if is_vault_path(&logical) {
        return None;
    }
    Some((branch_id, logical))
}

pub(crate) fn is_vault_path(norm: &str) -> bool {
    norm == "/vault" || norm.starts_with("/vault/")
}

pub(crate) fn contains_coarse_tier_keyword(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if lower.contains("trust_level") || lower.contains("permission_level") {
        return true;
    }
    for tok in lower.split(|c: char| !c.is_ascii_alphanumeric()) {
        if matches!(
            tok,
            "low"
                | "medium"
                | "high"
                | "total"
                | "tier"
                | "tiers"
                | "unrestricted"
                | "unlimited"
                | "infinite"
        ) {
            return true;
        }
    }
    false
}

pub(crate) fn validate_identifier(raw: &str, max_len: usize) -> Result<(), PresetError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > max_len
        || trimmed != raw
        || trimmed
            .chars()
            .any(|c| c.is_control() || c == '[' || c == ']' || c == '=')
    {
        return Err(PresetError::InvalidIdentifier);
    }
    if contains_coarse_tier_keyword(trimmed) {
        return Err(PresetError::CoarseTierForbidden);
    }
    Ok(())
}

fn compile_scope_for_policy(
    scope: &PolicyScope,
    target_kind: TargetKind,
) -> Result<PolicyScope, PresetError> {
    match scope {
        PolicyScope::Workspace(raw) => {
            if target_kind == TargetKind::Service {
                return Err(PresetError::TargetScopeMismatch);
            }
            if raw.is_empty() || raw == "*" || raw.eq_ignore_ascii_case("global") || raw == "/" {
                return Err(PresetError::WildcardForbidden);
            }
            let norm = normalize_workspace_path(raw).map_err(|_| PresetError::InvalidScope)?;
            if norm == "/" {
                return Err(PresetError::WildcardForbidden);
            }
            if is_vault_path(&norm) {
                return Err(PresetError::VaultScopeForbidden);
            }
            if norm == "/missions" || norm.starts_with("/missions/") {
                if target_kind != TargetKind::BranchOnly {
                    return Err(PresetError::InvalidScope);
                }
                let Some((_, logical)) = extract_branch_logical_path(&norm) else {
                    return Err(PresetError::InvalidScope);
                };
                if logical == "/" {
                    return Ok(PolicyScope::Service(String::from("mission")));
                }
                return Ok(PolicyScope::Workspace(logical));
            }
            Ok(PolicyScope::Workspace(norm))
        }
        PolicyScope::Service(svc) => {
            if target_kind != TargetKind::Service {
                return Err(PresetError::TargetScopeMismatch);
            }
            if svc == "*" || svc.eq_ignore_ascii_case("global") || svc.eq_ignore_ascii_case("all") {
                return Err(PresetError::WildcardForbidden);
            }
            if !is_valid_service_name(svc) {
                return Err(PresetError::InvalidScope);
            }
            Ok(PolicyScope::Service(svc.clone()))
        }
    }
}

pub(crate) fn validate_rule(rule: &AutonomyRule) -> Result<PolicyScope, PresetError> {
    validate_identifier(&rule.rule_id, MAX_RULE_LABEL_LEN)?;
    if rule.actor.is_none() && rule.actor_kind.is_none() {
        return Err(PresetError::WildcardForbidden);
    }
    if let Some(ref actor) = rule.actor {
        if actor == "*" {
            return Err(PresetError::WildcardForbidden);
        }
        if contains_coarse_tier_keyword(actor) {
            return Err(PresetError::CoarseTierForbidden);
        }
        validate_agent_name(actor).map_err(|_| PresetError::InvalidActor)?;
    }
    if rule.max_ttl_ms == 0 || rule.max_ttl_ms > MAX_AGENT_TTL {
        return Err(PresetError::InvalidTtl);
    }
    if rule.actions.is_empty() {
        return Err(PresetError::EmptyActions);
    }
    if rule.actions == ActionMask::ALL {
        return Err(PresetError::WildcardForbidden);
    }
    if let Some(ref dest) = rule.destination {
        let trimmed = dest.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_TEXT_FIELD_LEN
            || trimmed.contains('*')
            || trimmed.chars().any(char::is_control)
        {
            return Err(PresetError::InvalidDestination);
        }
    }
    if (rule.effect_kind.is_forbidden_for_agents()
        || (rule.target_kind == TargetKind::OriginalOnly
            && rule.actions.contains(ActionMask::DELETE)))
        && rule.confirmation != RuleConfirmation::Forbidden
    {
        return Err(PresetError::OriginalDeletionForbidden);
    }
    if rule.effect_kind.requires_exact_confirmation() {
        if rule.confirmation == RuleConfirmation::None {
            return Err(PresetError::ConfirmationBypassForbidden);
        }
        if rule.confirmation == RuleConfirmation::Required && rule.destination.is_none() {
            return Err(PresetError::InvalidDestination);
        }
    }
    if (rule.actions.contains(ActionMask::ADMIN) || rule.actions.contains(ActionMask::ROLLBACK))
        && rule.confirmation == RuleConfirmation::None
    {
        return Err(PresetError::ConfirmationBypassForbidden);
    }
    compile_scope_for_policy(&rule.resource_scope, rule.target_kind)
}

/// Strictly compiles an [`AutonomyPreset`] into concrete `ADR-0002` [`AgentPolicy`] rules
/// compatible with [`crate::policy::render_policy`] and [`crate::policy::parse_policy`].
///
/// Rejects coarse tier keywords, unbounded TTLs, global/root wildcards, `/vault` scopes,
/// or any attempt to bypass `ConfirmationPolicy::Required` on sensitive effects or allow
/// original-file deletion. `RuleConfirmation::Forbidden` rules emit no allowing `PolicyRule`.
pub fn compile_preset_to_policy(preset: &AutonomyPreset) -> Result<AgentPolicy, PresetError> {
    if preset.schema_version != AUTONOMY_PRESET_SCHEMA_VERSION {
        return Err(PresetError::BadSchemaVersion);
    }
    validate_identifier(&preset.preset_id, MAX_PRESET_ID_LEN)?;
    if preset.title.trim().is_empty()
        || preset.title.len() > MAX_TEXT_FIELD_LEN
        || preset.title.chars().any(char::is_control)
    {
        return Err(PresetError::InvalidIdentifier);
    }
    if contains_coarse_tier_keyword(&preset.title) {
        return Err(PresetError::CoarseTierForbidden);
    }
    if preset.expires_tick <= preset.created_tick
        || (preset.expires_tick - preset.created_tick) > MAX_AGENT_TTL_TICKS
    {
        return Err(PresetError::InvalidTtl);
    }
    if preset.rules.len() > MAX_PRESET_RULES {
        return Err(PresetError::TooManyRules);
    }

    let mut seen_ids: Vec<&str> = Vec::with_capacity(preset.rules.len());
    let mut compiled_rules: Vec<PolicyRule> = Vec::new();
    for rule in &preset.rules {
        if seen_ids.contains(&rule.rule_id.as_str()) {
            return Err(PresetError::DuplicateRuleId);
        }
        seen_ids.push(rule.rule_id.as_str());
        let compiled_scope = validate_rule(rule)?;
        let Some(confirmation) = rule.confirmation.to_confirmation_policy() else {
            // Forbidden rules intentionally emit NO allowing PolicyRule (deny-by-default).
            continue;
        };
        compiled_rules.push(PolicyRule {
            label: rule.rule_id.clone(),
            agent_name: rule.actor.clone(),
            kind: rule.actor_kind,
            scope: compiled_scope,
            actions: rule.actions,
            confirmation,
            max_ttl_ms: rule.max_ttl_ms,
        });
    }
    Ok(AgentPolicy {
        rules: compiled_rules,
    })
}
