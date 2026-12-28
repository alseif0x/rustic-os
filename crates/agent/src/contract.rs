// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Pre-Mission Agent Contracts (`#309`): versioned structured mission
//! contracts, plain-language preview generated from the exact enforced contract struct,
//! narrowing-only authority intersection against [`AgentPolicy`] and live [`GrantRecord`]s,
//! stale-revision rejection, reviewed amendments, strict subagent limit propagation, and
//! mid-way cancellation that preserves completed external effects.
//!
//! Strictly in-memory (`ADR-0005`) and strictly tier-free (`ADR-0002`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_rbus::{
    ActionMask, ConfirmationPolicy, GrantId, GrantRecord, ResourceScope, SubjectId,
    is_valid_service_name, normalize_workspace_path,
};

pub use crate::contract_render::{
    compute_plan_digest, format_money_minor, render_contract_preview, render_contract_vs_receipts,
};
use crate::mission::path_within_scope;
use crate::policy::{AgentPolicy, PolicyScope};
use crate::session::{AGENT_TICK_MS, AgentKind, MAX_AGENT_TTL};

/// Stable schema identifier for every [`AgentContract`].
pub const CONTRACT_SCHEMA_VERSION: &str = "rustic-contract-v1";
/// Maximum finite contract time limit in milliseconds (matches 8-hour [`MAX_AGENT_TTL`]).
pub const MAX_CONTRACT_TIME_LIMIT_MS: u64 = MAX_AGENT_TTL;
/// Maximum retained amendments per contract.
pub const MAX_CONTRACT_AMENDMENTS: usize = 32;
/// Maximum text length for sanitized contract strings.
pub const MAX_CONTRACT_TEXT_LEN: usize = 256;

/// Lifecycle state of an [`AgentContract`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ContractStatus {
    Draft,
    Approved,
    Active,
    Completed,
    Cancelled,
}

impl ContractStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Draft => "draft",
            Self::Approved => "approved",
            Self::Active => "active",
            Self::Completed => "completed",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "draft" => Some(Self::Draft),
            "approved" => Some(Self::Approved),
            "active" => Some(Self::Active),
            "completed" => Some(Self::Completed),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }

    pub const fn allows_dispatch(self) -> bool {
        matches!(self, Self::Approved | Self::Active)
    }
}

/// Errors returned by contract validation, approval, dispatch intersection, amendment,
/// subagent derivation, and cancellation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContractError {
    InvalidField,
    InvalidScope,
    VaultScopeForbidden,
    TierForbidden,
    IndefiniteTimeLimitForbidden,
    UnresolvedRequirementsPresent,
    InvalidTransition,
    NotApproved,
    ContractCancelled,
    ActorMismatch,
    StaleTargetRevision,
    StalePlanDigest,
    TimeLimitExceeded,
    BudgetExceeded,
    ExcludedByContract,
    ScopeDenied,
    HostDenied,
    EffectDenied,
    PolicyDenied,
    GrantDenied,
    AmendmentReviewRequired,
    TooManyAmendments,
    SubagentExceedsParentLimits,
    SubagentScopeNotSubset,
    SubagentHostNotSubset,
    SubagentEffectNotSubset,
}

impl ContractError {
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidField => "invalid_contract_field",
            Self::InvalidScope => "invalid_contract_scope",
            Self::VaultScopeForbidden => "vault_scope_forbidden",
            Self::TierForbidden => "coarse_tier_forbidden",
            Self::IndefiniteTimeLimitForbidden => "indefinite_time_limit_forbidden",
            Self::UnresolvedRequirementsPresent => "unresolved_requirements_present",
            Self::InvalidTransition => "invalid_contract_transition",
            Self::NotApproved => "contract_not_approved",
            Self::ContractCancelled => "contract_cancelled",
            Self::ActorMismatch => "contract_actor_mismatch",
            Self::StaleTargetRevision => "stale_target_revision",
            Self::StalePlanDigest => "stale_plan_digest",
            Self::TimeLimitExceeded => "contract_time_limit_exceeded",
            Self::BudgetExceeded => "contract_budget_exceeded",
            Self::ExcludedByContract => "excluded_by_contract",
            Self::ScopeDenied => "contract_scope_denied",
            Self::HostDenied => "contract_host_denied",
            Self::EffectDenied => "contract_effect_denied",
            Self::PolicyDenied => "policy_denied",
            Self::GrantDenied => "grant_denied",
            Self::AmendmentReviewRequired => "amendment_review_required",
            Self::TooManyAmendments => "too_many_amendments",
            Self::SubagentExceedsParentLimits => "subagent_exceeds_parent_limits",
            Self::SubagentScopeNotSubset => "subagent_scope_not_subset",
            Self::SubagentHostNotSubset => "subagent_host_not_subset",
            Self::SubagentEffectNotSubset => "subagent_effect_not_subset",
        }
    }
}

/// Recorded history entry for an explicitly reviewed contract amendment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContractAmendment {
    pub from_version: u32,
    pub to_version: u32,
    pub amended_tick: u64,
    pub reviewer: String,
    pub reason: String,
    pub added_hosts: Vec<String>,
    pub added_readable_scopes: Vec<String>,
    pub added_writable_scopes: Vec<String>,
    pub added_effects: Vec<String>,
    pub new_spend_ceiling_minor: Option<u64>,
    pub new_time_limit_ms: Option<u64>,
    pub new_target_revision: Option<String>,
    pub new_plan_digest: Option<[u8; 32]>,
}

/// Reviewed input for expanding hosts/scopes/budget or updating revision on a contract.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContractAmendmentRequest {
    pub reviewer: String,
    pub reason: String,
    pub add_hosts: Vec<String>,
    pub add_readable_scopes: Vec<String>,
    pub add_writable_scopes: Vec<String>,
    pub add_effects: Vec<String>,
    pub new_spend_ceiling_minor: Option<u64>,
    pub new_time_limit_ms: Option<u64>,
    pub new_target_revision: Option<String>,
    pub new_plan_digest: Option<[u8; 32]>,
}

/// Completed external effect preserved across mid-way contract cancellation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletedEffectRecord {
    pub operation_id: String,
    pub target: String,
    pub effect: String,
    pub receipt_id: Option<u64>,
    pub completed_tick: u64,
}

/// Summary returned by [`AgentContract::cancel_midway`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CancelMidwayReport {
    pub contract_id: u64,
    pub cancelled_tick: u64,
    pub reason: String,
    pub cancelled_pending_steps: Vec<String>,
    pub preserved_completed_effects: Vec<CompletedEffectRecord>,
}

/// Input parameters for constructing a new draft [`AgentContract`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewAgentContractParams {
    pub contract_id: u64,
    pub plan_digest: [u8; 32],
    pub target_revision: String,
    pub objective: String,
    pub actor: String,
    pub actor_kind: AgentKind,
    pub time_limit_ms: u64,
    pub currency: String,
    pub spend_ceiling_minor: u64,
    pub readable_scopes: Vec<String>,
    pub writable_scopes: Vec<String>,
    pub allowed_hosts: Vec<String>,
    pub allowed_effects: Vec<String>,
    pub exclusions: Vec<String>,
    pub success_checks: Vec<String>,
    pub recovery_limits: Vec<String>,
    pub irreversible_actions: Vec<String>,
    pub affected_recipients: Vec<String>,
    pub unresolved_requirements: Vec<String>,
}

/// Versioned pre-mission agent contract (`rustic-contract-v1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentContract {
    pub schema_version: String,
    pub contract_id: u64,
    pub parent_contract_id: Option<u64>,
    pub version: u32,
    pub plan_digest: [u8; 32],
    pub target_revision: String,
    pub objective: String,
    pub actor: String,
    pub actor_kind: AgentKind,
    pub time_limit_ms: u64,
    pub started_tick: Option<u64>,
    pub currency: String,
    pub spend_ceiling_minor: u64,
    pub spent_minor: u64,
    pub readable_scopes: Vec<String>,
    pub writable_scopes: Vec<String>,
    pub allowed_hosts: Vec<String>,
    pub allowed_effects: Vec<String>,
    pub exclusions: Vec<String>,
    pub success_checks: Vec<String>,
    pub recovery_limits: Vec<String>,
    pub irreversible_actions: Vec<String>,
    pub affected_recipients: Vec<String>,
    pub unresolved_requirements: Vec<String>,
    pub status: ContractStatus,
    pub amendments: Vec<ContractAmendment>,
    pub pending_step_ids: Vec<String>,
    pub cancelled_step_ids: Vec<String>,
    pub completed_effects: Vec<CompletedEffectRecord>,
}

impl AgentContract {
    /// Validates and constructs a new `Draft` [`AgentContract`] at `version = 1`.
    pub fn new_draft(params: NewAgentContractParams) -> Result<Self, ContractError> {
        if params.contract_id == 0 {
            return Err(ContractError::InvalidField);
        }
        if params.time_limit_ms == 0 || params.time_limit_ms > MAX_CONTRACT_TIME_LIMIT_MS {
            return Err(ContractError::IndefiniteTimeLimitForbidden);
        }
        let target_revision = clean_text(&params.target_revision);
        let objective = clean_text(&params.objective);
        let actor = clean_text(&params.actor);
        let currency = clean_text(&params.currency).to_ascii_uppercase();
        if target_revision.is_empty()
            || objective.is_empty()
            || actor.is_empty()
            || currency.len() < 3
            || currency.len() > 8
            || !currency.bytes().all(|b| b.is_ascii_alphabetic())
        {
            return Err(ContractError::InvalidField);
        }
        Ok(Self {
            schema_version: String::from(CONTRACT_SCHEMA_VERSION),
            contract_id: params.contract_id,
            parent_contract_id: None,
            version: 1,
            plan_digest: params.plan_digest,
            target_revision,
            objective,
            actor,
            actor_kind: params.actor_kind,
            time_limit_ms: params.time_limit_ms,
            started_tick: None,
            currency,
            spend_ceiling_minor: params.spend_ceiling_minor,
            spent_minor: 0,
            readable_scopes: validate_scope_list(&params.readable_scopes)?,
            writable_scopes: validate_scope_list(&params.writable_scopes)?,
            allowed_hosts: normalize_hosts(&params.allowed_hosts)?,
            allowed_effects: normalize_effects(&params.allowed_effects)?,
            exclusions: normalize_exclusions(&params.exclusions)?,
            success_checks: clean_list(&params.success_checks),
            recovery_limits: clean_list(&params.recovery_limits),
            irreversible_actions: clean_list(&params.irreversible_actions),
            affected_recipients: clean_list(&params.affected_recipients),
            unresolved_requirements: clean_list(&params.unresolved_requirements),
            status: ContractStatus::Draft,
            amendments: Vec::new(),
            pending_step_ids: Vec::new(),
            cancelled_step_ids: Vec::new(),
            completed_effects: Vec::new(),
        })
    }

    pub fn approve(&mut self, tick: u64) -> Result<(), ContractError> {
        if self.status != ContractStatus::Draft {
            return Err(ContractError::InvalidTransition);
        }
        if !self.unresolved_requirements.is_empty() {
            return Err(ContractError::UnresolvedRequirementsPresent);
        }
        self.status = ContractStatus::Approved;
        self.started_tick = Some(tick);
        Ok(())
    }

    pub fn activate(&mut self, tick: u64) -> Result<(), ContractError> {
        if !self.status.allows_dispatch() {
            return Err(ContractError::InvalidTransition);
        }
        self.status = ContractStatus::Active;
        if self.started_tick.is_none() {
            self.started_tick = Some(tick);
        }
        Ok(())
    }

    pub fn complete(&mut self) -> Result<(), ContractError> {
        if !self.status.allows_dispatch() {
            return Err(ContractError::InvalidTransition);
        }
        self.status = ContractStatus::Completed;
        Ok(())
    }

    pub const fn elapsed_ms(&self, now_tick: u64) -> u64 {
        match self.started_tick {
            Some(start) => now_tick.saturating_sub(start).saturating_mul(AGENT_TICK_MS),
            None => 0,
        }
    }

    pub const fn remaining_time_ms(&self, now_tick: u64) -> u64 {
        self.time_limit_ms.saturating_sub(self.elapsed_ms(now_tick))
    }

    pub const fn remaining_budget_minor(&self) -> u64 {
        self.spend_ceiling_minor.saturating_sub(self.spent_minor)
    }

    pub fn record_spend(&mut self, cost_minor: u64) -> Result<u64, ContractError> {
        let next = self
            .spent_minor
            .checked_add(cost_minor)
            .ok_or(ContractError::BudgetExceeded)?;
        if next > self.spend_ceiling_minor {
            return Err(ContractError::BudgetExceeded);
        }
        self.spent_minor = next;
        Ok(self.remaining_budget_minor())
    }

    pub fn add_pending_step(&mut self, step_id: &str) {
        let clean = clean_text(step_id);
        if !clean.is_empty() && !self.pending_step_ids.contains(&clean) {
            self.pending_step_ids.push(clean);
        }
    }

    pub fn record_completed_effect(&mut self, step_id: Option<&str>, rec: CompletedEffectRecord) {
        if let Some(sid) = step_id {
            self.pending_step_ids.retain(|s| s != sid);
        }
        self.completed_effects.push(rec);
    }

    /// Applies an explicitly reviewed amendment, bumping `version` and appending to `amendments`.
    pub fn apply_amendment(
        &mut self,
        req: ContractAmendmentRequest,
        tick: u64,
    ) -> Result<&ContractAmendment, ContractError> {
        if matches!(
            self.status,
            ContractStatus::Cancelled | ContractStatus::Completed
        ) {
            return Err(ContractError::InvalidTransition);
        }
        if self.amendments.len() >= MAX_CONTRACT_AMENDMENTS {
            return Err(ContractError::TooManyAmendments);
        }
        let reviewer = clean_text(&req.reviewer);
        let reason = clean_text(&req.reason);
        if reviewer.is_empty() || reason.is_empty() {
            return Err(ContractError::AmendmentReviewRequired);
        }
        let added_hosts = normalize_hosts(&req.add_hosts)?;
        let added_readable = validate_scope_list(&req.add_readable_scopes)?;
        let added_writable = validate_scope_list(&req.add_writable_scopes)?;
        let added_effects = normalize_effects(&req.add_effects)?;
        if let Some(tl) = req.new_time_limit_ms
            && (tl == 0 || tl > MAX_CONTRACT_TIME_LIMIT_MS)
        {
            return Err(ContractError::IndefiniteTimeLimitForbidden);
        }
        if let Some(ceiling) = req.new_spend_ceiling_minor
            && ceiling < self.spent_minor
        {
            return Err(ContractError::BudgetExceeded);
        }
        let new_target_revision = match req.new_target_revision {
            Some(ref r) => {
                let c = clean_text(r);
                if c.is_empty() {
                    return Err(ContractError::InvalidField);
                }
                Some(c)
            }
            None => None,
        };

        for host in &added_hosts {
            push_unique(&mut self.allowed_hosts, host);
        }
        for scope in &added_readable {
            push_unique(&mut self.readable_scopes, scope);
        }
        for scope in &added_writable {
            push_unique(&mut self.writable_scopes, scope);
        }
        for eff in &added_effects {
            push_unique(&mut self.allowed_effects, eff);
        }
        if let Some(ceiling) = req.new_spend_ceiling_minor {
            self.spend_ceiling_minor = ceiling;
        }
        if let Some(tl) = req.new_time_limit_ms {
            self.time_limit_ms = tl;
        }
        if let Some(ref rev) = new_target_revision {
            self.target_revision = rev.clone();
        }
        if let Some(digest) = req.new_plan_digest {
            self.plan_digest = digest;
        }

        let from_version = self.version;
        self.version = self.version.saturating_add(1);
        self.amendments.push(ContractAmendment {
            from_version,
            to_version: self.version,
            amended_tick: tick,
            reviewer,
            reason,
            added_hosts,
            added_readable_scopes: added_readable,
            added_writable_scopes: added_writable,
            added_effects,
            new_spend_ceiling_minor: req.new_spend_ceiling_minor,
            new_time_limit_ms: req.new_time_limit_ms,
            new_target_revision,
            new_plan_digest: req.new_plan_digest,
        });
        Ok(self.amendments.last().expect("pushed amendment"))
    }

    /// Cancels pending steps and blocks future dispatch while preserving completed external effects.
    pub fn cancel_midway(
        &mut self,
        reason: &str,
        tick: u64,
    ) -> Result<CancelMidwayReport, ContractError> {
        if self.status == ContractStatus::Completed {
            return Err(ContractError::InvalidTransition);
        }
        let cancelled_pending = core::mem::take(&mut self.pending_step_ids);
        for sid in &cancelled_pending {
            push_unique(&mut self.cancelled_step_ids, sid);
        }
        self.status = ContractStatus::Cancelled;
        Ok(CancelMidwayReport {
            contract_id: self.contract_id,
            cancelled_tick: tick,
            reason: clean_text(reason),
            cancelled_pending_steps: cancelled_pending,
            preserved_completed_effects: self.completed_effects.clone(),
        })
    }
}

/// Dispatch attempt checked by [`authorize_dispatch`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DispatchRequest<'a> {
    pub actor: &'a str,
    pub actor_kind: AgentKind,
    pub subject: SubjectId,
    pub action: ActionMask,
    pub scope: &'a PolicyScope,
    pub host: Option<&'a str>,
    pub effect: &'a str,
    pub current_target_revision: &'a str,
    pub current_plan_digest: [u8; 32],
    pub estimated_cost_minor: u64,
    pub now_tick: u64,
}

/// Authorized narrowed dispatch decision produced by [`authorize_dispatch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DispatchAuthorization {
    pub confirmation: ConfirmationPolicy,
    pub matched_grant_id: GrantId,
    pub remaining_time_ms: u64,
    pub remaining_budget_minor: u64,
}

/// Strict narrowing-only dispatch intersection across [`AgentContract`], [`AgentPolicy`],
/// live [`GrantRecord`]s, plan digest, target revision, time/spend limits, hosts, scopes,
/// effects, and exclusions. Never grants an operation forbidden by [`AgentPolicy`].
pub fn authorize_dispatch(
    contract: &AgentContract,
    policy: &AgentPolicy,
    active_grants: &[GrantRecord],
    req: &DispatchRequest<'_>,
) -> Result<DispatchAuthorization, ContractError> {
    match contract.status {
        ContractStatus::Cancelled => return Err(ContractError::ContractCancelled),
        ContractStatus::Draft | ContractStatus::Completed => {
            return Err(ContractError::NotApproved);
        }
        ContractStatus::Approved | ContractStatus::Active => {}
    }
    if req.actor != contract.actor || req.actor_kind != contract.actor_kind {
        return Err(ContractError::ActorMismatch);
    }
    if req.current_target_revision != contract.target_revision {
        return Err(ContractError::StaleTargetRevision);
    }
    if req.current_plan_digest != contract.plan_digest {
        return Err(ContractError::StalePlanDigest);
    }
    let elapsed_ms = contract.elapsed_ms(req.now_tick);
    if elapsed_ms >= contract.time_limit_ms {
        return Err(ContractError::TimeLimitExceeded);
    }
    let projected_spend = contract
        .spent_minor
        .checked_add(req.estimated_cost_minor)
        .ok_or(ContractError::BudgetExceeded)?;
    if projected_spend > contract.spend_ceiling_minor {
        return Err(ContractError::BudgetExceeded);
    }
    if let PolicyScope::Workspace(raw_path) = req.scope {
        let norm = normalize_workspace_path(raw_path).map_err(|_| ContractError::InvalidScope)?;
        if norm == "/vault" || norm.starts_with("/vault/") {
            return Err(ContractError::VaultScopeForbidden);
        }
    }
    if is_excluded(&contract.exclusions, req.scope, req.host, req.effect) {
        return Err(ContractError::ExcludedByContract);
    }
    if is_mutating_action(req.action) {
        if !scope_list_covers(&contract.writable_scopes, req.scope) {
            return Err(ContractError::ScopeDenied);
        }
    } else if !scope_list_covers(&contract.readable_scopes, req.scope)
        && !scope_list_covers(&contract.writable_scopes, req.scope)
    {
        return Err(ContractError::ScopeDenied);
    }
    if let Some(host) = req.host {
        let norm_host = normalize_host(host)?;
        if !contract.allowed_hosts.iter().any(|h| h == &norm_host) {
            return Err(ContractError::HostDenied);
        }
    }
    let norm_effect = clean_text(req.effect);
    if norm_effect.is_empty()
        || !contract
            .allowed_effects
            .iter()
            .any(|e| e.eq_ignore_ascii_case(&norm_effect))
    {
        return Err(ContractError::EffectDenied);
    }

    let matched_rules: Vec<_> = policy
        .matching_rules(req.actor, req.actor_kind)
        .into_iter()
        .filter(|rule| {
            elapsed_ms < rule.max_ttl_ms
                && policy_rule_covers(&rule.scope, rule.actions, req.scope, req.action)
        })
        .collect();
    if matched_rules.is_empty() {
        return Err(ContractError::PolicyDenied);
    }
    let policy_confirm = matched_rules
        .iter()
        .any(|r| r.confirmation == ConfirmationPolicy::Required);

    let matched_grant = active_grants
        .iter()
        .find(|g| {
            g.subject == req.subject
                && !g.revoked
                && g.expires_tick.is_none_or(|exp| req.now_tick < exp)
                && grant_covers(&g.scope, g.actions, req.scope, req.action)
        })
        .ok_or(ContractError::GrantDenied)?;

    let irreversible = contract
        .irreversible_actions
        .iter()
        .any(|a| a.eq_ignore_ascii_case(&norm_effect));
    let confirmation = if policy_confirm
        || matched_grant.confirmation == ConfirmationPolicy::Required
        || irreversible
    {
        ConfirmationPolicy::Required
    } else {
        ConfirmationPolicy::None
    };

    Ok(DispatchAuthorization {
        confirmation,
        matched_grant_id: matched_grant.id,
        remaining_time_ms: contract.time_limit_ms.saturating_sub(elapsed_ms),
        remaining_budget_minor: contract.spend_ceiling_minor.saturating_sub(projected_spend),
    })
}

/// Parameters for deriving a narrowed subagent contract from an active parent contract.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubagentContractParams {
    pub child_contract_id: u64,
    pub child_actor: String,
    pub child_actor_kind: AgentKind,
    pub child_objective: String,
    pub requested_time_limit_ms: u64,
    pub requested_spend_ceiling_minor: u64,
    pub requested_readable_scopes: Vec<String>,
    pub requested_writable_scopes: Vec<String>,
    pub requested_hosts: Vec<String>,
    pub requested_effects: Vec<String>,
    pub now_tick: u64,
}

/// Derives a child subagent contract propagating strictly remaining time & budget limits
/// and strict subset scopes, hosts, and effects.
pub fn derive_subagent_contract(
    parent: &AgentContract,
    params: SubagentContractParams,
) -> Result<AgentContract, ContractError> {
    match parent.status {
        ContractStatus::Cancelled => return Err(ContractError::ContractCancelled),
        ContractStatus::Draft | ContractStatus::Completed => {
            return Err(ContractError::NotApproved);
        }
        ContractStatus::Approved | ContractStatus::Active => {}
    }
    let remaining_time = parent.remaining_time_ms(params.now_tick);
    if remaining_time == 0 {
        return Err(ContractError::TimeLimitExceeded);
    }
    if params.requested_time_limit_ms == 0
        || params.requested_time_limit_ms > remaining_time
        || params.requested_spend_ceiling_minor > parent.remaining_budget_minor()
    {
        return Err(ContractError::SubagentExceedsParentLimits);
    }

    let child_readable = validate_scope_list(&params.requested_readable_scopes)?;
    let child_writable = validate_scope_list(&params.requested_writable_scopes)?;
    let child_hosts = normalize_hosts(&params.requested_hosts)?;
    let child_effects = normalize_effects(&params.requested_effects)?;

    for s in &child_readable {
        let parsed = parse_scope_str(s)?;
        if !scope_list_covers(&parent.readable_scopes, &parsed)
            && !scope_list_covers(&parent.writable_scopes, &parsed)
        {
            return Err(ContractError::SubagentScopeNotSubset);
        }
    }
    for s in &child_writable {
        let parsed = parse_scope_str(s)?;
        if !scope_list_covers(&parent.writable_scopes, &parsed) {
            return Err(ContractError::SubagentScopeNotSubset);
        }
    }
    for h in &child_hosts {
        if !parent.allowed_hosts.iter().any(|ph| ph == h) {
            return Err(ContractError::SubagentHostNotSubset);
        }
    }
    for eff in &child_effects {
        if !parent
            .allowed_effects
            .iter()
            .any(|pe| pe.eq_ignore_ascii_case(eff))
        {
            return Err(ContractError::SubagentEffectNotSubset);
        }
    }

    let mut child = AgentContract::new_draft(NewAgentContractParams {
        contract_id: params.child_contract_id,
        plan_digest: parent.plan_digest,
        target_revision: parent.target_revision.clone(),
        objective: params.child_objective,
        actor: params.child_actor,
        actor_kind: params.child_actor_kind,
        time_limit_ms: params.requested_time_limit_ms,
        currency: parent.currency.clone(),
        spend_ceiling_minor: params.requested_spend_ceiling_minor,
        readable_scopes: child_readable,
        writable_scopes: child_writable,
        allowed_hosts: child_hosts,
        allowed_effects: child_effects,
        exclusions: parent.exclusions.clone(),
        success_checks: parent.success_checks.clone(),
        recovery_limits: parent.recovery_limits.clone(),
        irreversible_actions: parent.irreversible_actions.clone(),
        affected_recipients: parent.affected_recipients.clone(),
        unresolved_requirements: Vec::new(),
    })?;
    child.parent_contract_id = Some(parent.contract_id);
    child.status = ContractStatus::Active;
    child.started_tick = Some(params.now_tick);
    Ok(child)
}

fn clean_text(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_CONTRACT_TEXT_LEN)
        .collect()
}

fn clean_list(items: &[String]) -> Vec<String> {
    items
        .iter()
        .map(|s| clean_text(s))
        .filter(|s| !s.is_empty())
        .collect()
}

fn is_forbidden_tier_token(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "low" | "medium" | "high" | "total" | "all" | "*" | "global" | "tier:low" | "tier:high"
    )
}

fn validate_scope_list(scopes: &[String]) -> Result<Vec<String>, ContractError> {
    let mut out = Vec::with_capacity(scopes.len());
    for raw in scopes {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if is_forbidden_tier_token(trimmed) {
            return Err(ContractError::TierForbidden);
        }
        if let Some(svc) = trimmed.strip_prefix("service:") {
            if !is_valid_service_name(svc) {
                return Err(ContractError::InvalidScope);
            }
            push_unique(&mut out, &format!("service:{svc}"));
        } else {
            let norm =
                normalize_workspace_path(trimmed).map_err(|_| ContractError::InvalidScope)?;
            if norm == "/vault" || norm.starts_with("/vault/") {
                return Err(ContractError::VaultScopeForbidden);
            }
            push_unique(&mut out, &norm);
        }
    }
    Ok(out)
}

fn normalize_host(raw: &str) -> Result<String, ContractError> {
    let clean = clean_text(raw).to_ascii_lowercase();
    if clean.is_empty() || is_forbidden_tier_token(&clean) || clean.contains('*') {
        return Err(ContractError::TierForbidden);
    }
    if clean.contains('/') || clean.contains(' ') {
        return Err(ContractError::InvalidField);
    }
    Ok(clean)
}

fn normalize_hosts(hosts: &[String]) -> Result<Vec<String>, ContractError> {
    let mut out = Vec::with_capacity(hosts.len());
    for raw in hosts {
        if !raw.trim().is_empty() {
            push_unique(&mut out, &normalize_host(raw)?);
        }
    }
    Ok(out)
}

fn normalize_effects(effects: &[String]) -> Result<Vec<String>, ContractError> {
    let mut out = Vec::with_capacity(effects.len());
    for raw in effects {
        let clean = clean_text(raw);
        if clean.is_empty() {
            continue;
        }
        if is_forbidden_tier_token(&clean) {
            return Err(ContractError::TierForbidden);
        }
        push_unique(&mut out, &clean);
    }
    Ok(out)
}

fn normalize_exclusions(exclusions: &[String]) -> Result<Vec<String>, ContractError> {
    let mut out = Vec::with_capacity(exclusions.len());
    for raw in exclusions {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('/') {
            let norm =
                normalize_workspace_path(trimmed).map_err(|_| ContractError::InvalidScope)?;
            push_unique(&mut out, &norm);
        } else {
            push_unique(&mut out, &clean_text(trimmed));
        }
    }
    Ok(out)
}

fn parse_scope_str(raw: &str) -> Result<PolicyScope, ContractError> {
    if let Some(svc) = raw.strip_prefix("service:") {
        if !is_valid_service_name(svc) {
            return Err(ContractError::InvalidScope);
        }
        return Ok(PolicyScope::Service(String::from(svc)));
    }
    let norm = normalize_workspace_path(raw).map_err(|_| ContractError::InvalidScope)?;
    if norm == "/vault" || norm.starts_with("/vault/") {
        return Err(ContractError::VaultScopeForbidden);
    }
    Ok(PolicyScope::Workspace(norm))
}

fn push_unique(vec: &mut Vec<String>, val: &str) {
    if !vec.iter().any(|existing| existing == val) {
        vec.push(String::from(val));
    }
}

const fn is_mutating_action(action: ActionMask) -> bool {
    let mutating_bits = ActionMask::WRITE
        .union(ActionMask::CREATE)
        .union(ActionMask::DELETE)
        .union(ActionMask::SNAPSHOT)
        .union(ActionMask::ROLLBACK)
        .union(ActionMask::EXEC)
        .union(ActionMask::ADMIN);
    !action.intersection(mutating_bits).is_empty()
}

fn is_excluded(
    exclusions: &[String],
    scope: &PolicyScope,
    host: Option<&str>,
    effect: &str,
) -> bool {
    let scope_str = scope.as_display();
    let norm_host = host.map(|h| h.trim().to_ascii_lowercase());
    let eff_lower = effect.trim().to_ascii_lowercase();
    for excl in exclusions {
        if excl.starts_with('/') {
            if let PolicyScope::Workspace(target) = scope
                && let Ok(norm_target) = normalize_workspace_path(target)
                && path_within_scope(&norm_target, excl)
            {
                return true;
            }
            continue;
        }
        let excl_lower = excl.to_ascii_lowercase();
        if scope_str.eq_ignore_ascii_case(&excl_lower) || eff_lower == excl_lower {
            return true;
        }
        if let Some(ref h) = norm_host {
            let suffix = excl_lower.trim_start_matches("*.").trim_start_matches('.');
            if h == &excl_lower || h == suffix || h.ends_with(&format!(".{suffix}")) {
                return true;
            }
        }
    }
    false
}

fn scope_list_covers(scopes: &[String], target: &PolicyScope) -> bool {
    match target {
        PolicyScope::Workspace(raw_path) => normalize_workspace_path(raw_path).is_ok_and(|norm| {
            scopes
                .iter()
                .filter(|s| !s.starts_with("service:"))
                .any(|allowed| path_within_scope(&norm, allowed))
        }),
        PolicyScope::Service(svc) => {
            let want = format!("service:{svc}");
            scopes.iter().any(|allowed| allowed == &want)
        }
    }
}

fn policy_rule_covers(
    rule_scope: &PolicyScope,
    rule_actions: ActionMask,
    target_scope: &PolicyScope,
    required_action: ActionMask,
) -> bool {
    match (rule_scope, target_scope) {
        (PolicyScope::Workspace(rule_dir), PolicyScope::Workspace(target_path)) => {
            normalize_workspace_path(target_path)
                .is_ok_and(|norm| path_within_scope(&norm, rule_dir))
                && rule_actions.contains(required_action)
        }
        (PolicyScope::Service(rule_svc), PolicyScope::Service(target_svc)) => {
            rule_svc == target_svc && rule_actions.contains(required_action)
        }
        (PolicyScope::Service(rule_svc), PolicyScope::Workspace(target_path))
            if rule_svc == "mission"
                && normalize_workspace_path(target_path)
                    .is_ok_and(|norm| norm == "/missions" || norm.starts_with("/missions/")) =>
        {
            if is_mutating_action(required_action) {
                rule_actions.contains(ActionMask::SNAPSHOT)
                    || rule_actions.contains(ActionMask::WRITE)
            } else {
                rule_actions.contains(ActionMask::READ)
            }
        }
        _ => false,
    }
}

fn grant_covers(
    grant_scope: &ResourceScope,
    grant_actions: ActionMask,
    target_scope: &PolicyScope,
    required_action: ActionMask,
) -> bool {
    if grant_scope.covers(&target_scope.to_resource_scope())
        && grant_actions.contains(required_action)
    {
        return true;
    }
    if let (ResourceScope::Service(svc), PolicyScope::Workspace(target_path)) =
        (grant_scope, target_scope)
        && svc == "mission"
        && normalize_workspace_path(target_path)
            .is_ok_and(|norm| norm == "/missions" || norm.starts_with("/missions/"))
    {
        return if is_mutating_action(required_action) {
            grant_actions.contains(ActionMask::SNAPSHOT)
                || grant_actions.contains(ActionMask::WRITE)
        } else {
            grant_actions.contains(ActionMask::READ)
        };
    }
    false
}
