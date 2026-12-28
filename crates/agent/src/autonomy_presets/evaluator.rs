// SPDX-License-Identifier: Apache-2.0
//! Layered precedence evaluator (`ManualOverride` > `GlobalPolicy` > `OrgPolicy` >
//! `MissionLimit` > `ParentGrant` > `AutonomyPreset`) with strict default-deny semantics
//! and branch-vs-original file enforcement.

use alloc::format;
use alloc::string::String;

use rustic_rbus::{ActionMask, AutonomyMode, normalize_workspace_path};

use crate::mission::path_within_scope;
use crate::policy::PolicyScope;
use crate::session::AgentKind;

use super::{
    AutonomyPreset, AutonomyRule, EffectKind, RuleConfirmation, TargetKind,
    extract_branch_logical_path, is_branch_target, is_vault_path,
};

/// Authority layer that produced an [`EffectiveDecision`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DecisionSource {
    ManualOverride,
    GlobalPolicy,
    OrgPolicy,
    MissionLimit,
    ParentGrant,
    AutonomyPreset,
    DefaultDeny,
}

impl DecisionSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ManualOverride => "manual_override",
            Self::GlobalPolicy => "global_policy",
            Self::OrgPolicy => "org_policy",
            Self::MissionLimit => "mission_limit",
            Self::ParentGrant => "parent_grant",
            Self::AutonomyPreset => "autonomy_preset",
            Self::DefaultDeny => "default_deny",
        }
    }
}

/// Effective execution outcome resolved across all overlapping layers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DecisionVerdict {
    AllowAuto,
    RequireExactApproval,
    Deny,
}

impl DecisionVerdict {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AllowAuto => "allow_auto",
            Self::RequireExactApproval => "require_exact_approval",
            Self::Deny => "deny",
        }
    }
}

/// Complete decision returned by [`resolve_effective_decision`] and [`evaluate_file_operation`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectiveDecision {
    pub verdict: DecisionVerdict,
    pub source: DecisionSource,
    pub reason: String,
    pub matched_rule_id: Option<String>,
}

impl EffectiveDecision {
    pub fn allow_auto(
        source: DecisionSource,
        reason: impl Into<String>,
        matched_rule_id: Option<String>,
    ) -> Self {
        Self {
            verdict: DecisionVerdict::AllowAuto,
            source,
            reason: reason.into(),
            matched_rule_id,
        }
    }

    pub fn require_exact_approval(
        source: DecisionSource,
        reason: impl Into<String>,
        matched_rule_id: Option<String>,
    ) -> Self {
        Self {
            verdict: DecisionVerdict::RequireExactApproval,
            source,
            reason: reason.into(),
            matched_rule_id,
        }
    }

    pub fn deny(
        source: DecisionSource,
        reason: impl Into<String>,
        matched_rule_id: Option<String>,
    ) -> Self {
        Self {
            verdict: DecisionVerdict::Deny,
            source,
            reason: reason.into(),
            matched_rule_id,
        }
    }
}

/// Concrete target addressed by an [`OperationRequest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OperationTarget {
    Path(String),
    Service(String),
}

/// Concrete operation evaluated against governance layers and active presets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationRequest {
    pub actor: String,
    pub actor_kind: AgentKind,
    pub target: OperationTarget,
    pub action: ActionMask,
    pub destination: Option<String>,
    pub effect_kind: EffectKind,
    pub now_tick: u64,
}

/// Constraint or grant entry contributed by a governance layer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyLayerEntry {
    pub layer: DecisionSource,
    pub rule_id: String,
    pub actor: Option<String>,
    pub actor_kind: Option<AgentKind>,
    pub scope: PolicyScope,
    pub target_kind: TargetKind,
    pub actions: ActionMask,
    pub destination: Option<String>,
    pub verdict: DecisionVerdict,
    pub expires_tick: Option<u64>,
    pub reason: String,
}

impl PolicyLayerEntry {
    fn matches(&self, req: &OperationRequest) -> bool {
        let name_ok = self
            .actor
            .as_deref()
            .is_none_or(|expected| expected == req.actor);
        let kind_ok = self
            .actor_kind
            .is_none_or(|expected| expected == req.actor_kind);
        if !name_ok || !kind_ok || req.action.is_empty() || !self.actions.contains(req.action) {
            return false;
        }
        if let Some(ref dest) = self.destination
            && req.destination.as_deref() != Some(dest.as_str())
        {
            return false;
        }
        target_matches_scope(&self.scope, self.target_kind, &req.target)
    }

    fn is_expired_at(&self, now_tick: u64) -> bool {
        self.expires_tick.is_some_and(|exp| now_tick >= exp)
    }
}

/// Overlapping authority layers evaluated by [`resolve_effective_decision`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecisionContext<'a> {
    pub mode: AutonomyMode,
    pub manual_override: Option<DecisionVerdict>,
    pub global_rules: &'a [PolicyLayerEntry],
    pub org_rules: &'a [PolicyLayerEntry],
    pub mission_limits: &'a [PolicyLayerEntry],
    pub parent_grants: &'a [PolicyLayerEntry],
    pub require_live_parent_grant: bool,
    pub active_preset: Option<&'a AutonomyPreset>,
}

impl Default for DecisionContext<'_> {
    fn default() -> Self {
        Self {
            mode: AutonomyMode::Manual,
            manual_override: None,
            global_rules: &[],
            org_rules: &[],
            mission_limits: &[],
            parent_grants: &[],
            require_live_parent_grant: false,
            active_preset: None,
        }
    }
}

pub(super) fn target_matches_scope(
    scope: &PolicyScope,
    target_kind: TargetKind,
    target: &OperationTarget,
) -> bool {
    match (scope, target_kind, target) {
        (PolicyScope::Service(expected), TargetKind::Service, OperationTarget::Service(actual)) => {
            expected == actual
        }
        (PolicyScope::Workspace(rule_scope), TargetKind::BranchOnly, OperationTarget::Path(p)) => {
            let Ok(norm_p) = normalize_workspace_path(p) else {
                return false;
            };
            let Some((_, logical_p)) = extract_branch_logical_path(&norm_p) else {
                return false;
            };
            if let Ok(norm_rule) = normalize_workspace_path(rule_scope) {
                if norm_rule.starts_with("/missions/") {
                    return path_within_scope(&norm_p, &norm_rule);
                }
                return path_within_scope(&logical_p, &norm_rule);
            }
            false
        }
        (
            PolicyScope::Workspace(rule_scope),
            TargetKind::OriginalOnly,
            OperationTarget::Path(p),
        ) => {
            let Ok(norm_p) = normalize_workspace_path(p) else {
                return false;
            };
            if is_branch_target(&norm_p) || is_vault_path(&norm_p) {
                return false;
            }
            normalize_workspace_path(rule_scope)
                .is_ok_and(|norm_rule| path_within_scope(&norm_p, &norm_rule))
        }
        (
            PolicyScope::Workspace(rule_scope),
            TargetKind::WorkspacePath,
            OperationTarget::Path(p),
        ) => {
            let Ok(norm_p) = normalize_workspace_path(p) else {
                return false;
            };
            if is_vault_path(&norm_p) {
                return false;
            }
            let effective_path =
                extract_branch_logical_path(&norm_p).map_or(norm_p, |(_, logical)| logical);
            normalize_workspace_path(rule_scope)
                .is_ok_and(|norm_rule| path_within_scope(&effective_path, &norm_rule))
        }
        _ => false,
    }
}

fn evaluate_layer_slice(
    layer: DecisionSource,
    entries: &[PolicyLayerEntry],
    req: &OperationRequest,
) -> Option<EffectiveDecision> {
    let mut require_hit: Option<&PolicyLayerEntry> = None;
    let mut allow_hit: Option<&PolicyLayerEntry> = None;
    let mut expired_hit: Option<&PolicyLayerEntry> = None;

    for entry in entries {
        if !entry.matches(req) {
            continue;
        }
        if entry.is_expired_at(req.now_tick) {
            expired_hit.get_or_insert(entry);
            continue;
        }
        match entry.verdict {
            DecisionVerdict::Deny => {
                return Some(EffectiveDecision::deny(
                    layer,
                    if entry.reason.is_empty() {
                        format!("denied by {}", layer.as_str())
                    } else {
                        entry.reason.clone()
                    },
                    Some(entry.rule_id.clone()),
                ));
            }
            DecisionVerdict::RequireExactApproval => {
                require_hit.get_or_insert(entry);
            }
            DecisionVerdict::AllowAuto => {
                allow_hit.get_or_insert(entry);
            }
        }
    }

    if let Some(entry) = require_hit {
        return Some(EffectiveDecision::require_exact_approval(
            layer,
            if entry.reason.is_empty() {
                format!("exact approval required by {}", layer.as_str())
            } else {
                entry.reason.clone()
            },
            Some(entry.rule_id.clone()),
        ));
    }
    if let Some(entry) = allow_hit {
        return Some(EffectiveDecision::allow_auto(
            layer,
            if entry.reason.is_empty() {
                format!("permitted by {}", layer.as_str())
            } else {
                entry.reason.clone()
            },
            Some(entry.rule_id.clone()),
        ));
    }
    if let Some(entry) = expired_hit {
        return Some(EffectiveDecision::deny(
            layer,
            format!("{} rule '{}' expired", layer.as_str(), entry.rule_id),
            Some(entry.rule_id.clone()),
        ));
    }
    None
}

fn evaluate_preset_layer(
    preset: &AutonomyPreset,
    req: &OperationRequest,
) -> Option<EffectiveDecision> {
    if preset.is_expired_at(req.now_tick) {
        return Some(EffectiveDecision::deny(
            DecisionSource::AutonomyPreset,
            format!("autonomy preset '{}' expired", preset.preset_id),
            None,
        ));
    }
    let mut require_hit: Option<&AutonomyRule> = None;
    let mut allow_hit: Option<&AutonomyRule> = None;
    for rule in &preset.rules {
        if !rule.matches_operation(req) {
            continue;
        }
        match rule.confirmation {
            RuleConfirmation::Forbidden => {
                return Some(EffectiveDecision::deny(
                    DecisionSource::AutonomyPreset,
                    format!(
                        "forbidden by autonomy preset '{}' rule '{}'",
                        preset.preset_id, rule.rule_id
                    ),
                    Some(rule.rule_id.clone()),
                ));
            }
            RuleConfirmation::Required => {
                require_hit.get_or_insert(rule);
            }
            RuleConfirmation::None => {
                allow_hit.get_or_insert(rule);
            }
        }
    }
    if let Some(rule) = require_hit {
        return Some(EffectiveDecision::require_exact_approval(
            DecisionSource::AutonomyPreset,
            format!(
                "exact approval required by preset '{}' rule '{}'",
                preset.preset_id, rule.rule_id
            ),
            Some(rule.rule_id.clone()),
        ));
    }
    if let Some(rule) = allow_hit {
        return Some(EffectiveDecision::allow_auto(
            DecisionSource::AutonomyPreset,
            format!(
                "allowed automatically by preset '{}' rule '{}'",
                preset.preset_id, rule.rule_id
            ),
            Some(rule.rule_id.clone()),
        ));
    }
    None
}

/// Evaluates overlapping governance layers and active presets with strict restrictive-wins
/// precedence (`ManualOverride` > `GlobalPolicy` > `OrgPolicy` > `MissionLimit` >
/// `ParentGrant` > `AutonomyPreset`), defaulting strictly to `Deny` for unresolved authority.
pub fn resolve_effective_decision(
    ctx: &DecisionContext<'_>,
    req: &OperationRequest,
) -> EffectiveDecision {
    // Unconditional ADR-0002 hard floor: malformed or /vault paths always fail closed.
    if let OperationTarget::Path(ref raw) = req.target {
        let Ok(norm) = normalize_workspace_path(raw) else {
            return EffectiveDecision::deny(
                DecisionSource::GlobalPolicy,
                "invalid workspace path rejected",
                None,
            );
        };
        if is_vault_path(&norm) || (norm.starts_with("/missions/") && !is_branch_target(&norm)) {
            return EffectiveDecision::deny(
                DecisionSource::GlobalPolicy,
                "protected /vault or malformed /missions path denied",
                None,
            );
        }
    }

    // Layer 1: Manual mode / explicit manual override blocks automatic dispatch immediately.
    if let Some(override_verdict) = ctx.manual_override {
        return match override_verdict {
            DecisionVerdict::Deny => EffectiveDecision::deny(
                DecisionSource::ManualOverride,
                "blocked by explicit manual override",
                None,
            ),
            DecisionVerdict::RequireExactApproval => EffectiveDecision::require_exact_approval(
                DecisionSource::ManualOverride,
                "exact approval enforced by explicit manual override",
                None,
            ),
            DecisionVerdict::AllowAuto => EffectiveDecision::deny(
                DecisionSource::ManualOverride,
                "manual override cannot bypass policy layers to grant auto-execution",
                None,
            ),
        };
    }
    if ctx.mode == AutonomyMode::Manual {
        return EffectiveDecision::deny(
            DecisionSource::ManualOverride,
            "manual mode active: automatic agent execution is disabled",
            None,
        );
    }

    let global = evaluate_layer_slice(DecisionSource::GlobalPolicy, ctx.global_rules, req);
    let org = evaluate_layer_slice(DecisionSource::OrgPolicy, ctx.org_rules, req);
    let mission = evaluate_layer_slice(DecisionSource::MissionLimit, ctx.mission_limits, req);
    let parent = evaluate_layer_slice(DecisionSource::ParentGrant, ctx.parent_grants, req);
    let preset = ctx
        .active_preset
        .and_then(|p| evaluate_preset_layer(p, req));

    // Precedence pass 1: any Deny wins, citing the highest-precedence denying layer.
    for candidate in [&global, &org, &mission, &parent, &preset] {
        if let Some(dec) = candidate
            && dec.verdict == DecisionVerdict::Deny
        {
            return dec.clone();
        }
    }

    // If a live parent grant is required, absence of a live matching parent grant denies.
    if ctx.require_live_parent_grant && parent.is_none() {
        return EffectiveDecision::deny(
            DecisionSource::ParentGrant,
            "missing live parent grant covering requested target and action",
            None,
        );
    }

    // Hard safety guard: original-file deletion is never allowed for delegated agents.
    if req.effect_kind.is_forbidden_for_agents()
        || (req.action.contains(ActionMask::DELETE)
            && matches!(&req.target, OperationTarget::Path(p) if !is_branch_target(p)))
    {
        return EffectiveDecision::deny(
            DecisionSource::GlobalPolicy,
            "original-file deletion is forbidden for delegated agents",
            None,
        );
    }

    // Precedence pass 2: any RequireExactApproval wins, citing highest-precedence layer.
    for candidate in [&global, &org, &mission, &parent, &preset] {
        if let Some(dec) = candidate
            && dec.verdict == DecisionVerdict::RequireExactApproval
        {
            return dec.clone();
        }
    }

    // Precedence pass 3: explicit AllowAuto.
    // When an active preset is attached, the preset must explicitly authorize the operation
    // (a broader parent grant or outer layer cannot silently bypass a narrower preset).
    let allow_candidate = if ctx.active_preset.is_some() {
        preset.filter(|d| d.verdict == DecisionVerdict::AllowAuto)
    } else {
        [mission, org, global]
            .into_iter()
            .flatten()
            .find(|d| d.verdict == DecisionVerdict::AllowAuto)
    };

    if let Some(allow_dec) = allow_candidate {
        // Sensitive external sends can NEVER bypass exact human approval even if misconfigured.
        if req.effect_kind.requires_exact_confirmation() {
            return EffectiveDecision::require_exact_approval(
                DecisionSource::GlobalPolicy,
                "sensitive external send always requires exact human approval",
                allow_dec.matched_rule_id,
            );
        }
        return allow_dec;
    }

    // Diagnostic note when a branch-only preset rule exists for the same effect on an original file.
    if let (OperationTarget::Path(p), Some(active)) = (&req.target, ctx.active_preset)
        && !is_branch_target(p)
        && let Ok(norm_p) = normalize_workspace_path(p)
        && let Some(branch_rule) = active.rules.iter().find(|r| {
            r.target_kind == TargetKind::BranchOnly
                && r.effect_kind == req.effect_kind
                && r.matches_actor(&req.actor, req.actor_kind)
                && r.actions.contains(req.action)
                && r.resource_scope
                    .folder_scope()
                    .is_some_and(|s| path_within_scope(&norm_p, s))
        })
    {
        return EffectiveDecision::deny(
            DecisionSource::AutonomyPreset,
            format!(
                "original target '{}' rejected: rule '{}' permits branch targets (/missions/<id>/...) only",
                norm_p, branch_rule.rule_id
            ),
            Some(branch_rule.rule_id.clone()),
        );
    }

    EffectiveDecision::deny(
        DecisionSource::DefaultDeny,
        "default deny: no authorizing rule covers target and action",
        None,
    )
}

/// Evaluates a concrete file operation, strictly enforcing branch-vs-original separation
/// (`BranchOnly` allows `/missions/<id>/work/...` and rejects `/work/...`).
pub fn evaluate_file_operation(
    ctx: &DecisionContext<'_>,
    actor: &str,
    actor_kind: AgentKind,
    path: &str,
    action: ActionMask,
    effect_kind: EffectKind,
    now_tick: u64,
) -> EffectiveDecision {
    let req = OperationRequest {
        actor: String::from(actor),
        actor_kind,
        target: OperationTarget::Path(String::from(path)),
        action,
        destination: None,
        effect_kind,
        now_tick,
    };
    resolve_effective_decision(ctx, &req)
}
