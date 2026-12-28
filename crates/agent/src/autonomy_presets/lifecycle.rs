// SPDX-License-Identifier: Apache-2.0
//! Autonomy profile lifecycle controls: plain-language/rule-diff preview, supply-chain
//! change detection, zero-stale-dispatch [`QueuedJobQueue`], expiration, reset, and
//! immediate revocation.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_rbus::AutonomyMode;

use crate::policy::{AgentPolicy, format_action_mask, render_policy};

use super::{
    AutonomyPreset, AutonomyRecommendation, AutonomyRule, DecisionContext, DecisionVerdict,
    DeclinedRecommendation, EffectiveDecision, MAX_DECLINED_RECOMMENDATIONS, MAX_PRESET_ID_LEN,
    MAX_QUEUED_JOBS, MAX_STORED_PRESETS, MAX_TEXT_FIELD_LEN, OperationRequest, PresetError,
    RuleConfirmation, built_in_starter_presets, compile_preset_to_policy,
    resolve_effective_decision, validate_identifier,
};

/// Kind of change between a current and candidate preset rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleDiffKind {
    Added,
    Removed,
    Modified,
    Unchanged,
}

/// Concrete per-rule diff entry surfaced by [`preview_preset`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PresetRuleDiff {
    pub rule_id: String,
    pub kind: RuleDiffKind,
    pub summary: String,
}

/// Plain-language + concrete `ADR-0002` diff preview of an [`AutonomyPreset`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PresetPreview {
    pub preset_id: String,
    pub schema_version: String,
    pub revision: u64,
    pub plain_language_lines: Vec<String>,
    pub rule_diffs: Vec<PresetRuleDiff>,
    pub compiled_policy_text: String,
    pub sensitive_guards: Vec<String>,
}

fn describe_rule_plain(rule: &AutonomyRule) -> String {
    let who = match (&rule.actor, rule.actor_kind) {
        (Some(a), Some(k)) => format!("{a} ({})", k.as_str()),
        (Some(a), None) => a.clone(),
        (None, Some(k)) => format!("any {}", k.as_str()),
        (None, None) => String::from("unspecified"),
    };
    let dest = rule
        .destination
        .as_deref()
        .map_or(String::new(), |d| format!(" -> {d}"));
    format!(
        "[{}] actor={} effect={} target={} scope={}{} actions=({}) confirmation={} max_ttl_ms={}",
        rule.rule_id,
        who,
        rule.effect_kind.as_str(),
        rule.target_kind.as_str(),
        rule.resource_scope.as_display(),
        dest,
        format_action_mask(rule.actions),
        rule.confirmation.as_str(),
        rule.max_ttl_ms
    )
}

/// Produces a plain-language summary, concrete rule diff, and exact compiled policy text.
pub fn preview_preset(
    current: Option<&AutonomyPreset>,
    candidate: &AutonomyPreset,
) -> Result<PresetPreview, PresetError> {
    let compiled = compile_preset_to_policy(candidate)?;
    let compiled_policy_text = render_policy(&compiled);

    let mut plain_language_lines = Vec::with_capacity(candidate.rules.len());
    let mut sensitive_guards = Vec::new();
    let mut rule_diffs = Vec::new();

    for rule in &candidate.rules {
        plain_language_lines.push(describe_rule_plain(rule));
        if rule.confirmation == RuleConfirmation::Forbidden {
            sensitive_guards.push(format!(
                "FORBIDDEN: '{}' ({}) on {}",
                rule.rule_id,
                rule.effect_kind.as_str(),
                rule.resource_scope.as_display()
            ));
        } else if rule.confirmation == RuleConfirmation::Required {
            sensitive_guards.push(format!(
                "EXACT APPROVAL REQUIRED: '{}' ({}) on {}",
                rule.rule_id,
                rule.effect_kind.as_str(),
                rule.resource_scope.as_display()
            ));
        }
        let kind = match current.and_then(|c| c.rules.iter().find(|r| r.rule_id == rule.rule_id)) {
            None => RuleDiffKind::Added,
            Some(old) if old == rule => RuleDiffKind::Unchanged,
            Some(_) => RuleDiffKind::Modified,
        };
        rule_diffs.push(PresetRuleDiff {
            rule_id: rule.rule_id.clone(),
            kind,
            summary: describe_rule_plain(rule),
        });
    }

    if let Some(prev) = current {
        for old in &prev.rules {
            if !candidate.rules.iter().any(|r| r.rule_id == old.rule_id) {
                rule_diffs.push(PresetRuleDiff {
                    rule_id: old.rule_id.clone(),
                    kind: RuleDiffKind::Removed,
                    summary: describe_rule_plain(old),
                });
            }
        }
    }

    Ok(PresetPreview {
        preset_id: candidate.preset_id.clone(),
        schema_version: candidate.schema_version.clone(),
        revision: candidate.revision,
        plain_language_lines,
        rule_diffs,
        compiled_policy_text,
        sensitive_guards,
    })
}

/// Active provider, toolset, and skill fingerprint monitored for supply-chain changes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SupplyChainFingerprint {
    pub provider_id: String,
    pub provider_version: String,
    pub tool_digest: String,
    pub skill_digest: String,
}

/// Component highlighted by [`detect_supply_chain_changes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SupplyChainComponent {
    Provider,
    Tool,
    Skill,
}

impl SupplyChainComponent {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Provider => "provider",
            Self::Tool => "tool",
            Self::Skill => "skill",
        }
    }
}

/// One detected provider, tool, or skill change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupplyChainChange {
    pub component: SupplyChainComponent,
    pub previous: String,
    pub current: String,
}

/// Report returned by [`detect_supply_chain_changes`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SupplyChainChangeReport {
    pub changed: bool,
    pub changes: Vec<SupplyChainChange>,
    pub requires_re_review: bool,
    pub summary: String,
}

/// Compares two supply-chain fingerprints and highlights provider, tool, or skill updates.
pub fn detect_supply_chain_changes(
    prev: &SupplyChainFingerprint,
    next: &SupplyChainFingerprint,
) -> SupplyChainChangeReport {
    let mut changes = Vec::new();
    let prev_prov = format!("{}@{}", prev.provider_id, prev.provider_version);
    let next_prov = format!("{}@{}", next.provider_id, next.provider_version);
    if prev_prov != next_prov {
        changes.push(SupplyChainChange {
            component: SupplyChainComponent::Provider,
            previous: prev_prov,
            current: next_prov,
        });
    }
    if prev.tool_digest != next.tool_digest {
        changes.push(SupplyChainChange {
            component: SupplyChainComponent::Tool,
            previous: prev.tool_digest.clone(),
            current: next.tool_digest.clone(),
        });
    }
    if prev.skill_digest != next.skill_digest {
        changes.push(SupplyChainChange {
            component: SupplyChainComponent::Skill,
            previous: prev.skill_digest.clone(),
            current: next.skill_digest.clone(),
        });
    }
    let changed = !changes.is_empty();
    let summary = if !changed {
        String::from("no provider, tool, or skill changes detected")
    } else {
        let names: Vec<&str> = changes.iter().map(|c| c.component.as_str()).collect();
        format!(
            "supply-chain change detected ({}) — queued dispatches invalidated until re-reviewed",
            names.join(", ")
        )
    };
    SupplyChainChangeReport {
        changed,
        changes,
        requires_re_review: changed,
        summary,
    }
}

/// Reason a queued autonomous job was cancelled or blocked before dispatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobCancelReason {
    SwitchedToManualMode,
    ParentGrantExpired,
    ProviderChanged,
    SupplyChainChanged,
    PresetExpired,
    Revoked,
    ResetToDefaults,
    PolicyDeniedAtDispatch,
}

/// Lifecycle state of one job inside [`QueuedJobQueue`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueuedJobState {
    Queued,
    Dispatched,
    Cancelled(JobCancelReason),
    BlockedRequiresReview(JobCancelReason),
}

/// Queued autonomous operation awaiting dispatch validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueuedJob {
    pub job_id: u64,
    pub preset_id: String,
    pub parent_grant_id: Option<u64>,
    pub fingerprint: SupplyChainFingerprint,
    pub request: OperationRequest,
    pub queued_tick: u64,
    pub state: QueuedJobState,
}

/// Bounded queue of pending autonomous jobs enforcing zero stale dispatch on mode switch,
/// parent grant expiry, revocation, preset expiry, or provider/tool/skill changes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QueuedJobQueue {
    jobs: Vec<QueuedJob>,
}

impl QueuedJobQueue {
    pub const fn new() -> Self {
        Self { jobs: Vec::new() }
    }

    pub fn enqueue(&mut self, mut job: QueuedJob) -> Result<u64, PresetError> {
        if self.jobs.len() >= MAX_QUEUED_JOBS {
            return Err(PresetError::QueueFull);
        }
        if self.jobs.iter().any(|j| j.job_id == job.job_id) {
            return Err(PresetError::DuplicateJobId);
        }
        job.state = QueuedJobState::Queued;
        let id = job.job_id;
        self.jobs.push(job);
        Ok(id)
    }

    /// Immediately cancels all queued jobs when switching to `Manual` mode.
    pub fn switch_to_manual_mode(&mut self) -> Vec<u64> {
        self.cancel_where(JobCancelReason::SwitchedToManualMode, |_| true)
    }

    /// Immediately cancels all queued jobs bound to an expired parent grant.
    pub fn on_parent_grant_expired(&mut self, expired_grant_id: u64) -> Vec<u64> {
        self.cancel_where(JobCancelReason::ParentGrantExpired, |job| {
            job.parent_grant_id == Some(expired_grant_id)
        })
    }

    /// Immediately blocks all queued jobs affected by a provider change until re-reviewed.
    pub fn on_provider_changed(
        &mut self,
        new_provider_id: &str,
        new_provider_version: &str,
    ) -> Vec<u64> {
        let mut affected = Vec::new();
        for job in &mut self.jobs {
            if job.state == QueuedJobState::Queued
                && (job.fingerprint.provider_id != new_provider_id
                    || job.fingerprint.provider_version != new_provider_version)
            {
                job.state = QueuedJobState::BlockedRequiresReview(JobCancelReason::ProviderChanged);
                affected.push(job.job_id);
            }
        }
        affected
    }

    /// Immediately blocks all queued jobs whose supply-chain fingerprint no longer matches.
    pub fn on_supply_chain_changed(&mut self, next: &SupplyChainFingerprint) -> Vec<u64> {
        let mut affected = Vec::new();
        for job in &mut self.jobs {
            if job.state != QueuedJobState::Queued {
                continue;
            }
            let report = detect_supply_chain_changes(&job.fingerprint, next);
            if report.changed {
                let reason = if report
                    .changes
                    .iter()
                    .any(|c| c.component == SupplyChainComponent::Provider)
                {
                    JobCancelReason::ProviderChanged
                } else {
                    JobCancelReason::SupplyChainChanged
                };
                job.state = QueuedJobState::BlockedRequiresReview(reason);
                affected.push(job.job_id);
            }
        }
        affected
    }

    /// Immediately cancels all queued jobs referencing an expired preset.
    pub fn on_preset_expired(&mut self, preset_id: &str) -> Vec<u64> {
        self.cancel_where(JobCancelReason::PresetExpired, |job| {
            job.preset_id == preset_id
        })
    }

    /// Immediately cancels all queued jobs with `reason`.
    pub fn cancel_all(&mut self, reason: JobCancelReason) -> Vec<u64> {
        self.cancel_where(reason, |_| true)
    }

    fn cancel_where<F>(&mut self, reason: JobCancelReason, predicate: F) -> Vec<u64>
    where
        F: Fn(&QueuedJob) -> bool,
    {
        let mut cancelled = Vec::new();
        for job in &mut self.jobs {
            if job.state == QueuedJobState::Queued && predicate(job) {
                job.state = QueuedJobState::Cancelled(reason);
                cancelled.push(job.job_id);
            }
        }
        cancelled
    }

    /// Dispatches the next eligible queued job after re-validating mode, supply-chain
    /// fingerprint, preset expiration, and layered effective decision. Guarantees ZERO
    /// stale dispatch.
    pub fn dispatch_next(
        &mut self,
        ctx: &DecisionContext<'_>,
        current_fingerprint: &SupplyChainFingerprint,
        now_tick: u64,
    ) -> Option<(u64, EffectiveDecision)> {
        for job in &mut self.jobs {
            if job.state != QueuedJobState::Queued {
                continue;
            }
            if ctx.mode == AutonomyMode::Manual {
                job.state = QueuedJobState::Cancelled(JobCancelReason::SwitchedToManualMode);
                continue;
            }
            let sc = detect_supply_chain_changes(&job.fingerprint, current_fingerprint);
            if sc.changed {
                let reason = if sc
                    .changes
                    .iter()
                    .any(|c| c.component == SupplyChainComponent::Provider)
                {
                    JobCancelReason::ProviderChanged
                } else {
                    JobCancelReason::SupplyChainChanged
                };
                job.state = QueuedJobState::BlockedRequiresReview(reason);
                continue;
            }
            if let Some(active) = ctx.active_preset
                && (active.preset_id != job.preset_id || active.is_expired_at(now_tick))
            {
                job.state = QueuedJobState::Cancelled(JobCancelReason::PresetExpired);
                continue;
            }
            let mut req = job.request.clone();
            req.now_tick = now_tick;
            let decision = resolve_effective_decision(ctx, &req);
            if decision.verdict == DecisionVerdict::AllowAuto {
                job.state = QueuedJobState::Dispatched;
                return Some((job.job_id, decision));
            }
            job.state = QueuedJobState::Cancelled(JobCancelReason::PolicyDeniedAtDispatch);
        }
        None
    }

    pub fn pending_count(&self) -> usize {
        self.jobs
            .iter()
            .filter(|j| j.state == QueuedJobState::Queued)
            .count()
    }

    pub fn dispatched_count(&self) -> usize {
        self.jobs
            .iter()
            .filter(|j| j.state == QueuedJobState::Dispatched)
            .count()
    }

    pub fn get(&self, job_id: u64) -> Option<&QueuedJob> {
        self.jobs.iter().find(|j| j.job_id == job_id)
    }

    pub fn jobs(&self) -> &[QueuedJob] {
        &self.jobs
    }
}

/// Summary returned by [`AutonomyState::check_expiration`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExpirationReport {
    pub expired_preset_ids: Vec<String>,
    pub cancelled_job_ids: Vec<u64>,
    pub deactivated_active_preset: bool,
}

/// Summary returned by [`AutonomyState::revoke_immediately`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevocationReport {
    pub revoked_tick: u64,
    pub cancelled_job_ids: Vec<u64>,
    pub reason: String,
}

/// Complete lifecycle coordinator for autonomy presets, declined recommendations,
/// supply-chain fingerprint monitoring, and queued autonomous jobs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutonomyState {
    pub mode: AutonomyMode,
    pub active_preset_id: Option<String>,
    pub presets: Vec<AutonomyPreset>,
    pub declined_recommendations: Vec<DeclinedRecommendation>,
    pub fingerprint: SupplyChainFingerprint,
    pub queue: QueuedJobQueue,
    pub last_revoked_tick: Option<u64>,
}

impl AutonomyState {
    /// Initializes state with the built-in editable starter presets in safe `Manual` mode.
    pub fn new_with_defaults(now_tick: u64, fingerprint: SupplyChainFingerprint) -> Self {
        let presets = built_in_starter_presets(now_tick);
        let active_preset_id = presets.first().map(|p| p.preset_id.clone());
        Self {
            mode: AutonomyMode::Manual,
            active_preset_id,
            presets,
            declined_recommendations: Vec::new(),
            fingerprint,
            queue: QueuedJobQueue::new(),
            last_revoked_tick: None,
        }
    }

    /// Strict compiler entry point validating and compiling `preset` to [`AgentPolicy`].
    pub fn compile_preset_to_policy(
        &self,
        preset: &AutonomyPreset,
    ) -> Result<AgentPolicy, PresetError> {
        compile_preset_to_policy(preset)
    }

    /// Returns the currently active preset, if any.
    pub fn active_preset(&self) -> Option<&AutonomyPreset> {
        let id = self.active_preset_id.as_deref()?;
        self.presets.iter().find(|p| p.preset_id == id)
    }

    /// Compiles the currently active preset to [`AgentPolicy`], or returns deny-all empty
    /// policy when no preset is active.
    pub fn compile_active_policy(&self) -> Result<AgentPolicy, PresetError> {
        match self.active_preset() {
            Some(preset) => compile_preset_to_policy(preset),
            None => Ok(AgentPolicy::empty()),
        }
    }

    /// Stores or replaces a validated editable preset.
    pub fn upsert_preset(&mut self, preset: AutonomyPreset) -> Result<(), PresetError> {
        compile_preset_to_policy(&preset)?;
        if let Some(existing) = self
            .presets
            .iter_mut()
            .find(|p| p.preset_id == preset.preset_id)
        {
            *existing = preset;
        } else {
            if self.presets.len() >= MAX_STORED_PRESETS {
                return Err(PresetError::TooManyPresets);
            }
            self.presets.push(preset);
        }
        Ok(())
    }

    /// Activates a stored non-expired preset after strict `ADR-0002` compilation.
    pub fn activate_preset(
        &mut self,
        preset_id: &str,
        now_tick: u64,
    ) -> Result<AgentPolicy, PresetError> {
        let preset = self
            .presets
            .iter()
            .find(|p| p.preset_id == preset_id)
            .ok_or(PresetError::PresetNotFound)?;
        if preset.is_expired_at(now_tick) {
            return Err(PresetError::PresetExpired);
        }
        let compiled = compile_preset_to_policy(preset)?;
        self.active_preset_id = Some(String::from(preset_id));
        Ok(compiled)
    }

    /// Switches execution mode to `Manual` and immediately cancels all queued jobs.
    pub fn switch_to_manual_mode(&mut self) -> Vec<u64> {
        self.mode = AutonomyMode::Manual;
        self.queue.switch_to_manual_mode()
    }

    /// Enables delegated mode when a non-expired active preset is configured.
    pub fn enable_delegated_mode(&mut self, now_tick: u64) -> Result<(), PresetError> {
        let active = self.active_preset().ok_or(PresetError::PresetNotFound)?;
        if active.is_expired_at(now_tick) {
            return Err(PresetError::PresetExpired);
        }
        compile_preset_to_policy(active)?;
        self.mode = AutonomyMode::Delegated;
        Ok(())
    }

    /// Handles parent grant expiration by cancelling all dependent queued jobs immediately.
    pub fn on_parent_grant_expired(&mut self, expired_grant_id: u64) -> Vec<u64> {
        self.queue.on_parent_grant_expired(expired_grant_id)
    }

    /// Handles provider updates by recording the new provider, detecting changes, and
    /// immediately invalidating affected queued jobs until re-reviewed.
    pub fn on_provider_changed(
        &mut self,
        new_provider_id: &str,
        new_provider_version: &str,
    ) -> (SupplyChainChangeReport, Vec<u64>) {
        let mut next = self.fingerprint.clone();
        next.provider_id = String::from(new_provider_id);
        next.provider_version = String::from(new_provider_version);
        self.on_supply_chain_changed(next)
    }

    /// Handles any provider, tool, or skill fingerprint update.
    pub fn on_supply_chain_changed(
        &mut self,
        next: SupplyChainFingerprint,
    ) -> (SupplyChainChangeReport, Vec<u64>) {
        let report = detect_supply_chain_changes(&self.fingerprint, &next);
        let invalidated = if report.changed {
            self.fingerprint = next.clone();
            self.queue.on_supply_chain_changed(&next)
        } else {
            Vec::new()
        };
        (report, invalidated)
    }

    /// Checks expiration of all stored presets and the active preset at `now_tick`.
    pub fn check_expiration(&mut self, now_tick: u64) -> ExpirationReport {
        let mut report = ExpirationReport::default();
        for preset in &self.presets {
            if preset.is_expired_at(now_tick) {
                report.expired_preset_ids.push(preset.preset_id.clone());
                report
                    .cancelled_job_ids
                    .extend(self.queue.on_preset_expired(&preset.preset_id));
            }
        }
        if let Some(ref active_id) = self.active_preset_id
            && report.expired_preset_ids.iter().any(|id| id == active_id)
        {
            self.active_preset_id = None;
            self.mode = AutonomyMode::Manual;
            report.deactivated_active_preset = true;
        }
        report
    }

    /// Resets presets to built-in starter defaults, enters safe `Manual` mode, and cancels
    /// queued jobs while preserving previously declined recommendations.
    pub fn reset_to_defaults(&mut self, now_tick: u64) -> Vec<u64> {
        self.presets = built_in_starter_presets(now_tick);
        self.active_preset_id = self.presets.first().map(|p| p.preset_id.clone());
        self.mode = AutonomyMode::Manual;
        self.queue.cancel_all(JobCancelReason::ResetToDefaults)
    }

    /// Immediately revokes autonomy, clears active preset, switches to `Manual` mode, and
    /// cancels all queued jobs.
    pub fn revoke_immediately(&mut self, now_tick: u64, reason: &str) -> RevocationReport {
        self.mode = AutonomyMode::Manual;
        self.active_preset_id = None;
        self.last_revoked_tick = Some(now_tick);
        let cancelled_job_ids = self.queue.cancel_all(JobCancelReason::Revoked);
        RevocationReport {
            revoked_tick: now_tick,
            cancelled_job_ids,
            reason: String::from(reason.trim()),
        }
    }

    /// Records an explicit human decline for a recommendation with ZERO privilege change.
    pub fn decline_recommendation(
        &mut self,
        rec: &AutonomyRecommendation,
        now_tick: u64,
        reason: &str,
    ) -> Result<(), PresetError> {
        self.decline_recommendation_id(&rec.recommendation_id, now_tick, reason)
    }

    /// Records a declined recommendation identifier directly with ZERO privilege change.
    pub fn decline_recommendation_id(
        &mut self,
        recommendation_id: &str,
        now_tick: u64,
        reason: &str,
    ) -> Result<(), PresetError> {
        validate_identifier(recommendation_id, MAX_PRESET_ID_LEN)?;
        let clean_reason: String = reason
            .trim()
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_TEXT_FIELD_LEN)
            .collect();
        if let Some(existing) = self
            .declined_recommendations
            .iter_mut()
            .find(|d| d.recommendation_id == recommendation_id)
        {
            existing.declined_tick = now_tick;
            existing.reason = clean_reason;
            return Ok(());
        }
        if self.declined_recommendations.len() >= MAX_DECLINED_RECOMMENDATIONS {
            return Err(PresetError::TooManyDeclines);
        }
        self.declined_recommendations.push(DeclinedRecommendation {
            recommendation_id: String::from(recommendation_id),
            declined_tick: now_tick,
            reason: clean_reason,
        });
        Ok(())
    }

    pub fn is_recommendation_declined(&self, recommendation_id: &str) -> bool {
        self.declined_recommendations
            .iter()
            .any(|d| d.recommendation_id == recommendation_id)
    }
}
