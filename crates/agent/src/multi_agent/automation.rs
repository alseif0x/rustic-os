// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Event-Driven Automation Engine (`automation-srv`, `#249` WP5,
//! `rustic-automation-v1`).
//!
//! Enforces separate rule-vs-grant persistence (`revived_grants == 0`), two pilot workflows,
//! event deduplication, bounded queues, write debouncing, anti-self-trigger loop guard,
//! timezone/missed-schedule/locked-session/offline handling, idempotency keys, and uncertain
//! external effect reconciliation before retry.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

pub use super::automation_persist::{restore_automation_after_reboot, serialize_automation_rules};
pub use super::automation_types::{
    AUTOMATION_SCHEMA, AutomationEnvironment, AutomationEvent, AutomationEventSource,
    AutomationGrant, AutomationRebootReport, AutomationResourceLimits, AutomationRule,
    AutomationRunOutcome, AutomationRunRecord, AutomationSchedule, ConfirmationRequirement,
    ExternalEffectStatus, MissedSchedulePolicy, PilotWorkflowKind,
};
use super::{
    DEFAULT_AUTOMATION_QUEUE_CAP, MAX_AUTOMATION_RULES, MultiAgentError, bounded_ma_text,
    validate_agent_ident, validate_workspace_scope,
};

/// Pure `#![no_std]` event-driven automation engine (`automation-srv`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutomationEngine {
    pub rules: BTreeMap<u64, AutomationRule>,
    /// Strictly separate runtime grant table — cleared across reboot (`revived_grants == 0`).
    pub live_grants: BTreeMap<u64, AutomationGrant>,
    pub event_queue: VecDeque<AutomationEvent>,
    pub max_queue_capacity: usize,
    pub seen_event_ids: BTreeSet<String>,
    pub last_path_write_tick: BTreeMap<(u64, String), u64>,
    pub idempotency_ledger: BTreeMap<String, AutomationRunRecord>,
    pub history: Vec<AutomationRunRecord>,
    next_run_id: u64,
}

impl Default for AutomationEngine {
    fn default() -> Self {
        Self::new(DEFAULT_AUTOMATION_QUEUE_CAP)
    }
}

impl AutomationEngine {
    pub fn new(max_queue_capacity: usize) -> Self {
        Self {
            rules: BTreeMap::new(),
            live_grants: BTreeMap::new(),
            event_queue: VecDeque::new(),
            max_queue_capacity: max_queue_capacity.max(1),
            seen_event_ids: BTreeSet::new(),
            last_path_write_tick: BTreeMap::new(),
            idempotency_ledger: BTreeMap::new(),
            history: Vec::new(),
            next_run_id: 1,
        }
    }

    pub fn register_rule(&mut self, rule: AutomationRule) -> Result<(), MultiAgentError> {
        if rule.schema_version != AUTOMATION_SCHEMA {
            return Err(MultiAgentError::InvalidSchemaVersion);
        }
        if self.rules.len() >= MAX_AUTOMATION_RULES {
            return Err(MultiAgentError::CapacityExceeded);
        }
        if rule.rule_id == 0 || self.rules.contains_key(&rule.rule_id) {
            return Err(MultiAgentError::DuplicateRuleId);
        }
        let _ = validate_workspace_scope(&rule.scope)?;
        let _ = validate_agent_ident(&rule.owner)?;
        self.rules.insert(rule.rule_id, rule);
        Ok(())
    }

    /// Issues a separate runtime-only grant authorizing `rule_id`.
    pub fn grant_rule_authority(&mut self, grant: AutomationGrant) -> Result<(), MultiAgentError> {
        if !self.rules.contains_key(&grant.rule_id) {
            return Err(MultiAgentError::RuleNotFound);
        }
        if grant.grant_id == 0 || grant.allowed_actions.is_empty() {
            return Err(MultiAgentError::InvalidField);
        }
        self.live_grants.insert(grant.rule_id, grant);
        Ok(())
    }

    pub fn revoke_rule_authority(&mut self, rule_id: u64) {
        self.live_grants.remove(&rule_id);
    }

    pub fn pause_rule(&mut self, rule_id: u64, paused: bool) -> Result<(), MultiAgentError> {
        let Some(rule) = self.rules.get_mut(&rule_id) else {
            return Err(MultiAgentError::RuleNotFound);
        };
        rule.paused = paused;
        Ok(())
    }

    pub fn set_dry_run(&mut self, rule_id: u64, dry_run: bool) -> Result<(), MultiAgentError> {
        let Some(rule) = self.rules.get_mut(&rule_id) else {
            return Err(MultiAgentError::RuleNotFound);
        };
        rule.dry_run = dry_run;
        Ok(())
    }

    /// Enqueues an incoming event while enforcing deduplication and bounded queue depth.
    pub fn enqueue_event(&mut self, event: AutomationEvent) -> Result<bool, MultiAgentError> {
        let _ = validate_workspace_scope(&event.path)?;
        if event.event_id.trim().is_empty() {
            return Err(MultiAgentError::InvalidField);
        }
        if !self.seen_event_ids.insert(event.event_id.clone()) {
            return Ok(false);
        }
        if self.event_queue.len() >= self.max_queue_capacity {
            return Err(MultiAgentError::QueueFull);
        }
        self.event_queue.push_back(event);
        Ok(true)
    }

    /// Processes all queued events against registered rules under `env` at `now_tick`.
    pub fn process_queue(
        &mut self,
        env: AutomationEnvironment,
        now_tick: u64,
    ) -> Vec<AutomationRunRecord> {
        let mut produced = Vec::new();
        while let Some(event) = self.event_queue.pop_front() {
            let matching_ids: Vec<u64> = self
                .rules
                .values()
                .filter(|r| r.matches_event(&event))
                .map(|r| r.rule_id)
                .collect();
            for rule_id in matching_ids {
                produced.push(self.evaluate_rule_for_event(rule_id, &event, env, now_tick));
            }
        }
        produced
    }

    /// Records an uncertain external effect for `idempotency_key`, blocking blind retries until
    /// explicitly reconciled via [`Self::reconcile_uncertain_effect`].
    pub fn mark_uncertain_external_effect(
        &mut self,
        idempotency_key: &str,
        detail: &str,
    ) -> Result<(), MultiAgentError> {
        let Some(entry) = self.idempotency_ledger.get_mut(idempotency_key) else {
            return Err(MultiAgentError::InvalidField);
        };
        entry.external_effect_status = ExternalEffectStatus::UncertainPendingReconciliation;
        entry.detail = bounded_ma_text(detail);
        Ok(())
    }

    /// Reconciles an uncertain external effect after querying destination state.
    pub fn reconcile_uncertain_effect(
        &mut self,
        idempotency_key: &str,
        already_applied: bool,
    ) -> Result<ExternalEffectStatus, MultiAgentError> {
        let Some(entry) = self.idempotency_ledger.get_mut(idempotency_key) else {
            return Err(MultiAgentError::InvalidField);
        };
        if entry.external_effect_status != ExternalEffectStatus::UncertainPendingReconciliation {
            return Err(MultiAgentError::InvalidTransition);
        }
        let next = if already_applied {
            ExternalEffectStatus::ReconciledAlreadyApplied
        } else {
            ExternalEffectStatus::ReconciledNotApplied
        };
        entry.external_effect_status = next;
        Ok(next)
    }

    /// Evaluates recurring schedules with timezone shift, missed-schedule, lock, and offline checks.
    pub fn evaluate_schedules(
        &mut self,
        env: AutomationEnvironment,
        now_tick: u64,
    ) -> Vec<AutomationRunRecord> {
        let mut results = Vec::new();
        let rule_ids: Vec<u64> = self
            .rules
            .values()
            .filter(|r| r.schedule.is_some())
            .map(|r| r.rule_id)
            .collect();

        for rid in rule_ids {
            let Some(rule) = self.rules.get(&rid).cloned() else {
                continue;
            };
            let Some(mut sched) = rule.schedule.clone() else {
                continue;
            };
            sched.timezone_offset_minutes = env.timezone_offset_minutes;
            if now_tick < sched.next_run_tick {
                if let Some(r) = self.rules.get_mut(&rid) {
                    r.schedule = Some(sched);
                }
                continue;
            }
            let missed_slots = now_tick
                .saturating_sub(sched.next_run_tick)
                .checked_div(sched.interval_ticks)
                .unwrap_or(0);
            if missed_slots >= 1 {
                let outcome = match sched.missed_policy {
                    MissedSchedulePolicy::SkipMissed => Some((
                        AutomationRunOutcome::MissedScheduleSkipped,
                        "missed slots skipped",
                    )),
                    MissedSchedulePolicy::RequireHumanReview => Some((
                        AutomationRunOutcome::MissedScheduleReviewRequired,
                        "missed schedule requires human review",
                    )),
                    MissedSchedulePolicy::RunOnceOnWake => None,
                };
                if let Some((out, msg)) = outcome {
                    sched.next_run_tick = now_tick.saturating_add(sched.interval_ticks.max(1));
                    if let Some(r) = self.rules.get_mut(&rid) {
                        r.schedule = Some(sched);
                    }
                    let ikey = format!("sched:{rid}:{now_tick}");
                    results.push(self.push_local(
                        rid,
                        "schedule:missed",
                        &ikey,
                        now_tick,
                        rule.dry_run,
                        out,
                        msg,
                    ));
                    continue;
                }
            }

            let slot_id = format!("sched:{rid}:{}", sched.next_run_tick);
            let event = AutomationEvent {
                event_id: slot_id.clone(),
                source: AutomationEventSource::ScheduleTick,
                path: rule.scope.clone(),
                content_digest_hex: String::from("schedule"),
                occurred_tick: now_tick,
                origin_rule_id: None,
                idempotency_key: Some(slot_id),
            };
            sched.next_run_tick = now_tick.saturating_add(sched.interval_ticks.max(1));
            if let Some(r) = self.rules.get_mut(&rid) {
                r.schedule = Some(sched);
            }
            results.push(self.evaluate_rule_for_event(rid, &event, env, now_tick));
        }
        results
    }

    fn evaluate_rule_for_event(
        &mut self,
        rule_id: u64,
        event: &AutomationEvent,
        env: AutomationEnvironment,
        now_tick: u64,
    ) -> AutomationRunRecord {
        let Some(rule) = self.rules.get(&rule_id).cloned() else {
            return self.push_local(
                rule_id,
                &event.event_id,
                &event.event_id,
                now_tick,
                false,
                AutomationRunOutcome::BlockedPausedOrExpired,
                "rule missing",
            );
        };
        let idem_key = event
            .idempotency_key
            .clone()
            .unwrap_or_else(|| format!("r{rule_id}:{}", event.event_id));
        let eid = &event.event_id;

        if event.origin_rule_id == Some(rule_id) {
            return self.push_local(
                rule_id,
                eid,
                &idem_key,
                now_tick,
                rule.dry_run,
                AutomationRunOutcome::BlockedSelfTriggerLoop,
                "self-trigger loop prevented",
            );
        }
        if rule.paused || now_tick >= rule.expires_tick {
            return self.push_local(
                rule_id,
                eid,
                &idem_key,
                now_tick,
                rule.dry_run,
                AutomationRunOutcome::BlockedPausedOrExpired,
                "rule paused or expired",
            );
        }
        if let Some(prev) = self.idempotency_ledger.get(&idem_key).cloned() {
            match prev.external_effect_status {
                ExternalEffectStatus::UncertainPendingReconciliation => {
                    return self.push_record(
                        rule_id,
                        eid,
                        &idem_key,
                        now_tick,
                        rule.dry_run,
                        AutomationRunOutcome::BlockedUncertainEffect,
                        false,
                        false,
                        true,
                        ExternalEffectStatus::UncertainPendingReconciliation,
                        "uncertain external effect requires reconciliation before retry",
                    );
                }
                ExternalEffectStatus::Confirmed
                | ExternalEffectStatus::ReconciledAlreadyApplied
                | ExternalEffectStatus::NoneLocalOnly => {
                    return self.push_record(
                        rule_id,
                        eid,
                        &idem_key,
                        now_tick,
                        rule.dry_run,
                        AutomationRunOutcome::SkippedDuplicate,
                        false,
                        false,
                        true,
                        prev.external_effect_status,
                        "idempotency key already applied",
                    );
                }
                ExternalEffectStatus::ReconciledNotApplied => {}
            }
        }
        let Some(grant) = self.live_grants.get(&rule_id).cloned() else {
            return self.push_local(
                rule_id,
                eid,
                &idem_key,
                now_tick,
                rule.dry_run,
                AutomationRunOutcome::BlockedNoLiveGrant,
                "no live runtime grant (reauthorization required after reboot)",
            );
        };
        if now_tick >= grant.expires_tick {
            return self.push_local(
                rule_id,
                eid,
                &idem_key,
                now_tick,
                rule.dry_run,
                AutomationRunOutcome::BlockedNoLiveGrant,
                "runtime grant expired",
            );
        }
        let run_while_locked = rule.schedule.as_ref().is_some_and(|s| s.run_while_locked);
        if env.session_locked && !run_while_locked {
            return self.push_local(
                rule_id,
                eid,
                &idem_key,
                now_tick,
                rule.dry_run,
                AutomationRunOutcome::BlockedLockedSession,
                "deferred while session is locked",
            );
        }
        let allow_offline = rule.schedule.as_ref().is_none_or(|s| s.allow_offline);
        if env.offline && (rule.workflow.requires_network() || !allow_offline) {
            return self.push_local(
                rule_id,
                eid,
                &idem_key,
                now_tick,
                rule.dry_run,
                AutomationRunOutcome::BlockedOffline,
                "deferred while offline",
            );
        }
        if event.source == AutomationEventSource::WorkspaceFileChange
            && rule.limits.debounce_window_ticks > 0
        {
            let key = (rule_id, event.path.clone());
            if let Some(&last_tick) = self.last_path_write_tick.get(&key)
                && now_tick.saturating_sub(last_tick) < rule.limits.debounce_window_ticks
            {
                return self.push_local(
                    rule_id,
                    eid,
                    &idem_key,
                    now_tick,
                    rule.dry_run,
                    AutomationRunOutcome::SkippedDebounced,
                    "write event coalesced inside debounce window",
                );
            }
            self.last_path_write_tick.insert(key, now_tick);
        }
        if rule.dry_run || rule.confirmation_policy == ConfirmationRequirement::DryRunOnly {
            return self.push_local(
                rule_id,
                eid,
                &idem_key,
                now_tick,
                true,
                AutomationRunOutcome::DryRunPreview,
                "dry-run preview recorded with zero mutations",
            );
        }

        let rec = match &rule.workflow {
            PilotWorkflowKind::IsolatedProjectTestRun { test_command, .. } => self.push_local(
                rule_id,
                eid,
                &idem_key,
                now_tick,
                false,
                AutomationRunOutcome::ExecutedIsolated,
                &format!("isolated test run scheduled: {test_command}"),
            ),
            PilotWorkflowKind::DownloadedInvoiceFilingProposal {
                filing_target_scope,
                ..
            } => self.push_local(
                rule_id,
                eid,
                &idem_key,
                now_tick,
                false,
                AutomationRunOutcome::ProposalCreated,
                &format!(
                    "filing proposal created for {} -> {filing_target_scope} (original untouched, 0 outbound bytes)",
                    event.path
                ),
            ),
            PilotWorkflowKind::CustomMissionTemplate {
                template_id,
                requires_network,
                mutates_original,
            } => {
                if rule.confirmation_policy == ConfirmationRequirement::HumanConfirmationRequired
                    && !grant.hardware_confirmed
                {
                    return self.push_local(
                        rule_id,
                        eid,
                        &idem_key,
                        now_tick,
                        false,
                        AutomationRunOutcome::BlockedNeedsConfirmation,
                        "human confirmation required before dispatch",
                    );
                }
                self.push_record(
                    rule_id,
                    eid,
                    &idem_key,
                    now_tick,
                    false,
                    AutomationRunOutcome::ExecutedIsolated,
                    *requires_network,
                    *mutates_original,
                    !*mutates_original,
                    if *requires_network {
                        ExternalEffectStatus::Confirmed
                    } else {
                        ExternalEffectStatus::NoneLocalOnly
                    },
                    &format!("template executed: {template_id}"),
                )
            }
        };
        self.idempotency_ledger.insert(idem_key, rec.clone());
        rec
    }

    #[allow(clippy::too_many_arguments)]
    fn push_local(
        &mut self,
        rule_id: u64,
        event_id: &str,
        idempotency_key: &str,
        tick: u64,
        dry_run: bool,
        outcome: AutomationRunOutcome,
        detail: &str,
    ) -> AutomationRunRecord {
        self.push_record(
            rule_id,
            event_id,
            idempotency_key,
            tick,
            dry_run,
            outcome,
            false,
            false,
            true,
            ExternalEffectStatus::NoneLocalOnly,
            detail,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn push_record(
        &mut self,
        rule_id: u64,
        event_id: &str,
        idempotency_key: &str,
        tick: u64,
        dry_run: bool,
        outcome: AutomationRunOutcome,
        transmitted_externally: bool,
        original_file_modified: bool,
        isolated_branch_only: bool,
        external_effect_status: ExternalEffectStatus,
        detail: &str,
    ) -> AutomationRunRecord {
        let run_id = self.next_run_id;
        self.next_run_id = self.next_run_id.saturating_add(1);
        let rec = AutomationRunRecord {
            run_id,
            rule_id,
            event_id: bounded_ma_text(event_id),
            idempotency_key: bounded_ma_text(idempotency_key),
            tick,
            dry_run,
            outcome,
            transmitted_externally,
            original_file_modified,
            isolated_branch_only,
            external_effect_status,
            retry_count: 0,
            detail: bounded_ma_text(detail),
        };
        self.history.push(rec.clone());
        rec
    }
}
