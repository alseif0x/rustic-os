// SPDX-License-Identifier: Apache-2.0
//! Predicate-verified wait checkpoints and continuation revalidation (`#312`).
//!
//! Strictly distinguishes raw event notifications from deterministic predicate verification,
//! guarantees `model_calls_during_wait == 0` while waiting, bounds idle wakeups with backoff,
//! revalidates target/revision/authority/deadline/budget before dispatch, and allows independent
//! steps to progress while a blocked step waits.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::store::{IntentStore, push_blocker_unique};
use super::{
    AttemptState, IntentError, IntentId, IntentState, MAX_BACKOFF_TICKS, MAX_CONSUMED_EVENT_IDS,
    MAX_IDLE_WAKEUPS, redact_intent_text, validate_clean_text,
};

/// External or system signal class a [`WaitCheckpoint`] waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WaitEventKind {
    BuildComplete,
    DeviceConnected,
    ReplyReceived,
    ConnectionReady,
    MemoryBelow,
    TimeWindow,
}

impl WaitEventKind {
    /// Stable lowercase wire/CLI identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BuildComplete => "build_complete",
            Self::DeviceConnected => "device_connected",
            Self::ReplyReceived => "reply_received",
            Self::ConnectionReady => "connection_ready",
            Self::MemoryBelow => "memory_below",
            Self::TimeWindow => "time_window",
        }
    }

    /// Parses a wire/CLI event kind string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "build_complete" => Some(Self::BuildComplete),
            "device_connected" => Some(Self::DeviceConnected),
            "reply_received" => Some(Self::ReplyReceived),
            "connection_ready" => Some(Self::ConnectionReady),
            "memory_below" => Some(Self::MemoryBelow),
            "time_window" => Some(Self::TimeWindow),
            _ => None,
        }
    }
}

/// Action taken once a [`WaitCheckpoint`] predicate verifies and pre-dispatch checks pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ResumePolicy {
    NotifyOnly,
    ResumeWhenAuthorized,
    Cancel,
}

impl ResumePolicy {
    /// Stable lowercase wire/CLI identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotifyOnly => "notify_only",
            Self::ResumeWhenAuthorized => "resume_when_authorized",
            Self::Cancel => "cancel",
        }
    }

    /// Parses a wire/CLI resume policy string.
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "notify_only" => Some(Self::NotifyOnly),
            "resume_when_authorized" => Some(Self::ResumeWhenAuthorized),
            "cancel" => Some(Self::Cancel),
            _ => None,
        }
    }
}

/// Deterministic verification predicate evaluated on incoming wait notifications.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WaitPredicate {
    /// Exact expected target identifier (e.g., device ID, build target, peer, host).
    pub target: String,
    /// Optional exact device model that must match when waiting on hardware.
    pub expected_model: Option<String>,
    /// Optional exact device serial number that must match.
    pub expected_serial: Option<String>,
    /// Optional pinned code/workspace revision that must remain unchanged on wake.
    pub expected_revision: Option<String>,
    /// Optional inclusive minimum numeric threshold (e.g. time-window start or metric floor).
    pub min_threshold: Option<u64>,
    /// Optional inclusive maximum numeric threshold (e.g. memory ceiling or time-window end).
    pub max_threshold: Option<u64>,
    /// Optional exact verified payload string required for predicate match.
    pub expected_payload: Option<String>,
}

impl WaitPredicate {
    /// Creates a minimal target-matching predicate.
    pub fn for_target(target: impl Into<String>) -> Self {
        Self {
            target: target.into(),
            expected_model: None,
            expected_serial: None,
            expected_revision: None,
            min_threshold: None,
            max_threshold: None,
            expected_payload: None,
        }
    }

    /// Validates all non-empty strings and threshold ordering.
    pub(crate) fn validate(&self) -> Result<(), IntentError> {
        let _ = validate_clean_text(&self.target, IntentError::InvalidPredicate)?;
        if let Some(ref m) = self.expected_model {
            let _ = validate_clean_text(m, IntentError::InvalidPredicate)?;
        }
        if let Some(ref s) = self.expected_serial {
            let _ = validate_clean_text(s, IntentError::InvalidPredicate)?;
        }
        if let Some(ref r) = self.expected_revision {
            let _ = validate_clean_text(r, IntentError::InvalidPredicate)?;
        }
        if let Some(ref p) = self.expected_payload {
            let _ = validate_clean_text(p, IntentError::InvalidPredicate)?;
        }
        if let (Some(lo), Some(hi)) = (self.min_threshold, self.max_threshold)
            && lo > hi
        {
            return Err(IntentError::InvalidPredicate);
        }
        Ok(())
    }

    /// Evaluates whether an [`IncomingEvent`] satisfies the verification predicate.
    ///
    /// Note: code revision, effective permission, deadline, and budget are validated separately
    /// by the pre-dispatch revalidation gate so mismatches transition cleanly to `Suspended`
    /// or `Failed` rather than silently remaining in `Waiting`.
    pub fn verify_event(
        &self,
        expected_kind: WaitEventKind,
        event: &IncomingEvent,
    ) -> Result<(), String> {
        if event.event_kind != expected_kind {
            return Err(format!(
                "event kind '{}' does not match expected '{}'",
                event.event_kind.as_str(),
                expected_kind.as_str()
            ));
        }
        if event.event_target.trim() != self.target.trim() {
            return Err(format!(
                "target '{}' did not match expected '{}'",
                event.event_target.trim(),
                self.target.trim()
            ));
        }
        if let Some(ref exp_model) = self.expected_model {
            match event.observed_model.as_deref().map(str::trim) {
                Some(obs) if obs == exp_model.trim() => {}
                Some(obs) => {
                    return Err(format!(
                        "device model '{obs}' did not match expected '{}'",
                        exp_model.trim()
                    ));
                }
                None => {
                    return Err(format!(
                        "missing device model observation (expected '{}')",
                        exp_model.trim()
                    ));
                }
            }
        }
        if let Some(ref exp_serial) = self.expected_serial {
            match event.observed_serial.as_deref().map(str::trim) {
                Some(obs) if obs == exp_serial.trim() => {}
                Some(obs) => {
                    return Err(format!(
                        "device serial '{obs}' did not match expected '{}'",
                        exp_serial.trim()
                    ));
                }
                None => {
                    return Err(format!(
                        "missing device serial observation (expected '{}')",
                        exp_serial.trim()
                    ));
                }
            }
        }
        if let Some(ref exp_payload) = self.expected_payload {
            match event.verified_payload.as_deref().map(str::trim) {
                Some(obs) if obs == exp_payload.trim() => {}
                Some(obs) => {
                    return Err(format!(
                        "verified payload '{obs}' did not match expected '{}'",
                        exp_payload.trim()
                    ));
                }
                None => {
                    return Err(format!(
                        "missing verified payload (expected '{}')",
                        exp_payload.trim()
                    ));
                }
            }
        }
        if self.min_threshold.is_some() || self.max_threshold.is_some() {
            let Some(val) = event.observed_value else {
                return Err(String::from(
                    "missing numeric observation for threshold predicate",
                ));
            };
            if let Some(lo) = self.min_threshold
                && val < lo
            {
                return Err(format!("observed value {val} below minimum threshold {lo}"));
            }
            if let Some(hi) = self.max_threshold
                && val > hi
            {
                return Err(format!("observed value {val} above maximum threshold {hi}"));
            }
        }
        Ok(())
    }
}

/// Persistent wait checkpoint pausing a blocked step with zero model polling.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WaitCheckpoint {
    pub checkpoint_id: u64,
    pub blocked_step: String,
    pub dependencies: Vec<String>,
    pub expected_event: WaitEventKind,
    pub verification_predicate: WaitPredicate,
    pub deadline_tick: u64,
    pub retry_limit: u32,
    pub retry_count: u32,
    pub cancellation_handle: u64,
    pub resume_policy: ResumePolicy,
    pub allow_independent_steps: bool,
    pub backoff_ticks: u64,
    pub idle_wakeups: u64,
    /// Must remain strictly `0` while waiting — inference resources are released on wait entry.
    pub model_calls_during_wait: u64,
    pub consumed_event_ids: Vec<String>,
    pub resolved: bool,
    /// `true` once inference resources have been explicitly released upon entering wait.
    pub inference_released: bool,
    /// Total times this checkpoint actually resumed execution (strictly `0` or `1`).
    pub resume_count: u64,
    /// Next tick at which noisy wakeups clear exponential backoff accounting.
    pub next_allowed_eval_tick: u64,
    /// Count of prior completed side effects replayed during wake (strictly `0`).
    pub replayed_effects_count: u64,
}

impl WaitCheckpoint {
    /// Returns `true` if `event_id` was already processed by this checkpoint.
    pub fn has_consumed_event(&self, event_id: &str) -> bool {
        self.consumed_event_ids.iter().any(|seen| seen == event_id)
    }

    /// Records `event_id` in the bounded deduplication log.
    pub fn record_consumed_event(&mut self, event_id: &str) {
        if event_id.is_empty() || self.has_consumed_event(event_id) {
            return;
        }
        if self.consumed_event_ids.len() >= MAX_CONSUMED_EVENT_IDS {
            self.consumed_event_ids.remove(0);
        }
        self.consumed_event_ids.push(String::from(event_id));
    }
}

/// Parameters for entering a [`WaitCheckpoint`] on an intent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewWaitCheckpointParams {
    pub blocked_step: String,
    pub dependencies: Vec<String>,
    pub expected_event: WaitEventKind,
    pub verification_predicate: WaitPredicate,
    pub deadline_tick: u64,
    pub retry_limit: u32,
    pub resume_policy: ResumePolicy,
    pub allow_independent_steps: bool,
    pub now_tick: u64,
}

/// Incoming raw notification delivered to a waiting intent for predicate verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncomingEvent {
    pub event_kind: WaitEventKind,
    pub event_target: String,
    pub observed_model: Option<String>,
    pub observed_serial: Option<String>,
    pub verified_payload: Option<String>,
    pub observed_value: Option<u64>,
    pub current_revision: Option<String>,
    pub permission_valid: bool,
    pub cost_within_budget: bool,
    pub event_id: Option<String>,
    pub now_tick: u64,
}

/// Structured outcome of evaluating a raw notification against a [`WaitCheckpoint`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventEvaluation {
    pub state: IntentState,
    pub predicate_matched: bool,
    pub resumed: bool,
    pub deduplicated: bool,
    pub resume_count: u64,
    pub model_calls_during_wait: u64,
    pub idle_wakeups: u64,
    pub replayed_effects_count: u64,
    pub explanation: String,
}

/// Computes bounded exponential backoff ticks (starting at 100 ticks = 1s at 100Hz).
pub const fn compute_next_backoff_ticks(current_backoff: u64) -> u64 {
    let doubled = if current_backoff == 0 {
        100
    } else {
        current_backoff.saturating_mul(2)
    };
    if doubled > MAX_BACKOFF_TICKS {
        MAX_BACKOFF_TICKS
    } else {
        doubled
    }
}

/// Returns `true` when `step_name` (declaring `step_dependencies`) may safely execute while
/// `checkpoint` is blocked waiting on an external condition.
pub fn independent_step_allowed(
    checkpoint: &WaitCheckpoint,
    step_name: &str,
    step_dependencies: &[&str],
) -> bool {
    let trimmed = step_name.trim();
    if trimmed.is_empty() || !checkpoint.allow_independent_steps {
        return false;
    }
    if trimmed == checkpoint.blocked_step {
        return false;
    }
    if step_dependencies
        .iter()
        .any(|dep| dep.trim() == checkpoint.blocked_step)
    {
        return false;
    }
    true
}

impl IntentStore {
    /// Enters a predicate-verified [`WaitCheckpoint`] on `id`, releasing inference resources
    /// (`model_calls_during_wait == 0`) and transitioning `id` to [`IntentState::Waiting`].
    pub fn enter_wait(
        &mut self,
        id: IntentId,
        params: NewWaitCheckpointParams,
    ) -> Result<WaitCheckpoint, IntentError> {
        let blocked_step = validate_clean_text(&params.blocked_step, IntentError::InvalidStep)?;
        params.verification_predicate.validate()?;
        if params.deadline_tick == 0 || params.deadline_tick <= params.now_tick {
            return Err(IntentError::InvalidDeadline);
        }
        let mut deps = Vec::with_capacity(params.dependencies.len());
        for d in &params.dependencies {
            deps.push(validate_clean_text(d, IntentError::InvalidStep)?);
        }

        let rec = self.get(id).ok_or(IntentError::IntentNotFound)?;
        if !rec.state.can_transition(IntentState::Waiting) {
            return Err(IntentError::InvalidTransition);
        }

        let checkpoint_id = self.alloc_checkpoint_id();
        let checkpoint = WaitCheckpoint {
            checkpoint_id,
            blocked_step,
            dependencies: deps,
            expected_event: params.expected_event,
            verification_predicate: params.verification_predicate,
            deadline_tick: params.deadline_tick,
            retry_limit: params.retry_limit,
            retry_count: 0,
            cancellation_handle: checkpoint_id,
            resume_policy: params.resume_policy,
            allow_independent_steps: params.allow_independent_steps,
            backoff_ticks: 0,
            idle_wakeups: 0,
            model_calls_during_wait: 0,
            consumed_event_ids: Vec::new(),
            resolved: false,
            inference_released: true,
            resume_count: 0,
            next_allowed_eval_tick: params.now_tick,
            replayed_effects_count: 0,
        };

        let rec = self.get_mut(id).expect("checked");
        if let Some(ref rev) = checkpoint.verification_predicate.expected_revision {
            rec.pinned_revision = Some(rev.clone());
        }
        rec.active_checkpoint = Some(checkpoint.clone());
        rec.state = IntentState::Waiting;
        rec.state_version = rec.state_version.saturating_add(1);
        rec.updated_tick = params.now_tick;
        Ok(checkpoint)
    }

    /// Explicit guard proving model inference cannot be invoked while an intent is waiting.
    pub fn guard_model_dispatch(&self, id: IntentId) -> Result<(), IntentError> {
        let rec = self.get(id).ok_or(IntentError::IntentNotFound)?;
        if rec.state == IntentState::Waiting {
            return Err(IntentError::ModelCallForbiddenWhileWaiting);
        }
        Ok(())
    }

    /// Evaluates an incoming raw event notification against `id`'s active [`WaitCheckpoint`].
    pub fn handle_wait_event(
        &mut self,
        id: IntentId,
        event: IncomingEvent,
    ) -> Result<EventEvaluation, IntentError> {
        let _ = validate_clean_text(&event.event_target, IntentError::InvalidPredicate)?;
        if let Some(ref eid) = event.event_id {
            let _ = validate_clean_text(eid, IntentError::InvalidPredicate)?;
        }

        let rec = self.get(id).ok_or(IntentError::IntentNotFound)?;

        if rec.state == IntentState::Cancelled {
            let resume_count = rec.active_checkpoint.as_ref().map_or(0, |c| c.resume_count);
            let idle_wakeups = rec.idle_wakeups();
            return Ok(EventEvaluation {
                state: IntentState::Cancelled,
                predicate_matched: false,
                resumed: false,
                deduplicated: false,
                resume_count,
                model_calls_during_wait: 0,
                idle_wakeups,
                replayed_effects_count: 0,
                explanation: String::from(
                    "wake ignored: intent cancelled before event arrival; zero prior effects replayed",
                ),
            });
        }

        let Some(ref cp) = rec.active_checkpoint else {
            return Err(IntentError::NoActiveCheckpoint);
        };

        let dup_event_id = event
            .event_id
            .as_deref()
            .is_some_and(|eid| cp.has_consumed_event(eid));
        if dup_event_id || (cp.resolved && rec.state == IntentState::Running) {
            return Ok(EventEvaluation {
                state: rec.state,
                predicate_matched: cp.resolved,
                resumed: false,
                deduplicated: true,
                resume_count: cp.resume_count,
                model_calls_during_wait: cp.model_calls_during_wait,
                idle_wakeups: cp.idle_wakeups,
                replayed_effects_count: cp.replayed_effects_count,
                explanation: String::from(
                    "duplicate wake event ignored; checkpoint already processed with zero replay",
                ),
            });
        }

        if rec.state != IntentState::Waiting {
            return Ok(EventEvaluation {
                state: rec.state,
                predicate_matched: false,
                resumed: false,
                deduplicated: false,
                resume_count: cp.resume_count,
                model_calls_during_wait: cp.model_calls_during_wait,
                idle_wakeups: cp.idle_wakeups,
                replayed_effects_count: cp.replayed_effects_count,
                explanation: format!(
                    "wake ignored: intent is '{}' rather than waiting",
                    rec.state.as_str()
                ),
            });
        }

        if event.now_tick > cp.deadline_tick {
            return Ok(self.expire_wait_checkpoint(id, event.now_tick));
        }

        let expected_kind = cp.expected_event;
        if let Err(mismatch) = cp
            .verification_predicate
            .verify_event(expected_kind, &event)
        {
            return Ok(self.record_failed_predicate_wakeup(id, &event, &mismatch));
        }

        let expected_rev = cp.verification_predicate.expected_revision.clone();
        let budget_ok = event.cost_within_budget && rec.limits.within_budget();
        let rev_mismatch = expected_rev.as_deref().and_then(|exp| {
            match event.current_revision.as_deref().map(str::trim) {
                Some(cur) if cur == exp => None,
                Some(cur) => Some(format!("expected={exp}, current={cur}")),
                None => Some(format!("expected={exp}, current=missing")),
            }
        });

        if !event.permission_valid {
            return Ok(self.suspend_after_failed_revalidation(
                id,
                event.event_id.as_deref(),
                "permission_expired",
                "predicate verified but effective permission expired during wait; paused to suspended with zero replay",
                event.now_tick,
            ));
        }
        if let Some(diff) = rev_mismatch {
            let blocker = format!("revision_changed:{diff}");
            let msg = format!(
                "predicate verified but code revision changed during wait ({diff}); paused to suspended with zero replay"
            );
            return Ok(self.suspend_after_failed_revalidation(
                id,
                event.event_id.as_deref(),
                &blocker,
                &msg,
                event.now_tick,
            ));
        }
        if !budget_ok {
            return Ok(self.suspend_after_failed_revalidation(
                id,
                event.event_id.as_deref(),
                "cost_budget_exceeded",
                "predicate verified but cost budget exceeded; paused to suspended with zero replay",
                event.now_tick,
            ));
        }

        Ok(self.apply_verified_resume_policy(id, cp.resume_policy, &event))
    }

    /// Expires any waiting intents whose checkpoint deadline has passed (`now_tick > deadline_tick`).
    pub fn check_deadlines(&mut self, now_tick: u64) -> Vec<IntentId> {
        let expired_ids: Vec<IntentId> = self
            .intents
            .iter()
            .filter(|rec| {
                rec.state == IntentState::Waiting
                    && rec
                        .active_checkpoint
                        .as_ref()
                        .is_some_and(|cp| !cp.resolved && now_tick > cp.deadline_tick)
            })
            .map(|rec| rec.id)
            .collect();
        for id in &expired_ids {
            let _ = self.expire_wait_checkpoint(*id, now_tick);
        }
        expired_ids
    }

    fn record_failed_predicate_wakeup(
        &mut self,
        id: IntentId,
        event: &IncomingEvent,
        mismatch: &str,
    ) -> EventEvaluation {
        let rec = self.get_mut(id).expect("checked");
        let cp_mut = rec.active_checkpoint.as_mut().expect("checked");
        if let Some(ref eid) = event.event_id {
            cp_mut.record_consumed_event(eid);
        }
        cp_mut.idle_wakeups = cp_mut.idle_wakeups.saturating_add(1);
        cp_mut.backoff_ticks = compute_next_backoff_ticks(cp_mut.backoff_ticks);
        cp_mut.next_allowed_eval_tick = event.now_tick.saturating_add(cp_mut.backoff_ticks);
        let idle_wakeups = cp_mut.idle_wakeups;
        let resume_count = cp_mut.resume_count;
        let explanation = redact_intent_text(&format!(
            "notification received ({}: {}) but predicate failed ({mismatch}); staying waiting",
            event.event_kind.as_str(),
            event.event_target.trim()
        ));
        rec.last_wake_explanation = Some(explanation.clone());
        rec.updated_tick = event.now_tick;

        if idle_wakeups >= MAX_IDLE_WAKEUPS {
            let _ = self.release_intent_leases_once(id, event.now_tick);
            let rec = self.get_mut(id).expect("checked");
            push_blocker_unique(&mut rec.blockers, "idle_wakeup_limit_reached");
            rec.state = IntentState::Suspended;
            rec.state_version = rec.state_version.saturating_add(1);
            return EventEvaluation {
                state: IntentState::Suspended,
                predicate_matched: false,
                resumed: false,
                deduplicated: false,
                resume_count,
                model_calls_during_wait: 0,
                idle_wakeups,
                replayed_effects_count: 0,
                explanation: String::from(
                    "idle wakeup ceiling reached; paused safely without model calls",
                ),
            };
        }

        EventEvaluation {
            state: IntentState::Waiting,
            predicate_matched: false,
            resumed: false,
            deduplicated: false,
            resume_count,
            model_calls_during_wait: 0,
            idle_wakeups,
            replayed_effects_count: 0,
            explanation,
        }
    }

    fn apply_verified_resume_policy(
        &mut self,
        id: IntentId,
        policy: ResumePolicy,
        event: &IncomingEvent,
    ) -> EventEvaluation {
        match policy {
            ResumePolicy::Cancel => {
                let _ = self.release_intent_leases_once(id, event.now_tick);
                let rec = self.get_mut(id).expect("checked");
                let cp_mut = rec.active_checkpoint.as_mut().expect("checked");
                if let Some(ref eid) = event.event_id {
                    cp_mut.record_consumed_event(eid);
                }
                cp_mut.resolved = true;
                let idle_wakeups = cp_mut.idle_wakeups;
                let explanation = String::from(
                    "predicate verified with resume_policy=cancel; intent cancelled cleanly",
                );
                rec.state = IntentState::Cancelled;
                rec.state_version = rec.state_version.saturating_add(1);
                rec.updated_tick = event.now_tick;
                rec.last_wake_explanation = Some(explanation.clone());
                EventEvaluation {
                    state: IntentState::Cancelled,
                    predicate_matched: true,
                    resumed: false,
                    deduplicated: false,
                    resume_count: 0,
                    model_calls_during_wait: 0,
                    idle_wakeups,
                    replayed_effects_count: 0,
                    explanation,
                }
            }
            ResumePolicy::NotifyOnly => {
                let _ = self.release_intent_leases_once(id, event.now_tick);
                let rec = self.get_mut(id).expect("checked");
                let cp_mut = rec.active_checkpoint.as_mut().expect("checked");
                if let Some(ref eid) = event.event_id {
                    cp_mut.record_consumed_event(eid);
                }
                cp_mut.resolved = true;
                let idle_wakeups = cp_mut.idle_wakeups;
                let explanation = format!(
                    "predicate verified ({}: {}) with resume_policy=notify_only; paused for explicit authorized resume",
                    event.event_kind.as_str(),
                    event.event_target.trim()
                );
                push_blocker_unique(&mut rec.blockers, "awaiting_authorized_resume");
                rec.state = IntentState::Suspended;
                rec.state_version = rec.state_version.saturating_add(1);
                rec.updated_tick = event.now_tick;
                rec.last_wake_explanation = Some(explanation.clone());
                EventEvaluation {
                    state: IntentState::Suspended,
                    predicate_matched: true,
                    resumed: false,
                    deduplicated: false,
                    resume_count: 0,
                    model_calls_during_wait: 0,
                    idle_wakeups,
                    replayed_effects_count: 0,
                    explanation,
                }
            }
            ResumePolicy::ResumeWhenAuthorized => {
                let rec = self.get_mut(id).expect("checked");
                let prior_count = rec.completed_steps.len();
                let cp_mut = rec.active_checkpoint.as_mut().expect("checked");
                if let Some(ref eid) = event.event_id {
                    cp_mut.record_consumed_event(eid);
                }
                cp_mut.resolved = true;
                cp_mut.resume_count = cp_mut.resume_count.saturating_add(1);
                let resume_count = cp_mut.resume_count;
                let idle_wakeups = cp_mut.idle_wakeups;
                let blocked_step = cp_mut.blocked_step.clone();
                let explanation = redact_intent_text(&format!(
                    "predicate verified ({}: {}); resumed step '{}' (preserved {} completed steps, zero replay)",
                    event.event_kind.as_str(),
                    event.event_target.trim(),
                    blocked_step,
                    prior_count
                ));
                rec.state = IntentState::Running;
                rec.state_version = rec.state_version.saturating_add(1);
                rec.updated_tick = event.now_tick;
                rec.last_wake_explanation = Some(explanation.clone());
                EventEvaluation {
                    state: IntentState::Running,
                    predicate_matched: true,
                    resumed: true,
                    deduplicated: false,
                    resume_count,
                    model_calls_during_wait: 0,
                    idle_wakeups,
                    replayed_effects_count: 0,
                    explanation,
                }
            }
        }
    }

    fn expire_wait_checkpoint(&mut self, id: IntentId, now_tick: u64) -> EventEvaluation {
        let _ = self.release_intent_leases_once(id, now_tick);
        let rec = self.get_mut(id).expect("checked");
        let (resume_count, idle_wakeups) = match rec.active_checkpoint.as_mut() {
            Some(cp) => {
                cp.resolved = true;
                (cp.resume_count, cp.idle_wakeups)
            }
            None => (0, 0),
        };
        for att in &mut rec.linked_attempts {
            if att.state == AttemptState::Active {
                att.state = AttemptState::Failed;
                att.failure_reason = Some(String::from("deadline_missed"));
                att.ended_tick = Some(now_tick);
                att.owned_pids.clear();
            }
        }
        push_blocker_unique(&mut rec.blockers, "deadline_missed");
        rec.state = IntentState::Failed;
        rec.state_version = rec.state_version.saturating_add(1);
        rec.updated_tick = now_tick;
        let explanation = String::from(
            "deadline_missed: wait checkpoint expired before predicate verified; zero prior effects replayed",
        );
        rec.last_wake_explanation = Some(explanation.clone());
        EventEvaluation {
            state: IntentState::Failed,
            predicate_matched: false,
            resumed: false,
            deduplicated: false,
            resume_count,
            model_calls_during_wait: 0,
            idle_wakeups,
            replayed_effects_count: 0,
            explanation,
        }
    }

    fn suspend_after_failed_revalidation(
        &mut self,
        id: IntentId,
        event_id: Option<&str>,
        blocker: &str,
        explanation: &str,
        now_tick: u64,
    ) -> EventEvaluation {
        let _ = self.release_intent_leases_once(id, now_tick);
        let rec = self.get_mut(id).expect("checked");
        let (resume_count, idle_wakeups) = match rec.active_checkpoint.as_mut() {
            Some(cp) => {
                if let Some(eid) = event_id {
                    cp.record_consumed_event(eid);
                }
                cp.retry_count = cp.retry_count.saturating_add(1);
                (cp.resume_count, cp.idle_wakeups)
            }
            None => (0, 0),
        };
        for att in &mut rec.linked_attempts {
            if att.state == AttemptState::Active {
                att.state = AttemptState::Paused;
                att.ended_tick = Some(now_tick);
                att.owned_pids.clear();
            }
        }
        push_blocker_unique(&mut rec.blockers, blocker);
        rec.state = IntentState::Suspended;
        rec.state_version = rec.state_version.saturating_add(1);
        rec.updated_tick = now_tick;
        let clean = redact_intent_text(explanation);
        rec.last_wake_explanation = Some(clean.clone());
        EventEvaluation {
            state: IntentState::Suspended,
            predicate_matched: true,
            resumed: false,
            deduplicated: false,
            resume_count,
            model_calls_during_wait: 0,
            idle_wakeups,
            replayed_effects_count: 0,
            explanation: clean,
        }
    }
}
