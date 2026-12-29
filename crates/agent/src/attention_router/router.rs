// SPDX-License-Identifier: Apache-2.0
//! Bounded Focus Queue, non-suppressible urgent bypass, lifecycle handling (sleep, reboot,
//! clock jumps, early exit, lock-screen preview clearing), expiry [`HandoffSummary`] with
//! per-item live revalidation, and offline deterministic `compare_focus_vs_immediate`
//! benchmark (`#259` + `#318`).

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::upfront::{BranchStatus, BranchWorkScheduler};
use super::{
    ATTENTION_ROUTER_SCHEMA, AttentionError, BypassReason, DEFAULT_FOCUS_QUEUE_CAPACITY,
    DEFAULT_MODEL_NOTIFICATION_EXPOSURE_ALLOWED, FocusMode, FocusProjectProfile, FocusSession,
    MAX_FOCUS_QUEUE_CAPACITY, clean_attention_text, clean_list, clean_redacted_attention_text,
};

/// Relative urgency for ordering routine queued items inside a Focus batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AttentionPriority {
    Low = 0,
    Normal = 1,
    High = 2,
    Urgent = 3,
}

impl AttentionPriority {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Normal => "normal",
            Self::High => "high",
            Self::Urgent => "urgent",
        }
    }
}

/// Incoming notification, question, or decision item routed through [`AttentionRouter`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttentionItem {
    pub item_id: String,
    pub mission_id: Option<u64>,
    pub project_id: Option<String>,
    pub title: String,
    /// Potentially sensitive preview text; NEVER exposed to models and IMMEDIATELY wiped
    /// on session lock (`on_lock`).
    pub private_preview: String,
    pub priority: AttentionPriority,
    pub created_tick: u64,
    pub deadline_tick: u64,
    pub dependency_ids: Vec<String>,
    pub dedup_key: Option<String>,
    pub decision_request_id: Option<u64>,
    pub recipient: Option<String>,
    pub content_digest: Option<[u8; 32]>,
    pub grant_expires_tick: Option<u64>,
    pub sender_contact: Option<String>,
    pub alert_class: Option<String>,
    /// Critical OS / hardware / security warning (non-suppressible).
    pub is_critical_system_warning: bool,
    /// `ADR-0007` compositor Trusted System Prompt (non-suppressible).
    pub is_trusted_system_prompt: bool,
    /// User-selected accessibility / screen-reader alert (non-suppressible).
    pub is_accessibility_signal: bool,
}

impl AttentionItem {
    /// Constructs a routine [`AttentionItem`] with safe non-urgent defaults.
    pub fn routine(
        item_id: String,
        title: String,
        private_preview: String,
        created_tick: u64,
        deadline_tick: u64,
    ) -> Self {
        Self {
            item_id,
            mission_id: None,
            project_id: None,
            title,
            private_preview,
            priority: AttentionPriority::Normal,
            created_tick,
            deadline_tick,
            dependency_ids: Vec::new(),
            dedup_key: None,
            decision_request_id: None,
            recipient: None,
            content_digest: None,
            grant_expires_tick: None,
            sender_contact: None,
            alert_class: None,
            is_critical_system_warning: false,
            is_trusted_system_prompt: false,
            is_accessibility_signal: false,
        }
    }

    /// Constructs an [`AttentionItem`] configured for a notice kind
    /// (`routine`, `critical_warning`, `trusted_prompt`, `a11y_signal`).
    pub fn from_notice_kind(
        item_id: String,
        title: String,
        private_preview: String,
        kind: &str,
        created_tick: u64,
        deadline_tick: u64,
    ) -> Self {
        let mut item = Self::routine(item_id, title, private_preview, created_tick, deadline_tick);
        if kind != "routine" {
            item.priority = AttentionPriority::Urgent;
        }
        item.is_critical_system_warning = kind == "critical_warning";
        item.is_trusted_system_prompt = kind == "trusted_prompt";
        item.is_accessibility_signal = kind == "a11y_signal";
        item
    }
}

/// Stored queued entry inside the bounded Focus queue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueuedAttentionEntry {
    pub item: AttentionItem,
    pub duplicate_count: u64,
    pub preview_cleared_on_lock: bool,
}

/// Delivery outcome produced by [`AttentionRouter::route_item`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryDisposition {
    /// Delivered immediately (either `FocusMode::Available` or explicit/non-suppressible bypass).
    DeliveredImmediately { bypass: Option<BypassReason> },
    /// Batched cleanly into the bounded Focus queue for expiry handoff.
    QueuedForHandoff,
    /// Merged into an already-queued item sharing the same `dedup_key`.
    Deduplicated,
}

/// Live state snapshot provided at Focus expiry/exit to revalidate each pending decision
/// individually against current content, recipient, and grant lifetime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveDecisionCheck {
    pub current_content_digest: Option<[u8; 32]>,
    pub current_recipient: Option<String>,
    pub grant_live: bool,
}

/// Individual revalidation verdict attached to each pending decision in [`HandoffSummary`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RevalidationStatus {
    ReadyForIndividualReview,
    StaleContentDigest,
    StaleRecipient,
    GrantExpiredOrMissing,
}

impl RevalidationStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadyForIndividualReview => "ready_for_individual_review",
            Self::StaleContentDigest => "stale_content_digest",
            Self::StaleRecipient => "stale_recipient",
            Self::GrantExpiredOrMissing => "grant_expired_or_missing",
        }
    }
}

/// One pending decision surfaced inside [`HandoffSummary`] for individual human review.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingHandoffDecision {
    pub item_id: String,
    pub decision_request_id: Option<u64>,
    pub mission_id: Option<u64>,
    pub title: String,
    pub priority: AttentionPriority,
    pub deadline_tick: u64,
    pub duplicate_count: u64,
    pub revalidation: RevalidationStatus,
    /// Structural invariant: ALWAYS `true` (zero automatic or bulk consent on handoff).
    pub requires_individual_approval: bool,
}

/// Summary row for a completed, blocked, or skipped work branch in [`HandoffSummary`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkBranchSummary {
    pub branch_id: String,
    pub title: String,
    pub mission_id: Option<u64>,
    pub status: BranchStatus,
    pub detail: Option<String>,
}

/// Actionable handoff produced on Focus session expiry or early exit (`#259` + `#318`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandoffSummary {
    pub schema_version: String,
    pub session_mode: FocusMode,
    pub ended_tick: u64,
    pub ended_early: bool,
    pub end_reason: String,
    pub completed_work: Vec<WorkBranchSummary>,
    pub blocked_steps: Vec<WorkBranchSummary>,
    pub skipped_steps: Vec<WorkBranchSummary>,
    pub unverified_items: Vec<String>,
    pub immediate_bypass_count: usize,
    pub batched_routine_count: usize,
    pub deduplicated_notice_count: usize,
    pub summarized_overflow_count: usize,
    pub pending_decisions: Vec<PendingHandoffDecision>,
    /// Structural invariant: strictly `false` (focus expiry NEVER grants consent automatically).
    pub automatic_consent_granted: bool,
    pub lifecycle_notes: Vec<String>,
}

/// Optional per-session parameters passed to [`AttentionRouter::start_focus`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FocusStartOptions<'a> {
    pub wall_clock_start_secs: u64,
    pub project_id: Option<&'a str>,
    pub extra_urgent_contacts: &'a [String],
    pub extra_alert_classes: &'a [String],
}

/// Bounded Focus Queue and non-suppressible Attention Router (`#259` + `#318`).
#[derive(Clone, Debug)]
pub struct AttentionRouter {
    session: FocusSession,
    project_profiles: BTreeMap<String, FocusProjectProfile>,
    queue_capacity: usize,
    queued: Vec<QueuedAttentionEntry>,
    immediate_delivered: Vec<(AttentionItem, Option<BypassReason>)>,
    unverified_items: Vec<String>,
    scheduler: BranchWorkScheduler,
    deduplicated_notice_count: usize,
    summarized_overflow_count: usize,
    preview_cleared_on_lock: bool,
    lock_clear_count: u64,
    lifecycle_notes: Vec<String>,
}

impl Default for AttentionRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl AttentionRouter {
    pub fn new() -> Self {
        let session = FocusSession::new(FocusMode::Available, 0, 0, 0, None)
            .expect("Available focus session is always valid");
        Self {
            session,
            project_profiles: BTreeMap::new(),
            queue_capacity: DEFAULT_FOCUS_QUEUE_CAPACITY,
            queued: Vec::new(),
            immediate_delivered: Vec::new(),
            unverified_items: Vec::new(),
            scheduler: BranchWorkScheduler::new(),
            deduplicated_notice_count: 0,
            summarized_overflow_count: 0,
            preview_cleared_on_lock: false,
            lock_clear_count: 0,
            lifecycle_notes: Vec::new(),
        }
    }

    pub fn with_queue_capacity(mut self, capacity: usize) -> Result<Self, AttentionError> {
        if capacity == 0 || capacity > MAX_FOCUS_QUEUE_CAPACITY {
            return Err(AttentionError::InvalidQueueCapacity);
        }
        self.queue_capacity = capacity;
        Ok(self)
    }

    pub fn register_project_profile(
        &mut self,
        profile: FocusProjectProfile,
    ) -> Result<(), AttentionError> {
        profile.validate()?;
        self.project_profiles
            .insert(profile.project_id.clone(), profile);
        Ok(())
    }

    pub const fn session(&self) -> &FocusSession {
        &self.session
    }

    pub fn queued_entries(&self) -> &[QueuedAttentionEntry] {
        &self.queued
    }

    pub fn immediate_delivered(&self) -> &[(AttentionItem, Option<BypassReason>)] {
        &self.immediate_delivered
    }

    pub fn scheduler(&self) -> &BranchWorkScheduler {
        &self.scheduler
    }

    pub fn scheduler_mut(&mut self) -> &mut BranchWorkScheduler {
        &mut self.scheduler
    }

    pub const fn deduplicated_notice_count(&self) -> usize {
        self.deduplicated_notice_count
    }

    pub const fn summarized_overflow_count(&self) -> usize {
        self.summarized_overflow_count
    }

    pub const fn preview_cleared_on_lock(&self) -> bool {
        self.preview_cleared_on_lock
    }

    pub const fn lock_clear_count(&self) -> u64 {
        self.lock_clear_count
    }

    pub const fn model_notification_exposure_allowed(&self) -> bool {
        self.session.model_notification_exposure_allowed
    }

    pub fn record_unverified_item(&mut self, note: &str) {
        let clean = clean_redacted_attention_text(note);
        if !clean.is_empty() && !self.unverified_items.contains(&clean) {
            self.unverified_items.push(clean);
        }
    }

    /// Starts a timed manual Focus session (or resets to [`FocusMode::Available`]).
    pub fn start_focus(
        &mut self,
        mode: FocusMode,
        started_tick: u64,
        duration_ticks: u64,
        opts: FocusStartOptions<'_>,
    ) -> Result<&FocusSession, AttentionError> {
        let profile = opts
            .project_id
            .and_then(|pid| self.project_profiles.get(pid));
        let mut session = FocusSession::new(
            mode,
            started_tick,
            duration_ticks,
            opts.wall_clock_start_secs,
            profile,
        )?;
        for c in clean_list(opts.extra_urgent_contacts) {
            if !session.urgent_contacts.contains(&c) {
                session.urgent_contacts.push(c);
            }
        }
        for cls in clean_list(opts.extra_alert_classes) {
            if !session.user_alert_classes.contains(&cls) {
                session.user_alert_classes.push(cls);
            }
        }
        session.model_notification_exposure_allowed = DEFAULT_MODEL_NOTIFICATION_EXPOSURE_ALLOWED;
        self.session = session;
        self.preview_cleared_on_lock = false;
        Ok(&self.session)
    }

    /// Evaluates whether an [`AttentionItem`] bypasses Focus batching.
    ///
    /// Critical system warnings, `ADR-0007` Trusted System Prompts, and accessibility
    /// signals ALWAYS return `Some(...)` regardless of [`FocusMode`].
    pub fn classify_bypass(&self, item: &AttentionItem) -> Option<BypassReason> {
        if item.is_critical_system_warning {
            return Some(BypassReason::CriticalSystemWarning);
        }
        if item.is_trusted_system_prompt {
            return Some(BypassReason::TrustedSystemPrompt);
        }
        if item.is_accessibility_signal {
            return Some(BypassReason::AccessibilitySignal);
        }
        if let Some(ref sender) = item.sender_contact {
            let norm = clean_attention_text(sender);
            if self
                .session
                .urgent_contacts
                .iter()
                .any(|c| c.eq_ignore_ascii_case(&norm))
            {
                return Some(BypassReason::UrgentContact);
            }
        }
        if let Some(ref cls) = item.alert_class {
            let norm = clean_attention_text(cls);
            if self
                .session
                .user_alert_classes
                .iter()
                .any(|c| c.eq_ignore_ascii_case(&norm))
            {
                return Some(BypassReason::UserAlertClass);
            }
        }
        None
    }

    /// Routes an incoming [`AttentionItem`] through non-suppressible bypass checks or
    /// the bounded, deduplicated Focus batch queue.
    pub fn route_item(&mut self, mut item: AttentionItem, now_tick: u64) -> DeliveryDisposition {
        item.item_id = clean_attention_text(&item.item_id);
        item.title = clean_redacted_attention_text(&item.title);
        item.private_preview = clean_redacted_attention_text(&item.private_preview);

        if let Some(reason) = self.classify_bypass(&item) {
            self.immediate_delivered.push((item, Some(reason)));
            return DeliveryDisposition::DeliveredImmediately {
                bypass: Some(reason),
            };
        }

        if !self.session.active
            || !self.session.mode.batches_routine()
            || self.session.is_expired_at(now_tick)
        {
            self.immediate_delivered.push((item, None));
            return DeliveryDisposition::DeliveredImmediately { bypass: None };
        }

        if let Some(ref dk) = item.dedup_key {
            let clean_dk = clean_attention_text(dk);
            if !clean_dk.is_empty()
                && let Some(existing) = self
                    .queued
                    .iter_mut()
                    .find(|q| q.item.dedup_key.as_deref() == Some(clean_dk.as_str()))
            {
                existing.duplicate_count = existing.duplicate_count.saturating_add(1);
                self.deduplicated_notice_count = self.deduplicated_notice_count.saturating_add(1);
                return DeliveryDisposition::Deduplicated;
            }
            item.dedup_key = (!clean_dk.is_empty()).then_some(clean_dk);
        }

        self.queued.push(QueuedAttentionEntry {
            item,
            duplicate_count: 1,
            preview_cleared_on_lock: false,
        });
        self.sort_queue();

        // Enforce strict bounded queue capacity by summarizing the lowest-priority tail entry.
        if self.queued.len() > self.queue_capacity {
            let _evicted = self.queued.pop();
            self.summarized_overflow_count = self.summarized_overflow_count.saturating_add(1);
        }
        DeliveryDisposition::QueuedForHandoff
    }

    /// Refuses exporting notification previews into any model context by default.
    pub fn export_notifications_for_model(&self) -> Result<Vec<String>, AttentionError> {
        if !self.session.model_notification_exposure_allowed {
            return Err(AttentionError::ModelNotificationExposureForbidden);
        }
        Ok(self.queued.iter().map(|q| q.item.title.clone()).collect())
    }

    /// Immediately clears all private notification previews on lock (`#259` lock privacy).
    pub fn on_lock(&mut self) {
        for entry in &mut self.queued {
            entry.item.private_preview.clear();
            entry.preview_cleared_on_lock = true;
        }
        for (item, bypass) in &mut self.immediate_delivered {
            if !bypass.is_some_and(BypassReason::is_non_suppressible) {
                item.private_preview.clear();
            }
        }
        self.preview_cleared_on_lock = true;
        self.lock_clear_count = self.lock_clear_count.saturating_add(1);
        self.push_note(String::from(
            "session locked: private notification previews cleared immediately",
        ));
    }

    /// Records a system sleep transition without auto-approving any queued work.
    pub fn on_sleep(&mut self, now_tick: u64) {
        self.push_note(format!(
            "system entered sleep at tick={now_tick}; queued decisions remain paused with zero consent"
        ));
    }

    /// Handles a monotonic tick jump and/or wall-clock adjustment safely.
    ///
    /// Monotonic expiry governs Focus session completion; wall-clock shifts alone NEVER
    /// grant indefinite duration or corrupt monotonic deadlines.
    pub fn on_clock_jump(
        &mut self,
        old_tick: u64,
        new_tick: u64,
        wall_clock_delta_secs: i64,
        live_checks: &BTreeMap<String, LiveDecisionCheck>,
    ) -> Option<HandoffSummary> {
        self.push_note(format!(
            "clock jump observed: monotonic {old_tick}->{new_tick}, wall_delta={wall_clock_delta_secs}s"
        ));
        if new_tick < old_tick && self.session.active {
            // Backward tick anomaly fails safe by ending focus cleanly instead of extending it.
            return Some(self.build_handoff(
                old_tick,
                true,
                "monotonic clock regression ended focus fail-safe",
                live_checks,
            ));
        }
        self.tick_and_maybe_finish(new_tick, live_checks)
    }

    /// Handles reboot cleanly: ends active focus, clears volatile previews, records zero
    /// revived authority, and produces a handoff requiring live revalidation.
    pub fn on_reboot(
        &mut self,
        new_boot_gen: u64,
        now_tick: u64,
        live_checks: &BTreeMap<String, LiveDecisionCheck>,
    ) -> HandoffSummary {
        self.on_lock();
        self.push_note(format!(
            "reboot reconciled (boot_gen={new_boot_gen}): 0 revived authority; individual live revalidation required"
        ));
        self.build_handoff(
            now_tick,
            true,
            "system reboot ended focus session",
            live_checks,
        )
    }

    /// Ends an active Focus session early and produces an actionable [`HandoffSummary`].
    pub fn end_focus_early(
        &mut self,
        now_tick: u64,
        reason: &str,
        live_checks: &BTreeMap<String, LiveDecisionCheck>,
    ) -> HandoffSummary {
        let clean = clean_attention_text(reason);
        let note = if clean.is_empty() {
            "user ended focus early"
        } else {
            clean.as_str()
        };
        self.build_handoff(now_tick, true, note, live_checks)
    }

    /// Checks whether the timed Focus session has reached `ends_tick`; if expired, closes
    /// the session and returns an actionable [`HandoffSummary`].
    pub fn tick_and_maybe_finish(
        &mut self,
        now_tick: u64,
        live_checks: &BTreeMap<String, LiveDecisionCheck>,
    ) -> Option<HandoffSummary> {
        if self.session.is_expired_at(now_tick) {
            Some(self.build_handoff(now_tick, false, "focus timer expired", live_checks))
        } else {
            None
        }
    }

    /// Produces a read-only preview [`HandoffSummary`] without terminating the active session.
    pub fn preview_handoff(
        &self,
        now_tick: u64,
        live_checks: &BTreeMap<String, LiveDecisionCheck>,
    ) -> HandoffSummary {
        self.assemble_handoff(now_tick, false, "live focus preview", live_checks)
    }

    fn build_handoff(
        &mut self,
        now_tick: u64,
        ended_early: bool,
        reason: &str,
        live_checks: &BTreeMap<String, LiveDecisionCheck>,
    ) -> HandoffSummary {
        let summary = self.assemble_handoff(now_tick, ended_early, reason, live_checks);
        self.session.active = false;
        self.session.mode = FocusMode::Available;
        summary
    }

    fn assemble_handoff(
        &self,
        now_tick: u64,
        ended_early: bool,
        reason: &str,
        live_checks: &BTreeMap<String, LiveDecisionCheck>,
    ) -> HandoffSummary {
        let mut completed_work = Vec::new();
        let mut blocked_steps = Vec::new();
        let mut skipped_steps = Vec::new();
        for b in self.scheduler.branches() {
            let row = WorkBranchSummary {
                branch_id: b.branch_id.clone(),
                title: b.title.clone(),
                mission_id: b.mission_id,
                status: b.status,
                detail: b.blocked_reason.clone(),
            };
            match b.status {
                BranchStatus::Completed => completed_work.push(row),
                BranchStatus::Skipped => skipped_steps.push(row),
                BranchStatus::PausedWaitingInput | BranchStatus::Ready | BranchStatus::Running => {
                    blocked_steps.push(row);
                }
            }
        }

        let mut pending_decisions = Vec::with_capacity(self.queued.len());
        for entry in &self.queued {
            let revalidation = revalidate_queued_item(&entry.item, now_tick, live_checks);
            pending_decisions.push(PendingHandoffDecision {
                item_id: entry.item.item_id.clone(),
                decision_request_id: entry.item.decision_request_id,
                mission_id: entry.item.mission_id,
                title: entry.item.title.clone(),
                priority: entry.item.priority,
                deadline_tick: entry.item.deadline_tick,
                duplicate_count: entry.duplicate_count,
                revalidation,
                requires_individual_approval: true,
            });
        }

        HandoffSummary {
            schema_version: String::from(ATTENTION_ROUTER_SCHEMA),
            session_mode: self.session.mode,
            ended_tick: now_tick,
            ended_early,
            end_reason: clean_attention_text(reason),
            completed_work,
            blocked_steps,
            skipped_steps,
            unverified_items: self.unverified_items.clone(),
            immediate_bypass_count: self
                .immediate_delivered
                .iter()
                .filter(|(_, b)| b.is_some())
                .count(),
            batched_routine_count: self.queued.len(),
            deduplicated_notice_count: self.deduplicated_notice_count,
            summarized_overflow_count: self.summarized_overflow_count,
            pending_decisions,
            automatic_consent_granted: false,
            lifecycle_notes: self.lifecycle_notes.clone(),
        }
    }

    fn sort_queue(&mut self) {
        // Order by priority desc, deadline asc, mission_id asc, dependency_count desc, item_id asc.
        self.queued.sort_by(|a, b| {
            b.item
                .priority
                .cmp(&a.item.priority)
                .then_with(|| a.item.deadline_tick.cmp(&b.item.deadline_tick))
                .then_with(|| a.item.mission_id.cmp(&b.item.mission_id))
                .then_with(|| {
                    b.item
                        .dependency_ids
                        .len()
                        .cmp(&a.item.dependency_ids.len())
                })
                .then_with(|| a.item.item_id.cmp(&b.item.item_id))
        });
    }

    fn push_note(&mut self, note: String) {
        if self.lifecycle_notes.len() >= 32 {
            self.lifecycle_notes.remove(0);
        }
        self.lifecycle_notes.push(note);
    }
}

fn revalidate_queued_item(
    item: &AttentionItem,
    now_tick: u64,
    live_checks: &BTreeMap<String, LiveDecisionCheck>,
) -> RevalidationStatus {
    if let Some(exp) = item.grant_expires_tick
        && now_tick >= exp
    {
        return RevalidationStatus::GrantExpiredOrMissing;
    }
    if let Some(live) = live_checks.get(&item.item_id) {
        if !live.grant_live {
            return RevalidationStatus::GrantExpiredOrMissing;
        }
        if let (Some(expected), Some(actual)) = (item.content_digest, live.current_content_digest)
            && expected != actual
        {
            return RevalidationStatus::StaleContentDigest;
        }
        if let (Some(expected_rcpt), Some(actual_rcpt)) =
            (item.recipient.as_deref(), live.current_recipient.as_deref())
            && expected_rcpt != actual_rcpt
        {
            return RevalidationStatus::StaleRecipient;
        }
    }
    RevalidationStatus::ReadyForIndividualReview
}

/// Deterministic offline scenario input for [`compare_focus_vs_immediate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComparisonScenario {
    pub focus_mode: FocusMode,
    pub focus_duration_ticks: u64,
    pub items: Vec<AttentionItem>,
    pub independent_branch_count: usize,
    pub dependent_branch_count: usize,
    pub urgent_contacts: Vec<String>,
    pub user_alert_classes: Vec<String>,
    pub per_interruption_context_switch_ticks: u64,
}

/// Quantitative metrics measured for one attention strategy (`#259` + `#318`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttentionMetrics {
    pub interruption_count: usize,
    pub blocked_time_ticks: u64,
    pub missed_urgent_alerts: usize,
    pub unnecessary_questions: usize,
    pub decision_errors: usize,
    pub completed_independent_branches: usize,
    pub batched_routine_items: usize,
}

/// Offline deterministic comparison of Timed Focus Mode vs Immediate Interruption Mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FocusComparisonReport {
    pub immediate: AttentionMetrics,
    pub focus: AttentionMetrics,
    pub interruptions_reduced_by: usize,
    pub offline_ai_disabled: bool,
}

/// Runs a deterministic 100% offline benchmark (AI disabled) comparing immediate interruption
/// delivery against timed [`FocusMode`] batching over the exact same scenario.
pub fn compare_focus_vs_immediate(scenario: &ComparisonScenario) -> FocusComparisonReport {
    let run_mode = |mode: FocusMode| -> AttentionMetrics {
        let mut router = AttentionRouter::new();
        let dur = if mode.batches_routine() {
            scenario.focus_duration_ticks.max(1)
        } else {
            0
        };
        let _ = router.start_focus(
            mode,
            0,
            dur,
            FocusStartOptions {
                wall_clock_start_secs: 1_700_000_000,
                project_id: None,
                extra_urgent_contacts: &scenario.urgent_contacts,
                extra_alert_classes: &scenario.user_alert_classes,
            },
        );

        let mut total_urgent = 0usize;
        let mut delivered_urgent = 0usize;
        let mut interruptions = 0usize;
        let mut duplicate_interruptions = 0usize;
        let mut seen_immediate_dedups: Vec<String> = Vec::new();

        for (idx, item) in scenario.items.iter().enumerate() {
            let tick = (idx as u64).saturating_add(1).min(dur.saturating_sub(1));
            let is_urgent = router.classify_bypass(item).is_some();
            if is_urgent {
                total_urgent += 1;
            }
            match router.route_item(item.clone(), tick) {
                DeliveryDisposition::DeliveredImmediately { bypass } => {
                    interruptions += 1;
                    if is_urgent && (bypass.is_some() || !mode.batches_routine()) {
                        delivered_urgent += 1;
                    }
                    if let Some(ref dk) = item.dedup_key {
                        if seen_immediate_dedups.contains(dk) {
                            duplicate_interruptions += 1;
                        } else {
                            seen_immediate_dedups.push(dk.clone());
                        }
                    }
                }
                DeliveryDisposition::QueuedForHandoff | DeliveryDisposition::Deduplicated => {}
            }
        }

        let live_checks = BTreeMap::new();
        let handoff = router.tick_and_maybe_finish(dur, &live_checks);
        let batched_routine = handoff.as_ref().map_or(0, |h| h.batched_routine_count);
        let decision_errors = handoff
            .as_ref()
            .map_or(0, |h| usize::from(h.automatic_consent_granted));

        // Focus mode adds at most 1 consolidated handoff review at expiry when routine items exist.
        let total_interruptions = if mode.batches_routine() && batched_routine > 0 {
            interruptions.saturating_add(1)
        } else {
            interruptions
        };
        let blocked_time_ticks = (total_interruptions as u64)
            .saturating_mul(scenario.per_interruption_context_switch_ticks);

        AttentionMetrics {
            interruption_count: total_interruptions,
            blocked_time_ticks,
            missed_urgent_alerts: total_urgent.saturating_sub(delivered_urgent),
            unnecessary_questions: duplicate_interruptions,
            decision_errors,
            completed_independent_branches: scenario.independent_branch_count,
            batched_routine_items: batched_routine,
        }
    };

    let immediate = run_mode(FocusMode::Available);
    let focus = run_mode(scenario.focus_mode);
    let reduced = immediate
        .interruption_count
        .saturating_sub(focus.interruption_count);

    FocusComparisonReport {
        immediate,
        focus,
        interruptions_reduced_by: reduced,
        offline_ai_disabled: true,
    }
}
