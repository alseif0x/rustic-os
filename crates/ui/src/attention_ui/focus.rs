// SPDX-License-Identifier: Apache-2.0
//! Timed Focus Mode interruption budgeting, non-suppressible `ADR-0007` urgent bypass,
//! bounded routine batching, and expiry handoff summaries (`#259`, `#318`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::universal_clipboard::wipe_string_buffer;

use super::{
    ATTENTION_UI_SCHEMA, FocusProfileMode, MAX_ANNOUNCEMENT_LOG, MAX_FOCUS_QUEUE,
    MAX_URGENT_ALERTS, UiAnnouncement, UiAnnouncementKind, UiDecisionCard,
};

/// Classification of an incoming notification or interruption routed through [`FocusPanelUi`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UiNoticeKind {
    /// Routine pending decision request (batched during non-`Available` focus profiles).
    RoutineDecision,
    /// Routine background/app notification (batched during non-`Available` focus profiles).
    RoutineNotification,
    /// Critical system warning (thermal, low-disk, hardware fault) — NEVER suppressed.
    CriticalSystemWarning,
    /// `ADR-0007` Trusted System Prompt — NEVER suppressed under any focus mode or DND toggle.
    TrustedSystemPrompt,
    /// User-selected accessibility / screen-reader alert — NEVER suppressed.
    AccessibilitySignal,
    /// Direct message from a contact; bypasses only when `allowlisted_urgent == true`.
    UrgentContact,
}

impl UiNoticeKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RoutineDecision => "routine_decision",
            Self::RoutineNotification => "routine_notification",
            Self::CriticalSystemWarning => "critical_system_warning",
            Self::TrustedSystemPrompt => "trusted_system_prompt",
            Self::AccessibilitySignal => "accessibility_signal",
            Self::UrgentContact => "urgent_contact",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::RoutineDecision => "Routine Decision",
            Self::RoutineNotification => "Routine Notification",
            Self::CriticalSystemWarning => "Critical System Warning",
            Self::TrustedSystemPrompt => "Trusted System Prompt (ADR-0007)",
            Self::AccessibilitySignal => "Accessibility Alert",
            Self::UrgentContact => "Urgent Contact",
        }
    }

    /// Returns `true` for classes that unconditionally bypass every focus mode and DND setting.
    pub const fn is_unconditional_bypass(self) -> bool {
        matches!(
            self,
            Self::CriticalSystemWarning | Self::TrustedSystemPrompt | Self::AccessibilitySignal
        )
    }
}

/// Explicit reason why a notice bypassed active focus batching.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UiBypassReason {
    AvailableMode,
    CriticalSystemWarning,
    TrustedSystemPrompt,
    AccessibilitySignal,
    UrgentContact,
}

impl UiBypassReason {
    pub const fn label(self) -> &'static str {
        match self {
            Self::AvailableMode => "Available mode",
            Self::CriticalSystemWarning => "Critical system warning",
            Self::TrustedSystemPrompt => "ADR-0007 Trusted System Prompt",
            Self::AccessibilitySignal => "Accessibility signal",
            Self::UrgentContact => "Allowlisted urgent contact",
        }
    }
}

/// Incoming notice or alert processed by [`FocusPanelUi`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiNotice {
    pub notice_id: String,
    pub kind: UiNoticeKind,
    /// Non-sensitive summary title for critical/safety alerts; treated as private for routine items.
    pub title: String,
    /// Private message body or preview — strictly hidden on lock screens and never sent to models.
    pub private_body: String,
    /// Requester or contact identity — strictly hidden on lock screens.
    pub sender: String,
    pub created_tick: u64,
    pub allowlisted_urgent: bool,
}

impl UiNotice {
    /// Creates a routine notice (batched in Focus/Meeting/Rest/Overnight, hidden on lock).
    pub fn routine(
        notice_id: impl Into<String>,
        kind: UiNoticeKind,
        title: impl Into<String>,
        private_body: impl Into<String>,
        sender: impl Into<String>,
        created_tick: u64,
    ) -> Self {
        Self {
            notice_id: notice_id.into(),
            kind,
            title: title.into(),
            private_body: private_body.into(),
            sender: sender.into(),
            created_tick,
            allowlisted_urgent: false,
        }
    }

    /// Creates a non-suppressible critical warning, `ADR-0007` Trusted Prompt, or a11y alert.
    pub fn urgent_system(
        notice_id: impl Into<String>,
        kind: UiNoticeKind,
        safe_title: impl Into<String>,
        created_tick: u64,
    ) -> Self {
        Self {
            notice_id: notice_id.into(),
            kind,
            title: safe_title.into(),
            private_body: String::new(),
            sender: String::from("system"),
            created_tick,
            allowlisted_urgent: true,
        }
    }
}

/// Disposition returned by [`FocusPanelUi::ingest_notice`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UiDeliveryDisposition {
    DeliveredImmediately { reason: UiBypassReason },
    BatchedForHandoff { queued_len: usize },
    Deduplicated,
}

/// Actionable handoff summary emitted when a timed focus session expires or ends early.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiHandoffSummary {
    pub schema_version: &'static str,
    pub ended_mode: FocusProfileMode,
    pub completed_independent_tasks: Vec<String>,
    pub batched_routine_count: usize,
    pub summarized_overflow_count: u32,
    pub urgent_bypass_count: usize,
    pub pending_decision_count: usize,
    pub stale_decision_count: usize,
    pub expired_decision_count: usize,
    /// Structural invariant: ending Focus NEVER grants automatic consent.
    pub auto_consent_granted: bool,
    /// Structural invariant: every pending decision must be individually revalidated.
    pub individual_revalidation_required: bool,
    pub a11y_summary: String,
}

/// Keyboard-accessible Focus Mode & interruption budgeting panel (`M127`: `#259`, `#318`).
#[derive(Clone, Debug)]
pub struct FocusPanelUi {
    schema_version: &'static str,
    mode: FocusProfileMode,
    dnd_enabled: bool,
    locked: bool,
    session_started_tick: Option<u64>,
    session_ends_tick: Option<u64>,
    immediate_deliveries: Vec<UiNotice>,
    batched_routine: Vec<UiNotice>,
    summarized_overflow_count: u32,
    completed_independent_tasks: Vec<String>,
    urgent_banner: Option<String>,
    announcement_log: Vec<UiAnnouncement>,
    next_announcement_seq: u64,
}

impl Default for FocusPanelUi {
    fn default() -> Self {
        Self::new()
    }
}

impl FocusPanelUi {
    /// Creates a new [`FocusPanelUi`] starting in [`FocusProfileMode::Available`].
    pub const fn new() -> Self {
        Self {
            schema_version: ATTENTION_UI_SCHEMA,
            mode: FocusProfileMode::Available,
            dnd_enabled: false,
            locked: false,
            session_started_tick: None,
            session_ends_tick: None,
            immediate_deliveries: Vec::new(),
            batched_routine: Vec::new(),
            summarized_overflow_count: 0,
            completed_independent_tasks: Vec::new(),
            urgent_banner: None,
            announcement_log: Vec::new(),
            next_announcement_seq: 1,
        }
    }

    pub const fn schema_version(&self) -> &'static str {
        self.schema_version
    }

    pub const fn mode(&self) -> FocusProfileMode {
        self.mode
    }

    pub const fn dnd_enabled(&self) -> bool {
        self.dnd_enabled
    }

    pub const fn is_locked(&self) -> bool {
        self.locked
    }

    /// Structural invariant: notification text is NEVER exposed to a model by default (`#259`).
    pub const fn model_notification_exposure_allowed(&self) -> bool {
        false
    }

    /// Structural `ADR-0007` invariant: Trusted System Prompts are NEVER suppressed regardless
    /// of [`FocusProfileMode`] (`Available`/`Focus`/`Meeting`/`Rest`/`Overnight`) or `dnd`.
    pub const fn suppresses_trusted_prompt(&self) -> bool {
        false
    }

    /// Returns whether a notice of `kind` bypasses active focus/DND suppression.
    pub const fn should_bypass_focus(&self, kind: UiNoticeKind, allowlisted_urgent: bool) -> bool {
        if kind.is_unconditional_bypass() {
            return true;
        }
        if matches!(kind, UiNoticeKind::UrgentContact) && allowlisted_urgent {
            return true;
        }
        matches!(self.mode, FocusProfileMode::Available) && !self.dnd_enabled
    }

    /// Updates focus mode manually (without timed expiry) and records a screen-reader notice.
    pub fn set_mode(&mut self, mode: FocusProfileMode) -> FocusProfileMode {
        let prev = self.mode;
        self.mode = mode;
        self.dnd_enabled = mode.suppresses_routine_toasts();
        if mode == FocusProfileMode::Available {
            self.session_started_tick = None;
            self.session_ends_tick = None;
        }
        if prev != mode {
            let msg = format!("Focus mode: {}. {}", mode.label(), mode.a11y_policy_note());
            self.push_announcement(UiAnnouncementKind::FocusModeChanged, false, msg);
        }
        prev
    }

    /// Toggles Do Not Disturb alongside the active focus profile.
    /// Never suppresses critical warnings, `ADR-0007` Trusted System Prompts, or a11y signals.
    pub fn set_dnd(&mut self, enabled: bool) {
        self.dnd_enabled = enabled;
        if enabled && self.mode == FocusProfileMode::Available {
            self.mode = FocusProfileMode::Focus;
        } else if !enabled {
            self.mode = FocusProfileMode::Available;
            self.session_started_tick = None;
            self.session_ends_tick = None;
        }
    }

    /// Cycles focus mode (`Available -> Focus -> Meeting -> Rest -> Overnight -> Available`).
    pub fn cycle_mode(&mut self) -> (FocusProfileMode, FocusProfileMode) {
        let prev = self.mode;
        let next = prev.next();
        self.set_mode(next);
        (prev, next)
    }

    /// Starts a timed focus session (e.g., 25 minutes) with explicit finite duration.
    pub fn start_timed_session(
        &mut self,
        mode: FocusProfileMode,
        now_tick: u64,
        duration_ticks: u64,
    ) {
        self.set_mode(mode);
        if mode != FocusProfileMode::Available {
            self.session_started_tick = Some(now_tick);
            self.session_ends_tick = Some(now_tick.saturating_add(duration_ticks.max(1)));
        }
    }

    /// Remaining ticks in the active timed focus session, if any.
    pub fn remaining_session_ticks(&self, now_tick: u64) -> Option<u64> {
        self.session_ends_tick
            .map(|end| end.saturating_sub(now_tick))
    }

    /// Records an independent background task completed without interrupting focus.
    pub fn record_completed_independent_task(&mut self, label: impl Into<String>) {
        if self.completed_independent_tasks.len() < MAX_FOCUS_QUEUE {
            self.completed_independent_tasks.push(label.into());
        }
    }

    /// Routes an incoming notice, enforcing unconditional urgent bypass and bounded batching.
    pub fn ingest_notice(&mut self, notice: UiNotice) -> UiDeliveryDisposition {
        if self
            .immediate_deliveries
            .iter()
            .chain(self.batched_routine.iter())
            .any(|existing| existing.notice_id == notice.notice_id)
        {
            return UiDeliveryDisposition::Deduplicated;
        }

        if let Some(reason) = self.bypass_reason_for(&notice) {
            let is_urgent_alert = !matches!(reason, UiBypassReason::AvailableMode);
            if is_urgent_alert {
                let banner = if self.locked && !notice.kind.is_unconditional_bypass() {
                    format!(
                        "URGENT [{}]: Urgent alert received (unlock to view details).",
                        reason.label()
                    )
                } else {
                    format!(
                        "URGENT [{}]: {} (Focus {} bypassed).",
                        reason.label(),
                        notice.title,
                        self.mode.label()
                    )
                };
                self.urgent_banner = Some(banner.clone());
                self.push_announcement(UiAnnouncementKind::UrgentBypass, true, banner);
            }
            if self.immediate_deliveries.len() >= MAX_URGENT_ALERTS {
                self.immediate_deliveries.remove(0);
            }
            self.immediate_deliveries.push(notice);
            UiDeliveryDisposition::DeliveredImmediately { reason }
        } else {
            if self.batched_routine.len() >= MAX_FOCUS_QUEUE {
                let mut dropped = self.batched_routine.remove(0);
                wipe_string_buffer(&mut dropped.private_body);
                wipe_string_buffer(&mut dropped.title);
                wipe_string_buffer(&mut dropped.sender);
                self.summarized_overflow_count = self.summarized_overflow_count.saturating_add(1);
            }
            self.batched_routine.push(notice);
            UiDeliveryDisposition::BatchedForHandoff {
                queued_len: self.batched_routine.len(),
            }
        }
    }

    const fn bypass_reason_for(&self, notice: &UiNotice) -> Option<UiBypassReason> {
        match notice.kind {
            UiNoticeKind::CriticalSystemWarning => Some(UiBypassReason::CriticalSystemWarning),
            UiNoticeKind::TrustedSystemPrompt => Some(UiBypassReason::TrustedSystemPrompt),
            UiNoticeKind::AccessibilitySignal => Some(UiBypassReason::AccessibilitySignal),
            UiNoticeKind::UrgentContact if notice.allowlisted_urgent => {
                Some(UiBypassReason::UrgentContact)
            }
            _ if matches!(self.mode, FocusProfileMode::Available) && !self.dnd_enabled => {
                Some(UiBypassReason::AvailableMode)
            }
            _ => None,
        }
    }

    /// Checks whether a timed focus session has expired at `now_tick` (including across clock
    /// jumps or wake-from-sleep) and produces a [`UiHandoffSummary`] if so.
    pub fn tick_expiry(
        &mut self,
        now_tick: u64,
        cards: &[UiDecisionCard],
    ) -> Option<UiHandoffSummary> {
        let end = self.session_ends_tick?;
        if now_tick < end {
            return None;
        }
        Some(self.end_focus_with_handoff(now_tick, cards))
    }

    /// Ends the active focus session (at expiry or manual early exit) and returns an actionable
    /// [`UiHandoffSummary`] with zero automatic consent.
    pub fn end_focus_with_handoff(
        &mut self,
        now_tick: u64,
        cards: &[UiDecisionCard],
    ) -> UiHandoffSummary {
        let ended_mode = self.mode;
        self.mode = FocusProfileMode::Available;
        self.dnd_enabled = false;
        self.session_started_tick = None;
        self.session_ends_tick = None;

        let pending_decision_count = cards
            .iter()
            .filter(|c| c.state.is_open() && !c.is_expired(now_tick))
            .count();
        let stale_decision_count = cards
            .iter()
            .filter(|c| c.state.is_open() && c.is_stale())
            .count();
        let expired_decision_count = cards.iter().filter(|c| c.is_expired(now_tick)).count();
        let urgent_bypass_count = self
            .immediate_deliveries
            .iter()
            .filter(|n| n.kind.is_unconditional_bypass() || n.allowlisted_urgent)
            .count();
        let completed = core::mem::take(&mut self.completed_independent_tasks);
        let batched_routine_count = self.batched_routine.len();
        let summarized_overflow_count = self.summarized_overflow_count;

        let a11y_summary = format!(
            "Focus ended ({} -> Available). {} independent tasks completed, {} routine notices batched ({} summarized), {} pending decisions ({} stale) require individual review.",
            ended_mode.label(),
            completed.len(),
            batched_routine_count,
            summarized_overflow_count,
            pending_decision_count,
            stale_decision_count,
        );
        self.push_announcement(
            UiAnnouncementKind::ExpiryHandoff,
            false,
            a11y_summary.clone(),
        );

        UiHandoffSummary {
            schema_version: ATTENTION_UI_SCHEMA,
            ended_mode,
            completed_independent_tasks: completed,
            batched_routine_count,
            summarized_overflow_count,
            urgent_bypass_count,
            pending_decision_count,
            stale_decision_count,
            expired_decision_count,
            auto_consent_granted: false,
            individual_revalidation_required: true,
            a11y_summary,
        }
    }

    /// Marks the session locked and wipes cached private notification bodies from volatile buffers.
    pub fn on_lock(&mut self) {
        self.locked = true;
        for n in &mut self.batched_routine {
            wipe_string_buffer(&mut n.private_body);
            wipe_string_buffer(&mut n.sender);
        }
        for n in &mut self.immediate_deliveries {
            wipe_string_buffer(&mut n.private_body);
            if !n.kind.is_unconditional_bypass() {
                wipe_string_buffer(&mut n.sender);
            }
        }
        self.push_announcement(
            UiAnnouncementKind::LockPrivacy,
            false,
            String::from("Screen locked. Private notification previews hidden."),
        );
    }

    /// Marks the session unlocked for interactive review.
    pub fn on_unlock(&mut self) {
        self.locked = false;
    }

    /// Returns the active urgent bypass banner for screen-reader and visual chrome announcements.
    pub fn a11y_urgent_banner(&self) -> Option<&str> {
        self.urgent_banner.as_deref()
    }

    pub fn clear_urgent_banner(&mut self) {
        self.urgent_banner = None;
    }

    pub fn immediate_deliveries(&self) -> &[UiNotice] {
        &self.immediate_deliveries
    }

    pub fn batched_routine(&self) -> &[UiNotice] {
        &self.batched_routine
    }

    pub const fn summarized_overflow_count(&self) -> u32 {
        self.summarized_overflow_count
    }

    pub fn completed_independent_tasks(&self) -> &[String] {
        &self.completed_independent_tasks
    }

    pub fn announcement_log(&self) -> &[UiAnnouncement] {
        &self.announcement_log
    }

    pub(super) fn push_announcement(
        &mut self,
        kind: UiAnnouncementKind,
        urgent: bool,
        text: String,
    ) {
        let seq = self.next_announcement_seq;
        self.next_announcement_seq = seq.saturating_add(1);
        if self.announcement_log.len() >= MAX_ANNOUNCEMENT_LOG {
            self.announcement_log.remove(0);
        }
        self.announcement_log.push(UiAnnouncement {
            seq,
            kind,
            urgent,
            text,
        });
    }
}
