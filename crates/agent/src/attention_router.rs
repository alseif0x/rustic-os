// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Timed Focus Interruption Budgeting (`#259`) and Upfront Plan-Question
//! Extraction (`#318`).
//!
//! Core guarantees:
//! - Five explicit focus modes ([`FocusMode::Available`], [`FocusMode::Focus`],
//!   [`FocusMode::Meeting`], [`FocusMode::Rest`], [`FocusMode::Overnight`]) with finite
//!   manual duration ([`FocusSession`]), per-project profiles, selected urgent contacts,
//!   user-defined alert classes, and keyboard/accessibility exceptions.
//! - Non-suppressible immediate bypass for critical system warnings, `ADR-0007` Trusted
//!   System Prompts, and accessibility signals ([`BypassReason`]).
//! - Notification text is NEVER exposed to a model by default
//!   (`model_notification_exposure_allowed == false`).
//! - Upfront plan-question extraction ([`extract_upfront_questions`]) strictly separates
//!   [`QuestionTiming::AnswerableUpfront`] from [`QuestionTiming::RequiresExactContentLater`]
//!   with zero blanket future approvals; editing a draft after planning invalidates prior
//!   answers ([`AttentionError::DraftChangedAfterPlanning`]).
//! - Bounded focus queue batches routine items by mission/priority/deadline/dependency while
//!   independent authorized branches finish unblocked, deduplicates repeated notices, marks
//!   overflow summarization (`summarized_overflow_count`), clears private previews on lock
//!   (`on_lock`), handles sleep/reboot/clock jumps/early exit, and emits an actionable
//!   [`HandoffSummary`] with per-item revalidation and zero automatic consent.

mod router;
mod upfront;

use alloc::string::String;
use alloc::vec::Vec;

use rustic_rbus::RBusError;

use crate::approval::sanitize_approval_text;
use crate::receipts::redact_sensitive_text;
use crate::session::AGENT_TICK_MS;

pub use router::{
    AttentionItem, AttentionMetrics, AttentionPriority, AttentionRouter, ComparisonScenario,
    DeliveryDisposition, FocusComparisonReport, FocusStartOptions, HandoffSummary,
    LiveDecisionCheck, PendingHandoffDecision, QueuedAttentionEntry, RevalidationStatus,
    WorkBranchSummary, compare_focus_vs_immediate,
};
pub use upfront::{
    BranchStatus, BranchWorkScheduler, DraftPin, PlanQuestionContext, PlanQuestionFixtures,
    QuestionCategory, QuestionTiming, UpfrontAnswer, UpfrontQuestion, UpfrontQuestionPlan,
    WorkBranch, extract_upfront_questions, extract_upfront_questions_from_fixture,
    verify_answers_against_draft,
};

/// Canonical schema version for Focus Mode, Attention Router, and Upfront Plan Questions.
pub const ATTENTION_ROUTER_SCHEMA: &str = "rustic-attention-router-v1";
/// Structural default: notification previews are NEVER exposed to any model context.
pub const DEFAULT_MODEL_NOTIFICATION_EXPOSURE_ALLOWED: bool = false;
/// Default finite focus session duration (25 minutes in broker ticks at `AGENT_TICK_MS`).
pub const DEFAULT_FOCUS_DURATION_TICKS: u64 = (25 * 60 * 1000) / AGENT_TICK_MS;
/// Maximum finite focus session duration (24 hours in broker ticks).
pub const MAX_FOCUS_DURATION_TICKS: u64 = (24 * 60 * 60 * 1000) / AGENT_TICK_MS;
/// Default bounded routine focus queue capacity before lower-priority summarization kicks in.
pub const DEFAULT_FOCUS_QUEUE_CAPACITY: usize = 16;
/// Hard ceiling on bounded focus queue capacity.
pub const MAX_FOCUS_QUEUE_CAPACITY: usize = 64;
/// Maximum UTF-8 byte length for bounded attention router strings.
pub const MAX_ATTENTION_TEXT_LEN: usize = 256;

/// Explicit user-selected attention and interruption-budget mode (`#259`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FocusMode {
    /// Deliver routine notices and decisions immediately without batching.
    Available,
    /// Timed deep-work session batching routine notices while preserving urgent bypass.
    Focus,
    /// Meeting mode silencing routine notices and minimizing distraction.
    Meeting,
    /// Rest window batching non-urgent work until explicit review.
    Rest,
    /// Overnight quiet window preserving urgent safety/accessibility bypass only.
    Overnight,
}

impl FocusMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Focus => "focus",
            Self::Meeting => "meeting",
            Self::Rest => "rest",
            Self::Overnight => "overnight",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "available" => Some(Self::Available),
            "focus" => Some(Self::Focus),
            "meeting" => Some(Self::Meeting),
            "rest" => Some(Self::Rest),
            "overnight" => Some(Self::Overnight),
            _ => None,
        }
    }

    /// Returns `true` when routine items should be queued/batched instead of interrupting now.
    pub const fn batches_routine(self) -> bool {
        !matches!(self, Self::Available)
    }
}

/// Non-suppressible or explicitly user-configured reason an item bypasses Focus batching.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BypassReason {
    /// Critical OS / hardware / security warning (NEVER suppressible).
    CriticalSystemWarning,
    /// `ADR-0007` compositor-owned Trusted System Prompt (NEVER suppressible).
    TrustedSystemPrompt,
    /// User-selected accessibility / assistive technology signal (NEVER suppressible).
    AccessibilitySignal,
    /// Sender explicitly listed in active urgent contacts.
    UrgentContact,
    /// User-defined alert class explicitly allowed through the active focus profile.
    UserAlertClass,
}

impl BypassReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CriticalSystemWarning => "critical_system_warning",
            Self::TrustedSystemPrompt => "trusted_system_prompt",
            Self::AccessibilitySignal => "accessibility_signal",
            Self::UrgentContact => "urgent_contact",
            Self::UserAlertClass => "user_alert_class",
        }
    }

    pub const fn is_non_suppressible(self) -> bool {
        matches!(
            self,
            Self::CriticalSystemWarning | Self::TrustedSystemPrompt | Self::AccessibilitySignal
        )
    }
}

/// Per-project focus configuration profile (`#259`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FocusProjectProfile {
    pub project_id: String,
    pub default_mode: FocusMode,
    pub urgent_contacts: Vec<String>,
    pub user_alert_classes: Vec<String>,
    /// Keyboard shortcuts & screen-reader announcements remain active during focus.
    pub keyboard_a11y_exceptions: bool,
    /// Structural guard: MUST remain `false`; critical warnings, `ADR-0007` prompts, and
    /// accessibility signals can never be suppressed.
    pub suppress_critical_or_trusted: bool,
}

impl FocusProjectProfile {
    pub fn new(project_id: &str, default_mode: FocusMode) -> Result<Self, AttentionError> {
        let clean = clean_attention_text(project_id);
        if clean.is_empty() {
            return Err(AttentionError::InvalidField {
                detail: String::from("project_id must not be empty"),
            });
        }
        Ok(Self {
            project_id: clean,
            default_mode,
            urgent_contacts: Vec::new(),
            user_alert_classes: Vec::new(),
            keyboard_a11y_exceptions: true,
            suppress_critical_or_trusted: false,
        })
    }

    pub fn validate(&self) -> Result<(), AttentionError> {
        if self.project_id.trim().is_empty() {
            return Err(AttentionError::InvalidField {
                detail: String::from("project_id must not be empty"),
            });
        }
        if self.suppress_critical_or_trusted {
            return Err(AttentionError::CriticalBypassCannotBeDisabled);
        }
        Ok(())
    }
}

/// Active timed Focus session configuration with manual finite duration (`#259`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FocusSession {
    pub schema_version: String,
    pub mode: FocusMode,
    pub started_tick: u64,
    pub duration_ticks: u64,
    pub ends_tick: u64,
    pub wall_clock_start_secs: u64,
    pub project_id: Option<String>,
    pub urgent_contacts: Vec<String>,
    pub user_alert_classes: Vec<String>,
    pub keyboard_a11y_exceptions: bool,
    /// Structural privacy default: notification text is NEVER exposed to a model (`false`).
    pub model_notification_exposure_allowed: bool,
    pub active: bool,
}

impl FocusSession {
    /// Creates a finite timed [`FocusSession`] starting at `started_tick`.
    pub fn new(
        mode: FocusMode,
        started_tick: u64,
        duration_ticks: u64,
        wall_clock_start_secs: u64,
        project_profile: Option<&FocusProjectProfile>,
    ) -> Result<Self, AttentionError> {
        if mode.batches_routine()
            && (duration_ticks == 0 || duration_ticks > MAX_FOCUS_DURATION_TICKS)
        {
            return Err(AttentionError::InvalidFocusDuration);
        }
        if let Some(prof) = project_profile {
            prof.validate()?;
        }
        let ends_tick = if mode.batches_routine() {
            started_tick.saturating_add(duration_ticks)
        } else {
            started_tick
        };
        Ok(Self {
            schema_version: String::from(ATTENTION_ROUTER_SCHEMA),
            mode,
            started_tick,
            duration_ticks,
            ends_tick,
            wall_clock_start_secs,
            project_id: project_profile.map(|p| p.project_id.clone()),
            urgent_contacts: project_profile
                .map(|p| clean_list(&p.urgent_contacts))
                .unwrap_or_default(),
            user_alert_classes: project_profile
                .map(|p| clean_list(&p.user_alert_classes))
                .unwrap_or_default(),
            keyboard_a11y_exceptions: project_profile.is_none_or(|p| p.keyboard_a11y_exceptions),
            model_notification_exposure_allowed: DEFAULT_MODEL_NOTIFICATION_EXPOSURE_ALLOWED,
            active: mode.batches_routine(),
        })
    }

    pub const fn remaining_ticks(&self, now_tick: u64) -> u64 {
        if !self.active || !self.mode.batches_routine() {
            0
        } else {
            self.ends_tick.saturating_sub(now_tick)
        }
    }

    pub const fn is_expired_at(&self, now_tick: u64) -> bool {
        self.active && self.mode.batches_routine() && now_tick >= self.ends_tick
    }
}

/// Fail-closed error variants for [`AttentionRouter`] and [`extract_upfront_questions`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AttentionError {
    InvalidField {
        detail: String,
    },
    InvalidFocusDuration,
    /// Critical warnings, `ADR-0007` Trusted System Prompts, and accessibility signals
    /// can NEVER be suppressed in any Focus mode or profile.
    CriticalBypassCannotBeDisabled,
    /// Notification text is never exposed to a model when `model_notification_exposure_allowed == false`.
    ModelNotificationExposureForbidden,
    /// Blanket future approval of `RequiresExactContentLater` actions is structurally forbidden.
    BlanketFutureApprovalForbidden {
        question_id: String,
    },
    /// Modifying a draft after planning invalidates prior upfront answers and consent.
    DraftChangedAfterPlanning {
        question_id: String,
        expected_digest_hex: String,
        actual_digest_hex: String,
    },
    QuestionNotFound {
        question_id: String,
    },
    BranchNotFound {
        branch_id: String,
    },
    InvalidQueueCapacity,
}

impl AttentionError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidField { .. } => "attention_invalid_field",
            Self::InvalidFocusDuration => "attention_invalid_focus_duration",
            Self::CriticalBypassCannotBeDisabled => "attention_critical_bypass_cannot_be_disabled",
            Self::ModelNotificationExposureForbidden => {
                "attention_model_notification_exposure_forbidden"
            }
            Self::BlanketFutureApprovalForbidden { .. } => {
                "attention_blanket_future_approval_forbidden"
            }
            Self::DraftChangedAfterPlanning { .. } => "attention_draft_changed_after_planning",
            Self::QuestionNotFound { .. } => "attention_question_not_found",
            Self::BranchNotFound { .. } => "attention_branch_not_found",
            Self::InvalidQueueCapacity => "attention_invalid_queue_capacity",
        }
    }

    pub const fn rbus_error(&self) -> RBusError {
        match self {
            Self::CriticalBypassCannotBeDisabled
            | Self::ModelNotificationExposureForbidden
            | Self::BlanketFutureApprovalForbidden { .. } => RBusError::Denied,
            Self::DraftChangedAfterPlanning { .. } => RBusError::Conflict,
            Self::QuestionNotFound { .. } | Self::BranchNotFound { .. } => RBusError::NotFound,
            _ => RBusError::Invalid,
        }
    }
}

pub(crate) fn clean_attention_text(raw: &str) -> String {
    sanitize_approval_text(raw, MAX_ATTENTION_TEXT_LEN)
}

pub(crate) fn clean_redacted_attention_text(raw: &str) -> String {
    redact_sensitive_text(&clean_attention_text(raw))
}

pub(crate) fn clean_list(items: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(items.len());
    for raw in items {
        let clean = clean_attention_text(raw);
        if !clean.is_empty() && !out.contains(&clean) {
            out.push(clean);
        }
    }
    out
}
