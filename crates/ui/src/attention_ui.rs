// SPDX-License-Identifier: Apache-2.0
//! Pure-Rust `#![no_std]` keyboard-first and screen-reader-accessible Decision Inbox UI,
//! Focus Mode interruption panel, and lock-screen privacy redactor (`M127`: `#295`, `#259`, `#318`).
//!
//! Architectural invariants (`ADR-0002`, `ADR-0006`, `ADR-0007`):
//! - **Recommendation != Approval:** Advisory recommendation badges are strictly separated from
//!   approval controls (`recommendation_grants_authority() == false`).
//! - **No Bulk-Grant Merging:** Grouped decisions (`UiDecisionGroup`) structurally forbid any
//!   `"Approve All"` action (`bulk_grant_merge_forbidden == true`); every request requires
//!   individual review.
//! - **Hardware-Only Protected Confirmation:** Human-only options require `InputOrigin::Hardware`;
//!   synthetic input fails closed (`AttentionUiError::HardwareOriginRequired`).
//! - **Zero Suppression of `ADR-0007` Trusted System Prompts:** `suppresses_trusted_prompt()` is
//!   unconditionally `false` across every [`FocusProfileMode`] and Do Not Disturb setting.
//! - **Lock-Screen Privacy Redaction:** While locked, private notification previews, draft
//!   snippets, requester identities, and message bodies are completely hidden behind generic
//!   counts while critical system warnings and `ADR-0007` safety notices remain visible.
//! - **Clean Edition Compatibility:** Compiles and executes identically with `--no-default-features`
//!   (0% AI, 100% offline manual workflow).

mod focus;
mod inbox;
mod privacy;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

pub use crate::compositor::quick_drawer::FocusProfileMode;
pub use focus::{
    FocusPanelUi, UiBypassReason, UiDeliveryDisposition, UiHandoffSummary, UiNotice, UiNoticeKind,
};
pub use inbox::DecisionInboxUi;
pub use privacy::{
    LockScreenRedactedView, LockScreenSafetyNotice, LockScreenSafetyNoticeKind,
    redact_for_lock_screen,
};

use crate::sdk_parity::ActionClass;

/// Stable schema identifier for RusticOS Decision Inbox & Focus UI state (`M127`).
pub const ATTENTION_UI_SCHEMA: &str = "rustic-attention-ui-v1";
/// Maximum decision cards held concurrently in [`DecisionInboxUi`].
pub const MAX_INBOX_CARDS: usize = 64;
/// Maximum typed options per decision card (mapped directly to keyboard keys `1..=9`).
pub const MAX_OPTIONS_PER_CARD: usize = 9;
/// Maximum decision groups held concurrently in [`DecisionInboxUi`].
pub const MAX_DECISION_GROUPS: usize = 16;
/// Maximum routine notices buffered in [`FocusPanelUi`] before overflow summarization.
pub const MAX_FOCUS_QUEUE: usize = 64;
/// Maximum urgent / immediate notices retained in [`FocusPanelUi`].
pub const MAX_URGENT_ALERTS: usize = 16;
/// Maximum screen-reader announcements retained in the bounded announcement log.
pub const MAX_ANNOUNCEMENT_LOG: usize = 64;

impl FocusProfileMode {
    /// Canonical lowercase identifier for wire protocols, docs, and diagnostics.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Focus => "focus",
            Self::Meeting => "meeting",
            Self::Rest => "rest",
            Self::Overnight => "overnight",
        }
    }

    /// Human-readable title for UI chrome and screen-reader announcements.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Available => "Available",
            Self::Focus => "Focus",
            Self::Meeting => "Meeting",
            Self::Rest => "Rest",
            Self::Overnight => "Overnight",
        }
    }

    /// Returns `true` when routine floating toasts and routine notices are held for handoff.
    pub const fn suppresses_routine_toasts(self) -> bool {
        !matches!(self, Self::Available)
    }

    /// Parses a focus profile name (ASCII case-insensitive).
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.eq_ignore_ascii_case("available") {
            Some(Self::Available)
        } else if s.eq_ignore_ascii_case("focus") {
            Some(Self::Focus)
        } else if s.eq_ignore_ascii_case("meeting") {
            Some(Self::Meeting)
        } else if s.eq_ignore_ascii_case("rest") {
            Some(Self::Rest)
        } else if s.eq_ignore_ascii_case("overnight") {
            Some(Self::Overnight)
        } else {
            None
        }
    }

    /// Cycles deterministically through `Available -> Focus -> Meeting -> Rest -> Overnight`.
    pub const fn next(self) -> Self {
        match self {
            Self::Available => Self::Focus,
            Self::Focus => Self::Meeting,
            Self::Meeting => Self::Rest,
            Self::Rest => Self::Overnight,
            Self::Overnight => Self::Available,
        }
    }

    /// Reverse focus cycle (`Available <- Focus <- Meeting <- Rest <- Overnight`).
    pub const fn prev(self) -> Self {
        match self {
            Self::Available => Self::Overnight,
            Self::Focus => Self::Available,
            Self::Meeting => Self::Focus,
            Self::Rest => Self::Meeting,
            Self::Overnight => Self::Rest,
        }
    }

    /// Concise screen-reader summary of how this focus profile treats routine vs urgent items.
    pub const fn a11y_policy_note(self) -> &'static str {
        match self {
            Self::Available => "All routine notices and decisions deliver immediately.",
            Self::Focus => "Routine notices batched for handoff; urgent alerts stay active.",
            Self::Meeting => "Routine notices muted for meeting; urgent alerts stay active.",
            Self::Rest => "Routine notices held during rest; urgent alerts stay active.",
            Self::Overnight => "Routine notices held overnight; urgent alerts stay active.",
        }
    }
}

/// Risk level tag displayed on a [`UiDecisionCard`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UiRiskLevel {
    #[default]
    Low,
    Moderate,
    Elevated,
    Critical,
}

impl UiRiskLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Moderate => "moderate",
            Self::Elevated => "elevated",
            Self::Critical => "critical",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Low => "Low risk",
            Self::Moderate => "Moderate risk",
            Self::Elevated => "Elevated risk",
            Self::Critical => "Critical risk",
        }
    }
}

/// Authority routing class for a [`UiDecisionCard`], mirroring `ADR-0002` / `ADR-0007`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum UiDecisionRoute {
    /// Non-privileged advice or preference choice.
    #[default]
    AgentAdvice,
    /// Routine decision scoped under explicit `ADR-0002` policy.
    PolicyRoutine,
    /// Protected human-only decision requiring `InputOrigin::Hardware` confirmation (`ADR-0007`).
    HumanProtected,
}

impl UiDecisionRoute {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AgentAdvice => "agent_advice",
            Self::PolicyRoutine => "policy_routine",
            Self::HumanProtected => "human_protected",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::AgentAdvice => "Advice",
            Self::PolicyRoutine => "Policy routine",
            Self::HumanProtected => "Human-only protected",
        }
    }

    pub const fn requires_hardware_origin(self) -> bool {
        matches!(self, Self::HumanProtected)
    }
}

/// One typed selectable option inside an N-way [`UiDecisionCard`].
///
/// The `is_recommended` field renders a strictly advisory badge and NEVER grants authority
/// or triggers automatic approval (`recommendation_grants_authority() == false`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiDecisionOption {
    pub choice_id: String,
    pub label: String,
    pub consequences: String,
    pub is_recommended: bool,
    pub requires_human_only: bool,
    pub action_class: ActionClass,
}

impl UiDecisionOption {
    /// Constructs a typed decision option, enforcing `ActionClass::HumanOnly` whenever
    /// `requires_human_only` is set.
    pub fn new(
        choice_id: impl Into<String>,
        label: impl Into<String>,
        consequences: impl Into<String>,
        is_recommended: bool,
        requires_human_only: bool,
    ) -> Self {
        Self {
            choice_id: choice_id.into(),
            label: label.into(),
            consequences: consequences.into(),
            is_recommended,
            requires_human_only,
            action_class: if requires_human_only {
                ActionClass::HumanOnly
            } else {
                ActionClass::SemanticallyInvocable
            },
        }
    }

    /// Structural invariant: recommendation badges NEVER grant authority.
    pub const fn recommendation_grants_authority(&self) -> bool {
        false
    }
}

/// Lifecycle state of a [`UiDecisionCard`] inside [`DecisionInboxUi`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum UiCardState {
    #[default]
    Pending,
    Deferred {
        deferred_at_tick: u64,
    },
    Resolved {
        choice_id: String,
        option_index: usize,
        resolved_at_tick: u64,
    },
    Cancelled,
    Expired,
}

impl UiCardState {
    pub const fn is_open(&self) -> bool {
        matches!(self, Self::Pending | Self::Deferred { .. })
    }
}

/// Typed N-way decision card rendered in [`DecisionInboxUi`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiDecisionCard {
    pub request_id: String,
    pub group_id: Option<String>,
    pub title: String,
    pub summary: String,
    pub draft_snippet: Option<String>,
    pub requester: String,
    pub route: UiDecisionRoute,
    pub risk_level: UiRiskLevel,
    pub options: Vec<UiDecisionOption>,
    pub expected_content_digest: String,
    pub live_content_digest: String,
    pub stale_reason: Option<String>,
    pub deadline_tick: u64,
    pub blocked_work_count: u32,
    pub evidence_refs: Vec<String>,
    pub affected_resources: Vec<String>,
    pub state: UiCardState,
}

impl UiDecisionCard {
    /// Returns `true` when the live content digest has drifted from `expected_content_digest`
    /// or an explicit stale reason was recorded.
    pub fn is_stale(&self) -> bool {
        self.live_content_digest != self.expected_content_digest || self.stale_reason.is_some()
    }

    /// Returns `true` when the card has expired at `now_tick` or is in [`UiCardState::Expired`].
    pub const fn is_expired(&self, now_tick: u64) -> bool {
        matches!(self.state, UiCardState::Expired) || now_tick >= self.deadline_tick
    }

    /// Remaining ticks until expiry (`0` when expired).
    pub const fn remaining_ticks(&self, now_tick: u64) -> u64 {
        self.deadline_tick.saturating_sub(now_tick)
    }

    /// Returns `true` only when `option_idx` can currently be applied (open, fresh, unexpired).
    pub fn can_apply_option(&self, option_idx: usize, now_tick: u64) -> bool {
        self.state.is_open()
            && !self.is_stale()
            && !self.is_expired(now_tick)
            && option_idx < self.options.len()
    }

    /// Returns `true` when applying `option_idx` requires `InputOrigin::Hardware`.
    pub fn option_requires_hardware_origin(&self, option_idx: usize) -> bool {
        self.route.requires_hardware_origin()
            || self
                .options
                .get(option_idx)
                .is_some_and(|o| o.requires_human_only || o.action_class == ActionClass::HumanOnly)
    }

    /// Returns the index of the first advisory recommended option, if any.
    pub fn recommended_option_index(&self) -> Option<usize> {
        self.options.iter().position(|o| o.is_recommended)
    }

    /// Advisory recommendation badge strictly separated from approval actions.
    pub fn recommendation_badge(&self) -> Option<String> {
        let idx = self.recommended_option_index()?;
        let opt = &self.options[idx];
        Some(format!(
            "Advisory recommendation (does not approve): Option {} - {}",
            idx + 1,
            opt.label
        ))
    }

    /// Stale-evidence warning banner when draft/content digest has drifted.
    pub fn stale_evidence_banner(&self) -> Option<String> {
        if !self.is_stale() {
            return None;
        }
        let reason = self
            .stale_reason
            .as_deref()
            .unwrap_or("underlying content digest changed after proposal");
        Some(format!(
            "STALE EVIDENCE WARNING: {reason}. Apply is disabled until re-reviewed."
        ))
    }

    /// Explicit approval button label, separated from recommendation badges and disabled on stale/expired.
    pub fn approval_button_label(&self, option_idx: usize, now_tick: u64) -> String {
        if self.is_expired(now_tick) {
            return String::from("Apply disabled (Expired - timeout grants no access)");
        }
        if self.is_stale() {
            return String::from("Apply disabled (Stale draft - refresh & re-review)");
        }
        let Some(opt) = self.options.get(option_idx) else {
            return String::from("Select an option (keys 1-9)");
        };
        if self.option_requires_hardware_origin(option_idx) {
            format!(
                "Approve Option {}: {} [Hardware Confirm]",
                option_idx + 1,
                opt.label
            )
        } else {
            format!("Apply Option {}: {}", option_idx + 1, opt.label)
        }
    }
}

/// Visual grouping of related decisions for inbox clarity (`#295`).
///
/// Structural `ADR-0002` invariant: `bulk_grant_merge_forbidden` is ALWAYS `true`;
/// grouping NEVER merges grants or exposes an `"Approve All"` control.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiDecisionGroup {
    pub group_id: String,
    pub title: String,
    pub description: String,
    pub request_ids: Vec<String>,
    pub bulk_grant_merge_forbidden: bool,
}

impl UiDecisionGroup {
    /// Creates a decision group with `bulk_grant_merge_forbidden = true` enforced unconditionally.
    pub fn new(
        group_id: impl Into<String>,
        title: impl Into<String>,
        description: impl Into<String>,
        request_ids: Vec<String>,
    ) -> Self {
        Self {
            group_id: group_id.into(),
            title: title.into(),
            description: description.into(),
            request_ids,
            bulk_grant_merge_forbidden: true,
        }
    }

    /// Structural invariant: bulk-approve is permanently forbidden.
    pub const fn bulk_approve_allowed(&self) -> bool {
        let _ = self.bulk_grant_merge_forbidden;
        false
    }
}

/// Per-group individual review progress report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiGroupReviewStatus {
    pub group_id: String,
    pub title: String,
    pub total_items: usize,
    pub resolved_items: usize,
    pub pending_items: usize,
    pub stale_items: usize,
    pub individual_review_required: bool,
    pub bulk_grant_merge_forbidden: bool,
}

/// Category of screen-reader announcement recorded by [`DecisionInboxUi`] or [`FocusPanelUi`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UiAnnouncementKind {
    SelectionChanged,
    OptionFocused,
    DecisionResolved,
    DecisionDeferred,
    DecisionDismissed,
    FocusModeChanged,
    UrgentBypass,
    StaleDraftInvalidated,
    ExpiryHandoff,
    PolicyRefusal,
    LockPrivacy,
}

/// One recorded screen-reader announcement entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UiAnnouncement {
    pub seq: u64,
    pub kind: UiAnnouncementKind,
    pub urgent: bool,
    pub text: String,
}

/// Outcome returned when handling a keyboard command in [`DecisionInboxUi`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UiInboxAction {
    SelectedRequest {
        request_id: String,
        index: usize,
    },
    FocusedOption {
        request_id: String,
        option_index: usize,
        choice_id: String,
    },
    OptionCommitted {
        request_id: String,
        choice_id: String,
        option_index: usize,
        required_hardware_origin: bool,
        individual_review: bool,
    },
    Deferred {
        request_id: String,
    },
    Dismissed {
        request_id: Option<String>,
    },
    FocusModeChanged {
        previous: FocusProfileMode,
        current: FocusProfileMode,
    },
    NoOp,
}

/// Fail-closed errors returned by [`DecisionInboxUi`] and [`FocusPanelUi`].
///
/// Error messages intentionally omit private draft text, notification bodies, and secrets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AttentionUiError {
    EmptyInbox,
    CardNotFound,
    GroupNotFound,
    DuplicateCardId,
    DuplicateGroupId,
    InvalidOptionCount,
    OptionOutOfRange,
    NoOptionFocused,
    HardwareOriginRequired,
    BulkGrantMergeForbidden,
    StaleEvidenceDraftChanged,
    CardExpired,
    AlreadyResolved,
    LockedScreenInteractionDenied,
    CapacityExceeded,
}

impl AttentionUiError {
    /// Stable machine-readable error code with zero private payload leakage.
    pub const fn code(self) -> &'static str {
        match self {
            Self::EmptyInbox => "attention_ui_empty_inbox",
            Self::CardNotFound => "attention_ui_card_not_found",
            Self::GroupNotFound => "attention_ui_group_not_found",
            Self::DuplicateCardId => "attention_ui_duplicate_card_id",
            Self::DuplicateGroupId => "attention_ui_duplicate_group_id",
            Self::InvalidOptionCount => "attention_ui_invalid_option_count",
            Self::OptionOutOfRange => "attention_ui_option_out_of_range",
            Self::NoOptionFocused => "attention_ui_no_option_focused",
            Self::HardwareOriginRequired => "attention_ui_hardware_origin_required",
            Self::BulkGrantMergeForbidden => "attention_ui_bulk_grant_merge_forbidden",
            Self::StaleEvidenceDraftChanged => "attention_ui_stale_evidence_draft_changed",
            Self::CardExpired => "attention_ui_card_expired",
            Self::AlreadyResolved => "attention_ui_already_resolved",
            Self::LockedScreenInteractionDenied => "attention_ui_locked_screen_denied",
            Self::CapacityExceeded => "attention_ui_capacity_exceeded",
        }
    }
}

impl fmt::Display for AttentionUiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl core::error::Error for AttentionUiError {}
