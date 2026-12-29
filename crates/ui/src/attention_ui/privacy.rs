// SPDX-License-Identifier: Apache-2.0
//! Lock-screen privacy redaction for [`DecisionInboxUi`] and [`FocusPanelUi`] (`M127`: `#259`).
//!
//! While locked, all private notification previews, draft snippets, requester identities,
//! and message bodies are hidden behind generic non-sensitive counts, while critical system
//! warnings and `ADR-0007` safety notices continue to surface safely.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::universal_clipboard::is_excluded_secret_text;

use super::{ATTENTION_UI_SCHEMA, DecisionInboxUi, FocusPanelUi, FocusProfileMode, UiNoticeKind};

/// Non-sensitive safety notice class permitted to appear on a locked screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LockScreenSafetyNoticeKind {
    CriticalSystemWarning,
    TrustedSystemPromptNotice,
    AccessibilityAlert,
}

impl LockScreenSafetyNoticeKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CriticalSystemWarning => "critical_system_warning",
            Self::TrustedSystemPromptNotice => "trusted_system_prompt_notice",
            Self::AccessibilityAlert => "accessibility_alert",
        }
    }
}

/// Sanitized non-sensitive safety notice safe to render on the lock screen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockScreenSafetyNotice {
    pub kind: LockScreenSafetyNoticeKind,
    pub text: String,
}

/// Privacy-redacted lock-screen projection of the Decision Inbox and Focus state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockScreenRedactedView {
    pub schema_version: &'static str,
    pub focus_mode: FocusProfileMode,
    pub pending_decision_count: usize,
    pub batched_notice_count: usize,
    pub summary_line: String,
    pub a11y_announcement: String,
    pub safety_notices: Vec<LockScreenSafetyNotice>,
    pub private_previews_hidden: bool,
    pub suppresses_trusted_prompt: bool,
}

/// Produces a lock-screen privacy-redacted view from [`DecisionInboxUi`] and [`FocusPanelUi`].
///
/// Guarantees:
/// - Never includes any card title, summary, `draft_snippet`, `requester`, `evidence_refs`,
///   `affected_resources`, routine notification title, `private_body`, or `sender`.
/// - Emits only generic non-sensitive counts (e.g.
///   `"Focus: Meeting | 3 pending decisions (unlock to review)"`).
/// - Preserves non-sensitive critical system warnings, `ADR-0007` Trusted System Prompt notices,
///   and accessibility signals while defense-in-depth scrubbing any accidental secret marker.
pub fn redact_for_lock_screen(
    inbox: &DecisionInboxUi,
    focus: &FocusPanelUi,
) -> LockScreenRedactedView {
    let focus_mode = focus.mode();
    let pending_decision_count = inbox.open_count();
    let batched_notice_count = focus.batched_routine().len();

    let decision_noun = if pending_decision_count == 1 {
        "pending decision"
    } else {
        "pending decisions"
    };
    let summary_line = if batched_notice_count > 0 {
        let notice_noun = if batched_notice_count == 1 {
            "batched notice"
        } else {
            "batched notices"
        };
        format!(
            "Focus: {} | {} {} | {} {} (unlock to review)",
            focus_mode.label(),
            pending_decision_count,
            decision_noun,
            batched_notice_count,
            notice_noun,
        )
    } else {
        format!(
            "Focus: {} | {} {} (unlock to review)",
            focus_mode.label(),
            pending_decision_count,
            decision_noun,
        )
    };

    let mut safety_notices = Vec::new();
    for notice in focus.immediate_deliveries() {
        let (kind, fallback) = match notice.kind {
            UiNoticeKind::CriticalSystemWarning => (
                LockScreenSafetyNoticeKind::CriticalSystemWarning,
                "Critical system warning active (unlock for details)",
            ),
            UiNoticeKind::TrustedSystemPrompt => (
                LockScreenSafetyNoticeKind::TrustedSystemPromptNotice,
                "ADR-0007 Trusted System Prompt awaiting hardware confirmation",
            ),
            UiNoticeKind::AccessibilitySignal => (
                LockScreenSafetyNoticeKind::AccessibilityAlert,
                "Accessibility alert active",
            ),
            UiNoticeKind::RoutineDecision
            | UiNoticeKind::RoutineNotification
            | UiNoticeKind::UrgentContact => continue,
        };
        let safe_text = sanitize_lock_safety_text(&notice.title, fallback);
        safety_notices.push(LockScreenSafetyNotice {
            kind,
            text: safe_text,
        });
    }

    let a11y_announcement = if safety_notices.is_empty() {
        format!("Locked. {summary_line}. Private previews hidden.")
    } else {
        let joined: Vec<&str> = safety_notices.iter().map(|n| n.text.as_str()).collect();
        format!(
            "Locked. {summary_line}. {} safety notices: {}. Private previews hidden.",
            safety_notices.len(),
            joined.join("; "),
        )
    };

    LockScreenRedactedView {
        schema_version: ATTENTION_UI_SCHEMA,
        focus_mode,
        pending_decision_count,
        batched_notice_count,
        summary_line,
        a11y_announcement,
        safety_notices,
        private_previews_hidden: true,
        suppresses_trusted_prompt: false,
    }
}

fn sanitize_lock_safety_text(candidate: &str, fallback: &'static str) -> String {
    let trimmed = candidate.trim();
    if trimmed.is_empty() || is_excluded_secret_text(trimmed) || contains_private_token(trimmed) {
        return String::from(fallback);
    }
    String::from(trimmed)
}

fn contains_private_token(text: &str) -> bool {
    let upper = text.to_ascii_uppercase();
    upper.contains("SECRET")
        || upper.contains("TOKEN=")
        || upper.contains("API_KEY")
        || upper.contains("DRAFT:")
        || text.contains('@')
}
