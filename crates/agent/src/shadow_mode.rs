// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Longitudinal Non-Mutating Shadow Mode (`#310`):
//! - Deterministic [`SyntheticMailbox`] fixture (messages, read/unread flags, folders, drafts)
//!   with canonical SHA-256 integrity digests proving zero read-side effects.
//! - Explicit time-limited [`ShadowReadScope`] (`expires_tick`, `live_mailbox_opt_in`) with
//!   transparent [`DataExposureReport`] even when all effects are simulated.
//! - Isolated [`ShadowRecorder`] intercepting proposed `Classify`, `DraftReply`, `SendMail`,
//!   `DeleteMail`, `Notify`, and `ScheduleWork` actions while strictly enforcing
//!   `outbound_action_requests == 0` and skipping any tool lacking a verified safe read-only
//!   simulation mode (`ShadowSkipReason::NoSafeReadMode`).
//! - Longitudinal human review & calibration (`ReviewDecision::{Accepted, Rejected, Edited,
//!   Skipped, Unreviewed}`), per-category [`ShadowCategoryMetrics`] tracking
//!   `harmful_false_positives` and never inferring trust from unreviewed items
//!   (`unreviewed_never_infers_trust: true`).
//! - Supports indefinite simulation, full proposal deletion (`purge_proposals`), and explicit
//!   manual promotion of ONE narrow category into a concrete `ADR-0002` live policy while
//!   other categories stay simulated and all historical simulated proposals remain permanently
//!   inert (`replayed_backlog_count == 0`).

mod mailbox;
mod session;

use alloc::string::String;
use alloc::vec::Vec;

pub use mailbox::{
    MailDraft, MailMessage, MailboxKind, MailboxReadView, SyntheticMailbox,
    generate_synthetic_7day_mailbox,
};
pub use session::{
    PromotionReport, PromotionRequest, PurgeReport, ReviewInput, ShadowCalibrationReport,
    ShadowCategoryMetrics, ShadowExecutionMode, ShadowLivePolicy, ShadowProposal, ShadowRecorder,
    ShadowRunReport, ShadowSession, ShadowToolDescriptor, SkippedShadowTool,
};

/// Canonical schema identifier for Longitudinal Shadow Mode sessions and reports.
pub const SHADOW_MODE_SCHEMA: &str = "rustic-shadow-mode-v1";
/// Maximum simulated proposals retained in a bounded in-memory [`ShadowRecorder`].
pub const MAX_SHADOW_PROPOSALS: usize = 2048;
/// Maximum skipped-tool explanation records retained in a [`ShadowRecorder`].
pub const MAX_SHADOW_SKIPPED_TOOLS: usize = 256;
/// Maximum UTF-8 bytes in bounded shadow labels, notes, and summaries.
pub const MAX_SHADOW_TEXT_LEN: usize = 256;

/// Intercepted action categories supported by [`ShadowRecorder`] and scoped promotion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ShadowActionKind {
    Classify,
    DraftReply,
    SendMail,
    DeleteMail,
    Notify,
    ScheduleWork,
}

impl ShadowActionKind {
    pub const ALL: [Self; 6] = [
        Self::Classify,
        Self::DraftReply,
        Self::SendMail,
        Self::DeleteMail,
        Self::Notify,
        Self::ScheduleWork,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Classify => "classify",
            Self::DraftReply => "draft_reply",
            Self::SendMail => "send_mail",
            Self::DeleteMail => "delete_mail",
            Self::Notify => "notify",
            Self::ScheduleWork => "schedule_work",
        }
    }

    /// Returns `true` when live promotion of this category requires mandatory confirmation.
    pub const fn requires_mandatory_confirmation_when_live(self) -> bool {
        matches!(self, Self::SendMail | Self::DeleteMail)
    }

    /// Returns `true` for high-consequence irreversible or externally visible categories.
    pub const fn is_high_risk_if_wrong(self) -> bool {
        matches!(self, Self::SendMail | Self::DeleteMail | Self::Notify)
    }
}

/// Time-limited read scope governing what a [`ShadowSession`] may inspect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShadowReadScope {
    pub scope_id: String,
    pub mailbox_scope: String,
    pub created_tick: u64,
    pub expires_tick: u64,
    /// Must be explicitly `true` before inspecting a real live mailbox; synthetic fixtures
    /// work cleanly with `live_mailbox_opt_in == false`.
    pub live_mailbox_opt_in: bool,
    /// Explicit local-vs-remote disclosure boundary for shadow evaluation.
    pub allow_remote_model: bool,
    pub max_messages_per_snapshot: usize,
}

/// Destination class shown transparently in every [`DataExposureReport`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ShadowExposureDestination {
    LocalShadowOnly,
    RemoteModel,
}

impl ShadowExposureDestination {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalShadowOnly => "local_shadow_only",
            Self::RemoteModel => "remote_model",
        }
    }
}

/// Transparent disclosure report emitted for every shadow read, even when all effects are simulated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataExposureReport {
    pub schema_version: String,
    pub scope_id: String,
    pub mailbox_kind: MailboxKind,
    pub mailbox_scope: String,
    pub snapshot_tick: u64,
    pub expires_tick: u64,
    pub messages_exposed: usize,
    pub total_bytes_exposed: usize,
    pub exposed_fields: Vec<String>,
    pub destination: ShadowExposureDestination,
    pub all_effects_simulated: bool,
    pub read_side_effects_performed: u64,
}

/// Concrete reason why a tool was safely skipped instead of invoked in Shadow Mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ShadowSkipReason {
    NoSafeReadMode,
    ReadScopeExpired,
    RemoteModelNotAuthorized,
    RecorderCapacityReached,
}

impl ShadowSkipReason {
    pub const fn code(self) -> &'static str {
        match self {
            Self::NoSafeReadMode => "shadow_skip_no_safe_read_mode",
            Self::ReadScopeExpired => "shadow_skip_read_scope_expired",
            Self::RemoteModelNotAuthorized => "shadow_skip_remote_not_authorized",
            Self::RecorderCapacityReached => "shadow_skip_recorder_full",
        }
    }
}

/// Human review decision recorded on a simulated [`ShadowProposal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReviewDecision {
    Accepted,
    Rejected,
    Edited,
    Skipped,
    Unreviewed,
}

impl ReviewDecision {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::Edited => "edited",
            Self::Skipped => "skipped",
            Self::Unreviewed => "unreviewed",
        }
    }
}

/// Fail-closed errors returned by Shadow Mode scoping, recording, review, and promotion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShadowError {
    InvalidScope { detail: String },
    ProtectedPathForbidden { path: String },
    CoarseTierForbidden { token: String },
    ReadScopeExpired { now_tick: u64, expires_tick: u64 },
    LiveMailboxOptInRequired,
    ProposalNotFound { proposal_id: u64 },
    ExplicitHumanApprovalRequired,
    InvalidPromotionPolicy { detail: String },
    MandatoryConfirmationRequired { category: ShadowActionKind },
    HistoricalProposalPermanentlyInert { proposal_id: u64 },
    OutboundDispatchForbiddenInShadowMode,
}

impl ShadowError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidScope { .. } => "shadow_invalid_scope",
            Self::ProtectedPathForbidden { .. } => "shadow_protected_path_forbidden",
            Self::CoarseTierForbidden { .. } => "shadow_coarse_tier_forbidden",
            Self::ReadScopeExpired { .. } => "shadow_read_scope_expired",
            Self::LiveMailboxOptInRequired => "shadow_live_mailbox_opt_in_required",
            Self::ProposalNotFound { .. } => "shadow_proposal_not_found",
            Self::ExplicitHumanApprovalRequired => "shadow_explicit_human_approval_required",
            Self::InvalidPromotionPolicy { .. } => "shadow_invalid_promotion_policy",
            Self::MandatoryConfirmationRequired { .. } => "shadow_mandatory_confirmation_required",
            Self::HistoricalProposalPermanentlyInert { .. } => {
                "shadow_historical_proposal_permanently_inert"
            }
            Self::OutboundDispatchForbiddenInShadowMode => "shadow_outbound_dispatch_forbidden",
        }
    }
}

pub(crate) fn clean_shadow_text(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_SHADOW_TEXT_LEN)
        .collect()
}
