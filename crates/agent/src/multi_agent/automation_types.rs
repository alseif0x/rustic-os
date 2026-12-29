// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Declarative Rule, Schedule, Event, and Run-Record Types for
//! [`super::automation::AutomationEngine`] (`#249` WP5, `rustic-automation-v1`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_rbus::ActionMask;

use crate::mission::path_within_scope;

use super::{
    MultiAgentError, bounded_ma_text, decode_escaped, encode_escaped, validate_agent_ident,
    validate_workspace_scope,
};

/// Canonical versioned schema identifier for persisted automation rules.
pub const AUTOMATION_SCHEMA: &str = "rustic-automation-v1";

/// Source kind of an incoming automation event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AutomationEventSource {
    WorkspaceFileChange,
    DownloadCompleted,
    ScheduleTick,
    TestCompleted,
    SystemEvent,
}

impl AutomationEventSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WorkspaceFileChange => "workspace_file_change",
            Self::DownloadCompleted => "download_completed",
            Self::ScheduleTick => "schedule_tick",
            Self::TestCompleted => "test_completed",
            Self::SystemEvent => "system_event",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "workspace_file_change" => Some(Self::WorkspaceFileChange),
            "download_completed" => Some(Self::DownloadCompleted),
            "schedule_tick" => Some(Self::ScheduleTick),
            "test_completed" => Some(Self::TestCompleted),
            "system_event" => Some(Self::SystemEvent),
            _ => None,
        }
    }
}

/// Confirmation gate attached to an [`AutomationRule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConfirmationRequirement {
    PolicyAllowedIsolated,
    HumanConfirmationRequired,
    DryRunOnly,
}

impl ConfirmationRequirement {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PolicyAllowedIsolated => "policy_allowed_isolated",
            Self::HumanConfirmationRequired => "human_confirmation_required",
            Self::DryRunOnly => "dry_run_only",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "policy_allowed_isolated" => Some(Self::PolicyAllowedIsolated),
            "human_confirmation_required" => Some(Self::HumanConfirmationRequired),
            "dry_run_only" => Some(Self::DryRunOnly),
            _ => None,
        }
    }
}

/// Behavior when scheduled ticks were missed while powered off, asleep, or locked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MissedSchedulePolicy {
    SkipMissed,
    RunOnceOnWake,
    RequireHumanReview,
}

impl MissedSchedulePolicy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SkipMissed => "skip_missed",
            Self::RunOnceOnWake => "run_once_on_wake",
            Self::RequireHumanReview => "require_human_review",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "skip_missed" => Some(Self::SkipMissed),
            "run_once_on_wake" => Some(Self::RunOnceOnWake),
            "require_human_review" => Some(Self::RequireHumanReview),
            _ => None,
        }
    }
}

/// Optional recurring schedule attached to an [`AutomationRule`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutomationSchedule {
    pub interval_ticks: u64,
    pub next_run_tick: u64,
    pub timezone_offset_minutes: i16,
    pub missed_policy: MissedSchedulePolicy,
    pub run_while_locked: bool,
    pub allow_offline: bool,
}

/// Resource, debounce, and retry bounds enforced per [`AutomationRule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AutomationResourceLimits {
    pub max_queue_depth: usize,
    pub debounce_window_ticks: u64,
    pub max_retries: u32,
    pub max_runs_per_window: u32,
    pub window_ticks: u64,
}

impl Default for AutomationResourceLimits {
    fn default() -> Self {
        Self {
            max_queue_depth: 16,
            debounce_window_ticks: 50,
            max_retries: 2,
            max_runs_per_window: 10,
            window_ticks: 6_000,
        }
    }
}

/// Target workflow executed or proposed by an [`AutomationRule`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PilotWorkflowKind {
    /// Pilot 1: isolated test run after an authorized project change.
    IsolatedProjectTestRun {
        project_scope: String,
        test_command: String,
    },
    /// Pilot 2: filing proposal for a downloaded invoice (zero transmission, zero original mutation).
    DownloadedInvoiceFilingProposal {
        downloads_scope: String,
        filing_target_scope: String,
    },
    /// General mission template with explicit network/mutation declaration.
    CustomMissionTemplate {
        template_id: String,
        requires_network: bool,
        mutates_original: bool,
    },
}

impl PilotWorkflowKind {
    pub fn encode(&self) -> String {
        match self {
            Self::IsolatedProjectTestRun {
                project_scope,
                test_command,
            } => format!(
                "pilot_test;{};{}",
                encode_escaped(project_scope),
                encode_escaped(test_command)
            ),
            Self::DownloadedInvoiceFilingProposal {
                downloads_scope,
                filing_target_scope,
            } => format!(
                "pilot_invoice;{};{}",
                encode_escaped(downloads_scope),
                encode_escaped(filing_target_scope)
            ),
            Self::CustomMissionTemplate {
                template_id,
                requires_network,
                mutates_original,
            } => format!(
                "custom;{};{};{}",
                encode_escaped(template_id),
                requires_network,
                mutates_original
            ),
        }
    }

    pub fn parse(raw: &str) -> Result<Self, MultiAgentError> {
        let parts: Vec<&str> = raw.split(';').collect();
        match parts.first().copied() {
            Some("pilot_test") if parts.len() == 3 => Ok(Self::IsolatedProjectTestRun {
                project_scope: decode_escaped(parts[1])?,
                test_command: decode_escaped(parts[2])?,
            }),
            Some("pilot_invoice") if parts.len() == 3 => {
                Ok(Self::DownloadedInvoiceFilingProposal {
                    downloads_scope: decode_escaped(parts[1])?,
                    filing_target_scope: decode_escaped(parts[2])?,
                })
            }
            Some("custom") if parts.len() == 4 => Ok(Self::CustomMissionTemplate {
                template_id: decode_escaped(parts[1])?,
                requires_network: parts[2] == "true",
                mutates_original: parts[3] == "true",
            }),
            _ => Err(MultiAgentError::ParseError),
        }
    }

    pub const fn requires_network(&self) -> bool {
        match self {
            Self::IsolatedProjectTestRun { .. } | Self::DownloadedInvoiceFilingProposal { .. } => {
                false
            }
            Self::CustomMissionTemplate {
                requires_network, ..
            } => *requires_network,
        }
    }
}

/// Persisted declarative automation rule (`rustic-automation-v1`, strictly ZERO live grants).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutomationRule {
    pub schema_version: String,
    pub rule_id: u64,
    pub owner: String,
    pub name: String,
    pub event_source: AutomationEventSource,
    pub path_filter_prefix: String,
    pub filename_contains: Option<String>,
    pub workflow: PilotWorkflowKind,
    pub scope: String,
    pub confirmation_policy: ConfirmationRequirement,
    pub schedule: Option<AutomationSchedule>,
    pub expires_tick: u64,
    pub limits: AutomationResourceLimits,
    pub dry_run: bool,
    pub paused: bool,
    pub created_tick: u64,
}

impl AutomationRule {
    /// Pilot 1 constructor: isolated test run after an authorized project change.
    pub fn pilot_isolated_test_run(
        rule_id: u64,
        owner: &str,
        project_scope: &str,
        test_command: &str,
        created_tick: u64,
        expires_tick: u64,
    ) -> Result<Self, MultiAgentError> {
        let scope = validate_workspace_scope(project_scope)?;
        Ok(Self {
            schema_version: String::from(AUTOMATION_SCHEMA),
            rule_id,
            owner: validate_agent_ident(owner)?,
            name: String::from("pilot_isolated_project_tests"),
            event_source: AutomationEventSource::WorkspaceFileChange,
            path_filter_prefix: scope.clone(),
            filename_contains: None,
            workflow: PilotWorkflowKind::IsolatedProjectTestRun {
                project_scope: scope.clone(),
                test_command: bounded_ma_text(test_command),
            },
            scope,
            confirmation_policy: ConfirmationRequirement::PolicyAllowedIsolated,
            schedule: None,
            expires_tick,
            limits: AutomationResourceLimits::default(),
            dry_run: false,
            paused: false,
            created_tick,
        })
    }

    /// Pilot 2 constructor: filing proposal for a downloaded invoice without transmitting or
    /// modifying the original file.
    pub fn pilot_invoice_filing_proposal(
        rule_id: u64,
        owner: &str,
        downloads_scope: &str,
        filing_target_scope: &str,
        created_tick: u64,
        expires_tick: u64,
    ) -> Result<Self, MultiAgentError> {
        let dl_scope = validate_workspace_scope(downloads_scope)?;
        let target_scope = validate_workspace_scope(filing_target_scope)?;
        Ok(Self {
            schema_version: String::from(AUTOMATION_SCHEMA),
            rule_id,
            owner: validate_agent_ident(owner)?,
            name: String::from("pilot_downloaded_invoice_filing_proposal"),
            event_source: AutomationEventSource::DownloadCompleted,
            path_filter_prefix: dl_scope.clone(),
            filename_contains: Some(String::from("invoice")),
            workflow: PilotWorkflowKind::DownloadedInvoiceFilingProposal {
                downloads_scope: dl_scope.clone(),
                filing_target_scope: target_scope,
            },
            scope: dl_scope,
            confirmation_policy: ConfirmationRequirement::HumanConfirmationRequired,
            schedule: None,
            expires_tick,
            limits: AutomationResourceLimits::default(),
            dry_run: false,
            paused: false,
            created_tick,
        })
    }

    pub(crate) fn matches_event(&self, event: &AutomationEvent) -> bool {
        if self.event_source != event.source
            || !path_within_scope(&event.path, &self.path_filter_prefix)
        {
            return false;
        }
        if let Some(ref needle) = self.filename_contains {
            return event
                .path
                .to_ascii_lowercase()
                .contains(&needle.to_ascii_lowercase());
        }
        true
    }
}

/// Separate runtime-only live authority grant (NEVER serialized into rule definitions).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutomationGrant {
    pub rule_id: u64,
    pub grant_id: u64,
    pub allowed_actions: ActionMask,
    pub expires_tick: u64,
    pub hardware_confirmed: bool,
}

/// Event submitted to [`super::automation::AutomationEngine`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutomationEvent {
    pub event_id: String,
    pub source: AutomationEventSource,
    pub path: String,
    pub content_digest_hex: String,
    pub occurred_tick: u64,
    /// When set to `Some(rule_id)`, triggers the anti-self-trigger loop guard for that rule.
    pub origin_rule_id: Option<u64>,
    pub idempotency_key: Option<String>,
}

/// External side-effect state supporting uncertain-effect reconciliation before retry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ExternalEffectStatus {
    NoneLocalOnly,
    Confirmed,
    UncertainPendingReconciliation,
    ReconciledAlreadyApplied,
    ReconciledNotApplied,
}

/// Deterministic outcome recorded in automation execution history.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AutomationRunOutcome {
    ExecutedIsolated,
    ProposalCreated,
    DryRunPreview,
    SkippedDuplicate,
    SkippedDebounced,
    BlockedSelfTriggerLoop,
    BlockedNoLiveGrant,
    BlockedPausedOrExpired,
    BlockedLockedSession,
    BlockedOffline,
    BlockedNeedsConfirmation,
    BlockedUncertainEffect,
    BlockedResourceLimit,
    MissedScheduleSkipped,
    MissedScheduleReviewRequired,
}

/// One execution history record inside [`super::automation::AutomationEngine`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutomationRunRecord {
    pub run_id: u64,
    pub rule_id: u64,
    pub event_id: String,
    pub idempotency_key: String,
    pub tick: u64,
    pub dry_run: bool,
    pub outcome: AutomationRunOutcome,
    pub transmitted_externally: bool,
    pub original_file_modified: bool,
    pub isolated_branch_only: bool,
    pub external_effect_status: ExternalEffectStatus,
    pub retry_count: u32,
    pub detail: String,
}

/// Runtime OS environment evaluated during event & schedule dispatch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AutomationEnvironment {
    pub session_locked: bool,
    pub offline: bool,
    pub timezone_offset_minutes: i16,
}

/// Report returned after reboot restoration (`revived_grants == 0`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutomationRebootReport {
    pub restored_rules: usize,
    /// Structural invariant (`ADR-0002`): ALWAYS `0` across reboot.
    pub revived_grants: usize,
    pub unauthorized_rule_ids: Vec<u64>,
}
