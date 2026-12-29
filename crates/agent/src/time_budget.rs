// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` Opt-In Time Budget & Repetitive-Work Automation Advisor
//! (`rustic-time-budget-v1`, `#300`):
//! - Strict opt-in semantic event observation ([`TimeBudgetObserver`]) with default-off
//!   collection (`collection_enabled == false`), zero productivity scoring
//!   (`PRODUCTIVITY_SCORING_ENABLED == false`), zero employer monitoring
//!   (`EMPLOYER_MONITORING_SUPPORTED == false`), visible status indicator, pause/resume,
//!   bounded retention, project exclusion, immediate stop on disable, hard exclusion of
//!   protected/raw content, and full deletion of both events and derived suggestions.
//! - Bounded local pattern detector ([`PatternDetector`]) using interval-union merging to
//!   separate active effort, waiting, and idle gaps with zero double-counting of concurrent
//!   tasks (`double_counted_ms == 0`), explicit rejection of ambiguous groupings, permanent
//!   dismissal, and transparent sample counts, confidence, and assumptions.
//! - Honest savings forecaster and offline draft-skill preview ([`SavingsForecaster`],
//!   [`DraftSkillProposal`]) subtracting setup, supervision, and error-correction overhead,
//!   strictly labeled as `Estimate`, never scheduling jobs, transmitting external bytes, or
//!   granting `ADR-0002` authority, with post-opt-in forecast-vs-measured calibration.

pub mod detector;
pub mod forecast;
pub mod observer;

use alloc::string::String;
use core::fmt;

pub use detector::{
    DetectedPattern, DetectionReport, DetectorConfig, GroupingOutcome, PatternDetector,
    PatternStepSummary, TimeBreakdown, compute_time_breakdown,
};
pub use forecast::{
    DraftSkillProposal, DryRunPreview, DryRunStepPreview, ForecastCalibrationReport,
    ForecastCostModel, ForecastLabel, MeasuredOutcome, ProposedWorkflowStep, SavingsForecast,
    SavingsForecaster, VariableInputSpec,
};
pub use observer::{
    DeleteHistoryReport, DerivedSuggestionRecord, EventPayloadKind, ObservedSemanticEvent,
    ObserverStatus, SemanticEventInput, TimeBudgetObserver,
};

/// Canonical schema version identifier for Time Budget observer, detector, and forecast records.
pub const TIME_BUDGET_SCHEMA: &str = "rustic-time-budget-v1";

/// Structural invariant: personal Time Budget NEVER enables productivity scoring.
pub const PRODUCTIVITY_SCORING_ENABLED: bool = false;

/// Structural invariant: personal Time Budget NEVER supports employer or manager monitoring.
pub const EMPLOYER_MONITORING_SUPPORTED: bool = false;

/// Default bounded maximum number of retained semantic events in local memory.
pub const DEFAULT_MAX_RETAINED_EVENTS: usize = 2048;

/// Default bounded retention window in milliseconds (30 days).
pub const DEFAULT_RETENTION_WINDOW_MS: u64 = 30 * 24 * 60 * 60 * 1000;

/// Default bounded maximum number of candidate patterns retained per analysis pass.
pub const DEFAULT_MAX_PATTERNS: usize = 64;

/// Maximum UTF-8 bytes allowed in bounded Time Budget identifiers, tags, and labels.
pub const MAX_TIME_BUDGET_TEXT_LEN: usize = 256;

/// High-level semantic action categories eligible for explicit user opt-in.
///
/// Raw input streams, keystrokes, screenshots, and document bodies are structurally absent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SemanticEventCategory {
    Download,
    Rename,
    FileIntoFolder,
    ExportReport,
    FormatTable,
    ConvertDocument,
    ArchiveBatch,
}

impl SemanticEventCategory {
    /// All supported high-level semantic action categories.
    pub const ALL: [Self; 7] = [
        Self::Download,
        Self::Rename,
        Self::FileIntoFolder,
        Self::ExportReport,
        Self::FormatTable,
        Self::ConvertDocument,
        Self::ArchiveBatch,
    ];

    /// Canonical lowercase identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Download => "download",
            Self::Rename => "rename",
            Self::FileIntoFolder => "file_into_folder",
            Self::ExportReport => "export_report",
            Self::FormatTable => "format_table",
            Self::ConvertDocument => "convert_document",
            Self::ArchiveBatch => "archive_batch",
        }
    }
}

/// Time-accounting activity classification separating active human effort from waiting and idle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ActivityKind {
    /// Active user-driven semantic step.
    ActiveEffort,
    /// Waiting on download, export, transfer, or external response.
    Waiting,
    /// Interruption or idle gap with zero active work.
    IdleGap,
}

impl ActivityKind {
    /// Canonical lowercase identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ActiveEffort => "active_effort",
            Self::Waiting => "waiting",
            Self::IdleGap => "idle_gap",
        }
    }
}

/// Fail-closed error taxonomy for Time Budget observation, detection, and forecasting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ObservationError {
    CollectionDisabled,
    CollectionPaused,
    AppNotOptedIn(String),
    CategoryNotEnabled(SemanticEventCategory),
    ProjectExcluded(String),
    ProtectedContentRejected(&'static str),
    InvalidTimeSpan,
    InvalidIdentifier(&'static str),
    InvalidConfiguration(&'static str),
    SuggestionNotFound(String),
    PatternDismissed(String),
    WorkflowEmpty,
    MissingVariableInput(String),
    PatternMismatch,
}

impl ObservationError {
    /// Stable machine-readable error code free of sensitive user content.
    pub const fn code(&self) -> &'static str {
        match self {
            Self::CollectionDisabled => "time_budget_collection_disabled",
            Self::CollectionPaused => "time_budget_collection_paused",
            Self::AppNotOptedIn(_) => "time_budget_app_not_opted_in",
            Self::CategoryNotEnabled(_) => "time_budget_category_not_enabled",
            Self::ProjectExcluded(_) => "time_budget_project_excluded",
            Self::ProtectedContentRejected(_) => "time_budget_protected_content_rejected",
            Self::InvalidTimeSpan => "time_budget_invalid_time_span",
            Self::InvalidIdentifier(_) => "time_budget_invalid_identifier",
            Self::InvalidConfiguration(_) => "time_budget_invalid_configuration",
            Self::SuggestionNotFound(_) => "time_budget_suggestion_not_found",
            Self::PatternDismissed(_) => "time_budget_pattern_dismissed",
            Self::WorkflowEmpty => "time_budget_workflow_empty",
            Self::MissingVariableInput(_) => "time_budget_missing_variable_input",
            Self::PatternMismatch => "time_budget_pattern_mismatch",
        }
    }
}

impl fmt::Display for ObservationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CollectionDisabled => {
                f.write_str("Time Budget observation is disabled (explicit opt-in required)")
            }
            Self::CollectionPaused => f.write_str("Time Budget observation is currently paused"),
            Self::AppNotOptedIn(app) => write!(f, "application '{app}' is not opted in"),
            Self::CategoryNotEnabled(cat) => {
                write!(
                    f,
                    "semantic event category '{}' is not enabled",
                    cat.as_str()
                )
            }
            Self::ProjectExcluded(proj) => {
                write!(f, "project '{proj}' is excluded from observation")
            }
            Self::ProtectedContentRejected(reason) => {
                write!(f, "protected or raw sensitive content rejected: {reason}")
            }
            Self::InvalidTimeSpan => f.write_str("event end_ms must be >= start_ms"),
            Self::InvalidIdentifier(field) => write!(f, "invalid Time Budget field: {field}"),
            Self::InvalidConfiguration(reason) => {
                write!(f, "invalid Time Budget configuration: {reason}")
            }
            Self::SuggestionNotFound(id) => write!(f, "derived suggestion '{id}' not found"),
            Self::PatternDismissed(fp) => {
                write!(f, "pattern '{fp}' was permanently dismissed by user")
            }
            Self::WorkflowEmpty => f.write_str("proposed workflow must contain at least one step"),
            Self::MissingVariableInput(name) => {
                write!(f, "missing required dry-run variable input '{name}'")
            }
            Self::PatternMismatch => {
                f.write_str("measured outcome pattern fingerprint does not match forecast")
            }
        }
    }
}

impl core::error::Error for ObservationError {}

pub(crate) fn is_valid_tb_ident(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 96
        && !raw.bytes().any(|b| b < 0x20 || b == 0x7f)
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
}

pub(crate) fn is_valid_tb_text(raw: &str) -> bool {
    !raw.trim().is_empty()
        && raw.len() <= MAX_TIME_BUDGET_TEXT_LEN
        && !raw.bytes().any(|b| b < 0x20 || b == 0x7f)
}

pub(crate) fn contains_protected_content_marker(raw: &str) -> Option<&'static str> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower == "/vault" || lower.starts_with("/vault/") || lower.contains("/vault/") {
        return Some("/vault path is permanently excluded");
    }
    if lower == "/etc/shadow"
        || lower == "/etc/keyring"
        || lower.starts_with("/etc/keyring/")
        || lower == "/etc/agents/policy"
        || lower.starts_with("/etc/agents/policy/")
    {
        return Some("sensitive system credential or policy path is excluded");
    }
    const FORBIDDEN_TOKENS: [(&str, &str); 9] = [
        ("password", "password field is excluded"),
        ("passwd", "password field is excluded"),
        ("secret_token", "secret token is excluded"),
        ("private_key", "private key material is excluded"),
        ("keystroke", "raw keystrokes are excluded"),
        ("screenshot", "screenshots are excluded"),
        ("raw_document", "raw document contents are excluded"),
        ("trusted_prompt_", "hardware-protected prompt is excluded"),
        ("login_auth_", "login authentication surface is excluded"),
    ];
    for (needle, reason) in FORBIDDEN_TOKENS {
        if lower.contains(needle) {
            return Some(reason);
        }
    }
    None
}
