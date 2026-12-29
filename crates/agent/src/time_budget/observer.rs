// SPDX-License-Identifier: Apache-2.0
//! Strict Opt-In Semantic Event Observer for RusticOS Time Budget (`#300`).
//!
//! Enforces default-off observation (`collection_enabled == false`), explicit per-app and
//! per-category opt-in, visible status indicator, pause/resume, bounded local retention,
//! hard rejection of protected/raw content, immediate stop on disable, and atomic deletion
//! of both raw events and all derived suggestions.

use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::time_budget::{
    ActivityKind, DEFAULT_MAX_RETAINED_EVENTS, DEFAULT_RETENTION_WINDOW_MS,
    EMPLOYER_MONITORING_SUPPORTED, ObservationError, PRODUCTIVITY_SCORING_ENABLED,
    SemanticEventCategory, TIME_BUDGET_SCHEMA, contains_protected_content_marker,
    is_valid_tb_ident, is_valid_tb_text,
};

/// Payload classification enforced fail-closed before any event is admitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EventPayloadKind {
    /// Only permitted payload kind: high-level semantic metadata with zero raw content.
    SemanticMetadataOnly,
    /// Raw keyboard/HID keystroke stream (always rejected).
    RawKeystrokes,
    /// Screen capture or framebuffer image (always rejected).
    Screenshot,
    /// Password, passkey, or credential secret (always rejected).
    PasswordOrSecret,
    /// Protected input field or trusted system prompt (always rejected).
    ProtectedField,
    /// Raw document body or file contents (always rejected).
    RawDocumentContents,
}

/// Candidate semantic event submitted to [`TimeBudgetObserver::record_event`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SemanticEventInput {
    pub event_id: String,
    pub app_id: String,
    pub project_id: String,
    pub target_path: String,
    pub category: SemanticEventCategory,
    pub activity_kind: ActivityKind,
    pub start_ms: u64,
    pub end_ms: u64,
    pub payload_kind: EventPayloadKind,
    pub task_lane: String,
    pub summary_tag: String,
}

/// Validated semantic metadata event retained locally by [`TimeBudgetObserver`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedSemanticEvent {
    pub event_id: String,
    pub app_id: String,
    pub project_id: String,
    pub target_path: String,
    pub category: SemanticEventCategory,
    pub activity_kind: ActivityKind,
    pub start_ms: u64,
    pub end_ms: u64,
    pub task_lane: String,
    pub summary_tag: String,
}

impl ObservedSemanticEvent {
    /// Event duration in milliseconds (`end_ms - start_ms`).
    pub const fn duration_ms(&self) -> u64 {
        self.end_ms.saturating_sub(self.start_ms)
    }
}

/// Derived pattern/suggestion summary tracked by [`TimeBudgetObserver`] so `delete_history`
/// and `exclude_project` atomically purge every derived artifact alongside raw events.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DerivedSuggestionRecord {
    pub fingerprint: String,
    pub project_id: String,
    pub app_id: String,
    pub steps: Vec<SemanticEventCategory>,
    pub sample_count: usize,
    pub confidence_pct: u8,
}

/// Transparent status snapshot surfaced to the visible user status indicator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObserverStatus {
    pub schema_version: String,
    pub collection_enabled: bool,
    pub paused: bool,
    pub status_indicator_visible: bool,
    pub productivity_scoring_enabled: bool,
    pub employer_monitoring_supported: bool,
    pub opted_in_apps: Vec<String>,
    pub enabled_categories: Vec<SemanticEventCategory>,
    pub excluded_projects: Vec<String>,
    pub retained_events: usize,
    pub max_retained_events: usize,
    pub retention_window_ms: u64,
    pub derived_suggestions_count: usize,
    pub events_recorded_after_disable: u64,
}

/// Receipt returned by [`TimeBudgetObserver::delete_history`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteHistoryReport {
    pub events_deleted: usize,
    pub derived_suggestions_deleted: usize,
    /// Structural invariant: MUST be `0` after `delete_history`.
    pub derived_suggestions_remaining: usize,
}

/// Strict opt-in local semantic event observer with zero background collection by default.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimeBudgetObserver {
    pub collection_enabled: bool,
    pub paused: bool,
    pub status_indicator_visible: bool,
    pub productivity_scoring_enabled: bool,
    pub employer_monitoring_supported: bool,
    pub events_recorded_after_disable: u64,
    opted_in_apps: BTreeSet<String>,
    enabled_categories: BTreeSet<SemanticEventCategory>,
    excluded_projects: BTreeSet<String>,
    ignored_steps: BTreeSet<SemanticEventCategory>,
    dismissed_patterns: BTreeSet<String>,
    events: Vec<ObservedSemanticEvent>,
    seen_event_ids: BTreeSet<String>,
    derived_suggestions: Vec<DerivedSuggestionRecord>,
    max_retained_events: usize,
    retention_window_ms: u64,
}

impl Default for TimeBudgetObserver {
    fn default() -> Self {
        Self::new()
    }
}

impl TimeBudgetObserver {
    /// Creates a new observer with collection STRICTLY OFF by default.
    pub fn new() -> Self {
        Self {
            collection_enabled: false,
            paused: false,
            status_indicator_visible: true,
            productivity_scoring_enabled: PRODUCTIVITY_SCORING_ENABLED,
            employer_monitoring_supported: EMPLOYER_MONITORING_SUPPORTED,
            events_recorded_after_disable: 0,
            opted_in_apps: BTreeSet::new(),
            enabled_categories: BTreeSet::new(),
            excluded_projects: BTreeSet::new(),
            ignored_steps: BTreeSet::new(),
            dismissed_patterns: BTreeSet::new(),
            events: Vec::new(),
            seen_event_ids: BTreeSet::new(),
            derived_suggestions: Vec::new(),
            max_retained_events: DEFAULT_MAX_RETAINED_EVENTS,
            retention_window_ms: DEFAULT_RETENTION_WINDOW_MS,
        }
    }

    /// Configures bounded local event capacity and rolling retention duration.
    pub fn with_retention(
        mut self,
        max_retained_events: usize,
        retention_window_ms: u64,
    ) -> Result<Self, ObservationError> {
        if max_retained_events == 0 || retention_window_ms == 0 {
            return Err(ObservationError::InvalidConfiguration(
                "retention limits must be non-zero",
            ));
        }
        self.max_retained_events = max_retained_events;
        self.retention_window_ms = retention_window_ms;
        Ok(self)
    }

    /// Explicitly opts in to local semantic observation (status indicator remains visible).
    pub fn enable_collection(&mut self) {
        self.collection_enabled = true;
        self.paused = false;
        self.status_indicator_visible = true;
    }

    /// Immediately stops local semantic observation; subsequent events are rejected and
    /// `events_recorded_after_disable` remains strictly `0`.
    pub fn disable_collection(&mut self) {
        self.collection_enabled = false;
        self.paused = false;
        self.events_recorded_after_disable = 0;
        self.status_indicator_visible = true;
    }

    /// Temporarily pauses recording while keeping opt-in configuration intact.
    pub fn pause(&mut self) {
        self.paused = true;
    }

    /// Resumes recording if collection is enabled.
    pub fn resume(&mut self) {
        self.paused = false;
    }

    /// Explicitly opts a single application into semantic observation.
    pub fn opt_in_app(&mut self, app_id: &str) -> Result<(), ObservationError> {
        if !is_valid_tb_ident(app_id) {
            return Err(ObservationError::InvalidIdentifier("app_id"));
        }
        if let Some(reason) = contains_protected_content_marker(app_id) {
            return Err(ObservationError::ProtectedContentRejected(reason));
        }
        self.opted_in_apps.insert(app_id.to_string());
        Ok(())
    }

    /// Removes an application from semantic observation.
    pub fn opt_out_app(&mut self, app_id: &str) {
        self.opted_in_apps.remove(app_id);
    }

    /// Enables recording for one high-level semantic event category.
    pub fn enable_category(&mut self, category: SemanticEventCategory) {
        self.enabled_categories.insert(category);
    }

    /// Disables recording for one high-level semantic event category.
    pub fn disable_category(&mut self, category: SemanticEventCategory) {
        self.enabled_categories.remove(&category);
    }

    /// Permanently excludes `project_id` and purges any retained events or derived suggestions
    /// belonging to it.
    pub fn exclude_project(&mut self, project_id: &str) -> Result<(), ObservationError> {
        if !is_valid_tb_ident(project_id) {
            return Err(ObservationError::InvalidIdentifier("project_id"));
        }
        self.excluded_projects.insert(project_id.to_string());
        let mut removed_ids = Vec::new();
        self.events.retain(|ev| {
            let keep = ev.project_id != project_id;
            if !keep {
                removed_ids.push(ev.event_id.clone());
            }
            keep
        });
        for id in removed_ids {
            self.seen_event_ids.remove(&id);
        }
        self.derived_suggestions
            .retain(|s| s.project_id != project_id);
        Ok(())
    }

    /// Marks a semantic action category as ignored during pattern detection.
    pub fn ignore_step(&mut self, category: SemanticEventCategory) {
        self.ignored_steps.insert(category);
    }

    /// Permanently dismisses a candidate pattern fingerprint so it never reappears,
    /// and removes any currently tracked derived suggestion with that fingerprint.
    pub fn dismiss_pattern_permanently(
        &mut self,
        fingerprint: &str,
    ) -> Result<(), ObservationError> {
        if !is_valid_tb_ident(fingerprint) {
            return Err(ObservationError::InvalidIdentifier("fingerprint"));
        }
        self.dismissed_patterns.insert(fingerprint.to_string());
        self.derived_suggestions
            .retain(|s| s.fingerprint != fingerprint);
        Ok(())
    }

    /// Returns `true` when `fingerprint` was permanently dismissed by the user.
    pub fn is_pattern_dismissed(&self, fingerprint: &str) -> bool {
        self.dismissed_patterns.contains(fingerprint)
    }

    /// Admits one validated semantic metadata event when collection is enabled, unpaused,
    /// opted-in for the app & category, non-excluded, and completely free of protected/raw data.
    ///
    /// Returns `Ok(true)` if recorded, `Ok(false)` if an identical `event_id` was already seen.
    pub fn record_event(&mut self, input: SemanticEventInput) -> Result<bool, ObservationError> {
        // Hard privacy exclusions run FIRST regardless of toggle state.
        match input.payload_kind {
            EventPayloadKind::SemanticMetadataOnly => {}
            EventPayloadKind::RawKeystrokes => {
                return Err(ObservationError::ProtectedContentRejected(
                    "raw keystrokes are strictly forbidden",
                ));
            }
            EventPayloadKind::Screenshot => {
                return Err(ObservationError::ProtectedContentRejected(
                    "screenshots are strictly forbidden",
                ));
            }
            EventPayloadKind::PasswordOrSecret => {
                return Err(ObservationError::ProtectedContentRejected(
                    "passwords and secrets are strictly forbidden",
                ));
            }
            EventPayloadKind::ProtectedField => {
                return Err(ObservationError::ProtectedContentRejected(
                    "protected input fields are strictly forbidden",
                ));
            }
            EventPayloadKind::RawDocumentContents => {
                return Err(ObservationError::ProtectedContentRejected(
                    "raw document contents are strictly forbidden",
                ));
            }
        }

        for field in [
            input.target_path.as_str(),
            input.summary_tag.as_str(),
            input.project_id.as_str(),
            input.app_id.as_str(),
        ] {
            if let Some(reason) = contains_protected_content_marker(field) {
                return Err(ObservationError::ProtectedContentRejected(reason));
            }
        }

        if !self.collection_enabled {
            return Err(ObservationError::CollectionDisabled);
        }
        if self.paused {
            return Err(ObservationError::CollectionPaused);
        }
        if !is_valid_tb_ident(&input.event_id) {
            return Err(ObservationError::InvalidIdentifier("event_id"));
        }
        if !is_valid_tb_ident(&input.app_id) {
            return Err(ObservationError::InvalidIdentifier("app_id"));
        }
        if !is_valid_tb_ident(&input.project_id) {
            return Err(ObservationError::InvalidIdentifier("project_id"));
        }
        if !is_valid_tb_ident(&input.task_lane) {
            return Err(ObservationError::InvalidIdentifier("task_lane"));
        }
        if !is_valid_tb_text(&input.target_path) || !is_valid_tb_text(&input.summary_tag) {
            return Err(ObservationError::InvalidIdentifier("target_path_or_tag"));
        }
        if input.end_ms < input.start_ms {
            return Err(ObservationError::InvalidTimeSpan);
        }
        if self.excluded_projects.contains(&input.project_id) {
            return Err(ObservationError::ProjectExcluded(input.project_id));
        }
        if !self.opted_in_apps.contains(&input.app_id) {
            return Err(ObservationError::AppNotOptedIn(input.app_id));
        }
        if !self.enabled_categories.contains(&input.category) {
            return Err(ObservationError::CategoryNotEnabled(input.category));
        }

        if !self.seen_event_ids.insert(input.event_id.clone()) {
            return Ok(false);
        }

        let cutoff = input.end_ms.saturating_sub(self.retention_window_ms);
        self.evict_expired(cutoff);

        self.events.push(ObservedSemanticEvent {
            event_id: input.event_id,
            app_id: input.app_id,
            project_id: input.project_id,
            target_path: input.target_path,
            category: input.category,
            activity_kind: input.activity_kind,
            start_ms: input.start_ms,
            end_ms: input.end_ms,
            task_lane: input.task_lane,
            summary_tag: input.summary_tag,
        });

        while self.events.len() > self.max_retained_events {
            let evicted = self.events.remove(0);
            self.seen_event_ids.remove(&evicted.event_id);
        }

        Ok(true)
    }

    /// Registers or updates a derived pattern suggestion so `delete_history` removes it too.
    pub fn register_derived_suggestion(&mut self, record: DerivedSuggestionRecord) {
        if self.dismissed_patterns.contains(&record.fingerprint)
            || self.excluded_projects.contains(&record.project_id)
        {
            return;
        }
        if let Some(existing) = self
            .derived_suggestions
            .iter_mut()
            .find(|s| s.fingerprint == record.fingerprint)
        {
            *existing = record;
        } else {
            self.derived_suggestions.push(record);
        }
    }

    /// Atomically deletes ALL retained semantic events AND ALL derived suggestions
    /// (`derived_suggestions_remaining == 0`).
    pub fn delete_history(&mut self) -> DeleteHistoryReport {
        let events_deleted = self.events.len();
        let derived_suggestions_deleted = self.derived_suggestions.len();
        self.events.clear();
        self.seen_event_ids.clear();
        self.derived_suggestions.clear();
        DeleteHistoryReport {
            events_deleted,
            derived_suggestions_deleted,
            derived_suggestions_remaining: self.derived_suggestions.len(),
        }
    }

    /// Returns all currently retained local semantic events.
    pub fn events(&self) -> &[ObservedSemanticEvent] {
        &self.events
    }

    /// Returns all currently tracked derived suggestions.
    pub fn derived_suggestions(&self) -> &[DerivedSuggestionRecord] {
        &self.derived_suggestions
    }

    /// Returns the set of excluded project IDs.
    pub fn excluded_projects(&self) -> &BTreeSet<String> {
        &self.excluded_projects
    }

    /// Returns the set of user-ignored semantic step categories.
    pub fn ignored_steps(&self) -> &BTreeSet<SemanticEventCategory> {
        &self.ignored_steps
    }

    /// Returns the set of permanently dismissed pattern fingerprints.
    pub fn dismissed_patterns(&self) -> &BTreeSet<String> {
        &self.dismissed_patterns
    }

    /// Returns a transparent status snapshot for the visible status indicator.
    pub fn status(&self) -> ObserverStatus {
        ObserverStatus {
            schema_version: String::from(TIME_BUDGET_SCHEMA),
            collection_enabled: self.collection_enabled,
            paused: self.paused,
            status_indicator_visible: self.status_indicator_visible,
            productivity_scoring_enabled: self.productivity_scoring_enabled,
            employer_monitoring_supported: self.employer_monitoring_supported,
            opted_in_apps: self.opted_in_apps.iter().cloned().collect(),
            enabled_categories: self.enabled_categories.iter().copied().collect(),
            excluded_projects: self.excluded_projects.iter().cloned().collect(),
            retained_events: self.events.len(),
            max_retained_events: self.max_retained_events,
            retention_window_ms: self.retention_window_ms,
            derived_suggestions_count: self.derived_suggestions.len(),
            events_recorded_after_disable: self.events_recorded_after_disable,
        }
    }

    fn evict_expired(&mut self, cutoff_ms: u64) {
        let mut evicted_ids = Vec::new();
        self.events.retain(|ev| {
            let keep = ev.end_ms >= cutoff_ms;
            if !keep {
                evicted_ids.push(ev.event_id.clone());
            }
            keep
        });
        for id in evicted_ids {
            self.seen_event_ids.remove(&id);
        }
    }
}
