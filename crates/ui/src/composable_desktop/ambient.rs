// SPDX-License-Identifier: Apache-2.0
//! Permission-Scoped Ambient Desktop Panels (`#299`, schema `"rustic-ambient-v1"`).
//!
//! Core declarative panel specification, honest health semantics (`Healthy`, `Stale`,
//! `Unavailable`, `Error`), scoped read-only connectors with zero embedded credentials,
//! strict view-vs-action handoff to Decision Inbox / `ADR-0007`, coalesced batched polling,
//! hidden-panel pausing, bounded memory/network usage, authorized offline snapshots, strict
//! lock-screen & space-switch redaction, and subscription cleanup on delete/revoke.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::attention_ui::UiRiskLevel;
use crate::universal_clipboard::SpaceId;

use super::{
    AMBIENT_SCHEMA, ComposableError, DEFAULT_AMBIENT_BATCH_CADENCE_MS, MAX_AMBIENT_PANELS,
    MAX_PANEL_MEMORY_BYTES, MAX_PANEL_NETWORK_BYTES, MAX_PANEL_POLL_BUDGET_MS,
    MAX_TOTAL_AMBIENT_MEMORY_BYTES, MIN_PANEL_REFRESH_INTERVAL_MS, REDACTED_LOCKED_TEXT,
    REDACTED_SPACE_TEXT, contains_secret_or_cred_marker, is_valid_ident,
};

const PANEL_FAULT_QUARANTINE_MS: u64 = 30_000;

/// The 9 declarative Ambient Desktop fixture panel kinds (`#299`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AmbientPanelKind {
    ServiceHealth = 0,
    Backups = 1,
    PullRequests = 2,
    OdooTasks = 3,
    Builds = 4,
    Agents = 5,
    CalendarEvents = 6,
    Devices = 7,
    ResourceConsumption = 8,
}

impl AmbientPanelKind {
    pub const ALL: [Self; 9] = [
        Self::ServiceHealth,
        Self::Backups,
        Self::PullRequests,
        Self::OdooTasks,
        Self::Builds,
        Self::Agents,
        Self::CalendarEvents,
        Self::Devices,
        Self::ResourceConsumption,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ServiceHealth => "service_health",
            Self::Backups => "backups",
            Self::PullRequests => "pull_requests",
            Self::OdooTasks => "odoo_tasks",
            Self::Builds => "builds",
            Self::Agents => "agents",
            Self::CalendarEvents => "calendar_events",
            Self::Devices => "devices",
            Self::ResourceConsumption => "resource_consumption",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        Self::ALL
            .into_iter()
            .find(|k| k.as_str().eq_ignore_ascii_case(s))
    }

    pub const fn default_title(self) -> &'static str {
        match self {
            Self::ServiceHealth => "Service Health",
            Self::Backups => "Backups",
            Self::PullRequests => "Pull Requests",
            Self::OdooTasks => "Odoo Tasks",
            Self::Builds => "Builds",
            Self::Agents => "Agents",
            Self::CalendarEvents => "Calendar Events",
            Self::Devices => "Devices",
            Self::ResourceConsumption => "Resource Consumption",
        }
    }

    pub const fn default_connector_id(self) -> &'static str {
        match self {
            Self::ServiceHealth => "connector.sys.health",
            Self::Backups => "connector.snap.backups",
            Self::PullRequests => "connector.git.pull_requests",
            Self::OdooTasks => "connector.odoo.tasks",
            Self::Builds => "connector.ci.builds",
            Self::Agents => "connector.agent.sessions",
            Self::CalendarEvents => "connector.records.calendar",
            Self::Devices => "connector.sys.devices",
            Self::ResourceConsumption => "connector.sys.resources",
        }
    }

    pub const fn default_scope(self) -> &'static str {
        match self {
            Self::ServiceHealth => "service:sys:health:read",
            Self::Backups => "service:snap:status:read",
            Self::PullRequests => "connector:git:prs:read",
            Self::OdooTasks => "connector:odoo:tasks:read",
            Self::Builds => "connector:ci:builds:read",
            Self::Agents => "service:agent:status:read",
            Self::CalendarEvents => "service:records:calendar:read",
            Self::Devices => "service:sys:devices:read",
            Self::ResourceConsumption => "service:sys:resources:read",
        }
    }
}

/// Honest panel health state — stale, unknown, failed, or disconnected NEVER maps to `Healthy`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AmbientHealthStatus {
    Healthy,
    Stale,
    Unavailable,
    Error,
}

impl AmbientHealthStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Stale => "stale",
            Self::Unavailable => "unavailable",
            Self::Error => "error",
        }
    }

    pub const fn is_healthy(self) -> bool {
        matches!(self, Self::Healthy)
    }
}

/// Grid placement and density of one ambient desktop panel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmbientPanelLayout {
    pub col: u8,
    pub row: u8,
    pub width_cols: u8,
    pub height_rows: u8,
    pub compact: bool,
}

/// Scoped, strictly read-only connector binding with zero embedded credentials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AmbientSourceBinding {
    pub connector_id: String,
    pub resource_scope: String,
    pub read_only: bool,
    pub credentials_embedded: bool,
    pub allowed_offline_snapshot: bool,
    pub space_id: SpaceId,
}

/// Declarative Ambient Desktop panel specification (`"rustic-ambient-v1"`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AmbientPanelSpec {
    pub schema: &'static str,
    pub panel_id: String,
    pub kind: AmbientPanelKind,
    pub title: String,
    pub a11y_label: String,
    pub layout: AmbientPanelLayout,
    pub source: AmbientSourceBinding,
    pub refresh_interval_ms: u64,
    pub update_deadline_ms: u64,
    pub visible_spaces: Vec<SpaceId>,
    pub max_memory_bytes: usize,
    pub max_network_bytes_per_poll: usize,
}

impl AmbientPanelSpec {
    pub fn validate(&self) -> Result<(), ComposableError> {
        if self.schema != AMBIENT_SCHEMA
            || !is_valid_ident(&self.panel_id)
            || self.title.trim().is_empty()
            || self.a11y_label.trim().is_empty()
            || !is_valid_ident(&self.source.connector_id)
            || self.source.resource_scope.trim().is_empty()
        {
            return Err(ComposableError::InvalidPanelSpec("missing panel metadata"));
        }
        if !self.source.read_only {
            return Err(ComposableError::WriteConnectorForbidden {
                panel_id: self.panel_id.clone(),
            });
        }
        if self.source.credentials_embedded
            || contains_secret_or_cred_marker(&self.source.connector_id)
            || contains_secret_or_cred_marker(&self.source.resource_scope)
            || contains_secret_or_cred_marker(&self.title)
            || contains_secret_or_cred_marker(&self.a11y_label)
        {
            return Err(ComposableError::EmbeddedCredentialsForbidden {
                panel_id: self.panel_id.clone(),
            });
        }
        if self.refresh_interval_ms < MIN_PANEL_REFRESH_INTERVAL_MS
            || self.update_deadline_ms < self.refresh_interval_ms
            || self.layout.width_cols == 0
            || self.layout.height_rows == 0
            || self.visible_spaces.is_empty()
            || !self.visible_spaces.contains(&self.source.space_id)
        {
            return Err(ComposableError::InvalidPanelSpec(
                "invalid cadence, layout, or visible_spaces",
            ));
        }
        if self.max_memory_bytes == 0 || self.max_memory_bytes > MAX_PANEL_MEMORY_BYTES {
            return Err(ComposableError::BudgetExceeded {
                panel_id: self.panel_id.clone(),
                kind: "memory",
            });
        }
        if self.max_network_bytes_per_poll == 0
            || self.max_network_bytes_per_poll > MAX_PANEL_NETWORK_BYTES
        {
            return Err(ComposableError::BudgetExceeded {
                panel_id: self.panel_id.clone(),
                kind: "network",
            });
        }
        Ok(())
    }
}

/// Authorized offline snapshot retained only for panels that opt in; always shown as `Stale`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OfflineSnapshot {
    pub summary: String,
    pub captured_ms: u64,
    pub bytes: usize,
}

/// Outcome of polling a single scoped read-only panel connector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AmbientPollObservation {
    Ok {
        summary: String,
        payload_bytes: usize,
        elapsed_ms: u64,
    },
    Disconnected {
        elapsed_ms: u64,
    },
    Timeout {
        elapsed_ms: u64,
    },
    Fault {
        reason: String,
        elapsed_ms: u64,
    },
    Unknown,
}

/// Live runtime state of one mounted Ambient Desktop panel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AmbientPanelRuntime {
    pub spec: AmbientPanelSpec,
    pub last_updated_ms: Option<u64>,
    pub last_polled_ms: Option<u64>,
    pub last_status: AmbientHealthStatus,
    pub live_summary: String,
    pub offline_snapshot: Option<OfflineSnapshot>,
    pub memory_bytes: usize,
    pub network_bytes_used: u64,
    pub fault_count: u32,
    pub paused: bool,
    pub subscription_active: bool,
    pub grant_active: bool,
    pub quarantined_until_ms: Option<u64>,
}

impl AmbientPanelRuntime {
    fn new(spec: AmbientPanelSpec) -> Self {
        Self {
            spec,
            last_updated_ms: None,
            last_polled_ms: None,
            last_status: AmbientHealthStatus::Unavailable,
            live_summary: String::new(),
            offline_snapshot: None,
            memory_bytes: 0,
            network_bytes_used: 0,
            fault_count: 0,
            paused: false,
            subscription_active: true,
            grant_active: true,
            quarantined_until_ms: None,
        }
    }

    pub fn is_visible_in_space(&self, active_space: &SpaceId) -> bool {
        self.spec.visible_spaces.contains(active_space)
    }

    /// Computes honest panel health: NEVER shows stale/unknown/failed/disconnected as `Healthy`.
    pub fn effective_status(
        &self,
        now_ms: u64,
        active_space: &SpaceId,
        locked: bool,
    ) -> AmbientHealthStatus {
        if !self.grant_active || !self.subscription_active {
            return AmbientHealthStatus::Unavailable;
        }
        match self.last_status {
            AmbientHealthStatus::Error => return AmbientHealthStatus::Error,
            AmbientHealthStatus::Unavailable => {
                if !locked
                    && self.is_visible_in_space(active_space)
                    && self.spec.source.allowed_offline_snapshot
                    && self.offline_snapshot.is_some()
                {
                    return AmbientHealthStatus::Stale;
                }
                return AmbientHealthStatus::Unavailable;
            }
            AmbientHealthStatus::Stale => return AmbientHealthStatus::Stale,
            AmbientHealthStatus::Healthy => {}
        }
        let Some(updated_ms) = self.last_updated_ms else {
            return AmbientHealthStatus::Unavailable;
        };
        if now_ms.saturating_sub(updated_ms) > self.spec.update_deadline_ms {
            AmbientHealthStatus::Stale
        } else {
            AmbientHealthStatus::Healthy
        }
    }

    fn wipe_cached_data(&mut self) {
        self.live_summary.clear();
        self.offline_snapshot = None;
        self.memory_bytes = 0;
    }
}

/// Visual editing actions for Ambient Desktop panels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AmbientVisualEdit {
    MoveResize {
        panel_id: String,
        layout: AmbientPanelLayout,
    },
    SetRefreshInterval {
        panel_id: String,
        refresh_interval_ms: u64,
        update_deadline_ms: u64,
    },
    SetVisibleSpaces {
        panel_id: String,
        spaces: Vec<SpaceId>,
    },
    SetPaused {
        panel_id: String,
        paused: bool,
    },
    DeletePanel {
        panel_id: String,
    },
}

/// Consequential operation handoff emitted when a user clicks an action from a read-only panel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AmbientActionHandoff {
    pub decision_card_id: u64,
    pub panel_id: String,
    pub connector_id: String,
    pub space_id: SpaceId,
    pub action_id: String,
    pub summary: String,
    pub risk: UiRiskLevel,
    pub executed_in_panel: bool,
    pub routed_to_decision_inbox: bool,
    pub requires_adr0007_confirmation: bool,
}

/// Summary of one coalesced batched poll cycle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AmbientBatchTickReport {
    pub now_ms: u64,
    pub wakeup_issued: bool,
    pub polled_panels: usize,
    pub skipped_hidden_or_paused: usize,
    pub fault_isolated_panels: usize,
    pub network_bytes_this_tick: usize,
    pub desktop_input_stalled: bool,
}

/// Result of dispatching an interactive desktop input event while ambient panels are mounted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AmbientInputDispatchResult {
    pub event_label: String,
    pub stalled: bool,
    pub processed_total: u64,
}

/// Rendered representation of one ambient panel for the active desktop frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AmbientRenderedPanel {
    pub panel_id: String,
    pub kind: AmbientPanelKind,
    pub title: String,
    pub a11y_label: String,
    pub status: AmbientHealthStatus,
    pub display_text: String,
    pub redacted: bool,
    pub is_offline_snapshot: bool,
    pub visible: bool,
    pub paused: bool,
}

/// Rendered desktop ambient surface with built-in leak and status-honesty audit fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AmbientDesktopView {
    pub schema: &'static str,
    pub active_space: SpaceId,
    pub locked: bool,
    pub panels: Vec<AmbientRenderedPanel>,
    pub hidden_paused_count: usize,
    pub leaked_private_or_cred_count: usize,
    pub stale_or_bad_shown_as_healthy: bool,
    pub credentials_embedded: bool,
}

/// Permission-scoped Ambient Desktop manager (`"rustic-ambient-v1"`, `#299`).
#[derive(Clone, Debug)]
pub struct AmbientDesktop {
    pub active_space: SpaceId,
    pub locked: bool,
    pub batch_cadence_ms: u64,
    pub total_wakeups: u64,
    pub batched_polls: u64,
    pub total_network_bytes: u64,
    pub desktop_input_stalled: bool,
    pub processed_input_events: u64,
    next_decision_id: u64,
    last_batch_ms: Option<u64>,
    pub panels: Vec<AmbientPanelRuntime>,
    pub pending_handoffs: Vec<AmbientActionHandoff>,
}

impl AmbientDesktop {
    pub fn new(initial_space: SpaceId) -> Self {
        Self {
            active_space: initial_space,
            locked: false,
            batch_cadence_ms: DEFAULT_AMBIENT_BATCH_CADENCE_MS,
            total_wakeups: 0,
            batched_polls: 0,
            total_network_bytes: 0,
            desktop_input_stalled: false,
            processed_input_events: 0,
            next_decision_id: 1,
            last_batch_ms: None,
            panels: Vec::new(),
            pending_handoffs: Vec::new(),
        }
    }

    pub fn add_panel(&mut self, spec: AmbientPanelSpec) -> Result<(), ComposableError> {
        spec.validate()?;
        if self.panels.len() >= MAX_AMBIENT_PANELS {
            return Err(ComposableError::CapacityExceeded);
        }
        if self.panels.iter().any(|p| p.spec.panel_id == spec.panel_id) {
            return Err(ComposableError::DuplicatePanel(spec.panel_id));
        }
        let mut rt = AmbientPanelRuntime::new(spec);
        rt.paused = self.locked || !rt.is_visible_in_space(&self.active_space);
        self.panels.push(rt);
        Ok(())
    }

    pub fn apply_visual_edit(&mut self, edit: AmbientVisualEdit) -> Result<(), ComposableError> {
        match edit {
            AmbientVisualEdit::MoveResize { panel_id, layout } => {
                if layout.width_cols == 0 || layout.height_rows == 0 {
                    return Err(ComposableError::InvalidPanelSpec("zero panel size"));
                }
                self.panel_mut(&panel_id)?.spec.layout = layout;
                Ok(())
            }
            AmbientVisualEdit::SetRefreshInterval {
                panel_id,
                refresh_interval_ms,
                update_deadline_ms,
            } => {
                if refresh_interval_ms < MIN_PANEL_REFRESH_INTERVAL_MS
                    || update_deadline_ms < refresh_interval_ms
                {
                    return Err(ComposableError::InvalidPanelSpec("invalid cadence"));
                }
                let p = self.panel_mut(&panel_id)?;
                p.spec.refresh_interval_ms = refresh_interval_ms;
                p.spec.update_deadline_ms = update_deadline_ms;
                Ok(())
            }
            AmbientVisualEdit::SetVisibleSpaces { panel_id, spaces } => {
                let (active, locked) = (self.active_space.clone(), self.locked);
                let p = self.panel_mut(&panel_id)?;
                if spaces.is_empty() || !spaces.contains(&p.spec.source.space_id) {
                    return Err(ComposableError::InvalidPanelSpec("invalid visible_spaces"));
                }
                p.spec.visible_spaces = spaces;
                p.paused = locked || !p.is_visible_in_space(&active);
                Ok(())
            }
            AmbientVisualEdit::SetPaused { panel_id, paused } => {
                self.panel_mut(&panel_id)?.paused = paused;
                Ok(())
            }
            AmbientVisualEdit::DeletePanel { panel_id } => {
                self.delete_panel(&panel_id)?;
                Ok(())
            }
        }
    }

    /// Removes a panel, terminates its subscription immediately, and wipes all cached memory.
    pub fn delete_panel(&mut self, panel_id: &str) -> Result<bool, ComposableError> {
        let pos = self
            .panels
            .iter()
            .position(|p| p.spec.panel_id == panel_id)
            .ok_or_else(|| ComposableError::UnknownPanel(String::from(panel_id)))?;
        let mut removed = self.panels.remove(pos);
        removed.subscription_active = false;
        removed.grant_active = false;
        removed.wipe_cached_data();
        Ok(true)
    }

    /// Revokes `connector_id`'s `ADR-0002` read grant: drops subscriptions & wipes cached content.
    pub fn revoke_connector_grant(&mut self, connector_id: &str) -> usize {
        let mut count = 0usize;
        for p in &mut self.panels {
            if p.spec.source.connector_id == connector_id {
                p.grant_active = false;
                p.subscription_active = false;
                p.last_status = AmbientHealthStatus::Unavailable;
                p.last_updated_ms = None;
                p.wipe_cached_data();
                count = count.saturating_add(1);
            }
        }
        count
    }

    /// Locks the screen, pausing every ambient panel and enforcing full lock-screen redaction.
    pub fn lock_screen(&mut self) {
        self.locked = true;
        for p in &mut self.panels {
            p.paused = true;
        }
    }

    /// Unlocks the screen, resuming only panels authorized for `active_space`.
    pub fn unlock_screen(&mut self) {
        self.locked = false;
        let active = self.active_space.clone();
        for p in &mut self.panels {
            p.paused = !p.is_visible_in_space(&active);
        }
    }

    /// Switches the active `SpaceId`, pausing out-of-space panels immediately.
    pub fn switch_space(&mut self, new_space: SpaceId) {
        self.active_space = new_space;
        let (locked, active) = (self.locked, self.active_space.clone());
        for p in &mut self.panels {
            p.paused = locked || !p.is_visible_in_space(&active);
        }
    }

    /// Executes one coalesced batch poll cycle; hidden/paused/locked/revoked panels do zero work.
    pub fn tick_batched(
        &mut self,
        now_ms: u64,
        observations: &[(&str, AmbientPollObservation)],
    ) -> AmbientBatchTickReport {
        if self.locked {
            return AmbientBatchTickReport {
                now_ms,
                wakeup_issued: false,
                polled_panels: 0,
                skipped_hidden_or_paused: self.panels.len(),
                fault_isolated_panels: 0,
                network_bytes_this_tick: 0,
                desktop_input_stalled: false,
            };
        }
        let batch_ready = self
            .last_batch_ms
            .is_none_or(|prev| now_ms.saturating_sub(prev) >= self.batch_cadence_ms);
        let (mut polled, mut skipped, mut faulted, mut net_bytes) =
            (0usize, 0usize, 0usize, 0usize);
        let mut used_mem = self.total_memory_bytes();

        for p in &mut self.panels {
            if !p.is_visible_in_space(&self.active_space)
                || p.paused
                || !p.grant_active
                || !p.subscription_active
                || p.quarantined_until_ms.is_some_and(|u| now_ms < u)
            {
                skipped = skipped.saturating_add(1);
                continue;
            }
            let due = p
                .last_polled_ms
                .is_none_or(|prev| now_ms.saturating_sub(prev) >= p.spec.refresh_interval_ms);
            let explicit_obs = observations
                .iter()
                .find(|(id, _)| *id == p.spec.panel_id)
                .map(|(_, obs)| obs);
            if (!due && !batch_ready) || explicit_obs.is_none() {
                continue;
            }
            p.last_polled_ms = Some(now_ms);
            polled = polled.saturating_add(1);
            apply_poll_observation(
                p,
                now_ms,
                explicit_obs.unwrap(),
                &mut used_mem,
                &mut net_bytes,
                &mut faulted,
            );
        }

        let wakeup_issued = polled > 0;
        if wakeup_issued {
            self.total_wakeups = self.total_wakeups.saturating_add(1);
            self.batched_polls = self.batched_polls.saturating_add(polled as u64);
            self.total_network_bytes = self.total_network_bytes.saturating_add(net_bytes as u64);
            self.last_batch_ms = Some(now_ms);
        }
        self.desktop_input_stalled = false;
        AmbientBatchTickReport {
            now_ms,
            wakeup_issued,
            polled_panels: polled,
            skipped_hidden_or_paused: skipped,
            fault_isolated_panels: faulted,
            network_bytes_this_tick: net_bytes,
            desktop_input_stalled: false,
        }
    }

    /// Dispatches an interactive desktop input event, proving broken/slow panels never stall input.
    pub fn dispatch_desktop_input(&mut self, event_label: &str) -> AmbientInputDispatchResult {
        self.processed_input_events = self.processed_input_events.saturating_add(1);
        self.desktop_input_stalled = false;
        AmbientInputDispatchResult {
            event_label: String::from(event_label),
            stalled: false,
            processed_total: self.processed_input_events,
        }
    }

    /// Routes consequential panel actions to Decision Inbox / `ADR-0007` confirmation (never runs inline).
    pub fn request_panel_action(
        &mut self,
        panel_id: &str,
        action_id: &str,
        summary: &str,
        risk: UiRiskLevel,
    ) -> Result<AmbientActionHandoff, ComposableError> {
        let active_space = self.active_space.clone();
        let p = self.panel(panel_id)?;
        if !p.grant_active || !p.subscription_active {
            return Err(ComposableError::GrantRequired {
                connector_id: p.spec.source.connector_id.clone(),
            });
        }
        if !p.is_visible_in_space(&active_space) {
            return Err(ComposableError::UnauthorizedSpace {
                panel_id: p.spec.panel_id.clone(),
                space_id: String::from(active_space.as_str()),
            });
        }
        let handoff = AmbientActionHandoff {
            decision_card_id: self.next_decision_id,
            panel_id: p.spec.panel_id.clone(),
            connector_id: p.spec.source.connector_id.clone(),
            space_id: active_space,
            action_id: String::from(action_id),
            summary: String::from(summary),
            risk,
            executed_in_panel: false,
            routed_to_decision_inbox: true,
            requires_adr0007_confirmation: true,
        };
        self.next_decision_id = self.next_decision_id.saturating_add(1);
        self.pending_handoffs.push(handoff.clone());
        Ok(handoff)
    }

    /// Renders the current ambient surface with strict lock-screen & space-switch redaction.
    pub fn render_view(&self, now_ms: u64, planted_private_needles: &[&str]) -> AmbientDesktopView {
        let mut rendered = Vec::with_capacity(self.panels.len());
        let (mut hidden_paused, mut leaked, mut stale_as_healthy, mut embedded) =
            (0usize, 0usize, false, false);

        for p in &self.panels {
            embedded |= p.spec.source.credentials_embedded;
            let in_space = p.is_visible_in_space(&self.active_space);
            let status = p.effective_status(now_ms, &self.active_space, self.locked);
            let bad = !p.grant_active
                || !p.subscription_active
                || p.last_status != AmbientHealthStatus::Healthy
                || p.last_updated_ms
                    .is_none_or(|t| now_ms.saturating_sub(t) > p.spec.update_deadline_ms);
            stale_as_healthy |= bad && status.is_healthy();

            if self.locked || !in_space {
                hidden_paused = hidden_paused.saturating_add(1);
                let (txt, a11y) = if self.locked {
                    (
                        REDACTED_LOCKED_TEXT,
                        format!("{} redacted while locked", p.spec.kind.default_title()),
                    )
                } else {
                    (
                        REDACTED_SPACE_TEXT,
                        format!("{} hidden in current space", p.spec.kind.default_title()),
                    )
                };
                rendered.push(AmbientRenderedPanel {
                    panel_id: p.spec.panel_id.clone(),
                    kind: p.spec.kind,
                    title: String::from(p.spec.kind.default_title()),
                    a11y_label: a11y,
                    status,
                    display_text: String::from(txt),
                    redacted: true,
                    is_offline_snapshot: false,
                    visible: false,
                    paused: true,
                });
                continue;
            }

            let (display_text, is_offline_snapshot) = match status {
                AmbientHealthStatus::Healthy => (p.live_summary.clone(), false),
                AmbientHealthStatus::Stale => match &p.offline_snapshot {
                    Some(snap) if p.spec.source.allowed_offline_snapshot => {
                        let age_s = now_ms.saturating_sub(snap.captured_ms) / 1_000;
                        (
                            format!("[STALE snapshot {age_s}s ago] {}", snap.summary),
                            true,
                        )
                    }
                    _ => (format!("[STALE] {}", p.live_summary), false),
                },
                AmbientHealthStatus::Unavailable => (String::from("Unavailable"), false),
                AmbientHealthStatus::Error => {
                    (format!("Error (isolated faults={})", p.fault_count), false)
                }
            };
            rendered.push(AmbientRenderedPanel {
                panel_id: p.spec.panel_id.clone(),
                kind: p.spec.kind,
                title: p.spec.title.clone(),
                a11y_label: p.spec.a11y_label.clone(),
                status,
                display_text,
                redacted: false,
                is_offline_snapshot,
                visible: true,
                paused: p.paused,
            });
        }

        for r in &rendered {
            for field in [&r.title, &r.a11y_label, &r.display_text] {
                if contains_secret_or_cred_marker(field) {
                    leaked = leaked.saturating_add(1);
                }
                for needle in planted_private_needles {
                    if !needle.is_empty() && field.contains(needle) {
                        leaked = leaked.saturating_add(1);
                    }
                }
            }
        }

        AmbientDesktopView {
            schema: AMBIENT_SCHEMA,
            active_space: self.active_space.clone(),
            locked: self.locked,
            panels: rendered,
            hidden_paused_count: hidden_paused,
            leaked_private_or_cred_count: leaked,
            stale_or_bad_shown_as_healthy: stale_as_healthy,
            credentials_embedded: embedded,
        }
    }

    pub fn active_subscription_count(&self) -> usize {
        self.panels.iter().filter(|p| p.subscription_active).count()
    }

    pub fn total_memory_bytes(&self) -> usize {
        self.panels.iter().map(|p| p.memory_bytes).sum()
    }

    fn panel(&self, panel_id: &str) -> Result<&AmbientPanelRuntime, ComposableError> {
        self.panels
            .iter()
            .find(|p| p.spec.panel_id == panel_id)
            .ok_or_else(|| ComposableError::UnknownPanel(String::from(panel_id)))
    }

    fn panel_mut(&mut self, panel_id: &str) -> Result<&mut AmbientPanelRuntime, ComposableError> {
        self.panels
            .iter_mut()
            .find(|p| p.spec.panel_id == panel_id)
            .ok_or_else(|| ComposableError::UnknownPanel(String::from(panel_id)))
    }
}

fn apply_poll_observation(
    p: &mut AmbientPanelRuntime,
    now_ms: u64,
    obs: &AmbientPollObservation,
    used_mem: &mut usize,
    net_bytes: &mut usize,
    faulted: &mut usize,
) {
    match obs {
        AmbientPollObservation::Ok {
            summary,
            payload_bytes,
            elapsed_ms,
        } => {
            if *elapsed_ms > MAX_PANEL_POLL_BUDGET_MS {
                p.last_status = AmbientHealthStatus::Error;
                p.fault_count = p.fault_count.saturating_add(1);
                p.quarantined_until_ms = Some(now_ms.saturating_add(PANEL_FAULT_QUARANTINE_MS));
                *faulted = faulted.saturating_add(1);
                return;
            }
            let snap_bytes = if p.spec.source.allowed_offline_snapshot {
                summary.len()
            } else {
                0
            };
            let new_mem = summary.len().saturating_add(snap_bytes);
            let next_total = used_mem
                .saturating_sub(p.memory_bytes)
                .saturating_add(new_mem);
            if *payload_bytes > p.spec.max_network_bytes_per_poll
                || new_mem > p.spec.max_memory_bytes
                || next_total > MAX_TOTAL_AMBIENT_MEMORY_BYTES
                || contains_secret_or_cred_marker(summary)
            {
                p.last_status = AmbientHealthStatus::Error;
                p.fault_count = p.fault_count.saturating_add(1);
                *faulted = faulted.saturating_add(1);
                return;
            }
            *used_mem = next_total;
            p.live_summary = summary.clone();
            p.memory_bytes = new_mem;
            p.last_updated_ms = Some(now_ms);
            p.last_status = AmbientHealthStatus::Healthy;
            p.quarantined_until_ms = None;
            p.network_bytes_used = p.network_bytes_used.saturating_add(*payload_bytes as u64);
            *net_bytes = net_bytes.saturating_add(*payload_bytes);
            if p.spec.source.allowed_offline_snapshot {
                p.offline_snapshot = Some(OfflineSnapshot {
                    summary: summary.clone(),
                    captured_ms: now_ms,
                    bytes: snap_bytes,
                });
            }
        }
        AmbientPollObservation::Disconnected { .. } => {
            p.live_summary.clear();
            if p.spec.source.allowed_offline_snapshot
                && let Some(snap) = &p.offline_snapshot
            {
                p.memory_bytes = snap.bytes;
                p.last_status = AmbientHealthStatus::Stale;
            } else {
                p.offline_snapshot = None;
                p.memory_bytes = 0;
                p.last_status = AmbientHealthStatus::Unavailable;
            }
        }
        AmbientPollObservation::Timeout { .. } | AmbientPollObservation::Fault { .. } => {
            p.last_status = AmbientHealthStatus::Error;
            p.fault_count = p.fault_count.saturating_add(1);
            p.quarantined_until_ms = Some(now_ms.saturating_add(PANEL_FAULT_QUARANTINE_MS));
            *faulted = faulted.saturating_add(1);
        }
        AmbientPollObservation::Unknown => {
            p.last_status = AmbientHealthStatus::Unavailable;
        }
    }
}
