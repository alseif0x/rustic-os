// SPDX-License-Identifier: Apache-2.0
//! Live `RBus` state polling, selection tracking, and scroll navigation for the
//! Aurora Forge **Agents** app (`/bin/approvals.elf`).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, Value};
use rustic_sdk::ui_kit::{
    ShellThemeSnapshot, TextFieldState, ThemePack, parse_shell_config, query_shell_config_request,
};

use super::continuum_view::ContinuumUiState;
use super::diff::{ActiveDiffView, visible_diff_rows_for_height};
use super::model::{
    APPROVAL_SHOW_CHUNK_BYTES, AgentSessionItem, AgentsTab, AppFirewallRow, AppendChunkOutcome,
    ApprovalItem, AuditRow, AuditVerifyStatus, MAX_APPROVAL_CONTENT_BYTES, MissionItem,
    OrphanBranchItem, PermSubview, PolicyRuleItem, PolicyStatus, RunItem, RunOutputView,
    SubjectGrants,
};
use super::render_security::wrap_full_content_lines;
use super::trust_center::TrustCenterUiState;
use super::trusted::{PendingTrustedPrompt, STATUS_AWAITING_TRUSTED_PROMPT};
use super::{GuardBus, MAX_VISIBLE_AUDIT, MAX_VISIBLE_FW, MAX_VISIBLE_SNAPS, MAX_VISIBLE_SUBJECTS};

pub(super) const FEEDBACK_PRESETS: [&str; 3] = [
    "Fix failing tests before merge",
    "Keep changes strictly within requested scope",
    "Add unit tests for edge cases",
];

pub(super) struct GuardState {
    pub(super) client_w: u32,
    pub(super) client_h: u32,
    pub(super) last_tick: u64,
    pub(super) tab: AgentsTab,
    pub(super) perm_subview: PermSubview,

    // Left rail: Agent Sessions & Missions
    pub(super) sessions: Vec<AgentSessionItem>,
    pub(super) session_offset: usize,
    pub(super) selected_session_id: Option<u64>,
    pub(super) paused_sessions: Vec<u64>,

    pub(super) missions: Vec<MissionItem>,
    pub(super) mission_offset: usize,
    pub(super) selected_mission_id: Option<u64>,
    pub(super) orphans: Vec<OrphanBranchItem>,

    // Changes tab
    pub(super) active_diff: Option<ActiveDiffView>,
    pub(super) request_changes_open: bool,
    pub(super) feedback_note: String,
    pub(super) feedback_field: TextFieldState,
    pub(super) feedback_focused: bool,
    pub(super) window_focused: bool,
    pub(super) pending_focus_request: Option<u64>,

    // Runs tab
    pub(super) runs: Vec<RunItem>,
    pub(super) run_offset: usize,
    pub(super) run_filter_mission: bool,
    pub(super) selected_run_id: Option<u64>,
    pub(super) run_output: Option<RunOutputView>,

    // Permissions tab (Approvals + Grants + Policy + Firewall)
    pub(super) items: Vec<ApprovalItem>,
    pub(super) approval_offset: usize,
    pub(super) selected_approval_id: Option<u64>,
    pub(super) selected_approval_detail: Option<ApprovalItem>,
    pub(super) approval_content_scroll: usize,
    pub(super) policy_status: PolicyStatus,
    pub(super) subjects: Vec<SubjectGrants>,
    pub(super) fw_rows: Vec<AppFirewallRow>,
    pub(super) fw_total_allowed: u64,
    pub(super) fw_total_blocked: u64,
    pub(super) trust_center: TrustCenterUiState,
    pub(super) continuum: ContinuumUiState,

    // Compositor Trusted System Prompt (P1 #8)
    pub(super) pending_trusted: Option<PendingTrustedPrompt>,

    // History tab (Mission history + Snapshots + Chained Audit)
    pub(super) snapshots: Vec<String>,
    pub(super) audit_rows: Vec<AuditRow>,
    pub(super) audit_verify: AuditVerifyStatus,
    pub(super) diff_summary: String,

    // Footer & appearance
    pub(super) status_line: String,
    pub(super) decisions: usize,
    pub(super) theme: ShellThemeSnapshot,
}

impl GuardState {
    pub(super) fn new(client_w: u32, client_h: u32) -> Self {
        Self {
            client_w,
            client_h,
            last_tick: 0,
            tab: AgentsTab::Changes,
            perm_subview: PermSubview::Grants,
            sessions: Vec::new(),
            session_offset: 0,
            selected_session_id: None,
            paused_sessions: Vec::new(),
            missions: Vec::new(),
            mission_offset: 0,
            selected_mission_id: None,
            orphans: Vec::new(),
            active_diff: None,
            request_changes_open: false,
            feedback_note: String::new(),
            feedback_field: {
                let mut f = TextFieldState::new("Enter feedback note for agent...");
                f.max_len = 160;
                f
            },
            feedback_focused: false,
            window_focused: true,
            pending_focus_request: None,
            runs: Vec::new(),
            run_offset: 0,
            run_filter_mission: true,
            selected_run_id: None,
            run_output: None,
            items: Vec::new(),
            approval_offset: 0,
            selected_approval_id: None,
            selected_approval_detail: None,
            approval_content_scroll: 0,
            policy_status: PolicyStatus::default(),
            subjects: Vec::new(),
            fw_rows: Vec::new(),
            fw_total_allowed: 0,
            fw_total_blocked: 0,
            trust_center: TrustCenterUiState::default(),
            continuum: ContinuumUiState::default(),
            pending_trusted: None,
            snapshots: Vec::new(),
            audit_rows: Vec::new(),
            audit_verify: AuditVerifyStatus::Unchecked,
            diff_summary: String::from("Select a mission or snapshot to inspect diffs and history"),
            status_line: String::from("Monitoring agent sessions, missions, runs & approvals"),
            decisions: 0,
            theme: ShellThemeSnapshot::default(),
        }
    }

    pub(super) fn set_feedback_note(&mut self, text: &str) {
        self.feedback_field.set_text(text);
        self.feedback_note = self.feedback_field.text.clone();
    }

    pub(super) fn sync_feedback_focus(&mut self) {
        self.feedback_field.focused =
            self.window_focused && self.request_changes_open && self.feedback_focused;
        if !self.feedback_field.focused {
            self.feedback_field.anchor = None;
        }
    }

    pub(super) fn sync_theme(&mut self, bus: &mut impl GuardBus) -> bool {
        let mut next = ShellThemeSnapshot::default();
        let mut got_theme_from_shell = false;
        if let Ok(resp) = bus.call(&query_shell_config_request())
            && resp.status.is_ok()
        {
            got_theme_from_shell = resp.payload.get("theme").and_then(Value::as_str).is_some()
                || resp
                    .payload
                    .get("theme_pack")
                    .and_then(Value::as_str)
                    .is_some();
            next = parse_shell_config(&resp.payload);
        }
        if !got_theme_from_shell
            && let Ok(resp) = bus.call(&CallRequest {
                service: String::from("ui"),
                action: String::from("theme"),
                resource: String::from("service:ui"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            })
            && resp.status.is_ok()
            && let Some(t) = resp.payload.get("theme").and_then(Value::as_str)
        {
            next.dark = !t.eq_ignore_ascii_case("light");
            next.theme_pack = if next.dark {
                if matches!(next.theme_pack, ThemePack::Alabaster) {
                    ThemePack::Obsidian
                } else {
                    next.theme_pack
                }
            } else {
                ThemePack::Alabaster
            };
            got_theme_from_shell = true;
        }
        if !got_theme_from_shell
            && let Ok(resp) = bus.call(&CallRequest {
                service: String::from("session"),
                action: String::from("status"),
                resource: String::from("service:session"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            })
            && resp.status.is_ok()
            && let Some(t) = resp.payload.get("theme").and_then(Value::as_str)
        {
            next.dark = !t.eq_ignore_ascii_case("light");
            next.theme_pack = if next.dark {
                if matches!(next.theme_pack, ThemePack::Alabaster) {
                    ThemePack::Obsidian
                } else {
                    next.theme_pack
                }
            } else {
                ThemePack::Alabaster
            };
        }
        if next != self.theme {
            self.theme = next;
            true
        } else {
            false
        }
    }

    pub(super) fn refresh(&mut self, bus: &mut impl GuardBus) {
        self.last_tick = bus.clock_ticks();
        self.refresh_sessions(bus);
        self.refresh_missions(bus);
        self.refresh_approvals(bus);
        self.refresh_runs(bus);
        self.refresh_policy(bus);
        self.refresh_snapshots(bus);
        self.refresh_audit_and_grants(bus);
        self.refresh_app_firewall(bus);
        self.refresh_trust_center(bus);
        if self.tab == AgentsTab::Objectives {
            self.refresh_continuum(bus);
        }

        if let Some(mid) = self.selected_mission_id {
            let mission_meta = self.missions.iter().find(|m| m.id == mid);
            let diff_stale = match (&self.active_diff, mission_meta) {
                (None, _) => true,
                (Some(d), _) if d.mission_id != mid => true,
                (Some(d), Some(m)) => {
                    d.state != m.state
                        || d.review_digest != m.review_digest
                        || d.conflicts != m.conflicts
                }
                (Some(_), None) => true,
            };
            if diff_stale {
                // Immediately invalidate any stale displayed diff so a failed re-fetch can NEVER
                // leave a stale digest mergeable on screen (P1 #4).
                if let Some(ref d) = self.active_diff
                    && (d.mission_id != mid
                        || mission_meta.is_none_or(|m| {
                            d.state != m.state || d.review_digest != m.review_digest
                        }))
                {
                    self.active_diff = None;
                }
                let _ = self.load_mission_diff(mid, bus);
            }
        }
        if let Some(rid) = self.selected_run_id {
            let need_out = self.run_output.as_ref().is_none_or(|o| o.run_id != rid)
                || self
                    .runs
                    .iter()
                    .find(|r| r.id == rid)
                    .is_some_and(RunItem::is_active);
            if need_out {
                let _ = self.load_run_output(rid, bus);
            }
        }
        if let Some(aid) = self.selected_approval_id {
            let list_item = self.items.iter().find(|a| a.id == aid);
            let keep_loaded = match (&self.selected_approval_detail, list_item) {
                (Some(det), Some(item)) => {
                    det.id == aid
                        && det.detail_loaded
                        && (det.request_digest.is_empty()
                            || item.request_digest.is_empty()
                            || det.request_digest == item.request_digest)
                }
                _ => false,
            };
            if keep_loaded {
                if let (Some(det), Some(item)) = (&mut self.selected_approval_detail, list_item) {
                    det.state = item.state.clone();
                    det.status = item.status.clone();
                    det.expires_tick = item.expires_tick;
                    det.mission_id = item.mission_id.or(det.mission_id);
                }
            } else {
                let _ = self.load_approval_detail(aid, bus);
            }
        }
        self.update_idle_status_line();
    }

    pub(super) fn update_idle_status_line(&mut self) {
        if self.pending_trusted.is_some() {
            self.status_line = String::from(STATUS_AWAITING_TRUSTED_PROMPT);
            return;
        }
        let pending_cnt = self.pending_approval_count();
        let active_sessions = self
            .sessions
            .iter()
            .filter(|s| s.state == "active" || s.state == "stopping")
            .count();
        let active_m = self.active_missions().len();
        self.status_line = match self.tab {
            AgentsTab::Changes => {
                if !self.orphans.is_empty() {
                    format!(
                        "{active_sessions} active sessions | {} missions ({active_m} active, {} orphan branches)",
                        self.missions.len(),
                        self.orphans.len()
                    )
                } else {
                    format!(
                        "{active_sessions} active sessions | {} missions ({active_m} active) | {pending_cnt} pending",
                        self.missions.len()
                    )
                }
            }
            AgentsTab::Runs => {
                let active_r = self.runs.iter().filter(|r| r.is_active()).count();
                format!(
                    "Isolated Runs: {} shown ({active_r} active) | filter={}",
                    self.runs.len(),
                    if self.run_filter_mission {
                        "selected_mission"
                    } else {
                        "all_missions"
                    }
                )
            }
            AgentsTab::Permissions => format!(
                "{pending_cnt} pending approvals | policy={} ({} rules) | fw ok={} blk={}",
                self.policy_status.status,
                self.policy_status.rule_count,
                self.fw_total_allowed,
                self.fw_total_blocked
            ),
            AgentsTab::History => format!(
                "{} completed missions | {} snapshots | {} audit entries",
                self.historical_missions().len(),
                self.snapshots.len(),
                self.audit_rows.len()
            ),
            AgentsTab::Objectives => self.continuum.status_summary(),
            AgentsTab::Ecosystem => format!(
                "Ecosystem: {} sessions | {} missions | {pending_cnt} pending approvals",
                self.sessions.len(),
                self.missions.len()
            ),
        };
    }

    pub(super) fn pending_approval_count(&self) -> usize {
        self.items.iter().filter(|i| i.is_pending()).count()
    }

    pub(super) fn active_missions(&self) -> Vec<&MissionItem> {
        self.missions
            .iter()
            .filter(|m| m.state == "open" || m.state == "submitted")
            .collect()
    }

    pub(super) fn historical_missions(&self) -> Vec<&MissionItem> {
        self.missions
            .iter()
            .filter(|m| {
                matches!(
                    m.state.as_str(),
                    "merged" | "undone" | "discarded" | "abandoned"
                )
            })
            .collect()
    }

    pub(super) fn selected_session(&self) -> Option<&AgentSessionItem> {
        self.selected_session_id
            .and_then(|id| self.sessions.iter().find(|s| s.id == id))
    }

    pub(super) fn selected_mission(&self) -> Option<&MissionItem> {
        self.selected_mission_id
            .and_then(|id| self.missions.iter().find(|m| m.id == id))
    }

    /// Returns `true` strictly when `m` is `Submitted` and `self.active_diff` is loaded for
    /// that exact mission with a non-empty `review_digest` matching the mission list (`P1 #4`).
    pub(super) fn can_merge_selected_mission(&self, m: &MissionItem) -> bool {
        if m.state != "submitted" {
            return false;
        }
        let Some(ref diff) = self.active_diff else {
            return false;
        };
        diff.mission_id == m.id
            && diff.state == "submitted"
            && !diff.review_digest.is_empty()
            && (m.review_digest.is_empty() || diff.review_digest == m.review_digest)
    }

    pub(super) fn selected_run(&self) -> Option<&RunItem> {
        self.selected_run_id
            .and_then(|id| self.runs.iter().find(|r| r.id == id))
    }

    pub(super) fn selected_approval(&self) -> Option<&ApprovalItem> {
        if let Some(ref detail) = self.selected_approval_detail
            && Some(detail.id) == self.selected_approval_id
        {
            return Some(detail);
        }
        self.selected_approval_id
            .and_then(|id| self.items.iter().find(|a| a.id == id))
            .or_else(|| self.items.get(self.approval_offset))
    }

    pub(super) fn is_session_paused(&self, session_id: u64) -> bool {
        self.paused_sessions.contains(&session_id)
    }

    /// Resolves the best active mission ID for `For Mission` approval binding.
    pub(super) fn resolve_mission_for_approval(&self, ticket: &ApprovalItem) -> Option<u64> {
        if let Some(mid) = ticket.mission_id {
            return Some(mid);
        }
        if let Some(sid) = ticket.session_id
            && let Some(sess) = self.sessions.iter().find(|s| s.id == sid)
            && let Some(mid) = sess.active_mission_id
        {
            return Some(mid);
        }
        if let Some(sel) = self.selected_mission()
            && (sel.state == "open" || sel.state == "submitted")
        {
            return Some(sel.id);
        }
        self.active_missions().first().map(|m| m.id)
    }

    pub(super) fn refresh_sessions(&mut self, bus: &mut impl GuardBus) {
        let req = CallRequest {
            service: String::from("agent"),
            action: String::from("session_list"),
            resource: String::from("service:agent"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let Ok(resp) = bus.call(&req) else {
            return;
        };
        if resp.status.is_err() {
            return;
        }
        let mut parsed = Vec::new();
        if let Some(list) = resp.payload.get("sessions").and_then(Value::as_list) {
            for item in list {
                if let Some(s) = AgentSessionItem::from_value(item) {
                    parsed.push(s);
                }
            }
        }
        // Active & stopping sessions first, then historical (newest first in each group).
        parsed.sort_by(|a, b| {
            let rank = |st: &str| match st {
                "active" => 0u8,
                "paused" => 1u8,
                "stopping" => 2u8,
                "stopped" => 3u8,
                _ => 4u8,
            };
            rank(&a.state).cmp(&rank(&b.state)).then(b.id.cmp(&a.id))
        });
        // Prune paused markers for sessions that transitioned out of active.
        self.paused_sessions.retain(|sid| {
            parsed
                .iter()
                .any(|s| s.id == *sid && matches!(s.state.as_str(), "active" | "paused"))
        });
        self.sessions = parsed;
        if self.sessions.is_empty() {
            self.session_offset = 0;
            self.selected_session_id = None;
        } else {
            if self.session_offset >= self.sessions.len() {
                self.session_offset = self.sessions.len() - 1;
            }
            let still_valid = self
                .selected_session_id
                .is_some_and(|id| self.sessions.iter().any(|s| s.id == id));
            if !still_valid {
                self.selected_session_id = self.sessions.first().map(|s| s.id);
            }
        }
    }

    pub(super) fn refresh_missions(&mut self, bus: &mut impl GuardBus) {
        let req = CallRequest {
            service: String::from("mission"),
            action: String::from("list"),
            resource: String::from("service:mission"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let Ok(resp) = bus.call(&req) else {
            return;
        };
        if resp.status.is_err() {
            return;
        }
        let mut parsed = Vec::new();
        if let Some(list) = resp.payload.get("missions").and_then(Value::as_list) {
            for item in list.iter().rev() {
                let id = item.get("mission_id").and_then(Value::as_u64).unwrap_or(0);
                if id == 0 {
                    continue;
                }
                let state =
                    String::from(item.get("state").and_then(Value::as_str).unwrap_or("open"));
                let undo_available = item
                    .get("undo_available")
                    .and_then(Value::as_bool)
                    .unwrap_or(state == "merged");
                parsed.push(MissionItem {
                    id,
                    title: String::from(
                        item.get("name")
                            .or_else(|| item.get("title"))
                            .and_then(Value::as_str)
                            .unwrap_or("?"),
                    ),
                    scope: String::from(
                        item.get("scope").and_then(Value::as_str).unwrap_or("/work"),
                    ),
                    display_branch: String::from(
                        item.get("display_branch")
                            .and_then(Value::as_str)
                            .unwrap_or("mission/?"),
                    ),
                    subject_pid: item.get("subject_pid").and_then(Value::as_u64).unwrap_or(0),
                    session_id: item
                        .get("session_id")
                        .and_then(Value::as_u64)
                        .filter(|&s| s > 0),
                    state,
                    review_digest: String::from(
                        item.get("review_digest")
                            .and_then(Value::as_str)
                            .unwrap_or(""),
                    ),
                    comment: String::from(
                        item.get("comment").and_then(Value::as_str).unwrap_or(""),
                    ),
                    steps_used: item.get("steps_used").and_then(Value::as_u64).unwrap_or(0),
                    max_steps: item.get("max_steps").and_then(Value::as_u64).unwrap_or(0),
                    changes: item.get("changes").and_then(Value::as_u64).unwrap_or(0),
                    conflicts: item.get("conflicts").and_then(Value::as_u64).unwrap_or(0),
                    egress_policy: String::from(
                        item.get("egress_policy")
                            .and_then(Value::as_str)
                            .unwrap_or("deny"),
                    ),
                    active_grants: item
                        .get("active_grants")
                        .and_then(Value::as_u64)
                        .unwrap_or(0),
                    reconcile_status: String::from(
                        item.get("reconcile_status")
                            .and_then(Value::as_str)
                            .unwrap_or("ok"),
                    ),
                    reconcile_note: String::from(
                        item.get("reconcile_note")
                            .and_then(Value::as_str)
                            .unwrap_or(""),
                    ),
                    undo_available,
                });
            }
        }
        // Prioritize submitted/open/suspended missions ahead of terminal history, newest first.
        parsed.sort_by(|a, b| {
            let rank = |st: &str| match st {
                "submitted" => 0u8,
                "open" => 1u8,
                "suspended" => 2u8,
                "merged" => 3u8,
                _ => 4u8,
            };
            rank(&a.state).cmp(&rank(&b.state)).then(b.id.cmp(&a.id))
        });
        parsed.truncate(32);

        let mut orphans = Vec::new();
        if let Some(list) = resp.payload.get("orphans").and_then(Value::as_list) {
            for item in list {
                orphans.push(OrphanBranchItem {
                    branch_id: item.get("branch_id").and_then(Value::as_u64).unwrap_or(0),
                    scope: String::from(
                        item.get("scope").and_then(Value::as_str).unwrap_or("/work"),
                    ),
                    state: String::from(
                        item.get("state").and_then(Value::as_str).unwrap_or("open"),
                    ),
                });
            }
        }
        self.orphans = orphans;
        self.missions = parsed;

        if self.missions.is_empty() {
            self.mission_offset = 0;
            self.selected_mission_id = None;
            self.active_diff = None;
        } else {
            if self.mission_offset >= self.missions.len() {
                self.mission_offset = self.missions.len() - 1;
            }
            let still_valid = self
                .selected_mission_id
                .is_some_and(|id| self.missions.iter().any(|m| m.id == id));
            if !still_valid {
                self.selected_mission_id = self.missions.first().map(|m| m.id);
            }
        }
    }

    pub(super) fn refresh_approvals(&mut self, bus: &mut impl GuardBus) {
        let req = CallRequest {
            service: String::from("approval"),
            action: String::from("list"),
            resource: String::from("service:approval"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let Ok(resp) = bus.call(&req) else {
            return;
        };
        if resp.status.is_err() {
            return;
        }
        let mut parsed = Vec::new();
        if let Some(entries) = resp.payload.get("entries").and_then(Value::as_list) {
            for entry in entries {
                if let Some(item) = ApprovalItem::from_value(entry) {
                    parsed.push(item);
                }
            }
        }
        // Strictly pending-first (oldest pending first), then closed history (newest first).
        parsed.sort_by(|a, b| match (a.is_pending(), b.is_pending()) {
            (true, false) => core::cmp::Ordering::Less,
            (false, true) => core::cmp::Ordering::Greater,
            (true, true) => a.id.cmp(&b.id),
            (false, false) => b.id.cmp(&a.id),
        });
        self.items = parsed;
        if self.items.is_empty() {
            self.approval_offset = 0;
            self.selected_approval_id = None;
            self.selected_approval_detail = None;
            self.approval_content_scroll = 0;
        } else {
            if self.approval_offset >= self.items.len() {
                self.approval_offset = self.items.len() - 1;
            }
            let still_valid = self
                .selected_approval_id
                .is_some_and(|id| self.items.iter().any(|a| a.id == id));
            if !still_valid {
                self.selected_approval_id = self.items.get(self.approval_offset).map(|a| a.id);
                self.approval_content_scroll = 0;
            }
        }
    }

    pub(super) fn load_approval_detail(&mut self, id: u64, bus: &mut impl GuardBus) -> bool {
        let req = CallRequest {
            service: String::from("approval"),
            action: String::from("show"),
            resource: String::from("service:approval"),
            args: vec![
                (String::from("id"), Value::U64(id)),
                (String::from("offset"), Value::U64(0)),
                (
                    String::from("max_bytes"),
                    Value::U64(APPROVAL_SHOW_CHUNK_BYTES),
                ),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                if let Some(mut detail) = ApprovalItem::from_value(&resp.payload) {
                    detail.detail_loaded = true;
                    self.selected_approval_detail = Some(detail);
                    return true;
                }
                self.selected_approval_detail = None;
                false
            }
            _ => {
                self.selected_approval_detail = None;
                false
            }
        }
    }

    /// Fetches the next paginated 8 KiB chunk of `approval.show` for `id`, appending onto
    /// `selected_approval_detail.full_content` up to `MAX_APPROVAL_CONTENT_BYTES` (256 KiB).
    pub(super) fn load_more_approval_content(&mut self, id: u64, bus: &mut impl GuardBus) -> bool {
        if self.selected_approval_id != Some(id) {
            self.approval_content_scroll = 0;
            self.selected_approval_id = Some(id);
        }
        let needs_initial = self
            .selected_approval_detail
            .as_ref()
            .is_none_or(|d| d.id != id || !d.detail_loaded);
        if needs_initial {
            if !self.load_approval_detail(id, bus) {
                self.status_line = format!("Failed to load approval content for ticket #{id}");
                return false;
            }
            if let Some(ref detail) = self.selected_approval_detail {
                if detail.truncated {
                    self.status_line = format!(
                        "Loaded {}/{} B for ticket #{id} (click Load More for rest)",
                        detail.loaded_bytes, detail.content_bytes
                    );
                } else {
                    self.status_line = format!(
                        "Loaded full approval content for ticket #{id} ({} B)",
                        detail.loaded_bytes
                    );
                }
            }
            return true;
        }

        let (already_complete, cap_reached, total_bytes, req_offset, req_max) = {
            let Some(ref detail) = self.selected_approval_detail else {
                return false;
            };
            let rem = MAX_APPROVAL_CONTENT_BYTES.saturating_sub(detail.full_content.len()) as u64;
            (
                !detail.truncated,
                detail.reached_inspection_cap(),
                detail.content_bytes,
                detail.next_offset,
                APPROVAL_SHOW_CHUNK_BYTES.min(rem),
            )
        };
        if already_complete {
            self.status_line =
                format!("Ticket #{id} approval content already fully loaded ({total_bytes} B)");
            return true;
        }
        if cap_reached || req_max == 0 {
            self.status_line = format!(
                "Approval payload exceeds 256 KiB inspection cap ({total_bytes} B total); approval blocked"
            );
            return false;
        }

        let req = CallRequest {
            service: String::from("approval"),
            action: String::from("show"),
            resource: String::from("service:approval"),
            args: vec![
                (String::from("id"), Value::U64(id)),
                (String::from("offset"), Value::U64(req_offset)),
                (String::from("max_bytes"), Value::U64(req_max)),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let Ok(resp) = bus.call(&req) else {
            self.status_line = format!("Failed to load more content for ticket #{id}");
            return false;
        };
        if resp.status.is_err() {
            self.status_line = format!("Failed to load more content for ticket #{id}");
            return false;
        }
        let outcome = {
            let Some(ref mut detail) = self.selected_approval_detail else {
                return false;
            };
            detail.append_show_chunk(req_offset, &resp.payload)
        };
        match outcome {
            AppendChunkOutcome::Complete => {
                let loaded = self
                    .selected_approval_detail
                    .as_ref()
                    .map_or(0, |d| d.loaded_bytes);
                self.status_line =
                    format!("Loaded full approval content for ticket #{id} ({loaded} B)");
                true
            }
            AppendChunkOutcome::MoreAvailable => {
                let (loaded, total) = self
                    .selected_approval_detail
                    .as_ref()
                    .map_or((0, 0), |d| (d.loaded_bytes, d.content_bytes));
                self.status_line = format!(
                    "Loaded {loaded}/{total} B for ticket #{id} (click Load More for rest)"
                );
                true
            }
            AppendChunkOutcome::CapReached => {
                let total = self
                    .selected_approval_detail
                    .as_ref()
                    .map_or(total_bytes, |d| d.content_bytes);
                self.status_line = format!(
                    "Approval payload exceeds 256 KiB inspection cap ({total} B total); approval blocked"
                );
                false
            }
            AppendChunkOutcome::Stalled => {
                let loaded = self
                    .selected_approval_detail
                    .as_ref()
                    .map_or(0, |d| d.loaded_bytes);
                self.status_line = format!(
                    "Approval payload stalled at {loaded} B for ticket #{id}; approval blocked"
                );
                false
            }
            AppendChunkOutcome::DigestMismatch => {
                let _ = self.load_approval_detail(id, bus);
                self.status_line = format!("Approval ticket #{id} changed; reloaded from start");
                false
            }
        }
    }

    pub(super) fn refresh_runs(&mut self, bus: &mut impl GuardBus) {
        let mut args = Vec::new();
        if self.run_filter_mission
            && let Some(mid) = self.selected_mission_id
        {
            args.push((String::from("mission_id"), Value::U64(mid)));
        }
        let req = CallRequest {
            service: String::from("run"),
            action: String::from("list"),
            resource: String::from("service:run"),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let Ok(resp) = bus.call(&req) else {
            return;
        };
        if resp.status.is_err() {
            return;
        }
        let mut parsed = Vec::new();
        if let Some(list) = resp.payload.get("runs").and_then(Value::as_list) {
            for item in list {
                if let Some(r) = RunItem::from_value(item) {
                    parsed.push(r);
                }
            }
        }
        // Active runs first, then most recent runs first.
        parsed.sort_by(|a, b| match (a.is_active(), b.is_active()) {
            (true, false) => core::cmp::Ordering::Less,
            (false, true) => core::cmp::Ordering::Greater,
            _ => b.id.cmp(&a.id),
        });
        self.runs = parsed;
        if self.runs.is_empty() {
            self.run_offset = 0;
            self.selected_run_id = None;
            self.run_output = None;
        } else {
            if self.run_offset >= self.runs.len() {
                self.run_offset = self.runs.len() - 1;
            }
            let still_valid = self
                .selected_run_id
                .is_some_and(|id| self.runs.iter().any(|r| r.id == id));
            if !still_valid {
                self.selected_run_id = self.runs.first().map(|r| r.id);
            }
        }
    }

    pub(super) fn load_run_output(&mut self, run_id: u64, bus: &mut impl GuardBus) -> bool {
        let req = CallRequest {
            service: String::from("run"),
            action: String::from("output"),
            resource: String::from("service:run"),
            args: vec![
                (String::from("run_id"), Value::U64(run_id)),
                (String::from("offset"), Value::U64(0)),
                (String::from("max_bytes"), Value::U64(16_384)),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                let prev_scroll = self
                    .run_output
                    .as_ref()
                    .filter(|o| o.run_id == run_id)
                    .map_or(0, |o| o.scroll_offset);
                let mut view = RunOutputView::from_payload(run_id, &resp.payload);
                let max_off = view.lines.len().saturating_sub(1);
                view.scroll_offset = prev_scroll.min(max_off);
                self.run_output = Some(view);
                true
            }
            _ => false,
        }
    }

    pub(super) fn load_mission_diff(&mut self, mission_id: u64, bus: &mut impl GuardBus) -> bool {
        let req = CallRequest {
            service: String::from("mission"),
            action: String::from("diff"),
            resource: String::from("service:mission"),
            args: vec![(String::from("mission_id"), Value::U64(mission_id))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                let prev_same = self
                    .active_diff
                    .as_ref()
                    .filter(|d| d.mission_id == mission_id);
                let prev_digest = prev_same
                    .map(|d| d.review_digest.clone())
                    .unwrap_or_default();
                let prev_file = prev_same.map_or(0, |d| d.selected_file);
                let prev_scroll = prev_same.map_or(0, |d| d.scroll_offset);
                let mut view = ActiveDiffView::parse_payload(&resp.payload);
                if !prev_digest.is_empty()
                    && view.review_digest == prev_digest
                    && prev_file < view.files.len()
                {
                    view.selected_file = prev_file;
                    view.scroll_offset = prev_scroll;
                    view.clamp_scroll(self.estimated_diff_visible_rows());
                }
                self.diff_summary = view.summary_text();
                self.active_diff = Some(view);
                true
            }
            _ => {
                if self
                    .active_diff
                    .as_ref()
                    .is_some_and(|d| d.mission_id == mission_id)
                {
                    self.active_diff = None;
                }
                self.status_line = format!("Failed to load diff for mission #{mission_id}");
                false
            }
        }
    }

    pub(super) fn refresh_policy(&mut self, bus: &mut impl GuardBus) {
        let req = CallRequest {
            service: String::from("agent"),
            action: String::from("policy_show"),
            resource: String::from("service:agent"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let Ok(resp) = bus.call(&req) else {
            return;
        };
        if resp.status.is_err() {
            return;
        }
        let status = String::from(
            resp.payload
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("unknown"),
        );
        let rule_count = resp
            .payload
            .get("rule_count")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let error_code = String::from(
            resp.payload
                .get("error_code")
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        let error = String::from(
            resp.payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        let mut rules = Vec::new();
        if let Some(list) = resp.payload.get("rules").and_then(Value::as_list) {
            for r in list.iter().take(8) {
                rules.push(PolicyRuleItem {
                    label: String::from(r.get("label").and_then(Value::as_str).unwrap_or("")),
                    agent: String::from(r.get("agent").and_then(Value::as_str).unwrap_or("*")),
                    kind: String::from(r.get("kind").and_then(Value::as_str).unwrap_or("*")),
                    scope: String::from(r.get("scope").and_then(Value::as_str).unwrap_or("?")),
                    actions: String::from(r.get("actions").and_then(Value::as_str).unwrap_or("")),
                    confirmation: String::from(
                        r.get("confirmation")
                            .and_then(Value::as_str)
                            .unwrap_or("none"),
                    ),
                    max_ttl_ms: r.get("max_ttl_ms").and_then(Value::as_u64).unwrap_or(0),
                });
            }
        }
        self.policy_status = PolicyStatus {
            status,
            rule_count,
            error_code,
            error,
            rules,
        };
    }

    pub(super) fn refresh_app_firewall(&mut self, bus: &mut impl GuardBus) {
        let req = CallRequest {
            service: String::from("net"),
            action: String::from("list_app_policies"),
            resource: String::from("service:net"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let Ok(resp) = bus.call(&req) else {
            return;
        };
        if resp.status.is_err() {
            return;
        }
        self.fw_total_allowed = resp
            .payload
            .get("total_allowed")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        self.fw_total_blocked = resp
            .payload
            .get("total_blocked")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let mut rows = Vec::new();
        if let Some(list) = resp.payload.get("policies").and_then(Value::as_list) {
            for item in list.iter().take(MAX_VISIBLE_FW) {
                rows.push(AppFirewallRow {
                    target: String::from(item.get("target").and_then(Value::as_str).unwrap_or("?")),
                    kind: String::from(item.get("kind").and_then(Value::as_str).unwrap_or("role")),
                    policy: String::from(
                        item.get("policy").and_then(Value::as_str).unwrap_or("deny"),
                    ),
                    host: String::from(item.get("host").and_then(Value::as_str).unwrap_or("")),
                    port: item.get("port").and_then(Value::as_u64).unwrap_or(0),
                    allowed: item.get("allowed").and_then(Value::as_u64).unwrap_or(0),
                    blocked: item.get("blocked").and_then(Value::as_u64).unwrap_or(0),
                });
            }
        }
        self.fw_rows = rows;
    }

    pub(super) fn refresh_audit_and_grants(&mut self, bus: &mut impl GuardBus) {
        let grants_req = CallRequest {
            service: String::from("audit"),
            action: String::from("grants"),
            resource: String::from("audit"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        if let Ok(resp) = bus.call(&grants_req)
            && resp.status.is_ok()
            && let Some(list) = resp.payload.get("grants").and_then(Value::as_list)
        {
            let mut grouped: Vec<(u64, usize, Vec<String>)> = Vec::new();
            for item in list {
                if item.get("revoked").and_then(Value::as_bool) == Some(true) {
                    continue;
                }
                let pid = item.get("pid").and_then(Value::as_u64).unwrap_or(0);
                if pid == 0 {
                    continue;
                }
                let scope = item.get("scope").and_then(Value::as_str).unwrap_or("?");
                if let Some(entry) = grouped.iter_mut().find(|(p, _, _)| *p == pid) {
                    entry.1 += 1;
                    if !entry.2.iter().any(|s| s == scope) && entry.2.len() < 3 {
                        entry.2.push(String::from(scope));
                    }
                } else {
                    grouped.push((pid, 1, vec![String::from(scope)]));
                }
            }
            grouped.sort_by_key(|a| core::cmp::Reverse(a.0));
            self.subjects = grouped
                .into_iter()
                .take(MAX_VISIBLE_SUBJECTS)
                .map(|(pid, grant_count, scopes)| SubjectGrants {
                    pid,
                    grant_count,
                    scopes: scopes.join(", "),
                })
                .collect();
        }

        let tail_req = CallRequest {
            service: String::from("audit"),
            action: String::from("tail"),
            resource: String::from("audit"),
            args: vec![(String::from("limit"), Value::U64(MAX_VISIBLE_AUDIT as u64))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        if let Ok(resp) = bus.call(&tail_req)
            && resp.status.is_ok()
            && let Some(entries) = resp.payload.get("entries").and_then(Value::as_list)
        {
            let mut rows = Vec::new();
            for entry in entries.iter().rev().take(MAX_VISIBLE_AUDIT) {
                rows.push(AuditRow {
                    seq: entry.get("seq").and_then(Value::as_u64).unwrap_or(0),
                    pid: entry.get("pid").and_then(Value::as_u64).unwrap_or(0),
                    outcome: String::from(
                        entry.get("outcome").and_then(Value::as_str).unwrap_or("?"),
                    ),
                    service: String::from(
                        entry.get("service").and_then(Value::as_str).unwrap_or("?"),
                    ),
                    action: String::from(
                        entry.get("action").and_then(Value::as_str).unwrap_or("?"),
                    ),
                    resource: String::from(
                        entry.get("resource").and_then(Value::as_str).unwrap_or("?"),
                    ),
                });
            }
            self.audit_rows = rows;
        }
    }

    pub(super) fn refresh_snapshots(&mut self, bus: &mut impl GuardBus) {
        let req = CallRequest {
            service: String::from("snap"),
            action: String::from("list"),
            resource: String::from("/work"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let Ok(resp) = bus.call(&req) else {
            return;
        };
        if resp.status.is_err() {
            return;
        }
        let mut snaps = Vec::new();
        if let Some(list) = resp.payload.get("snapshots").and_then(Value::as_list) {
            for item in list.iter().rev().take(MAX_VISIBLE_SNAPS) {
                if let Some(name) = item.get("name").and_then(Value::as_str) {
                    snaps.push(String::from(name));
                }
            }
        }
        self.snapshots = snaps;
    }

    // Selection & scroll helpers

    pub(super) fn select_session(&mut self, session_id: u64, bus: &mut impl GuardBus) {
        self.selected_session_id = Some(session_id);
        if let Some(sess) = self.sessions.iter().find(|s| s.id == session_id).cloned() {
            if let Some(mid) = sess.active_mission_id
                && self.missions.iter().any(|m| m.id == mid)
            {
                self.select_mission(mid, bus);
            }
            let st = sess.effective_state(self.is_session_paused(session_id));
            self.status_line = format!("Selected session #{} {} [{}]", sess.id, sess.name, st);
        }
    }

    pub(super) fn select_mission(&mut self, mission_id: u64, bus: &mut impl GuardBus) {
        self.selected_mission_id = Some(mission_id);
        self.request_changes_open = false;
        self.feedback_focused = false;
        self.sync_feedback_focus();
        let _ = self.load_mission_diff(mission_id, bus);
        if self.run_filter_mission {
            self.refresh_runs(bus);
            if let Some(rid) = self.selected_run_id {
                let _ = self.load_run_output(rid, bus);
            }
        }
        if let Some(m) = self.missions.iter().find(|m| m.id == mission_id) {
            self.status_line = format!(
                "Selected mission #{} {} [{}] ({} files)",
                m.id,
                m.title,
                m.state_label(),
                m.changes
            );
        }
    }

    pub(super) fn select_run(&mut self, run_id: u64, bus: &mut impl GuardBus) {
        self.selected_run_id = Some(run_id);
        let ok = self.load_run_output(run_id, bus);
        if ok {
            let bytes = self.run_output.as_ref().map_or(0, |o| o.output_bytes);
            self.status_line = format!("Loaded console output for run #{run_id} ({bytes} B)");
        } else {
            self.status_line = format!("Failed to load console output for run #{run_id}");
        }
    }

    pub(super) fn select_approval(&mut self, id: u64, bus: &mut impl GuardBus) {
        let changed = self.selected_approval_id != Some(id);
        if changed {
            self.approval_content_scroll = 0;
        }
        self.selected_approval_id = Some(id);
        let already_loaded = self
            .selected_approval_detail
            .as_ref()
            .is_some_and(|d| d.id == id && d.detail_loaded);
        if changed || !already_loaded {
            let _ = self.load_approval_detail(id, bus);
        }
        self.status_line = format!("Inspecting approval ticket #{id}");
    }

    pub(super) fn step_session_offset(&mut self, delta: isize) {
        if self.sessions.is_empty() {
            self.session_offset = 0;
            return;
        }
        let max_off = self.sessions.len().saturating_sub(1) as isize;
        self.session_offset = (self.session_offset as isize + delta).clamp(0, max_off) as usize;
    }

    pub(super) fn step_mission_offset(&mut self, delta: isize) {
        if self.missions.is_empty() {
            self.mission_offset = 0;
            return;
        }
        let max_off = self.missions.len().saturating_sub(1) as isize;
        self.mission_offset = (self.mission_offset as isize + delta).clamp(0, max_off) as usize;
    }

    pub(super) fn step_run_offset(&mut self, delta: isize) {
        if self.runs.is_empty() {
            self.run_offset = 0;
            return;
        }
        let max_off = self.runs.len().saturating_sub(1) as isize;
        self.run_offset = (self.run_offset as isize + delta).clamp(0, max_off) as usize;
    }

    pub(super) fn step_approval_offset(&mut self, delta: isize, bus: &mut impl GuardBus) {
        if self.items.is_empty() {
            self.approval_offset = 0;
            self.selected_approval_id = None;
            self.selected_approval_detail = None;
            self.approval_content_scroll = 0;
            return;
        }
        let max_off = self.items.len().saturating_sub(1) as isize;
        let next = (self.approval_offset as isize + delta).clamp(0, max_off) as usize;
        self.approval_offset = next;
        if let Some(id) = self.items.get(next).map(|i| i.id) {
            let changed = self.selected_approval_id != Some(id);
            self.selected_approval_id = Some(id);
            let already_loaded = self
                .selected_approval_detail
                .as_ref()
                .is_some_and(|d| d.id == id && d.detail_loaded);
            if changed {
                self.approval_content_scroll = 0;
            }
            if changed || !already_loaded {
                let _ = self.load_approval_detail(id, bus);
            }
        }
    }

    pub(super) fn step_diff_file(&mut self, delta: isize) {
        let Some(ref mut diff) = self.active_diff else {
            return;
        };
        diff.step_file(delta);
        self.diff_summary = diff.summary_text();
    }

    pub(super) fn estimated_diff_visible_rows(&self) -> usize {
        let h = u64::from(self.client_h).max(240);
        let header_h = if self.request_changes_open { 164 } else { 104 };
        let panel_h = h.saturating_sub(52 + header_h + 32);
        visible_diff_rows_for_height(panel_h)
    }

    pub(super) fn estimated_run_output_visible_lines(&self) -> usize {
        let h = u64::from(self.client_h).max(240);
        let total = h.saturating_sub(84);
        let list_h = ((total * 44) / 100).clamp(112, 620);
        let out_h = total.saturating_sub(list_h + 8);
        (out_h.saturating_sub(42) / 16).clamp(2, 48) as usize
    }

    pub(super) fn scroll_diff(&mut self, delta: isize) {
        let vis = self.estimated_diff_visible_rows();
        if let Some(ref mut diff) = self.active_diff {
            diff.scroll_by(delta, vis);
            self.diff_summary = diff.summary_text();
        }
    }

    pub(super) fn scroll_diff_home(&mut self) {
        if let Some(ref mut diff) = self.active_diff {
            diff.scroll_to_top();
            self.diff_summary = diff.summary_text();
        }
    }

    pub(super) fn scroll_diff_end(&mut self) {
        let vis = self.estimated_diff_visible_rows();
        if let Some(ref mut diff) = self.active_diff {
            diff.scroll_to_bottom(vis);
            self.diff_summary = diff.summary_text();
        }
    }

    pub(super) fn scroll_run_output(&mut self, delta: isize) {
        let vis = self.estimated_run_output_visible_lines();
        if let Some(ref mut out) = self.run_output {
            out.scroll_by(delta, vis);
        }
    }

    pub(super) fn estimated_approval_content_metrics(&self) -> (usize, usize) {
        let w = u64::from(self.client_w).max(320);
        let h = u64::from(self.client_h).max(240);
        let sidebar_w = if w < 540 {
            0
        } else if w >= 880 {
            226
        } else if w >= 720 {
            206
        } else {
            184
        };
        let detail_w = w.saturating_sub(sidebar_w + 40);
        let max_ch = (detail_w.saturating_sub(24) / 7).max(18) as usize;
        let content_y = if w >= 540 { 50u64 } else { 44u64 };
        let status_y = h.saturating_sub(24);
        let total_h = status_y.saturating_sub(content_y + 6);
        let appr_h = ((total_h * 58) / 100).clamp(198, 860);
        let det_min = if appr_h >= 500 { appr_h / 2 } else { 150 };
        let list_budget = appr_h.saturating_sub(36 + det_min);
        let row_cap = (list_budget / 28).clamp(
            if appr_h >= 278 { 3 } else { 2 },
            super::MAX_VISIBLE_APPROVALS as u64,
        ) as usize;
        let rows_used = self.items.len().min(row_cap) as u64;
        let det_h = appr_h.saturating_sub(36 + rows_used * 28 + 6);
        let has_reason = self
            .selected_approval()
            .is_some_and(|a| a.agent_reason.is_some());
        let has_actions = self
            .selected_approval()
            .is_some_and(|a| a.is_pending() || a.truncated);
        let overhead = 40 + if has_actions { 30 } else { 6 } + if has_reason { 38 } else { 0 } + 14;
        let vis = (det_h.saturating_sub(overhead) / 13).clamp(1, 40) as usize;
        (max_ch, vis)
    }

    pub(super) fn scroll_approval_content(&mut self, delta: isize) {
        let Some(content) = self
            .selected_approval()
            .map(|a| String::from(a.inspectable_content()))
        else {
            self.approval_content_scroll = 0;
            return;
        };
        let (max_ch, vis) = self.estimated_approval_content_metrics();
        let total = wrap_full_content_lines(&content, max_ch).len();
        let max_off = total.saturating_sub(vis.max(1));
        let next = (self.approval_content_scroll as isize + delta).clamp(0, max_off as isize);
        self.approval_content_scroll = next as usize;
    }

    pub(super) fn toggle_run_filter(&mut self, bus: &mut impl GuardBus) {
        self.run_filter_mission = !self.run_filter_mission;
        self.run_offset = 0;
        self.refresh_runs(bus);
        if let Some(rid) = self.selected_run_id {
            let _ = self.load_run_output(rid, bus);
        }
        self.update_idle_status_line();
    }
}
