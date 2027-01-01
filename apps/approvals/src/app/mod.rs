// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` state machine and Aurora Forge v5 scene renderer for the
//! graphical **Agents** app (`/bin/approvals.elf`).
//!
//! Modular layout (PR 13 / Phase F6a):
//! - `mod.rs`: public config/report types, node IDs, IPC event loop, and `InputOrigin` gate
//! - `model.rs`: pure data structs and payload parsers (sessions, missions, runs, approvals, audit)
//! - `state.rs`: live RBus polling, selection tracking, and scroll navigation
//! - `actions.rs`: privileged administrative RBus actions (sessions, missions, runs, approvals, audit)
//! - `diff.rs`: full scrollable side-by-side diff model and renderer
//! - `render.rs`: root layout, Agents & Missions sidebar rail, 4-tab top header, and text helpers
//! - `render_work.rs`: `Changes` and `Runs` tab renderers
//! - `render_security.rs`: `Permissions` and `History` tab renderers
//! - `tests.rs`: unit tests covering all 4 tabs, Dark/Light themes, scrolling, and `InputOrigin`

mod actions;
#[cfg(test)]
mod continuum_tests;
mod continuum_view;
mod diff;
pub mod ecosystem_view;
mod feedback_input;
mod model;
mod render;
mod render_security;
mod render_work;
mod state;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_mock;
#[cfg(test)]
mod tests_v6;
mod trust_center;
mod trusted;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};
use rustic_sdk::ui_kit::{
    TextFieldOutcome, encode_cmds_to_binary, parse_event_origin, set_scene_binary_request,
};
use rustic_ui::{Rect, WindowChrome};

use self::ecosystem_view::{
    NODE_ECO_MERGE, NODE_ECO_PAUSE, NODE_ECO_REQUEST_CHANGES, NODE_ECO_RESUME, NODE_ECO_REVIEW,
    NODE_ECO_STOP_ALL, NODE_ECO_UNDO,
};
use self::model::{AgentsTab, PermSubview};
use self::state::{FEEDBACK_PRESETS, GuardState};

pub(super) const DEFAULT_WIN_X: u64 = 96;
pub(super) const DEFAULT_WIN_Y: u64 = 48;
pub(super) const DEFAULT_WIN_W: u64 = 860;
pub(super) const DEFAULT_WIN_H: u64 = 540;

// Top navigation & global controls
pub(super) const NODE_REFRESH: u64 = 1;
pub(super) const NODE_TAB_CHANGES: u64 = 2;
pub(super) const NODE_TAB_RUNS: u64 = 3;
pub(super) const NODE_TAB_PERMISSIONS: u64 = 4;
pub(super) const NODE_TAB_HISTORY: u64 = 5;
pub(super) const NODE_TAB_OBJECTIVES: u64 = 6;
pub(super) const NODE_TAB_ECOSYSTEM: u64 = 7;

// Semantic summary labels
pub(super) const NODE_DIFF_LABEL: u64 = 50;
pub(super) const NODE_STATUS_LABEL: u64 = 51;
pub(super) const NODE_DIFF_VIEW_LABEL: u64 = 52;
pub(super) const NODE_AUDIT_VERIFY_LABEL: u64 = 53;
pub(super) const NODE_SESSION_STAGE_LABEL: u64 = 54;

// Left rail: Agent Sessions & Missions
pub(super) const NODE_SESSION_PREV: u64 = 60;
pub(super) const NODE_SESSION_NEXT: u64 = 61;
pub(super) const NODE_SESSION_PAUSE: u64 = 62;
pub(super) const NODE_SESSION_STOP: u64 = 63;
pub(super) const NODE_MISSION_PREV: u64 = 64;
pub(super) const NODE_MISSION_NEXT: u64 = 65;
pub(super) const NODE_SESSION_SELECT_BASE: u64 = 100;
pub(super) const NODE_MISSION_SELECT_BASE: u64 = 120;

// Changes tab controls
pub(super) const NODE_MISSION_MERGE_ACTIVE: u64 = 200;
pub(super) const NODE_MISSION_REQUEST_CHANGES: u64 = 201;
pub(super) const NODE_MISSION_REFRESH_ACTIVE: u64 = 202;
pub(super) const NODE_MISSION_UNDO_ACTIVE: u64 = 203;
pub(super) const NODE_MISSION_ABANDON_ACTIVE: u64 = 204;
pub(super) const NODE_MISSION_RESUME_ACTIVE: u64 = 205;
pub(super) const NODE_MISSION_SEND_CHANGES: u64 = 206;
pub(super) const NODE_FEEDBACK_CANCEL: u64 = 207;
pub(super) const NODE_FEEDBACK_INPUT: u64 = 208;
pub(super) const NODE_MISSION_SUBMIT_ACTIVE: u64 = 209;
pub(super) const NODE_FEEDBACK_PRESET_BASE: u64 = 210;
pub(super) const NODE_DIFF_PREV_FILE: u64 = 220;
pub(super) const NODE_DIFF_NEXT_FILE: u64 = 221;
pub(super) const NODE_DIFF_SCROLL_UP: u64 = 222;
pub(super) const NODE_DIFF_SCROLL_DOWN: u64 = 223;
pub(super) const NODE_DIFF_PAGE_UP: u64 = 224;
pub(super) const NODE_DIFF_PAGE_DOWN: u64 = 225;

// Runs tab controls
pub(super) const NODE_RUN_FILTER_TOGGLE: u64 = 300;
pub(super) const NODE_RUN_PREV: u64 = 301;
pub(super) const NODE_RUN_NEXT: u64 = 302;
pub(super) const NODE_RUN_CANCEL_ACTIVE: u64 = 303;
pub(super) const NODE_RUN_OUT_UP: u64 = 304;
pub(super) const NODE_RUN_OUT_DOWN: u64 = 305;
pub(super) const NODE_RUN_OUT_PGUP: u64 = 306;
pub(super) const NODE_RUN_OUT_PGDN: u64 = 307;
pub(super) const NODE_RUN_SELECT_BASE: u64 = 320;
pub(super) const NODE_RUN_CANCEL_BASE: u64 = 340;

// Permissions tab controls
pub(super) const NODE_APPROVAL_PREV: u64 = 400;
pub(super) const NODE_APPROVAL_NEXT: u64 = 401;
pub(super) const NODE_APPROVAL_APPROVE_ONCE: u64 = 402;
pub(super) const NODE_APPROVAL_APPROVE_MISSION: u64 = 403;
pub(super) const NODE_APPROVAL_DENY: u64 = 404;
pub(super) const NODE_APPROVAL_CONTENT_UP: u64 = 405;
pub(super) const NODE_APPROVAL_CONTENT_DOWN: u64 = 406;
pub(super) const NODE_APPROVAL_CONTENT_LABEL: u64 = 407;
pub(super) const NODE_APPROVAL_LOAD_MORE: u64 = 408;
pub(super) const NODE_PERM_SUB_GRANTS: u64 = 410;
pub(super) const NODE_PERM_SUB_POLICY: u64 = 411;
pub(super) const NODE_PERM_SUB_FIREWALL: u64 = 412;
pub(super) const NODE_POLICY_RELOAD: u64 = 413;
pub(super) const NODE_PERM_SUB_TRUST: u64 = 414;
pub(super) const NODE_TRUST_STOP_ALL: u64 = 415;
pub(super) const NODE_TRUST_ISOLATE_NET: u64 = 416;
pub(super) const NODE_TRUST_PRIVATE_MODE: u64 = 417;
pub(super) const NODE_TRUST_SUMMARY_LABEL: u64 = 418;
pub(super) const NODE_APPROVAL_SELECT_BASE: u64 = 420;
pub(super) const NODE_APPROVE_BASE: u64 = 440;
pub(super) const NODE_DENY_BASE: u64 = 460;
pub(super) const NODE_REVOKE_BASE: u64 = 500;
pub(super) const NODE_FW_ALLOW_BASE: u64 = 520;
pub(super) const NODE_FW_DENY_BASE: u64 = 540;

// History tab controls
pub(super) const NODE_AUDIT_VERIFY: u64 = 600;
pub(super) const NODE_HISTORY_UNDO_BASE: u64 = 620;
pub(super) const NODE_DIFF_BASE: u64 = 640;
pub(super) const NODE_ROLLBACK_BASE: u64 = 660;

pub(super) const MAX_SIDEBAR_SESSIONS: usize = 16;
pub(super) const MAX_SIDEBAR_MISSIONS: usize = 20;
pub(super) const MAX_VISIBLE_RUNS: usize = 18;
pub(super) const MAX_VISIBLE_APPROVALS: usize = 16;
pub(super) const MAX_VISIBLE_SUBJECTS: usize = 16;
pub(super) const MAX_VISIBLE_FW: usize = 16;
pub(super) const MAX_HISTORY_MISSIONS: usize = 16;
pub(super) const MAX_VISIBLE_SNAPS: usize = 16;
pub(super) const MAX_VISIBLE_AUDIT: usize = 48;

/// Abstract `RBus` backend consumed by [`execute`].
pub trait GuardBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError>;
    fn clock_ticks(&self) -> u64;
    fn sleep_briefly(&mut self);
}

/// Invocation parameters for `/bin/approvals.elf`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardConfig {
    pub win_x: u64,
    pub win_y: u64,
    pub win_w: u64,
    pub win_h: u64,
    pub max_events: usize,
}

impl GuardConfig {
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        let mut cfg = Self {
            win_x: DEFAULT_WIN_X,
            win_y: DEFAULT_WIN_Y,
            win_w: DEFAULT_WIN_W,
            win_h: DEFAULT_WIN_H,
            max_events: 0,
        };
        for tok in raw.split_whitespace() {
            let Some((k, v)) = tok.split_once('=') else {
                return Err("malformed_arg");
            };
            match k {
                "win_x" => cfg.win_x = v.parse().map_err(|_| "invalid_win_x")?,
                "win_y" => cfg.win_y = v.parse().map_err(|_| "invalid_win_y")?,
                "win_w" => cfg.win_w = v.parse().map_err(|_| "invalid_win_w")?,
                "win_h" => cfg.win_h = v.parse().map_err(|_| "invalid_win_h")?,
                "max_events" => cfg.max_events = v.parse().map_err(|_| "invalid_max_events")?,
                _ => return Err("unknown_arg"),
            }
        }
        Ok(cfg)
    }
}

/// Summary emitted when `/bin/approvals.elf` exits cleanly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardReport {
    pub window_id: u64,
    pub decisions: usize,
    pub events_handled: usize,
}

impl GuardReport {
    pub fn format_line(&self) -> String {
        format!(
            "AGENT_GUARD ok window_id={} decisions={} events={}\r\n",
            self.window_id, self.decisions, self.events_handled
        )
    }
}

/// Failure report emitted when `/bin/approvals.elf` cannot start or loses IPC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardFailure {
    pub stage: &'static str,
    pub reason: String,
    pub exit_code: u64,
}

impl GuardFailure {
    pub fn format_line(&self) -> String {
        format!(
            "AGENT_GUARD err stage={} reason={}\r\n",
            self.stage, self.reason
        )
    }
}

/// Runs the Aurora Forge **Agents** GUI event loop over `bus`.
pub fn execute(config: &GuardConfig, bus: &mut impl GuardBus) -> Result<GuardReport, GuardFailure> {
    let win_rect = Rect::new(
        i32::try_from(config.win_x).unwrap_or(0),
        i32::try_from(config.win_y).unwrap_or(0),
        u32::try_from(config.win_w).unwrap_or(DEFAULT_WIN_W as u32),
        u32::try_from(config.win_h).unwrap_or(DEFAULT_WIN_H as u32),
    );
    let client = WindowChrome::client_rect(win_rect);

    let open_req = ui_req(
        "open",
        vec![
            (String::from("title"), Value::Str(String::from("Agents"))),
            (String::from("x"), Value::U64(config.win_x)),
            (String::from("y"), Value::U64(config.win_y)),
            (String::from("w"), Value::U64(config.win_w)),
            (String::from("h"), Value::U64(config.win_h)),
        ],
    );
    let open_resp = bus.call(&open_req).map_err(|e| GuardFailure {
        stage: "ui_open",
        reason: String::from(e.as_str()),
        exit_code: 2,
    })?;
    if let Err(err) = open_resp.status {
        return Err(GuardFailure {
            stage: "ui_open",
            reason: String::from(err.as_str()),
            exit_code: 2,
        });
    }
    let window_id = open_resp
        .payload
        .get("window_id")
        .and_then(Value::as_u64)
        .filter(|&id| id > 0)
        .ok_or_else(|| GuardFailure {
            stage: "ui_open",
            reason: String::from("missing_window_id"),
            exit_code: 2,
        })?;

    let mut state = GuardState::new(client.w.max(320), client.h.max(240));
    state.sync_theme(bus);
    state.refresh(bus);
    push_scene(window_id, &mut state, bus)?;

    let mut events_handled = 0usize;
    let mut idle_polls = 0usize;
    loop {
        if state.has_pending_trusted_prompt()
            && state.poll_trusted_prompt(bus)
            && push_scene(window_id, &mut state, bus).is_err()
        {
            break;
        }
        if config.max_events > 0 && events_handled >= config.max_events {
            state.dismiss_pending_trusted_prompt(bus);
            close_window(window_id, bus);
            break;
        }
        let poll_req = ui_req(
            "poll_event",
            vec![(String::from("window_id"), Value::U64(window_id))],
        );
        let Ok(poll_resp) = bus.call(&poll_req) else {
            state.dismiss_pending_trusted_prompt(bus);
            break;
        };
        if poll_resp.status.is_err() {
            state.dismiss_pending_trusted_prompt(bus);
            close_window(window_id, bus);
            break;
        }
        let has_event = poll_resp
            .payload
            .get("has_event")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !has_event {
            idle_polls += 1;
            if !state.has_pending_trusted_prompt()
                && idle_polls.is_multiple_of(15)
                && refresh_on_idle(&mut state, bus)
                && push_scene(window_id, &mut state, bus).is_err()
            {
                break;
            }
            bus.sleep_briefly();
            continue;
        }

        events_handled += 1;
        let node_id = poll_resp
            .payload
            .get("node_id")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let action = poll_resp
            .payload
            .get("action")
            .and_then(Value::as_str)
            .unwrap_or("");
        let arg = poll_resp
            .payload
            .get("arg")
            .and_then(Value::as_str)
            .unwrap_or("");
        let (origin, synthetic_admin) = parse_event_origin(&poll_resp.payload);
        let allow_decision_click = origin.is_hardware() || synthetic_admin;

        match action {
            "close" => {
                state.dismiss_pending_trusted_prompt(bus);
                close_window(window_id, bus);
                break;
            }
            "shell_config_changed" => {
                let _ = state.sync_theme(bus);
                let _ = push_scene(window_id, &mut state, bus);
            }
            "resize" => {
                if let Some((w_s, h_s)) = arg.trim().split_once('x')
                    && let (Ok(nw), Ok(nh)) = (w_s.parse::<u32>(), h_s.parse::<u32>())
                {
                    state.client_w = nw.max(320);
                    state.client_h = nh.max(240);
                    let vis = state.estimated_diff_visible_rows();
                    if let Some(ref mut d) = state.active_diff {
                        d.clamp_scroll(vis);
                    }
                    let _ = push_scene(window_id, &mut state, bus);
                }
            }
            "window_blur" => {
                state.window_focused = false;
                state.feedback_focused = false;
                state.sync_feedback_focus();
                let _ = push_scene(window_id, &mut state, bus);
            }
            "focus_changed" => {
                let fid = arg.trim().parse::<u64>().unwrap_or(0);
                let was_unfocused = !state.window_focused;
                state.window_focused = fid != 0;
                state.feedback_focused = state.window_focused && fid == NODE_FEEDBACK_INPUT;
                state.sync_feedback_focus();
                if state.window_focused && was_unfocused {
                    let _ = state.sync_theme(bus);
                }
                let _ = push_scene(window_id, &mut state, bus);
            }
            "click" => {
                state.window_focused = true;
                if node_id == NODE_FEEDBACK_INPUT {
                    state.feedback_focused = true;
                    state.sync_feedback_focus();
                    let _ = feedback_input::dispatch_feedback_action(&mut state, "click", arg, bus);
                } else {
                    handle_click(&mut state, node_id, allow_decision_click, bus);
                }
                let _ = push_scene(window_id, &mut state, bus);
            }
            "focus" => {
                state.window_focused = true;
                state.feedback_focused = node_id == NODE_FEEDBACK_INPUT;
                state.sync_feedback_focus();
                let _ = push_scene(window_id, &mut state, bus);
            }
            "submit" if node_id == NODE_FEEDBACK_INPUT => {
                if !allow_decision_click {
                    state.status_line =
                        String::from("Rejected non-hardware synthetic click on decision control");
                } else if let Some(mid) = state.selected_mission_id {
                    let note = if !arg.trim().is_empty() {
                        String::from(arg.trim())
                    } else {
                        state.feedback_note.clone()
                    };
                    state.request_changes_mission(mid, &note, bus);
                }
                let _ = push_scene(window_id, &mut state, bus);
            }
            "key" if state.request_changes_open && state.feedback_focused && arg == "Escape" => {
                state.request_changes_open = false;
                state.feedback_focused = false;
                state.sync_feedback_focus();
                let _ = push_scene(window_id, &mut state, bus);
            }
            act if feedback_input::should_route_to_feedback(&state, node_id, act) => {
                if act != "blur" {
                    state.window_focused = true;
                    state.feedback_focused = true;
                    state.sync_feedback_focus();
                }
                let out = feedback_input::dispatch_feedback_action(&mut state, act, arg, bus);
                if out == TextFieldOutcome::Submitted {
                    if !allow_decision_click {
                        state.status_line = String::from(
                            "Rejected non-hardware synthetic click on decision control",
                        );
                    } else if let Some(mid) = state.selected_mission_id {
                        let note = state.feedback_note.clone();
                        state.request_changes_mission(mid, &note, bus);
                    }
                }
                let _ = push_scene(window_id, &mut state, bus);
            }
            "set_value" if node_id == NODE_FEEDBACK_INPUT => {
                state.window_focused = true;
                state.set_feedback_note(arg);
                state.feedback_focused = true;
                state.sync_feedback_focus();
                let _ = push_scene(window_id, &mut state, bus);
            }
            "scroll" => {
                handle_scroll(&mut state, arg);
                let _ = push_scene(window_id, &mut state, bus);
            }
            "key" => {
                handle_key(&mut state, arg, allow_decision_click, bus);
                let _ = push_scene(window_id, &mut state, bus);
            }
            _ => {}
        }
    }

    Ok(GuardReport {
        window_id,
        decisions: state.decisions,
        events_handled,
    })
}

fn refresh_on_idle(state: &mut GuardState, bus: &mut impl GuardBus) -> bool {
    let prev_sessions = state.sessions.clone();
    let prev_items = state.items.clone();
    let prev_missions = state.missions.clone();
    let prev_diff_key = state
        .active_diff
        .as_ref()
        .map(|d| (d.mission_id, d.state.clone(), d.review_digest.clone()));
    let prev_orphans = state.orphans.clone();
    let prev_runs = state.runs.clone();
    let prev_policy = state.policy_status.clone();
    let prev_snaps = state.snapshots.clone();
    let prev_subjects = state.subjects.clone();
    let prev_audit = state.audit_rows.clone();
    let prev_fw = state.fw_rows.clone();
    let prev_trust = state.trust_center.clone();
    let prev_continuum = state.continuum.clone();
    let theme_changed = state.sync_theme(bus);
    state.refresh(bus);
    let next_diff_key = state
        .active_diff
        .as_ref()
        .map(|d| (d.mission_id, d.state.clone(), d.review_digest.clone()));
    theme_changed
        || state.sessions != prev_sessions
        || state.items != prev_items
        || state.missions != prev_missions
        || next_diff_key != prev_diff_key
        || state.orphans != prev_orphans
        || state.runs != prev_runs
        || state.policy_status != prev_policy
        || state.snapshots != prev_snaps
        || state.subjects != prev_subjects
        || state.audit_rows != prev_audit
        || state.fw_rows != prev_fw
        || state.trust_center != prev_trust
        || state.continuum != prev_continuum
}

/// Returns `true` for every security-sensitive decision control that MUST verify
/// hardware input origin (rejecting non-admin `InputOrigin::Synthetic` clicks).
pub(super) fn is_privileged_decision_node(node_id: u64) -> bool {
    matches!(
        node_id,
        NODE_SESSION_PAUSE
            | NODE_SESSION_STOP
            | NODE_MISSION_MERGE_ACTIVE
            | NODE_MISSION_SUBMIT_ACTIVE
            | NODE_MISSION_REQUEST_CHANGES
            | NODE_MISSION_REFRESH_ACTIVE
            | NODE_MISSION_UNDO_ACTIVE
            | NODE_MISSION_ABANDON_ACTIVE
            | NODE_MISSION_RESUME_ACTIVE
            | NODE_MISSION_SEND_CHANGES
            | NODE_RUN_CANCEL_ACTIVE
            | NODE_APPROVAL_APPROVE_ONCE
            | NODE_APPROVAL_APPROVE_MISSION
            | NODE_APPROVAL_DENY
            | NODE_POLICY_RELOAD
            | NODE_TRUST_STOP_ALL
            | NODE_TRUST_ISOLATE_NET
            | NODE_TRUST_PRIVATE_MODE
    ) || (NODE_RUN_CANCEL_BASE..NODE_RUN_CANCEL_BASE + MAX_VISIBLE_RUNS as u64).contains(&node_id)
        || (NODE_APPROVE_BASE..NODE_APPROVE_BASE + MAX_VISIBLE_APPROVALS as u64).contains(&node_id)
        || (NODE_DENY_BASE..NODE_DENY_BASE + MAX_VISIBLE_APPROVALS as u64).contains(&node_id)
        || (NODE_REVOKE_BASE..NODE_REVOKE_BASE + MAX_VISIBLE_SUBJECTS as u64).contains(&node_id)
        || (NODE_FW_ALLOW_BASE..NODE_FW_ALLOW_BASE + MAX_VISIBLE_FW as u64).contains(&node_id)
        || (NODE_FW_DENY_BASE..NODE_FW_DENY_BASE + MAX_VISIBLE_FW as u64).contains(&node_id)
        || (NODE_HISTORY_UNDO_BASE..NODE_HISTORY_UNDO_BASE + MAX_HISTORY_MISSIONS as u64)
            .contains(&node_id)
        || (NODE_ROLLBACK_BASE..NODE_ROLLBACK_BASE + MAX_VISIBLE_SNAPS as u64).contains(&node_id)
        || continuum_view::is_continuum_privileged_node(node_id)
        || ecosystem_view::is_ecosystem_privileged_node(node_id)
}

fn handle_scroll(state: &mut GuardState, arg: &str) {
    let Ok(delta) = arg.trim().parse::<i32>() else {
        return;
    };
    if delta == 0 {
        return;
    }
    // Positive wheel delta scrolls up (smaller offset); negative scrolls down (larger offset).
    let step: isize = if delta > 0 { -3 } else { 3 };
    match state.tab {
        AgentsTab::Changes => state.scroll_diff(step),
        AgentsTab::Runs => state.scroll_run_output(step),
        AgentsTab::Permissions => state.scroll_approval_content(step),
        AgentsTab::History | AgentsTab::Ecosystem => {}
        AgentsTab::Objectives => state.scroll_continuum(step),
    }
}

fn handle_key(
    state: &mut GuardState,
    arg: &str,
    allow_decision_click: bool,
    bus: &mut impl GuardBus,
) {
    if state.request_changes_open && state.feedback_focused {
        if arg == "Escape" {
            state.request_changes_open = false;
            state.feedback_focused = false;
            state.sync_feedback_focus();
        } else if arg == "Enter" {
            if !allow_decision_click {
                state.status_line =
                    String::from("Rejected non-hardware synthetic click on decision control");
            } else if let Some(mid) = state.selected_mission_id {
                let note = state.feedback_note.clone();
                state.request_changes_mission(mid, &note, bus);
            }
        } else {
            let _ = feedback_input::dispatch_feedback_action(state, "key", arg, bus);
        }
        return;
    }

    if matches!(arg, "5" | "o" | "O") {
        state.tab = AgentsTab::Objectives;
        state.refresh_continuum(bus);
        return;
    }
    if arg == "6" {
        state.tab = AgentsTab::Ecosystem;
        state.refresh(bus);
        return;
    }

    match state.tab {
        AgentsTab::Changes => {
            let page = (state.estimated_diff_visible_rows() as isize).max(4);
            match arg {
                "Up" => state.scroll_diff(-1),
                "Down" => state.scroll_diff(1),
                "PageUp" => state.scroll_diff(-page),
                "PageDown" => state.scroll_diff(page),
                "Home" => state.scroll_diff_home(),
                "End" => state.scroll_diff_end(),
                _ => {}
            }
        }
        AgentsTab::Runs => {
            let page = (state.estimated_run_output_visible_lines() as isize).max(4);
            match arg {
                "Up" => state.scroll_run_output(-1),
                "Down" => state.scroll_run_output(1),
                "PageUp" => state.scroll_run_output(-page),
                "PageDown" => state.scroll_run_output(page),
                _ => {}
            }
        }
        AgentsTab::Permissions => {
            if state.handle_trust_center_key(arg, allow_decision_click, bus) {
                return;
            }
            let (_, vis) = state.estimated_approval_content_metrics();
            let page = (vis as isize).max(2);
            match arg {
                "Up" => state.scroll_approval_content(-1),
                "Down" => state.scroll_approval_content(1),
                "PageUp" => state.scroll_approval_content(-page),
                "PageDown" => state.scroll_approval_content(page),
                _ => {}
            }
        }
        AgentsTab::History => {}
        AgentsTab::Objectives => state.handle_continuum_key(arg, allow_decision_click, bus),
        AgentsTab::Ecosystem => {
            if let Some(ctrl) = ecosystem_view::EcosystemControl::from_key(arg) {
                let nid = ctrl.meta().0;
                handle_click(state, nid, allow_decision_click, bus);
            }
        }
    }
}

fn handle_click(
    state: &mut GuardState,
    node_id: u64,
    allow_decision_click: bool,
    bus: &mut impl GuardBus,
) {
    if is_privileged_decision_node(node_id) && !allow_decision_click {
        state.status_line =
            String::from("Rejected non-hardware synthetic click on decision control");
        return;
    }

    // Clear feedback focus unless clicking the input or preset chips.
    if node_id != NODE_FEEDBACK_INPUT
        && !(NODE_FEEDBACK_PRESET_BASE..NODE_FEEDBACK_PRESET_BASE + FEEDBACK_PRESETS.len() as u64)
            .contains(&node_id)
    {
        state.feedback_focused = false;
        state.sync_feedback_focus();
    }

    match node_id {
        NODE_TAB_CHANGES => {
            state.tab = AgentsTab::Changes;
            state.refresh(bus);
        }
        NODE_TAB_RUNS => {
            state.tab = AgentsTab::Runs;
            state.refresh(bus);
        }
        NODE_TAB_PERMISSIONS => {
            state.tab = AgentsTab::Permissions;
            state.refresh(bus);
        }
        NODE_TAB_HISTORY => {
            state.tab = AgentsTab::History;
            state.refresh(bus);
        }
        NODE_TAB_OBJECTIVES => {
            state.tab = AgentsTab::Objectives;
            state.refresh_continuum(bus);
        }
        NODE_TAB_ECOSYSTEM => {
            state.tab = AgentsTab::Ecosystem;
            state.refresh(bus);
        }
        NODE_REFRESH => {
            state.sync_theme(bus);
            state.refresh(bus);
            if let Some(mid) = state.selected_mission_id {
                let _ = state.load_mission_diff(mid, bus);
            }
            if let Some(rid) = state.selected_run_id {
                let _ = state.load_run_output(rid, bus);
            }
        }

        // Sidebar controls
        NODE_SESSION_PREV => state.step_session_offset(-1),
        NODE_SESSION_NEXT => state.step_session_offset(1),
        NODE_SESSION_PAUSE => {
            if let Some(sid) = state.selected_session_id {
                state.pause_or_resume_session(sid, bus);
            }
        }
        NODE_SESSION_STOP => {
            if let Some(sid) = state.selected_session_id {
                state.stop_session(sid, bus);
            }
        }
        NODE_MISSION_PREV => state.step_mission_offset(-1),
        NODE_MISSION_NEXT => state.step_mission_offset(1),

        // Changes tab controls
        NODE_MISSION_MERGE_ACTIVE => {
            if let Some(mid) = state.selected_mission_id {
                state.merge_mission(mid, bus);
            }
        }
        NODE_MISSION_SUBMIT_ACTIVE => {
            if let Some(mid) = state.selected_mission_id {
                state.submit_mission(mid, bus);
            }
        }
        NODE_MISSION_REQUEST_CHANGES => {
            if state.request_changes_open {
                if let Some(mid) = state.selected_mission_id {
                    let note = state.feedback_note.clone();
                    state.request_changes_mission(mid, &note, bus);
                }
            } else {
                state.request_changes_open = true;
                state.feedback_focused = true;
                if state.feedback_note.is_empty() {
                    state.set_feedback_note(FEEDBACK_PRESETS[0]);
                }
                state.sync_feedback_focus();
                state.pending_focus_request = Some(NODE_FEEDBACK_INPUT);
            }
        }
        NODE_MISSION_SEND_CHANGES => {
            if let Some(mid) = state.selected_mission_id {
                let note = state.feedback_note.clone();
                state.request_changes_mission(mid, &note, bus);
            }
        }
        NODE_FEEDBACK_CANCEL => {
            state.request_changes_open = false;
            state.feedback_focused = false;
            state.sync_feedback_focus();
        }
        NODE_FEEDBACK_INPUT => {
            state.feedback_focused = true;
            state.sync_feedback_focus();
        }
        NODE_MISSION_REFRESH_ACTIVE => {
            if let Some(mid) = state.selected_mission_id {
                state.refresh_mission_branch(mid, bus);
            }
        }
        NODE_MISSION_UNDO_ACTIVE => {
            if let Some(mid) = state.selected_mission_id {
                state.undo_mission(mid, bus);
            }
        }
        NODE_MISSION_ABANDON_ACTIVE => {
            if let Some(mid) = state.selected_mission_id {
                state.abandon_mission(mid, bus);
            }
        }
        NODE_MISSION_RESUME_ACTIVE => {
            if let Some(mid) = state.selected_mission_id {
                state.resume_mission(mid, bus);
            }
        }
        NODE_DIFF_PREV_FILE => state.step_diff_file(-1),
        NODE_DIFF_NEXT_FILE => state.step_diff_file(1),
        NODE_DIFF_SCROLL_UP => state.scroll_diff(-1),
        NODE_DIFF_SCROLL_DOWN => state.scroll_diff(1),
        NODE_DIFF_PAGE_UP => {
            let page = (state.estimated_diff_visible_rows() as isize).max(4);
            state.scroll_diff(-page);
        }
        NODE_DIFF_PAGE_DOWN => {
            let page = (state.estimated_diff_visible_rows() as isize).max(4);
            state.scroll_diff(page);
        }

        // Runs tab controls
        NODE_RUN_FILTER_TOGGLE => state.toggle_run_filter(bus),
        NODE_RUN_PREV => state.step_run_offset(-1),
        NODE_RUN_NEXT => state.step_run_offset(1),
        NODE_RUN_CANCEL_ACTIVE => {
            if let Some(rid) = state.selected_run_id {
                state.cancel_run(rid, bus);
            }
        }
        NODE_RUN_OUT_UP => state.scroll_run_output(-1),
        NODE_RUN_OUT_DOWN => state.scroll_run_output(1),
        NODE_RUN_OUT_PGUP => {
            let page = (state.estimated_run_output_visible_lines() as isize).max(4);
            state.scroll_run_output(-page);
        }
        NODE_RUN_OUT_PGDN => {
            let page = (state.estimated_run_output_visible_lines() as isize).max(4);
            state.scroll_run_output(page);
        }

        // Permissions tab controls
        NODE_APPROVAL_PREV => state.step_approval_offset(-1, bus),
        NODE_APPROVAL_NEXT => state.step_approval_offset(1, bus),
        NODE_APPROVAL_APPROVE_ONCE => {
            if let Some(id) = state.selected_approval().map(|a| a.id) {
                state.approve_once(id, bus);
            }
        }
        NODE_APPROVAL_APPROVE_MISSION => {
            if let Some(id) = state.selected_approval().map(|a| a.id) {
                state.approve_for_mission(id, bus);
            }
        }
        NODE_APPROVAL_DENY => {
            if let Some(id) = state.selected_approval().map(|a| a.id) {
                state.deny_approval(id, bus);
            }
        }
        NODE_APPROVAL_CONTENT_UP => state.scroll_approval_content(-1),
        NODE_APPROVAL_CONTENT_DOWN => state.scroll_approval_content(1),
        NODE_APPROVAL_LOAD_MORE => {
            if let Some(id) = state.selected_approval().map(|a| a.id) {
                let _ = state.load_more_approval_content(id, bus);
            }
        }
        NODE_PERM_SUB_GRANTS => state.perm_subview = PermSubview::Grants,
        NODE_PERM_SUB_POLICY => {
            state.perm_subview = PermSubview::Policy;
            state.refresh_policy(bus);
        }
        NODE_PERM_SUB_FIREWALL => {
            state.perm_subview = PermSubview::Firewall;
            state.refresh_app_firewall(bus);
        }
        NODE_PERM_SUB_TRUST => {
            state.perm_subview = PermSubview::TrustCenter;
            state.refresh_trust_center(bus);
        }
        NODE_TRUST_STOP_ALL => state.trigger_stop_all_agents(bus),
        NODE_TRUST_ISOLATE_NET => state.trigger_toggle_net_isolation_15m(bus),
        NODE_TRUST_PRIVATE_MODE => state.trigger_toggle_private_mode(bus),
        NODE_POLICY_RELOAD => state.reload_agent_policy(bus),

        // History tab controls
        NODE_AUDIT_VERIFY => state.verify_audit_chain(bus),

        // WP8 Ecosystem tab controls (live-wired to GuardState sessions/missions)
        NODE_ECO_PAUSE => {
            if let Some(sid) = state
                .selected_session_id
                .or_else(|| state.sessions.first().map(|s| s.id))
            {
                state.pause_or_resume_session(sid, bus);
            }
        }
        NODE_ECO_STOP_ALL => state.trigger_stop_all_agents(bus),
        NODE_ECO_REVIEW => {
            state.tab = AgentsTab::Changes;
            state.refresh(bus);
        }
        NODE_ECO_REQUEST_CHANGES => {
            state.tab = AgentsTab::Changes;
            state.request_changes_open = true;
            state.feedback_focused = true;
            if state.feedback_note.is_empty() {
                state.set_feedback_note(FEEDBACK_PRESETS[0]);
            }
            state.sync_feedback_focus();
            state.pending_focus_request = Some(NODE_FEEDBACK_INPUT);
        }
        NODE_ECO_RESUME => {
            if let Some(mid) = state.selected_mission_id {
                state.resume_mission(mid, bus);
            }
        }
        NODE_ECO_MERGE => {
            if let Some(mid) = state.selected_mission_id {
                state.merge_mission(mid, bus);
            }
        }
        NODE_ECO_UNDO => {
            if let Some(mid) = state.selected_mission_id {
                state.undo_mission(mid, bus);
            }
        }

        _ => {
            if !state.handle_continuum_click(node_id, bus) {
                handle_indexed_click(state, node_id, bus);
            }
        }
    }
}

fn handle_indexed_click(state: &mut GuardState, node_id: u64, bus: &mut impl GuardBus) {
    if (NODE_SESSION_SELECT_BASE..NODE_SESSION_SELECT_BASE + MAX_SIDEBAR_SESSIONS as u64)
        .contains(&node_id)
    {
        let idx = state.session_offset + (node_id - NODE_SESSION_SELECT_BASE) as usize;
        if let Some(sid) = state.sessions.get(idx).map(|s| s.id) {
            state.select_session(sid, bus);
        }
    } else if (NODE_MISSION_SELECT_BASE..NODE_MISSION_SELECT_BASE + MAX_SIDEBAR_MISSIONS as u64)
        .contains(&node_id)
    {
        let idx = state.mission_offset + (node_id - NODE_MISSION_SELECT_BASE) as usize;
        if let Some(mid) = state.missions.get(idx).map(|m| m.id) {
            state.select_mission(mid, bus);
        }
    } else if (NODE_FEEDBACK_PRESET_BASE..NODE_FEEDBACK_PRESET_BASE + FEEDBACK_PRESETS.len() as u64)
        .contains(&node_id)
    {
        let idx = (node_id - NODE_FEEDBACK_PRESET_BASE) as usize;
        if let Some(&preset) = FEEDBACK_PRESETS.get(idx) {
            state.set_feedback_note(preset);
            state.feedback_focused = true;
            state.sync_feedback_focus();
        }
    } else if (NODE_RUN_SELECT_BASE..NODE_RUN_SELECT_BASE + MAX_VISIBLE_RUNS as u64)
        .contains(&node_id)
    {
        let idx = state.run_offset + (node_id - NODE_RUN_SELECT_BASE) as usize;
        if let Some(rid) = state.runs.get(idx).map(|r| r.id) {
            state.select_run(rid, bus);
        }
    } else if (NODE_RUN_CANCEL_BASE..NODE_RUN_CANCEL_BASE + MAX_VISIBLE_RUNS as u64)
        .contains(&node_id)
    {
        let idx = state.run_offset + (node_id - NODE_RUN_CANCEL_BASE) as usize;
        if let Some(rid) = state.runs.get(idx).map(|r| r.id) {
            state.cancel_run(rid, bus);
        }
    } else if (NODE_APPROVAL_SELECT_BASE..NODE_APPROVAL_SELECT_BASE + MAX_VISIBLE_APPROVALS as u64)
        .contains(&node_id)
    {
        let idx = state.approval_offset + (node_id - NODE_APPROVAL_SELECT_BASE) as usize;
        if let Some(id) = state.items.get(idx).map(|i| i.id) {
            state.select_approval(id, bus);
        }
    } else if (NODE_APPROVE_BASE..NODE_APPROVE_BASE + MAX_VISIBLE_APPROVALS as u64)
        .contains(&node_id)
    {
        let idx = state.approval_offset + (node_id - NODE_APPROVE_BASE) as usize;
        if let Some(id) = state.items.get(idx).map(|i| i.id) {
            state.approve_once(id, bus);
        }
    } else if (NODE_DENY_BASE..NODE_DENY_BASE + MAX_VISIBLE_APPROVALS as u64).contains(&node_id) {
        let idx = state.approval_offset + (node_id - NODE_DENY_BASE) as usize;
        if let Some(id) = state.items.get(idx).map(|i| i.id) {
            state.deny_approval(id, bus);
        }
    } else if (NODE_REVOKE_BASE..NODE_REVOKE_BASE + MAX_VISIBLE_SUBJECTS as u64).contains(&node_id)
    {
        let idx = (node_id - NODE_REVOKE_BASE) as usize;
        if let Some(pid) = state.subjects.get(idx).map(|s| s.pid) {
            state.revoke_pid(pid, bus);
        }
    } else if (NODE_FW_ALLOW_BASE..NODE_FW_ALLOW_BASE + MAX_VISIBLE_FW as u64).contains(&node_id) {
        let idx = (node_id - NODE_FW_ALLOW_BASE) as usize;
        if let Some(target) = state.fw_rows.get(idx).map(|r| r.target.clone()) {
            state.set_app_firewall_policy(&target, "allow_web", bus);
        }
    } else if (NODE_FW_DENY_BASE..NODE_FW_DENY_BASE + MAX_VISIBLE_FW as u64).contains(&node_id) {
        let idx = (node_id - NODE_FW_DENY_BASE) as usize;
        if let Some(target) = state.fw_rows.get(idx).map(|r| r.target.clone()) {
            state.set_app_firewall_policy(&target, "deny", bus);
        }
    } else if (NODE_HISTORY_UNDO_BASE..NODE_HISTORY_UNDO_BASE + MAX_HISTORY_MISSIONS as u64)
        .contains(&node_id)
    {
        let idx = (node_id - NODE_HISTORY_UNDO_BASE) as usize;
        let mid = state.historical_missions().get(idx).map(|m| m.id);
        if let Some(mid) = mid {
            state.undo_mission(mid, bus);
        }
    } else if (NODE_DIFF_BASE..NODE_DIFF_BASE + MAX_VISIBLE_SNAPS as u64).contains(&node_id) {
        let idx = (node_id - NODE_DIFF_BASE) as usize;
        if let Some(snap) = state.snapshots.get(idx).cloned() {
            state.inspect_snap_diff(&snap, bus);
        }
    } else if (NODE_ROLLBACK_BASE..NODE_ROLLBACK_BASE + MAX_VISIBLE_SNAPS as u64).contains(&node_id)
    {
        let idx = (node_id - NODE_ROLLBACK_BASE) as usize;
        if let Some(snap) = state.snapshots.get(idx).cloned() {
            state.rollback_snapshot(&snap, bus);
        }
    }
}

fn push_scene(
    window_id: u64,
    state: &mut GuardState,
    bus: &mut impl GuardBus,
) -> Result<(), GuardFailure> {
    state.sync_feedback_focus();
    let (nodes, cmds) = state.render_scene_mut();
    state.pending_focus_request = None;
    let bin = encode_cmds_to_binary(&cmds);
    let req = set_scene_binary_request(window_id, nodes, bin);
    let resp = bus.call(&req).map_err(|e| GuardFailure {
        stage: "ui_scene",
        reason: String::from(e.as_str()),
        exit_code: 3,
    })?;
    if let Err(err) = resp.status {
        return Err(GuardFailure {
            stage: "ui_scene",
            reason: String::from(err.as_str()),
            exit_code: 3,
        });
    }
    Ok(())
}

fn close_window(window_id: u64, bus: &mut impl GuardBus) {
    let _ = bus.call(&ui_req(
        "close",
        vec![(String::from("window_id"), Value::U64(window_id))],
    ));
}

pub(super) fn ui_req(action: &str, args: Vec<(String, Value)>) -> CallRequest {
    CallRequest {
        service: String::from("ui"),
        action: String::from(action),
        resource: String::from("service:ui"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}
