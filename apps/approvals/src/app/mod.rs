// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` state machine and semantic scene renderer for the graphical
//! Agent Guard control panel (`/bin/approvals.elf`).
//!
//! Modular layout (M61):
//! - `mod.rs`: public config/report types, IPC event loop, and UI scene helpers
//! - `state.rs`: live RBus polling & administrative actions (approvals, missions, audit, firewall)
//! - `diff.rs`: side-by-side visual diff model, `mission.diff` parser, and split-pane renderer
//! - `render.rs`: 4-tab UI layout (`Approvals`, `Missions`, `Audit/Grants`, `Firewall`)
//! - `tests.rs`: unit tests covering approvals, missions, side-by-side diff, audit, and firewall

mod diff;
mod render;
mod state;
#[cfg(test)]
mod tests;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};
use rustic_sdk::ui_kit::parse_event_origin;
use rustic_ui::{Rect, WindowChrome};

use self::state::{GuardState, GuardTab};

pub(super) const DEFAULT_WIN_X: u64 = 140;
pub(super) const DEFAULT_WIN_Y: u64 = 56;
pub(super) const DEFAULT_WIN_W: u64 = 740;
pub(super) const DEFAULT_WIN_H: u64 = 470;

pub(super) const NODE_REFRESH: u64 = 1;
pub(super) const NODE_TAB_APPROVALS: u64 = 2;
pub(super) const NODE_TAB_AUDIT: u64 = 3;
pub(super) const NODE_TAB_FIREWALL: u64 = 4;
pub(super) const NODE_TAB_MISSIONS: u64 = 5;
pub(super) const NODE_DIFF_PREV_FILE: u64 = 6;
pub(super) const NODE_DIFF_NEXT_FILE: u64 = 7;
pub(super) const NODE_APPROVAL_PREV: u64 = 8;
pub(super) const NODE_APPROVAL_NEXT: u64 = 9;
pub(super) const NODE_DIFF_LABEL: u64 = 50;
pub(super) const NODE_STATUS_LABEL: u64 = 51;
pub(super) const NODE_DIFF_VIEW_LABEL: u64 = 52;
pub(super) const NODE_APPROVE_BASE: u64 = 100;
pub(super) const NODE_DENY_BASE: u64 = 200;
pub(super) const NODE_DIFF_BASE: u64 = 300;
pub(super) const NODE_ROLLBACK_BASE: u64 = 400;
pub(super) const NODE_BR_DIFF_BASE: u64 = 500;
pub(super) const NODE_BR_MERGE_BASE: u64 = 600;
pub(super) const NODE_BR_DISCARD_BASE: u64 = 700;
pub(super) const NODE_REVOKE_BASE: u64 = 800;
pub(super) const NODE_FW_ALLOW_BASE: u64 = 900;
pub(super) const NODE_FW_DENY_BASE: u64 = 950;
pub(super) const NODE_MISSION_DIFF_BASE: u64 = 1000;
pub(super) const NODE_MISSION_MERGE_BASE: u64 = 1050;
pub(super) const NODE_MISSION_ROLLBACK_BASE: u64 = 1100;
pub(super) const NODE_DIFF_MERGE_ACTIVE: u64 = 1150;
pub(super) const NODE_DIFF_ROLLBACK_ACTIVE: u64 = 1151;
pub(super) const NODE_TICKET_LABEL_BASE: u64 = 1200;

pub(super) const MAX_VISIBLE_ROWS: usize = 3;
pub(super) const MAX_VISIBLE_BRANCHES: usize = 3;
pub(super) const MAX_VISIBLE_SNAPS: usize = 3;
pub(super) const MAX_VISIBLE_MISSIONS: usize = 3;
pub(super) const MAX_VISIBLE_SUBJECTS: usize = 4;
pub(super) const MAX_VISIBLE_AUDIT: usize = 7;
pub(super) const MAX_VISIBLE_FW: usize = 8;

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

/// Runs the Agent Guard GUI event loop over `bus`.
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
            (
                String::from("title"),
                Value::Str(String::from("Agent Guard")),
            ),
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
    push_scene(window_id, &state, bus)?;

    let mut events_handled = 0usize;
    let mut idle_polls = 0usize;
    loop {
        if config.max_events > 0 && events_handled >= config.max_events {
            close_window(window_id, bus);
            break;
        }
        let poll_req = ui_req(
            "poll_event",
            vec![(String::from("window_id"), Value::U64(window_id))],
        );
        let Ok(poll_resp) = bus.call(&poll_req) else {
            break;
        };
        if poll_resp.status.is_err() {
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
            if idle_polls.is_multiple_of(15) {
                let prev_items = state.items.clone();
                let prev_missions = state.missions.clone();
                let prev_orphans = state.orphans;
                let prev_snaps = state.snapshots.clone();
                let prev_subjects = state.subjects.clone();
                let prev_audit = state.audit_rows.clone();
                let prev_fw = state.fw_rows.clone();
                let theme_changed = state.sync_theme(bus);
                state.refresh(bus);
                if (theme_changed
                    || state.items != prev_items
                    || state.missions != prev_missions
                    || state.orphans != prev_orphans
                    || state.snapshots != prev_snaps
                    || state.subjects != prev_subjects
                    || state.audit_rows != prev_audit
                    || state.fw_rows != prev_fw)
                    && push_scene(window_id, &state, bus).is_err()
                {
                    break;
                }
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
                close_window(window_id, bus);
                break;
            }
            "resize" => {
                if let Some((w_s, h_s)) = arg.trim().split_once('x')
                    && let (Ok(nw), Ok(nh)) = (w_s.parse::<u32>(), h_s.parse::<u32>())
                {
                    state.client_w = nw.max(320);
                    state.client_h = nh.max(240);
                    let _ = push_scene(window_id, &state, bus);
                }
            }
            "click" => {
                handle_click(&mut state, node_id, allow_decision_click, bus);
                let _ = push_scene(window_id, &state, bus);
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

fn is_privileged_decision_node(node_id: u64) -> bool {
    node_id == NODE_DIFF_MERGE_ACTIVE
        || node_id == NODE_DIFF_ROLLBACK_ACTIVE
        || (NODE_APPROVE_BASE..NODE_APPROVE_BASE + MAX_VISIBLE_ROWS as u64).contains(&node_id)
        || (NODE_DENY_BASE..NODE_DENY_BASE + MAX_VISIBLE_ROWS as u64).contains(&node_id)
        || (NODE_ROLLBACK_BASE..NODE_ROLLBACK_BASE + MAX_VISIBLE_SNAPS as u64).contains(&node_id)
        || (NODE_BR_MERGE_BASE..NODE_BR_MERGE_BASE + MAX_VISIBLE_BRANCHES as u64).contains(&node_id)
        || (NODE_BR_DISCARD_BASE..NODE_BR_DISCARD_BASE + MAX_VISIBLE_BRANCHES as u64)
            .contains(&node_id)
        || (NODE_REVOKE_BASE..NODE_REVOKE_BASE + MAX_VISIBLE_SUBJECTS as u64).contains(&node_id)
        || (NODE_FW_ALLOW_BASE..NODE_FW_ALLOW_BASE + MAX_VISIBLE_FW as u64).contains(&node_id)
        || (NODE_FW_DENY_BASE..NODE_FW_DENY_BASE + MAX_VISIBLE_FW as u64).contains(&node_id)
        || (NODE_MISSION_MERGE_BASE..NODE_MISSION_MERGE_BASE + MAX_VISIBLE_MISSIONS as u64)
            .contains(&node_id)
        || (NODE_MISSION_ROLLBACK_BASE..NODE_MISSION_ROLLBACK_BASE + MAX_VISIBLE_MISSIONS as u64)
            .contains(&node_id)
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
    if node_id == NODE_TAB_APPROVALS {
        state.tab = GuardTab::Approvals;
        state.refresh(bus);
    } else if node_id == NODE_TAB_MISSIONS {
        state.tab = GuardTab::Missions;
        state.refresh(bus);
    } else if node_id == NODE_TAB_AUDIT {
        state.tab = GuardTab::Audit;
        state.refresh(bus);
    } else if node_id == NODE_TAB_FIREWALL {
        state.tab = GuardTab::Firewall;
        state.refresh(bus);
    } else if node_id == NODE_REFRESH {
        state.sync_theme(bus);
        state.refresh(bus);
    } else if node_id == NODE_DIFF_PREV_FILE {
        state.step_diff_file(-1);
    } else if node_id == NODE_DIFF_NEXT_FILE {
        state.step_diff_file(1);
    } else if node_id == NODE_APPROVAL_PREV {
        state.step_approval_offset(-1);
    } else if node_id == NODE_APPROVAL_NEXT {
        state.step_approval_offset(1);
    } else if node_id == NODE_DIFF_MERGE_ACTIVE {
        if let Some(mid) = state
            .active_diff
            .as_ref()
            .map(|d| d.mission_id)
            .filter(|&id| id > 0)
        {
            state.merge_mission(mid, bus);
        }
    } else if node_id == NODE_DIFF_ROLLBACK_ACTIVE {
        if let Some(mid) = state
            .active_diff
            .as_ref()
            .map(|d| d.mission_id)
            .filter(|&id| id > 0)
        {
            state.rollback_mission(mid, bus);
        }
    } else if (NODE_MISSION_DIFF_BASE..NODE_MISSION_DIFF_BASE + MAX_VISIBLE_MISSIONS as u64)
        .contains(&node_id)
    {
        let idx = (node_id - NODE_MISSION_DIFF_BASE) as usize;
        if let Some(mid) = state.missions.get(idx).map(|m| m.id) {
            state.inspect_mission_diff(mid, bus);
        }
    } else if (NODE_MISSION_MERGE_BASE..NODE_MISSION_MERGE_BASE + MAX_VISIBLE_MISSIONS as u64)
        .contains(&node_id)
    {
        let idx = (node_id - NODE_MISSION_MERGE_BASE) as usize;
        if let Some(mid) = state.missions.get(idx).map(|m| m.id) {
            state.merge_mission(mid, bus);
        }
    } else if (NODE_MISSION_ROLLBACK_BASE..NODE_MISSION_ROLLBACK_BASE + MAX_VISIBLE_MISSIONS as u64)
        .contains(&node_id)
    {
        let idx = (node_id - NODE_MISSION_ROLLBACK_BASE) as usize;
        if let Some(mid) = state.missions.get(idx).map(|m| m.id) {
            state.rollback_mission(mid, bus);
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
    } else if (NODE_REVOKE_BASE..NODE_REVOKE_BASE + MAX_VISIBLE_SUBJECTS as u64).contains(&node_id)
    {
        let idx = (node_id - NODE_REVOKE_BASE) as usize;
        if let Some(pid) = state.subjects.get(idx).map(|s| s.pid) {
            state.revoke_pid(pid, bus);
        }
    } else if (NODE_APPROVE_BASE..NODE_APPROVE_BASE + MAX_VISIBLE_ROWS as u64).contains(&node_id) {
        let idx = state.approval_offset + (node_id - NODE_APPROVE_BASE) as usize;
        if let Some(id) = state.items.get(idx).map(|i| i.id) {
            state.decide(id, true, bus);
        }
    } else if (NODE_DENY_BASE..NODE_DENY_BASE + MAX_VISIBLE_ROWS as u64).contains(&node_id) {
        let idx = state.approval_offset + (node_id - NODE_DENY_BASE) as usize;
        if let Some(id) = state.items.get(idx).map(|i| i.id) {
            state.decide(id, false, bus);
        }
    } else if (NODE_DIFF_BASE..NODE_DIFF_BASE + MAX_VISIBLE_SNAPS as u64).contains(&node_id) {
        let idx = (node_id - NODE_DIFF_BASE) as usize;
        if let Some(snap) = state.snapshots.get(idx).cloned() {
            state.inspect_diff(&snap, bus);
        }
    } else if (NODE_ROLLBACK_BASE..NODE_ROLLBACK_BASE + MAX_VISIBLE_SNAPS as u64).contains(&node_id)
    {
        let idx = (node_id - NODE_ROLLBACK_BASE) as usize;
        if let Some(snap) = state.snapshots.get(idx).cloned() {
            state.rollback_snapshot(&snap, bus);
        }
    } else if (NODE_BR_DIFF_BASE..NODE_BR_DIFF_BASE + MAX_VISIBLE_BRANCHES as u64)
        .contains(&node_id)
    {
        let idx = (node_id - NODE_BR_DIFF_BASE) as usize;
        if let Some(mid) = state.active_missions().get(idx).map(|m| m.id) {
            state.inspect_mission_diff_inline(mid, bus);
        }
    } else if (NODE_BR_MERGE_BASE..NODE_BR_MERGE_BASE + MAX_VISIBLE_BRANCHES as u64)
        .contains(&node_id)
    {
        let idx = (node_id - NODE_BR_MERGE_BASE) as usize;
        if let Some(mid) = state.active_missions().get(idx).map(|m| m.id) {
            state.merge_mission(mid, bus);
        }
    } else if (NODE_BR_DISCARD_BASE..NODE_BR_DISCARD_BASE + MAX_VISIBLE_BRANCHES as u64)
        .contains(&node_id)
    {
        let idx = (node_id - NODE_BR_DISCARD_BASE) as usize;
        if let Some(mid) = state.active_missions().get(idx).map(|m| m.id) {
            state.discard_mission(mid, bus);
        }
    }
}

fn push_scene(
    window_id: u64,
    state: &GuardState,
    bus: &mut impl GuardBus,
) -> Result<(), GuardFailure> {
    let (nodes, cmds) = state.render_scene();
    let req = ui_req(
        "set_scene",
        vec![
            (String::from("window_id"), Value::U64(window_id)),
            (String::from("nodes"), Value::List(nodes)),
            (String::from("cmds"), Value::List(cmds)),
        ],
    );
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
