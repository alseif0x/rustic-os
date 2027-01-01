// SPDX-License-Identifier: Apache-2.0
//! Modular `#![no_std]` controller and event loop for the Live `RBus` Inspector
//! (`/bin/rbus-inspector.elf`).
//!
//! Layout:
//! - `mod.rs`: public config/report types, IPC event loop, and UI request helpers
//! - `state.rs`: live RBus polling, theme/accent sync, filtering, and administrative actions
//! - `render.rs`: Aurora Forge v5 4-view observability UI (`Subjects`, `Events`, `Services`, `UI Trees`)
//! - `tests.rs`: unit tests exercising all 4 tabs, theme/accent sync, filtering, resize, and actions

mod render;
mod state;
#[cfg(test)]
mod tests;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};
use rustic_ui::{Rect, WindowChrome};

use self::state::{InspectorState, InspectorTab};

pub(super) const DEFAULT_WIN_X: u64 = 100;
pub(super) const DEFAULT_WIN_Y: u64 = 48;
pub(super) const DEFAULT_WIN_W: u64 = 760;
pub(super) const DEFAULT_WIN_H: u64 = 480;

pub(super) const MIN_CLIENT_W: u32 = 320;
pub(super) const MIN_CLIENT_H: u32 = 240;
pub(super) const MAX_CLIENT_W: u32 = 3840;
pub(super) const MAX_CLIENT_H: u32 = 2160;

pub(super) const NODE_REFRESH: u64 = 1;
pub(super) const NODE_TAB_SUBJECTS: u64 = 2;
pub(super) const NODE_TAB_EVENTS: u64 = 3;
pub(super) const NODE_TAB_SERVICES: u64 = 4;
pub(super) const NODE_TAB_TREES: u64 = 5;
pub(super) const NODE_FILTER_INPUT: u64 = 6;
pub(super) const NODE_FILTER_CLEAR: u64 = 7;
pub(super) const NODE_SUMMARY_LABEL: u64 = 10;
pub(super) const NODE_STATUS_LABEL: u64 = 11;
pub(super) const NODE_REVOKE_BASE: u64 = 100;
pub(super) const NODE_WF_RUN_BASE: u64 = 200;
pub(super) const NODE_WIN_SEL_BASE: u64 = 300;
pub(super) const NODE_TREE_ROW_BASE: u64 = 400;

pub(super) const MAX_VISIBLE_SUBJECTS: usize = 6;
pub(super) const MAX_VISIBLE_MISSIONS: usize = 4;
pub(super) const MAX_VISIBLE_EVENTS: usize = 12;
pub(super) const MAX_VISIBLE_WF_DEFS: usize = 5;
pub(super) const MAX_VISIBLE_FW: usize = 4;
pub(super) const MAX_VISIBLE_WINDOWS: usize = 10;
pub(super) const MAX_VISIBLE_TREE_NODES: usize = 14;
const MAX_FILTER_LEN: usize = 48;

/// Abstract `RBus` backend consumed by [`execute`].
pub trait InspectorBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError>;
    fn list_services(&mut self) -> Result<Vec<String>, RBusError>;
    fn clock_ticks(&self) -> u64;
    fn sleep_briefly(&mut self);
}

/// Invocation parameters for `/bin/rbus-inspector.elf`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InspectorConfig {
    pub win_x: u64,
    pub win_y: u64,
    pub win_w: u64,
    pub win_h: u64,
    pub max_events: usize,
}

impl InspectorConfig {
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

/// Summary emitted when `/bin/rbus-inspector.elf` exits cleanly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InspectorReport {
    pub window_id: u64,
    pub actions: usize,
    pub events_handled: usize,
}

impl InspectorReport {
    pub fn format_line(&self) -> String {
        format!(
            "RBUS_INSPECTOR ok window_id={} actions={} events={}\r\n",
            self.window_id, self.actions, self.events_handled
        )
    }
}

/// Failure report emitted when `/bin/rbus-inspector.elf` cannot start or loses IPC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InspectorFailure {
    pub stage: &'static str,
    pub reason: String,
    pub exit_code: u64,
}

impl InspectorFailure {
    pub fn format_line(&self) -> String {
        format!(
            "RBUS_INSPECTOR err stage={} reason={}\r\n",
            self.stage, self.reason
        )
    }
}

/// Runs the Live `RBus` Inspector GUI event loop over `bus`.
pub fn execute(
    config: &InspectorConfig,
    bus: &mut impl InspectorBus,
) -> Result<InspectorReport, InspectorFailure> {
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
                Value::Str(String::from("RBus Inspector")),
            ),
            (String::from("x"), Value::U64(config.win_x)),
            (String::from("y"), Value::U64(config.win_y)),
            (String::from("w"), Value::U64(config.win_w)),
            (String::from("h"), Value::U64(config.win_h)),
        ],
    );
    let open_resp = bus.call(&open_req).map_err(|e| InspectorFailure {
        stage: "ui_open",
        reason: String::from(e.as_str()),
        exit_code: 2,
    })?;
    if let Err(err) = open_resp.status {
        return Err(InspectorFailure {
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
        .ok_or_else(|| InspectorFailure {
            stage: "ui_open",
            reason: String::from("missing_window_id"),
            exit_code: 2,
        })?;

    let mut state = InspectorState::new(
        client.w.clamp(MIN_CLIENT_W, MAX_CLIENT_W),
        client.h.clamp(MIN_CLIENT_H, MAX_CLIENT_H),
        window_id,
    );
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
                let prev_fp = state.fingerprint();
                let theme_changed = state.sync_theme(bus);
                state.refresh(bus);
                if (theme_changed || state.fingerprint() != prev_fp)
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

        match action {
            "close" => {
                close_window(window_id, bus);
                break;
            }
            "shell_config_changed" => {
                let _ = state.sync_theme(bus);
                let _ = push_scene(window_id, &state, bus);
            }
            "resize" => {
                if let Some((w_s, h_s)) = arg.trim().split_once('x')
                    && let (Ok(nw), Ok(nh)) = (w_s.parse::<u32>(), h_s.parse::<u32>())
                {
                    state.client_w = nw.clamp(MIN_CLIENT_W, MAX_CLIENT_W);
                    state.client_h = nh.clamp(MIN_CLIENT_H, MAX_CLIENT_H);
                    let _ = push_scene(window_id, &state, bus);
                }
            }
            "focus" => {
                state.filter_focused = node_id == NODE_FILTER_INPUT;
                let _ = push_scene(window_id, &state, bus);
            }
            "set_value" | "submit" if node_id == NODE_FILTER_INPUT => {
                state.filter_query = truncate_raw(arg.trim(), MAX_FILTER_LEN);
                state.filter_focused = action == "set_value";
                let _ = push_scene(window_id, &state, bus);
            }
            "key" if state.filter_focused => {
                if handle_filter_key(&mut state, arg) {
                    let _ = push_scene(window_id, &state, bus);
                }
            }
            "key" => {
                if state.handle_inspect_shortcut(arg, bus) {
                    let _ = push_scene(window_id, &state, bus);
                }
            }
            "click" => {
                handle_click(&mut state, node_id, bus);
                let _ = push_scene(window_id, &state, bus);
            }
            _ => {}
        }
    }

    Ok(InspectorReport {
        window_id,
        actions: state.actions_performed,
        events_handled,
    })
}

fn handle_filter_key(state: &mut InspectorState, key: &str) -> bool {
    match key {
        "Backspace" => state.filter_query.pop().is_some(),
        "Escape" | "Enter" => {
            state.filter_focused = false;
            true
        }
        s if s.len() == 1 => {
            let b = s.as_bytes()[0];
            if (0x20..=0x7E).contains(&b) && state.filter_query.len() < MAX_FILTER_LEN {
                state.filter_query.push(b as char);
                true
            } else {
                false
            }
        }
        _ => false,
    }
}

fn handle_click(state: &mut InspectorState, node_id: u64, bus: &mut impl InspectorBus) {
    if node_id == NODE_FILTER_INPUT {
        state.filter_focused = true;
        return;
    }
    state.filter_focused = false;

    if node_id == NODE_FILTER_CLEAR {
        state.filter_query.clear();
        state.status_line = String::from("Filter cleared");
    } else if node_id == NODE_TAB_SUBJECTS {
        state.tab = InspectorTab::Subjects;
        state.refresh(bus);
    } else if node_id == NODE_TAB_EVENTS {
        state.tab = InspectorTab::Events;
        state.refresh(bus);
    } else if node_id == NODE_TAB_SERVICES {
        state.tab = InspectorTab::Services;
        state.refresh(bus);
    } else if node_id == NODE_TAB_TREES {
        state.tab = InspectorTab::Trees;
        state.refresh(bus);
    } else if node_id == NODE_REFRESH {
        state.sync_theme(bus);
        state.refresh(bus);
    } else if (NODE_REVOKE_BASE..NODE_REVOKE_BASE + MAX_VISIBLE_SUBJECTS as u64).contains(&node_id)
    {
        let idx = (node_id - NODE_REVOKE_BASE) as usize;
        if let Some(pid) = state.filtered_subjects().get(idx).map(|s| s.pid) {
            state.revoke_pid(pid, bus);
        }
    } else if (NODE_WF_RUN_BASE..NODE_WF_RUN_BASE + MAX_VISIBLE_WF_DEFS as u64).contains(&node_id) {
        let idx = (node_id - NODE_WF_RUN_BASE) as usize;
        if let Some(name) = state.filtered_workflows().get(idx).map(|w| w.name.clone()) {
            state.run_workflow_offline(&name, bus);
        }
    } else if (NODE_WIN_SEL_BASE..NODE_WIN_SEL_BASE + MAX_VISIBLE_WINDOWS as u64).contains(&node_id)
    {
        let idx = (node_id - NODE_WIN_SEL_BASE) as usize;
        if let Some(wid) = state.windows.get(idx).map(|w| w.id) {
            state.select_window(wid, bus);
        }
    }
}

fn push_scene(
    window_id: u64,
    state: &InspectorState,
    bus: &mut impl InspectorBus,
) -> Result<(), InspectorFailure> {
    let (nodes, cmds) = state.render_scene();
    let req = ui_req(
        "set_scene",
        vec![
            (String::from("window_id"), Value::U64(window_id)),
            (String::from("nodes"), Value::List(nodes)),
            (String::from("cmds"), Value::List(cmds)),
        ],
    );
    let resp = bus.call(&req).map_err(|e| InspectorFailure {
        stage: "ui_scene",
        reason: String::from(e.as_str()),
        exit_code: 3,
    })?;
    if let Err(err) = resp.status {
        return Err(InspectorFailure {
            stage: "ui_scene",
            reason: String::from(err.as_str()),
            exit_code: 3,
        });
    }
    Ok(())
}

fn close_window(window_id: u64, bus: &mut impl InspectorBus) {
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

fn truncate_raw(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

pub(super) fn truncate_ascii(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    if s.chars().count() <= max_chars {
        return String::from(s);
    }
    if max_chars <= 2 {
        return s.chars().take(max_chars).collect();
    }
    let keep = max_chars.saturating_sub(2);
    let mut out: String = s.chars().take(keep).collect();
    out.push_str("..");
    out
}
