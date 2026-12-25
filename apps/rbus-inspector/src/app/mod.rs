// SPDX-License-Identifier: Apache-2.0
//! Modular `#![no_std]` controller and event loop for the Live `RBus` Inspector
//! (`/bin/rbus-inspector.elf`).
//!
//! Layout:
//! - `mod.rs`: public config/report types, IPC event loop, and UI scene helpers
//! - `state.rs`: live RBus polling, subject aggregation, PID revocation, and offline workflow runs
//! - `render.rs`: 4-tab observability UI (`Subjects`, `Events`, `Services`, `UI Trees`)
//! - `tests.rs`: unit tests exercising all 4 tabs and interactive actions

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

pub(super) const NODE_REFRESH: u64 = 1;
pub(super) const NODE_TAB_SUBJECTS: u64 = 2;
pub(super) const NODE_TAB_EVENTS: u64 = 3;
pub(super) const NODE_TAB_SERVICES: u64 = 4;
pub(super) const NODE_TAB_TREES: u64 = 5;
pub(super) const NODE_SUMMARY_LABEL: u64 = 10;
pub(super) const NODE_STATUS_LABEL: u64 = 11;
pub(super) const NODE_REVOKE_BASE: u64 = 100;
pub(super) const NODE_WF_RUN_BASE: u64 = 200;
pub(super) const NODE_WIN_SEL_BASE: u64 = 300;
pub(super) const NODE_TREE_ROW_BASE: u64 = 400;

pub(super) const MAX_VISIBLE_SUBJECTS: usize = 6;
pub(super) const MAX_VISIBLE_MISSIONS: usize = 4;
pub(super) const MAX_VISIBLE_EVENTS: usize = 14;
pub(super) const MAX_VISIBLE_WF_DEFS: usize = 5;
pub(super) const MAX_VISIBLE_FW: usize = 4;
pub(super) const MAX_VISIBLE_WINDOWS: usize = 10;
pub(super) const MAX_VISIBLE_TREE_NODES: usize = 14;

pub(super) const BG_COLOR: u32 = 0xFF0F_172A;
pub(super) const HEADER_BG: u32 = 0xFF1E_293B;
pub(super) const PANEL_BG: u32 = 0xFF16_2032;
pub(super) const ROW_BG: u32 = 0xFF1C_283B;
pub(super) const ROW_SEL_BG: u32 = 0xFF1D_4ED8;
pub(super) const BORDER_COLOR: u32 = 0xFF33_4155;
pub(super) const TAB_ACTIVE_BG: u32 = 0xFF25_63EB;
pub(super) const TAB_INACTIVE_BG: u32 = 0xFF33_4155;
pub(super) const STATUS_BG: u32 = 0xFF09_0E1A;
pub(super) const TEXT_PRIMARY: u32 = 0xFFF8_FAFC;
pub(super) const TEXT_MUTED: u32 = 0xFF94_A3B8;
pub(super) const CYAN_TEXT: u32 = 0xFF38_BDF8;
pub(super) const EMERALD_TEXT: u32 = 0xFF4A_DE80;
pub(super) const EMERALD_BG: u32 = 0xFF15_803D;
pub(super) const CRIMSON_TEXT: u32 = 0xFFF8_7171;
pub(super) const CRIMSON_BG: u32 = 0xFFB9_1C1C;
pub(super) const AMBER_TEXT: u32 = 0xFFFB_BF24;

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

    let mut state = InspectorState::new(client.w.max(320), client.h.max(200), window_id);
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
                state.refresh(bus);
                if state.fingerprint() != prev_fp && push_scene(window_id, &state, bus).is_err() {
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
            "resize" => {
                if let Some((w_s, h_s)) = arg.trim().split_once('x')
                    && let (Ok(nw), Ok(nh)) = (w_s.parse::<u32>(), h_s.parse::<u32>())
                {
                    state.client_w = nw.max(320);
                    state.client_h = nh.max(200);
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

fn handle_click(state: &mut InspectorState, node_id: u64, bus: &mut impl InspectorBus) {
    if node_id == NODE_TAB_SUBJECTS {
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
        state.refresh(bus);
    } else if (NODE_REVOKE_BASE..NODE_REVOKE_BASE + MAX_VISIBLE_SUBJECTS as u64).contains(&node_id)
    {
        let idx = (node_id - NODE_REVOKE_BASE) as usize;
        if let Some(pid) = state.subjects.get(idx).map(|s| s.pid) {
            state.revoke_pid(pid, bus);
        }
    } else if (NODE_WF_RUN_BASE..NODE_WF_RUN_BASE + MAX_VISIBLE_WF_DEFS as u64).contains(&node_id) {
        let idx = (node_id - NODE_WF_RUN_BASE) as usize;
        if let Some(name) = state.workflows.get(idx).map(|w| w.name.clone()) {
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

pub(super) fn cmd_rect(kind: &str, x: u64, y: u64, w: u64, h: u64, color: u32) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from(kind))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("w"), Value::U64(w)),
        (String::from("h"), Value::U64(h)),
        (String::from("color"), Value::U64(u64::from(color))),
    ])
}

pub(super) fn cmd_text(x: u64, y: u64, color: u32, text: &str) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from("text"))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("color"), Value::U64(u64::from(color))),
        (String::from("text"), Value::Str(String::from(text))),
    ])
}

pub(super) fn make_node(
    id: u64,
    role: &str,
    name: &str,
    text: &str,
    bounds: (u64, u64, u64, u64),
    actions: &[&str],
    children: Vec<Value>,
) -> Value {
    Value::Map(vec![
        (String::from("id"), Value::U64(id)),
        (String::from("role"), Value::Str(String::from(role))),
        (String::from("name"), Value::Str(String::from(name))),
        (String::from("text"), Value::Str(String::from(text))),
        (String::from("value"), Value::Str(String::new())),
        (String::from("href"), Value::Str(String::new())),
        (String::from("focused"), Value::Bool(false)),
        (String::from("x"), Value::U64(bounds.0)),
        (String::from("y"), Value::U64(bounds.1)),
        (String::from("w"), Value::U64(bounds.2)),
        (String::from("h"), Value::U64(bounds.3)),
        (
            String::from("actions"),
            Value::List(
                actions
                    .iter()
                    .map(|&a| Value::Str(String::from(a)))
                    .collect(),
            ),
        ),
        (String::from("children"), Value::List(children)),
    ])
}

pub(super) fn truncate_ascii(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return String::from(s);
    }
    let keep = max_chars.saturating_sub(2);
    let mut out: String = s.chars().take(keep).collect();
    out.push_str("..");
    out
}
