// SPDX-License-Identifier: Apache-2.0
//! Multi-tab terminal session management (`Ctrl+Shift+T`, `Ctrl+Shift+W`, `Ctrl+Tab`,
//! clickable tab pills) and incremental reverse history search (`Ctrl+R`) for
//! `/bin/desktop-term.elf`.

#![forbid(unsafe_code)]

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::Value;

use crate::vt100::Vt100Screen;

use super::selection::TermSelection;
use super::{
    ActivePty, KeyOutcome, LogicalLine, MAX_INPUT_CHARS, TermBus, TermState, commands,
    compute_grid_cols, compute_grid_rows, pty_request,
};

/// Maximum number of concurrent terminal tabs in one window.
pub const MAX_TABS: usize = 8;

/// Semantic node IDs for the clean `30dp` top tab strip.
pub const NODE_TAB_BASE: u64 = 500;
pub const NODE_TAB_CLOSE_BASE: u64 = 520;
pub const NODE_TAB_NEW: u64 = 540;

/// Incremental `Ctrl+R` reverse history search state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReverseSearchState {
    pub query: String,
    pub match_offset: usize,
    pub matched: Option<String>,
    pub saved_input: String,
}

impl ReverseSearchState {
    pub fn new(saved_input: String, history: &[String]) -> Self {
        let mut s = Self {
            query: String::new(),
            match_offset: 0,
            matched: None,
            saved_input,
        };
        s.refresh_match(history);
        s
    }

    /// Recomputes `self.matched` by scanning `history` newest-to-oldest for `self.query`.
    pub fn refresh_match(&mut self, history: &[String]) {
        let matches: Vec<&String> = history
            .iter()
            .rev()
            .filter(|entry| {
                self.query.is_empty() || contains_ci(entry.as_str(), self.query.as_str())
            })
            .collect();
        if matches.is_empty() {
            self.matched = None;
            self.match_offset = 0;
        } else {
            let idx = self.match_offset % matches.len();
            self.match_offset = idx;
            self.matched = Some(matches[idx].clone());
        }
    }

    /// Advances to the next older matching history entry (wrapping around).
    pub fn cycle_older(&mut self, history: &[String]) {
        self.match_offset = self.match_offset.saturating_add(1);
        self.refresh_match(history);
    }

    /// Formats the classic incremental search prompt line `(reverse-i-search)'query': match`.
    pub fn format_prompt(&self) -> String {
        let hit = self.matched.as_deref().unwrap_or("");
        format!("(reverse-i-search)'{}': {}", self.query, hit)
    }
}

fn contains_ci(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    if n.len() > h.len() {
        return false;
    }
    h.windows(n.len())
        .any(|w| w.iter().zip(n).all(|(a, b)| a.eq_ignore_ascii_case(b)))
}

/// Complete independent state of one background terminal tab.
#[derive(Clone, Debug)]
pub(super) struct TermTabSnapshot {
    pub logical_lines: Vec<LogicalLine>,
    pub output_lines: Vec<String>,
    pub raw_ansi_lines: Vec<String>,
    pub scroll_offset: usize,
    pub input_buf: String,
    pub cursor_pos: usize,
    pub cwd: String,
    pub cmd_history: Vec<String>,
    pub history_idx: Option<usize>,
    pub vt: Vt100Screen,
    pub active_pty: Option<ActivePty>,
    pub selection: Option<TermSelection>,
    pub reverse_search: Option<ReverseSearchState>,
}

/// Slot in `TermState::tabs`: the currently focused tab lives directly on `TermState`'s
/// fields (`Active`), while inactive tabs are parked as boxed snapshots (`Background`).
#[derive(Clone, Debug)]
pub(super) enum TabSlot {
    Active,
    Background(Box<TermTabSnapshot>),
}

/// Lightweight tab header descriptor for rendering the `30dp` tab strip.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TabMeta {
    pub index: usize,
    pub label: String,
    pub active: bool,
    pub has_pty: bool,
}

/// Outcome of closing a tab (`Ctrl+Shift+W`, tab `×` button, or `exit`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TabCloseOutcome {
    Switched,
    CloseWindow,
}

fn short_tab_label(index: usize, cwd: &str, pty: Option<&ActivePty>) -> String {
    if let Some(p) = pty {
        let prog = p.program.split_whitespace().next().unwrap_or("pty");
        let base = prog.rsplit('/').next().unwrap_or(prog);
        return format!("{}: {base}", index + 1);
    }
    let dir = if cwd == "/" {
        "/"
    } else {
        cwd.rsplit('/').find(|s| !s.is_empty()).unwrap_or("/")
    };
    format!("{}: {dir}", index + 1)
}

impl TermState {
    /// Returns the number of open terminal tabs (`1..=MAX_TABS`).
    pub fn tab_count(&self) -> usize {
        self.tabs.len().max(1)
    }

    /// Returns the 0-based index of the currently active tab.
    pub fn active_tab_index(&self) -> usize {
        self.active_tab
    }

    /// Returns whether `Ctrl+R` reverse-i-search mode is currently active.
    pub fn is_reverse_searching(&self) -> bool {
        self.reverse_search.is_some()
    }

    /// Returns the current reverse-i-search state, if active.
    pub fn reverse_search_state(&self) -> Option<&ReverseSearchState> {
        self.reverse_search.as_ref()
    }

    /// Returns display metadata for all open tabs for the `30dp` top tab strip.
    pub fn tab_metas(&self) -> Vec<TabMeta> {
        self.tabs
            .iter()
            .enumerate()
            .map(|(idx, slot)| match slot {
                TabSlot::Active => TabMeta {
                    index: idx,
                    label: short_tab_label(idx, &self.cwd, self.active_pty.as_ref()),
                    active: true,
                    has_pty: self.active_pty.is_some(),
                },
                TabSlot::Background(snap) => TabMeta {
                    index: idx,
                    label: short_tab_label(idx, &snap.cwd, snap.active_pty.as_ref()),
                    active: false,
                    has_pty: snap.active_pty.is_some(),
                },
            })
            .collect()
    }

    fn take_active_snapshot(&mut self) -> TermTabSnapshot {
        let cols = compute_grid_cols(self.client_w);
        let rows = compute_grid_rows(self.client_h);
        TermTabSnapshot {
            logical_lines: core::mem::take(&mut self.logical_lines),
            output_lines: core::mem::take(&mut self.output_lines),
            raw_ansi_lines: core::mem::take(&mut self.raw_ansi_lines),
            scroll_offset: core::mem::take(&mut self.scroll_offset),
            input_buf: core::mem::take(&mut self.input_buf),
            cursor_pos: core::mem::take(&mut self.cursor_pos),
            cwd: core::mem::replace(&mut self.cwd, self.user_home.clone()),
            cmd_history: core::mem::take(&mut self.cmd_history),
            history_idx: self.history_idx.take(),
            vt: core::mem::replace(&mut self.vt, Vt100Screen::new(cols, rows)),
            active_pty: self.active_pty.take(),
            selection: self.selection.take(),
            reverse_search: self.reverse_search.take(),
        }
    }

    fn install_snapshot(&mut self, snap: TermTabSnapshot) {
        self.logical_lines = snap.logical_lines;
        self.output_lines = snap.output_lines;
        self.raw_ansi_lines = snap.raw_ansi_lines;
        self.scroll_offset = snap.scroll_offset;
        self.input_buf = snap.input_buf;
        self.cursor_pos = snap.cursor_pos;
        self.cwd = snap.cwd;
        self.cmd_history = snap.cmd_history;
        self.history_idx = snap.history_idx;
        self.vt = snap.vt;
        self.active_pty = snap.active_pty;
        self.selection = snap.selection;
        self.reverse_search = snap.reverse_search;
        self.context_menu = None;
        let cols = compute_grid_cols(self.client_w);
        let rows = compute_grid_rows(self.client_h);
        if self.vt.cols() != cols || self.vt.rows() != rows {
            self.vt.resize(cols, rows);
        }
        self.reflow_output_lines();
        let cap = self.max_visible_lines();
        let max_off = self.output_lines.len().saturating_sub(cap);
        self.scroll_offset = self.scroll_offset.min(max_off);
    }

    /// Opens a new tab (up to `MAX_TABS`), inheriting `cwd` and switching focus to it.
    pub fn new_tab(&mut self) -> bool {
        if self.tabs.len() >= MAX_TABS {
            return false;
        }
        let inherited_cwd = self.cwd.clone();
        let old_idx = self.active_tab;
        let snap = self.take_active_snapshot();
        if old_idx < self.tabs.len() {
            self.tabs[old_idx] = TabSlot::Background(Box::new(snap));
        }
        self.tabs.push(TabSlot::Active);
        self.active_tab = self.tabs.len() - 1;
        self.cwd = inherited_cwd;
        self.context_menu = None;
        self.push_line("Ready. Type 'help', 'ping <ip>', 'ip', or 'edit <path>'.");
        true
    }

    /// Switches focus to tab `target_idx`, parking the previously active tab.
    pub fn switch_tab(&mut self, target_idx: usize) -> bool {
        if target_idx >= self.tabs.len() || target_idx == self.active_tab {
            return false;
        }
        let old_idx = self.active_tab;
        let old_snap = self.take_active_snapshot();
        self.tabs[old_idx] = TabSlot::Background(Box::new(old_snap));
        let next_slot = core::mem::replace(&mut self.tabs[target_idx], TabSlot::Active);
        self.active_tab = target_idx;
        if let TabSlot::Background(snap) = next_slot {
            self.install_snapshot(*snap);
        }
        true
    }

    /// Cycles active tab forward (`+1`) or backward (`-1`, wrapping around).
    pub fn cycle_tab(&mut self, forward: bool) -> bool {
        let len = self.tabs.len();
        if len <= 1 {
            return false;
        }
        let next = if forward {
            (self.active_tab + 1) % len
        } else {
            (self.active_tab + len - 1) % len
        };
        self.switch_tab(next)
    }

    /// Closes tab `idx` (cleaning up any attached PTY). Closing the last remaining tab requests
    /// window exit via [`TabCloseOutcome::CloseWindow`].
    pub fn close_tab(&mut self, idx: usize, bus: &mut impl TermBus) -> TabCloseOutcome {
        if idx >= self.tabs.len() {
            return TabCloseOutcome::Switched;
        }
        if self.tabs.len() <= 1 {
            return TabCloseOutcome::CloseWindow;
        }
        if idx == self.active_tab {
            if let Some(pty) = self.active_pty.take() {
                close_pty_id(pty.pty_id, bus);
            }
            self.tabs.remove(idx);
            let next_idx = idx.min(self.tabs.len() - 1);
            let slot = core::mem::replace(&mut self.tabs[next_idx], TabSlot::Active);
            self.active_tab = next_idx;
            if let TabSlot::Background(snap) = slot {
                self.install_snapshot(*snap);
            }
        } else {
            let removed = self.tabs.remove(idx);
            if let TabSlot::Background(snap) = removed
                && let Some(pty) = snap.active_pty
            {
                close_pty_id(pty.pty_id, bus);
            }
            if idx < self.active_tab {
                self.active_tab -= 1;
            }
        }
        TabCloseOutcome::Switched
    }

    /// Closes any PTYs attached to background tabs when closing the terminal window.
    pub(super) fn close_background_ptys(&self, bus: &mut impl TermBus) {
        for slot in &self.tabs {
            if let TabSlot::Background(snap) = slot
                && let Some(pty) = &snap.active_pty
            {
                close_pty_id(pty.pty_id, bus);
            }
        }
    }

    /// Resizes all background tabs' `Vt100Screen` grids when the window resizes.
    pub(super) fn resize_background_tabs(&mut self, cols: usize, rows: usize) {
        for slot in &mut self.tabs {
            if let TabSlot::Background(snap) = slot {
                snap.vt.resize(cols, rows);
            }
        }
    }

    /// Handles clicks on the `30dp` top tab strip (`+` new tab, tab pill switch, `×` close).
    pub(super) fn handle_tab_click(
        &mut self,
        node_id: u64,
        bus: &mut impl TermBus,
    ) -> Option<KeyOutcome> {
        if node_id == NODE_TAB_NEW {
            return Some(if self.new_tab() {
                KeyOutcome::Redraw
            } else {
                KeyOutcome::Unchanged
            });
        }
        if (NODE_TAB_BASE..NODE_TAB_BASE + MAX_TABS as u64).contains(&node_id) {
            let idx = (node_id - NODE_TAB_BASE) as usize;
            return Some(if self.switch_tab(idx) {
                KeyOutcome::Redraw
            } else {
                KeyOutcome::Unchanged
            });
        }
        if (NODE_TAB_CLOSE_BASE..NODE_TAB_CLOSE_BASE + MAX_TABS as u64).contains(&node_id) {
            let idx = (node_id - NODE_TAB_CLOSE_BASE) as usize;
            return Some(match self.close_tab(idx, bus) {
                TabCloseOutcome::Switched => KeyOutcome::Redraw,
                TabCloseOutcome::CloseWindow => KeyOutcome::Exit,
            });
        }
        None
    }

    /// Enters `Ctrl+R` reverse-i-search mode or cycles to the next older matching command.
    pub fn trigger_reverse_search(&mut self) -> bool {
        if self.has_active_pty() {
            return false;
        }
        if let Some(rs) = self.reverse_search.as_mut() {
            rs.cycle_older(&self.cmd_history);
        } else {
            let saved = self.input_buf.clone();
            self.reverse_search = Some(ReverseSearchState::new(saved, &self.cmd_history));
        }
        self.scroll_offset = 0;
        true
    }

    /// Cancels `Ctrl+R` reverse-i-search mode and restores the saved input buffer.
    pub fn cancel_reverse_search(&mut self) -> bool {
        let Some(rs) = self.reverse_search.take() else {
            return false;
        };
        self.set_input_buf(rs.saved_input);
        true
    }

    /// Handles a key event while `Ctrl+R` reverse-i-search mode is active.
    pub(super) fn handle_reverse_search_key(
        &mut self,
        arg: &str,
        bus: &mut impl TermBus,
    ) -> KeyOutcome {
        match arg {
            "Escape" => {
                self.cancel_reverse_search();
                KeyOutcome::Redraw
            }
            "Backspace" => {
                if let Some(rs) = self.reverse_search.as_mut() {
                    rs.query.pop();
                    rs.match_offset = 0;
                    rs.refresh_match(&self.cmd_history);
                }
                KeyOutcome::Redraw
            }
            "Enter" => {
                let matched = self
                    .reverse_search
                    .take()
                    .and_then(|rs| rs.matched)
                    .unwrap_or_default();
                self.set_input_buf(matched);
                if self.input_buf.trim().is_empty() {
                    return KeyOutcome::Redraw;
                }
                // Execute the accepted command immediately.
                let raw_cmd = core::mem::take(&mut self.input_buf);
                self.cursor_pos = 0;
                self.history_idx = None;
                self.scroll_offset = 0;
                self.push_line(&format!("{}{raw_cmd}", super::PROMPT_PREFIX));
                let trimmed = raw_cmd.trim();
                if !trimmed.is_empty() {
                    if self.cmd_history.last().map(String::as_str) != Some(trimmed) {
                        self.cmd_history.push(String::from(trimmed));
                        if self.cmd_history.len() > super::MAX_CMD_HISTORY {
                            self.cmd_history.remove(0);
                        }
                    }
                    self.commands_run = self.commands_run.saturating_add(1);
                    if commands::run_line(self, trimmed, bus) {
                        return match self.close_tab(self.active_tab, bus) {
                            TabCloseOutcome::Switched => KeyOutcome::Redraw,
                            TabCloseOutcome::CloseWindow => KeyOutcome::Exit,
                        };
                    }
                }
                KeyOutcome::Redraw
            }
            "Left" | "Right" | "Tab" => {
                if let Some(rs) = self.reverse_search.take() {
                    let chosen = rs.matched.unwrap_or(rs.saved_input);
                    let clipped: String = chosen.chars().take(MAX_INPUT_CHARS).collect();
                    self.set_input_buf(clipped);
                }
                KeyOutcome::Redraw
            }
            other => {
                let mut chars = other.chars();
                if let (Some(ch), None) = (chars.next(), chars.next())
                    && !ch.is_control()
                {
                    if let Some(rs) = self.reverse_search.as_mut()
                        && rs.query.chars().count() < 128
                    {
                        rs.query.push(ch);
                        rs.match_offset = 0;
                        rs.refresh_match(&self.cmd_history);
                    }
                    return KeyOutcome::Redraw;
                }
                KeyOutcome::Unchanged
            }
        }
    }
}

fn close_pty_id(pty_id: u64, bus: &mut impl TermBus) {
    let _ = bus.call(&pty_request(
        "close",
        vec![
            (String::from("pty_id"), Value::U64(pty_id)),
            (String::from("exit_code"), Value::U64(0)),
        ],
    ));
}
