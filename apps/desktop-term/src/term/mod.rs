// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` interactive graphical terminal state machine, Ring-3 PTY bridge,
//! ANSI/VT100 command dispatcher, and hardware keyboard event loop.

mod commands;
mod fs_cmds;
mod net_cmds;
mod posix_cmds;
pub mod scene;
pub mod selection;
mod sys_cmds;
pub mod tabs;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_v6;

pub use posix_cmds::{encode_key_for_pty, encode_shortcut_for_pty, strip_ansi};
use posix_cmds::{parse_size_arg, tokenize_kv_args};
use selection::{TermContextMenu, TermSelection};
use tabs::{ReverseSearchState, TabCloseOutcome, TabSlot};

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::{
    rbus::{CallRequest, CallResponse, RBusError, Value},
    ui_kit::{
        ShellThemeSnapshot, TerminalPalette, ThemePack, parse_shell_config,
        query_shell_config_request,
    },
};
use rustic_ui::{Rect, v5_client_rect};

use crate::vt100::Vt100Screen;

/// Default terminal window title.
pub const DEFAULT_TITLE: &str = "RusticOS Terminal";
/// Default window geometry in desktop pixels.
pub const DEFAULT_WIN_X: u64 = 40;
pub const DEFAULT_WIN_Y: u64 = 48;
pub const DEFAULT_WIN_W: u64 = 640;
pub const DEFAULT_WIN_H: u64 = 440;
/// `0` means interactive unlimited mode until `exit` or window `[X]` close.
pub const DEFAULT_MAX_EVENTS: usize = 0;

/// Terminal surface palette (Obsidian Slate Terminal defaults, ARGB8888).
pub const BG_COLOR: u32 = 0xFF0C_1018;
pub const HEADER_BG_COLOR: u32 = 0xFF17_1C28;
pub const DIVIDER_COLOR: u32 = 0xFF26_3042;
pub const HEADER_TEXT_COLOR: u32 = 0xFFB8_C2D1;
pub const OUTPUT_TEXT_COLOR: u32 = 0xFFE8_EEF8;
pub const PROMPT_TEXT_COLOR: u32 = 0xFF5A_93E3;
pub const INPUT_TEXT_COLOR: u32 = 0xFFF1_F5F9;
pub const CURSOR_COLOR: u32 = 0xFF5A_93E3;

/// Top header banner displayed inside the terminal surface.
pub const HEADER_BANNER: &str = "RusticOS VT100/256 PTY Terminal (type 'help', 'ansi', 'edit')";
/// Live interactive prompt prefix.
pub const PROMPT_PREFIX: &str = "rustic-gui> ";
/// Fixed bitmap font cell metrics.
pub const LINE_HEIGHT: u32 = 16;
pub const CHAR_WIDTH: u32 = 8;
/// Maximum visible output lines rendered simultaneously.
pub const MAX_VISIBLE_LINES: usize = 40;
/// Maximum scrollback output lines retained in memory.
pub const MAX_HISTORY_LINES: usize = 256;
/// Maximum command-history entries retained for Up/Down navigation.
pub const MAX_CMD_HISTORY: usize = 64;
/// Maximum input buffer length in Unicode scalar values.
pub const MAX_INPUT_CHARS: usize = 256;
/// Semantic node identifier reserved for the live prompt paragraph.
pub const PROMPT_NODE_ID: u64 = 100;

const MIN_WIN_DIM: u64 = 48;
pub(super) const PTY_STRIP_HEIGHT: u32 = 22;
pub(super) const MAX_LS_ENTRIES: usize = 64;
pub(super) const MAX_CAT_LINES: usize = 96;

/// Parsed optional `key=value` configuration for `/bin/desktop-term.elf`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TermConfig {
    pub title: String,
    pub win_x: u64,
    pub win_y: u64,
    pub win_w: u64,
    pub win_h: u64,
    pub max_events: usize,
}

impl Default for TermConfig {
    fn default() -> Self {
        Self {
            title: String::from(DEFAULT_TITLE),
            win_x: DEFAULT_WIN_X,
            win_y: DEFAULT_WIN_Y,
            win_w: DEFAULT_WIN_W,
            win_h: DEFAULT_WIN_H,
            max_events: DEFAULT_MAX_EVENTS,
        }
    }
}

impl TermConfig {
    /// Parses optional space-separated `key=value` tokens (supporting `"..."` quotes).
    pub fn parse(raw: &str) -> Result<Self, &'static str> {
        let mut cfg = Self::default();
        let tokens = tokenize_kv_args(raw)?;
        for token in tokens {
            let Some((key, value)) = token.split_once('=') else {
                return Err("malformed_arg");
            };
            if value.is_empty() {
                return Err("empty_arg_value");
            }
            match key {
                "title" => cfg.title = String::from(value),
                "win_x" => cfg.win_x = value.parse::<u64>().map_err(|_| "invalid_win_x")?,
                "win_y" => cfg.win_y = value.parse::<u64>().map_err(|_| "invalid_win_y")?,
                "win_w" => {
                    let parsed = value.parse::<u64>().map_err(|_| "invalid_win_w")?;
                    if parsed < MIN_WIN_DIM {
                        return Err("invalid_win_w");
                    }
                    cfg.win_w = parsed;
                }
                "win_h" => {
                    let parsed = value.parse::<u64>().map_err(|_| "invalid_win_h")?;
                    if parsed < MIN_WIN_DIM {
                        return Err("invalid_win_h");
                    }
                    cfg.win_h = parsed;
                }
                "max_events" => {
                    cfg.max_events = value.parse::<usize>().map_err(|_| "invalid_max_events")?;
                }
                _ => return Err("unknown_arg"),
            }
        }
        Ok(cfg)
    }
}

/// Abstract `RBus` transport and clock interface consumed by [`execute`].
pub trait TermBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError>;
    fn clock_ticks(&self) -> u64;
    fn sleep_briefly(&mut self);
}

/// Structured success summary produced by [`execute`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TermReport {
    pub window_id: u64,
    pub events_handled: usize,
    pub commands_run: usize,
    pub elapsed_ticks: u64,
}

impl TermReport {
    pub fn format_line(&self) -> String {
        format!(
            "DESKTOP_TERM ok window_id={} events={} commands={} ticks={}\r\n",
            self.window_id, self.events_handled, self.commands_run, self.elapsed_ticks
        )
    }
}

/// Structured error report produced by [`execute`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TermFailure {
    pub stage: &'static str,
    pub reason: String,
    pub exit_code: u64,
}

impl TermFailure {
    pub fn format_line(&self) -> String {
        format!(
            "DESKTOP_TERM err stage={} reason={}\r\n",
            self.stage, self.reason
        )
    }
}

/// Result of handling one keyboard event inside [`TermState`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyOutcome {
    Unchanged,
    Redraw,
    Exit,
}

#[derive(Clone, Debug)]
pub(super) struct ActivePty {
    pub pty_id: u64,
    pub program: String,
}

#[derive(Clone, Debug)]
pub(super) struct LogicalLine {
    pub text: String,
    pub is_ansi: bool,
}

/// In-memory graphical terminal state (multi-tab scrollback, VT100/256-color screen, live Ring-3 PTY).
#[derive(Clone, Debug)]
pub struct TermState {
    pub(super) title: String,
    pub(super) client_w: u32,
    pub(super) client_h: u32,
    pub(super) logical_lines: Vec<LogicalLine>,
    pub(super) output_lines: Vec<String>,
    pub(super) raw_ansi_lines: Vec<String>,
    pub(super) scroll_offset: usize,
    pub(super) input_buf: String,
    pub(super) cursor_pos: usize,
    pub(super) cwd: String,
    pub(super) user_home: String,
    pub(super) user_name: String,
    pub(super) cmd_history: Vec<String>,
    pub(super) history_idx: Option<usize>,
    pub(super) commands_run: usize,
    pub(super) vt: Vt100Screen,
    pub(super) active_pty: Option<ActivePty>,
    pub(super) shell_theme: ShellThemeSnapshot,
    pub(super) selection: Option<TermSelection>,
    pub(super) context_menu: Option<TermContextMenu>,
    tabs: Vec<TabSlot>,
    active_tab: usize,
    reverse_search: Option<ReverseSearchState>,
}

impl TermState {
    /// Creates a new terminal session for a client surface of `client_w × client_h` pixels.
    pub fn new(title: String, client_w: u32, client_h: u32) -> Self {
        let cols = compute_grid_cols(client_w);
        let rows = compute_grid_rows(client_h);
        let welcome = String::from("Ready. Type 'help', 'ping <ip>', 'ip', or 'edit <path>'.");
        let mut state = Self {
            title,
            client_w,
            client_h,
            logical_lines: Vec::new(),
            output_lines: Vec::new(),
            raw_ansi_lines: Vec::new(),
            scroll_offset: 0,
            input_buf: String::new(),
            cursor_pos: 0,
            cwd: String::from("/"),
            user_home: String::from("/"),
            user_name: String::from("rustic"),
            cmd_history: Vec::new(),
            history_idx: None,
            commands_run: 0,
            vt: Vt100Screen::new(cols, rows),
            active_pty: None,
            shell_theme: ShellThemeSnapshot::default(),
            selection: None,
            context_menu: None,
            tabs: vec![TabSlot::Active],
            active_tab: 0,
            reverse_search: None,
        };
        state.push_line(&welcome);
        state
    }

    /// Resolves the effective [`ThemePack`] matching `ShellThemeSnapshot::palette()`.
    pub fn effective_theme_pack(&self) -> ThemePack {
        if !self.shell_theme.dark {
            ThemePack::Alabaster
        } else {
            match self.shell_theme.theme_pack {
                ThemePack::Alabaster => ThemePack::Obsidian,
                other => other,
            }
        }
    }

    /// Returns the curated Desktop v6 [`TerminalPalette`] for the active theme pack.
    pub fn terminal_palette(&self) -> TerminalPalette {
        self.effective_theme_pack().terminal_palette()
    }

    pub(super) fn sync_session_from_bus(&mut self, bus: &mut impl TermBus) {
        let req = CallRequest {
            service: String::from("session"),
            action: String::from("status"),
            resource: String::from("service:session"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        if let Ok(resp) = bus.call(&req)
            && resp.status.is_ok()
        {
            if let Some(u) = resp.payload.get("user").and_then(Value::as_str)
                && !u.is_empty()
            {
                self.user_name = String::from(u);
            }
            if let Some(h) = resp.payload.get("home").and_then(Value::as_str)
                && h.starts_with('/')
            {
                self.user_home = String::from(h);
                self.cwd = String::from(h);
            }
        }
    }

    pub(super) fn set_input_buf(&mut self, next: String) {
        self.cursor_pos = next.chars().count();
        self.input_buf = next;
    }

    fn char_byte_offset(&self, char_idx: usize) -> usize {
        self.input_buf
            .char_indices()
            .nth(char_idx)
            .map_or(self.input_buf.len(), |(b, _)| b)
    }

    fn insert_char_at_cursor(&mut self, ch: char) -> bool {
        let len = self.input_buf.chars().count();
        if len >= MAX_INPUT_CHARS {
            return false;
        }
        let pos = self.cursor_pos.min(len);
        let byte_idx = self.char_byte_offset(pos);
        self.input_buf.insert(byte_idx, ch);
        self.cursor_pos = pos + 1;
        true
    }

    fn backspace_at_cursor(&mut self) -> bool {
        let len = self.input_buf.chars().count();
        let pos = self.cursor_pos.min(len);
        if pos == 0 {
            return false;
        }
        let byte_idx = self.char_byte_offset(pos - 1);
        self.input_buf.remove(byte_idx);
        self.cursor_pos = pos - 1;
        true
    }

    fn delete_at_cursor(&mut self) -> bool {
        let len = self.input_buf.chars().count();
        let pos = self.cursor_pos.min(len);
        if pos >= len {
            return false;
        }
        let byte_idx = self.char_byte_offset(pos);
        self.input_buf.remove(byte_idx);
        true
    }

    /// Updates the live Aurora Forge Dark/Light + Accent snapshot.
    pub fn set_shell_theme(&mut self, snap: ShellThemeSnapshot) {
        self.shell_theme = snap;
    }

    /// Appends one rendered line to scrollback history (used by host visual previews and tests).
    pub fn push_output_line(&mut self, line: String) {
        self.output_lines.push(line);
    }

    /// Returns the current live input line text.
    pub fn input_buf(&self) -> &str {
        &self.input_buf
    }

    /// Returns whether a Ring-3 PTY child is currently attached.
    pub fn has_active_pty(&self) -> bool {
        self.active_pty.is_some()
    }

    /// Returns the underlying VT100/256-color screen buffer for inspection/testing.
    pub fn vt_screen(&self) -> &Vt100Screen {
        &self.vt
    }

    /// Adjusts scrollback offset (`delta > 0` scrolls up into history; `< 0` scrolls down).
    pub fn scroll_by(&mut self, delta: i32) -> bool {
        let cap = self.max_visible_lines();
        let max_off = self.output_lines.len().saturating_sub(cap);
        let prev = self.scroll_offset;
        if delta > 0 {
            self.scroll_offset = self
                .scroll_offset
                .saturating_add(delta as usize)
                .min(max_off);
        } else {
            self.scroll_offset = self
                .scroll_offset
                .saturating_sub(delta.unsigned_abs() as usize);
        }
        self.scroll_offset != prev
    }

    /// Pastes printable text into the active command input buffer (or forwards to active PTY).
    pub fn paste_text(&mut self, text: &str) -> bool {
        let prev_len = self.input_buf.len();
        self.scroll_offset = 0;
        for ch in text.chars() {
            if !ch.is_control() && !self.insert_char_at_cursor(ch) {
                break;
            }
        }
        self.input_buf.len() != prev_len
    }

    /// Returns text to copy (active mouse selection first, else `input_buf` or last output line).
    pub fn copy_text(&self) -> String {
        let selected = selection::extract_selected_text(self);
        if !selected.is_empty() {
            return selected;
        }
        if !self.input_buf.is_empty() {
            return self.input_buf.clone();
        }
        self.output_lines
            .iter()
            .rev()
            .find(|line| !line.trim().is_empty())
            .cloned()
            .unwrap_or_default()
    }

    /// Cuts the current command input buffer, returning the removed text when non-empty.
    pub fn cut_input(&mut self) -> Option<String> {
        if self.input_buf.is_empty() {
            None
        } else {
            self.cursor_pos = 0;
            Some(core::mem::take(&mut self.input_buf))
        }
    }

    /// Returns all currently visible plain output lines (honoring scrollback offset, clamped to `4..=40`).
    pub fn visible_lines(&self) -> &[String] {
        let cap = self.max_visible_lines();
        let max_off = self.output_lines.len().saturating_sub(cap);
        let off = self.scroll_offset.min(max_off);
        let end = self.output_lines.len().saturating_sub(off);
        let start = end.saturating_sub(cap);
        &self.output_lines[start..end]
    }

    pub(super) fn visible_ansi_lines(&self) -> &[String] {
        let cap = self.max_visible_lines();
        let max_off = self.raw_ansi_lines.len().saturating_sub(cap);
        let off = self.scroll_offset.min(max_off);
        let end = self.raw_ansi_lines.len().saturating_sub(off);
        let start = end.saturating_sub(cap);
        &self.raw_ansi_lines[start..end]
    }

    /// Updates client dimensions after a compositor `"resize"` event, resizes the VT100 grid,
    /// reflows shell scrollback to the new column width, clamps scroll offset, and clears overlays.
    pub fn resize(&mut self, client_w: u32, client_h: u32) {
        let old_cols = self.max_cols();
        self.client_w = client_w.max(64);
        self.client_h = client_h.max(64);
        let cols = compute_grid_cols(self.client_w);
        let rows = compute_grid_rows(self.client_h);
        self.vt.resize(cols, rows);
        self.resize_background_tabs(cols, rows);
        self.context_menu = None;
        self.selection = None;
        if self.max_cols() != old_cols {
            self.reflow_output_lines();
        }
        let cap = self.max_visible_lines();
        let max_off = self.output_lines.len().saturating_sub(cap);
        self.scroll_offset = self.scroll_offset.min(max_off);
    }

    pub(super) fn clear_scrollback(&mut self) {
        self.logical_lines.clear();
        self.output_lines.clear();
        self.raw_ansi_lines.clear();
        self.vt.clear_all();
        self.scroll_offset = 0;
    }

    /// Returns the total number of commands executed during this session.
    pub fn commands_run(&self) -> usize {
        self.commands_run
    }

    pub(super) fn max_visible_lines(&self) -> usize {
        let fits = (self.client_h.saturating_sub(52) / LINE_HEIGHT) as usize;
        fits.clamp(4, MAX_VISIBLE_LINES)
    }

    pub(super) fn max_cols(&self) -> usize {
        // Reserve 12dp left + 12dp right inner canvas padding.
        ((self.client_w.saturating_sub(24)) / CHAR_WIDTH).max(16) as usize
    }

    fn push_logical_line(&mut self, text: String, is_ansi: bool) {
        self.logical_lines.push(LogicalLine { text, is_ansi });
        if self.logical_lines.len() > MAX_HISTORY_LINES {
            let excess = self.logical_lines.len() - MAX_HISTORY_LINES;
            self.logical_lines.drain(0..excess);
        }
    }

    pub(super) fn reflow_output_lines(&mut self) {
        let max_cols = self.max_cols();
        let mut new_plain = Vec::with_capacity(self.logical_lines.len());
        let mut new_ansi = Vec::with_capacity(self.logical_lines.len());
        for entry in &self.logical_lines {
            if entry.is_ansi {
                new_plain.push(strip_ansi(&entry.text));
                new_ansi.push(entry.text.clone());
            } else {
                push_wrapped_plain(&entry.text, max_cols, &mut new_plain, &mut new_ansi);
            }
        }
        if new_plain.len() > MAX_HISTORY_LINES {
            let excess = new_plain.len() - MAX_HISTORY_LINES;
            new_plain.drain(0..excess);
            new_ansi.drain(0..excess);
        }
        self.output_lines = new_plain;
        self.raw_ansi_lines = new_ansi;
    }

    /// Appends plain text to scrollback, wrapping long lines cleanly at UTF-8 char boundaries.
    pub fn push_line(&mut self, text: &str) {
        let max_cols = self.max_cols();
        if text.is_empty() {
            self.push_logical_line(String::new(), false);
            self.push_raw_pair(String::new(), String::new());
            return;
        }
        let mut logical = String::new();
        let mut pushed_any = false;
        for ch in text.chars() {
            if ch == '\r' {
                continue;
            }
            if ch == '\n' {
                let line = core::mem::take(&mut logical);
                self.push_logical_line(line.clone(), false);
                self.append_wrapped_plain(&line, max_cols);
                pushed_any = true;
                continue;
            }
            logical.push(ch);
        }
        if !logical.is_empty() || !pushed_any {
            self.push_logical_line(logical.clone(), false);
            self.append_wrapped_plain(&logical, max_cols);
        }
    }

    fn append_wrapped_plain(&mut self, line: &str, max_cols: usize) {
        let mut plain_chunks = Vec::new();
        let mut ansi_chunks = Vec::new();
        push_wrapped_plain(line, max_cols, &mut plain_chunks, &mut ansi_chunks);
        for (plain, styled) in plain_chunks.into_iter().zip(ansi_chunks) {
            self.push_raw_pair(plain, styled);
        }
    }

    /// Appends one line containing ANSI SGR color sequences, storing both the styled line for
    /// VT100 span rendering and the stripped plain line for accessibility/search.
    pub fn push_ansi_line(&mut self, styled: String) {
        let plain = strip_ansi(&styled);
        self.push_logical_line(styled.clone(), true);
        self.push_raw_pair(plain, styled);
    }

    fn push_raw_pair(&mut self, plain: String, styled: String) {
        self.output_lines.push(plain);
        self.raw_ansi_lines.push(styled);
        if self.output_lines.len() > MAX_HISTORY_LINES {
            let excess = self.output_lines.len() - MAX_HISTORY_LINES;
            self.output_lines.drain(0..excess);
            self.raw_ansi_lines.drain(0..excess);
        }
    }

    /// Handles one `ui.poll_event` `"key"` argument and dispatches built-in or PTY commands.
    pub fn handle_key(&mut self, arg: &str, bus: &mut impl TermBus) -> KeyOutcome {
        if let Some(pty) = self.active_pty.clone() {
            if let Some(bytes) = encode_key_for_pty(arg) {
                let _ = pty_write_master(bus, pty.pty_id, &bytes);
            }
            return KeyOutcome::Unchanged;
        }
        if self.reverse_search.is_some() {
            return self.handle_reverse_search_key(arg, bus);
        }
        match arg {
            "Backspace" => {
                if self.backspace_at_cursor() {
                    self.history_idx = None;
                    KeyOutcome::Redraw
                } else {
                    KeyOutcome::Unchanged
                }
            }
            "Delete" => {
                if self.delete_at_cursor() {
                    self.history_idx = None;
                    KeyOutcome::Redraw
                } else {
                    KeyOutcome::Unchanged
                }
            }
            "Left" => {
                if self.cursor_pos > 0 {
                    self.cursor_pos -= 1;
                    KeyOutcome::Redraw
                } else {
                    KeyOutcome::Unchanged
                }
            }
            "Right" => {
                let len = self.input_buf.chars().count();
                if self.cursor_pos < len {
                    self.cursor_pos += 1;
                    KeyOutcome::Redraw
                } else {
                    KeyOutcome::Unchanged
                }
            }
            "Home" => {
                if self.cursor_pos != 0 {
                    self.cursor_pos = 0;
                    KeyOutcome::Redraw
                } else {
                    KeyOutcome::Unchanged
                }
            }
            "End" => {
                let len = self.input_buf.chars().count();
                if self.cursor_pos != len {
                    self.cursor_pos = len;
                    KeyOutcome::Redraw
                } else {
                    KeyOutcome::Unchanged
                }
            }
            "Tab" => {
                if commands::tab_complete(self, bus) {
                    self.history_idx = None;
                    KeyOutcome::Redraw
                } else {
                    KeyOutcome::Unchanged
                }
            }
            "Enter" => {
                let raw_cmd = core::mem::take(&mut self.input_buf);
                self.cursor_pos = 0;
                self.history_idx = None;
                self.scroll_offset = 0;
                self.push_line(&format!("{PROMPT_PREFIX}{raw_cmd}"));
                let trimmed = raw_cmd.trim();
                if !trimmed.is_empty() {
                    if self.cmd_history.last().map(String::as_str) != Some(trimmed) {
                        self.cmd_history.push(String::from(trimmed));
                        if self.cmd_history.len() > MAX_CMD_HISTORY {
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
            "Escape" => {
                if !self.input_buf.is_empty() {
                    self.input_buf.clear();
                    self.cursor_pos = 0;
                    self.history_idx = None;
                    KeyOutcome::Redraw
                } else {
                    KeyOutcome::Unchanged
                }
            }
            "Up" => {
                if self.cmd_history.is_empty() {
                    return KeyOutcome::Unchanged;
                }
                let next_idx = match self.history_idx {
                    None => self.cmd_history.len() - 1,
                    Some(0) => 0,
                    Some(i) => i - 1,
                };
                self.history_idx = Some(next_idx);
                let next: String = self.cmd_history[next_idx]
                    .chars()
                    .take(MAX_INPUT_CHARS)
                    .collect();
                self.set_input_buf(next);
                KeyOutcome::Redraw
            }
            "Down" => {
                let Some(cur_idx) = self.history_idx else {
                    return KeyOutcome::Unchanged;
                };
                if cur_idx + 1 < self.cmd_history.len() {
                    let next_idx = cur_idx + 1;
                    self.history_idx = Some(next_idx);
                    let next: String = self.cmd_history[next_idx]
                        .chars()
                        .take(MAX_INPUT_CHARS)
                        .collect();
                    self.set_input_buf(next);
                } else {
                    self.history_idx = None;
                    self.set_input_buf(String::new());
                }
                KeyOutcome::Redraw
            }
            other => {
                let mut chars = other.chars();
                if let (Some(ch), None) = (chars.next(), chars.next())
                    && !ch.is_control()
                    && self.insert_char_at_cursor(ch)
                {
                    self.history_idx = None;
                    return KeyOutcome::Redraw;
                }
                KeyOutcome::Unchanged
            }
        }
    }

    pub(super) fn exec_pty_edit(&mut self, raw_arg: &str, bus: &mut impl TermBus) {
        let first = raw_arg.trim();
        let path = if first.is_empty() {
            String::from("/work/untitled.txt")
        } else {
            fs_cmds::resolve_path(&self.cwd, first, &self.user_home)
        };
        let cols = compute_grid_cols(self.client_w);
        let rows = compute_grid_rows(self.client_h);
        let open_req = pty_request(
            "open",
            vec![
                (String::from("cols"), Value::U64(cols as u64)),
                (String::from("rows"), Value::U64(rows as u64)),
            ],
        );
        let open_resp = match bus.call(&open_req) {
            Ok(r) if r.status.is_ok() => r,
            Ok(r) => {
                let err = r.status.err().map_or("open_failed", |e| e.as_str());
                self.push_line(&format!("edit: pty.open failed: {err}"));
                return;
            }
            Err(e) => {
                self.push_line(&format!("edit: pty.open ipc error: {e}"));
                return;
            }
        };
        let pty_id = open_resp
            .payload
            .get("pty_id")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if pty_id == 0 {
            self.push_line("edit: invalid pty_id");
            return;
        }
        let spawn_req = pty_request(
            "spawn",
            vec![
                (String::from("pty_id"), Value::U64(pty_id)),
                (
                    String::from("program"),
                    Value::Str(String::from("/bin/edit.elf")),
                ),
                (String::from("args"), Value::Str(path.clone())),
            ],
        );
        match bus.call(&spawn_req) {
            Ok(r) if r.status.is_ok() => {
                self.vt.resize(cols, rows);
                self.vt.clear_all();
                self.vt.feed_str(&format!(
                    "\x1b[?1049h\x1b[7mLaunching /bin/edit.elf {path} on PTY #{pty_id}...\x1b[0m"
                ));
                self.active_pty = Some(ActivePty {
                    pty_id,
                    program: format!("/bin/edit.elf {path}"),
                });
            }
            Ok(r) => {
                let err = r.status.err().map_or("spawn_failed", |e| e.as_str());
                let _ = bus.call(&pty_request(
                    "close",
                    vec![(String::from("pty_id"), Value::U64(pty_id))],
                ));
                self.push_line(&format!("edit: pty.spawn failed: {err}"));
            }
            Err(e) => {
                self.push_line(&format!("edit: pty.spawn ipc error: {e}"));
            }
        }
    }

    /// Pumps output bytes from the attached Ring-3 PTY slave into `self.vt`.
    /// Returns `true` if the screen changed and requires a redraw.
    pub(super) fn pump_pty(&mut self, bus: &mut impl TermBus) -> bool {
        let Some(pty) = self.active_pty.clone() else {
            return false;
        };
        let req = pty_request(
            "read",
            vec![
                (String::from("pty_id"), Value::U64(pty.pty_id)),
                (String::from("role"), Value::Str(String::from("master"))),
                (String::from("max_bytes"), Value::U64(8192)),
            ],
        );
        let Ok(resp) = bus.call(&req) else {
            return false;
        };
        if resp.status.is_err() {
            self.detach_pty(1);
            return true;
        }
        let mut dirty = false;
        if let Some(Value::Bytes(bytes)) = resp.payload.get("data")
            && !bytes.is_empty()
        {
            self.vt.feed_bytes(bytes);
            dirty = true;
        }
        if resp.payload.get("closed").and_then(Value::as_bool) == Some(true) {
            let code = resp
                .payload
                .get("exit_code")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            self.detach_pty(code);
            dirty = true;
        }
        dirty
    }

    fn detach_pty(&mut self, exit_code: u64) {
        if let Some(pty) = self.active_pty.take() {
            if self.vt.alt_screen_active() {
                self.vt.feed_str("\x1b[0m\x1b[?1049l");
            }
            self.push_ansi_line(format!(
                "\x1b[92m[pty #{} exited code={}]\x1b[0m {}",
                pty.pty_id, exit_code, pty.program
            ));
        }
    }

    /// Encodes the terminal's semantic tree and coalesced ANSI display list for `ui.set_scene`.
    pub fn encode_scene(&self) -> (Vec<Value>, Vec<Value>) {
        scene::encode_scene(self)
    }
}

pub(super) fn compute_grid_cols(client_w: u32) -> usize {
    ((client_w.saturating_sub(24)) / CHAR_WIDTH).clamp(16, 200) as usize
}

fn push_wrapped_plain(
    line: &str,
    max_cols: usize,
    plain_out: &mut Vec<String>,
    ansi_out: &mut Vec<String>,
) {
    let cols = max_cols.max(1);
    if line.is_empty() {
        plain_out.push(String::new());
        ansi_out.push(String::new());
        return;
    }
    let mut chunk = String::new();
    let mut count = 0usize;
    for ch in line.chars() {
        if count >= cols {
            let c = core::mem::take(&mut chunk);
            plain_out.push(c.clone());
            ansi_out.push(c);
            count = 0;
        }
        chunk.push(ch);
        count += 1;
    }
    if !chunk.is_empty() {
        plain_out.push(chunk.clone());
        ansi_out.push(chunk);
    }
}

pub(super) fn compute_grid_rows(client_h: u32) -> usize {
    let overhead = (scene::PTY_CANVAS_TOP_Y + 8) as u32;
    let row_h = scene::VISUAL_ROW_H as u32;
    ((client_h.saturating_sub(overhead)) / row_h).clamp(4, 60) as usize
}

fn ui_request(action: &str, args: Vec<(String, Value)>) -> CallRequest {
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

fn pty_request(action: &str, args: Vec<(String, Value)>) -> CallRequest {
    CallRequest {
        service: String::from("pty"),
        action: String::from(action),
        resource: String::from("service:pty"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

fn pty_write_master(bus: &mut impl TermBus, pty_id: u64, data: &[u8]) -> Result<(), RBusError> {
    let resp = bus.call(&pty_request(
        "write",
        vec![
            (String::from("pty_id"), Value::U64(pty_id)),
            (String::from("role"), Value::Str(String::from("master"))),
            (String::from("data"), Value::Bytes(data.to_vec())),
        ],
    ))?;
    resp.status
}

fn call_error_detail(resp: &CallResponse, fallback: RBusError) -> &str {
    if let Some(s) = resp.payload.as_str().filter(|s| !s.is_empty()) {
        return s;
    }
    resp.payload
        .get("error")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback.as_str())
}

fn open_term_window(config: &TermConfig, bus: &mut impl TermBus) -> Result<u64, TermFailure> {
    let req = ui_request(
        "open",
        vec![
            (String::from("title"), Value::Str(config.title.clone())),
            (String::from("x"), Value::U64(config.win_x)),
            (String::from("y"), Value::U64(config.win_y)),
            (String::from("w"), Value::U64(config.win_w)),
            (String::from("h"), Value::U64(config.win_h)),
        ],
    );
    let resp = bus.call(&req).map_err(|err| TermFailure {
        stage: "ui_open",
        reason: String::from(err.as_str()),
        exit_code: 2,
    })?;
    if let Err(err) = resp.status {
        return Err(TermFailure {
            stage: "ui_open",
            reason: String::from(call_error_detail(&resp, err)),
            exit_code: 2,
        });
    }
    resp.payload
        .get("window_id")
        .and_then(Value::as_u64)
        .filter(|&id| id > 0)
        .ok_or_else(|| TermFailure {
            stage: "ui_open",
            reason: String::from("missing_window_id"),
            exit_code: 2,
        })
}

enum ScenePushOutcome {
    Ok,
    WindowClosed,
}

fn push_term_scene(
    window_id: u64,
    state: &TermState,
    bus: &mut impl TermBus,
) -> Result<ScenePushOutcome, TermFailure> {
    let req = scene::build_scene_binary_request(window_id, state);
    let resp = bus.call(&req).map_err(|err| TermFailure {
        stage: "ui_scene",
        reason: String::from(err.as_str()),
        exit_code: 3,
    })?;
    if let Err(err) = resp.status {
        if err == RBusError::NotFound {
            return Ok(ScenePushOutcome::WindowClosed);
        }
        return Err(TermFailure {
            stage: "ui_scene",
            reason: String::from(call_error_detail(&resp, err)),
            exit_code: 3,
        });
    }
    Ok(ScenePushOutcome::Ok)
}

fn close_term_window(window_id: u64, state: &TermState, bus: &mut impl TermBus) {
    if let Some(pty) = &state.active_pty {
        let _ = bus.call(&pty_request(
            "close",
            vec![
                (String::from("pty_id"), Value::U64(pty.pty_id)),
                (String::from("exit_code"), Value::U64(0)),
            ],
        ));
    }
    state.close_background_ptys(bus);
    let _ = bus.call(&ui_request(
        "close",
        vec![(String::from("window_id"), Value::U64(window_id))],
    ));
}

fn query_live_shell_theme(bus: &mut impl TermBus) -> ShellThemeSnapshot {
    let mut snap = ShellThemeSnapshot::default();
    let mut has_theme = false;
    if let Ok(resp) = bus.call(&query_shell_config_request())
        && resp.status.is_ok()
        && resp.payload.as_map().is_some()
    {
        snap = parse_shell_config(&resp.payload);
        if resp.payload.get("theme").and_then(Value::as_str).is_some() {
            has_theme = true;
        }
    }
    if !has_theme
        && let Ok(resp) = bus.call(&ui_request("theme", Vec::new()))
        && resp.status.is_ok()
        && let Some(t) = resp.payload.get("theme").and_then(Value::as_str)
    {
        snap.dark = !t.eq_ignore_ascii_case("light");
    }
    snap
}

/// Runs the native graphical VT100/PTY terminal event loop over `bus`.
pub fn execute(config: &TermConfig, bus: &mut impl TermBus) -> Result<TermReport, TermFailure> {
    let start_tick = bus.clock_ticks();
    let win_rect = Rect::new(
        i32::try_from(config.win_x).unwrap_or(0),
        i32::try_from(config.win_y).unwrap_or(0),
        u32::try_from(config.win_w).unwrap_or(DEFAULT_WIN_W as u32),
        u32::try_from(config.win_h).unwrap_or(DEFAULT_WIN_H as u32),
    );
    let client_rect = v5_client_rect(win_rect, 0, 100);
    let client_w = client_rect.w.max(64);
    let client_h = client_rect.h.max(64);

    let window_id = open_term_window(config, bus)?;
    let mut state = TermState::new(config.title.clone(), client_w, client_h);
    state.set_shell_theme(query_live_shell_theme(bus));
    state.sync_session_from_bus(bus);
    match push_term_scene(window_id, &state, bus) {
        Ok(ScenePushOutcome::Ok) => {}
        Ok(ScenePushOutcome::WindowClosed) => {
            return Ok(TermReport {
                window_id,
                events_handled: 0,
                commands_run: 0,
                elapsed_ticks: bus.clock_ticks().saturating_sub(start_tick),
            });
        }
        Err(err) => {
            close_term_window(window_id, &state, bus);
            return Err(err);
        }
    }

    let mut events_handled = 0usize;
    let mut idle_polls = 0u32;
    loop {
        if config.max_events > 0 && events_handled >= config.max_events {
            close_term_window(window_id, &state, bus);
            break;
        }

        // Pump active Ring-3 PTY output before checking UI events so live TUI redraws are snappy.
        if state.has_active_pty() && state.pump_pty(bus) {
            match push_term_scene(window_id, &state, bus) {
                Ok(ScenePushOutcome::Ok) => {}
                Ok(ScenePushOutcome::WindowClosed) => {
                    close_term_window(window_id, &state, bus);
                    break;
                }
                Err(err) => {
                    close_term_window(window_id, &state, bus);
                    return Err(err);
                }
            }
        }

        let mut handled_any = false;
        let mut needs_redraw = false;
        let mut should_close = false;
        let mut ipc_disconnected = false;
        let mut poll_failure: Option<TermFailure> = None;

        for _ in 0..16 {
            if config.max_events > 0 && events_handled >= config.max_events {
                break;
            }
            let poll_req = ui_request(
                "poll_event",
                vec![(String::from("window_id"), Value::U64(window_id))],
            );
            let poll_resp = match bus.call(&poll_req) {
                Ok(resp) => resp,
                Err(_) => {
                    ipc_disconnected = true;
                    break;
                }
            };
            if let Err(err) = poll_resp.status {
                if err == RBusError::NotFound {
                    should_close = true;
                    break;
                }
                poll_failure = Some(TermFailure {
                    stage: "poll_event",
                    reason: String::from(call_error_detail(&poll_resp, err)),
                    exit_code: 4,
                });
                break;
            }

            let has_event = poll_resp
                .payload
                .get("has_event")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !has_event {
                break;
            }
            handled_any = true;
            idle_polls = 0;
            events_handled = events_handled.saturating_add(1);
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
                    should_close = true;
                    break;
                }
                "shell_config_changed" => {
                    let _ = scene::sync_live_theme(&mut state, bus);
                    needs_redraw = true;
                }
                "focus_changed" => {
                    if scene::sync_live_theme(&mut state, bus) {
                        needs_redraw = true;
                    }
                }
                "window_blur" => {
                    if state.context_menu.take().is_some() {
                        needs_redraw = true;
                    }
                }
                "click" => {
                    if let Some(out) = state.handle_tab_click(node_id, bus) {
                        match out {
                            KeyOutcome::Redraw => needs_redraw = true,
                            KeyOutcome::Exit => {
                                should_close = true;
                                break;
                            }
                            KeyOutcome::Unchanged => {}
                        }
                    } else if selection::handle_click(&mut state, node_id, arg, bus) {
                        needs_redraw = true;
                    }
                }
                "double_click" => {
                    if selection::handle_double_click(&mut state, arg) {
                        needs_redraw = true;
                    }
                }
                "triple_click" => {
                    if selection::handle_triple_click(&mut state, arg) {
                        needs_redraw = true;
                    }
                }
                "drag" => {
                    if selection::handle_drag(&mut state, arg) {
                        needs_redraw = true;
                    }
                }
                "context_menu" => {
                    if selection::handle_context_menu(&mut state, arg) {
                        needs_redraw = true;
                    }
                }
                "resize" => {
                    if let Some((new_w, new_h)) = parse_size_arg(arg) {
                        state.resize(new_w, new_h);
                        if let Some(pty) = state.active_pty.clone() {
                            let _ = bus.call(&pty_request(
                                "resize",
                                vec![
                                    (String::from("pty_id"), Value::U64(pty.pty_id)),
                                    (String::from("cols"), Value::U64(state.vt.cols() as u64)),
                                    (String::from("rows"), Value::U64(state.vt.rows() as u64)),
                                ],
                            ));
                        }
                        needs_redraw = true;
                    }
                }
                "scroll" => {
                    if !state.has_active_pty()
                        && let Ok(delta) = arg.trim().parse::<i32>()
                        && state.scroll_by(delta.saturating_mul(3))
                    {
                        needs_redraw = true;
                    }
                }
                "drop_file" => {
                    if arg.starts_with('/') && !arg.contains("..") {
                        if let Some(pty) = state.active_pty.clone() {
                            let _ = pty_write_master(bus, pty.pty_id, arg.as_bytes());
                        } else if state.paste_text(arg) {
                            needs_redraw = true;
                        }
                    }
                }
                "clipboard_paste" | "paste" => {
                    if let Some(pty) = state.active_pty.clone() {
                        if !arg.is_empty() {
                            let _ = pty_write_master(bus, pty.pty_id, arg.as_bytes());
                        }
                    } else if state.paste_text(arg) {
                        needs_redraw = true;
                    }
                }
                "clipboard_copy" => {
                    if selection::handle_clipboard_copy(&mut state, bus, false) {
                        needs_redraw = true;
                    }
                }
                "clipboard_cut" => {
                    if !state.has_active_pty()
                        && let Some(text) = state.cut_input()
                    {
                        let _ = bus.call(&ui_request(
                            "clipboard_set",
                            vec![(String::from("text"), Value::Str(text))],
                        ));
                        needs_redraw = true;
                    }
                }
                "shortcut" => {
                    let sc = arg.trim().to_ascii_lowercase();
                    match sc.as_str() {
                        "ctrl+shift+t" => {
                            if state.new_tab() {
                                needs_redraw = true;
                            }
                        }
                        "ctrl+shift+w" => match state.close_tab(state.active_tab, bus) {
                            TabCloseOutcome::Switched => needs_redraw = true,
                            TabCloseOutcome::CloseWindow => {
                                should_close = true;
                                break;
                            }
                        },
                        "ctrl+w" if !state.has_active_pty() => {
                            match state.close_tab(state.active_tab, bus) {
                                TabCloseOutcome::Switched => needs_redraw = true,
                                TabCloseOutcome::CloseWindow => {
                                    should_close = true;
                                    break;
                                }
                            }
                        }
                        "ctrl+tab" => {
                            if state.cycle_tab(true) {
                                needs_redraw = true;
                            }
                        }
                        "ctrl+shift+tab" => {
                            if state.cycle_tab(false) {
                                needs_redraw = true;
                            }
                        }
                        "ctrl+shift+c" => {
                            if selection::handle_clipboard_copy(&mut state, bus, true) {
                                needs_redraw = true;
                            }
                        }
                        "ctrl+shift+v" => {
                            if selection::paste_from_clipboard(&mut state, bus) {
                                needs_redraw = true;
                            }
                        }
                        "ctrl+r" if !state.has_active_pty() => {
                            if state.trigger_reverse_search() {
                                needs_redraw = true;
                            }
                        }
                        "ctrl+g" if state.is_reverse_searching() => {
                            if state.cancel_reverse_search() {
                                needs_redraw = true;
                            }
                        }
                        "ctrl+l" if !state.has_active_pty() => {
                            state.clear_scrollback();
                            needs_redraw = true;
                        }
                        "ctrl+u" if !state.has_active_pty() => {
                            if !state.input_buf.is_empty() {
                                state.input_buf.clear();
                                state.cursor_pos = 0;
                                needs_redraw = true;
                            }
                        }
                        "ctrl+a" if !state.has_active_pty() => {
                            if state.cursor_pos != 0 {
                                state.cursor_pos = 0;
                                needs_redraw = true;
                            }
                        }
                        "ctrl+e" if !state.has_active_pty() => {
                            let end = state.input_buf.chars().count();
                            if state.cursor_pos != end {
                                state.cursor_pos = end;
                                needs_redraw = true;
                            }
                        }
                        _ => {
                            if let Some(pty) = state.active_pty.clone()
                                && let Some(ctrl_byte) = encode_shortcut_for_pty(&sc)
                            {
                                let _ = pty_write_master(bus, pty.pty_id, &[ctrl_byte]);
                            }
                        }
                    }
                }
                "key" if !state.has_active_pty() && matches!(arg, "PageUp" | "PageDown") => {
                    let delta = if arg == "PageUp" { 6 } else { -6 };
                    if state.scroll_by(delta) {
                        needs_redraw = true;
                    }
                }
                "key" if arg == "Escape" && state.context_menu.is_some() => {
                    state.context_menu = None;
                    needs_redraw = true;
                }
                "key" => {
                    let had_overlay = state.context_menu.take().is_some();
                    let had_sel = state.selection.take().is_some_and(|s| s.is_non_empty());
                    match state.handle_key(arg, bus) {
                        KeyOutcome::Unchanged => {
                            if had_overlay || had_sel {
                                needs_redraw = true;
                            }
                        }
                        KeyOutcome::Redraw => needs_redraw = true,
                        KeyOutcome::Exit => {
                            should_close = true;
                            break;
                        }
                    }
                }
                _ => {}
            }
        }

        if let Some(err) = poll_failure {
            close_term_window(window_id, &state, bus);
            return Err(err);
        }
        if ipc_disconnected {
            break;
        }
        if should_close {
            close_term_window(window_id, &state, bus);
            break;
        }
        if needs_redraw {
            match push_term_scene(window_id, &state, bus) {
                Ok(ScenePushOutcome::Ok) => {}
                Ok(ScenePushOutcome::WindowClosed) => {
                    close_term_window(window_id, &state, bus);
                    break;
                }
                Err(err) => {
                    close_term_window(window_id, &state, bus);
                    return Err(err);
                }
            }
        }
        if handled_any {
            continue;
        }
        idle_polls = idle_polls.saturating_add(1);
        if idle_polls >= 120 {
            idle_polls = 0;
            if scene::sync_live_theme(&mut state, bus)
                && matches!(
                    push_term_scene(window_id, &state, bus),
                    Ok(ScenePushOutcome::WindowClosed)
                )
            {
                close_term_window(window_id, &state, bus);
                break;
            }
        }
        bus.sleep_briefly();
    }

    Ok(TermReport {
        window_id,
        events_handled,
        commands_run: state.commands_run(),
        elapsed_ticks: bus.clock_ticks().saturating_sub(start_tick),
    })
}
