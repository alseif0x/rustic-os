// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` interactive graphical terminal state machine, Ring-3 PTY bridge,
//! ANSI/VT100 command dispatcher, and hardware keyboard event loop.

mod scene;
pub mod selection;
#[cfg(test)]
mod tests;

use selection::{TermContextMenu, TermSelection};

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::{
    rbus::{CallRequest, CallResponse, RBusError, Value},
    ui_kit::{ShellThemeSnapshot, parse_shell_config, query_shell_config_request},
};
use rustic_ui::{Rect, WindowChrome};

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

/// Terminal surface palette (Aurora Forge Dark defaults, ARGB8888).
pub const BG_COLOR: u32 = 0xFF14_161A;
pub const HEADER_BG_COLOR: u32 = 0xFF22_252A;
pub const DIVIDER_COLOR: u32 = 0xFF30_343A;
pub const HEADER_TEXT_COLOR: u32 = 0xFFB4_BAC3;
pub const OUTPUT_TEXT_COLOR: u32 = 0xFFD8_DBE0;
pub const PROMPT_TEXT_COLOR: u32 = 0xFF5A_93E3;
pub const INPUT_TEXT_COLOR: u32 = 0xFFF8_FAFC;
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
pub const MAX_HISTORY_LINES: usize = 64;
/// Maximum command-history entries retained for Up/Down navigation.
pub const MAX_CMD_HISTORY: usize = 32;
/// Maximum input buffer length in Unicode scalar values.
pub const MAX_INPUT_CHARS: usize = 72;
/// Semantic node identifier reserved for the live prompt paragraph.
pub const PROMPT_NODE_ID: u64 = 100;

const MIN_WIN_DIM: u64 = 48;
pub(super) const SHELL_TOP_Y: u32 = 8;
pub(super) const PTY_STRIP_HEIGHT: u32 = 22;
pub(super) const PTY_TOP_Y: u32 = 30;
const MAX_LS_ENTRIES: usize = 32;
const MAX_CAT_LINES: usize = 32;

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

fn tokenize_kv_args(raw: &str) -> Result<Vec<String>, &'static str> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut started = false;
    for ch in raw.chars() {
        if in_quotes {
            if ch == '"' {
                in_quotes = false;
            } else {
                current.push(ch);
            }
        } else if ch == '"' {
            in_quotes = true;
            started = true;
        } else if ch.is_ascii_whitespace() {
            if started {
                tokens.push(core::mem::take(&mut current));
                started = false;
            }
        } else {
            current.push(ch);
            started = true;
        }
    }
    if in_quotes {
        return Err("unterminated_quote");
    }
    if started {
        tokens.push(current);
    }
    Ok(tokens)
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

/// In-memory graphical terminal state (scrollback, VT100/256-color screen, live Ring-3 PTY).
#[derive(Clone, Debug)]
pub struct TermState {
    pub(super) title: String,
    pub(super) client_w: u32,
    pub(super) client_h: u32,
    pub(super) output_lines: Vec<String>,
    pub(super) raw_ansi_lines: Vec<String>,
    pub(super) scroll_offset: usize,
    pub(super) input_buf: String,
    cmd_history: Vec<String>,
    history_idx: Option<usize>,
    commands_run: usize,
    pub(super) vt: Vt100Screen,
    pub(super) active_pty: Option<ActivePty>,
    pub(super) shell_theme: ShellThemeSnapshot,
    pub(super) selection: Option<TermSelection>,
    pub(super) context_menu: Option<TermContextMenu>,
}

impl TermState {
    /// Creates a new terminal session for a client surface of `client_w × client_h` pixels.
    pub fn new(title: String, client_w: u32, client_h: u32) -> Self {
        let cols = compute_grid_cols(client_w);
        let rows = compute_grid_rows(client_h);
        let welcome = String::from("Ready. Type 'help', 'ansi' (256/RGB), or 'edit <path>' (PTY).");
        Self {
            title,
            client_w,
            client_h,
            output_lines: vec![welcome.clone()],
            raw_ansi_lines: vec![welcome],
            scroll_offset: 0,
            input_buf: String::new(),
            cmd_history: Vec::new(),
            history_idx: None,
            commands_run: 0,
            vt: Vt100Screen::new(cols, rows),
            active_pty: None,
            shell_theme: ShellThemeSnapshot::default(),
            selection: None,
            context_menu: None,
        }
    }

    /// Updates the live Aurora Forge Dark/Light + Accent snapshot.
    pub fn set_shell_theme(&mut self, snap: ShellThemeSnapshot) {
        self.shell_theme = snap;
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
            if !ch.is_control() && self.input_buf.len() < 240 {
                self.input_buf.push(ch);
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

    /// Updates client dimensions after a compositor `"resize"` event and resizes VT100 grid.
    pub fn resize(&mut self, client_w: u32, client_h: u32) {
        self.client_w = client_w.max(64);
        self.client_h = client_h.max(64);
        let cols = compute_grid_cols(self.client_w);
        let rows = compute_grid_rows(self.client_h);
        self.vt.resize(cols, rows);
    }

    /// Returns the total number of commands executed during this session.
    pub fn commands_run(&self) -> usize {
        self.commands_run
    }

    pub(super) fn max_visible_lines(&self) -> usize {
        let fits = (self.client_h.saturating_sub(52) / LINE_HEIGHT) as usize;
        fits.clamp(4, MAX_VISIBLE_LINES)
    }

    fn max_cols(&self) -> usize {
        ((self.client_w.saturating_sub(16)) / CHAR_WIDTH).max(16) as usize
    }

    /// Appends plain text to scrollback, wrapping long lines cleanly at UTF-8 char boundaries.
    pub fn push_line(&mut self, text: &str) {
        let max_cols = self.max_cols();
        if text.is_empty() {
            self.push_raw_pair(String::new(), String::new());
            return;
        }
        let mut chunk = String::new();
        let mut count = 0usize;
        let mut pushed_any = false;
        for ch in text.chars() {
            if ch == '\r' {
                continue;
            }
            if ch == '\n' {
                let c = core::mem::take(&mut chunk);
                self.push_raw_pair(c.clone(), c);
                count = 0;
                pushed_any = true;
                continue;
            }
            if count >= max_cols {
                let c = core::mem::take(&mut chunk);
                self.push_raw_pair(c.clone(), c);
                count = 0;
                pushed_any = true;
            }
            chunk.push(ch);
            count += 1;
        }
        if !chunk.is_empty() || !pushed_any {
            self.push_raw_pair(chunk.clone(), chunk);
        }
    }

    /// Appends one line containing ANSI SGR color sequences, storing both the styled line for
    /// VT100 span rendering and the stripped plain line for accessibility/search.
    pub fn push_ansi_line(&mut self, styled: String) {
        let plain = strip_ansi(&styled);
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
        match arg {
            "Backspace" => {
                if self.input_buf.pop().is_some() {
                    self.history_idx = None;
                    KeyOutcome::Redraw
                } else {
                    KeyOutcome::Unchanged
                }
            }
            "Enter" => {
                let raw_cmd = core::mem::take(&mut self.input_buf);
                self.history_idx = None;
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
                    if self.run_command(trimmed, bus) {
                        return KeyOutcome::Exit;
                    }
                }
                KeyOutcome::Redraw
            }
            "Escape" => {
                if !self.input_buf.is_empty() {
                    self.input_buf.clear();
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
                self.input_buf = self.cmd_history[next_idx]
                    .chars()
                    .take(MAX_INPUT_CHARS)
                    .collect();
                KeyOutcome::Redraw
            }
            "Down" => {
                let Some(cur_idx) = self.history_idx else {
                    return KeyOutcome::Unchanged;
                };
                if cur_idx + 1 < self.cmd_history.len() {
                    let next_idx = cur_idx + 1;
                    self.history_idx = Some(next_idx);
                    self.input_buf = self.cmd_history[next_idx]
                        .chars()
                        .take(MAX_INPUT_CHARS)
                        .collect();
                } else {
                    self.history_idx = None;
                    self.input_buf.clear();
                }
                KeyOutcome::Redraw
            }
            "Tab" | "Left" | "Right" => KeyOutcome::Unchanged,
            other => {
                let mut chars = other.chars();
                if let (Some(ch), None) = (chars.next(), chars.next())
                    && !ch.is_control()
                    && self.input_buf.chars().count() < MAX_INPUT_CHARS
                {
                    self.input_buf.push(ch);
                    self.history_idx = None;
                    return KeyOutcome::Redraw;
                }
                KeyOutcome::Unchanged
            }
        }
    }

    fn run_command(&mut self, line: &str, bus: &mut impl TermBus) -> bool {
        let (cmd, rest) = split_first_word(line);
        match cmd {
            "help" => {
                self.push_ansi_line(String::from(
                    "\x1b[1;36mCommands:\x1b[0m help, echo, ls, cat, ansi, edit, ui, windows, cursor, clear, exit",
                ));
                self.push_line("  echo <text>   Print text (supports \\x1b ANSI color escapes)");
                self.push_line(
                    "  ls [path]     List directory entries with ANSI colors over RBus VFS",
                );
                self.push_line("  cat <path>    Read file contents over RBus VFS");
                self.push_line(
                    "  ansi          Render 16-color, 256-color & 24-bit TrueColor palette",
                );
                self.push_line("  edit <path>   Launch /bin/edit.elf full-screen over Ring-3 PTY");
                self.push_line("  ui / windows  Show compositor info or open windows");
                self.push_line("  cursor        Show live mouse cursor and VirtIO input stats");
                self.push_line("  clear / exit  Clear output or close terminal");
                false
            }
            "echo" => {
                self.push_line(rest);
                false
            }
            "ansi" => {
                self.exec_ansi_demo();
                false
            }
            "edit" => {
                self.exec_pty_edit(rest, bus);
                false
            }
            "ls" => {
                self.exec_ls(rest, bus);
                false
            }
            "cat" => {
                self.exec_cat(rest, bus);
                false
            }
            "ui" => {
                self.exec_ui_info(bus);
                false
            }
            "windows" => {
                self.exec_ui_windows(bus);
                false
            }
            "cursor" => {
                self.exec_ui_cursor(bus);
                false
            }
            "clear" => {
                self.output_lines.clear();
                self.raw_ansi_lines.clear();
                self.vt.clear_all();
                false
            }
            "exit" => true,
            _ => {
                self.push_ansi_line(format!(
                    "\x1b[91munknown command:\x1b[0m {cmd} (type 'help')"
                ));
                false
            }
        }
    }

    fn exec_ansi_demo(&mut self) {
        self.push_ansi_line(String::from(
            "\x1b[1;37m=== RusticOS VT100 / xterm-256 / 24-bit TrueColor Demo ===\x1b[0m",
        ));
        self.push_ansi_line(String::from(
            "16-Color: \x1b[31mRED \x1b[32mGRN \x1b[33mYEL \x1b[34mBLU \x1b[35mMAG \x1b[36mCYN \x1b[97;44m REV-BG \x1b[0m \x1b[4mUNDERLINE\x1b[0m",
        ));
        // 256-color palette blocks (12 vivid steps from the 6x6x6 cube)
        let mut cube = String::from("256-Cube: ");
        for idx in [196u8, 202, 208, 214, 226, 118, 46, 51, 39, 27, 129, 201] {
            cube.push_str(&format!("\x1b[48;5;{idx}m   "));
        }
        cube.push_str("\x1b[0m");
        self.push_ansi_line(cube);
        // 24-bit TrueColor smooth RGB spectrum gradient
        let mut rgb = String::from("TrueRGB : ");
        for step in 0..12u8 {
            let r = 255u8.saturating_sub(step * 20);
            let g = if step < 6 {
                step * 42
            } else {
                (11 - step) * 42
            };
            let b = step * 22;
            rgb.push_str(&format!("\x1b[48;2;{r};{g};{b}m   "));
        }
        rgb.push_str("\x1b[0m");
        self.push_ansi_line(rgb);
        self.push_ansi_line(String::from(
            "\x1b[38;2;56;189;248mVT100 Grid:\x1b[0m alt-screen(?1049h) + DECSTBM scroll + Ring-3 PTY ready",
        ));
    }

    fn exec_pty_edit(&mut self, raw_arg: &str, bus: &mut impl TermBus) {
        let (first, _) = split_first_word(raw_arg);
        let path = if first.is_empty() {
            String::from("/work/untitled.txt")
        } else {
            normalize_guest_path(first)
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

    fn exec_ls(&mut self, raw_arg: &str, bus: &mut impl TermBus) {
        let (first, _) = split_first_word(raw_arg);
        let path = if first.is_empty() {
            String::from("/")
        } else {
            normalize_guest_path(first)
        };
        let req = CallRequest {
            service: String::from("vfs"),
            action: String::from("list"),
            resource: path.clone(),
            args: vec![(String::from("path"), Value::Str(path.clone()))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = match bus.call(&req) {
            Ok(resp) => resp,
            Err(err) => {
                self.push_line(&format!("ls: {path}: {err}"));
                return;
            }
        };
        if let Err(err) = resp.status {
            self.push_line(&format!("ls: {path}: {}", call_error_detail(&resp, err)));
            return;
        }
        let entries = match resp.payload.get("entries") {
            Some(Value::List(items)) => items.as_slice(),
            _ => &[],
        };
        if entries.is_empty() {
            self.push_line("(empty)");
            return;
        }
        for item in entries.iter().take(MAX_LS_ENTRIES) {
            let name = item.get("name").and_then(Value::as_str).unwrap_or("");
            let kind = item.get("kind").and_then(Value::as_str).unwrap_or("file");
            let size = item.get("size").and_then(Value::as_u64).unwrap_or(0);
            if kind == "dir" {
                self.push_ansi_line(format!("\x1b[1;94m{name}/\x1b[0m"));
            } else {
                self.push_ansi_line(format!("\x1b[96m{name}\x1b[0m ({size}B)"));
            }
        }
        if entries.len() > MAX_LS_ENTRIES {
            self.push_line(&format!("... (+{} more)", entries.len() - MAX_LS_ENTRIES));
        }
    }

    fn exec_cat(&mut self, raw_arg: &str, bus: &mut impl TermBus) {
        let (first, _) = split_first_word(raw_arg);
        if first.is_empty() {
            self.push_line("usage: cat <path>");
            return;
        }
        let path = normalize_guest_path(first);
        let req = CallRequest {
            service: String::from("vfs"),
            action: String::from("read"),
            resource: path.clone(),
            args: vec![(String::from("path"), Value::Str(path.clone()))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = match bus.call(&req) {
            Ok(resp) => resp,
            Err(err) => {
                self.push_line(&format!("cat: {path}: {err}"));
                return;
            }
        };
        if let Err(err) = resp.status {
            self.push_line(&format!("cat: {path}: {}", call_error_detail(&resp, err)));
            return;
        }
        match resp.payload.get("content") {
            Some(Value::Str(text)) => {
                let mut shown = 0usize;
                for line in text.lines() {
                    if shown >= MAX_CAT_LINES {
                        self.push_line("... (truncated)");
                        break;
                    }
                    self.push_line(line);
                    shown += 1;
                }
                if shown == 0 {
                    self.push_line("(empty file)");
                }
            }
            Some(Value::Bytes(bytes)) => {
                self.push_line(&format!("<binary {} bytes>", bytes.len()));
            }
            _ => self.push_line("(empty file)"),
        }
    }

    fn exec_ui_info(&mut self, bus: &mut impl TermBus) {
        let resp = match bus.call(&ui_request("info", Vec::new())) {
            Ok(resp) => resp,
            Err(err) => {
                self.push_line(&format!("ui: {err}"));
                return;
            }
        };
        if let Err(err) = resp.status {
            self.push_line(&format!("ui: {}", call_error_detail(&resp, err)));
            return;
        }
        let w = resp
            .payload
            .get("width")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let h = resp
            .payload
            .get("height")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let bpp = resp.payload.get("bpp").and_then(Value::as_u64).unwrap_or(0);
        let gop = u8::from(
            resp.payload
                .get("gop")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        );
        let windows = resp
            .payload
            .get("windows")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let blits = resp
            .payload
            .get("blits")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        self.push_line(&format!(
            "fb={w}x{h}@{bpp} gop={gop} windows={windows} blits={blits}"
        ));
    }

    fn exec_ui_windows(&mut self, bus: &mut impl TermBus) {
        let resp = match bus.call(&ui_request("windows", Vec::new())) {
            Ok(resp) => resp,
            Err(err) => {
                self.push_line(&format!("windows: {err}"));
                return;
            }
        };
        if let Err(err) = resp.status {
            self.push_line(&format!("windows: {}", call_error_detail(&resp, err)));
            return;
        }
        let windows = match resp.payload.get("windows") {
            Some(Value::List(items)) => items.as_slice(),
            _ => &[],
        };
        if windows.is_empty() {
            self.push_line("(no windows)");
            return;
        }
        for item in windows {
            let id = item.get("id").and_then(Value::as_u64).unwrap_or(0);
            let pid = item.get("owner_pid").and_then(Value::as_u64).unwrap_or(0);
            let active = u8::from(item.get("active").and_then(Value::as_bool).unwrap_or(false));
            let x = item.get("x").and_then(Value::as_u64).unwrap_or(0);
            let y = item.get("y").and_then(Value::as_u64).unwrap_or(0);
            let w = item.get("w").and_then(Value::as_u64).unwrap_or(0);
            let h = item.get("h").and_then(Value::as_u64).unwrap_or(0);
            let title = item.get("title").and_then(Value::as_str).unwrap_or("");
            self.push_line(&format!(
                "win={id} pid={pid} active={active} ({x},{y} {w}x{h}) {title}"
            ));
        }
    }

    fn exec_ui_cursor(&mut self, bus: &mut impl TermBus) {
        let resp = match bus.call(&ui_request("cursor", Vec::new())) {
            Ok(resp) => resp,
            Err(err) => {
                self.push_line(&format!("cursor: {err}"));
                return;
            }
        };
        if let Err(err) = resp.status {
            self.push_line(&format!("cursor: {}", call_error_detail(&resp, err)));
            return;
        }
        let x = resp.payload.get("x").and_then(Value::as_u64).unwrap_or(0);
        let y = resp.payload.get("y").and_then(Value::as_u64).unwrap_or(0);
        let down = u8::from(
            resp.payload
                .get("left_down")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        );
        let visible = u8::from(
            resp.payload
                .get("visible")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        );
        let devices = resp
            .payload
            .get("input_devices")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let events = resp
            .payload
            .get("events_received")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        self.push_line(&format!(
            "cursor x={x} y={y} down={down} visible={visible} devices={devices} events={events}"
        ));
    }

    /// Encodes the terminal's semantic tree and coalesced ANSI display list for `ui.set_scene`.
    pub fn encode_scene(&self) -> (Vec<Value>, Vec<Value>) {
        scene::encode_scene(self)
    }
}

pub(super) fn compute_grid_cols(client_w: u32) -> usize {
    ((client_w.saturating_sub(16)) / CHAR_WIDTH).clamp(16, 200) as usize
}

pub(super) fn compute_grid_rows(client_h: u32) -> usize {
    ((client_h.saturating_sub(PTY_TOP_Y + 4)) / LINE_HEIGHT).clamp(4, 60) as usize
}

/// Strips ANSI CSI/OSC escape sequences to yield plain UTF-8 text for semantic nodes.
pub fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}

/// Encodes a compositor `"key"` string into raw VT100/ANSI input bytes for a Ring-3 PTY slave.
pub fn encode_key_for_pty(arg: &str) -> Option<Vec<u8>> {
    match arg {
        "Enter" => Some(vec![b'\r']),
        "Backspace" => Some(vec![0x7F]),
        "Tab" => Some(vec![b'\t']),
        "Escape" => Some(vec![0x1B]),
        "Up" => Some(b"\x1b[A".to_vec()),
        "Down" => Some(b"\x1b[B".to_vec()),
        "Right" => Some(b"\x1b[C".to_vec()),
        "Left" => Some(b"\x1b[D".to_vec()),
        "Home" => Some(b"\x1b[H".to_vec()),
        "End" => Some(b"\x1b[F".to_vec()),
        "Delete" => Some(b"\x1b[3~".to_vec()),
        other => {
            let mut chars = other.chars();
            if let (Some(ch), None) = (chars.next(), chars.next())
                && !ch.is_control()
            {
                let mut buf = [0u8; 4];
                return Some(ch.encode_utf8(&mut buf).as_bytes().to_vec());
            }
            None
        }
    }
}

/// Encodes a compositor `"shortcut"` string (`"ctrl+s"`, `"ctrl+q"`, ...) into its ASCII control byte.
pub fn encode_shortcut_for_pty(arg: &str) -> Option<u8> {
    match arg {
        "ctrl+s" => Some(0x13),
        "ctrl+q" => Some(0x11),
        "ctrl+d" => Some(0x04),
        "ctrl+l" => Some(0x0C),
        "ctrl+z" => Some(0x1A),
        "ctrl+r" => Some(0x12),
        "ctrl+f" => Some(0x06),
        "ctrl+n" => Some(0x0E),
        "ctrl+t" => Some(0x14),
        _ => None,
    }
}

fn split_first_word(raw: &str) -> (&str, &str) {
    let trimmed = raw.trim();
    match trimmed.find(char::is_whitespace) {
        Some(idx) => (&trimmed[..idx], trimmed[idx..].trim_start()),
        None => (trimmed, ""),
    }
}

fn normalize_guest_path(raw: &str) -> String {
    if raw.starts_with('/') {
        String::from(raw)
    } else {
        format!("/{raw}")
    }
}

fn parse_size_arg(arg: &str) -> Option<(u32, u32)> {
    let (w_str, h_str) = arg.trim().split_once('x')?;
    let w = w_str.parse::<u32>().ok()?;
    let h = h_str.parse::<u32>().ok()?;
    if w < 32 || h < 32 {
        return None;
    }
    Some((w, h))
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
    let (nodes, cmds) = state.encode_scene();
    let req = ui_request(
        "set_scene",
        vec![
            (String::from("window_id"), Value::U64(window_id)),
            (String::from("nodes"), Value::List(nodes)),
            (String::from("cmds"), Value::List(cmds)),
        ],
    );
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
    let client_rect = WindowChrome::client_rect(win_rect);
    let client_w = client_rect.w.max(64);
    let client_h = client_rect.h.max(64);

    let window_id = open_term_window(config, bus)?;
    let mut state = TermState::new(config.title.clone(), client_w, client_h);
    state.set_shell_theme(query_live_shell_theme(bus));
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

        let poll_req = ui_request(
            "poll_event",
            vec![(String::from("window_id"), Value::U64(window_id))],
        );
        let poll_resp = match bus.call(&poll_req) {
            Ok(resp) => resp,
            Err(_) => break,
        };
        if let Err(err) = poll_resp.status {
            if err == RBusError::NotFound {
                close_term_window(window_id, &state, bus);
                break;
            }
            close_term_window(window_id, &state, bus);
            return Err(TermFailure {
                stage: "poll_event",
                reason: String::from(call_error_detail(&poll_resp, err)),
                exit_code: 4,
            });
        }

        let has_event = poll_resp
            .payload
            .get("has_event")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !has_event {
            bus.sleep_briefly();
            continue;
        }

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

        let mut needs_redraw = false;
        match action {
            "close" => {
                close_term_window(window_id, &state, bus);
                break;
            }
            "click" => {
                needs_redraw = selection::handle_click(&mut state, node_id, arg, bus);
            }
            "drag" => {
                needs_redraw = selection::handle_drag(&mut state, arg);
            }
            "context_menu" => {
                needs_redraw = selection::handle_context_menu(&mut state, arg);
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
            "clipboard_paste" => {
                if let Some(pty) = state.active_pty.clone() {
                    if !arg.is_empty() {
                        let _ = pty_write_master(bus, pty.pty_id, arg.as_bytes());
                    }
                } else if state.paste_text(arg) {
                    needs_redraw = true;
                }
            }
            "clipboard_copy" => {
                needs_redraw = selection::handle_clipboard_copy(&mut state, bus);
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
            "shortcut" if arg == "ctrl+w" && !state.has_active_pty() => {
                close_term_window(window_id, &state, bus);
                break;
            }
            "shortcut" => {
                if let Some(pty) = state.active_pty.clone() {
                    if let Some(ctrl_byte) = encode_shortcut_for_pty(arg) {
                        let _ = pty_write_master(bus, pty.pty_id, &[ctrl_byte]);
                    }
                } else if arg == "ctrl+l" {
                    state.output_lines.clear();
                    state.raw_ansi_lines.clear();
                    state.vt.clear_all();
                    needs_redraw = true;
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
                    KeyOutcome::Unchanged => needs_redraw = had_overlay || had_sel,
                    KeyOutcome::Redraw => needs_redraw = true,
                    KeyOutcome::Exit => {
                        close_term_window(window_id, &state, bus);
                        break;
                    }
                }
            }
            _ => {}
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
    }

    Ok(TermReport {
        window_id,
        events_handled,
        commands_run: state.commands_run(),
        elapsed_ticks: bus.clock_ticks().saturating_sub(start_tick),
    })
}
