// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` interactive graphical terminal state machine, `RBus` command
//! dispatcher, semantic scene builder, and hardware keyboard event loop.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};
use rustic_ui::{Rect, WindowChrome};

/// Default terminal window title.
pub const DEFAULT_TITLE: &str = "RusticOS Terminal";
/// Default window geometry in desktop pixels.
pub const DEFAULT_WIN_X: u64 = 40;
pub const DEFAULT_WIN_Y: u64 = 36;
pub const DEFAULT_WIN_W: u64 = 640;
pub const DEFAULT_WIN_H: u64 = 420;
/// `0` means interactive unlimited mode until `exit` or window `[X]` close.
pub const DEFAULT_MAX_EVENTS: usize = 0;

/// Terminal surface palette (ARGB8888).
pub const BG_COLOR: u32 = 0xFF14_1824;
pub const HEADER_BG_COLOR: u32 = 0xFF1C_2334;
pub const DIVIDER_COLOR: u32 = 0xFF2E_3A54;
pub const HEADER_TEXT_COLOR: u32 = 0xFF93_C5FD;
pub const OUTPUT_TEXT_COLOR: u32 = 0xFFD8_E1EE;
pub const PROMPT_TEXT_COLOR: u32 = 0xFF4A_DE80;
pub const INPUT_TEXT_COLOR: u32 = 0xFFF8_FAFC;
pub const CURSOR_COLOR: u32 = 0xFF4A_DE80;

/// Top header banner displayed inside the terminal surface.
pub const HEADER_BANNER: &str = "RusticOS Interactive Graphical Terminal (type 'help')";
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
const HEADER_HEIGHT: u32 = 28;
const OUTPUT_TOP_Y: u32 = 34;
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
                "title" => {
                    cfg.title = String::from(value);
                }
                "win_x" => {
                    cfg.win_x = value.parse::<u64>().map_err(|_| "invalid_win_x")?;
                }
                "win_y" => {
                    cfg.win_y = value.parse::<u64>().map_err(|_| "invalid_win_y")?;
                }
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

/// In-memory graphical terminal state (output scrollback, live input buffer, command history).
#[derive(Clone, Debug)]
pub struct TermState {
    title: String,
    client_w: u32,
    client_h: u32,
    output_lines: Vec<String>,
    scroll_offset: usize,
    input_buf: String,
    cmd_history: Vec<String>,
    history_idx: Option<usize>,
    commands_run: usize,
}

impl TermState {
    /// Creates a new terminal session for a client surface of `client_w × client_h` pixels.
    pub fn new(title: String, client_w: u32, client_h: u32) -> Self {
        Self {
            title,
            client_w,
            client_h,
            output_lines: vec![String::from("Ready. Type 'help' for commands.")],
            scroll_offset: 0,
            input_buf: String::new(),
            cmd_history: Vec::new(),
            history_idx: None,
            commands_run: 0,
        }
    }

    /// Returns the current live input line text.
    pub fn input_buf(&self) -> &str {
        &self.input_buf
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

    /// Pastes printable text into the active command input buffer.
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

    /// Returns text to copy (`input_buf` if non-empty, otherwise the last non-empty output line).
    pub fn copy_text(&self) -> String {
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

    /// Returns all currently visible output lines (honoring scrollback offset, clamped to `4..=40`).
    pub fn visible_lines(&self) -> &[String] {
        let cap = self.max_visible_lines();
        let max_off = self.output_lines.len().saturating_sub(cap);
        let off = self.scroll_offset.min(max_off);
        let end = self.output_lines.len().saturating_sub(off);
        let start = end.saturating_sub(cap);
        &self.output_lines[start..end]
    }

    /// Updates client dimensions after a compositor `"resize"` event.
    pub fn resize(&mut self, client_w: u32, client_h: u32) {
        self.client_w = client_w.max(64);
        self.client_h = client_h.max(64);
    }

    /// Returns the total number of commands executed during this session.
    pub fn commands_run(&self) -> usize {
        self.commands_run
    }

    fn max_visible_lines(&self) -> usize {
        let fits = (self.client_h.saturating_sub(52) / LINE_HEIGHT) as usize;
        fits.clamp(4, MAX_VISIBLE_LINES)
    }

    fn max_cols(&self) -> usize {
        ((self.client_w.saturating_sub(16)) / CHAR_WIDTH).max(16) as usize
    }

    /// Appends `text` to the output scrollback, wrapping long lines cleanly at UTF-8 char boundaries.
    pub fn push_line(&mut self, text: &str) {
        let max_cols = self.max_cols();
        if text.is_empty() {
            self.push_raw_line(String::new());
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
                self.push_raw_line(core::mem::take(&mut chunk));
                count = 0;
                pushed_any = true;
                continue;
            }
            if count >= max_cols {
                self.push_raw_line(core::mem::take(&mut chunk));
                count = 0;
                pushed_any = true;
            }
            chunk.push(ch);
            count += 1;
        }
        if !chunk.is_empty() || !pushed_any {
            self.push_raw_line(chunk);
        }
    }

    fn push_raw_line(&mut self, line: String) {
        self.output_lines.push(line);
        if self.output_lines.len() > MAX_HISTORY_LINES {
            let excess = self.output_lines.len() - MAX_HISTORY_LINES;
            self.output_lines.drain(0..excess);
        }
    }

    /// Handles one `ui.poll_event` `"key"` argument and dispatches built-in commands over `bus`.
    pub fn handle_key(&mut self, arg: &str, bus: &mut impl TermBus) -> KeyOutcome {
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
                self.push_line("Commands: help, echo, ls, cat, ui, windows, cursor, clear, exit");
                self.push_line("  echo <text>   Print text to terminal");
                self.push_line("  ls [path]     List directory entries over RBus VFS");
                self.push_line("  cat <path>    Read file contents over RBus VFS");
                self.push_line("  ui / windows  Show compositor info or open windows");
                self.push_line("  cursor        Show live mouse cursor and VirtIO input stats");
                self.push_line("  clear / exit  Clear output or close terminal");
                false
            }
            "echo" => {
                self.push_line(rest);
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
                false
            }
            "exit" => true,
            _ => {
                self.push_line(&format!("unknown command: {cmd} (type 'help')"));
                false
            }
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
                self.push_line(&format!("{name}/"));
            } else {
                self.push_line(&format!("{name} ({size}B)"));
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
            _ => {
                self.push_line("(empty file)");
            }
        }
    }

    fn exec_ui_info(&mut self, bus: &mut impl TermBus) {
        let req = ui_request("info", Vec::new());
        let resp = match bus.call(&req) {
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
        let req = ui_request("windows", Vec::new());
        let resp = match bus.call(&req) {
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
        let req = ui_request("cursor", Vec::new());
        let resp = match bus.call(&req) {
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

    /// Encodes the terminal's semantic tree and painter's-order display list for `ui.set_scene`.
    pub fn encode_scene(&self) -> (Vec<Value>, Vec<Value>) {
        let visible = self.visible_lines();
        let inner_w = u64::from(self.client_w.saturating_sub(16).max(CHAR_WIDTH));

        let mut child_ids = Vec::with_capacity(visible.len() + 2);
        child_ids.push(Value::U64(1));
        for idx in 0..visible.len() {
            child_ids.push(Value::U64(2 + idx as u64));
        }
        child_ids.push(Value::U64(PROMPT_NODE_ID));

        let mut nodes = Vec::with_capacity(visible.len() + 3);
        nodes.push(semantic_node(
            0,
            "document",
            &self.title,
            "",
            false,
            (0, 0, u64::from(self.client_w), u64::from(self.client_h)),
            child_ids,
        ));
        nodes.push(semantic_node(
            1,
            "heading",
            "banner",
            &self.title,
            false,
            (8, 6, inner_w, u64::from(LINE_HEIGHT)),
            Vec::new(),
        ));

        let mut cmds = Vec::with_capacity(visible.len() + 7);
        cmds.push(cmd_fill_rect(
            0,
            0,
            u64::from(self.client_w),
            u64::from(self.client_h),
            BG_COLOR,
        ));
        cmds.push(cmd_fill_rect(
            0,
            0,
            u64::from(self.client_w),
            u64::from(HEADER_HEIGHT),
            HEADER_BG_COLOR,
        ));
        cmds.push(cmd_fill_rect(
            0,
            u64::from(HEADER_HEIGHT),
            u64::from(self.client_w),
            1,
            DIVIDER_COLOR,
        ));
        cmds.push(cmd_text(8, 6, HEADER_TEXT_COLOR, HEADER_BANNER));

        for (idx, line) in visible.iter().enumerate() {
            let y = u64::from(OUTPUT_TOP_Y) + (idx as u64) * u64::from(LINE_HEIGHT);
            let line_w = ((line.chars().count() as u64) * u64::from(CHAR_WIDTH))
                .clamp(u64::from(CHAR_WIDTH), inner_w);
            let name = format!("line_{idx}");
            nodes.push(semantic_node(
                2 + idx as u64,
                "paragraph",
                &name,
                line,
                false,
                (8, y, line_w, u64::from(LINE_HEIGHT)),
                Vec::new(),
            ));
            if !line.is_empty() {
                let color = if line.starts_with(PROMPT_PREFIX) {
                    PROMPT_TEXT_COLOR
                } else {
                    OUTPUT_TEXT_COLOR
                };
                cmds.push(cmd_text(8, y, color, line));
            }
        }

        let prompt_y = u64::from(OUTPUT_TOP_Y) + (visible.len() as u64) * u64::from(LINE_HEIGHT);
        let prompt_text = format!("{PROMPT_PREFIX}{}", self.input_buf);
        let prompt_w = ((prompt_text.chars().count() as u64) * u64::from(CHAR_WIDTH))
            .clamp(u64::from(CHAR_WIDTH), inner_w);
        nodes.push(semantic_node(
            PROMPT_NODE_ID,
            "paragraph",
            "prompt",
            &prompt_text,
            true,
            (8, prompt_y, prompt_w, u64::from(LINE_HEIGHT)),
            Vec::new(),
        ));

        cmds.push(cmd_text(8, prompt_y, PROMPT_TEXT_COLOR, PROMPT_PREFIX));
        let input_x = 8 + (PROMPT_PREFIX.len() as u64) * u64::from(CHAR_WIDTH);
        if !self.input_buf.is_empty() {
            cmds.push(cmd_text(
                input_x,
                prompt_y,
                INPUT_TEXT_COLOR,
                &self.input_buf,
            ));
        }
        let cursor_x = input_x + (self.input_buf.chars().count() as u64) * u64::from(CHAR_WIDTH);
        cmds.push(cmd_text(cursor_x, prompt_y, CURSOR_COLOR, "_"));

        // Crisp right-edge visual scrollbar whenever scrollback exceeds visible rows.
        let cap = self.max_visible_lines();
        if self.output_lines.len() > cap && self.client_w > 24 && self.client_h > HEADER_HEIGHT + 24
        {
            let track_x = u64::from(self.client_w.saturating_sub(9));
            let track_y = u64::from(HEADER_HEIGHT + 3);
            let track_h = u64::from(self.client_h.saturating_sub(HEADER_HEIGHT + 6));
            cmds.push(cmd_fill_rect(track_x, track_y, 7, track_h, HEADER_BG_COLOR));
            let max_off = self.output_lines.len().saturating_sub(cap).max(1) as u64;
            let off = (self.scroll_offset.min(max_off as usize)) as u64;
            let thumb_h = ((track_h * (cap as u64)) / (self.output_lines.len() as u64))
                .max(18)
                .min(track_h);
            // scroll_offset == 0 means pinned at bottom; max_off means top of history.
            let pos_from_top = max_off.saturating_sub(off);
            let thumb_y = track_y + ((track_h.saturating_sub(thumb_h)) * pos_from_top) / max_off;
            cmds.push(cmd_fill_rect(
                track_x + 1,
                thumb_y,
                5,
                thumb_h,
                DIVIDER_COLOR,
            ));
        }

        (nodes, cmds)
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

fn semantic_node(
    id: u64,
    role: &str,
    name: &str,
    text: &str,
    focused: bool,
    bounds: (u64, u64, u64, u64),
    children: Vec<Value>,
) -> Value {
    Value::Map(vec![
        (String::from("id"), Value::U64(id)),
        (String::from("role"), Value::Str(String::from(role))),
        (String::from("name"), Value::Str(String::from(name))),
        (String::from("text"), Value::Str(String::from(text))),
        (String::from("value"), Value::Str(String::new())),
        (String::from("href"), Value::Str(String::new())),
        (String::from("focused"), Value::Bool(focused)),
        (String::from("x"), Value::U64(bounds.0)),
        (String::from("y"), Value::U64(bounds.1)),
        (String::from("w"), Value::U64(bounds.2)),
        (String::from("h"), Value::U64(bounds.3)),
        (String::from("actions"), Value::List(Vec::new())),
        (String::from("children"), Value::List(children)),
    ])
}

fn cmd_fill_rect(x: u64, y: u64, w: u64, h: u64, color: u32) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from("fill_rect"))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("w"), Value::U64(w)),
        (String::from("h"), Value::U64(h)),
        (String::from("color"), Value::U64(u64::from(color))),
    ])
}

fn cmd_text(x: u64, y: u64, color: u32, text: &str) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from("text"))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("color"), Value::U64(u64::from(color))),
        (String::from("text"), Value::Str(String::from(text))),
    ])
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

fn close_term_window(window_id: u64, bus: &mut impl TermBus) {
    let req = ui_request(
        "close",
        vec![(String::from("window_id"), Value::U64(window_id))],
    );
    let _ = bus.call(&req);
}

/// Runs the native graphical terminal event loop over `bus`.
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
            close_term_window(window_id, bus);
            return Err(err);
        }
    }

    let mut events_handled = 0usize;
    loop {
        if config.max_events > 0 && events_handled >= config.max_events {
            close_term_window(window_id, bus);
            break;
        }

        let poll_req = ui_request(
            "poll_event",
            vec![(String::from("window_id"), Value::U64(window_id))],
        );
        let poll_resp = match bus.call(&poll_req) {
            Ok(resp) => resp,
            Err(_) => {
                // Broker or channel closed during shutdown -> clean exit.
                break;
            }
        };
        if let Err(err) = poll_resp.status {
            if err == RBusError::NotFound {
                close_term_window(window_id, bus);
                break;
            }
            close_term_window(window_id, bus);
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
                close_term_window(window_id, bus);
                break;
            }
            "resize" => {
                if let Some((new_w, new_h)) = parse_size_arg(arg) {
                    state.resize(new_w, new_h);
                    match push_term_scene(window_id, &state, bus) {
                        Ok(ScenePushOutcome::Ok) => {}
                        Ok(ScenePushOutcome::WindowClosed) => {
                            close_term_window(window_id, bus);
                            break;
                        }
                        Err(err) => {
                            close_term_window(window_id, bus);
                            return Err(err);
                        }
                    }
                }
            }
            "scroll" => {
                if let Ok(delta) = arg.trim().parse::<i32>()
                    && state.scroll_by(delta.saturating_mul(3))
                    && let Ok(ScenePushOutcome::WindowClosed) =
                        push_term_scene(window_id, &state, bus)
                {
                    close_term_window(window_id, bus);
                    break;
                }
            }
            "clipboard_paste" => {
                if state.paste_text(arg)
                    && let Ok(ScenePushOutcome::WindowClosed) =
                        push_term_scene(window_id, &state, bus)
                {
                    close_term_window(window_id, bus);
                    break;
                }
            }
            "clipboard_copy" => {
                let text = state.copy_text();
                if !text.is_empty() {
                    let _ = bus.call(&ui_request(
                        "clipboard_set",
                        vec![(String::from("text"), Value::Str(text))],
                    ));
                }
            }
            "clipboard_cut" => {
                if let Some(text) = state.cut_input() {
                    let _ = bus.call(&ui_request(
                        "clipboard_set",
                        vec![(String::from("text"), Value::Str(text))],
                    ));
                    if let Ok(ScenePushOutcome::WindowClosed) =
                        push_term_scene(window_id, &state, bus)
                    {
                        close_term_window(window_id, bus);
                        break;
                    }
                }
            }
            "shortcut" if arg == "ctrl+w" => {
                close_term_window(window_id, bus);
                break;
            }
            "key" if matches!(arg, "PageUp" | "PageDown") => {
                let delta = if arg == "PageUp" { 6 } else { -6 };
                if state.scroll_by(delta)
                    && let Ok(ScenePushOutcome::WindowClosed) =
                        push_term_scene(window_id, &state, bus)
                {
                    close_term_window(window_id, bus);
                    break;
                }
            }
            "key" => match state.handle_key(arg, bus) {
                KeyOutcome::Unchanged => {}
                KeyOutcome::Redraw => match push_term_scene(window_id, &state, bus) {
                    Ok(ScenePushOutcome::Ok) => {}
                    Ok(ScenePushOutcome::WindowClosed) => {
                        close_term_window(window_id, bus);
                        break;
                    }
                    Err(err) => {
                        close_term_window(window_id, bus);
                        return Err(err);
                    }
                },
                KeyOutcome::Exit => {
                    close_term_window(window_id, bus);
                    break;
                }
            },
            _ => {}
        }
    }

    Ok(TermReport {
        window_id,
        events_handled,
        commands_run: state.commands_run(),
        elapsed_ticks: bus.clock_ticks().saturating_sub(start_tick),
    })
}

#[cfg(test)]
mod tests {
    use alloc::collections::VecDeque;
    use alloc::string::ToString;

    use super::*;

    struct MockTermBus {
        events: VecDeque<(&'static str, String)>,
        scenes: Vec<(Vec<Value>, Vec<Value>)>,
        closed_windows: Vec<u64>,
        clipboard: String,
        poll_not_found_after_empty: bool,
        tick: u64,
    }

    impl MockTermBus {
        fn new() -> Self {
            Self {
                events: VecDeque::new(),
                scenes: Vec::new(),
                closed_windows: Vec::new(),
                clipboard: String::new(),
                poll_not_found_after_empty: false,
                tick: 100,
            }
        }

        fn push_text(&mut self, text: &str) {
            for ch in text.chars() {
                self.events.push_back(("key", ch.to_string()));
            }
        }

        fn push_key(&mut self, key: &str) {
            self.events.push_back(("key", String::from(key)));
        }

        fn push_close(&mut self) {
            self.events.push_back(("close", String::new()));
        }

        fn last_node_texts(&self) -> Vec<String> {
            let Some((nodes, _)) = self.scenes.last() else {
                return Vec::new();
            };
            nodes
                .iter()
                .filter_map(|n| n.get("text").and_then(Value::as_str).map(String::from))
                .collect()
        }
    }

    impl TermBus for MockTermBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            match (req.service.as_str(), req.action.as_str()) {
                ("ui", "open") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("window_id"), Value::U64(7))]),
                    audit_seq: 1,
                }),
                ("ui", "set_scene") => {
                    let nodes = match req.arg("nodes") {
                        Some(Value::List(items)) => items.clone(),
                        _ => Vec::new(),
                    };
                    let cmds = match req.arg("cmds") {
                        Some(Value::List(items)) => items.clone(),
                        _ => Vec::new(),
                    };
                    self.scenes.push((nodes, cmds));
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("ok"), Value::Bool(true)),
                            (String::from("replaced_chars"), Value::U64(0)),
                            (String::from("blits"), Value::U64(self.scenes.len() as u64)),
                        ]),
                        audit_seq: 2,
                    })
                }
                ("ui", "poll_event") => {
                    if let Some((action, arg)) = self.events.pop_front() {
                        Ok(CallResponse {
                            status: Ok(()),
                            new_version: None,
                            payload: Value::Map(vec![
                                (String::from("has_event"), Value::Bool(true)),
                                (String::from("node_id"), Value::U64(0)),
                                (String::from("action"), Value::Str(String::from(action))),
                                (String::from("arg"), Value::Str(arg)),
                            ]),
                            audit_seq: 3,
                        })
                    } else if self.poll_not_found_after_empty {
                        Ok(CallResponse {
                            status: Err(RBusError::NotFound),
                            new_version: None,
                            payload: Value::Str(String::from("window_not_found")),
                            audit_seq: 3,
                        })
                    } else {
                        Ok(CallResponse {
                            status: Ok(()),
                            new_version: None,
                            payload: Value::Map(vec![(
                                String::from("has_event"),
                                Value::Bool(false),
                            )]),
                            audit_seq: 3,
                        })
                    }
                }
                ("ui", "close") => {
                    if let Some(id) = req.arg("window_id").and_then(Value::as_u64) {
                        self.closed_windows.push(id);
                    }
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![(String::from("closed"), Value::Bool(true))]),
                        audit_seq: 4,
                    })
                }
                ("ui", "clipboard_set") => {
                    self.clipboard =
                        String::from(req.arg("text").and_then(Value::as_str).unwrap_or(""));
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![(String::from("ok"), Value::Bool(true))]),
                        audit_seq: 4,
                    })
                }
                ("ui", "info") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("width"), Value::U64(1280)),
                        (String::from("height"), Value::U64(800)),
                        (String::from("bpp"), Value::U64(32)),
                        (String::from("gop"), Value::Bool(true)),
                        (String::from("windows"), Value::U64(1)),
                        (String::from("blits"), Value::U64(9)),
                    ]),
                    audit_seq: 5,
                }),
                ("ui", "windows") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(
                        String::from("windows"),
                        Value::List(vec![Value::Map(vec![
                            (String::from("id"), Value::U64(7)),
                            (String::from("owner_pid"), Value::U64(15)),
                            (
                                String::from("title"),
                                Value::Str(String::from(DEFAULT_TITLE)),
                            ),
                            (String::from("x"), Value::U64(40)),
                            (String::from("y"), Value::U64(36)),
                            (String::from("w"), Value::U64(640)),
                            (String::from("h"), Value::U64(420)),
                            (String::from("active"), Value::Bool(true)),
                        ])]),
                    )]),
                    audit_seq: 6,
                }),
                ("ui", "cursor") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("x"), Value::U64(640)),
                        (String::from("y"), Value::U64(400)),
                        (String::from("left_down"), Value::Bool(false)),
                        (String::from("visible"), Value::Bool(true)),
                        (String::from("input_devices"), Value::U64(2)),
                        (String::from("events_received"), Value::U64(12)),
                    ]),
                    audit_seq: 7,
                }),
                ("vfs", "list") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![
                        (String::from("path"), Value::Str(String::from("/"))),
                        (
                            String::from("entries"),
                            Value::List(vec![
                                Value::Map(vec![
                                    (String::from("name"), Value::Str(String::from("bin"))),
                                    (String::from("kind"), Value::Str(String::from("dir"))),
                                    (String::from("size"), Value::U64(0)),
                                ]),
                                Value::Map(vec![
                                    (
                                        String::from("name"),
                                        Value::Str(String::from("welcome.txt")),
                                    ),
                                    (String::from("kind"), Value::Str(String::from("file"))),
                                    (String::from("size"), Value::U64(42)),
                                ]),
                            ]),
                        ),
                    ]),
                    audit_seq: 8,
                }),
                ("vfs", "read") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: Some(1),
                    payload: Value::Map(vec![
                        (
                            String::from("path"),
                            Value::Str(String::from("/work/welcome.txt")),
                        ),
                        (
                            String::from("content"),
                            Value::Str(String::from("Welcome to RusticOS!\nLine two.\n")),
                        ),
                    ]),
                    audit_seq: 9,
                }),
                _ => Err(RBusError::NotFound),
            }
        }

        fn clock_ticks(&self) -> u64 {
            self.tick
        }

        fn sleep_briefly(&mut self) {
            self.tick += 3;
        }
    }

    #[test]
    fn parses_default_and_custom_term_configs() {
        let def = TermConfig::parse("").unwrap();
        assert_eq!(def, TermConfig::default());
        assert_eq!(def.max_events, 0);

        let custom = TermConfig::parse(
            "title=\"My Rustic Term\" win_x=10 win_y=20 win_w=500 win_h=300 max_events=5",
        )
        .unwrap();
        assert_eq!(custom.title, "My Rustic Term");
        assert_eq!(custom.win_x, 10);
        assert_eq!(custom.win_y, 20);
        assert_eq!(custom.win_w, 500);
        assert_eq!(custom.win_h, 300);
        assert_eq!(custom.max_events, 5);

        assert!(TermConfig::parse("win_w=10").is_err());
        assert!(TermConfig::parse("bogus=1").is_err());
        assert!(TermConfig::parse("title=\"unterminated").is_err());
    }

    #[test]
    fn executes_help_echo_backspace_ls_cat_ui_cursor_and_clean_close() {
        let mut bus = MockTermBus::new();
        bus.push_text("help");
        bus.push_key("Enter");
        bus.push_text("echoo");
        bus.push_key("Backspace");
        bus.push_text(" hola");
        bus.push_key("Enter");
        bus.push_text("ls /");
        bus.push_key("Enter");
        bus.push_text("cat /work/welcome.txt");
        bus.push_key("Enter");
        bus.push_text("ui");
        bus.push_key("Enter");
        bus.push_text("cursor");
        bus.push_key("Enter");
        bus.push_close();

        let report = execute(&TermConfig::default(), &mut bus).unwrap();
        assert_eq!(report.window_id, 7);
        assert_eq!(report.commands_run, 6);
        assert_eq!(bus.closed_windows, vec![7]);

        let texts = bus.last_node_texts();
        assert!(texts.iter().any(|t| t.contains("help, echo, ls, cat")));
        assert!(texts.iter().any(|t| t == "hola"));
        assert!(texts.iter().any(|t| t == "bin/"));
        assert!(texts.iter().any(|t| t == "welcome.txt (42B)"));
        assert!(texts.iter().any(|t| t == "Welcome to RusticOS!"));
        assert!(
            texts
                .iter()
                .any(|t| t.contains("fb=1280x800@32 gop=1 windows=1 blits=9"))
        );
        assert!(
            texts
                .iter()
                .any(|t| t.contains("cursor x=640 y=400 down=0 visible=1 devices=2 events=12"))
        );

        let (nodes, cmds) = bus.scenes.last().unwrap();
        assert_eq!(nodes[0].get("id").and_then(Value::as_u64), Some(0));
        assert_eq!(
            nodes[0].get("role").and_then(Value::as_str),
            Some("document")
        );
        assert_eq!(nodes[1].get("id").and_then(Value::as_u64), Some(1));
        assert_eq!(nodes[1].get("name").and_then(Value::as_str), Some("banner"));
        assert_eq!(
            nodes.last().unwrap().get("id").and_then(Value::as_u64),
            Some(PROMPT_NODE_ID)
        );
        assert_eq!(
            nodes.last().unwrap().get("text").and_then(Value::as_str),
            Some(PROMPT_PREFIX)
        );
        assert!(!cmds.is_empty());
    }

    #[test]
    fn exits_cleanly_on_exit_command_and_on_window_not_found() {
        let mut bus = MockTermBus::new();
        bus.push_text("windows");
        bus.push_key("Enter");
        bus.push_text("clear");
        bus.push_key("Enter");
        bus.push_text("exit");
        bus.push_key("Enter");
        let report = execute(&TermConfig::default(), &mut bus).unwrap();
        assert_eq!(report.commands_run, 3);
        assert_eq!(bus.closed_windows, vec![7]);
        assert!(bus.scenes.iter().any(|(nodes, _)| {
            nodes.iter().any(|n| {
                n.get("text")
                    .and_then(Value::as_str)
                    .is_some_and(|t| t.contains("win=7 pid=15 active=1"))
            })
        }));

        let mut closed_bus = MockTermBus::new();
        closed_bus.poll_not_found_after_empty = true;
        let report2 = execute(&TermConfig::default(), &mut closed_bus).unwrap();
        assert_eq!(report2.events_handled, 0);
        assert_eq!(closed_bus.closed_windows, vec![7]);
    }

    #[test]
    fn handles_live_resize_event_and_recomputes_visible_lines() {
        // Verify visible-line clamping bounds directly.
        let mut state = TermState::new(String::from(DEFAULT_TITLE), 640, 400);
        for idx in 0..50 {
            state.push_line(&format!("row-{idx}"));
        }
        state.resize(800, 900);
        assert_eq!(state.visible_lines().len(), 40);
        state.resize(400, 100);
        assert_eq!(state.visible_lines().len(), 4);
        state.resize(700, 600);
        assert_eq!(state.visible_lines().len(), 34);

        // End-to-end resize event over MockTermBus updates root scene geometry and redraws.
        let mut bus = MockTermBus::new();
        bus.events.push_back(("resize", String::from("780x540")));
        bus.push_close();
        let report = execute(&TermConfig::default(), &mut bus).unwrap();
        assert_eq!(report.events_handled, 2);
        assert_eq!(bus.scenes.len(), 2);
        let (nodes, _) = bus.scenes.last().unwrap();
        assert_eq!(nodes[0].get("w").and_then(Value::as_u64), Some(780));
        assert_eq!(nodes[0].get("h").and_then(Value::as_u64), Some(540));
    }

    #[test]
    fn handles_clipboard_copy_cut_paste_and_ctrl_w() {
        let mut bus = MockTermBus::new();
        bus.push_text("echo cut-test");
        bus.events.push_back(("clipboard_cut", String::new()));
        bus.events
            .push_back(("clipboard_paste", String::from("echo pasted")));
        bus.push_key("Enter");
        bus.events.push_back(("clipboard_copy", String::new()));
        bus.events.push_back(("shortcut", String::from("ctrl+w")));

        let report = execute(&TermConfig::default(), &mut bus).unwrap();
        assert_eq!(report.commands_run, 1);
        assert_eq!(bus.clipboard, "pasted");
        assert_eq!(bus.closed_windows, vec![7]);
    }
}
