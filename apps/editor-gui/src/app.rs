// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` IDE v3 multi-tab in-canvas state machine and `RBus` controller
//! for `/bin/editor-gui.elf` (`M52`).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};
use rustic_sdk::ui_kit::{
    ShellThemeSnapshot, TextFieldOutcome, TextFieldState, ThemePack, parse_shell_config,
    query_shell_config_request, query_theme_request,
};

use crate::buffer::{Pos, TextBuffer};
use crate::highlight::Language;
use crate::scene::build_scene_binary_request;

/// Maximum open file tabs inside one Editor IDE window.
pub const MAX_TABS: usize = 6;
/// Maximum visible code rows rendered simultaneously inside the canvas viewport.
pub const MAX_VISIBLE_LINES: usize = 96;
/// Code canvas layout geometry shared between hit-testing (`app.rs`) and rendering (`scene.rs`).
pub const CANVAS_X: u64 = 8;
pub const CODE_X: u64 = 54;
pub const ROW_H: u64 = 20;
pub const CHAR_W: u64 = 8;
pub const STATUS_BAR_H: u64 = 28;

/// Deterministic semantic tree node IDs for RusticOS Editor v3.
pub const NODE_WINDOW: u64 = 0;
pub const NODE_HEADING: u64 = 1;
pub const NODE_BTN_SAVE: u64 = 2;
pub const NODE_BTN_UNDO: u64 = 3;
pub const NODE_BTN_REDO: u64 = 4;
pub const NODE_BTN_SNAP: u64 = 5;
pub const NODE_BTN_RELOAD: u64 = 6;
pub const NODE_BTN_PAGE_UP: u64 = 7;
pub const NODE_BTN_PAGE_DOWN: u64 = 8;
pub const NODE_CANVAS: u64 = 9;
pub const NODE_STATUS: u64 = 11;
pub const NODE_BTN_FIND: u64 = 12;
pub const NODE_FIND_INPUT: u64 = 13;
pub const NODE_BTN_FIND_NEXT: u64 = 14;
pub const NODE_BTN_FIND_CLOSE: u64 = 15;
pub const NODE_BTN_NEW_TAB: u64 = 16;
pub const NODE_OPEN_INPUT: u64 = 17;
pub const NODE_BTN_OPEN_GO: u64 = 18;
pub const NODE_BTN_OPEN_CANCEL: u64 = 19;
pub const NODE_IDE_META: u64 = 20;
pub const NODE_TAB_BASE: u64 = 24;
pub const NODE_TAB_CLOSE_BASE: u64 = 32;
pub const NODE_LINE_ROW_BASE: u64 = 40;

/// Derived viewport layout geometry for the code canvas.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CanvasMetrics {
    pub cw: u64,
    pub ch: u64,
    pub doc_y: u64,
    pub doc_w: u64,
    pub doc_h: u64,
    pub visible_rows: usize,
    pub visible_cols: usize,
}

impl CanvasMetrics {
    pub fn compute(w: u64, h: u64, subbar_open: bool) -> Self {
        let cw = w.saturating_sub(2).clamp(320, 3840);
        let ch = h.saturating_sub(35).clamp(240, 2160);
        let doc_y = if subbar_open { 100 } else { 70 };
        let doc_h = ch.saturating_sub(doc_y + STATUS_BAR_H + 6).max(80);
        let doc_w = cw.saturating_sub(16);
        let visible_rows =
            ((doc_h.saturating_sub(8)) / ROW_H).clamp(3, MAX_VISIBLE_LINES as u64) as usize;
        let text_px = doc_w.saturating_sub(CODE_X + 12);
        let visible_cols = (text_px / CHAR_W).max(16) as usize;
        Self {
            cw,
            ch,
            doc_y,
            doc_w,
            doc_h,
            visible_rows,
            visible_cols,
        }
    }

    /// Converts client-relative `(cx, cy)` pixels to a document `(line, col)` position.
    pub fn client_xy_to_pos(
        &self,
        cx: i32,
        cy: i32,
        scroll_top: usize,
        scroll_x: usize,
        line_count: usize,
    ) -> Pos {
        let rel_y = (cy as i64 - (self.doc_y as i64 + 4)).max(0) as u64;
        let row_slot = (rel_y / ROW_H) as usize;
        let line = (scroll_top + row_slot).min(line_count.saturating_sub(1));
        let rel_x = (cx as i64 - CODE_X as i64 + (CHAR_W as i64 / 2)).max(0) as u64;
        let col = scroll_x + (rel_x / CHAR_W) as usize;
        Pos::new(line, col)
    }
}

/// Launch configuration for `/bin/editor-gui.elf`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EditorConfig {
    pub x: u64,
    pub y: u64,
    pub w: u64,
    pub h: u64,
    pub path: String,
    pub extra_paths: Vec<String>,
    pub max_idle_polls: u64,
}

impl Default for EditorConfig {
    fn default() -> Self {
        Self {
            x: 160,
            y: 72,
            w: 680,
            h: 480,
            path: String::from("/work/notes.txt"),
            extra_paths: Vec::new(),
            max_idle_polls: 0,
        }
    }
}

impl EditorConfig {
    pub fn parse(raw: &str) -> Self {
        let mut cfg = Self::default();
        for tok in raw.split_whitespace() {
            if let Some((k, v)) = tok.split_once('=') {
                if k == "path" && v.starts_with('/') && !v.contains("..") {
                    cfg.path = String::from(v);
                } else if k == "paths" {
                    let mut first = true;
                    for p in v.split(',') {
                        if p.starts_with('/') && !p.contains("..") {
                            if first {
                                cfg.path = String::from(p);
                                first = false;
                            } else if cfg.extra_paths.len() + 1 < MAX_TABS {
                                cfg.extra_paths.push(String::from(p));
                            }
                        }
                    }
                } else if let Ok(n) = v.parse::<u64>() {
                    match k {
                        "win_x" => cfg.x = n,
                        "win_y" => cfg.y = n,
                        "win_w" => cfg.w = n.clamp(322, 3842),
                        "win_h" => cfg.h = n.clamp(275, 2195),
                        "max_polls" => cfg.max_idle_polls = n,
                        _ => {}
                    }
                }
            }
        }
        cfg
    }
}

pub trait EditorBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError>;
    fn sleep_briefly(&mut self);
}

/// One open file buffer tab inside the Editor v3 IDE.
#[derive(Clone, Debug)]
pub struct EditorTab {
    pub path: String,
    pub buf: TextBuffer,
    pub scroll_top: usize,
    pub scroll_x: usize,
    pub file_version: Option<u64>,
}

impl EditorTab {
    pub fn new(path: String) -> Self {
        Self {
            path,
            buf: TextBuffer::new(),
            scroll_top: 0,
            scroll_x: 0,
            file_version: None,
        }
    }

    pub fn language(&self) -> Language {
        Language::from_path(&self.path)
    }

    pub fn file_name(&self) -> &str {
        self.path.rsplit('/').next().unwrap_or(&self.path)
    }

    pub fn ensure_visible(&mut self, metrics: CanvasMetrics) {
        self.buf.ensure_cursor_visible(
            &mut self.scroll_top,
            &mut self.scroll_x,
            metrics.visible_rows,
            metrics.visible_cols,
        );
    }
}

#[derive(Clone, Debug)]
pub struct EditorState {
    pub theme: String,
    pub shell_theme: ShellThemeSnapshot,
    pub tabs: Vec<EditorTab>,
    pub active_tab: usize,
    pub status_line: String,
    pub status_is_error: bool,
    pub find_open: bool,
    pub find_focused: bool,
    pub find_query: String,
    pub find_field: TextFieldState,
    pub find_matches: Vec<usize>,
    pub find_match_idx: usize,
    pub open_bar_open: bool,
    pub open_bar_focused: bool,
    pub open_path_buf: String,
    pub open_field: TextFieldState,
    pub window_focused: bool,
    pub pending_focus_request: Option<u64>,
}

impl EditorState {
    pub fn new(path: String) -> Self {
        let parent = parent_dir(&path);
        let open_field = TextFieldState::with_text(&parent, "/work/file.rs");
        Self {
            theme: String::from("dark"),
            shell_theme: ShellThemeSnapshot::default(),
            tabs: vec![EditorTab::new(path)],
            active_tab: 0,
            status_line: String::from(
                "Ready — click or type directly | Ctrl+Z/Y: Undo/Redo | Ctrl+F: Find | Ctrl+S: Save",
            ),
            status_is_error: false,
            find_open: false,
            find_focused: false,
            find_query: String::new(),
            find_field: TextFieldState::new("Search in file..."),
            find_matches: Vec::new(),
            find_match_idx: 0,
            open_bar_open: false,
            open_bar_focused: false,
            open_path_buf: parent,
            open_field,
            window_focused: true,
            pending_focus_request: None,
        }
    }

    pub fn set_find_query(&mut self, query: &str) {
        self.find_field.set_text(query);
        self.find_query = self.find_field.text.clone();
    }

    pub fn set_open_path(&mut self, path: &str) {
        self.open_field.set_text(path);
        self.open_path_buf = self.open_field.text.clone();
    }

    fn sync_input_focus(&mut self) {
        self.find_field.focused = self.window_focused && self.find_open && self.find_focused;
        self.open_field.focused =
            self.window_focused && self.open_bar_open && self.open_bar_focused;
    }

    /// Updates the active Aurora Forge Dark/Light + Accent snapshot.
    pub fn set_shell_theme(&mut self, snap: ShellThemeSnapshot) {
        self.theme = String::from(if snap.dark { "dark" } else { "light" });
        self.shell_theme = snap;
    }

    /// Resolves the effective [`ShellThemeSnapshot`], honoring manual `state.theme` overrides.
    pub fn effective_shell_theme(&self) -> ShellThemeSnapshot {
        let mut snap = self.shell_theme.clone();
        if self.theme.eq_ignore_ascii_case("light") {
            snap.dark = false;
            snap.theme_pack = ThemePack::Alabaster;
        }
        snap
    }

    pub fn tab(&self) -> &EditorTab {
        let idx = self.active_tab.min(self.tabs.len().saturating_sub(1));
        &self.tabs[idx]
    }

    pub fn tab_mut(&mut self) -> &mut EditorTab {
        let idx = self.active_tab.min(self.tabs.len().saturating_sub(1));
        &mut self.tabs[idx]
    }

    pub fn canvas_focused(&self) -> bool {
        self.window_focused && !self.find_focused && !self.open_bar_focused
    }

    pub fn subbar_open(&self) -> bool {
        self.open_bar_open || self.find_open
    }

    pub fn ide_meta_line(&self) -> String {
        let t = self.tab();
        let ln = t.buf.cursor.line + 1;
        let col = t.buf.cursor.col + 1;
        let sel = t.buf.selection_char_count();
        if sel > 0 {
            format!(
                "Sel {sel} | Ln {ln}, Col {col} | {} | UTF-8",
                t.language().display_name()
            )
        } else {
            format!(
                "Ln {ln}, Col {col} | {} | UTF-8",
                t.language().display_name()
            )
        }
    }

    pub fn recompute_find_matches(&mut self, jump_to_first: bool, metrics: CanvasMetrics) {
        self.find_matches.clear();
        let q = self.find_query.clone();
        if !q.is_empty() {
            let matches: Vec<usize> = self
                .tab()
                .buf
                .lines
                .iter()
                .enumerate()
                .filter_map(|(idx, line)| find_ascii_ci(line, &q).map(|_| idx))
                .collect();
            self.find_matches = matches;
        }
        if self.find_matches.is_empty() {
            self.find_match_idx = 0;
        } else if jump_to_first || self.find_match_idx >= self.find_matches.len() {
            self.find_match_idx = 0;
            self.jump_to_current_match(metrics);
        }
    }

    pub fn jump_to_current_match(&mut self, metrics: CanvasMetrics) {
        if let Some(&line_idx) = self.find_matches.get(self.find_match_idx) {
            let query = self.find_query.clone();
            let tab = self.tab_mut();
            let col = tab
                .buf
                .lines
                .get(line_idx)
                .and_then(|l| find_ascii_ci(l, &query).map(|b| l[..b].chars().count()))
                .unwrap_or(0);
            tab.buf.set_cursor(Pos::new(line_idx, col), false);
            tab.ensure_visible(metrics);
        }
    }

    pub fn advance_find_match(&mut self, metrics: CanvasMetrics) {
        if self.find_matches.is_empty() {
            self.recompute_find_matches(true, metrics);
            return;
        }
        self.find_match_idx = (self.find_match_idx + 1) % self.find_matches.len();
        self.jump_to_current_match(metrics);
    }

    fn switch_tab(&mut self, target_idx: usize, metrics: CanvasMetrics) {
        if target_idx < self.tabs.len() && target_idx != self.active_tab {
            self.active_tab = target_idx;
            let path = self.tab().path.clone();
            let lang = self.tab().language().display_name();
            if self.find_open {
                self.recompute_find_matches(false, metrics);
            }
            self.status_is_error = false;
            self.status_line = format!("Switched to {path} ({lang})");
        }
    }

    fn close_tab(&mut self, idx: usize, metrics: CanvasMetrics) {
        if self.tabs.len() <= 1 || idx >= self.tabs.len() {
            return;
        }
        let closed_name = String::from(self.tabs[idx].file_name());
        self.tabs.remove(idx);
        if self.active_tab >= self.tabs.len() {
            self.active_tab = self.tabs.len() - 1;
        } else if idx < self.active_tab {
            self.active_tab -= 1;
        }
        if self.find_open {
            self.recompute_find_matches(false, metrics);
        }
        self.status_is_error = false;
        self.status_line = format!("Closed tab {closed_name}");
    }
}

fn parent_dir(path: &str) -> String {
    match path.rsplit_once('/') {
        Some(("", _)) | None => String::from("/"),
        Some((dir, _)) => format!("{dir}/"),
    }
}

/// Finds the byte offset of the first ASCII case-insensitive occurrence of `needle` in `haystack`.
pub fn find_ascii_ci(haystack: &str, needle: &str) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.len() > h.len() {
        return None;
    }
    h.windows(n.len()).position(|w| {
        w.iter()
            .zip(n.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    })
}

fn parse_canvas_xy(arg: &str) -> Option<(i32, i32, bool)> {
    let mut parts = arg.split(',');
    let cx = parts.next()?.trim().parse::<i32>().ok()?;
    let cy = parts.next()?.trim().parse::<i32>().ok()?;
    let shift = parts.next().is_some_and(|s| s.trim() == "shift");
    Some((cx, cy, shift))
}

fn rbus_req(
    service: &str,
    action: &str,
    resource: &str,
    args: Vec<(String, Value)>,
) -> CallRequest {
    CallRequest {
        service: String::from(service),
        action: String::from(action),
        resource: String::from(resource),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

fn refresh_theme(bus: &mut impl EditorBus, state: &mut EditorState) -> bool {
    let mut next = ShellThemeSnapshot::default();
    let mut got_theme = false;
    if let Ok(resp) = bus.call(&query_shell_config_request())
        && resp.status.is_ok()
        && resp.payload.as_map().is_some()
    {
        got_theme = resp.payload.get("theme").and_then(Value::as_str).is_some()
            || resp
                .payload
                .get("theme_pack")
                .and_then(Value::as_str)
                .is_some();
        next = parse_shell_config(&resp.payload);
    }
    if !got_theme
        && let Ok(resp) = bus.call(&query_theme_request())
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
        got_theme = true;
    }
    if !got_theme
        && let Ok(resp) = bus.call(&rbus_req(
            "session",
            "status",
            "service:session",
            Vec::new(),
        ))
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
    let changed = next != state.shell_theme;
    state.set_shell_theme(next);
    changed
}

fn load_tab_from_vfs(bus: &mut impl EditorBus, tab: &mut EditorTab) -> (bool, String) {
    let req = rbus_req(
        "vfs",
        "read",
        &tab.path,
        vec![(String::from("path"), Value::Str(tab.path.clone()))],
    );
    match bus.call(&req) {
        Ok(resp) if resp.status.is_ok() => {
            tab.file_version = resp.payload.get("version").and_then(Value::as_u64);
            let content = resp
                .payload
                .get("content")
                .and_then(Value::as_str)
                .unwrap_or("");
            tab.buf = TextBuffer::from_text(content);
            tab.scroll_top = 0;
            tab.scroll_x = 0;
            (
                false,
                format!(
                    "Loaded {} ({} lines, {})",
                    tab.path,
                    tab.buf.lines.len(),
                    tab.language().display_name()
                ),
            )
        }
        Ok(resp) if resp.status == Err(RBusError::NotFound) => {
            tab.buf = TextBuffer::new();
            tab.scroll_top = 0;
            tab.scroll_x = 0;
            tab.file_version = None;
            (false, format!("New file: {} (Ctrl+S to save)", tab.path))
        }
        Ok(resp) => {
            let err = resp.status.err().map_or("read_failed", |e| e.as_str());
            (true, format!("Failed to read {}: {err}", tab.path))
        }
        Err(_) => (true, String::from("IPC error reading file")),
    }
}

fn load_active_file(bus: &mut impl EditorBus, state: &mut EditorState) {
    let (is_err, msg) = load_tab_from_vfs(bus, state.tab_mut());
    state.status_is_error = is_err;
    state.status_line = msg;
}

fn open_or_switch_tab(
    bus: &mut impl EditorBus,
    state: &mut EditorState,
    raw_path: &str,
    metrics: CanvasMetrics,
) {
    let path = raw_path.trim();
    if !path.starts_with('/') || path.len() < 2 || path.contains("..") {
        state.status_is_error = true;
        state.status_line = String::from("Invalid path (must be absolute, e.g. /work/app.rs)");
        return;
    }
    if let Some(existing) = state.tabs.iter().position(|t| t.path == path) {
        state.open_bar_open = false;
        state.open_bar_focused = false;
        state.sync_input_focus();
        state.pending_focus_request = Some(NODE_CANVAS);
        state.switch_tab(existing, metrics);
        return;
    }
    if state.tabs.len() >= MAX_TABS {
        state.status_is_error = true;
        state.status_line = format!("Tab limit reached ({MAX_TABS} max) — close a tab first");
        return;
    }
    let mut tab = EditorTab::new(String::from(path));
    let (is_err, msg) = load_tab_from_vfs(bus, &mut tab);
    state.tabs.push(tab);
    state.active_tab = state.tabs.len() - 1;
    state.open_bar_open = false;
    state.open_bar_focused = false;
    state.sync_input_focus();
    state.pending_focus_request = Some(NODE_CANVAS);
    if state.find_open {
        state.recompute_find_matches(false, metrics);
    }
    state.status_is_error = is_err;
    state.status_line = msg;
}

fn save_active_file(bus: &mut impl EditorBus, state: &mut EditorState) {
    let (body, path, expected_version) = {
        let tab = state.tab();
        (tab.buf.serialize(), tab.path.clone(), tab.file_version)
    };
    let req = CallRequest {
        service: String::from("vfs"),
        action: String::from("write"),
        resource: path.clone(),
        args: vec![
            (String::from("path"), Value::Str(path.clone())),
            (String::from("content"), Value::Str(body)),
        ],
        expected_version,
        idempotency_key: None,
        confirmed: false,
    };
    match bus.call(&req) {
        Ok(resp) if resp.status.is_ok() => {
            let new_ver = resp
                .new_version
                .or_else(|| resp.payload.get("version").and_then(Value::as_u64));
            let line_count = {
                let t = state.tab_mut();
                t.file_version = new_ver;
                t.buf.dirty = false;
                t.buf.lines.len()
            };
            state.status_is_error = false;
            state.status_line = format!("Saved {path} ({line_count} lines)");
        }
        Ok(resp) => {
            state.status_is_error = true;
            let err = resp
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| resp.status.err().map_or("write_failed", |e| e.as_str()));
            state.status_line = format!("Save failed: {err}");
        }
        Err(_) => {
            state.status_is_error = true;
            state.status_line = String::from("IPC error saving file");
        }
    }
}

fn create_snapshot(bus: &mut impl EditorBus, state: &mut EditorState) {
    let snap_name = format!(
        "edit-{}",
        state
            .tab()
            .file_name()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(18)
            .collect::<String>()
    );
    let req = rbus_req(
        "snap",
        "create",
        "/",
        vec![
            (String::from("name"), Value::Str(snap_name.clone())),
            (String::from("path"), Value::Str(String::from("/"))),
        ],
    );
    match bus.call(&req) {
        Ok(resp) if resp.status.is_ok() => {
            state.status_is_error = false;
            state.status_line = format!("Created CoW snapshot '{snap_name}'");
        }
        Ok(resp) => {
            state.status_is_error = true;
            let err = resp.status.err().map_or("snap_failed", |e| e.as_str());
            state.status_line = format!("Snapshot failed: {err}");
        }
        Err(_) => {
            state.status_is_error = true;
            state.status_line = String::from("IPC error creating snapshot");
        }
    }
}

fn handle_canvas_key(state: &mut EditorState, arg: &str, metrics: CanvasMetrics) {
    let page_rows = metrics.visible_rows.saturating_sub(2).max(4);
    let mut mutated = false;
    {
        let tab = state.tab_mut();
        match arg {
            "Enter" => {
                tab.buf.insert_newline_auto_indent();
                mutated = true;
            }
            "Backspace" => {
                tab.buf.backspace();
                mutated = true;
            }
            "Delete" => {
                tab.buf.delete_forward();
                mutated = true;
            }
            "Tab" => {
                tab.buf.insert_tab();
                mutated = true;
            }
            "Left" => tab.buf.move_left(false),
            "Right" => tab.buf.move_right(false),
            "Up" => tab.buf.move_up(false),
            "Down" => tab.buf.move_down(false),
            "Home" => tab.buf.move_home(false),
            "End" => tab.buf.move_end(false),
            "PageUp" => tab.buf.move_page_up(page_rows, false),
            "PageDown" => tab.buf.move_page_down(page_rows, false),
            "Shift+Left" => tab.buf.move_left(true),
            "Shift+Right" => tab.buf.move_right(true),
            "Shift+Up" => tab.buf.move_up(true),
            "Shift+Down" => tab.buf.move_down(true),
            "Shift+Home" => tab.buf.move_home(true),
            "Shift+End" => tab.buf.move_end(true),
            "Shift+PageUp" => tab.buf.move_page_up(page_rows, true),
            "Shift+PageDown" => tab.buf.move_page_down(page_rows, true),
            "Escape" => tab.buf.clear_selection(),
            other => {
                let mut chars = other.chars();
                if let (Some(ch), None) = (chars.next(), chars.next())
                    && !ch.is_control()
                {
                    tab.buf.insert_char(ch);
                    mutated = true;
                }
            }
        }
        tab.ensure_visible(metrics);
    }
    if mutated && state.find_open {
        state.recompute_find_matches(false, metrics);
    }
}

fn clipboard_get_from_bus(bus: &mut impl EditorBus) -> Option<String> {
    let resp = bus
        .call(&rbus_req("ui", "clipboard_get", "service:ui", Vec::new()))
        .ok()?;
    if resp.status.is_err() {
        return None;
    }
    resp.payload
        .get("text")
        .and_then(Value::as_str)
        .map(String::from)
}

fn clipboard_set_on_bus(bus: &mut impl EditorBus, text: &str) {
    let _ = bus.call(&rbus_req(
        "ui",
        "clipboard_set",
        "service:ui",
        vec![(String::from("text"), Value::Str(String::from(text)))],
    ));
}

fn dispatch_text_field(
    field: &mut TextFieldState,
    action: &str,
    arg: &str,
    bus: &mut impl EditorBus,
) -> TextFieldOutcome {
    let needs_clip = matches!(action, "paste" | "clipboard_paste")
        || (matches!(action, "key" | "key_down" | "shortcut")
            && arg.to_ascii_lowercase().ends_with("ctrl+v"));
    let pre_clip = if (needs_clip && arg.is_empty())
        || (needs_clip && action != "paste" && action != "clipboard_paste")
    {
        clipboard_get_from_bus(bus)
    } else {
        None
    };
    let mut copied: Option<String> = None;
    let out = field.handle_action(
        action,
        arg,
        || pre_clip.clone(),
        |s| copied = Some(String::from(s)),
    );
    if let Some(c) = copied {
        clipboard_set_on_bus(bus, &c);
    }
    out
}

fn handle_find_field_event(
    state: &mut EditorState,
    action: &str,
    arg: &str,
    metrics: CanvasMetrics,
    bus: &mut impl EditorBus,
) {
    if state.find_field.text != state.find_query {
        state.find_field.set_text(&state.find_query);
    }
    let prev = state.find_field.text.clone();
    let out = dispatch_text_field(&mut state.find_field, action, arg, bus);
    state.find_query = state.find_field.text.clone();
    if out == TextFieldOutcome::Submitted {
        state.advance_find_match(metrics);
    } else if state.find_field.text != prev {
        state.recompute_find_matches(true, metrics);
    }
}

fn handle_open_field_event(
    state: &mut EditorState,
    action: &str,
    arg: &str,
    metrics: CanvasMetrics,
    bus: &mut impl EditorBus,
) {
    if state.open_field.text != state.open_path_buf {
        state.open_field.set_text(&state.open_path_buf);
    }
    let out = dispatch_text_field(&mut state.open_field, action, arg, bus);
    state.open_path_buf = state.open_field.text.clone();
    if out == TextFieldOutcome::Submitted {
        let target = state.open_path_buf.clone();
        open_or_switch_tab(bus, state, &target, metrics);
    }
}

fn push_scene(
    bus: &mut impl EditorBus,
    window_id: u64,
    state: &mut EditorState,
    w: u64,
    h: u64,
) -> Result<(), &'static str> {
    state.sync_input_focus();
    let req = build_scene_binary_request(window_id, state, w, h);
    state.pending_focus_request = None;
    let resp = bus.call(&req).map_err(|_| "set_scene_failed")?;
    if resp.status.is_err() {
        return Err("set_scene_rejected");
    }
    Ok(())
}

/// Runs the interactive RusticOS Graphical IDE Editor v3 (`M52`) loop.
pub fn execute(bus: &mut impl EditorBus, cfg: &EditorConfig) -> Result<(), &'static str> {
    let mut state = EditorState::new(cfg.path.clone());
    let init_metrics = CanvasMetrics::compute(cfg.w, cfg.h, false);
    refresh_theme(bus, &mut state);
    load_active_file(bus, &mut state);
    for extra in &cfg.extra_paths {
        open_or_switch_tab(bus, &mut state, extra, init_metrics);
    }
    if !cfg.extra_paths.is_empty() {
        state.switch_tab(0, init_metrics);
    }

    let title = String::from("RusticOS Editor IDE");
    let open = bus
        .call(&rbus_req(
            "ui",
            "open",
            "service:ui",
            vec![
                (String::from("title"), Value::Str(title)),
                (String::from("x"), Value::U64(cfg.x)),
                (String::from("y"), Value::U64(cfg.y)),
                (String::from("w"), Value::U64(cfg.w)),
                (String::from("h"), Value::U64(cfg.h)),
            ],
        ))
        .map_err(|_| "open_failed")?;
    if open.status.is_err() {
        return Err("open_rejected");
    }
    let window_id = open
        .payload
        .get("window_id")
        .and_then(Value::as_u64)
        .ok_or("missing_window_id")?;

    let mut w = cfg.w;
    let mut h = cfg.h;
    push_scene(bus, window_id, &mut state, w, h)?;

    let mut idle_polls = 0u64;
    loop {
        let mut handled_any = false;
        let mut closed = false;
        for _ in 0..16 {
            let poll = bus
                .call(&rbus_req(
                    "ui",
                    "poll_event",
                    "service:ui",
                    vec![(String::from("window_id"), Value::U64(window_id))],
                ))
                .map_err(|_| "poll_failed")?;
            if poll.status.is_err() {
                closed = true;
                break;
            }
            let has_event = poll
                .payload
                .get("has_event")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !has_event {
                break;
            }
            handled_any = true;
            idle_polls = 0;

            let node_id = poll
                .payload
                .get("node_id")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let action = poll
                .payload
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("");
            let arg = poll
                .payload
                .get("arg")
                .and_then(Value::as_str)
                .unwrap_or("");
            let metrics = CanvasMetrics::compute(w, h, state.subbar_open());

            if action == "close" {
                closed = true;
                break;
            }
            if action == "resize" {
                if let Some((rw, rh)) = arg.split_once('x')
                    && let (Ok(nw), Ok(nh)) = (rw.parse::<u64>(), rh.parse::<u64>())
                {
                    w = nw.clamp(320, 3840).saturating_add(2);
                    h = nh.clamp(240, 2160).saturating_add(35);
                }
                continue;
            }
            if action == "shell_config_changed" {
                refresh_theme(bus, &mut state);
                continue;
            }
            if matches!(action, "drop_file" | "open_path") && !arg.is_empty() {
                open_or_switch_tab(bus, &mut state, arg, metrics);
                continue;
            }

            match (node_id, action) {
                (_, "window_blur") => {
                    state.window_focused = false;
                    state.find_focused = false;
                    state.open_bar_focused = false;
                    state.sync_input_focus();
                }
                (_, "focus_changed") => {
                    let fid = arg.trim().parse::<u64>().unwrap_or(0);
                    let was_unfocused = !state.window_focused;
                    if fid == 0 {
                        state.window_focused = false;
                        state.find_focused = false;
                        state.open_bar_focused = false;
                    } else if fid == NODE_FIND_INPUT {
                        state.window_focused = true;
                        state.find_focused = true;
                        state.open_bar_focused = false;
                    } else if fid == NODE_OPEN_INPUT {
                        state.window_focused = true;
                        state.open_bar_focused = true;
                        state.find_focused = false;
                    } else {
                        state.window_focused = true;
                        state.find_focused = false;
                        state.open_bar_focused = false;
                    }
                    state.sync_input_focus();
                    if state.window_focused && was_unfocused {
                        refresh_theme(bus, &mut state);
                    }
                }
                (NODE_CANVAS, "focus") => {
                    let was_unfocused = !state.window_focused;
                    state.window_focused = true;
                    state.find_focused = false;
                    state.open_bar_focused = false;
                    state.sync_input_focus();
                    if was_unfocused {
                        refresh_theme(bus, &mut state);
                    }
                }
                (NODE_CANVAS, "click") => {
                    state.window_focused = true;
                    state.find_focused = false;
                    state.open_bar_focused = false;
                    state.sync_input_focus();
                    if let Some((cx, cy, shift)) = parse_canvas_xy(arg) {
                        let tab = state.tab_mut();
                        let pos = metrics.client_xy_to_pos(
                            cx,
                            cy,
                            tab.scroll_top,
                            tab.scroll_x,
                            tab.buf.lines.len(),
                        );
                        tab.buf.set_cursor(pos, shift);
                        tab.ensure_visible(metrics);
                    }
                }
                (NODE_CANVAS, "drag") => {
                    state.window_focused = true;
                    state.find_focused = false;
                    state.open_bar_focused = false;
                    state.sync_input_focus();
                    if let Some((cx, cy, _)) = parse_canvas_xy(arg) {
                        let tab = state.tab_mut();
                        let pos = metrics.client_xy_to_pos(
                            cx,
                            cy,
                            tab.scroll_top,
                            tab.scroll_x,
                            tab.buf.lines.len(),
                        );
                        tab.buf.set_cursor(pos, true);
                        tab.ensure_visible(metrics);
                    }
                }
                (NODE_FIND_INPUT, "focus") | (NODE_FIND_INPUT, "click") => {
                    state.window_focused = true;
                    state.find_open = true;
                    state.find_focused = true;
                    state.open_bar_focused = false;
                    state.sync_input_focus();
                    if action == "click" {
                        handle_find_field_event(&mut state, "click", arg, metrics, bus);
                    }
                }
                (NODE_OPEN_INPUT, "focus") | (NODE_OPEN_INPUT, "click") => {
                    state.window_focused = true;
                    state.open_bar_open = true;
                    state.open_bar_focused = true;
                    state.find_focused = false;
                    state.sync_input_focus();
                    if action == "click" {
                        handle_open_field_event(&mut state, "click", arg, metrics, bus);
                    }
                }
                (NODE_BTN_NEW_TAB, "click") => {
                    state.window_focused = true;
                    state.open_bar_open = !state.open_bar_open;
                    state.open_bar_focused = state.open_bar_open;
                    if state.open_bar_open {
                        state.find_open = false;
                        state.find_focused = false;
                        let dir = parent_dir(&state.tab().path);
                        state.set_open_path(&dir);
                        state.pending_focus_request = Some(NODE_OPEN_INPUT);
                    } else {
                        state.pending_focus_request = Some(NODE_CANVAS);
                    }
                    state.sync_input_focus();
                }
                (NODE_OPEN_INPUT, "submit") | (NODE_BTN_OPEN_GO, "click") => {
                    let target = state.open_path_buf.clone();
                    open_or_switch_tab(bus, &mut state, &target, metrics);
                }
                (NODE_BTN_OPEN_CANCEL, "click") => {
                    state.open_bar_open = false;
                    state.open_bar_focused = false;
                    state.sync_input_focus();
                    state.pending_focus_request = Some(NODE_CANVAS);
                }
                (id, "click") if (NODE_TAB_BASE..NODE_TAB_BASE + MAX_TABS as u64).contains(&id) => {
                    let idx = (id - NODE_TAB_BASE) as usize;
                    state.switch_tab(idx, metrics);
                }
                (id, "click")
                    if (NODE_TAB_CLOSE_BASE..NODE_TAB_CLOSE_BASE + MAX_TABS as u64)
                        .contains(&id) =>
                {
                    let idx = (id - NODE_TAB_CLOSE_BASE) as usize;
                    state.close_tab(idx, metrics);
                }
                (NODE_BTN_FIND, "click") => {
                    state.window_focused = true;
                    state.find_open = !state.find_open;
                    state.find_focused = state.find_open;
                    if state.find_open {
                        state.open_bar_open = false;
                        state.open_bar_focused = false;
                        state.pending_focus_request = Some(NODE_FIND_INPUT);
                        state.recompute_find_matches(true, metrics);
                    } else {
                        state.pending_focus_request = Some(NODE_CANVAS);
                    }
                    state.sync_input_focus();
                }
                (NODE_FIND_INPUT, "submit") | (NODE_BTN_FIND_NEXT, "click") => {
                    state.advance_find_match(metrics);
                }
                (NODE_BTN_FIND_CLOSE, "click") => {
                    state.find_open = false;
                    state.find_focused = false;
                    state.sync_input_focus();
                    state.pending_focus_request = Some(NODE_CANVAS);
                }
                (NODE_BTN_SAVE, "click") => {
                    save_active_file(bus, &mut state);
                }
                (NODE_BTN_UNDO, "click") => {
                    if state.tab_mut().buf.undo() {
                        state.tab_mut().ensure_visible(metrics);
                        state.status_is_error = false;
                        state.status_line = String::from("Undid last edit");
                    } else {
                        state.status_is_error = false;
                        state.status_line = String::from("Nothing to undo");
                    }
                }
                (NODE_BTN_REDO, "click") => {
                    if state.tab_mut().buf.redo() {
                        state.tab_mut().ensure_visible(metrics);
                        state.status_is_error = false;
                        state.status_line = String::from("Redid edit");
                    } else {
                        state.status_is_error = false;
                        state.status_line = String::from("Nothing to redo");
                    }
                }
                (NODE_BTN_SNAP, "click") => {
                    create_snapshot(bus, &mut state);
                }
                (NODE_BTN_RELOAD, "click") => {
                    refresh_theme(bus, &mut state);
                    load_active_file(bus, &mut state);
                }
                (NODE_BTN_PAGE_UP, "click") => {
                    let tab = state.tab_mut();
                    tab.scroll_top = tab.scroll_top.saturating_sub(6);
                }
                (NODE_BTN_PAGE_DOWN, "click") => {
                    let tab = state.tab_mut();
                    let max_top = tab.buf.lines.len().saturating_sub(1);
                    tab.scroll_top = (tab.scroll_top + 6).min(max_top);
                }
                (_, "key") if arg == "Escape" && (state.find_open || state.open_bar_open) => {
                    state.find_open = false;
                    state.find_focused = false;
                    state.open_bar_open = false;
                    state.open_bar_focused = false;
                    state.sync_input_focus();
                    state.pending_focus_request = Some(NODE_CANVAS);
                }
                (_, "shortcut") if arg == "ctrl+t" => {
                    state.window_focused = true;
                    state.open_bar_open = true;
                    state.open_bar_focused = true;
                    state.find_open = false;
                    state.find_focused = false;
                    let dir = parent_dir(&state.tab().path);
                    state.set_open_path(&dir);
                    state.sync_input_focus();
                    state.pending_focus_request = Some(NODE_OPEN_INPUT);
                    state.status_is_error = false;
                    state.status_line =
                        String::from("Open Tab — enter file path and press Enter/Open");
                }
                (_, "shortcut") if arg == "ctrl+f" => {
                    state.window_focused = true;
                    state.find_open = true;
                    state.find_focused = true;
                    state.open_bar_open = false;
                    state.open_bar_focused = false;
                    state.sync_input_focus();
                    state.pending_focus_request = Some(NODE_FIND_INPUT);
                    state.recompute_find_matches(true, metrics);
                    state.status_is_error = false;
                    state.status_line =
                        String::from("Find in file — type query and press Enter/Next");
                }
                (_, "shortcut") if arg == "ctrl+s" => {
                    save_active_file(bus, &mut state);
                }
                (_, "shortcut") if arg == "ctrl+w" => {
                    if state.tabs.len() > 1 {
                        let cur = state.active_tab;
                        state.close_tab(cur, metrics);
                    } else {
                        let _ = bus.call(&rbus_req(
                            "ui",
                            "close",
                            "service:ui",
                            vec![(String::from("window_id"), Value::U64(window_id))],
                        ));
                        closed = true;
                        break;
                    }
                }
                (
                    NODE_OPEN_INPUT,
                    "set_value" | "text" | "key" | "key_down" | "double_click" | "triple_click"
                    | "drag" | "paste" | "clipboard_paste" | "copy" | "clipboard_copy" | "cut"
                    | "clipboard_cut" | "select_all" | "shortcut",
                ) => {
                    state.window_focused = true;
                    state.open_bar_open = true;
                    state.open_bar_focused = true;
                    state.find_focused = false;
                    state.sync_input_focus();
                    handle_open_field_event(&mut state, action, arg, metrics, bus);
                }
                (
                    NODE_FIND_INPUT,
                    "set_value" | "text" | "key" | "key_down" | "double_click" | "triple_click"
                    | "drag" | "paste" | "clipboard_paste" | "copy" | "clipboard_copy" | "cut"
                    | "clipboard_cut" | "select_all" | "shortcut",
                ) => {
                    state.window_focused = true;
                    state.find_open = true;
                    state.find_focused = true;
                    state.open_bar_focused = false;
                    state.sync_input_focus();
                    handle_find_field_event(&mut state, action, arg, metrics, bus);
                }
                (_, "clipboard_copy") | (_, "copy") => {
                    if state.find_open && state.find_focused {
                        handle_find_field_event(&mut state, "clipboard_copy", arg, metrics, bus);
                    } else if state.open_bar_open && state.open_bar_focused {
                        handle_open_field_event(&mut state, "clipboard_copy", arg, metrics, bus);
                    } else if state.canvas_focused() {
                        let text = state.tab().buf.copy_or_line();
                        let chars = text.chars().count();
                        clipboard_set_on_bus(bus, &text);
                        state.status_is_error = false;
                        state.status_line = format!("Copied {chars} chars to clipboard");
                    }
                }
                (_, "clipboard_cut") | (_, "cut") => {
                    if state.find_open && state.find_focused {
                        handle_find_field_event(&mut state, "clipboard_cut", arg, metrics, bus);
                    } else if state.open_bar_open && state.open_bar_focused {
                        handle_open_field_event(&mut state, "clipboard_cut", arg, metrics, bus);
                    } else if state.canvas_focused() {
                        let text = {
                            let t = state.tab_mut();
                            let cut = t.buf.cut_or_line();
                            t.ensure_visible(metrics);
                            cut
                        };
                        let chars = text.chars().count();
                        clipboard_set_on_bus(bus, &text);
                        if state.find_open {
                            state.recompute_find_matches(false, metrics);
                        }
                        state.status_is_error = false;
                        state.status_line = format!("Cut {chars} chars to clipboard");
                    }
                }
                (_, "clipboard_paste") | (_, "paste") => {
                    if state.find_open && state.find_focused {
                        handle_find_field_event(&mut state, "clipboard_paste", arg, metrics, bus);
                    } else if state.open_bar_open && state.open_bar_focused {
                        handle_open_field_event(&mut state, "clipboard_paste", arg, metrics, bus);
                    } else if state.canvas_focused() {
                        let paste_owned = if arg.is_empty() {
                            clipboard_get_from_bus(bus).unwrap_or_default()
                        } else {
                            String::from(arg)
                        };
                        if !paste_owned.is_empty() {
                            let pasted_lines = paste_owned.matches('\n').count() + 1;
                            {
                                let t = state.tab_mut();
                                t.buf.insert_str(&paste_owned);
                                t.ensure_visible(metrics);
                            }
                            if state.find_open {
                                state.recompute_find_matches(false, metrics);
                            }
                            state.status_is_error = false;
                            state.status_line = if pasted_lines > 1 {
                                format!("Pasted {pasted_lines} lines")
                            } else {
                                String::from("Pasted text")
                            };
                        }
                    }
                }
                (_, "select_all") => {
                    if state.find_open && state.find_focused {
                        handle_find_field_event(&mut state, "select_all", arg, metrics, bus);
                    } else if state.open_bar_open && state.open_bar_focused {
                        handle_open_field_event(&mut state, "select_all", arg, metrics, bus);
                    } else if state.canvas_focused() {
                        state.tab_mut().buf.select_all();
                        let n = state.tab().buf.selection_char_count();
                        state.status_is_error = false;
                        state.status_line = format!("Selected all ({n} chars)");
                    }
                }
                (_, "shortcut") if arg == "ctrl+a" => {
                    if state.find_open && state.find_focused {
                        handle_find_field_event(&mut state, "select_all", arg, metrics, bus);
                    } else if state.open_bar_open && state.open_bar_focused {
                        handle_open_field_event(&mut state, "select_all", arg, metrics, bus);
                    } else if state.canvas_focused() {
                        state.tab_mut().buf.select_all();
                        let n = state.tab().buf.selection_char_count();
                        state.status_is_error = false;
                        state.status_line = format!("Selected all ({n} chars)");
                    }
                }
                (_, "shortcut") if arg == "ctrl+z" && state.canvas_focused() => {
                    if state.tab_mut().buf.undo() {
                        state.tab_mut().ensure_visible(metrics);
                        state.status_is_error = false;
                        state.status_line = String::from("Undid last edit");
                    } else {
                        state.status_is_error = false;
                        state.status_line = String::from("Nothing to undo");
                    }
                }
                (_, "shortcut") if arg == "ctrl+y" && state.canvas_focused() => {
                    if state.tab_mut().buf.redo() {
                        state.tab_mut().ensure_visible(metrics);
                        state.status_is_error = false;
                        state.status_line = String::from("Redid edit");
                    } else {
                        state.status_is_error = false;
                        state.status_line = String::from("Nothing to redo");
                    }
                }
                (_, "text") | (_, "key") | (_, "key_down")
                    if state.find_open && state.find_focused =>
                {
                    handle_find_field_event(&mut state, action, arg, metrics, bus);
                }
                (_, "text") | (_, "key") | (_, "key_down")
                    if state.open_bar_open && state.open_bar_focused =>
                {
                    handle_open_field_event(&mut state, action, arg, metrics, bus);
                }
                (_, "key") if state.canvas_focused() => {
                    handle_canvas_key(&mut state, arg, metrics);
                }
                (_, "scroll") => {
                    if let Ok(delta) = arg.trim().parse::<i32>() {
                        let tab = state.tab_mut();
                        if delta > 0 {
                            tab.scroll_top = tab.scroll_top.saturating_sub(3);
                        } else if delta < 0 {
                            let max_top = tab.buf.lines.len().saturating_sub(1);
                            tab.scroll_top = (tab.scroll_top + 3).min(max_top);
                        }
                    }
                }
                _ => {}
            }
        }

        if closed {
            break;
        }
        if handled_any {
            push_scene(bus, window_id, &mut state, w, h)?;
            continue;
        }

        idle_polls += 1;
        if idle_polls.is_multiple_of(24) && refresh_theme(bus, &mut state) {
            push_scene(bus, window_id, &mut state, w, h)?;
        }
        if cfg.max_idle_polls > 0 && idle_polls >= cfg.max_idle_polls {
            let _ = bus.call(&rbus_req(
                "ui",
                "close",
                "service:ui",
                vec![(String::from("window_id"), Value::U64(window_id))],
            ));
            break;
        }
        bus.sleep_briefly();
    }
    Ok(())
}
