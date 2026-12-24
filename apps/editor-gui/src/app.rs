// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` IDE multi-tab state machine and `RBus` controller for `/bin/editor-gui.elf`.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};

use crate::highlight::Language;
use crate::scene::build_scene;

pub const NODE_WINDOW: u64 = 0;
pub const NODE_HEADING: u64 = 1;
pub const NODE_BTN_SAVE: u64 = 2;
pub const NODE_BTN_ADD_LINE: u64 = 3;
pub const NODE_BTN_DEL_LINE: u64 = 4;
pub const NODE_BTN_SNAP: u64 = 5;
pub const NODE_BTN_RELOAD: u64 = 6;
pub const NODE_BTN_PAGE_UP: u64 = 7;
pub const NODE_BTN_PAGE_DOWN: u64 = 8;
pub const NODE_LINE_INPUT: u64 = 9;
pub const NODE_BTN_APPLY: u64 = 10;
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
pub const NODE_TAB_BASE: u64 = 22;
pub const NODE_TAB_CLOSE_BASE: u64 = 30;
pub const NODE_LINE_ROW_BASE: u64 = 40;
pub const MAX_TABS: usize = 5;
pub const MAX_VISIBLE_LINES: usize = 16;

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
            w: 660,
            h: 460,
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
                        "win_w" => cfg.w = n.clamp(580, 1100),
                        "win_h" => cfg.h = n.clamp(380, 740),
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

/// One open file buffer inside the multi-tab IDE editor.
#[derive(Clone, Debug)]
pub struct EditorTab {
    pub path: String,
    pub lines: Vec<String>,
    pub active_line: usize,
    pub scroll_top: usize,
    pub edit_buf: String,
    pub dirty: bool,
    pub file_version: Option<u64>,
}

impl EditorTab {
    pub fn new(path: String) -> Self {
        Self {
            path,
            lines: vec![String::new()],
            active_line: 0,
            scroll_top: 0,
            edit_buf: String::new(),
            dirty: false,
            file_version: None,
        }
    }

    pub fn language(&self) -> Language {
        Language::from_path(&self.path)
    }

    pub fn file_name(&self) -> &str {
        self.path.rsplit('/').next().unwrap_or(&self.path)
    }

    pub fn sync_edit_buf(&mut self) {
        if self.lines.is_empty() {
            self.lines.push(String::new());
        }
        self.active_line = self.active_line.min(self.lines.len() - 1);
        self.edit_buf = self.lines[self.active_line].clone();
    }

    pub fn commit_edit_buf(&mut self) {
        if self.lines.is_empty() {
            self.lines.push(String::new());
        }
        let idx = self.active_line.min(self.lines.len() - 1);
        if self.lines[idx] != self.edit_buf {
            self.lines[idx] = self.edit_buf.clone();
            self.dirty = true;
        }
    }

    pub fn serialize_document(&self) -> String {
        let mut out = self.lines.join("\n");
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out
    }
}

#[derive(Clone, Debug)]
pub struct EditorState {
    pub theme: String,
    pub tabs: Vec<EditorTab>,
    pub active_tab: usize,
    pub status_line: String,
    pub status_is_error: bool,
    pub find_open: bool,
    pub find_focused: bool,
    pub find_query: String,
    pub find_matches: Vec<usize>,
    pub find_match_idx: usize,
    pub open_bar_open: bool,
    pub open_bar_focused: bool,
    pub open_path_buf: String,
}

impl EditorState {
    fn new(path: String) -> Self {
        let parent = parent_dir(&path);
        Self {
            theme: String::from("dark"),
            tabs: vec![EditorTab::new(path)],
            active_tab: 0,
            status_line: String::from(
                "Ready — select a line to edit | Ctrl+T: Open Tab | Ctrl+F: Find | Ctrl+S: Save",
            ),
            status_is_error: false,
            find_open: false,
            find_focused: false,
            find_query: String::new(),
            find_matches: Vec::new(),
            find_match_idx: 0,
            open_bar_open: false,
            open_bar_focused: false,
            open_path_buf: parent,
        }
    }

    pub fn tab(&self) -> &EditorTab {
        let idx = self.active_tab.min(self.tabs.len().saturating_sub(1));
        &self.tabs[idx]
    }

    pub fn tab_mut(&mut self) -> &mut EditorTab {
        let idx = self.active_tab.min(self.tabs.len().saturating_sub(1));
        &mut self.tabs[idx]
    }

    pub fn ide_meta_line(&self) -> String {
        let t = self.tab();
        let ln = t.active_line + 1;
        let col = t.edit_buf.chars().count() + 1;
        format!(
            "Ln {ln}, Col {col} | {} | UTF-8",
            t.language().display_name()
        )
    }

    pub fn recompute_find_matches(&mut self, jump_to_first: bool) {
        self.find_matches.clear();
        let q = self.find_query.clone();
        if !q.is_empty() {
            let matches: Vec<usize> = self
                .tab()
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
            self.jump_to_current_match();
        }
    }

    pub fn jump_to_current_match(&mut self) {
        if let Some(&line_idx) = self.find_matches.get(self.find_match_idx) {
            let tab = self.tab_mut();
            tab.commit_edit_buf();
            tab.active_line = line_idx;
            let visible = MAX_VISIBLE_LINES.saturating_sub(4).max(4);
            if line_idx < tab.scroll_top {
                tab.scroll_top = line_idx;
            } else if line_idx >= tab.scroll_top + visible {
                tab.scroll_top = line_idx.saturating_sub(visible / 2);
            }
            tab.sync_edit_buf();
        }
    }

    pub fn advance_find_match(&mut self) {
        if self.find_matches.is_empty() {
            self.recompute_find_matches(true);
            return;
        }
        self.find_match_idx = (self.find_match_idx + 1) % self.find_matches.len();
        self.jump_to_current_match();
    }

    fn switch_tab(&mut self, target_idx: usize) {
        if target_idx < self.tabs.len() && target_idx != self.active_tab {
            self.tab_mut().commit_edit_buf();
            self.active_tab = target_idx;
            let path = self.tab().path.clone();
            let lang = self.tab().language().display_name();
            if self.find_open {
                self.recompute_find_matches(false);
            }
            self.status_is_error = false;
            self.status_line = format!("Switched to {path} ({lang})");
        }
    }

    fn close_tab(&mut self, idx: usize) {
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
            self.recompute_find_matches(false);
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

fn refresh_theme(bus: &mut impl EditorBus, state: &mut EditorState) {
    if let Ok(resp) = bus.call(&rbus_req(
        "session",
        "status",
        "service:session",
        Vec::new(),
    )) && resp.status.is_ok()
        && let Some(t) = resp.payload.get("theme").and_then(Value::as_str)
    {
        state.theme = String::from(t);
    }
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
            let mut lines: Vec<String> = content.lines().map(String::from).collect();
            if lines.is_empty() {
                lines.push(String::new());
            }
            tab.lines = lines;
            tab.active_line = 0;
            tab.scroll_top = 0;
            tab.dirty = false;
            tab.sync_edit_buf();
            (
                false,
                format!(
                    "Loaded {} ({} lines, {})",
                    tab.path,
                    tab.lines.len(),
                    tab.language().display_name()
                ),
            )
        }
        Ok(resp) if resp.status == Err(RBusError::NotFound) => {
            tab.lines = vec![String::new()];
            tab.active_line = 0;
            tab.scroll_top = 0;
            tab.dirty = false;
            tab.file_version = None;
            tab.sync_edit_buf();
            (
                false,
                format!("New file: {} (click Save to create)", tab.path),
            )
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

fn open_or_switch_tab(bus: &mut impl EditorBus, state: &mut EditorState, raw_path: &str) {
    let path = raw_path.trim();
    if !path.starts_with('/') || path.len() < 2 || path.contains("..") {
        state.status_is_error = true;
        state.status_line = String::from("Invalid path (must be absolute, e.g. /work/app.rs)");
        return;
    }
    if let Some(existing) = state.tabs.iter().position(|t| t.path == path) {
        state.open_bar_open = false;
        state.open_bar_focused = false;
        state.switch_tab(existing);
        return;
    }
    if state.tabs.len() >= MAX_TABS {
        state.status_is_error = true;
        state.status_line = format!("Tab limit reached ({MAX_TABS} max) — close a tab first");
        return;
    }
    state.tab_mut().commit_edit_buf();
    let mut tab = EditorTab::new(String::from(path));
    let (is_err, msg) = load_tab_from_vfs(bus, &mut tab);
    state.tabs.push(tab);
    state.active_tab = state.tabs.len() - 1;
    state.open_bar_open = false;
    state.open_bar_focused = false;
    if state.find_open {
        state.recompute_find_matches(false);
    }
    state.status_is_error = is_err;
    state.status_line = msg;
}

fn save_active_file(bus: &mut impl EditorBus, state: &mut EditorState) {
    let tab = state.tab_mut();
    tab.commit_edit_buf();
    let body = tab.serialize_document();
    let path = tab.path.clone();
    let expected_version = tab.file_version;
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
                t.dirty = false;
                t.lines.len()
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

fn push_scene(
    bus: &mut impl EditorBus,
    window_id: u64,
    state: &EditorState,
    w: u64,
    h: u64,
) -> Result<(), &'static str> {
    let (nodes, cmds) = build_scene(state, w, h);
    let resp = bus
        .call(&rbus_req(
            "ui",
            "set_scene",
            "service:ui",
            vec![
                (String::from("window_id"), Value::U64(window_id)),
                (String::from("nodes"), Value::List(nodes)),
                (String::from("cmds"), Value::List(cmds)),
            ],
        ))
        .map_err(|_| "set_scene_failed")?;
    if resp.status.is_err() {
        return Err("set_scene_rejected");
    }
    Ok(())
}

/// Runs the interactive RusticOS Graphical IDE Editor v2 loop.
pub fn execute(bus: &mut impl EditorBus, cfg: &EditorConfig) -> Result<(), &'static str> {
    let mut state = EditorState::new(cfg.path.clone());
    refresh_theme(bus, &mut state);
    load_active_file(bus, &mut state);
    for extra in &cfg.extra_paths {
        open_or_switch_tab(bus, &mut state, extra);
    }
    if !cfg.extra_paths.is_empty() {
        state.switch_tab(0);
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
    push_scene(bus, window_id, &state, w, h)?;

    let mut idle_polls = 0u64;
    loop {
        let mut handled_any = false;
        let mut closed = false;
        for _ in 0..32 {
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

            if action == "close" {
                closed = true;
                break;
            }
            if action == "resize" {
                if let Some((rw, rh)) = arg.split_once('x')
                    && let (Ok(nw), Ok(nh)) = (rw.parse::<u64>(), rh.parse::<u64>())
                {
                    w = nw.clamp(580, 1100);
                    h = nh.clamp(380, 740);
                }
                continue;
            }

            match (node_id, action) {
                (NODE_LINE_INPUT, "focus") | (NODE_LINE_INPUT, "click") => {
                    state.find_focused = false;
                    state.open_bar_focused = false;
                }
                (NODE_FIND_INPUT, "focus") | (NODE_FIND_INPUT, "click") => {
                    state.find_focused = true;
                    state.open_bar_focused = false;
                }
                (NODE_OPEN_INPUT, "focus") | (NODE_OPEN_INPUT, "click") => {
                    state.open_bar_focused = true;
                    state.find_focused = false;
                }
                (NODE_BTN_NEW_TAB, "click") => {
                    state.open_bar_open = !state.open_bar_open;
                    state.open_bar_focused = state.open_bar_open;
                    if state.open_bar_open {
                        state.find_open = false;
                        state.find_focused = false;
                        state.open_path_buf = parent_dir(&state.tab().path);
                    }
                }
                (NODE_OPEN_INPUT, "set_value") => {
                    state.open_bar_open = true;
                    state.open_bar_focused = true;
                    state.find_focused = false;
                    state.open_path_buf = String::from(arg);
                }
                (NODE_OPEN_INPUT, "submit") | (NODE_BTN_OPEN_GO, "click") => {
                    let target = state.open_path_buf.clone();
                    open_or_switch_tab(bus, &mut state, &target);
                }
                (NODE_BTN_OPEN_CANCEL, "click") => {
                    state.open_bar_open = false;
                    state.open_bar_focused = false;
                }
                (id, "click") if (NODE_TAB_BASE..NODE_TAB_BASE + MAX_TABS as u64).contains(&id) => {
                    let idx = (id - NODE_TAB_BASE) as usize;
                    state.switch_tab(idx);
                }
                (id, "click")
                    if (NODE_TAB_CLOSE_BASE..NODE_TAB_CLOSE_BASE + MAX_TABS as u64)
                        .contains(&id) =>
                {
                    let idx = (id - NODE_TAB_CLOSE_BASE) as usize;
                    state.close_tab(idx);
                }
                (NODE_BTN_FIND, "click") => {
                    state.find_open = !state.find_open;
                    state.find_focused = state.find_open;
                    if state.find_open {
                        state.open_bar_open = false;
                        state.open_bar_focused = false;
                        state.recompute_find_matches(true);
                    }
                }
                (NODE_FIND_INPUT, "set_value") => {
                    state.find_open = true;
                    state.find_focused = true;
                    state.open_bar_focused = false;
                    state.find_query = String::from(arg);
                    state.recompute_find_matches(true);
                }
                (NODE_FIND_INPUT, "submit") | (NODE_BTN_FIND_NEXT, "click") => {
                    state.advance_find_match();
                }
                (NODE_BTN_FIND_CLOSE, "click") => {
                    state.find_open = false;
                    state.find_focused = false;
                }
                (NODE_LINE_INPUT, "set_value") => {
                    state.find_focused = false;
                    state.open_bar_focused = false;
                    {
                        let tab = state.tab_mut();
                        tab.edit_buf = String::from(arg);
                        let active = tab.active_line;
                        if let Some(line) = tab.lines.get_mut(active)
                            && *line != tab.edit_buf
                        {
                            *line = tab.edit_buf.clone();
                            tab.dirty = true;
                        }
                    }
                    if state.find_open {
                        state.recompute_find_matches(false);
                    }
                }
                (NODE_LINE_INPUT, "submit") | (NODE_BTN_APPLY, "click") => {
                    let active_ln = {
                        let tab = state.tab_mut();
                        tab.commit_edit_buf();
                        tab.active_line + 1
                    };
                    state.status_is_error = false;
                    state.status_line = format!("Updated line {active_ln} (click Save to persist)");
                }
                (NODE_BTN_SAVE, "click") => {
                    save_active_file(bus, &mut state);
                }
                (NODE_BTN_ADD_LINE, "click") => {
                    let inserted = {
                        let tab = state.tab_mut();
                        tab.commit_edit_buf();
                        let insert_at = (tab.active_line + 1).min(tab.lines.len());
                        tab.lines.insert(insert_at, String::new());
                        tab.active_line = insert_at;
                        tab.dirty = true;
                        tab.sync_edit_buf();
                        insert_at + 1
                    };
                    state.status_is_error = false;
                    state.status_line = format!("Inserted line {inserted}");
                }
                (NODE_BTN_DEL_LINE, "click") => {
                    {
                        let tab = state.tab_mut();
                        if tab.lines.len() > 1 {
                            tab.lines.remove(tab.active_line);
                            if tab.active_line >= tab.lines.len() {
                                tab.active_line = tab.lines.len() - 1;
                            }
                        } else {
                            tab.lines[0].clear();
                        }
                        tab.dirty = true;
                        tab.sync_edit_buf();
                    }
                    state.status_is_error = false;
                    state.status_line = String::from("Deleted line");
                }
                (NODE_BTN_SNAP, "click") => {
                    create_snapshot(bus, &mut state);
                }
                (NODE_BTN_RELOAD, "click") => {
                    load_active_file(bus, &mut state);
                }
                (NODE_BTN_PAGE_UP, "click") => {
                    let tab = state.tab_mut();
                    tab.scroll_top = tab.scroll_top.saturating_sub(4);
                }
                (NODE_BTN_PAGE_DOWN, "click") => {
                    let tab = state.tab_mut();
                    let max_top = tab.lines.len().saturating_sub(1);
                    tab.scroll_top = (tab.scroll_top + 4).min(max_top);
                }
                (id, "click")
                    if (NODE_LINE_ROW_BASE..NODE_LINE_ROW_BASE + MAX_VISIBLE_LINES as u64)
                        .contains(&id) =>
                {
                    let slot = (id - NODE_LINE_ROW_BASE) as usize;
                    let tab = state.tab_mut();
                    let target = tab.scroll_top + slot;
                    if target < tab.lines.len() {
                        tab.commit_edit_buf();
                        tab.active_line = target;
                        tab.sync_edit_buf();
                    }
                }
                (_, "shortcut") if arg == "ctrl+t" => {
                    state.open_bar_open = true;
                    state.open_bar_focused = true;
                    state.find_open = false;
                    state.find_focused = false;
                    state.open_path_buf = parent_dir(&state.tab().path);
                    state.status_is_error = false;
                    state.status_line =
                        String::from("Open Tab — enter file path and press Enter/Open");
                }
                (_, "shortcut") if arg == "ctrl+f" => {
                    state.find_open = true;
                    state.find_focused = true;
                    state.open_bar_open = false;
                    state.open_bar_focused = false;
                    state.recompute_find_matches(true);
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
                        state.close_tab(cur);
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
                (_, "clipboard_copy") => {
                    let (text, ln) = {
                        let t = state.tab();
                        (t.edit_buf.clone(), t.active_line + 1)
                    };
                    let _ = bus.call(&rbus_req(
                        "ui",
                        "clipboard_set",
                        "service:ui",
                        vec![(String::from("text"), Value::Str(text))],
                    ));
                    state.status_is_error = false;
                    state.status_line = format!("Copied line {ln} to clipboard");
                }
                (_, "clipboard_cut") => {
                    let (text, ln) = {
                        let t = state.tab_mut();
                        let txt = t.edit_buf.clone();
                        t.edit_buf.clear();
                        let active = t.active_line;
                        if let Some(line) = t.lines.get_mut(active) {
                            line.clear();
                        }
                        t.dirty = true;
                        (txt, active + 1)
                    };
                    let _ = bus.call(&rbus_req(
                        "ui",
                        "clipboard_set",
                        "service:ui",
                        vec![(String::from("text"), Value::Str(text))],
                    ));
                    state.status_is_error = false;
                    state.status_line = format!("Cut line {ln} to clipboard");
                }
                (_, "clipboard_paste") => {
                    let ln = {
                        let t = state.tab_mut();
                        for ch in arg.chars() {
                            if !ch.is_control() && t.edit_buf.len() < 240 {
                                t.edit_buf.push(ch);
                            }
                        }
                        let active = t.active_line;
                        if let Some(line) = t.lines.get_mut(active) {
                            *line = t.edit_buf.clone();
                        }
                        t.dirty = true;
                        active + 1
                    };
                    state.status_is_error = false;
                    state.status_line = format!("Pasted into line {ln}");
                }
                (_, "scroll") => {
                    if let Ok(delta) = arg.trim().parse::<i32>() {
                        let tab = state.tab_mut();
                        if delta > 0 {
                            tab.scroll_top = tab.scroll_top.saturating_sub(2);
                        } else if delta < 0 {
                            let max_top = tab.lines.len().saturating_sub(1);
                            tab.scroll_top = (tab.scroll_top + 2).min(max_top);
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
            push_scene(bus, window_id, &state, w, h)?;
            continue;
        }

        idle_polls += 1;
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

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::{BTreeMap, VecDeque};

    struct MockEditorBus {
        files: BTreeMap<String, (String, u64)>,
        snapped: bool,
        clipboard: String,
        closed: bool,
        last_meta: String,
        events: VecDeque<(u64, &'static str, &'static str)>,
    }

    impl MockEditorBus {
        fn single(
            path: &str,
            content: &str,
            version: u64,
            events: Vec<(u64, &'static str, &'static str)>,
        ) -> Self {
            let mut files = BTreeMap::new();
            files.insert(String::from(path), (String::from(content), version));
            Self {
                files,
                snapped: false,
                clipboard: String::new(),
                closed: false,
                last_meta: String::new(),
                events: VecDeque::from(events),
            }
        }
    }

    fn ok_resp(payload: Value, new_version: Option<u64>) -> CallResponse {
        CallResponse {
            status: Ok(()),
            new_version,
            payload,
            audit_seq: 1,
        }
    }

    impl EditorBus for MockEditorBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            match (req.service.as_str(), req.action.as_str()) {
                ("ui", "open") => Ok(ok_resp(
                    Value::Map(vec![(String::from("window_id"), Value::U64(12))]),
                    None,
                )),
                ("ui", "set_scene") => {
                    assert!(matches!(req.arg("cmds"), Some(Value::List(v)) if !v.is_empty()));
                    if let Some(Value::List(nodes)) = req.arg("nodes") {
                        for n in nodes {
                            if n.get("name").and_then(Value::as_str) == Some("EditorIdeMeta")
                                && let Some(txt) = n.get("text").and_then(Value::as_str)
                            {
                                self.last_meta = String::from(txt);
                            }
                        }
                    }
                    Ok(ok_resp(Value::Null, None))
                }
                ("session", "status") => Ok(ok_resp(
                    Value::Map(vec![(
                        String::from("theme"),
                        Value::Str(String::from("light")),
                    )]),
                    None,
                )),
                ("vfs", "read") => {
                    let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                    if let Some((content, version)) = self.files.get(path) {
                        Ok(ok_resp(
                            Value::Map(vec![
                                (String::from("content"), Value::Str(content.clone())),
                                (String::from("version"), Value::U64(*version)),
                            ]),
                            None,
                        ))
                    } else {
                        Ok(CallResponse {
                            status: Err(RBusError::NotFound),
                            new_version: None,
                            payload: Value::Null,
                            audit_seq: 1,
                        })
                    }
                }
                ("vfs", "write") => {
                    let path = req.arg("path").and_then(Value::as_str).unwrap();
                    let body = req.arg("content").and_then(Value::as_str).unwrap();
                    let entry = self
                        .files
                        .entry(String::from(path))
                        .or_insert_with(|| (String::new(), 0));
                    if let Some(exp) = req.expected_version {
                        assert_eq!(exp, entry.1);
                    }
                    entry.0 = String::from(body);
                    entry.1 += 1;
                    Ok(ok_resp(
                        Value::Map(vec![(String::from("version"), Value::U64(entry.1))]),
                        Some(entry.1),
                    ))
                }
                ("snap", "create") => {
                    self.snapped = true;
                    Ok(ok_resp(Value::Null, None))
                }
                ("ui", "clipboard_set") => {
                    self.clipboard =
                        String::from(req.arg("text").and_then(Value::as_str).unwrap_or(""));
                    Ok(ok_resp(Value::Null, None))
                }
                ("ui", "close") => {
                    self.closed = true;
                    Ok(ok_resp(Value::Null, None))
                }
                ("ui", "poll_event") => {
                    if let Some((nid, act, arg)) = self.events.pop_front() {
                        Ok(ok_resp(
                            Value::Map(vec![
                                (String::from("has_event"), Value::Bool(true)),
                                (String::from("node_id"), Value::U64(nid)),
                                (String::from("action"), Value::Str(String::from(act))),
                                (String::from("arg"), Value::Str(String::from(arg))),
                            ]),
                            None,
                        ))
                    } else {
                        Ok(ok_resp(
                            Value::Map(vec![(String::from("has_event"), Value::Bool(false))]),
                            None,
                        ))
                    }
                }
                _ => Ok(ok_resp(Value::Null, None)),
            }
        }
        fn sleep_briefly(&mut self) {}
    }

    #[test]
    fn editor_loads_edits_adds_line_snapshots_and_saves_with_optimistic_version() {
        let mut bus = MockEditorBus::single(
            "/home/joe/README.txt",
            "Line one\nLine two\n",
            3,
            vec![
                (NODE_BTN_SNAP, "click", ""),
                (NODE_LINE_ROW_BASE + 1, "click", ""),
                (NODE_LINE_INPUT, "set_value", "Line two edited"),
                (NODE_BTN_ADD_LINE, "click", ""),
                (NODE_LINE_INPUT, "set_value", "Line three"),
                (NODE_BTN_SAVE, "click", ""),
                (0, "close", ""),
            ],
        );
        let cfg = EditorConfig {
            path: String::from("/home/joe/README.txt"),
            ..EditorConfig::default()
        };
        execute(&mut bus, &cfg).unwrap();
        assert!(bus.snapped);
        assert_eq!(bus.files["/home/joe/README.txt"].1, 4);
        assert_eq!(
            bus.files["/home/joe/README.txt"].0,
            "Line one\nLine two edited\nLine three\n"
        );
    }

    #[test]
    fn editor_handles_ctrl_s_clipboard_shortcuts_and_ctrl_w() {
        let mut bus = MockEditorBus::single(
            "/work/notes.txt",
            "Alpha\nBeta\n",
            1,
            vec![
                (0, "clipboard_copy", ""),
                (NODE_LINE_ROW_BASE + 1, "click", ""),
                (0, "clipboard_paste", " + pasted"),
                (0, "shortcut", "ctrl+s"),
                (0, "shortcut", "ctrl+w"),
            ],
        );
        let cfg = EditorConfig {
            path: String::from("/work/notes.txt"),
            ..EditorConfig::default()
        };
        execute(&mut bus, &cfg).unwrap();
        assert_eq!(bus.clipboard, "Alpha");
        assert_eq!(bus.files["/work/notes.txt"].1, 2);
        assert_eq!(bus.files["/work/notes.txt"].0, "Alpha\nBeta + pasted\n");
        assert!(bus.closed);
    }

    #[test]
    fn editor_ctrl_f_searches_highlights_jumps_and_closes() {
        let mut bus = MockEditorBus::single(
            "/work/long.txt",
            "Header\nAlpha target\nFiller 1\nFiller 2\nFiller 3\nFiller 4\nFiller 5\nFiller 6\nFiller 7\nFiller 8\nFiller 9\nFiller 10\nFiller 11\nFiller 12\nFiller 13\nFiller 14\nBottom TARGET line\n",
            1,
            vec![
                (0, "shortcut", "ctrl+f"),
                (NODE_FIND_INPUT, "set_value", "target"),
                (NODE_BTN_FIND_NEXT, "click", ""),
                (NODE_LINE_INPUT, "set_value", "Bottom TARGET edited"),
                (NODE_BTN_FIND_CLOSE, "click", ""),
                (0, "shortcut", "ctrl+s"),
                (0, "close", ""),
            ],
        );
        let cfg = EditorConfig {
            path: String::from("/work/long.txt"),
            ..EditorConfig::default()
        };
        execute(&mut bus, &cfg).unwrap();
        assert_eq!(bus.files["/work/long.txt"].1, 2);
        assert!(
            bus.files["/work/long.txt"]
                .0
                .contains("Bottom TARGET edited")
        );
        assert!(bus.files["/work/long.txt"].0.contains("Alpha target"));
    }

    #[test]
    fn editor_ide_multi_tab_opens_switches_edits_saves_and_closes_tabs() {
        let mut bus = MockEditorBus::single(
            "/work/main.rs",
            "fn main() {\n    let x: u64 = 42;\n}\n",
            1,
            vec![
                (NODE_BTN_NEW_TAB, "click", ""),
                (NODE_OPEN_INPUT, "set_value", "/work/config.json"),
                (NODE_BTN_OPEN_GO, "click", ""),
                (NODE_LINE_INPUT, "set_value", "{\"ok\": true}"),
                (NODE_BTN_SAVE, "click", ""),
                (NODE_TAB_BASE, "click", ""),
                (NODE_TAB_CLOSE_BASE + 1, "click", ""),
                (0, "close", ""),
            ],
        );
        bus.files.insert(
            String::from("/work/config.json"),
            (String::from("{\"ok\": false}\n"), 1),
        );
        let cfg = EditorConfig {
            path: String::from("/work/main.rs"),
            ..EditorConfig::default()
        };
        execute(&mut bus, &cfg).unwrap();
        assert_eq!(bus.files["/work/config.json"].0, "{\"ok\": true}\n");
        assert!(bus.last_meta.contains("Rust | UTF-8"), "{}", bus.last_meta);
    }
}
