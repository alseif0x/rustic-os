// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` state machine and `RBus` controller for `/bin/editor-gui.elf`.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};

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
pub const NODE_LINE_ROW_BASE: u64 = 40;
pub const MAX_VISIBLE_LINES: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EditorConfig {
    pub x: u64,
    pub y: u64,
    pub w: u64,
    pub h: u64,
    pub path: String,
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

#[derive(Clone, Debug)]
pub struct EditorState {
    pub theme: String,
    pub path: String,
    pub lines: Vec<String>,
    pub active_line: usize,
    pub scroll_top: usize,
    pub edit_buf: String,
    pub dirty: bool,
    pub file_version: Option<u64>,
    pub status_line: String,
    pub status_is_error: bool,
    pub find_open: bool,
    pub find_focused: bool,
    pub find_query: String,
    pub find_matches: Vec<usize>,
    pub find_match_idx: usize,
}

impl EditorState {
    fn new(path: String) -> Self {
        Self {
            theme: String::from("dark"),
            path,
            lines: vec![String::new()],
            active_line: 0,
            scroll_top: 0,
            edit_buf: String::new(),
            dirty: false,
            file_version: None,
            status_line: String::from(
                "Ready — select a line to edit | Ctrl+F: Find | Ctrl+S: Save",
            ),
            status_is_error: false,
            find_open: false,
            find_focused: false,
            find_query: String::new(),
            find_matches: Vec::new(),
            find_match_idx: 0,
        }
    }

    pub fn recompute_find_matches(&mut self, jump_to_first: bool) {
        self.find_matches.clear();
        let q = self.find_query.as_str();
        if !q.is_empty() {
            for (idx, line) in self.lines.iter().enumerate() {
                if find_ascii_ci(line, q).is_some() {
                    self.find_matches.push(idx);
                }
            }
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
            self.commit_edit_buf();
            self.active_line = line_idx;
            let visible = MAX_VISIBLE_LINES.saturating_sub(3).max(4);
            if line_idx < self.scroll_top {
                self.scroll_top = line_idx;
            } else if line_idx >= self.scroll_top + visible {
                self.scroll_top = line_idx.saturating_sub(visible / 2);
            }
            self.sync_edit_buf();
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

    fn sync_edit_buf(&mut self) {
        if self.lines.is_empty() {
            self.lines.push(String::new());
        }
        self.active_line = self.active_line.min(self.lines.len() - 1);
        self.edit_buf = self.lines[self.active_line].clone();
    }

    fn commit_edit_buf(&mut self) {
        if self.lines.is_empty() {
            self.lines.push(String::new());
        }
        let idx = self.active_line.min(self.lines.len() - 1);
        if self.lines[idx] != self.edit_buf {
            self.lines[idx] = self.edit_buf.clone();
            self.dirty = true;
        }
    }

    fn serialize_document(&self) -> String {
        let mut out = self.lines.join("\n");
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out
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

fn load_file(bus: &mut impl EditorBus, state: &mut EditorState) {
    let req = rbus_req(
        "vfs",
        "read",
        &state.path,
        vec![(String::from("path"), Value::Str(state.path.clone()))],
    );
    match bus.call(&req) {
        Ok(resp) if resp.status.is_ok() => {
            state.file_version = resp.payload.get("version").and_then(Value::as_u64);
            let content = resp
                .payload
                .get("content")
                .and_then(Value::as_str)
                .unwrap_or("");
            let mut lines: Vec<String> = content.lines().map(String::from).collect();
            if lines.is_empty() {
                lines.push(String::new());
            }
            state.lines = lines;
            state.active_line = 0;
            state.scroll_top = 0;
            state.dirty = false;
            state.sync_edit_buf();
            state.status_is_error = false;
            state.status_line = format!("Loaded {} ({} lines)", state.path, state.lines.len());
        }
        Ok(resp) if resp.status == Err(RBusError::NotFound) => {
            state.lines = vec![String::new()];
            state.active_line = 0;
            state.scroll_top = 0;
            state.dirty = false;
            state.file_version = None;
            state.sync_edit_buf();
            state.status_is_error = false;
            state.status_line = format!("New file: {} (click Save to create)", state.path);
        }
        Ok(resp) => {
            state.status_is_error = true;
            let err = resp.status.err().map_or("read_failed", |e| e.as_str());
            state.status_line = format!("Failed to read {}: {err}", state.path);
        }
        Err(_) => {
            state.status_is_error = true;
            state.status_line = String::from("IPC error reading file");
        }
    }
}

fn save_file(bus: &mut impl EditorBus, state: &mut EditorState) {
    state.commit_edit_buf();
    let body = state.serialize_document();
    let req = CallRequest {
        service: String::from("vfs"),
        action: String::from("write"),
        resource: state.path.clone(),
        args: vec![
            (String::from("path"), Value::Str(state.path.clone())),
            (String::from("content"), Value::Str(body)),
        ],
        expected_version: state.file_version,
        idempotency_key: None,
        confirmed: false,
    };
    match bus.call(&req) {
        Ok(resp) if resp.status.is_ok() => {
            state.file_version = resp
                .new_version
                .or_else(|| resp.payload.get("version").and_then(Value::as_u64));
            state.dirty = false;
            state.status_is_error = false;
            state.status_line = format!("Saved {} ({} lines)", state.path, state.lines.len());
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
            .path
            .rsplit('/')
            .next()
            .unwrap_or("doc")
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

/// Runs the interactive RusticOS Graphical Text Editor loop.
pub fn execute(bus: &mut impl EditorBus, cfg: &EditorConfig) -> Result<(), &'static str> {
    let mut state = EditorState::new(cfg.path.clone());
    refresh_theme(bus, &mut state);
    load_file(bus, &mut state);

    let title = format!("RusticOS Editor — {}", cfg.path);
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
                }
                (NODE_FIND_INPUT, "focus") | (NODE_FIND_INPUT, "click") => {
                    state.find_focused = true;
                }
                (NODE_BTN_FIND, "click") => {
                    state.find_open = !state.find_open;
                    state.find_focused = state.find_open;
                    if state.find_open {
                        state.recompute_find_matches(true);
                    }
                }
                (NODE_FIND_INPUT, "set_value") => {
                    state.find_open = true;
                    state.find_focused = true;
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
                    state.edit_buf = String::from(arg);
                    if let Some(line) = state.lines.get_mut(state.active_line)
                        && *line != state.edit_buf
                    {
                        *line = state.edit_buf.clone();
                        state.dirty = true;
                    }
                    if state.find_open {
                        state.recompute_find_matches(false);
                    }
                }
                (NODE_LINE_INPUT, "submit") | (NODE_BTN_APPLY, "click") => {
                    state.commit_edit_buf();
                    state.status_is_error = false;
                    state.status_line = format!(
                        "Updated line {} (click Save to persist)",
                        state.active_line + 1
                    );
                }
                (NODE_BTN_SAVE, "click") => {
                    save_file(bus, &mut state);
                }
                (NODE_BTN_ADD_LINE, "click") => {
                    state.commit_edit_buf();
                    let insert_at = (state.active_line + 1).min(state.lines.len());
                    state.lines.insert(insert_at, String::new());
                    state.active_line = insert_at;
                    state.dirty = true;
                    state.sync_edit_buf();
                    state.status_is_error = false;
                    state.status_line = format!("Inserted line {}", insert_at + 1);
                }
                (NODE_BTN_DEL_LINE, "click") => {
                    if state.lines.len() > 1 {
                        state.lines.remove(state.active_line);
                        if state.active_line >= state.lines.len() {
                            state.active_line = state.lines.len() - 1;
                        }
                    } else {
                        state.lines[0].clear();
                    }
                    state.dirty = true;
                    state.sync_edit_buf();
                    state.status_is_error = false;
                    state.status_line = String::from("Deleted line");
                }
                (NODE_BTN_SNAP, "click") => {
                    create_snapshot(bus, &mut state);
                }
                (NODE_BTN_RELOAD, "click") => {
                    load_file(bus, &mut state);
                }
                (NODE_BTN_PAGE_UP, "click") => {
                    state.scroll_top = state.scroll_top.saturating_sub(4);
                }
                (NODE_BTN_PAGE_DOWN, "click") => {
                    let max_top = state.lines.len().saturating_sub(1);
                    state.scroll_top = (state.scroll_top + 4).min(max_top);
                }
                (id, "click")
                    if (NODE_LINE_ROW_BASE..NODE_LINE_ROW_BASE + MAX_VISIBLE_LINES as u64)
                        .contains(&id) =>
                {
                    let slot = (id - NODE_LINE_ROW_BASE) as usize;
                    let target = state.scroll_top + slot;
                    if target < state.lines.len() {
                        state.commit_edit_buf();
                        state.active_line = target;
                        state.sync_edit_buf();
                    }
                }
                (_, "shortcut") if arg == "ctrl+f" => {
                    state.find_open = true;
                    state.find_focused = true;
                    state.recompute_find_matches(true);
                    state.status_is_error = false;
                    state.status_line =
                        String::from("Find in file — type query and press Enter/Next");
                }
                (_, "shortcut") if arg == "ctrl+s" => {
                    save_file(bus, &mut state);
                }
                (_, "shortcut") if arg == "ctrl+w" => {
                    let _ = bus.call(&rbus_req(
                        "ui",
                        "close",
                        "service:ui",
                        vec![(String::from("window_id"), Value::U64(window_id))],
                    ));
                    closed = true;
                    break;
                }
                (_, "clipboard_copy") => {
                    let text = state.edit_buf.clone();
                    let _ = bus.call(&rbus_req(
                        "ui",
                        "clipboard_set",
                        "service:ui",
                        vec![(String::from("text"), Value::Str(text))],
                    ));
                    state.status_is_error = false;
                    state.status_line =
                        format!("Copied line {} to clipboard", state.active_line + 1);
                }
                (_, "clipboard_cut") => {
                    let text = state.edit_buf.clone();
                    let _ = bus.call(&rbus_req(
                        "ui",
                        "clipboard_set",
                        "service:ui",
                        vec![(String::from("text"), Value::Str(text))],
                    ));
                    state.edit_buf.clear();
                    if let Some(line) = state.lines.get_mut(state.active_line) {
                        line.clear();
                    }
                    state.dirty = true;
                    state.status_is_error = false;
                    state.status_line = format!("Cut line {} to clipboard", state.active_line + 1);
                }
                (_, "clipboard_paste") => {
                    for ch in arg.chars() {
                        if !ch.is_control() && state.edit_buf.len() < 240 {
                            state.edit_buf.push(ch);
                        }
                    }
                    if let Some(line) = state.lines.get_mut(state.active_line) {
                        *line = state.edit_buf.clone();
                    }
                    state.dirty = true;
                    state.status_is_error = false;
                    state.status_line = format!("Pasted into line {}", state.active_line + 1);
                }
                (_, "scroll") => {
                    if let Ok(delta) = arg.trim().parse::<i32>() {
                        if delta > 0 {
                            state.scroll_top = state.scroll_top.saturating_sub(2);
                        } else if delta < 0 {
                            let max_top = state.lines.len().saturating_sub(1);
                            state.scroll_top = (state.scroll_top + 2).min(max_top);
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
    use alloc::collections::VecDeque;

    struct MockEditorBus {
        content: String,
        version: u64,
        snapped: bool,
        clipboard: String,
        closed: bool,
        events: VecDeque<(u64, &'static str, &'static str)>,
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
                    Ok(ok_resp(Value::Null, None))
                }
                ("session", "status") => Ok(ok_resp(
                    Value::Map(vec![(
                        String::from("theme"),
                        Value::Str(String::from("light")),
                    )]),
                    None,
                )),
                ("vfs", "read") => Ok(ok_resp(
                    Value::Map(vec![
                        (String::from("content"), Value::Str(self.content.clone())),
                        (String::from("version"), Value::U64(self.version)),
                    ]),
                    None,
                )),
                ("vfs", "write") => {
                    assert_eq!(req.expected_version, Some(self.version));
                    self.content =
                        String::from(req.arg("content").and_then(Value::as_str).unwrap());
                    self.version += 1;
                    Ok(ok_resp(
                        Value::Map(vec![(String::from("version"), Value::U64(self.version))]),
                        Some(self.version),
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
        let mut bus = MockEditorBus {
            content: String::from("Line one\nLine two\n"),
            version: 3,
            snapped: false,
            clipboard: String::new(),
            closed: false,
            events: VecDeque::from(vec![
                (NODE_BTN_SNAP, "click", ""),
                (NODE_LINE_ROW_BASE + 1, "click", ""), // Select line 2
                (NODE_LINE_INPUT, "set_value", "Line two edited"),
                (NODE_BTN_ADD_LINE, "click", ""),
                (NODE_LINE_INPUT, "set_value", "Line three"),
                (NODE_BTN_SAVE, "click", ""),
                (0, "close", ""),
            ]),
        };
        let cfg = EditorConfig {
            path: String::from("/home/joe/README.txt"),
            ..EditorConfig::default()
        };
        execute(&mut bus, &cfg).unwrap();
        assert!(bus.snapped);
        assert_eq!(bus.version, 4);
        assert_eq!(bus.content, "Line one\nLine two edited\nLine three\n");
    }

    #[test]
    fn editor_handles_ctrl_s_clipboard_shortcuts_and_ctrl_w() {
        let mut bus = MockEditorBus {
            content: String::from("Alpha\nBeta\n"),
            version: 1,
            snapped: false,
            clipboard: String::new(),
            closed: false,
            events: VecDeque::from(vec![
                (0, "clipboard_copy", ""),
                (NODE_LINE_ROW_BASE + 1, "click", ""),
                (0, "clipboard_paste", " + pasted"),
                (0, "shortcut", "ctrl+s"),
                (0, "shortcut", "ctrl+w"),
            ]),
        };
        let cfg = EditorConfig {
            path: String::from("/work/notes.txt"),
            ..EditorConfig::default()
        };
        execute(&mut bus, &cfg).unwrap();
        assert_eq!(bus.clipboard, "Alpha");
        assert_eq!(bus.version, 2);
        assert_eq!(bus.content, "Alpha\nBeta + pasted\n");
        assert!(bus.closed);
    }

    #[test]
    fn editor_ctrl_f_searches_highlights_jumps_and_closes() {
        let mut bus = MockEditorBus {
            content: String::from(
                "Header\nAlpha target\nFiller 1\nFiller 2\nFiller 3\nFiller 4\nFiller 5\nFiller 6\nFiller 7\nFiller 8\nFiller 9\nFiller 10\nFiller 11\nFiller 12\nFiller 13\nFiller 14\nBottom TARGET line\n",
            ),
            version: 1,
            snapped: false,
            clipboard: String::new(),
            closed: false,
            events: VecDeque::from(vec![
                (0, "shortcut", "ctrl+f"),
                (NODE_FIND_INPUT, "set_value", "target"),
                (NODE_BTN_FIND_NEXT, "click", ""),
                (NODE_LINE_INPUT, "set_value", "Bottom TARGET edited"),
                (NODE_BTN_FIND_CLOSE, "click", ""),
                (0, "shortcut", "ctrl+s"),
                (0, "close", ""),
            ]),
        };
        let cfg = EditorConfig {
            path: String::from("/work/long.txt"),
            ..EditorConfig::default()
        };
        execute(&mut bus, &cfg).unwrap();
        assert_eq!(bus.version, 2);
        assert!(bus.content.contains("Bottom TARGET edited"));
        assert!(bus.content.contains("Alpha target"));
    }
}
