// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` graphical file manager and `RusticFS` CoW snapshot state machine,
//! split-pane semantic scene builder, and interactive `RBus` event loop.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};
use rustic_ui::{Rect, WindowChrome};

/// Default window title for the file manager.
pub const DEFAULT_TITLE: &str = "RusticOS Files";
/// Default starting directory path.
pub const DEFAULT_PATH: &str = "/";
/// Default window geometry in desktop pixels.
pub const DEFAULT_WIN_X: u64 = 120;
pub const DEFAULT_WIN_Y: u64 = 64;
pub const DEFAULT_WIN_W: u64 = 620;
pub const DEFAULT_WIN_H: u64 = 440;
/// `0` means interactive unlimited mode until `[X]` close.
pub const DEFAULT_MAX_EVENTS: usize = 0;

/// Fixed semantic node identifiers for toolbar, status, and dynamic panes.
pub const NODE_UP: u64 = 10;
pub const NODE_REFRESH: u64 = 11;
pub const NODE_SNAP_CREATE: u64 = 12;
pub const NODE_PATH: u64 = 13;
pub const NODE_STATUS: u64 = 14;
pub const NODE_PREVIEW_TITLE: u64 = 15;
pub const NODE_HOME: u64 = 16;
pub const NODE_OPEN_FILE: u64 = 17;
pub const NODE_USB: u64 = 18;
pub const NODE_ENTRY_BASE: u64 = 100;
pub const NODE_PREVIEW_BASE: u64 = 200;
pub const NODE_SNAP_BASE: u64 = 300;
pub const NODE_CTX_OPEN: u64 = 900;
pub const NODE_CTX_COPY_PATH: u64 = 901;
pub const NODE_CTX_DUPLICATE: u64 = 902;
pub const NODE_CTX_DELETE: u64 = 903;
pub const NODE_CTX_ARCHIVE: u64 = 904;

/// Maximum preview text lines displayed in the right pane.
pub const MAX_PREVIEW_LINES: usize = 12;
/// Maximum CoW snapshot rollback buttons displayed in the bottom pane.
pub const MAX_VISIBLE_SNAPS: usize = 4;

/// Dark slate surface palette (ARGB8888).
pub const BG_COLOR: u32 = 0xFF0F_172A;
pub const TOOLBAR_BG_COLOR: u32 = 0xFF1E_293B;
pub const PANE_BG_COLOR: u32 = 0xFF16_2032;
pub const BORDER_COLOR: u32 = 0xFF33_4155;
pub const BTN_BG_COLOR: u32 = 0xFF33_4155;
pub const BTN_PRIMARY_BG_COLOR: u32 = 0xFF25_63EB;
pub const BTN_SNAP_BG_COLOR: u32 = 0xFF1D_4ED8;
pub const ROW_BG_COLOR: u32 = 0xFF1E_293B;
pub const ROW_SELECTED_BG_COLOR: u32 = 0xFF1E_3A5F;
pub const TEXT_PRIMARY_COLOR: u32 = 0xFFF8_FAFC;
pub const TEXT_MUTED_COLOR: u32 = 0xFF94_A3B8;
pub const TEXT_DIR_COLOR: u32 = 0xFF60_A5FA;
pub const TEXT_ACCENT_COLOR: u32 = 0xFF38_BDF8;
pub const TEXT_STATUS_COLOR: u32 = 0xFF4A_DE80;
pub const CTX_MENU_BG_COLOR: u32 = 0xFF0B_1220;
pub const CTX_DANGER_BG_COLOR: u32 = 0xFF99_1B1B;
pub const BADGE_DIR_COLOR: u32 = 0xFFF5_9E0B;
pub const BADGE_IMG_COLOR: u32 = 0xFFA8_55F7;
pub const BADGE_AUDIO_COLOR: u32 = 0xFF10_B981;
pub const BADGE_CODE_COLOR: u32 = 0xFF38_BDF8;
pub const BADGE_PKG_COLOR: u32 = 0xFFFB_923C;
pub const BADGE_BIN_COLOR: u32 = 0xFF94_A3B8;

const MIN_WIN_DIM: u64 = 48;
const TOOLBAR_HEIGHT: u32 = 32;
const LINE_HEIGHT: u32 = 16;
const CHAR_WIDTH: u32 = 8;
const ROW_HEIGHT: u32 = 20;
const ROW_STRIDE: u32 = 22;
const MAX_VISIBLE_ENTRIES: usize = 24;

/// Parsed optional `key=value` configuration for `/bin/files.elf`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilesConfig {
    pub title: String,
    pub path: String,
    pub win_x: u64,
    pub win_y: u64,
    pub win_w: u64,
    pub win_h: u64,
    pub max_events: usize,
}

impl Default for FilesConfig {
    fn default() -> Self {
        Self {
            title: String::from(DEFAULT_TITLE),
            path: String::from(DEFAULT_PATH),
            win_x: DEFAULT_WIN_X,
            win_y: DEFAULT_WIN_Y,
            win_w: DEFAULT_WIN_W,
            win_h: DEFAULT_WIN_H,
            max_events: DEFAULT_MAX_EVENTS,
        }
    }
}

impl FilesConfig {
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
                "path" => {
                    cfg.path = normalize_dir_path(value);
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
pub trait FilesBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError>;
    fn clock_ticks(&self) -> u64;
    fn sleep_briefly(&mut self);
}

/// Structured success summary produced by [`execute`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilesReport {
    pub window_id: u64,
    pub events_handled: usize,
    pub cwd: String,
    pub elapsed_ticks: u64,
}

impl FilesReport {
    pub fn format_line(&self) -> String {
        format!(
            "FILES ok window_id={} events={} cwd={} ticks={}\r\n",
            self.window_id, self.events_handled, self.cwd, self.elapsed_ticks
        )
    }
}

/// Structured error report produced by [`execute`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilesFailure {
    pub stage: &'static str,
    pub reason: String,
    pub exit_code: u64,
}

impl FilesFailure {
    pub fn format_line(&self) -> String {
        format!("FILES err stage={} reason={}\r\n", self.stage, self.reason)
    }
}

/// Directory entry displayed in the left pane.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirRow {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
}

/// `RusticFS` CoW snapshot entry displayed in the bottom pane.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapRow {
    pub name: String,
    pub id: u64,
    pub generation: u64,
}

/// Active floating right-click context menu over a directory row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FilesContextMenu {
    entry_idx: usize,
    x: u64,
    y: u64,
}

const CTX_MENU_W: u64 = 168;
const CTX_MENU_H: u64 = 128;

/// In-memory file manager and CoW snapshot state.
#[derive(Clone, Debug)]
pub struct FilesState {
    title: String,
    client_w: u32,
    client_h: u32,
    cwd: String,
    entries: Vec<DirRow>,
    dir_scroll: usize,
    preview_path: Option<String>,
    preview_lines: Vec<String>,
    snapshots: Vec<SnapRow>,
    status: String,
    context_menu: Option<FilesContextMenu>,
}

impl FilesState {
    /// Creates a new file manager state rooted at `path` for a `client_w x client_h` client area.
    pub fn new(title: String, path: String, client_w: u32, client_h: u32) -> Self {
        let cwd = normalize_dir_path(&path);
        Self {
            title,
            client_w: client_w.max(160),
            client_h: client_h.max(140),
            cwd,
            entries: Vec::new(),
            dir_scroll: 0,
            preview_path: None,
            preview_lines: Vec::new(),
            snapshots: Vec::new(),
            status: String::from("RusticFS CoW Snapshots Ready"),
            context_menu: None,
        }
    }

    /// Returns the active working directory path.
    pub fn cwd(&self) -> &str {
        &self.cwd
    }

    /// Returns the currently listed sorted directory entries.
    pub fn entries(&self) -> &[DirRow] {
        &self.entries
    }

    /// Returns the currently previewed file path, if any.
    pub fn preview_path(&self) -> Option<&str> {
        self.preview_path.as_deref()
    }

    /// Returns the current preview lines.
    pub fn preview_lines(&self) -> &[String] {
        &self.preview_lines
    }

    /// Returns all known snapshots on `/`.
    pub fn snapshots(&self) -> &[SnapRow] {
        &self.snapshots
    }

    /// Returns the status line text.
    pub fn status(&self) -> &str {
        &self.status
    }

    /// Updates client viewport dimensions after a compositor `"resize"` event.
    pub fn resize(&mut self, client_w: u32, client_h: u32) {
        self.client_w = client_w.max(160);
        self.client_h = client_h.max(140);
        self.context_menu = None;
    }

    /// Loads both the current directory listing and snapshot list over `bus`.
    pub fn refresh_all(&mut self, bus: &mut impl FilesBus) {
        self.refresh_dir(bus);
        self.refresh_snapshots(bus);
        if let Some(path) = self.preview_path.clone() {
            self.load_preview(&path, bus);
        }
    }

    /// Refreshes the directory entries for `self.cwd` via `RBus` `vfs.list`.
    pub fn refresh_dir(&mut self, bus: &mut impl FilesBus) {
        let req = CallRequest {
            service: String::from("vfs"),
            action: String::from("list"),
            resource: self.cwd.clone(),
            args: vec![(String::from("path"), Value::Str(self.cwd.clone()))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = match bus.call(&req) {
            Ok(resp) => resp,
            Err(err) => {
                self.entries.clear();
                self.status = format!("List error: {err}");
                return;
            }
        };
        if let Err(err) = resp.status {
            self.entries.clear();
            self.status = format!("List error: {}", call_error_detail(&resp, err));
            return;
        }
        let raw_entries = match resp.payload.get("entries") {
            Some(Value::List(items)) => items.as_slice(),
            _ => &[],
        };
        let mut parsed = Vec::with_capacity(raw_entries.len());
        for item in raw_entries {
            let Some(name) = item.get("name").and_then(Value::as_str) else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            let kind = item.get("kind").and_then(Value::as_str).unwrap_or("file");
            let size = item.get("size").and_then(Value::as_u64).unwrap_or(0);
            parsed.push(DirRow {
                name: String::from(name),
                is_dir: kind == "dir",
                size,
            });
        }
        parsed.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
        self.entries = parsed;
        let max_off = self
            .entries
            .len()
            .saturating_sub(self.max_visible_entries());
        self.dir_scroll = self.dir_scroll.min(max_off);
    }

    /// Refreshes CoW snapshots on `"/"` via `RBus` `snap.list`.
    pub fn refresh_snapshots(&mut self, bus: &mut impl FilesBus) {
        let req = CallRequest {
            service: String::from("snap"),
            action: String::from("list"),
            resource: String::from("/"),
            args: vec![(String::from("path"), Value::Str(String::from("/")))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = match bus.call(&req) {
            Ok(resp) => resp,
            Err(err) => {
                self.status = format!("Snapshot list error: {err}");
                return;
            }
        };
        if let Err(err) = resp.status {
            self.status = format!("Snapshot list error: {}", call_error_detail(&resp, err));
            return;
        }
        let raw_snaps = match resp.payload.get("snapshots") {
            Some(Value::List(items)) => items.as_slice(),
            _ => &[],
        };
        let mut parsed = Vec::with_capacity(raw_snaps.len());
        for item in raw_snaps {
            let Some(name) = item.get("name").and_then(Value::as_str) else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            let id = item.get("id").and_then(Value::as_u64).unwrap_or(0);
            let generation = item.get("generation").and_then(Value::as_u64).unwrap_or(0);
            parsed.push(SnapRow {
                name: String::from(name),
                id,
                generation,
            });
        }
        self.snapshots = parsed;
    }

    fn load_preview(&mut self, full_path: &str, bus: &mut impl FilesBus) {
        let lower = full_path.to_ascii_lowercase();
        let is_user_elf = lower.ends_with(".elf")
            && (full_path.starts_with("/apps/")
                || full_path.starts_with("/opt/")
                || full_path.starts_with("/work/")
                || full_path.starts_with("/home/"));
        let app_kind = if is_user_elf {
            Some(("Native ELF64 App", "Click [Open] to run application"))
        } else if lower.ends_with(".wasm") {
            Some(("WebAssembly App", "Click [Open] to run sandboxed WASM"))
        } else {
            None
        };
        if let Some((kind_label, hint)) = app_kind.or_else(|| {
            media_file_label(full_path).map(|k| (k, "Click [Open] to launch Media Viewer"))
        }) {
            let stat_req = CallRequest {
                service: String::from("vfs"),
                action: String::from("stat"),
                resource: String::from(full_path),
                args: vec![(String::from("path"), Value::Str(String::from(full_path)))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let size = bus
                .call(&stat_req)
                .ok()
                .filter(|r| r.status.is_ok())
                .and_then(|r| r.payload.get("size").and_then(Value::as_u64))
                .unwrap_or(0);
            self.preview_path = Some(String::from(full_path));
            self.preview_lines = vec![format!("[{kind_label}: {size} bytes]"), String::from(hint)];
            self.status = format!("Selected {kind_label} ({size} bytes)");
            return;
        }
        if is_tar_gz_path(full_path) {
            let list_req = CallRequest {
                service: String::from("vfs"),
                action: String::from("tar_list"),
                resource: String::from(full_path),
                args: vec![(String::from("path"), Value::Str(String::from(full_path)))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            self.preview_path = Some(String::from(full_path));
            match bus.call(&list_req) {
                Ok(resp) if resp.status.is_ok() => {
                    let count = resp
                        .payload
                        .get("count")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let mut lines = vec![
                        format!("[TAR.GZ Archive: {count} entries]"),
                        String::from("Right-click -> Extract here"),
                    ];
                    if let Some(Value::List(items)) = resp.payload.get("entries") {
                        for item in items.iter().take(MAX_PREVIEW_LINES.saturating_sub(2)) {
                            let p = item.get("path").and_then(Value::as_str).unwrap_or("");
                            let k = item.get("kind").and_then(Value::as_str).unwrap_or("file");
                            let sz = item.get("size").and_then(Value::as_u64).unwrap_or(0);
                            if k == "dir" {
                                lines.push(format!("  [D] {p}/"));
                            } else {
                                lines.push(format!("  [F] {p} ({sz} B)"));
                            }
                        }
                    }
                    self.preview_lines = lines;
                    self.status = format!("Archive preview: {count} entries");
                }
                _ => {
                    self.preview_lines = vec![
                        String::from("[TAR.GZ Archive]"),
                        String::from("Right-click -> Extract here"),
                    ];
                    self.status = String::from("Selected archive");
                }
            }
            return;
        }
        let req = CallRequest {
            service: String::from("vfs"),
            action: String::from("read"),
            resource: String::from(full_path),
            args: vec![(String::from("path"), Value::Str(String::from(full_path)))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = match bus.call(&req) {
            Ok(resp) => resp,
            Err(err) => {
                self.preview_path = Some(String::from(full_path));
                self.preview_lines = vec![format!("[read error: {err}]")];
                self.status = format!("Read error: {err}");
                return;
            }
        };
        if let Err(err) = resp.status {
            let detail = String::from(call_error_detail(&resp, err));
            if err == RBusError::NotFound {
                self.preview_path = None;
                self.preview_lines.clear();
            } else {
                self.preview_path = Some(String::from(full_path));
                self.preview_lines = vec![format!("[read error: {detail}]")];
            }
            self.status = format!("Read error: {detail}");
            return;
        }

        self.preview_path = Some(String::from(full_path));
        self.preview_lines = match resp.payload.get("content") {
            Some(Value::Str(text)) => {
                if text.bytes().any(|b| b == 0) {
                    vec![format!("[binary file: {} bytes]", text.len())]
                } else if text.is_empty() {
                    vec![String::from("(empty file)")]
                } else {
                    let mut lines = Vec::new();
                    for raw_line in text.lines().take(MAX_PREVIEW_LINES) {
                        lines.push(sanitize_display_line(raw_line));
                    }
                    if lines.is_empty() {
                        lines.push(String::from("(empty file)"));
                    }
                    lines
                }
            }
            Some(Value::Bytes(bytes)) => vec![format!("[binary file: {} bytes]", bytes.len())],
            _ => {
                let size = resp
                    .payload
                    .get("size")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                if size > 0 {
                    vec![format!("[binary file: {size} bytes]")]
                } else {
                    vec![String::from("(empty file)")]
                }
            }
        };
    }

    fn next_snapshot_name(&self) -> String {
        let mut idx = 1u64;
        loop {
            let candidate = format!("gui-snap-{idx}");
            if !self.snapshots.iter().any(|s| s.name == candidate) {
                return candidate;
            }
            idx = idx.saturating_add(1);
        }
    }

    fn create_snapshot(&mut self, bus: &mut impl FilesBus) {
        self.refresh_snapshots(bus);
        let name = self.next_snapshot_name();
        let req = CallRequest {
            service: String::from("snap"),
            action: String::from("create"),
            resource: String::from("/"),
            args: vec![
                (String::from("name"), Value::Str(name.clone())),
                (String::from("path"), Value::Str(String::from("/"))),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = match bus.call(&req) {
            Ok(resp) => resp,
            Err(err) => {
                self.status = format!("Snapshot create error: {err}");
                return;
            }
        };
        if let Err(err) = resp.status {
            self.status = format!("Snapshot create error: {}", call_error_detail(&resp, err));
            return;
        }
        self.refresh_snapshots(bus);
        self.status = format!("Created snapshot {name}");
    }

    fn rollback_snapshot(&mut self, snap_name: &str, bus: &mut impl FilesBus) {
        let req = CallRequest {
            service: String::from("snap"),
            action: String::from("rollback"),
            resource: String::from("/"),
            args: vec![
                (String::from("name"), Value::Str(String::from(snap_name))),
                (String::from("path"), Value::Str(String::from("/"))),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let resp = match bus.call(&req) {
            Ok(resp) => resp,
            Err(err) => {
                self.status = format!("Rollback error: {err}");
                return;
            }
        };
        if let Err(err) = resp.status {
            self.status = format!("Rollback error: {}", call_error_detail(&resp, err));
            return;
        }
        self.refresh_dir(bus);
        if let Some(path) = self.preview_path.clone() {
            self.load_preview(&path, bus);
        }
        self.refresh_snapshots(bus);
        self.status = format!("Rolled back to {snap_name}");
    }

    fn visible_snapshots(&self) -> &[SnapRow] {
        let start = self.snapshots.len().saturating_sub(MAX_VISIBLE_SNAPS);
        &self.snapshots[start..]
    }

    fn split_metrics(&self) -> (u32, u32, u32, u32) {
        let bottom_h = if self.client_h >= 240 {
            104
        } else {
            (self.client_h / 3).max(68)
        };
        let split_y = self.client_h.saturating_sub(bottom_h).max(96);
        let avail_w = self.client_w.saturating_sub(18);
        let left_w = ((avail_w * 45) / 100)
            .max(120)
            .min(avail_w.saturating_sub(60).max(120));
        let right_x = left_w.saturating_add(12);
        let right_w = self
            .client_w
            .saturating_sub(right_x.saturating_add(6))
            .max(60);
        (split_y, left_w, right_x, right_w)
    }

    fn max_visible_entries(&self) -> usize {
        let (split_y, _, _, _) = self.split_metrics();
        let rows_h = split_y.saturating_sub(62);
        let fits = (rows_h / ROW_STRIDE) as usize;
        fits.clamp(1, MAX_VISIBLE_ENTRIES)
    }

    fn open_file_in_app(&mut self, full_path: &str, bus: &mut impl FilesBus) {
        let req = CallRequest {
            service: String::from("sys"),
            action: String::from("open_file"),
            resource: String::from("service:sys"),
            args: vec![(String::from("path"), Value::Str(String::from(full_path)))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                self.status = format!("Opening {full_path}");
            }
            Ok(resp) => {
                let detail =
                    call_error_detail(&resp, resp.status.err().unwrap_or(RBusError::Denied));
                self.status = format!("Open error: {detail}");
            }
            Err(err) => {
                self.status = format!("Open error: {err}");
            }
        }
    }

    fn navigate_home(&mut self, bus: &mut impl FilesBus) {
        let home = bus
            .call(&CallRequest {
                service: String::from("session"),
                action: String::from("status"),
                resource: String::from("service:session"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            })
            .ok()
            .filter(|r| r.status.is_ok())
            .and_then(|r| {
                r.payload
                    .get("home")
                    .and_then(Value::as_str)
                    .map(String::from)
            })
            .filter(|h| h.starts_with('/'))
            .unwrap_or_else(|| String::from("/work"));
        self.cwd = home;
        self.preview_path = None;
        self.preview_lines.clear();
        self.refresh_dir(bus);
        if self.status.starts_with("List error:") {
            self.cwd = String::from("/work");
            self.refresh_dir(bus);
        }
        self.status = format!("Opened {}", self.cwd);
    }

    fn copy_path_to_clipboard(&mut self, full_path: &str, bus: &mut impl FilesBus) {
        let req = ui_request(
            "clipboard_set",
            vec![(String::from("text"), Value::Str(String::from(full_path)))],
        );
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                self.status = format!("Copied path: {full_path}");
            }
            Ok(resp) => {
                let detail =
                    call_error_detail(&resp, resp.status.err().unwrap_or(RBusError::Denied));
                self.status = format!("Clipboard error: {detail}");
            }
            Err(err) => {
                self.status = format!("Clipboard error: {err}");
            }
        }
    }

    fn duplicate_entry(&mut self, idx: usize, bus: &mut impl FilesBus) {
        let Some(entry) = self.entries.get(idx).cloned() else {
            return;
        };
        if entry.is_dir {
            self.status = String::from("Cannot duplicate directory");
            return;
        }
        let src_path = join_path(&self.cwd, &entry.name);
        let read_req = CallRequest {
            service: String::from("vfs"),
            action: String::from("read"),
            resource: src_path.clone(),
            args: vec![(String::from("path"), Value::Str(src_path.clone()))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let read_resp = match bus.call(&read_req) {
            Ok(resp) if resp.status.is_ok() => resp,
            Ok(resp) => {
                let detail =
                    call_error_detail(&resp, resp.status.err().unwrap_or(RBusError::NotFound));
                self.status = format!("Duplicate read error: {detail}");
                return;
            }
            Err(err) => {
                self.status = format!("Duplicate read error: {err}");
                return;
            }
        };
        let content = read_resp
            .payload
            .get("content")
            .cloned()
            .unwrap_or_else(|| Value::Str(String::new()));
        let mut dest_name = format!("{}.copy", entry.name);
        let mut suffix = 2u32;
        while self.entries.iter().any(|e| e.name == dest_name) && suffix < 100 {
            dest_name = format!("{}.copy{suffix}", entry.name);
            suffix += 1;
        }
        let dest_path = join_path(&self.cwd, &dest_name);
        let write_req = CallRequest {
            service: String::from("vfs"),
            action: String::from("write"),
            resource: dest_path.clone(),
            args: vec![
                (String::from("path"), Value::Str(dest_path.clone())),
                (String::from("content"), content),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&write_req) {
            Ok(resp) if resp.status.is_ok() => {
                self.refresh_dir(bus);
                self.status = format!("Duplicated -> {dest_name}");
            }
            Ok(resp) => {
                let detail =
                    call_error_detail(&resp, resp.status.err().unwrap_or(RBusError::Denied));
                self.status = format!("Duplicate write error: {detail}");
            }
            Err(err) => {
                self.status = format!("Duplicate write error: {err}");
            }
        }
    }

    fn archive_or_extract_entry(&mut self, idx: usize, bus: &mut impl FilesBus) {
        let Some(entry) = self.entries.get(idx).cloned() else {
            return;
        };
        let full_path = join_path(&self.cwd, &entry.name);
        if !entry.is_dir && is_tar_gz_path(&entry.name) {
            let req = CallRequest {
                service: String::from("vfs"),
                action: String::from("tar_extract"),
                resource: self.cwd.clone(),
                args: vec![
                    (String::from("path"), Value::Str(self.cwd.clone())),
                    (String::from("archive"), Value::Str(full_path)),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            match bus.call(&req) {
                Ok(resp) if resp.status.is_ok() => {
                    let files = resp
                        .payload
                        .get("files")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let dirs = resp
                        .payload
                        .get("dirs")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    self.refresh_dir(bus);
                    self.status = format!("Extracted {files} files, {dirs} dirs");
                }
                Ok(resp) => {
                    let detail =
                        call_error_detail(&resp, resp.status.err().unwrap_or(RBusError::Invalid));
                    self.status = format!("Extract error: {detail}");
                }
                Err(err) => {
                    self.status = format!("Extract error: {err}");
                }
            }
        } else {
            let mut archive_name = format!("{}.tar.gz", entry.name);
            let mut suffix = 2u32;
            while self.entries.iter().any(|e| e.name == archive_name) && suffix < 100 {
                archive_name = format!("{}-{suffix}.tar.gz", entry.name);
                suffix += 1;
            }
            let archive_path = join_path(&self.cwd, &archive_name);
            let req = CallRequest {
                service: String::from("vfs"),
                action: String::from("tar_create"),
                resource: archive_path.clone(),
                args: vec![
                    (String::from("path"), Value::Str(archive_path)),
                    (String::from("source"), Value::Str(full_path)),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            match bus.call(&req) {
                Ok(resp) if resp.status.is_ok() => {
                    let bytes = resp
                        .payload
                        .get("bytes")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    self.refresh_dir(bus);
                    self.status = format!("Archived {archive_name} ({bytes} B)");
                }
                Ok(resp) => {
                    let detail =
                        call_error_detail(&resp, resp.status.err().unwrap_or(RBusError::Invalid));
                    self.status = format!("Compress error: {detail}");
                }
                Err(err) => {
                    self.status = format!("Compress error: {err}");
                }
            }
        }
    }

    fn delete_entry(&mut self, idx: usize, bus: &mut impl FilesBus) {
        let Some(entry) = self.entries.get(idx).cloned() else {
            return;
        };
        if entry.is_dir {
            self.status = String::from("Cannot delete directory");
            return;
        }
        let full_path = join_path(&self.cwd, &entry.name);
        let req = CallRequest {
            service: String::from("vfs"),
            action: String::from("unlink"),
            resource: full_path.clone(),
            args: vec![(String::from("path"), Value::Str(full_path.clone()))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                if self.preview_path.as_deref() == Some(full_path.as_str()) {
                    self.preview_path = None;
                    self.preview_lines.clear();
                }
                self.refresh_dir(bus);
                self.status = format!("Deleted {}", entry.name);
            }
            Ok(resp) => {
                let detail =
                    call_error_detail(&resp, resp.status.err().unwrap_or(RBusError::Denied));
                self.status = format!("Delete error: {detail}");
            }
            Err(err) => {
                self.status = format!("Delete error: {err}");
            }
        }
    }

    /// Handles a right-click `"context_menu"` action routed by the compositor.
    pub fn handle_context_menu(&mut self, node_id: u64, arg: &str) -> bool {
        if (NODE_ENTRY_BASE..NODE_PREVIEW_BASE).contains(&node_id) {
            let idx = (node_id - NODE_ENTRY_BASE) as usize;
            if idx < self.entries.len() {
                let (raw_x, raw_y) = arg
                    .split_once(',')
                    .and_then(|(xs, ys)| {
                        Some((
                            xs.trim().parse::<u64>().ok()?,
                            ys.trim().parse::<u64>().ok()?,
                        ))
                    })
                    .unwrap_or((36, 68 + (idx as u64) * u64::from(ROW_STRIDE)));
                let max_x = u64::from(self.client_w)
                    .saturating_sub(CTX_MENU_W + 4)
                    .max(4);
                let max_y = u64::from(self.client_h)
                    .saturating_sub(CTX_MENU_H + 4)
                    .max(4);
                self.context_menu = Some(FilesContextMenu {
                    entry_idx: idx,
                    x: raw_x.clamp(4, max_x),
                    y: raw_y.clamp(4, max_y),
                });
                return true;
            }
        }
        self.context_menu.take().is_some()
    }

    /// Adjusts directory listing scroll offset from a mouse-wheel `"scroll"` event.
    pub fn handle_scroll(&mut self, delta: i32) -> bool {
        let max_off = self
            .entries
            .len()
            .saturating_sub(self.max_visible_entries());
        let prev = self.dir_scroll;
        if delta > 0 {
            self.dir_scroll = self.dir_scroll.saturating_sub(2);
        } else if delta < 0 {
            self.dir_scroll = self.dir_scroll.saturating_add(2).min(max_off);
        }
        self.dir_scroll != prev
    }

    /// Copies the currently selected file path (or working directory) to the desktop clipboard.
    pub fn handle_copy(&mut self, bus: &mut impl FilesBus) -> bool {
        let target = self
            .preview_path
            .clone()
            .unwrap_or_else(|| self.cwd.clone());
        self.copy_path_to_clipboard(&target, bus);
        true
    }

    /// Handles a `"click"` semantic action on `node_id`. Returns `true` when state/scene changed.
    pub fn handle_click(&mut self, node_id: u64, bus: &mut impl FilesBus) -> bool {
        if matches!(
            node_id,
            NODE_CTX_OPEN
                | NODE_CTX_COPY_PATH
                | NODE_CTX_DUPLICATE
                | NODE_CTX_ARCHIVE
                | NODE_CTX_DELETE
        ) {
            let Some(menu) = self.context_menu.take() else {
                return false;
            };
            let Some(entry) = self.entries.get(menu.entry_idx).cloned() else {
                return true;
            };
            let full_path = join_path(&self.cwd, &entry.name);
            match node_id {
                NODE_CTX_OPEN => {
                    if entry.is_dir {
                        self.cwd = full_path;
                        self.preview_path = None;
                        self.preview_lines.clear();
                        self.refresh_dir(bus);
                        self.status = format!("Opened {}", self.cwd);
                    } else {
                        self.open_file_in_app(&full_path, bus);
                    }
                }
                NODE_CTX_COPY_PATH => {
                    self.copy_path_to_clipboard(&full_path, bus);
                }
                NODE_CTX_DUPLICATE => {
                    self.duplicate_entry(menu.entry_idx, bus);
                }
                NODE_CTX_ARCHIVE => {
                    self.archive_or_extract_entry(menu.entry_idx, bus);
                }
                NODE_CTX_DELETE => {
                    self.delete_entry(menu.entry_idx, bus);
                }
                _ => {}
            }
            return true;
        }
        let dismissed_menu = self.context_menu.take().is_some();
        let handled = match node_id {
            NODE_UP => {
                let next = parent_path(&self.cwd);
                self.cwd = next;
                self.preview_path = None;
                self.preview_lines.clear();
                self.refresh_dir(bus);
                self.status = format!("Opened {}", self.cwd);
                true
            }
            NODE_REFRESH => {
                self.refresh_all(bus);
                self.status = String::from("Refreshed");
                true
            }
            NODE_SNAP_CREATE => {
                self.create_snapshot(bus);
                true
            }
            NODE_HOME => {
                self.navigate_home(bus);
                true
            }
            NODE_USB => {
                self.cwd = String::from("/mnt/usb");
                self.dir_scroll = 0;
                self.preview_path = None;
                self.preview_lines.clear();
                self.refresh_dir(bus);
                if self.entries.is_empty() && self.status.starts_with("List error:") {
                    self.status = String::from("No USB drive mounted at /mnt/usb");
                } else {
                    self.status = String::from("Opened /mnt/usb (FAT32 USB Drive)");
                }
                true
            }
            NODE_OPEN_FILE => {
                if let Some(path) = self.preview_path.clone() {
                    self.open_file_in_app(&path, bus);
                    true
                } else {
                    false
                }
            }
            id if (NODE_ENTRY_BASE..NODE_PREVIEW_BASE).contains(&id) => {
                let idx = (id - NODE_ENTRY_BASE) as usize;
                let Some(entry) = self.entries.get(idx).cloned() else {
                    return false;
                };
                let full_path = join_path(&self.cwd, &entry.name);
                if entry.is_dir {
                    self.cwd = full_path;
                    self.preview_path = None;
                    self.preview_lines.clear();
                    self.refresh_dir(bus);
                    self.status = format!("Opened {}", self.cwd);
                } else if self.preview_path.as_deref() == Some(full_path.as_str()) {
                    // Second click (double-click) on selected file opens it in associated app!
                    self.open_file_in_app(&full_path, bus);
                } else {
                    self.load_preview(&full_path, bus);
                    if self.preview_path.is_some() && !self.status.starts_with("Read error:") {
                        self.status = format!("Previewing {} (click again or Open)", entry.name);
                    }
                }
                true
            }
            id if (NODE_SNAP_BASE..NODE_SNAP_BASE + MAX_VISIBLE_SNAPS as u64).contains(&id) => {
                let idx = (id - NODE_SNAP_BASE) as usize;
                let Some(snap_name) = self.visible_snapshots().get(idx).map(|s| s.name.clone())
                else {
                    return false;
                };
                self.rollback_snapshot(&snap_name, bus);
                true
            }
            _ => false,
        };
        handled || dismissed_menu
    }

    /// Encodes the split-pane file manager semantic tree and draw commands for `ui.set_scene`.
    pub fn encode_scene(&self) -> (Vec<Value>, Vec<Value>) {
        let (split_y, left_w, right_x, right_w) = self.split_metrics();
        let pane_h = split_y.saturating_sub(38).max(40);
        let bottom_y = split_y.saturating_add(6);
        let bottom_w = self.client_w.saturating_sub(12).max(80);
        let bottom_h = self
            .client_h
            .saturating_sub(bottom_y.saturating_add(6))
            .max(48);

        let max_vis = self.max_visible_entries();
        let dir_scroll = self
            .dir_scroll
            .min(self.entries.len().saturating_sub(max_vis));
        let visible_entries = self.entries.len().saturating_sub(dir_scroll).min(max_vis);
        let visible_preview = self.preview_lines.len().min(MAX_PREVIEW_LINES);
        let snaps = self.visible_snapshots();

        let mut child_ids = Vec::with_capacity(8 + visible_entries + visible_preview + snaps.len());
        child_ids.push(Value::U64(NODE_UP));
        child_ids.push(Value::U64(NODE_REFRESH));
        child_ids.push(Value::U64(NODE_SNAP_CREATE));
        child_ids.push(Value::U64(NODE_HOME));
        child_ids.push(Value::U64(NODE_USB));
        child_ids.push(Value::U64(NODE_PATH));
        child_ids.push(Value::U64(NODE_PREVIEW_TITLE));
        if self.preview_path.is_some() {
            child_ids.push(Value::U64(NODE_OPEN_FILE));
        }
        for slot in 0..visible_entries {
            child_ids.push(Value::U64(NODE_ENTRY_BASE + (dir_scroll + slot) as u64));
        }
        for idx in 0..visible_preview {
            child_ids.push(Value::U64(NODE_PREVIEW_BASE + idx as u64));
        }
        child_ids.push(Value::U64(NODE_STATUS));
        for idx in 0..snaps.len() {
            child_ids.push(Value::U64(NODE_SNAP_BASE + idx as u64));
        }
        if self.context_menu.is_some() {
            child_ids.push(Value::U64(NODE_CTX_OPEN));
            child_ids.push(Value::U64(NODE_CTX_COPY_PATH));
            child_ids.push(Value::U64(NODE_CTX_DUPLICATE));
            child_ids.push(Value::U64(NODE_CTX_ARCHIVE));
            child_ids.push(Value::U64(NODE_CTX_DELETE));
        }

        let mut nodes = Vec::with_capacity(child_ids.len() + 1);
        let mut cmds =
            Vec::with_capacity(24 + visible_entries * 3 + visible_preview + snaps.len() * 3);

        // Root document node.
        nodes.push(semantic_node(
            0,
            "document",
            &self.title,
            "",
            (0, 0, u64::from(self.client_w), u64::from(self.client_h)),
            &[],
            child_ids,
        ));

        // Background + toolbar chrome.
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
            u64::from(TOOLBAR_HEIGHT),
            TOOLBAR_BG_COLOR,
        ));
        cmds.push(cmd_fill_rect(
            0,
            u64::from(TOOLBAR_HEIGHT.saturating_sub(1)),
            u64::from(self.client_w),
            1,
            BORDER_COLOR,
        ));

        // Toolbar buttons: Up (10), Refresh (11), + Snap (12), Path heading (13).
        push_button_widget(
            &mut nodes,
            &mut cmds,
            NODE_UP,
            "up",
            "Up",
            (6, 4, 44, 24),
            BTN_BG_COLOR,
            TEXT_PRIMARY_COLOR,
        );
        push_button_widget(
            &mut nodes,
            &mut cmds,
            NODE_REFRESH,
            "refresh",
            "Refresh",
            (56, 4, 72, 24),
            BTN_BG_COLOR,
            TEXT_PRIMARY_COLOR,
        );
        push_button_widget(
            &mut nodes,
            &mut cmds,
            NODE_SNAP_CREATE,
            "snap_create",
            "+ Snap",
            (134, 4, 68, 24),
            BTN_PRIMARY_BG_COLOR,
            TEXT_PRIMARY_COLOR,
        );
        push_button_widget(
            &mut nodes,
            &mut cmds,
            NODE_HOME,
            "home",
            "Home",
            (208, 4, 52, 24),
            BTN_BG_COLOR,
            TEXT_PRIMARY_COLOR,
        );
        push_button_widget(
            &mut nodes,
            &mut cmds,
            NODE_USB,
            "usb",
            "USB",
            (264, 4, 44, 24),
            0xFF0D_9488,
            TEXT_PRIMARY_COLOR,
        );

        let path_w = self.client_w.saturating_sub(322).max(40);
        let path_text = format!("Path: {}", self.cwd);
        nodes.push(semantic_node(
            NODE_PATH,
            "heading",
            "path",
            &path_text,
            (314, 8, u64::from(path_w), u64::from(LINE_HEIGHT)),
            &[],
            Vec::new(),
        ));
        let path_draw = truncate_chars(&path_text, (path_w / CHAR_WIDTH).max(4) as usize);
        cmds.push(cmd_text(314, 8, TEXT_ACCENT_COLOR, &path_draw));

        // Left pane: directory listing.
        cmds.push(cmd_fill_rect(
            6,
            38,
            u64::from(left_w),
            u64::from(pane_h),
            PANE_BG_COLOR,
        ));
        cmds.push(cmd_border(
            6,
            38,
            u64::from(left_w),
            u64::from(pane_h),
            BORDER_COLOR,
        ));
        let files_hdr = truncate_chars(
            "Files & Directories",
            (left_w.saturating_sub(12) / CHAR_WIDTH).max(4) as usize,
        );
        cmds.push(cmd_text(12, 42, TEXT_MUTED_COLOR, &files_hdr));
        cmds.push(cmd_fill_rect(6, 60, u64::from(left_w), 1, BORDER_COLOR));

        let has_dir_scrollbar = self.entries.len() > max_vis;
        let row_w = if has_dir_scrollbar {
            left_w.saturating_sub(16).max(40)
        } else {
            left_w.saturating_sub(8).max(40)
        };
        let row_max_chars = (row_w.saturating_sub(22) / CHAR_WIDTH).max(6) as usize;
        if self.entries.is_empty() {
            let empty_dir = truncate_chars("(empty directory)", row_max_chars);
            cmds.push(cmd_text(14, 68, TEXT_MUTED_COLOR, &empty_dir));
        } else {
            for (slot, entry) in self
                .entries
                .iter()
                .skip(dir_scroll)
                .take(visible_entries)
                .enumerate()
            {
                let idx = dir_scroll + slot;
                let row_y = 64 + (slot as u64) * u64::from(ROW_STRIDE);
                let label = if entry.is_dir {
                    format!("[DIR] {}", entry.name)
                } else {
                    format!("{} ({} B)", entry.name, entry.size)
                };
                let full_path = join_path(&self.cwd, &entry.name);
                let selected = self.preview_path.as_deref() == Some(full_path.as_str());
                let bg = if selected {
                    ROW_SELECTED_BG_COLOR
                } else {
                    ROW_BG_COLOR
                };
                let fg = if entry.is_dir {
                    TEXT_DIR_COLOR
                } else {
                    TEXT_PRIMARY_COLOR
                };

                nodes.push(semantic_node(
                    NODE_ENTRY_BASE + idx as u64,
                    "button",
                    &entry.name,
                    &label,
                    (10, row_y, u64::from(row_w), u64::from(ROW_HEIGHT)),
                    &["focus", "click"],
                    Vec::new(),
                ));
                cmds.push(cmd_fill_rect(
                    10,
                    row_y,
                    u64::from(row_w),
                    u64::from(ROW_HEIGHT),
                    bg,
                ));
                cmds.push(cmd_border(
                    10,
                    row_y,
                    u64::from(row_w),
                    u64::from(ROW_HEIGHT),
                    BORDER_COLOR,
                ));
                // Crisp vector file-type badge on the left edge of each entry row.
                let badge = file_badge_color(entry);
                if entry.is_dir {
                    cmds.push(cmd_fill_rect(14, row_y + 4, 4, 2, badge));
                    cmds.push(cmd_fill_rect(14, row_y + 6, 9, 9, badge));
                } else {
                    cmds.push(cmd_fill_rect(15, row_y + 4, 8, 11, badge));
                    cmds.push(cmd_fill_rect(20, row_y + 4, 3, 3, bg));
                }
                let drawn = truncate_chars(&label, row_max_chars);
                cmds.push(cmd_text(27, row_y + 2, fg, &drawn));
            }
        }
        if has_dir_scrollbar && pane_h > 36 {
            let track_x = 6 + u64::from(left_w.saturating_sub(9));
            let track_y = 62u64;
            let track_h = u64::from(pane_h.saturating_sub(26));
            cmds.push(cmd_fill_rect(
                track_x,
                track_y,
                7,
                track_h,
                TOOLBAR_BG_COLOR,
            ));
            let max_scroll = self.entries.len().saturating_sub(max_vis).max(1) as u64;
            let thumb_h = ((track_h * (max_vis as u64)) / (self.entries.len() as u64))
                .max(18)
                .min(track_h);
            let thumb_y =
                track_y + ((track_h.saturating_sub(thumb_h)) * (dir_scroll as u64)) / max_scroll;
            cmds.push(cmd_fill_rect(
                track_x + 1,
                thumb_y,
                5,
                thumb_h,
                BTN_PRIMARY_BG_COLOR,
            ));
        }

        // Right pane: file preview.
        cmds.push(cmd_fill_rect(
            u64::from(right_x),
            38,
            u64::from(right_w),
            u64::from(pane_h),
            PANE_BG_COLOR,
        ));
        cmds.push(cmd_border(
            u64::from(right_x),
            38,
            u64::from(right_w),
            u64::from(pane_h),
            BORDER_COLOR,
        ));
        cmds.push(cmd_fill_rect(
            u64::from(right_x),
            60,
            u64::from(right_w),
            1,
            BORDER_COLOR,
        ));

        let preview_heading = match &self.preview_path {
            Some(path) => format!("Preview: {path}"),
            None => String::from("Preview: (select a file)"),
        };
        let preview_inner_w = right_w.saturating_sub(12).max(40);
        let heading_w = if self.preview_path.is_some() {
            preview_inner_w.saturating_sub(62).max(40)
        } else {
            preview_inner_w
        };
        let preview_max_chars = (preview_inner_w / CHAR_WIDTH).max(6) as usize;
        let heading_max_chars = (heading_w / CHAR_WIDTH).max(6) as usize;
        nodes.push(semantic_node(
            NODE_PREVIEW_TITLE,
            "heading",
            "preview_title",
            &preview_heading,
            (
                u64::from(right_x + 6),
                42,
                u64::from(heading_w),
                u64::from(LINE_HEIGHT),
            ),
            &[],
            Vec::new(),
        ));
        let heading_draw = truncate_chars(&preview_heading, heading_max_chars);
        cmds.push(cmd_text(
            u64::from(right_x + 6),
            42,
            TEXT_ACCENT_COLOR,
            &heading_draw,
        ));
        if self.preview_path.is_some() {
            let open_x = u64::from(right_x + right_w.saturating_sub(58));
            push_button_widget(
                &mut nodes,
                &mut cmds,
                NODE_OPEN_FILE,
                "open_file",
                "Open",
                (open_x, 40, 54, 18),
                BTN_PRIMARY_BG_COLOR,
                TEXT_PRIMARY_COLOR,
            );
        }

        if self.preview_lines.is_empty() {
            let hint = truncate_chars("Click a file to preview.", preview_max_chars);
            cmds.push(cmd_text(
                u64::from(right_x + 6),
                66,
                TEXT_MUTED_COLOR,
                &hint,
            ));
        } else {
            for (idx, line) in self.preview_lines.iter().take(visible_preview).enumerate() {
                let line_y = 64 + (idx as u64) * u64::from(LINE_HEIGHT);
                let name = format!("preview_{idx}");
                nodes.push(semantic_node(
                    NODE_PREVIEW_BASE + idx as u64,
                    "paragraph",
                    &name,
                    line,
                    (
                        u64::from(right_x + 6),
                        line_y,
                        u64::from(preview_inner_w),
                        u64::from(LINE_HEIGHT),
                    ),
                    &[],
                    Vec::new(),
                ));
                if line_y + u64::from(LINE_HEIGHT) <= u64::from(split_y.saturating_sub(2))
                    && !line.is_empty()
                {
                    let drawn = truncate_chars(line, preview_max_chars);
                    cmds.push(cmd_text(
                        u64::from(right_x + 6),
                        line_y,
                        TEXT_PRIMARY_COLOR,
                        &drawn,
                    ));
                }
            }
        }

        // Bottom pane: RusticFS CoW snapshots.
        cmds.push(cmd_fill_rect(
            6,
            u64::from(bottom_y),
            u64::from(bottom_w),
            u64::from(bottom_h),
            PANE_BG_COLOR,
        ));
        cmds.push(cmd_border(
            6,
            u64::from(bottom_y),
            u64::from(bottom_w),
            u64::from(bottom_h),
            BORDER_COLOR,
        ));

        let status_w = bottom_w.saturating_sub(12).max(60);
        let status_y = u64::from(bottom_y.saturating_add(6));
        nodes.push(semantic_node(
            NODE_STATUS,
            "label",
            "status",
            &self.status,
            (12, status_y, u64::from(status_w), u64::from(LINE_HEIGHT)),
            &[],
            Vec::new(),
        ));
        let status_draw = truncate_chars(&self.status, (status_w / CHAR_WIDTH).max(8) as usize);
        cmds.push(cmd_text(12, status_y, TEXT_STATUS_COLOR, &status_draw));

        if snaps.is_empty() {
            let hint = truncate_chars(
                "No CoW snapshots yet. Click '+ Snap' to create one.",
                (status_w / CHAR_WIDTH).max(8) as usize,
            );
            cmds.push(cmd_text(12, status_y + 24, TEXT_MUTED_COLOR, &hint));
        } else {
            let col_w = bottom_w.saturating_sub(20) / 2;
            let btn_w = col_w.max(80);
            for (idx, snap) in snaps.iter().enumerate() {
                let col = (idx % 2) as u64;
                let row = (idx / 2) as u64;
                let bx = 12 + col * (u64::from(btn_w) + 8);
                let by = status_y + 22 + row * 28;
                let name = format!("rollback:{}", snap.name);
                let label = format!("Rollback: {}", snap.name);
                push_button_widget(
                    &mut nodes,
                    &mut cmds,
                    NODE_SNAP_BASE + idx as u64,
                    &name,
                    &label,
                    (bx, by, u64::from(btn_w), 24),
                    BTN_SNAP_BG_COLOR,
                    TEXT_PRIMARY_COLOR,
                );
            }
        }

        if let Some(menu) = self.context_menu {
            let is_archive = self
                .entries
                .get(menu.entry_idx)
                .is_some_and(|e| !e.is_dir && is_tar_gz_path(&e.name));
            let (arch_name, arch_label) = if is_archive {
                ("ctx_extract", "Extract here")
            } else {
                ("ctx_compress", "Compress (.tar.gz)")
            };
            cmds.push(cmd_fill_rect(
                menu.x,
                menu.y,
                CTX_MENU_W,
                CTX_MENU_H,
                CTX_MENU_BG_COLOR,
            ));
            cmds.push(cmd_border(
                menu.x,
                menu.y,
                CTX_MENU_W,
                CTX_MENU_H,
                TEXT_ACCENT_COLOR,
            ));
            let items: [(u64, &str, &str, u32); 5] = [
                (NODE_CTX_OPEN, "ctx_open", "Open", BTN_PRIMARY_BG_COLOR),
                (
                    NODE_CTX_COPY_PATH,
                    "ctx_copy_path",
                    "Copy Path",
                    ROW_BG_COLOR,
                ),
                (
                    NODE_CTX_DUPLICATE,
                    "ctx_duplicate",
                    "Duplicate",
                    ROW_BG_COLOR,
                ),
                (NODE_CTX_ARCHIVE, arch_name, arch_label, BADGE_PKG_COLOR),
                (NODE_CTX_DELETE, "ctx_delete", "Delete", CTX_DANGER_BG_COLOR),
            ];
            for (slot, (id, name, label, bg)) in items.into_iter().enumerate() {
                let by = menu.y + 4 + (slot as u64) * 24;
                push_button_widget(
                    &mut nodes,
                    &mut cmds,
                    id,
                    name,
                    label,
                    (menu.x + 4, by, CTX_MENU_W - 8, 22),
                    bg,
                    TEXT_PRIMARY_COLOR,
                );
            }
        }

        (nodes, cmds)
    }
}

fn is_tar_gz_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".tar.gz") || lower.ends_with(".tgz")
}

fn file_badge_color(entry: &DirRow) -> u32 {
    if entry.is_dir {
        return BADGE_DIR_COLOR;
    }
    let ext = entry.name.rsplit('.').next().unwrap_or("");
    if ext.eq_ignore_ascii_case("png")
        || ext.eq_ignore_ascii_case("jpg")
        || ext.eq_ignore_ascii_case("jpeg")
        || ext.eq_ignore_ascii_case("ppm")
        || ext.eq_ignore_ascii_case("svg")
    {
        BADGE_IMG_COLOR
    } else if ext.eq_ignore_ascii_case("wav") {
        BADGE_AUDIO_COLOR
    } else if is_tar_gz_path(&entry.name)
        || ext.eq_ignore_ascii_case("wasm")
        || ext.eq_ignore_ascii_case("rpkg")
    {
        BADGE_PKG_COLOR
    } else if ext.eq_ignore_ascii_case("txt")
        || ext.eq_ignore_ascii_case("md")
        || ext.eq_ignore_ascii_case("rs")
        || ext.eq_ignore_ascii_case("c")
        || ext.eq_ignore_ascii_case("cfg")
        || ext.eq_ignore_ascii_case("json")
        || ext.eq_ignore_ascii_case("html")
    {
        BADGE_CODE_COLOR
    } else {
        BADGE_BIN_COLOR
    }
}

/// Returns a human-readable media format label for paths handled by `/bin/viewer.elf`.
pub fn media_file_label(path: &str) -> Option<&'static str> {
    let ext = path.rsplit('.').next()?;
    if ext.eq_ignore_ascii_case("wav") {
        Some("WAV Audio")
    } else if ext.eq_ignore_ascii_case("png") {
        Some("PNG Image")
    } else if ext.eq_ignore_ascii_case("jpg") || ext.eq_ignore_ascii_case("jpeg") {
        Some("JPEG Image")
    } else if ext.eq_ignore_ascii_case("ppm") {
        Some("PPM Image")
    } else if ext.eq_ignore_ascii_case("svg") {
        Some("SVG Vector")
    } else {
        None
    }
}

/// Normalizes a guest directory path into a clean canonical absolute path.
pub fn normalize_dir_path(raw: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for segment in raw.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        String::from("/")
    } else {
        let mut out = String::new();
        for part in parts {
            out.push('/');
            out.push_str(part);
        }
        out
    }
}

/// Joins a canonical directory path `dir` and single child entry `name`.
pub fn join_path(dir: &str, name: &str) -> String {
    let base = normalize_dir_path(dir);
    let clean = name.trim_matches('/');
    if clean.is_empty() {
        base
    } else if base == "/" {
        format!("/{clean}")
    } else {
        format!("{base}/{clean}")
    }
}

/// Returns the parent directory of `dir` (with `"/"` mapping cleanly to `"/"`).
pub fn parent_path(dir: &str) -> String {
    let norm = normalize_dir_path(dir);
    if norm == "/" {
        return norm;
    }
    match norm.rfind('/') {
        Some(0) | None => String::from("/"),
        Some(idx) => String::from(&norm[..idx]),
    }
}

/// Parses a compositor `"resize"` event payload of the form `"<client_w>x<client_h>"`.
pub fn parse_size_arg(arg: &str) -> Option<(u32, u32)> {
    let (w_str, h_str) = arg.trim().split_once('x')?;
    let w = w_str.parse::<u32>().ok()?;
    let h = h_str.parse::<u32>().ok()?;
    if w < 32 || h < 32 {
        return None;
    }
    Some((w, h))
}

fn sanitize_display_line(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\r' => {}
            '\t' => out.push_str("  "),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = text.chars().count();
    if count <= max_chars {
        return String::from(text);
    }
    if max_chars <= 3 {
        return text.chars().take(max_chars).collect();
    }
    let mut out: String = text.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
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

#[allow(clippy::too_many_arguments)]
fn push_button_widget(
    nodes: &mut Vec<Value>,
    cmds: &mut Vec<Value>,
    id: u64,
    name: &str,
    label: &str,
    bounds: (u64, u64, u64, u64),
    bg: u32,
    fg: u32,
) {
    nodes.push(semantic_node(
        id,
        "button",
        name,
        label,
        bounds,
        &["focus", "click"],
        Vec::new(),
    ));
    cmds.push(cmd_fill_rect(bounds.0, bounds.1, bounds.2, bounds.3, bg));
    cmds.push(cmd_border(
        bounds.0,
        bounds.1,
        bounds.2,
        bounds.3,
        BORDER_COLOR,
    ));
    let max_chars = (bounds.2.saturating_sub(10) / u64::from(CHAR_WIDTH)).max(1) as usize;
    let drawn = truncate_chars(label, max_chars);
    let text_y = bounds.1 + bounds.3.saturating_sub(u64::from(LINE_HEIGHT)) / 2;
    cmds.push(cmd_text(bounds.0 + 6, text_y, fg, &drawn));
}

fn semantic_node(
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

fn cmd_border(x: u64, y: u64, w: u64, h: u64, color: u32) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from("border"))),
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

fn open_files_window(config: &FilesConfig, bus: &mut impl FilesBus) -> Result<u64, FilesFailure> {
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
    let resp = bus.call(&req).map_err(|err| FilesFailure {
        stage: "ui_open",
        reason: String::from(err.as_str()),
        exit_code: 2,
    })?;
    if let Err(err) = resp.status {
        return Err(FilesFailure {
            stage: "ui_open",
            reason: String::from(call_error_detail(&resp, err)),
            exit_code: 2,
        });
    }
    resp.payload
        .get("window_id")
        .and_then(Value::as_u64)
        .filter(|&id| id > 0)
        .ok_or_else(|| FilesFailure {
            stage: "ui_open",
            reason: String::from("missing_window_id"),
            exit_code: 2,
        })
}

enum ScenePushOutcome {
    Ok,
    WindowClosed,
}

fn push_files_scene(
    window_id: u64,
    state: &FilesState,
    bus: &mut impl FilesBus,
) -> Result<ScenePushOutcome, FilesFailure> {
    let (nodes, cmds) = state.encode_scene();
    let req = ui_request(
        "set_scene",
        vec![
            (String::from("window_id"), Value::U64(window_id)),
            (String::from("nodes"), Value::List(nodes)),
            (String::from("cmds"), Value::List(cmds)),
        ],
    );
    let resp = bus.call(&req).map_err(|err| FilesFailure {
        stage: "ui_scene",
        reason: String::from(err.as_str()),
        exit_code: 3,
    })?;
    if let Err(err) = resp.status {
        if err == RBusError::NotFound {
            return Ok(ScenePushOutcome::WindowClosed);
        }
        return Err(FilesFailure {
            stage: "ui_scene",
            reason: String::from(call_error_detail(&resp, err)),
            exit_code: 3,
        });
    }
    Ok(ScenePushOutcome::Ok)
}

fn close_files_window(window_id: u64, bus: &mut impl FilesBus) {
    let req = ui_request(
        "close",
        vec![(String::from("window_id"), Value::U64(window_id))],
    );
    let _ = bus.call(&req);
}

/// Runs the native graphical file manager and CoW snapshot event loop over `bus`.
pub fn execute(config: &FilesConfig, bus: &mut impl FilesBus) -> Result<FilesReport, FilesFailure> {
    let start_tick = bus.clock_ticks();
    let win_rect = Rect::new(
        i32::try_from(config.win_x).unwrap_or(0),
        i32::try_from(config.win_y).unwrap_or(0),
        u32::try_from(config.win_w).unwrap_or(DEFAULT_WIN_W as u32),
        u32::try_from(config.win_h).unwrap_or(DEFAULT_WIN_H as u32),
    );
    let client_rect = WindowChrome::client_rect(win_rect);
    let client_w = client_rect.w.max(160);
    let client_h = client_rect.h.max(140);

    let window_id = open_files_window(config, bus)?;
    let mut state = FilesState::new(
        config.title.clone(),
        config.path.clone(),
        client_w,
        client_h,
    );
    state.refresh_all(bus);

    match push_files_scene(window_id, &state, bus) {
        Ok(ScenePushOutcome::Ok) => {}
        Ok(ScenePushOutcome::WindowClosed) => {
            return Ok(FilesReport {
                window_id,
                events_handled: 0,
                cwd: String::from(state.cwd()),
                elapsed_ticks: bus.clock_ticks().saturating_sub(start_tick),
            });
        }
        Err(err) => {
            close_files_window(window_id, bus);
            return Err(err);
        }
    }

    let mut events_handled = 0usize;
    loop {
        if config.max_events > 0 && events_handled >= config.max_events {
            close_files_window(window_id, bus);
            break;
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
                close_files_window(window_id, bus);
                break;
            }
            close_files_window(window_id, bus);
            return Err(FilesFailure {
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

        let redraw = match action {
            "close" => {
                close_files_window(window_id, bus);
                break;
            }
            "resize" => {
                if let Some((new_w, new_h)) = parse_size_arg(arg) {
                    state.resize(new_w, new_h);
                    true
                } else {
                    false
                }
            }
            "click" => state.handle_click(node_id, bus),
            "context_menu" => state.handle_context_menu(node_id, arg),
            "clipboard_copy" => state.handle_copy(bus),
            "scroll" => arg
                .trim()
                .parse::<i32>()
                .ok()
                .is_some_and(|delta| state.handle_scroll(delta)),
            "shortcut" if arg == "ctrl+w" => {
                close_files_window(window_id, bus);
                break;
            }
            _ => false,
        };

        if redraw {
            match push_files_scene(window_id, &state, bus) {
                Ok(ScenePushOutcome::Ok) => {}
                Ok(ScenePushOutcome::WindowClosed) => {
                    close_files_window(window_id, bus);
                    break;
                }
                Err(err) => {
                    close_files_window(window_id, bus);
                    return Err(err);
                }
            }
        }
    }

    Ok(FilesReport {
        window_id,
        events_handled,
        cwd: String::from(state.cwd()),
        elapsed_ticks: bus.clock_ticks().saturating_sub(start_tick),
    })
}

#[cfg(test)]
mod tests {
    use alloc::collections::{BTreeMap, BTreeSet, VecDeque};

    use super::*;

    #[derive(Clone)]
    struct MockFsState {
        dirs: BTreeSet<String>,
        files: BTreeMap<String, Vec<u8>>,
    }

    enum MockStep {
        Event {
            node_id: u64,
            action: &'static str,
            arg: String,
        },
        MutateFile {
            path: String,
            data: Vec<u8>,
        },
    }

    struct MockFilesBus {
        fs: MockFsState,
        snaps: Vec<(String, u64, MockFsState)>,
        next_snap_id: u64,
        steps: VecDeque<MockStep>,
        scenes: Vec<(Vec<Value>, Vec<Value>)>,
        closed_windows: Vec<u64>,
        clipboard: String,
        poll_not_found_after_empty: bool,
        tick: u64,
    }

    impl MockFilesBus {
        fn new() -> Self {
            let mut dirs = BTreeSet::new();
            dirs.insert(String::from("/"));
            dirs.insert(String::from("/bin"));
            dirs.insert(String::from("/work"));

            let mut files = BTreeMap::new();
            files.insert(
                String::from("/readme.txt"),
                b"Root readme line 1\n".to_vec(),
            );
            files.insert(
                String::from("/work/welcome.txt"),
                b"Welcome to RusticOS!\nSecond line of text.\n".to_vec(),
            );
            files.insert(
                String::from("/bin/files.elf"),
                vec![0x7f, b'E', b'L', b'F', 0xFF, 0x00, 0x01, 0x02],
            );

            Self {
                fs: MockFsState { dirs, files },
                snaps: Vec::new(),
                next_snap_id: 1,
                steps: VecDeque::new(),
                scenes: Vec::new(),
                closed_windows: Vec::new(),
                clipboard: String::new(),
                poll_not_found_after_empty: false,
                tick: 50,
            }
        }

        fn push_click(&mut self, node_id: u64) {
            self.steps.push_back(MockStep::Event {
                node_id,
                action: "click",
                arg: String::new(),
            });
        }

        fn push_resize(&mut self, size: &str) {
            self.steps.push_back(MockStep::Event {
                node_id: 0,
                action: "resize",
                arg: String::from(size),
            });
        }

        fn push_close(&mut self) {
            self.steps.push_back(MockStep::Event {
                node_id: 0,
                action: "close",
                arg: String::new(),
            });
        }

        fn push_mutate(&mut self, path: &str, data: &[u8]) {
            self.steps.push_back(MockStep::MutateFile {
                path: String::from(path),
                data: data.to_vec(),
            });
        }

        fn last_nodes(&self) -> &[Value] {
            self.scenes.last().map_or(&[], |(n, _)| n.as_slice())
        }

        fn find_node_by_name<'a>(nodes: &'a [Value], name: &str) -> Option<&'a Value> {
            nodes
                .iter()
                .find(|n| n.get("name").and_then(Value::as_str) == Some(name))
        }

        fn dir_entries(&self, path: &str) -> Result<Vec<Value>, RBusError> {
            let norm = normalize_dir_path(path);
            if !self.fs.dirs.contains(&norm) {
                return Err(RBusError::NotFound);
            }
            let prefix = if norm == "/" {
                String::from("/")
            } else {
                format!("{norm}/")
            };
            let mut out = Vec::new();
            for dir in &self.fs.dirs {
                if dir == &norm {
                    continue;
                }
                if let Some(rest) = dir.strip_prefix(&prefix)
                    && !rest.is_empty()
                    && !rest.contains('/')
                {
                    out.push(Value::Map(vec![
                        (String::from("name"), Value::Str(String::from(rest))),
                        (String::from("ino"), Value::U64(1)),
                        (String::from("kind"), Value::Str(String::from("dir"))),
                        (String::from("size"), Value::U64(0)),
                    ]));
                }
            }
            for (fpath, data) in &self.fs.files {
                if let Some(rest) = fpath.strip_prefix(&prefix)
                    && !rest.is_empty()
                    && !rest.contains('/')
                {
                    out.push(Value::Map(vec![
                        (String::from("name"), Value::Str(String::from(rest))),
                        (String::from("ino"), Value::U64(2)),
                        (String::from("kind"), Value::Str(String::from("file"))),
                        (String::from("size"), Value::U64(data.len() as u64)),
                    ]));
                }
            }
            Ok(out)
        }
    }

    impl FilesBus for MockFilesBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            match (req.service.as_str(), req.action.as_str()) {
                ("ui", "open") => Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload: Value::Map(vec![(String::from("window_id"), Value::U64(11))]),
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
                    while let Some(step) = self.steps.pop_front() {
                        match step {
                            MockStep::MutateFile { path, data } => {
                                self.fs.files.insert(path, data);
                            }
                            MockStep::Event {
                                node_id,
                                action,
                                arg,
                            } => {
                                return Ok(CallResponse {
                                    status: Ok(()),
                                    new_version: None,
                                    payload: Value::Map(vec![
                                        (String::from("has_event"), Value::Bool(true)),
                                        (String::from("node_id"), Value::U64(node_id)),
                                        (String::from("action"), Value::Str(String::from(action))),
                                        (String::from("arg"), Value::Str(arg)),
                                    ]),
                                    audit_seq: 3,
                                });
                            }
                        }
                    }
                    if self.poll_not_found_after_empty {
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
                ("vfs", "write") => {
                    let path = String::from(req.arg("path").and_then(Value::as_str).unwrap_or(""));
                    let bytes = match req.arg("content") {
                        Some(Value::Str(s)) => s.as_bytes().to_vec(),
                        Some(Value::Bytes(b)) => b.clone(),
                        _ => Vec::new(),
                    };
                    self.fs.files.insert(path, bytes);
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: Some(1),
                        payload: Value::Map(vec![(String::from("ok"), Value::Bool(true))]),
                        audit_seq: 6,
                    })
                }
                ("vfs", "unlink") => {
                    let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                    if self.fs.files.remove(path).is_some() {
                        Ok(CallResponse {
                            status: Ok(()),
                            new_version: None,
                            payload: Value::Map(vec![(String::from("deleted"), Value::Bool(true))]),
                            audit_seq: 6,
                        })
                    } else {
                        Ok(CallResponse {
                            status: Err(RBusError::NotFound),
                            new_version: None,
                            payload: Value::Null,
                            audit_seq: 6,
                        })
                    }
                }
                ("vfs", "list") => {
                    let path = req.arg("path").and_then(Value::as_str).unwrap_or("/");
                    match self.dir_entries(path) {
                        Ok(entries) => Ok(CallResponse {
                            status: Ok(()),
                            new_version: None,
                            payload: Value::Map(vec![
                                (String::from("path"), Value::Str(String::from(path))),
                                (String::from("entries"), Value::List(entries)),
                            ]),
                            audit_seq: 5,
                        }),
                        Err(err) => Ok(CallResponse {
                            status: Err(err),
                            new_version: None,
                            payload: Value::Null,
                            audit_seq: 5,
                        }),
                    }
                }
                ("vfs", "read") => {
                    let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                    if let Some(bytes) = self.fs.files.get(path).cloned() {
                        let size = bytes.len() as u64;
                        let content = match String::from_utf8(bytes) {
                            Ok(s) => Value::Str(s),
                            Err(err) => Value::Bytes(err.into_bytes()),
                        };
                        Ok(CallResponse {
                            status: Ok(()),
                            new_version: Some(1),
                            payload: Value::Map(vec![
                                (String::from("path"), Value::Str(String::from(path))),
                                (String::from("content"), content),
                                (String::from("size"), Value::U64(size)),
                                (String::from("version"), Value::U64(1)),
                            ]),
                            audit_seq: 6,
                        })
                    } else {
                        Ok(CallResponse {
                            status: Err(RBusError::NotFound),
                            new_version: None,
                            payload: Value::Null,
                            audit_seq: 6,
                        })
                    }
                }
                ("vfs", "tar_create") => {
                    let archive = req.arg("path").and_then(Value::as_str).unwrap_or("");
                    self.fs
                        .files
                        .insert(String::from(archive), b"\x1f\x8b\x08mock-tgz".to_vec());
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: Some(1),
                        payload: Value::Map(vec![
                            (String::from("archive"), Value::Str(String::from(archive))),
                            (String::from("entries"), Value::U64(1)),
                            (String::from("bytes"), Value::U64(11)),
                        ]),
                        audit_seq: 6,
                    })
                }
                ("vfs", "tar_extract") => {
                    let dest = req.arg("path").and_then(Value::as_str).unwrap_or("/");
                    let extracted = join_path(dest, "extracted.txt");
                    self.fs.files.insert(extracted, b"restored".to_vec());
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("dest"), Value::Str(String::from(dest))),
                            (String::from("files"), Value::U64(1)),
                            (String::from("dirs"), Value::U64(0)),
                            (String::from("bytes"), Value::U64(8)),
                        ]),
                        audit_seq: 6,
                    })
                }
                ("snap", "list") => {
                    let items: Vec<Value> = self
                        .snaps
                        .iter()
                        .map(|(name, id, _)| {
                            Value::Map(vec![
                                (String::from("id"), Value::U64(*id)),
                                (String::from("name"), Value::Str(name.clone())),
                                (String::from("generation"), Value::U64(*id)),
                                (String::from("created_tick"), Value::U64(self.tick)),
                            ])
                        })
                        .collect();
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![(String::from("snapshots"), Value::List(items))]),
                        audit_seq: 7,
                    })
                }
                ("snap", "create") => {
                    let name = req.arg("name").and_then(Value::as_str).unwrap_or("");
                    if name.is_empty() || self.snaps.iter().any(|(n, _, _)| n == name) {
                        return Ok(CallResponse {
                            status: Err(RBusError::Invalid),
                            new_version: None,
                            payload: Value::Str(String::from("snapshot_exists")),
                            audit_seq: 8,
                        });
                    }
                    let id = self.next_snap_id;
                    self.next_snap_id += 1;
                    self.snaps.push((String::from(name), id, self.fs.clone()));
                    Ok(CallResponse {
                        status: Ok(()),
                        new_version: None,
                        payload: Value::Map(vec![
                            (String::from("name"), Value::Str(String::from(name))),
                            (String::from("id"), Value::U64(id)),
                            (String::from("generation"), Value::U64(id)),
                        ]),
                        audit_seq: 8,
                    })
                }
                ("snap", "rollback") => {
                    let name = req.arg("name").and_then(Value::as_str).unwrap_or("");
                    if let Some((_, _, saved)) = self.snaps.iter().find(|(n, _, _)| n == name) {
                        self.fs = saved.clone();
                        Ok(CallResponse {
                            status: Ok(()),
                            new_version: None,
                            payload: Value::Map(vec![
                                (String::from("name"), Value::Str(String::from(name))),
                                (String::from("rolled_back"), Value::Bool(true)),
                            ]),
                            audit_seq: 9,
                        })
                    } else {
                        Ok(CallResponse {
                            status: Err(RBusError::NotFound),
                            new_version: None,
                            payload: Value::Str(String::from("snapshot_not_found")),
                            audit_seq: 9,
                        })
                    }
                }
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
    fn parses_configs_and_normalizes_paths() {
        let def = FilesConfig::parse("").unwrap();
        assert_eq!(def, FilesConfig::default());
        assert_eq!(def.path, "/");
        assert_eq!(def.win_w, 620);
        assert_eq!(def.win_h, 440);

        let custom = FilesConfig::parse(
            "title=\"My Files\" path=/work/ win_x=24 win_y=392 win_w=590 win_h=360 max_events=8",
        )
        .unwrap();
        assert_eq!(custom.title, "My Files");
        assert_eq!(custom.path, "/work");
        assert_eq!(custom.win_x, 24);
        assert_eq!(custom.win_y, 392);
        assert_eq!(custom.win_w, 590);
        assert_eq!(custom.win_h, 360);
        assert_eq!(custom.max_events, 8);

        assert!(FilesConfig::parse("win_w=10").is_err());
        assert!(FilesConfig::parse("bogus=1").is_err());
        assert_eq!(join_path("/", "work"), "/work");
        assert_eq!(join_path("/work", "welcome.txt"), "/work/welcome.txt");
        assert_eq!(parent_path("/work/sub"), "/work");
        assert_eq!(parent_path("/work"), "/");
        assert_eq!(parent_path("/"), "/");
    }

    #[test]
    fn browses_directories_previews_text_and_binary_and_handles_up() {
        let mut bus = MockFilesBus::new();
        // Root `/` sorted order: [DIR] bin (100), [DIR] work (101), readme.txt (102).
        // 1. Click `/work` (101)
        bus.push_click(NODE_ENTRY_BASE + 1);
        // 2. Click `welcome.txt` (100 inside `/work`)
        bus.push_click(NODE_ENTRY_BASE);
        // 3. Click `[Up]` (10) -> returns to `/` and clears preview
        bus.push_click(NODE_UP);
        // 4. Click `/bin` (100)
        bus.push_click(NODE_ENTRY_BASE);
        // 5. Click `files.elf` (100 inside `/bin`) -> binary summary
        bus.push_click(NODE_ENTRY_BASE);
        // 6. Close cleanly
        bus.push_close();

        let report = execute(&FilesConfig::default(), &mut bus).unwrap();
        assert_eq!(report.window_id, 11);
        assert_eq!(report.cwd, "/bin");
        assert_eq!(bus.closed_windows, vec![11]);

        // Initial scene (index 0): `/` sorted dirs first (`bin`, `work`), then `readme.txt`.
        let init_nodes = &bus.scenes[0].0;
        assert_eq!(
            init_nodes
                .iter()
                .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_ENTRY_BASE))
                .and_then(|n| n.get("text").and_then(Value::as_str)),
            Some("[DIR] bin")
        );
        assert_eq!(
            init_nodes
                .iter()
                .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_ENTRY_BASE + 1))
                .and_then(|n| n.get("text").and_then(Value::as_str)),
            Some("[DIR] work")
        );
        assert_eq!(
            init_nodes
                .iter()
                .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_ENTRY_BASE + 2))
                .and_then(|n| n.get("text").and_then(Value::as_str)),
            Some("readme.txt (19 B)")
        );

        // After clicking `welcome.txt` (scene index 2): preview lines show UTF-8 text.
        let work_preview_nodes = &bus.scenes[2].0;
        assert_eq!(
            MockFilesBus::find_node_by_name(work_preview_nodes, "preview_0")
                .and_then(|n| n.get("text").and_then(Value::as_str)),
            Some("Welcome to RusticOS!")
        );
        assert_eq!(
            MockFilesBus::find_node_by_name(work_preview_nodes, "preview_1")
                .and_then(|n| n.get("text").and_then(Value::as_str)),
            Some("Second line of text.")
        );

        // After clicking `[Up]` (scene index 3): back at `/`, preview cleared.
        let up_nodes = &bus.scenes[3].0;
        assert_eq!(
            MockFilesBus::find_node_by_name(up_nodes, "path")
                .and_then(|n| n.get("text").and_then(Value::as_str)),
            Some("Path: /")
        );
        assert!(MockFilesBus::find_node_by_name(up_nodes, "preview_0").is_none());

        // Final scene: binary preview for `/bin/files.elf`.
        let bin_nodes = bus.last_nodes();
        assert_eq!(
            MockFilesBus::find_node_by_name(bin_nodes, "preview_0")
                .and_then(|n| n.get("text").and_then(Value::as_str)),
            Some("[binary file: 8 bytes]")
        );
    }

    #[test]
    fn creates_cow_snapshots_rolls_back_mutated_file_and_handles_resize_and_not_found() {
        let mut bus = MockFilesBus::new();
        // Enter `/work`, preview `welcome.txt`, create two snapshots (`gui-snap-1`, `gui-snap-2`).
        bus.push_click(NODE_ENTRY_BASE + 1);
        bus.push_click(NODE_ENTRY_BASE);
        bus.push_click(NODE_SNAP_CREATE);
        // Mutate `/work/welcome.txt` behind the scenes, then click Refresh to see mutated text.
        bus.push_mutate("/work/welcome.txt", b"mutated-m6\n");
        bus.push_click(NODE_REFRESH);
        // Click `+ Snap` again to verify unique naming avoids `gui-snap-1` collision.
        bus.push_click(NODE_SNAP_CREATE);
        // Click `rollback:gui-snap-1` (`NODE_SNAP_BASE + 0`) -> restores original text + preview!
        bus.push_click(NODE_SNAP_BASE);
        // Trigger live resize event.
        bus.push_resize("760x520");
        bus.push_close();

        let report = execute(&FilesConfig::default(), &mut bus).unwrap();
        assert_eq!(report.window_id, 11);
        assert_eq!(bus.closed_windows, vec![11]);

        // After Refresh (scene index 4): preview saw mutated content.
        let mutated_scene = &bus.scenes[4].0;
        assert_eq!(
            MockFilesBus::find_node_by_name(mutated_scene, "preview_0")
                .and_then(|n| n.get("text").and_then(Value::as_str)),
            Some("mutated-m6")
        );

        // After second `+ Snap` (scene index 5): both `gui-snap-1` and `gui-snap-2` exist.
        let two_snaps_scene = &bus.scenes[5].0;
        assert!(MockFilesBus::find_node_by_name(two_snaps_scene, "rollback:gui-snap-1").is_some());
        assert!(MockFilesBus::find_node_by_name(two_snaps_scene, "rollback:gui-snap-2").is_some());

        // After Rollback + Resize (final scene): preview restored & root bounds resized to 760x520.
        let final_nodes = bus.last_nodes();
        assert_eq!(
            MockFilesBus::find_node_by_name(final_nodes, "preview_0")
                .and_then(|n| n.get("text").and_then(Value::as_str)),
            Some("Welcome to RusticOS!")
        );
        assert_eq!(
            MockFilesBus::find_node_by_name(final_nodes, "status")
                .and_then(|n| n.get("text").and_then(Value::as_str)),
            Some("Rolled back to gui-snap-1")
        );
        assert_eq!(final_nodes[0].get("w").and_then(Value::as_u64), Some(760));
        assert_eq!(final_nodes[0].get("h").and_then(Value::as_u64), Some(520));
        assert_eq!(
            bus.fs.files.get("/work/welcome.txt").map(Vec::as_slice),
            Some(b"Welcome to RusticOS!\nSecond line of text.\n".as_slice())
        );

        // Clean exit when compositor reports NotFound on poll_event.
        let mut closed_bus = MockFilesBus::new();
        closed_bus.poll_not_found_after_empty = true;
        let report2 = execute(&FilesConfig::default(), &mut closed_bus).unwrap();
        assert_eq!(report2.events_handled, 0);
        assert_eq!(closed_bus.closed_windows, vec![11]);
    }

    #[test]
    fn right_click_context_menu_duplicates_copies_path_and_deletes_file() {
        let mut bus = MockFilesBus::new();
        // Enter `/work` -> contains `welcome.txt` at NODE_ENTRY_BASE.
        bus.push_click(NODE_ENTRY_BASE + 1);
        // Right-click `welcome.txt` -> click Duplicate -> creates `/work/welcome.txt.copy`.
        bus.steps.push_back(MockStep::Event {
            node_id: NODE_ENTRY_BASE,
            action: "context_menu",
            arg: String::from("40,70"),
        });
        bus.push_click(NODE_CTX_DUPLICATE);
        // Right-click `welcome.txt.copy` (index 1 sorted after `welcome.txt`) -> Copy Path.
        bus.steps.push_back(MockStep::Event {
            node_id: NODE_ENTRY_BASE + 1,
            action: "context_menu",
            arg: String::from("40,92"),
        });
        bus.push_click(NODE_CTX_COPY_PATH);
        // Right-click `welcome.txt.copy` -> Delete.
        bus.steps.push_back(MockStep::Event {
            node_id: NODE_ENTRY_BASE + 1,
            action: "context_menu",
            arg: String::from("40,92"),
        });
        bus.push_click(NODE_CTX_DELETE);
        // Ctrl+W closes cleanly.
        bus.steps.push_back(MockStep::Event {
            node_id: 0,
            action: "shortcut",
            arg: String::from("ctrl+w"),
        });

        let report = execute(&FilesConfig::default(), &mut bus).unwrap();
        assert_eq!(report.cwd, "/work");
        assert_eq!(bus.clipboard, "/work/welcome.txt.copy");
        assert!(bus.fs.files.contains_key("/work/welcome.txt"));
        assert!(!bus.fs.files.contains_key("/work/welcome.txt.copy"));
        assert_eq!(bus.closed_windows, vec![11]);
    }

    #[test]
    fn right_click_context_menu_compresses_and_extracts_tar_gz() {
        let mut bus = MockFilesBus::new();
        // Enter `/work` -> contains `welcome.txt` at NODE_ENTRY_BASE.
        bus.push_click(NODE_ENTRY_BASE + 1);
        // Right-click `welcome.txt` -> Compress (.tar.gz) -> creates `/work/welcome.txt.tar.gz`.
        bus.steps.push_back(MockStep::Event {
            node_id: NODE_ENTRY_BASE,
            action: "context_menu",
            arg: String::from("40,70"),
        });
        bus.push_click(NODE_CTX_ARCHIVE);
        // Right-click `welcome.txt.tar.gz` (index 1 sorted after `welcome.txt`) -> Extract here.
        bus.steps.push_back(MockStep::Event {
            node_id: NODE_ENTRY_BASE + 1,
            action: "context_menu",
            arg: String::from("40,92"),
        });
        bus.push_click(NODE_CTX_ARCHIVE);
        // Close cleanly.
        bus.steps.push_back(MockStep::Event {
            node_id: 0,
            action: "shortcut",
            arg: String::from("ctrl+w"),
        });

        let report = execute(&FilesConfig::default(), &mut bus).unwrap();
        assert_eq!(report.cwd, "/work");
        assert!(bus.fs.files.contains_key("/work/welcome.txt.tar.gz"));
        assert!(bus.fs.files.contains_key("/work/extracted.txt"));
    }
}
