// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` graphical file manager and `RusticFS` CoW snapshot state machine,
//! split-pane semantic scene builder, and interactive `RBus` event loop.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};
use rustic_sdk::ui_kit::{ShellThemeSnapshot, parse_shell_config, query_shell_config_request};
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
pub const NODE_PLACE_WORK: u64 = 19;
pub const NODE_PLACE_SNAPS: u64 = 20;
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
pub const BG_COLOR: u32 = 0xFF1B_1D21;
pub const TOOLBAR_BG_COLOR: u32 = 0xFF22_252A;
pub const PANE_BG_COLOR: u32 = 0xFF17_191C;
pub const BORDER_COLOR: u32 = 0xFF30_343A;
pub const BTN_BG_COLOR: u32 = 0xFF2C_3036;
pub const BTN_PRIMARY_BG_COLOR: u32 = 0xFF3B_7AD6;
pub const BTN_SNAP_BG_COLOR: u32 = 0xFF2B_66BF;
pub const ROW_BG_COLOR: u32 = 0xFF1F_2226;
pub const ROW_SELECTED_BG_COLOR: u32 = 0xFF26_3A55;
pub const TEXT_PRIMARY_COLOR: u32 = 0xFFE8_EAED;
pub const TEXT_MUTED_COLOR: u32 = 0xFF8A_919C;
pub const TEXT_DIR_COLOR: u32 = 0xFF60_A5FA;
pub const TEXT_ACCENT_COLOR: u32 = 0xFF38_BDF8;
pub const TEXT_STATUS_COLOR: u32 = 0xFF4A_DE80;
pub const CTX_MENU_BG_COLOR: u32 = 0xFF22_252A;
pub const CTX_DANGER_BG_COLOR: u32 = 0xFF99_1B1B;
pub const BADGE_DIR_COLOR: u32 = 0xFFF5_9E0B;
pub const BADGE_IMG_COLOR: u32 = 0xFFA8_55F7;
pub const BADGE_AUDIO_COLOR: u32 = 0xFF10_B981;
pub const BADGE_CODE_COLOR: u32 = 0xFF38_BDF8;
pub const BADGE_PKG_COLOR: u32 = 0xFFFB_923C;
pub const BADGE_BIN_COLOR: u32 = 0xFF94_A3B8;

const MIN_WIN_DIM: u64 = 48;
const TOOLBAR_HEIGHT: u32 = 44;
const SIDEBAR_WIDTH_WIDE: u32 = 164;
const SIDEBAR_WIDTH_COMPACT: u32 = 128;
const LINE_HEIGHT: u32 = 16;
const CHAR_WIDTH: u32 = 7;
const ROW_HEIGHT: u32 = 24;
const ROW_STRIDE: u32 = 26;
const MAX_VISIBLE_ENTRIES: usize = 20;
const THEME_POLL_INTERVAL: u32 = 24;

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

mod paths;
mod scene;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_compat;

use paths::{
    compat_file_badge, compat_launch_hint, compat_preview_action_line, is_macos_app_bundle,
    is_tar_gz_path, sanitize_display_line, tokenize_kv_args, uses_metadata_compat_preview,
};
pub use paths::{join_path, media_file_label, normalize_dir_path, parent_path, parse_size_arg};
use scene::push_files_scene;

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
pub(super) struct FilesContextMenu {
    pub(super) entry_idx: usize,
    pub(super) x: u64,
    pub(super) y: u64,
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
    theme: ShellThemeSnapshot,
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
            theme: ShellThemeSnapshot::default(),
        }
    }

    /// Returns the active Aurora Forge shell theme snapshot.
    pub fn theme(&self) -> &ShellThemeSnapshot {
        &self.theme
    }

    /// Queries `ui.shell_config` (with `session.status` theme fallback) for live Dark/Light/Accent sync.
    pub fn sync_theme(&mut self, bus: &mut impl FilesBus) -> bool {
        let mut next = ShellThemeSnapshot::default();
        let mut got_theme_from_shell = false;
        if let Ok(resp) = bus.call(&query_shell_config_request())
            && resp.status.is_ok()
        {
            got_theme_from_shell = resp.payload.get("theme").and_then(Value::as_str).is_some();
            next = parse_shell_config(&resp.payload);
        }
        if !got_theme_from_shell
            && let Ok(resp) = bus.call(&ui_request("theme", Vec::new()))
            && resp.status.is_ok()
            && let Some(theme) = resp.payload.get("theme").and_then(Value::as_str)
        {
            next.dark = !theme.eq_ignore_ascii_case("light");
            got_theme_from_shell = true;
        }
        if !got_theme_from_shell
            && let Ok(resp) = bus.call(&CallRequest {
                service: String::from("session"),
                action: String::from("status"),
                resource: String::from("service:session"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            })
            && resp.status.is_ok()
            && let Some(theme) = resp.payload.get("theme").and_then(Value::as_str)
        {
            next.dark = !theme.eq_ignore_ascii_case("light");
        }
        if next != self.theme {
            self.theme = next;
            true
        } else {
            false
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
        if let Some((badge, kind_label)) = compat_file_badge(full_path)
            && uses_metadata_compat_preview(badge)
        {
            let hint = compat_launch_hint(full_path).unwrap_or("Launch in isolated Darling prefix");
            let entry_info = self
                .entries
                .iter()
                .find(|e| join_path(&self.cwd, &e.name) == full_path)
                .map(|e| (e.is_dir, e.size));
            self.preview_path = Some(String::from(full_path));
            if badge == "[macOS]" && entry_info.is_some_and(|(is_dir, _)| is_dir) {
                self.preview_lines = vec![
                    format!("[{kind_label}: bundle directory]"),
                    format!("Click [Open] to {hint}"),
                ];
                self.status = format!("Selected {kind_label}");
                return;
            }
            let stat_req = CallRequest {
                service: String::from("vfs"),
                action: String::from("stat"),
                resource: String::from(full_path),
                args: vec![(String::from("path"), Value::Str(String::from(full_path)))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let stat_resp = bus.call(&stat_req).ok().filter(|r| r.status.is_ok());
            let stat_is_dir = stat_resp
                .as_ref()
                .and_then(|r| r.payload.get("kind").and_then(Value::as_str))
                .is_some_and(|k| k == "dir");
            if badge == "[macOS]" && stat_is_dir {
                self.preview_lines = vec![
                    format!("[{kind_label}: bundle directory]"),
                    format!("Click [Open] to {hint}"),
                ];
                self.status = format!("Selected {kind_label}");
            } else {
                let size = stat_resp
                    .as_ref()
                    .and_then(|r| r.payload.get("size").and_then(Value::as_u64))
                    .or_else(|| entry_info.map(|(_, s)| s))
                    .unwrap_or(0);
                self.preview_lines = vec![
                    format!("[{kind_label}: {size} bytes]"),
                    compat_preview_action_line(badge, hint),
                ];
                self.status = format!("Selected {kind_label} ({size} bytes)");
            }
            return;
        }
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

    pub(super) fn visible_snapshots(&self) -> &[SnapRow] {
        let start = self.snapshots.len().saturating_sub(MAX_VISIBLE_SNAPS);
        &self.snapshots[start..]
    }

    pub(super) fn sidebar_width(&self) -> u32 {
        if self.client_w >= 480 {
            SIDEBAR_WIDTH_WIDE
        } else if self.client_w >= 340 {
            SIDEBAR_WIDTH_COMPACT
        } else {
            0
        }
    }

    pub(super) fn split_metrics(&self) -> (u32, u32, u32, u32) {
        let sidebar_w = self.sidebar_width();
        let bottom_h = if self.client_h >= 280 {
            98
        } else {
            (self.client_h / 3).max(68)
        };
        let split_y = self.client_h.saturating_sub(bottom_h + 10).max(112);
        let main_x = sidebar_w.saturating_add(10);
        let main_w = self
            .client_w
            .saturating_sub(sidebar_w.saturating_add(20))
            .max(120);
        let avail_w = main_w.saturating_sub(10);
        let left_w = ((avail_w * 52) / 100)
            .max(110)
            .min(avail_w.saturating_sub(90).max(110));
        let right_x = main_x.saturating_add(left_w).saturating_add(10);
        let right_w = self
            .client_w
            .saturating_sub(right_x.saturating_add(10))
            .max(60);
        (split_y, left_w, right_x, right_w)
    }

    pub(super) fn max_visible_entries(&self) -> usize {
        let (split_y, _, _, _) = self.split_metrics();
        let rows_h = split_y.saturating_sub(TOOLBAR_HEIGHT + 44);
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
                    if entry.is_dir && !is_macos_app_bundle(&entry.name) {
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
                self.sync_theme(bus);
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
            NODE_PLACE_WORK => {
                self.cwd = String::from("/work");
                self.dir_scroll = 0;
                self.preview_path = None;
                self.preview_lines.clear();
                self.refresh_dir(bus);
                self.status = format!("Opened {}", self.cwd);
                true
            }
            NODE_PLACE_SNAPS => {
                self.refresh_snapshots(bus);
                self.status = format!("CoW Snapshots ({} available)", self.snapshots.len());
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
                if entry.is_dir && !is_macos_app_bundle(&entry.name) {
                    self.cwd = full_path;
                    self.preview_path = None;
                    self.preview_lines.clear();
                    self.refresh_dir(bus);
                    self.status = format!("Opened {}", self.cwd);
                } else if self.preview_path.as_deref() == Some(full_path.as_str()) {
                    // Second click (double-click) on selected file or .app bundle opens it in associated app!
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
}

pub(super) fn ui_request(action: &str, args: Vec<(String, Value)>) -> CallRequest {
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

pub(super) fn call_error_detail(resp: &CallResponse, fallback: RBusError) -> &str {
    if let Some(s) = resp.payload.as_str().filter(|s| !s.is_empty()) {
        return s;
    }
    resp.payload
        .get("error")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback.as_str())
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
    state.sync_theme(bus);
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
    let mut idle_polls = 0u32;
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
            idle_polls = idle_polls.saturating_add(1);
            if idle_polls >= THEME_POLL_INTERVAL {
                idle_polls = 0;
                if state.sync_theme(bus)
                    && matches!(
                        push_files_scene(window_id, &state, bus),
                        Ok(ScenePushOutcome::WindowClosed)
                    )
                {
                    close_files_window(window_id, bus);
                    break;
                }
            }
            bus.sleep_briefly();
            continue;
        }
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
