// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` graphical file manager and `RusticFS` CoW snapshot state machine,
//! split-pane semantic scene builder, and interactive `RBus` event loop.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};
use rustic_sdk::ui_kit::{
    ScrollState, ShellThemeSnapshot, TextFieldState, WIN_FLAG_UNIFIED_HEADER, parse_shell_config,
    query_shell_config_request,
};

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

/// Obsidian Slate surface palette (ARGB8888, lockstep with `ThemePalette::dark()`).
pub const BG_COLOR: u32 = 0xFF11_151E;
pub const TOOLBAR_BG_COLOR: u32 = 0xFF17_1C28;
pub const PANE_BG_COLOR: u32 = 0xFF0D_1017;
pub const BORDER_COLOR: u32 = 0xFF26_3042;
pub const BTN_BG_COLOR: u32 = 0xFF20_2736;
pub const BTN_PRIMARY_BG_COLOR: u32 = 0xFF3B_7AD6;
pub const BTN_SNAP_BG_COLOR: u32 = 0xFF2B_66BF;
pub const ROW_BG_COLOR: u32 = 0xFF14_1924;
pub const ROW_SELECTED_BG_COLOR: u32 = 0xFF26_3A55;
pub const TEXT_PRIMARY_COLOR: u32 = 0xFFF1_F5F9;
pub const TEXT_MUTED_COLOR: u32 = 0xFF83_90A6;
pub const TEXT_DIR_COLOR: u32 = 0xFF60_A5FA;
pub const TEXT_ACCENT_COLOR: u32 = 0xFF38_BDF8;
pub const TEXT_STATUS_COLOR: u32 = 0xFF4A_DE80;
pub const CTX_MENU_BG_COLOR: u32 = 0xFF20_2736;
pub const CTX_DANGER_BG_COLOR: u32 = 0xFF99_1B1B;
pub const BADGE_DIR_COLOR: u32 = 0xFFF5_9E0B;
pub const BADGE_IMG_COLOR: u32 = 0xFFA8_55F7;
pub const BADGE_AUDIO_COLOR: u32 = 0xFF10_B981;
pub const BADGE_CODE_COLOR: u32 = 0xFF38_BDF8;
pub const BADGE_PKG_COLOR: u32 = 0xFFFB_923C;
pub const BADGE_BIN_COLOR: u32 = 0xFF94_A3B8;

/// Minimum client width required to display the right-hand Preview split pane.
/// Below this threshold the File List expands cleanly to 100% of the main area.
pub const PREVIEW_MIN_CLIENT_W: u32 = 680;

const MIN_WIN_DIM: u64 = 48;
pub(super) const TOOLBAR_HEIGHT: u32 = 46;
const SIDEBAR_WIDTH_WIDE: u32 = 184;
const SIDEBAR_WIDTH_COMPACT: u32 = 128;
pub(super) const LINE_HEIGHT: u32 = 16;
const ROW_STRIDE: u32 = 36;
const THEME_POLL_INTERVAL: u32 = 120;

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

mod actions;
mod crud;
mod paths;
mod scene;
mod scene_v6;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_compat;
#[cfg(test)]
mod tests_v6;

pub use crud::{
    ActiveModal, FileClipboard, SortField, SortOrder, associated_app_for_path, breadcrumb_segments,
    format_file_size, sort_entries,
};
use paths::tokenize_kv_args;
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
    pub(super) title: String,
    pub(super) client_w: u32,
    pub(super) client_h: u32,
    pub(super) cwd: String,
    pub(super) entries: Vec<DirRow>,
    pub(super) dir_scroll: usize,
    pub(super) list_scroll: ScrollState,
    pub(super) selected_idx: Option<usize>,
    pub(super) preview_path: Option<String>,
    pub(super) preview_lines: Vec<String>,
    pub(super) snapshots: Vec<SnapRow>,
    pub(super) status: String,
    pub(super) context_menu: Option<FilesContextMenu>,
    pub(super) theme: ShellThemeSnapshot,
    pub(super) sort_field: SortField,
    pub(super) sort_order: SortOrder,
    pub(super) search_active: bool,
    pub(super) search_field: TextFieldState,
    pub(super) file_clipboard: Option<FileClipboard>,
    pub(super) active_modal: Option<ActiveModal>,
    pub(super) pending_focus_request: Option<u64>,
    pub(super) snaps_expanded: bool,
    pub(super) usb_mounted: bool,
}

impl FilesState {
    /// Creates a new file manager state rooted at `path` for a `client_w x client_h` client area.
    pub fn new(title: String, path: String, client_w: u32, client_h: u32) -> Self {
        let cwd = normalize_dir_path(&path);
        let cw = client_w.max(160);
        let ch = client_h.max(140);
        let mut state = Self {
            title,
            client_w: cw,
            client_h: ch,
            cwd,
            entries: Vec::new(),
            dir_scroll: 0,
            list_scroll: ScrollState::new(u64::from(cw), u64::from(ch)),
            selected_idx: None,
            preview_path: None,
            preview_lines: Vec::new(),
            snapshots: Vec::new(),
            status: String::from("RusticFS CoW · Ready"),
            context_menu: None,
            theme: ShellThemeSnapshot::default(),
            sort_field: SortField::Name,
            sort_order: SortOrder::Asc,
            search_active: false,
            search_field: TextFieldState::new("Filter files..."),
            file_clipboard: None,
            active_modal: None,
            pending_focus_request: None,
            snaps_expanded: false,
            usb_mounted: false,
        };
        state.sync_list_scroll_metrics();
        state
    }

    /// Marks whether a removable USB drive is mounted at `/mnt/usb` (used by tests and UI).
    pub fn set_usb_mounted(&mut self, mounted: bool) {
        self.usb_mounted = mounted;
    }

    /// Returns the active Aurora Forge shell theme snapshot.
    pub fn theme(&self) -> &ShellThemeSnapshot {
        &self.theme
    }

    /// Applies an explicit shell theme snapshot (used by host visual previews and tests).
    pub fn set_shell_theme(&mut self, snap: ShellThemeSnapshot) {
        self.theme = snap;
    }

    /// Seeds directory and preview rows directly without a live VFS bus (for host previews/tests).
    pub fn seed_preview_fixture(
        &mut self,
        entries: Vec<DirRow>,
        preview_path: Option<String>,
        preview_lines: Vec<String>,
    ) {
        self.entries = entries;
        self.preview_path = preview_path;
        self.preview_lines = preview_lines;
        self.sync_list_scroll_metrics();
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
        self.sync_list_scroll_metrics();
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
        sort_entries(&mut parsed, self.sort_field, self.sort_order);
        self.entries = parsed;
        if self.cwd.starts_with("/mnt/usb") {
            self.usb_mounted = true;
        }
        self.sync_list_scroll_metrics();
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
        self.sync_list_scroll_metrics();
    }

    pub(super) fn visible_snapshots(&self) -> &[SnapRow] {
        let start = self.snapshots.len().saturating_sub(MAX_VISIBLE_SNAPS);
        &self.snapshots[start..]
    }

    pub(super) fn sidebar_width(&self) -> u32 {
        if self.client_w >= 480 {
            SIDEBAR_WIDTH_WIDE
        } else if self.client_w >= 400 {
            SIDEBAR_WIDTH_COMPACT
        } else {
            0
        }
    }

    /// Returns `true` when the client area is wide enough for the split File List + Preview view.
    pub fn shows_preview_pane(&self) -> bool {
        self.client_w >= PREVIEW_MIN_CLIENT_W
    }

    pub(super) fn bottom_chrome_h(&self) -> u64 {
        if self.snaps_expanded || !self.snapshots.is_empty() {
            60
        } else {
            28
        }
    }

    pub(super) fn file_list_viewport_w(&self) -> u64 {
        let cw = u64::from(self.client_w);
        let sw = u64::from(self.sidebar_width());
        let main_w = cw.saturating_sub(sw).max(120);
        if self.shows_preview_pane() {
            ((main_w * 54) / 100)
                .max(200)
                .min(main_w.saturating_sub(180).max(200))
        } else {
            main_w
        }
    }

    pub(super) fn file_list_viewport_h(&self) -> u64 {
        let ch = u64::from(self.client_h);
        let header_and_cols = u64::from(TOOLBAR_HEIGHT) + 26;
        ch.saturating_sub(header_and_cols + self.bottom_chrome_h())
            .max(crud::V6_ROW_H)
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
            (String::from("flags"), Value::U64(WIN_FLAG_UNIFIED_HEADER)),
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
    // CSD unified-header windows (`WIN_FLAG_UNIFIED_HEADER`) inset client area by 1px per edge.
    let client_w = u32::try_from(config.win_w)
        .unwrap_or(DEFAULT_WIN_W as u32)
        .saturating_sub(2)
        .max(160);
    let client_h = u32::try_from(config.win_h)
        .unwrap_or(DEFAULT_WIN_H as u32)
        .saturating_sub(2)
        .max(140);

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

        let mut handled_any = false;
        let mut redraw = false;
        let mut should_close = false;
        let mut ipc_disconnected = false;
        let mut poll_failure: Option<FilesFailure> = None;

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
                poll_failure = Some(FilesFailure {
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
                    let _ = state.sync_theme(bus);
                    redraw = true;
                }
                "open_path" => {
                    if state.open_directory_path(arg, bus) {
                        redraw = true;
                    }
                }
                "resize" => {
                    if let Some((new_w, new_h)) = parse_size_arg(arg) {
                        state.resize(new_w, new_h);
                        redraw = true;
                    }
                }
                "click" => {
                    if state.handle_click_with_arg(node_id, arg, bus) {
                        redraw = true;
                    }
                }
                "double_click" => {
                    let handled_input = (state.active_modal.is_some()
                        || (state.search_active && node_id == crud::NODE_SEARCH_INPUT))
                        && state.handle_v6_event(node_id, "double_click", arg, bus);
                    if handled_input || state.handle_double_click(node_id, bus) {
                        redraw = true;
                    }
                }
                "window_blur" => {
                    if state.handle_window_blur() {
                        redraw = true;
                    }
                }
                "focus_changed" => {
                    if state.handle_focus_changed(arg) {
                        redraw = true;
                    }
                }
                "context_menu" => {
                    if state.handle_context_menu(node_id, arg) {
                        redraw = true;
                    }
                }
                "clipboard_copy" => {
                    let handled_input = (state.active_modal.is_some()
                        || (state.search_active && state.search_field.focused))
                        && state.handle_v6_event(node_id, "clipboard_copy", arg, bus);
                    if handled_input || state.handle_copy(bus) {
                        redraw = true;
                    }
                }
                "scroll" | "scroll_up" | "scroll_down" | "page_up" | "page_down" => {
                    if state.handle_scroll_action(action, arg) {
                        redraw = true;
                    }
                }
                "shortcut" if arg.eq_ignore_ascii_case("ctrl+w") => {
                    should_close = true;
                    break;
                }
                "shortcut" | "key" | "key_down" | "text" | "set_value" | "submit"
                | "triple_click" | "drag" | "clipboard_cut" | "clipboard_paste" | "paste"
                | "select_all"
                    if state.handle_v6_event(node_id, action, arg, bus) =>
                {
                    redraw = true;
                }
                _ => {}
            }
        }

        if let Some(err) = poll_failure {
            close_files_window(window_id, bus);
            return Err(err);
        }
        if ipc_disconnected {
            break;
        }
        if should_close {
            close_files_window(window_id, bus);
            break;
        }
        if redraw {
            match push_files_scene(window_id, &state, bus) {
                Ok(ScenePushOutcome::Ok) => {
                    state.pending_focus_request = None;
                }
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
        if handled_any {
            continue;
        }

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
    }

    Ok(FilesReport {
        window_id,
        events_handled,
        cwd: String::from(state.cwd()),
        elapsed_ticks: bus.clock_ticks().saturating_sub(start_tick),
    })
}
