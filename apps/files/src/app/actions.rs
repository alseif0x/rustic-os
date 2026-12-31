// SPDX-License-Identifier: Apache-2.0
//! File preview loading, CoW snapshot mutations, file/archive operations,
//! and interactive UI action handlers for [`FilesState`].

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, RBusError, Value};

use super::paths::{
    compat_file_badge, compat_launch_hint, compat_preview_action_line, is_macos_app_bundle,
    is_tar_gz_path, sanitize_display_line, uses_metadata_compat_preview,
};
use super::{
    CTX_MENU_H, CTX_MENU_W, FilesBus, FilesContextMenu, FilesState, MAX_PREVIEW_LINES,
    MAX_VISIBLE_SNAPS, NODE_CTX_ARCHIVE, NODE_CTX_COPY_PATH, NODE_CTX_DELETE, NODE_CTX_DUPLICATE,
    NODE_CTX_OPEN, NODE_ENTRY_BASE, NODE_HOME, NODE_OPEN_FILE, NODE_PLACE_SNAPS, NODE_PLACE_WORK,
    NODE_PREVIEW_BASE, NODE_REFRESH, NODE_SNAP_BASE, NODE_SNAP_CREATE, NODE_UP, NODE_USB,
    ROW_STRIDE, call_error_detail, join_path, media_file_label, parent_path, ui_request,
};

impl FilesState {
    pub(super) fn load_preview(&mut self, full_path: &str, bus: &mut impl FilesBus) {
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

    pub(super) fn open_file_in_app(&mut self, full_path: &str, bus: &mut impl FilesBus) {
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
                if let Some(app) = super::associated_app_for_path(full_path) {
                    self.status = format!("Opening {full_path} ({app})");
                } else {
                    self.status = format!("Opening {full_path}");
                }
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
        self.selected_idx = None;
        self.reset_list_scroll();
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
        self.sync_list_scroll_metrics();
        let step = (super::crud::V6_ROW_H * 2) as i64;
        let dy = if delta > 0 {
            -step
        } else if delta < 0 {
            step
        } else {
            return false;
        };
        let moved = self.list_scroll.scroll_by(dy);
        self.dir_scroll = (self.list_scroll.offset_y / super::crud::V6_ROW_H) as usize;
        moved
    }

    /// Handles compositor scroll actions (`"scroll"`, `"scroll_up"`, `"scroll_down"`, `"page_up"`, `"page_down"`).
    pub fn handle_scroll_action(&mut self, action: &str, arg: &str) -> bool {
        self.sync_list_scroll_metrics();
        let moved = self
            .list_scroll
            .handle_scroll_action(action, arg, super::crud::V6_ROW_H);
        self.dir_scroll = (self.list_scroll.offset_y / super::crud::V6_ROW_H) as usize;
        moved
    }

    /// Copies the currently selected file into the internal file clipboard (for `Ctrl+V`) and
    /// copies its path (or working directory) to the desktop clipboard.
    pub fn handle_copy(&mut self, bus: &mut impl FilesBus) -> bool {
        if let Some(idx) = self.selected_entry_idx()
            && let Some(entry) = self.entries.get(idx).cloned()
        {
            let full_path = join_path(&self.cwd, &entry.name);
            self.file_clipboard = Some(super::FileClipboard {
                path: full_path.clone(),
                name: entry.name,
                is_dir: entry.is_dir,
                is_cut: false,
            });
            self.copy_path_to_clipboard(&full_path, bus);
            return true;
        }
        let target = self
            .preview_path
            .clone()
            .unwrap_or_else(|| self.cwd.clone());
        self.copy_path_to_clipboard(&target, bus);
        true
    }

    /// Handles compositor `"window_blur"` by dismissing any active transient context menu.
    pub fn handle_window_blur(&mut self) -> bool {
        self.context_menu.take().is_some()
    }

    /// Handles compositor `"focus_changed"`; clearing focus (`"0"`) dismisses transient menus.
    pub fn handle_focus_changed(&mut self, arg: &str) -> bool {
        if arg.trim() == "0" {
            self.context_menu.take().is_some()
        } else {
            false
        }
    }

    /// Handles a real compositor `"double_click"` event on a file or directory entry row:
    /// directories are entered immediately and files/bundles are opened directly in their app.
    pub fn handle_double_click(&mut self, node_id: u64, bus: &mut impl FilesBus) -> bool {
        let dismissed_menu = self.context_menu.take().is_some();
        if (NODE_ENTRY_BASE..NODE_PREVIEW_BASE).contains(&node_id) {
            let idx = (node_id - NODE_ENTRY_BASE) as usize;
            let Some(entry) = self.entries.get(idx).cloned() else {
                return dismissed_menu;
            };
            let full_path = join_path(&self.cwd, &entry.name);
            if entry.is_dir && !is_macos_app_bundle(&entry.name) {
                self.cwd = full_path;
                self.dir_scroll = 0;
                self.preview_path = None;
                self.preview_lines.clear();
                self.refresh_dir(bus);
                self.status = format!("Opened {}", self.cwd);
            } else {
                self.open_file_in_app(&full_path, bus);
            }
            return true;
        }
        dismissed_menu
    }

    /// Handles a `"click"` semantic action on `node_id` with optional pointer arg.
    pub fn handle_click_with_arg(
        &mut self,
        node_id: u64,
        arg: &str,
        bus: &mut impl FilesBus,
    ) -> bool {
        if let Some(handled) = self.handle_v6_click(node_id, arg, bus) {
            return handled;
        }
        self.handle_click(node_id, bus)
    }

    /// Handles a `"click"` semantic action on `node_id`. Returns `true` when state/scene changed.
    pub fn handle_click(&mut self, node_id: u64, bus: &mut impl FilesBus) -> bool {
        if let Some(handled) = self.handle_v6_click(node_id, "", bus) {
            return handled;
        }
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
                self.selected_idx = None;
                self.reset_list_scroll();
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
                self.selected_idx = None;
                self.reset_list_scroll();
                self.preview_path = None;
                self.preview_lines.clear();
                self.refresh_dir(bus);
                self.status = format!("Opened {}", self.cwd);
                true
            }
            NODE_PLACE_SNAPS => {
                self.snaps_expanded = !self.snaps_expanded;
                self.refresh_snapshots(bus);
                self.status = format!("CoW Snapshots ({} available)", self.snapshots.len());
                true
            }
            NODE_USB => {
                self.cwd = String::from("/mnt/usb");
                self.selected_idx = None;
                self.reset_list_scroll();
                self.preview_path = None;
                self.preview_lines.clear();
                self.refresh_dir(bus);
                if self.entries.is_empty() && self.status.starts_with("List error:") {
                    self.usb_mounted = false;
                    self.status = String::from("No USB drive mounted at /mnt/usb");
                } else {
                    self.usb_mounted = true;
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
                self.selected_idx = Some(idx);
                let full_path = join_path(&self.cwd, &entry.name);
                if entry.is_dir && !is_macos_app_bundle(&entry.name) {
                    self.cwd = full_path;
                    self.selected_idx = None;
                    self.reset_list_scroll();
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
