// SPDX-License-Identifier: Apache-2.0
//! Daily-driver file operations, breadcrumbs, live search, sorting, clipboard
//! copy/cut/paste, modal dialogs, and USB safe eject for RusticOS Files v6.

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, RBusError, Value};
use rustic_sdk::ui_kit::{TextFieldOutcome, TextFieldState};

use super::paths::is_macos_app_bundle;
use super::{
    DirRow, FilesBus, FilesState, call_error_detail, join_path, normalize_dir_path, parent_path,
    ui_request,
};

/// Internal v6 semantic node IDs (kept `pub(super)` inside `crud.rs` so the 19
/// `#366` audited `pub const NODE_*` constants in `app/mod.rs` stay exact).
pub(super) const NODE_CRUMB_BASE: u64 = 40;
pub(super) const NODE_CRUMB_END: u64 = 64;
pub(super) const NODE_SEARCH_TOGGLE: u64 = 65;
pub(super) const NODE_SEARCH_INPUT: u64 = 66;
pub(super) const NODE_SORT_CYCLE: u64 = 67;
pub(super) const NODE_NEW_FOLDER: u64 = 68;
pub(super) const NODE_NEW_FILE: u64 = 69;
pub(super) const NODE_USB_EJECT: u64 = 70;
pub(super) const NODE_SNAP_TOGGLE: u64 = 71;
pub(super) const NODE_PLACE_DOCS: u64 = 72;
pub(super) const NODE_PLACE_DOWNLOADS: u64 = 73;
pub(super) const NODE_MODAL_INPUT: u64 = 74;
pub(super) const NODE_MODAL_CONFIRM: u64 = 75;
pub(super) const NODE_MODAL_CANCEL: u64 = 76;

pub(super) const NODE_CTX_RENAME: u64 = 905;
pub(super) const NODE_CTX_COPY: u64 = 906;
pub(super) const NODE_CTX_CUT: u64 = 907;
pub(super) const NODE_CTX_PASTE: u64 = 908;

/// Row height in logical `dp` for the v6 scrollable file list.
pub(super) const V6_ROW_H: u64 = 36;

/// Active sort column for directory listings (directories always sort before files).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum SortField {
    #[default]
    Name,
    Size,
    Type,
}

/// Active sort direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum SortOrder {
    #[default]
    Asc,
    Desc,
}

/// Internal file copy/cut clipboard holding the source entry for `Ctrl+C`/`Ctrl+X`/`Ctrl+V`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileClipboard {
    pub path: String,
    pub name: String,
    pub is_dir: bool,
    pub is_cut: bool,
}

/// Active modal dialog overlay in RusticOS Files v6.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActiveModal {
    NewFolder(TextFieldState),
    NewFile(TextFieldState),
    Rename {
        target_idx: usize,
        original_name: String,
        field: TextFieldState,
    },
    ConfirmDelete {
        target_idx: usize,
        full_path: String,
        name: String,
        is_dir: bool,
    },
}

/// Formats a byte count into a clean human-readable string (`0 B`, `4.7 KiB`, `1.2 MiB`).
pub fn format_file_size(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * 1024 * 1024;
    if bytes < KIB {
        format!("{bytes} B")
    } else if bytes < MIB {
        let tenths = (bytes.saturating_mul(10) + KIB / 2) / KIB;
        format!("{}.{} KiB", tenths / 10, tenths % 10)
    } else if bytes < GIB {
        let tenths = (bytes.saturating_mul(10) + MIB / 2) / MIB;
        format!("{}.{} MiB", tenths / 10, tenths % 10)
    } else {
        let tenths = (bytes.saturating_mul(10) + GIB / 2) / GIB;
        format!("{}.{} GiB", tenths / 10, tenths % 10)
    }
}

/// Maps a file extension to its default RusticOS associated desktop application.
pub fn associated_app_for_path(path: &str) -> Option<&'static str> {
    let base = path.trim().rsplit(['/', '\\']).next().unwrap_or("");
    let (_, ext) = base.rsplit_once('.')?;
    if ext.eq_ignore_ascii_case("rs")
        || ext.eq_ignore_ascii_case("txt")
        || ext.eq_ignore_ascii_case("md")
        || ext.eq_ignore_ascii_case("toml")
        || ext.eq_ignore_ascii_case("json")
        || ext.eq_ignore_ascii_case("cfg")
        || ext.eq_ignore_ascii_case("c")
        || ext.eq_ignore_ascii_case("h")
        || ext.eq_ignore_ascii_case("py")
        || ext.eq_ignore_ascii_case("js")
        || ext.eq_ignore_ascii_case("html")
        || ext.eq_ignore_ascii_case("css")
        || ext.eq_ignore_ascii_case("sh")
    {
        Some("editor-gui")
    } else if ext.eq_ignore_ascii_case("png")
        || ext.eq_ignore_ascii_case("bmp")
        || ext.eq_ignore_ascii_case("ppm")
        || ext.eq_ignore_ascii_case("jpg")
        || ext.eq_ignore_ascii_case("jpeg")
        || ext.eq_ignore_ascii_case("svg")
        || ext.eq_ignore_ascii_case("wav")
    {
        Some("viewer")
    } else if ext.eq_ignore_ascii_case("rpkg") {
        Some("store")
    } else if ext.eq_ignore_ascii_case("elf") {
        Some("launch")
    } else {
        None
    }
}

/// Splits a canonical absolute directory path into clickable `(label, full_path)` breadcrumb
/// segments (always starting with `("/", "/")`).
pub fn breadcrumb_segments(cwd: &str) -> Vec<(String, String)> {
    let norm = normalize_dir_path(cwd);
    let mut segs = vec![(String::from("/"), String::from("/"))];
    if norm == "/" {
        return segs;
    }
    let mut acc = String::new();
    for part in norm.split('/').filter(|s| !s.is_empty()) {
        acc.push('/');
        acc.push_str(part);
        segs.push((String::from(part), acc.clone()));
    }
    segs
}

fn entry_ext_key(entry: &DirRow) -> String {
    if entry.is_dir {
        return String::new();
    }
    entry
        .name
        .rsplit_once('.')
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default()
}

/// Sorts directory entries with folders always first, then by `(field, order)`.
pub fn sort_entries(entries: &mut [DirRow], field: SortField, order: SortOrder) {
    entries.sort_by(|a, b| {
        b.is_dir.cmp(&a.is_dir).then_with(|| {
            let ord = match field {
                SortField::Name => a.name.cmp(&b.name),
                SortField::Size => a.size.cmp(&b.size).then_with(|| a.name.cmp(&b.name)),
                SortField::Type => entry_ext_key(a)
                    .cmp(&entry_ext_key(b))
                    .then_with(|| a.name.cmp(&b.name)),
            };
            match order {
                SortOrder::Asc => ord,
                SortOrder::Desc => ord.reverse(),
            }
        })
    });
}

pub(super) fn sort_short_label(field: SortField) -> &'static str {
    match field {
        SortField::Name => "Name",
        SortField::Size => "Size",
        SortField::Type => "Type",
    }
}

pub(super) fn is_valid_entry_name(name: &str) -> bool {
    let trimmed = name.trim();
    !trimmed.is_empty()
        && trimmed != "."
        && trimmed != ".."
        && !trimmed.contains('/')
        && !trimmed.contains('\\')
        && !trimmed.chars().any(char::is_control)
}

pub(super) fn contains_ascii_ci(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.len() > h.len() {
        return false;
    }
    h.windows(n.len())
        .any(|w| w.iter().zip(n).all(|(a, b)| a.eq_ignore_ascii_case(b)))
}

fn vfs_call(action: &str, resource: &str, args: Vec<(String, Value)>) -> CallRequest {
    CallRequest {
        service: String::from("vfs"),
        action: String::from(action),
        resource: String::from(resource),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

impl FilesState {
    /// Returns the active sort column and direction.
    pub fn sort_mode(&self) -> (SortField, SortOrder) {
        (self.sort_field, self.sort_order)
    }

    /// Returns the active internal copy/cut file clipboard, if any.
    pub fn file_clipboard(&self) -> Option<&FileClipboard> {
        self.file_clipboard.as_ref()
    }

    /// Returns the active modal dialog, if any.
    pub fn active_modal(&self) -> Option<&ActiveModal> {
        self.active_modal.as_ref()
    }

    /// Returns whether live search filter mode is active.
    pub fn search_active(&self) -> bool {
        self.search_active
    }

    /// Returns the live search query string.
    pub fn search_query(&self) -> &str {
        &self.search_field.text
    }

    /// Returns whether `/mnt/usb` is currently known to be mounted.
    pub fn usb_mounted(&self) -> bool {
        self.usb_mounted
    }

    /// Returns the indices into `self.entries` matching the active live search query.
    pub fn filtered_entry_indices(&self) -> Vec<usize> {
        if !self.search_active || self.search_field.text.trim().is_empty() {
            return (0..self.entries.len()).collect();
        }
        let needle = self.search_field.text.trim();
        self.entries
            .iter()
            .enumerate()
            .filter_map(|(idx, e)| contains_ascii_ci(&e.name, needle).then_some(idx))
            .collect()
    }

    /// Returns the currently selected entry index in `self.entries`, falling back to `preview_path`.
    pub fn selected_entry_idx(&self) -> Option<usize> {
        if let Some(idx) = self.selected_idx
            && idx < self.entries.len()
        {
            return Some(idx);
        }
        let preview = self.preview_path.as_deref()?;
        self.entries
            .iter()
            .position(|e| join_path(&self.cwd, &e.name) == preview)
    }

    /// Re-sorts `self.entries` according to `(self.sort_field, self.sort_order)`.
    pub(super) fn apply_sort(&mut self) {
        let prev_name = self
            .selected_entry_idx()
            .and_then(|i| self.entries.get(i))
            .map(|e| e.name.clone());
        sort_entries(&mut self.entries, self.sort_field, self.sort_order);
        if let Some(name) = prev_name {
            self.selected_idx = self.entries.iter().position(|e| e.name == name);
        }
    }

    /// Cycles sort mode across `Name (Asc/Desc)` -> `Size (Desc/Asc)` -> `Type (Asc/Desc)`.
    pub fn cycle_sort(&mut self) {
        (self.sort_field, self.sort_order) = match (self.sort_field, self.sort_order) {
            (SortField::Name, SortOrder::Asc) => (SortField::Name, SortOrder::Desc),
            (SortField::Name, SortOrder::Desc) => (SortField::Size, SortOrder::Desc),
            (SortField::Size, SortOrder::Desc) => (SortField::Size, SortOrder::Asc),
            (SortField::Size, SortOrder::Asc) => (SortField::Type, SortOrder::Asc),
            (SortField::Type, SortOrder::Asc) => (SortField::Type, SortOrder::Desc),
            (SortField::Type, SortOrder::Desc) => (SortField::Name, SortOrder::Asc),
        };
        self.apply_sort();
        self.reset_list_scroll();
        let dir_lbl = if self.sort_order == SortOrder::Asc {
            "asc"
        } else {
            "desc"
        };
        self.status = format!(
            "Sorted by {} ({dir_lbl})",
            sort_short_label(self.sort_field)
        );
    }

    /// Resets both pixel scroll state and legacy row offset to the top of the list.
    pub(super) fn reset_list_scroll(&mut self) {
        self.dir_scroll = 0;
        self.list_scroll.offset_y = 0;
    }

    /// Synchronizes `self.list_scroll` metrics against the current filtered item count and viewport.
    pub(super) fn sync_list_scroll_metrics(&mut self) {
        let count = self.filtered_entry_indices().len() as u64;
        let content_h = count.saturating_mul(V6_ROW_H);
        let vp_h = self.file_list_viewport_h();
        let vp_w = self.file_list_viewport_w();
        self.list_scroll.set_metrics(vp_w, content_h, vp_w, vp_h);
        self.dir_scroll = (self.list_scroll.offset_y / V6_ROW_H) as usize;
    }

    /// Toggles inline search filter (`Ctrl+F`).
    pub fn toggle_search(&mut self) {
        if self.search_active {
            self.search_active = false;
            self.search_field.set_text("");
            self.search_field.focused = false;
            self.pending_focus_request = None;
            self.reset_list_scroll();
        } else {
            self.search_active = true;
            self.search_field.focused = true;
            self.pending_focus_request = Some(NODE_SEARCH_INPUT);
            self.context_menu = None;
            self.active_modal = None;
            self.reset_list_scroll();
        }
    }

    /// Clears and closes active live search (`Escape`).
    pub fn close_search(&mut self) -> bool {
        if !self.search_active && self.search_field.text.is_empty() {
            return false;
        }
        self.search_active = false;
        self.search_field.set_text("");
        self.search_field.focused = false;
        self.pending_focus_request = None;
        self.reset_list_scroll();
        true
    }

    /// Opens the New Folder creation modal (`Ctrl+Shift+N` or `+` button).
    pub fn open_new_folder_modal(&mut self) {
        let mut field = TextFieldState::new("Folder name");
        field.focused = true;
        self.context_menu = None;
        self.search_field.focused = false;
        self.active_modal = Some(ActiveModal::NewFolder(field));
        self.pending_focus_request = Some(NODE_MODAL_INPUT);
    }

    /// Opens the New File creation modal (`Ctrl+N`).
    pub fn open_new_file_modal(&mut self) {
        let mut field = TextFieldState::new("File name");
        field.focused = true;
        self.context_menu = None;
        self.search_field.focused = false;
        self.active_modal = Some(ActiveModal::NewFile(field));
        self.pending_focus_request = Some(NODE_MODAL_INPUT);
    }

    /// Opens the Inline Rename modal (`F2` or Context Menu -> Rename) pre-filled with entry name.
    pub fn open_rename_modal(&mut self, idx: usize) -> bool {
        let Some(entry) = self.entries.get(idx) else {
            return false;
        };
        let mut field = TextFieldState::with_text(&entry.name, "New name");
        field.focused = true;
        field.select_all();
        self.context_menu = None;
        self.search_field.focused = false;
        self.active_modal = Some(ActiveModal::Rename {
            target_idx: idx,
            original_name: entry.name.clone(),
            field,
        });
        self.pending_focus_request = Some(NODE_MODAL_INPUT);
        true
    }

    /// Opens the permanent-delete confirmation `ModalDialog` (`Delete` key).
    pub fn open_delete_modal(&mut self, idx: usize) -> bool {
        let Some(entry) = self.entries.get(idx) else {
            return false;
        };
        let full_path = join_path(&self.cwd, &entry.name);
        self.context_menu = None;
        self.search_field.focused = false;
        self.active_modal = Some(ActiveModal::ConfirmDelete {
            target_idx: idx,
            full_path,
            name: entry.name.clone(),
            is_dir: entry.is_dir,
        });
        true
    }

    /// Navigates directly to canonical directory `dir`, resetting preview and scroll.
    pub fn navigate_to_dir(&mut self, dir: &str, bus: &mut impl FilesBus) {
        self.cwd = normalize_dir_path(dir);
        self.selected_idx = None;
        self.preview_path = None;
        self.preview_lines.clear();
        self.reset_list_scroll();
        self.refresh_dir(bus);
        if !self.status.starts_with("List error:") {
            self.status = format!("Opened {}", self.cwd);
        }
    }

    /// Navigates to a user quick place (`Documents` or `Downloads`), creating/falling back cleanly.
    pub(super) fn navigate_quick_place(&mut self, folder: &str, bus: &mut impl FilesBus) {
        let home = self.resolve_user_home(bus);
        let candidate = join_path(&home, folder);
        self.cwd = candidate;
        self.selected_idx = None;
        self.preview_path = None;
        self.preview_lines.clear();
        self.reset_list_scroll();
        self.refresh_dir(bus);
        if self.status.starts_with("List error:") {
            // Fall back cleanly to `/<folder>` or user home if the subfolder doesn't exist yet.
            let root_candidate = format!("/{}", folder.to_ascii_lowercase());
            self.cwd = root_candidate;
            self.refresh_dir(bus);
            if self.status.starts_with("List error:") {
                self.cwd = home;
                self.refresh_dir(bus);
            }
        }
        if !self.status.starts_with("List error:") {
            self.status = format!("Opened {}", self.cwd);
        }
    }

    pub(super) fn resolve_user_home(&self, bus: &mut impl FilesBus) -> String {
        bus.call(&CallRequest {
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
        .unwrap_or_else(|| String::from("/work"))
    }

    /// Copies entry `idx` into the internal file clipboard and system clipboard (`Ctrl+C`).
    pub fn copy_entry_to_clipboard(
        &mut self,
        idx: usize,
        is_cut: bool,
        bus: &mut impl FilesBus,
    ) -> bool {
        let Some(entry) = self.entries.get(idx).cloned() else {
            return false;
        };
        let full_path = join_path(&self.cwd, &entry.name);
        self.file_clipboard = Some(FileClipboard {
            path: full_path.clone(),
            name: entry.name.clone(),
            is_dir: entry.is_dir,
            is_cut,
        });
        let _ = bus.call(&ui_request(
            "clipboard_set",
            vec![(String::from("text"), Value::Str(full_path))],
        ));
        self.status = if is_cut {
            format!("Cut {} (Ctrl+V to move)", entry.name)
        } else {
            format!("Copied {} (Ctrl+V to paste)", entry.name)
        };
        true
    }

    /// Pastes the file/folder in `self.file_clipboard` into `self.cwd` (`Ctrl+V`).
    pub fn paste_from_clipboard(&mut self, bus: &mut impl FilesBus) -> bool {
        let Some(clip) = self.file_clipboard.clone() else {
            self.status = String::from("File clipboard is empty");
            return true;
        };
        let mut dest_name = clip.name.clone();
        let mut dest_path = join_path(&self.cwd, &dest_name);
        if dest_path == clip.path {
            if clip.is_cut {
                self.file_clipboard = None;
                self.status = String::from("Already in destination directory");
                return true;
            }
            dest_name = format!("{}.copy", clip.name);
            let mut suffix = 2u32;
            while self.entries.iter().any(|e| e.name == dest_name) && suffix < 100 {
                dest_name = format!("{}.copy{suffix}", clip.name);
                suffix += 1;
            }
            dest_path = join_path(&self.cwd, &dest_name);
        }

        if clip.is_cut {
            if self.rename_or_fallback(&clip.path, &dest_path, clip.is_dir, bus) {
                if self.preview_path.as_deref() == Some(clip.path.as_str()) {
                    self.preview_path = Some(dest_path);
                }
                self.file_clipboard = None;
                self.refresh_dir(bus);
                self.status = format!("Moved {} -> {}", clip.name, self.cwd);
            }
            return true;
        }

        if clip.is_dir {
            let req = vfs_call(
                "mkdir",
                &dest_path,
                vec![(String::from("path"), Value::Str(dest_path.clone()))],
            );
            match bus.call(&req) {
                Ok(resp) if resp.status.is_ok() => {
                    self.refresh_dir(bus);
                    self.status = format!("Pasted folder {dest_name}");
                }
                Ok(resp) => {
                    let detail =
                        call_error_detail(&resp, resp.status.err().unwrap_or(RBusError::Denied));
                    self.status = format!("Paste error: {detail}");
                }
                Err(err) => self.status = format!("Paste error: {err}"),
            }
            return true;
        }

        let read_req = vfs_call(
            "read",
            &clip.path,
            vec![(String::from("path"), Value::Str(clip.path.clone()))],
        );
        let content = match bus.call(&read_req) {
            Ok(resp) if resp.status.is_ok() => resp
                .payload
                .get("content")
                .cloned()
                .unwrap_or_else(|| Value::Str(String::new())),
            Ok(resp) => {
                let detail =
                    call_error_detail(&resp, resp.status.err().unwrap_or(RBusError::NotFound));
                self.status = format!("Paste read error: {detail}");
                return true;
            }
            Err(err) => {
                self.status = format!("Paste read error: {err}");
                return true;
            }
        };
        let write_req = vfs_call(
            "write",
            &dest_path,
            vec![
                (String::from("path"), Value::Str(dest_path.clone())),
                (String::from("content"), content),
            ],
        );
        match bus.call(&write_req) {
            Ok(resp) if resp.status.is_ok() => {
                self.refresh_dir(bus);
                self.selected_idx = self.entries.iter().position(|e| e.name == dest_name);
                self.status = format!("Pasted {dest_name}");
            }
            Ok(resp) => {
                let detail =
                    call_error_detail(&resp, resp.status.err().unwrap_or(RBusError::Denied));
                self.status = format!("Paste write error: {detail}");
            }
            Err(err) => self.status = format!("Paste write error: {err}"),
        }
        true
    }

    fn rename_or_fallback(
        &mut self,
        src_path: &str,
        dest_path: &str,
        is_dir: bool,
        bus: &mut impl FilesBus,
    ) -> bool {
        let req = vfs_call(
            "rename",
            src_path,
            vec![
                (String::from("path"), Value::Str(String::from(src_path))),
                (String::from("dest"), Value::Str(String::from(dest_path))),
            ],
        );
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => true,
            Ok(resp) => {
                let err = resp.status.err().unwrap_or(RBusError::Denied);
                if !is_dir && matches!(err, RBusError::Unsupported | RBusError::NotFound) {
                    return self.copy_then_unlink_fallback(src_path, dest_path, bus);
                }
                let detail = call_error_detail(&resp, err);
                self.status = format!("Rename error: {detail}");
                false
            }
            Err(RBusError::Unsupported | RBusError::NotFound) if !is_dir => {
                self.copy_then_unlink_fallback(src_path, dest_path, bus)
            }
            Err(err) => {
                self.status = format!("Rename error: {err}");
                false
            }
        }
    }

    fn copy_then_unlink_fallback(
        &mut self,
        src_path: &str,
        dest_path: &str,
        bus: &mut impl FilesBus,
    ) -> bool {
        let read_req = vfs_call(
            "read",
            src_path,
            vec![(String::from("path"), Value::Str(String::from(src_path)))],
        );
        let content = match bus.call(&read_req) {
            Ok(resp) if resp.status.is_ok() => resp
                .payload
                .get("content")
                .cloned()
                .unwrap_or_else(|| Value::Str(String::new())),
            Ok(resp) => {
                let detail =
                    call_error_detail(&resp, resp.status.err().unwrap_or(RBusError::NotFound));
                self.status = format!("Rename read error: {detail}");
                return false;
            }
            Err(err) => {
                self.status = format!("Rename read error: {err}");
                return false;
            }
        };
        let write_req = vfs_call(
            "write",
            dest_path,
            vec![
                (String::from("path"), Value::Str(String::from(dest_path))),
                (String::from("content"), content),
            ],
        );
        match bus.call(&write_req) {
            Ok(resp) if resp.status.is_ok() => {}
            Ok(resp) => {
                let detail =
                    call_error_detail(&resp, resp.status.err().unwrap_or(RBusError::Denied));
                self.status = format!("Rename write error: {detail}");
                return false;
            }
            Err(err) => {
                self.status = format!("Rename write error: {err}");
                return false;
            }
        }
        let unlink_req = vfs_call(
            "unlink",
            src_path,
            vec![(String::from("path"), Value::Str(String::from(src_path)))],
        );
        let _ = bus.call(&unlink_req);
        true
    }

    /// Confirms and executes the currently open modal dialog (`NewFolder`, `NewFile`, `Rename`, `ConfirmDelete`).
    pub fn confirm_active_modal(&mut self, bus: &mut impl FilesBus) -> bool {
        let Some(modal) = self.active_modal.take() else {
            return false;
        };
        match modal {
            ActiveModal::NewFolder(field) => {
                let name = field.text.trim();
                if !is_valid_entry_name(name) {
                    self.status = String::from("Invalid folder name");
                    return true;
                }
                let path = join_path(&self.cwd, name);
                let req = vfs_call(
                    "mkdir",
                    &path,
                    vec![(String::from("path"), Value::Str(path.clone()))],
                );
                match bus.call(&req) {
                    Ok(resp) if resp.status.is_ok() => {
                        self.refresh_dir(bus);
                        self.selected_idx = self.entries.iter().position(|e| e.name == name);
                        self.status = format!("Created folder {name}");
                    }
                    Ok(resp) => {
                        let detail = call_error_detail(
                            &resp,
                            resp.status.err().unwrap_or(RBusError::Denied),
                        );
                        self.status = format!("New folder error: {detail}");
                    }
                    Err(err) => self.status = format!("New folder error: {err}"),
                }
            }
            ActiveModal::NewFile(field) => {
                let name = field.text.trim();
                if !is_valid_entry_name(name) {
                    self.status = String::from("Invalid file name");
                    return true;
                }
                let path = join_path(&self.cwd, name);
                let req = vfs_call(
                    "write",
                    &path,
                    vec![
                        (String::from("path"), Value::Str(path.clone())),
                        (String::from("content"), Value::Str(String::new())),
                    ],
                );
                match bus.call(&req) {
                    Ok(resp) if resp.status.is_ok() => {
                        self.refresh_dir(bus);
                        self.selected_idx = self.entries.iter().position(|e| e.name == name);
                        self.load_preview(&path, bus);
                        self.status = format!("Created file {name}");
                    }
                    Ok(resp) => {
                        let detail = call_error_detail(
                            &resp,
                            resp.status.err().unwrap_or(RBusError::Denied),
                        );
                        self.status = format!("New file error: {detail}");
                    }
                    Err(err) => self.status = format!("New file error: {err}"),
                }
            }
            ActiveModal::Rename {
                original_name,
                field,
                ..
            } => {
                let new_name = field.text.trim();
                if !is_valid_entry_name(new_name) {
                    self.status = String::from("Invalid filename");
                    return true;
                }
                if new_name == original_name {
                    self.status = String::from("Rename cancelled");
                    return true;
                }
                let is_dir = self
                    .entries
                    .iter()
                    .find(|e| e.name == original_name)
                    .is_some_and(|e| e.is_dir);
                let old_path = join_path(&self.cwd, &original_name);
                let new_path = join_path(&self.cwd, new_name);
                if self.rename_or_fallback(&old_path, &new_path, is_dir, bus) {
                    if self.preview_path.as_deref() == Some(old_path.as_str()) {
                        self.preview_path = Some(new_path);
                    }
                    self.refresh_dir(bus);
                    self.selected_idx = self.entries.iter().position(|e| e.name == new_name);
                    self.status = format!("Renamed {original_name} -> {new_name}");
                }
            }
            ActiveModal::ConfirmDelete {
                full_path,
                name,
                is_dir,
                ..
            } => {
                let action = if is_dir { "rmdir" } else { "unlink" };
                let req = vfs_call(
                    action,
                    &full_path,
                    vec![(String::from("path"), Value::Str(full_path.clone()))],
                );
                match bus.call(&req) {
                    Ok(resp) if resp.status.is_ok() => {
                        if self.preview_path.as_deref() == Some(full_path.as_str()) {
                            self.preview_path = None;
                            self.preview_lines.clear();
                        }
                        self.selected_idx = None;
                        self.refresh_dir(bus);
                        self.status = format!("Deleted {name}");
                    }
                    Ok(resp) => {
                        let detail = call_error_detail(
                            &resp,
                            resp.status.err().unwrap_or(RBusError::Denied),
                        );
                        self.status = format!("Delete error: {detail}");
                    }
                    Err(err) => self.status = format!("Delete error: {err}"),
                }
            }
        }
        true
    }

    /// Safely flushes and unmounts `/mnt/usb` via `sys.eject_usb`.
    pub fn eject_usb(&mut self, bus: &mut impl FilesBus) -> bool {
        let req = CallRequest {
            service: String::from("sys"),
            action: String::from("eject_usb"),
            resource: String::from("service:sys"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                self.usb_mounted = false;
                if self.cwd.starts_with("/mnt/usb") {
                    self.cwd = String::from("/");
                    self.preview_path = None;
                    self.preview_lines.clear();
                    self.selected_idx = None;
                    self.refresh_dir(bus);
                }
                self.status = String::from("Safely ejected USB drive");
            }
            Ok(resp) => {
                let detail =
                    call_error_detail(&resp, resp.status.err().unwrap_or(RBusError::NotFound));
                self.status = format!("USB eject error: {detail}");
            }
            Err(err) => {
                self.status = format!("USB eject error: {err}");
            }
        }
        true
    }

    fn clipboard_get_from_bus(bus: &mut impl FilesBus) -> Option<String> {
        let resp = bus.call(&ui_request("clipboard_get", Vec::new())).ok()?;
        if resp.status.is_err() {
            return None;
        }
        resp.payload
            .get("text")
            .and_then(Value::as_str)
            .map(String::from)
    }

    fn clipboard_set_on_bus(bus: &mut impl FilesBus, text: &str) {
        let _ = bus.call(&ui_request(
            "clipboard_set",
            vec![(String::from("text"), Value::Str(String::from(text)))],
        ));
    }

    fn dispatch_text_field(
        field: &mut TextFieldState,
        action: &str,
        arg: &str,
        bus: &mut impl FilesBus,
    ) -> TextFieldOutcome {
        let needs_clip = matches!(action, "paste" | "clipboard_paste")
            || (matches!(action, "key" | "key_down" | "shortcut")
                && arg.to_ascii_lowercase().ends_with("ctrl+v"));
        let pre_clip = if needs_clip && arg.is_empty()
            || (needs_clip && action != "paste" && action != "clipboard_paste")
        {
            Self::clipboard_get_from_bus(bus)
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
            Self::clipboard_set_on_bus(bus, &c);
        }
        out
    }

    fn active_modal_field_mut(&mut self) -> Option<&mut TextFieldState> {
        match self.active_modal.as_mut()? {
            ActiveModal::NewFolder(f)
            | ActiveModal::NewFile(f)
            | ActiveModal::Rename { field: f, .. } => Some(f),
            ActiveModal::ConfirmDelete { .. } => None,
        }
    }

    /// Handles v6-specific click nodes before falling back to legacy `actions.rs` click handling.
    pub(super) fn handle_v6_click(
        &mut self,
        node_id: u64,
        arg: &str,
        bus: &mut impl FilesBus,
    ) -> Option<bool> {
        if self.active_modal.is_some() {
            return match node_id {
                NODE_MODAL_CONFIRM => Some(self.confirm_active_modal(bus)),
                NODE_MODAL_CANCEL => {
                    self.active_modal = None;
                    Some(true)
                }
                NODE_MODAL_INPUT => {
                    if let Some(f) = self.active_modal_field_mut() {
                        let out = Self::dispatch_text_field(f, "click", arg, bus);
                        Some(out.needs_redraw())
                    } else {
                        Some(false)
                    }
                }
                _ => Some(false),
            };
        }

        if matches!(
            node_id,
            NODE_CTX_RENAME | NODE_CTX_COPY | NODE_CTX_CUT | NODE_CTX_PASTE
        ) {
            let menu = self.context_menu.take();
            match node_id {
                NODE_CTX_RENAME => {
                    if let Some(m) = menu {
                        return Some(self.open_rename_modal(m.entry_idx));
                    }
                }
                NODE_CTX_COPY => {
                    if let Some(m) = menu {
                        return Some(self.copy_entry_to_clipboard(m.entry_idx, false, bus));
                    }
                }
                NODE_CTX_CUT => {
                    if let Some(m) = menu {
                        return Some(self.copy_entry_to_clipboard(m.entry_idx, true, bus));
                    }
                }
                NODE_CTX_PASTE => {
                    return Some(self.paste_from_clipboard(bus));
                }
                _ => {}
            }
            return Some(menu.is_some());
        }

        match node_id {
            NODE_SEARCH_TOGGLE => {
                self.toggle_search();
                Some(true)
            }
            NODE_SEARCH_INPUT => {
                self.search_active = true;
                let _ = Self::dispatch_text_field(&mut self.search_field, "click", arg, bus);
                Some(true)
            }
            NODE_SORT_CYCLE => {
                self.cycle_sort();
                Some(true)
            }
            NODE_NEW_FOLDER => {
                self.open_new_folder_modal();
                Some(true)
            }
            NODE_NEW_FILE => {
                self.open_new_file_modal();
                Some(true)
            }
            NODE_USB_EJECT => Some(self.eject_usb(bus)),
            NODE_SNAP_TOGGLE => {
                self.snaps_expanded = !self.snaps_expanded;
                if self.snaps_expanded {
                    self.refresh_snapshots(bus);
                }
                self.sync_list_scroll_metrics();
                Some(true)
            }
            NODE_PLACE_DOCS => {
                self.navigate_quick_place("Documents", bus);
                Some(true)
            }
            NODE_PLACE_DOWNLOADS => {
                self.navigate_quick_place("Downloads", bus);
                Some(true)
            }
            id if (NODE_CRUMB_BASE..NODE_CRUMB_END).contains(&id) => {
                let seg_idx = (id - NODE_CRUMB_BASE) as usize;
                let segs = breadcrumb_segments(&self.cwd);
                if let Some((_, target)) = segs.get(seg_idx) {
                    let target = target.clone();
                    self.navigate_to_dir(&target, bus);
                    Some(true)
                } else {
                    Some(false)
                }
            }
            _ => None,
        }
    }

    /// Handles keyboard, text, shortcut, pointer-edit, and scroll events for Desktop v6 Files.
    pub fn handle_v6_event(
        &mut self,
        node_id: u64,
        action: &str,
        arg: &str,
        bus: &mut impl FilesBus,
    ) -> bool {
        // 1. Modal dialog captures all keyboard/text/submit/pointer-edit events while open.
        if self.active_modal.is_some() {
            if (action == "key" || action == "key_down") && arg.eq_ignore_ascii_case("escape") {
                self.active_modal = None;
                return true;
            }
            if action == "submit"
                || ((action == "key" || action == "key_down")
                    && (arg.eq_ignore_ascii_case("enter") || arg.eq_ignore_ascii_case("return")))
            {
                return self.confirm_active_modal(bus);
            }
            if let Some(f) = self.active_modal_field_mut() {
                let out = Self::dispatch_text_field(f, action, arg, bus);
                if out == TextFieldOutcome::Submitted {
                    return self.confirm_active_modal(bus);
                }
                return out.needs_redraw();
            }
            return false;
        }

        // 2. Inline live search TextField routing when focused or targeted by node_id.
        if self.search_active && (self.search_field.focused || node_id == NODE_SEARCH_INPUT) {
            if (action == "key" || action == "key_down") && arg.eq_ignore_ascii_case("escape") {
                return self.close_search();
            }
            if action == "submit"
                || ((action == "key" || action == "key_down")
                    && (arg.eq_ignore_ascii_case("enter") || arg.eq_ignore_ascii_case("return")))
            {
                self.search_field.focused = false;
                return true;
            }
            if !(action == "shortcut" && arg.eq_ignore_ascii_case("ctrl+f")) {
                let out = Self::dispatch_text_field(&mut self.search_field, action, arg, bus);
                if out.is_handled() {
                    self.reset_list_scroll();
                    self.sync_list_scroll_metrics();
                    return true;
                }
            }
        }

        // 3. Global Files keyboard & clipboard shortcuts.
        match action {
            "shortcut" => {
                let lower = arg.trim().to_ascii_lowercase();
                match lower.as_str() {
                    "ctrl+f" => {
                        self.toggle_search();
                        true
                    }
                    "ctrl+shift+n" => {
                        self.open_new_folder_modal();
                        true
                    }
                    "ctrl+n" => {
                        self.open_new_file_modal();
                        true
                    }
                    "ctrl+x" => {
                        if let Some(idx) = self.selected_entry_idx() {
                            self.copy_entry_to_clipboard(idx, true, bus)
                        } else {
                            false
                        }
                    }
                    "ctrl+v" => self.paste_from_clipboard(bus),
                    "ctrl+r" => {
                        self.refresh_all(bus);
                        self.status = String::from("Refreshed");
                        true
                    }
                    _ => false,
                }
            }
            "clipboard_cut" => {
                if let Some(idx) = self.selected_entry_idx() {
                    self.copy_entry_to_clipboard(idx, true, bus)
                } else {
                    false
                }
            }
            "clipboard_paste" => self.paste_from_clipboard(bus),
            "key" | "key_down" => self.handle_nav_key(arg, bus),
            _ => false,
        }
    }

    fn handle_nav_key(&mut self, key: &str, bus: &mut impl FilesBus) -> bool {
        if key.eq_ignore_ascii_case("escape") {
            let mut changed = self.context_menu.take().is_some();
            if self.close_search() {
                changed = true;
            }
            return changed;
        }
        if key.eq_ignore_ascii_case("f2") {
            if let Some(idx) = self.selected_entry_idx() {
                return self.open_rename_modal(idx);
            }
            return false;
        }
        if key.eq_ignore_ascii_case("delete") || key.eq_ignore_ascii_case("del") {
            if let Some(idx) = self.selected_entry_idx() {
                return self.open_delete_modal(idx);
            }
            return false;
        }
        if key.eq_ignore_ascii_case("backspace") {
            let next = parent_path(&self.cwd);
            if next != self.cwd {
                self.navigate_to_dir(&next, bus);
                return true;
            }
            return false;
        }
        if key.eq_ignore_ascii_case("up") || key.eq_ignore_ascii_case("down") {
            let vis = self.filtered_entry_indices();
            if vis.is_empty() {
                return false;
            }
            let cur_pos = self
                .selected_entry_idx()
                .and_then(|s| vis.iter().position(|&idx| idx == s));
            let next_pos = if key.eq_ignore_ascii_case("down") {
                cur_pos.map_or(0, |p| (p + 1).min(vis.len() - 1))
            } else {
                cur_pos.map_or(0, |p| p.saturating_sub(1))
            };
            let orig_idx = vis[next_pos];
            self.selected_idx = Some(orig_idx);
            self.sync_list_scroll_metrics();
            self.list_scroll
                .scroll_into_view((next_pos as u64) * V6_ROW_H, V6_ROW_H);
            self.dir_scroll = (self.list_scroll.offset_y / V6_ROW_H) as usize;
            if let Some(entry) = self.entries.get(orig_idx).cloned()
                && (!entry.is_dir || is_macos_app_bundle(&entry.name))
            {
                let full_path = join_path(&self.cwd, &entry.name);
                self.load_preview(&full_path, bus);
            }
            return true;
        }
        if key.eq_ignore_ascii_case("enter") || key.eq_ignore_ascii_case("return") {
            if let Some(idx) = self.selected_entry_idx()
                && let Some(entry) = self.entries.get(idx).cloned()
            {
                let full_path = join_path(&self.cwd, &entry.name);
                if entry.is_dir && !is_macos_app_bundle(&entry.name) {
                    self.navigate_to_dir(&full_path, bus);
                } else {
                    self.open_file_in_app(&full_path, bus);
                }
                return true;
            }
            return false;
        }
        false
    }
}
