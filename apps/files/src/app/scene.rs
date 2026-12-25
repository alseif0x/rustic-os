// SPDX-License-Identifier: Apache-2.0
//! Split-pane semantic scene builder and 2D draw-command encoder for RusticOS Files.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{RBusError, Value};

use super::paths::{file_badge_color, is_tar_gz_path, truncate_chars};
use super::*;

impl FilesState {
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

                if entry.is_dir {
                    nodes.push(semantic_node(
                        NODE_ENTRY_BASE + idx as u64,
                        "button",
                        &entry.name,
                        &label,
                        (10, row_y, u64::from(row_w), u64::from(ROW_HEIGHT)),
                        &["focus", "click"],
                        Vec::new(),
                    ));
                } else {
                    nodes.push(Value::Map(vec![
                        (String::from("id"), Value::U64(NODE_ENTRY_BASE + idx as u64)),
                        (String::from("role"), Value::Str(String::from("button"))),
                        (String::from("name"), Value::Str(entry.name.clone())),
                        (String::from("text"), Value::Str(label.clone())),
                        (String::from("value"), Value::Str(String::new())),
                        (String::from("href"), Value::Str(full_path)),
                        (String::from("focused"), Value::Bool(false)),
                        (String::from("x"), Value::U64(10)),
                        (String::from("y"), Value::U64(row_y)),
                        (String::from("w"), Value::U64(u64::from(row_w))),
                        (String::from("h"), Value::U64(u64::from(ROW_HEIGHT))),
                        (
                            String::from("actions"),
                            Value::List(vec![
                                Value::Str(String::from("focus")),
                                Value::Str(String::from("click")),
                                Value::Str(String::from("drag_file")),
                            ]),
                        ),
                        (String::from("children"), Value::List(Vec::new())),
                    ]));
                }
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

pub(super) fn push_files_scene(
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
