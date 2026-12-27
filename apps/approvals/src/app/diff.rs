// SPDX-License-Identifier: Apache-2.0
//! Full scrollable side-by-side diff model, `mission.diff` response parser, and
//! Aurora Forge v5 split-pane monospace renderer for the Agents `Changes` tab.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_sdk::rbus::Value;
use rustic_sdk::ui_kit::{
    BadgeTone, ButtonStyle, FAMILY_MONO, FAMILY_SANS, SceneBuilder, ThemePalette, WEIGHT_BOLD,
    WEIGHT_MEDIUM, WEIGHT_REGULAR,
};

use super::render::clip_chars;
use super::{
    NODE_DIFF_NEXT_FILE, NODE_DIFF_PAGE_DOWN, NODE_DIFF_PAGE_UP, NODE_DIFF_PREV_FILE,
    NODE_DIFF_SCROLL_DOWN, NODE_DIFF_SCROLL_UP, NODE_DIFF_VIEW_LABEL,
};

const DIFF_ROW_H: u64 = 18;
const DIFF_HEADER_CHROME_H: u64 = 90;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DiffLineRow {
    pub(super) kind: String,
    pub(super) left_no: u64,
    pub(super) left: String,
    pub(super) right_no: u64,
    pub(super) right: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DiffFileView {
    pub(super) path: String,
    pub(super) kind: String,
    pub(super) conflict: bool,
    pub(super) added_lines: u64,
    pub(super) removed_lines: u64,
    pub(super) rows: Vec<DiffLineRow>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ActiveDiffView {
    pub(super) mission_id: u64,
    pub(super) display_branch: String,
    pub(super) title: String,
    pub(super) state: String,
    pub(super) review_digest: String,
    pub(super) conflicts: u64,
    pub(super) files: Vec<DiffFileView>,
    pub(super) selected_file: usize,
    pub(super) scroll_offset: usize,
}

impl ActiveDiffView {
    pub(super) fn parse_payload(payload: &Value) -> Self {
        let mission_id = payload
            .get("mission_id")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let display_branch = payload
            .get("display_branch")
            .and_then(Value::as_str)
            .unwrap_or("branch");
        let title = payload
            .get("name")
            .or_else(|| payload.get("title"))
            .and_then(Value::as_str)
            .unwrap_or(display_branch);
        let state = payload
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("open");
        let review_digest = payload
            .get("review_digest")
            .and_then(Value::as_str)
            .unwrap_or("");
        let conflicts = payload
            .get("conflicts")
            .and_then(Value::as_u64)
            .unwrap_or(0);

        let mut files = Vec::new();
        if let Some(list) = payload.get("files").and_then(Value::as_list) {
            for f in list {
                let path = f.get("path").and_then(Value::as_str).unwrap_or("?");
                let kind = f.get("kind").and_then(Value::as_str).unwrap_or("modified");
                let conflict = f.get("conflict").and_then(Value::as_bool).unwrap_or(false);
                let added_lines = f.get("added_lines").and_then(Value::as_u64).unwrap_or(0);
                let removed_lines = f.get("removed_lines").and_then(Value::as_u64).unwrap_or(0);
                let mut rows = Vec::new();
                if let Some(raw_rows) = f.get("rows").and_then(Value::as_list) {
                    for r in raw_rows {
                        rows.push(DiffLineRow {
                            kind: String::from(
                                r.get("kind").and_then(Value::as_str).unwrap_or("same"),
                            ),
                            left_no: r.get("left_no").and_then(Value::as_u64).unwrap_or(0),
                            left: String::from(r.get("left").and_then(Value::as_str).unwrap_or("")),
                            right_no: r.get("right_no").and_then(Value::as_u64).unwrap_or(0),
                            right: String::from(
                                r.get("right").and_then(Value::as_str).unwrap_or(""),
                            ),
                        });
                    }
                }
                files.push(DiffFileView {
                    path: String::from(path),
                    kind: String::from(kind),
                    conflict,
                    added_lines,
                    removed_lines,
                    rows,
                });
            }
        }
        Self {
            mission_id,
            display_branch: String::from(display_branch),
            title: String::from(title),
            state: String::from(state),
            review_digest: String::from(review_digest),
            conflicts,
            files,
            selected_file: 0,
            scroll_offset: 0,
        }
    }

    pub(super) fn current_file(&self) -> Option<&DiffFileView> {
        self.files.get(self.selected_file)
    }

    pub(super) fn current_row_count(&self) -> usize {
        self.current_file().map_or(0, |f| f.rows.len())
    }

    pub(super) fn clamp_scroll(&mut self, visible_rows: usize) {
        let total = self.current_row_count();
        let max_off = total.saturating_sub(visible_rows.max(1));
        if self.scroll_offset > max_off {
            self.scroll_offset = max_off;
        }
    }

    pub(super) fn scroll_by(&mut self, delta: isize, visible_rows: usize) {
        let total = self.current_row_count();
        let max_off = total.saturating_sub(visible_rows.max(1));
        let next = (self.scroll_offset as isize + delta).clamp(0, max_off as isize);
        self.scroll_offset = next as usize;
    }

    pub(super) fn scroll_to_top(&mut self) {
        self.scroll_offset = 0;
    }

    pub(super) fn scroll_to_bottom(&mut self, visible_rows: usize) {
        let total = self.current_row_count();
        self.scroll_offset = total.saturating_sub(visible_rows.max(1));
    }

    pub(super) fn step_file(&mut self, delta: isize) {
        if self.files.is_empty() {
            return;
        }
        let len = self.files.len() as isize;
        let next = (self.selected_file as isize + delta).rem_euclid(len) as usize;
        self.selected_file = next;
        self.scroll_offset = 0;
    }

    pub(super) fn summary_text(&self) -> String {
        let Some(file) = self.files.get(self.selected_file) else {
            return format!("{} [{}]: 0 staged files", self.display_branch, self.state);
        };
        let first_chg = file
            .rows
            .iter()
            .find(|r| r.kind != "same")
            .map(|r| format!(" | -{} => +{}", r.left.trim(), r.right.trim()))
            .unwrap_or_default();
        format!(
            "{} {} [{}] +{} -{} (row {}/{}){}",
            self.display_branch,
            file.path,
            file.kind,
            file.added_lines,
            file.removed_lines,
            self.scroll_offset.saturating_add(1).min(file.rows.len()),
            file.rows.len(),
            first_chg
        )
    }
}

/// Computes how many monospace diff rows fit vertically inside a diff panel of height `panel_h`.
/// Capped at 14 rows so maximized windows (e.g. 1920x1080) always stay well within `RBus`
/// `CALL_IN_CAP` (32 KiB) while allowing full scrolling across diffs of arbitrary length.
pub(super) fn visible_diff_rows_for_height(panel_h: u64) -> usize {
    let body_h = panel_h.saturating_sub(DIFF_HEADER_CHROME_H);
    (body_h / DIFF_ROW_H).clamp(1, 14) as usize
}

/// Returns adaptive `(del_bg, del_fg, add_bg, add_fg)` tailored for Dark and Light mode.
pub(super) const fn diff_line_colors(pal: &ThemePalette) -> (u32, u32, u32, u32) {
    if pal.dark {
        (0xFF3A_1920, 0xFFFC_A5A5, 0xFF13_3324, 0xFF86_EFAC)
    } else {
        (0xFFFE_E2E2, 0xFF99_1B1B, 0xFFDC_FCE7, 0xFF16_6534)
    }
}

/// Renders the elevated scrollable Side-by-Side Monospace Diff Viewer card inside `Changes`.
#[allow(clippy::too_many_arguments)]
pub(super) fn render_scrollable_diff_panel(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    active: Option<&ActiveDiffView>,
    x: u64,
    panel_y: u64,
    card_w: u64,
    bottom_y: u64,
) {
    let panel_h = bottom_y.saturating_sub(panel_y);
    if panel_h < 72 || card_w < 160 {
        return;
    }

    sb.card(pal, x, panel_y, card_w, panel_h, 10);
    let Some(diff) = active else {
        sb.text_px(
            x + 12,
            panel_y + 10,
            12,
            WEIGHT_BOLD,
            FAMILY_SANS,
            pal.text_primary,
            "Mission Diff Viewer",
        );
        sb.divider(pal, x + 1, panel_y + 32, card_w.saturating_sub(2));
        sb.text_px(
            x + 12,
            panel_y + 44,
            12,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            pal.text_muted,
            "Select a mission in the left rail to inspect its full scrollable branch diff.",
        );
        sb.push_node(
            NODE_DIFF_VIEW_LABEL,
            "label",
            "diff_view_summary",
            "No mission diff selected",
            "",
            false,
            (x + 12, panel_y + 42, card_w.saturating_sub(24), 18),
            &[],
        );
        return;
    };

    // Header row 1: File path + file switcher (< 1/N >).
    let mut right_cursor = x + card_w.saturating_sub(10);
    if diff.files.len() > 1 {
        right_cursor = right_cursor.saturating_sub(24);
        sb.button(
            NODE_DIFF_NEXT_FILE,
            "diff_next_file",
            ">",
            ButtonStyle::Secondary,
            right_cursor,
            panel_y + 6,
            24,
            22,
            pal,
        );
        let counter = format!("{}/{}", diff.selected_file + 1, diff.files.len());
        let cnt_w = (counter.len() as u64) * 7 + 10;
        right_cursor = right_cursor.saturating_sub(cnt_w);
        sb.text_px(
            right_cursor + 5,
            panel_y + 11,
            11,
            WEIGHT_MEDIUM,
            FAMILY_MONO,
            pal.text_muted,
            &counter,
        );
        right_cursor = right_cursor.saturating_sub(26);
        sb.button(
            NODE_DIFF_PREV_FILE,
            "diff_prev_file",
            "<",
            ButtonStyle::Secondary,
            right_cursor,
            panel_y + 6,
            24,
            22,
            pal,
        );
        right_cursor = right_cursor.saturating_sub(8);
    }

    let summary = diff.summary_text();
    let hdr_w = right_cursor.saturating_sub(x + 14).max(60);
    sb.push_node(
        NODE_DIFF_VIEW_LABEL,
        "label",
        "diff_view_summary",
        &summary,
        "",
        false,
        (x + 12, panel_y + 8, hdr_w, 18),
        &[],
    );

    let Some(file) = diff.files.get(diff.selected_file) else {
        let hdr = format!("Diff {}: clean (0 changed files)", diff.display_branch);
        sb.text_px(
            x + 12,
            panel_y + 10,
            12,
            WEIGHT_BOLD,
            FAMILY_SANS,
            pal.text_primary,
            &clip_chars(&hdr, (hdr_w / 7).max(12) as usize),
        );
        sb.divider(pal, x + 1, panel_y + 34, card_w.saturating_sub(2));
        sb.text_px(
            x + 12,
            panel_y + 46,
            12,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            pal.text_muted,
            "No file modifications recorded in this mission branch yet.",
        );
        return;
    };

    if file.conflict && hdr_w > 130 {
        right_cursor = right_cursor.saturating_sub(68);
        sb.badge(
            "Conflict",
            BadgeTone::Warning,
            right_cursor,
            panel_y + 7,
            64,
            20,
            pal,
        );
        right_cursor = right_cursor.saturating_sub(6);
    }

    let path_w = right_cursor.saturating_sub(x + 14).max(50);
    let hdr = format!(
        "{} [{}] +{} -{}",
        file.path, file.kind, file.added_lines, file.removed_lines
    );
    sb.text_px(
        x + 12,
        panel_y + 10,
        12,
        WEIGHT_BOLD,
        FAMILY_MONO,
        if file.conflict {
            pal.warning
        } else {
            pal.accent
        },
        &clip_chars(&hdr, (path_w / 7).max(10) as usize),
    );
    sb.divider(pal, x + 1, panel_y + 33, card_w.saturating_sub(2));

    // Header row 2: Scroll range indicator + Up/Down/PgUp/PgDn controls.
    let visible_rows = visible_diff_rows_for_height(panel_h);
    let total_rows = file.rows.len();
    let max_off = total_rows.saturating_sub(visible_rows);
    let start_idx = diff.scroll_offset.min(max_off);
    let end_idx = (start_idx + visible_rows).min(total_rows);

    let nav_y = panel_y + 38;
    let mut nav_right = x + card_w.saturating_sub(10);
    let nav_btns = [
        (NODE_DIFF_PAGE_DOWN, "diff_page_down", "PgDn", 44u64),
        (NODE_DIFF_SCROLL_DOWN, "diff_scroll_down", "Down", 46u64),
        (NODE_DIFF_SCROLL_UP, "diff_scroll_up", "Up", 34u64),
        (NODE_DIFF_PAGE_UP, "diff_page_up", "PgUp", 44u64),
    ];
    for (nid, name, label, bw) in nav_btns {
        if nav_right < x + bw + 90 {
            break;
        }
        nav_right = nav_right.saturating_sub(bw);
        sb.button(
            nid,
            name,
            label,
            ButtonStyle::Secondary,
            nav_right,
            nav_y,
            bw,
            20,
            pal,
        );
        nav_right = nav_right.saturating_sub(5);
    }

    let range_txt = if total_rows == 0 {
        String::from("0 lines")
    } else {
        format!(
            "Lines {}-{} / {} (wheel / Up / Down / PgUp / PgDn)",
            start_idx + 1,
            end_idx,
            total_rows
        )
    };
    let range_w = nav_right.saturating_sub(x + 14).max(40);
    sb.text_px(
        x + 12,
        nav_y + 4,
        11,
        WEIGHT_REGULAR,
        FAMILY_MONO,
        pal.text_muted,
        &clip_chars(&range_txt, (range_w / 7).max(8) as usize),
    );

    // Split pane headers.
    let (del_bg, del_fg, add_bg, add_fg) = diff_line_colors(pal);
    let pane_top = panel_y + 63;
    let track_w = if total_rows > visible_rows { 8u64 } else { 0 };
    let inner_w = card_w.saturating_sub(20 + track_w);
    let half_w = inner_w.saturating_sub(6) / 2;
    let left_x = x + 10;
    let right_x = left_x + half_w + 6;

    sb.rounded_rect(left_x, pane_top, half_w, 20, 6, del_bg);
    sb.text_px(
        left_x + 8,
        pane_top + 4,
        11,
        WEIGHT_BOLD,
        FAMILY_SANS,
        del_fg,
        "BASE (LIVE)",
    );
    sb.rounded_rect(right_x, pane_top, half_w, 20, 6, add_bg);
    sb.text_px(
        right_x + 8,
        pane_top + 4,
        11,
        WEIGHT_BOLD,
        FAMILY_SANS,
        add_fg,
        "STAGED (BRANCH)",
    );

    let rows_y = pane_top + 24;
    let max_chars = (half_w.saturating_sub(42) / 7).max(8) as usize;
    let row_limit_y = panel_y + panel_h.saturating_sub(6);

    for (slot, row) in file.rows[start_idx..end_idx].iter().enumerate() {
        let ry = rows_y + (slot as u64) * DIFF_ROW_H;
        if ry + DIFF_ROW_H > row_limit_y {
            break;
        }
        let (l_bg, l_fg, l_sig) = match row.kind.as_str() {
            "del" | "chg" => (del_bg, del_fg, '-'),
            "add" => (pal.bg_row_alt, pal.text_muted, ' '),
            _ => (pal.bg_surface, pal.text_primary, ' '),
        };
        let (r_bg, r_fg, r_sig) = match row.kind.as_str() {
            "add" | "chg" => (add_bg, add_fg, '+'),
            "del" => (pal.bg_row_alt, pal.text_muted, ' '),
            _ => (pal.bg_surface, pal.text_primary, ' '),
        };

        if l_bg != pal.bg_surface {
            sb.fill_rect(left_x, ry, half_w, DIFF_ROW_H, l_bg);
        }
        if r_bg != pal.bg_surface {
            sb.fill_rect(right_x, ry, half_w, DIFF_ROW_H, r_bg);
        }

        if row.left_no > 0 || !row.left.is_empty() {
            let line = format!(
                "{:>3}{} {}",
                if row.left_no > 0 { row.left_no } else { 0 },
                l_sig,
                clip_chars(&row.left, max_chars)
            );
            sb.text_px(
                left_x + 5,
                ry + 3,
                11,
                WEIGHT_REGULAR,
                FAMILY_MONO,
                l_fg,
                &line,
            );
        }
        if row.right_no > 0 || !row.right.is_empty() {
            let line = format!(
                "{:>3}{} {}",
                if row.right_no > 0 { row.right_no } else { 0 },
                r_sig,
                clip_chars(&row.right, max_chars)
            );
            sb.text_px(
                right_x + 5,
                ry + 3,
                11,
                WEIGHT_REGULAR,
                FAMILY_MONO,
                r_fg,
                &line,
            );
        }
    }

    // Visual vertical scrollbar when diff exceeds the viewport.
    if total_rows > visible_rows {
        let track_x = x + card_w.saturating_sub(13);
        let track_h = row_limit_y.saturating_sub(rows_y);
        if track_h >= 24 {
            sb.rounded_rect(track_x, rows_y, 5, track_h, 2, pal.bg_elevated);
            let thumb_h =
                ((track_h * (visible_rows as u64)) / (total_rows as u64)).clamp(16, track_h);
            let travel = track_h.saturating_sub(thumb_h);
            let thumb_y = if max_off == 0 {
                rows_y
            } else {
                rows_y + (travel * (start_idx as u64)) / (max_off as u64)
            };
            sb.rounded_rect(track_x, thumb_y, 5, thumb_h, 2, pal.accent);
        }
    }
}
