// SPDX-License-Identifier: Apache-2.0
//! Side-by-Side Visual Diff model, `mission.diff` response parser, and Aurora Forge v5
//! split-pane monospace renderer for Agent Guard's `Branches` review panel (M61/M93).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_sdk::rbus::Value;
use rustic_sdk::ui_kit::{
    BadgeTone, ButtonStyle, FAMILY_MONO, FAMILY_SANS, SceneBuilder, ThemePalette, WEIGHT_BOLD,
    WEIGHT_MEDIUM, WEIGHT_REGULAR,
};

use super::{
    NODE_DIFF_MERGE_ACTIVE, NODE_DIFF_NEXT_FILE, NODE_DIFF_PREV_FILE, NODE_DIFF_ROLLBACK_ACTIVE,
    NODE_DIFF_VIEW_LABEL,
};

const MAX_DIFF_ROWS: usize = 9;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct MissionItem {
    pub(super) id: u64,
    pub(super) title: String,
    pub(super) display_branch: String,
    pub(super) subject_pid: u64,
    pub(super) state: String,
    pub(super) steps_used: u64,
    pub(super) max_steps: u64,
    pub(super) changes: u64,
    pub(super) conflicts: u64,
    pub(super) egress_policy: String,
    pub(super) active_grants: u64,
    pub(super) reconcile_status: String,
    pub(super) undo_available: bool,
}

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
    pub(super) conflicts: u64,
    pub(super) files: Vec<DiffFileView>,
    pub(super) selected_file: usize,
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
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or(display_branch);
        let state = payload
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("open");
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
            conflicts,
            files,
            selected_file: 0,
        }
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
            "{} {} [{}] +{} -{}{}",
            self.display_branch,
            file.path,
            file.kind,
            file.added_lines,
            file.removed_lines,
            first_chg
        )
    }
}

/// Returns adaptive `(del_bg, del_fg, add_bg, add_fg)` tailored for Dark and Light mode.
pub(super) const fn diff_line_colors(pal: &ThemePalette) -> (u32, u32, u32, u32) {
    if pal.dark {
        (0xFF3A_1920, 0xFFFC_A5A5, 0xFF13_3324, 0xFF86_EFAC)
    } else {
        (0xFFFE_E2E2, 0xFF99_1B1B, 0xFFDC_FCE7, 0xFF16_6534)
    }
}

/// Renders the elevated Side-by-Side Monospace Diff Viewer card inside the `Branches` tab.
#[allow(clippy::too_many_arguments)]
pub(super) fn render_side_by_side_panel(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    active: Option<&ActiveDiffView>,
    x: u64,
    panel_y: u64,
    card_w: u64,
    bottom_y: u64,
) {
    let panel_h = bottom_y.saturating_sub(panel_y);
    if panel_h < 68 {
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
            "Side-by-Side Visual Diff",
        );
        sb.divider(pal, x + 1, panel_y + 32, card_w.saturating_sub(2));
        sb.text_px(
            x + 12,
            panel_y + 44,
            12,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            pal.text_muted,
            "Select [Diff] on any branch or mission to inspect BASE vs STAGED changes.",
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

    // Right-aligned controls in the diff card header.
    let mut right_cursor = x + card_w.saturating_sub(10);
    let can_merge = diff.state == "open" || diff.state == "submitted";
    let can_rollback = can_merge || diff.state == "merged" || diff.state == "suspended";
    if diff.mission_id > 0 && can_rollback {
        let rb_w = 72u64;
        right_cursor = right_cursor.saturating_sub(rb_w);
        let rb_label = if diff.state == "merged" {
            "Undo"
        } else {
            "Rollback"
        };
        sb.button(
            NODE_DIFF_ROLLBACK_ACTIVE,
            "diff_rollback_active",
            rb_label,
            ButtonStyle::Secondary,
            right_cursor,
            panel_y + 5,
            rb_w,
            24,
            pal,
        );
        right_cursor = right_cursor.saturating_sub(6);

        if can_merge {
            let mg_w = 60u64;
            right_cursor = right_cursor.saturating_sub(mg_w);
            sb.button(
                NODE_DIFF_MERGE_ACTIVE,
                "diff_merge_active",
                "Merge",
                ButtonStyle::Primary,
                right_cursor,
                panel_y + 5,
                mg_w,
                24,
                pal,
            );
            right_cursor = right_cursor.saturating_sub(8);
        }
    }

    if diff.files.len() > 1 {
        right_cursor = right_cursor.saturating_sub(24);
        sb.button(
            NODE_DIFF_NEXT_FILE,
            "diff_next_file",
            ">",
            ButtonStyle::Secondary,
            right_cursor,
            panel_y + 5,
            24,
            24,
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
            panel_y + 5,
            24,
            24,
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
        let hdr = format!("Diff {}: clean (0 staged files)", diff.display_branch);
        sb.text_px(
            x + 12,
            panel_y + 10,
            12,
            WEIGHT_BOLD,
            FAMILY_SANS,
            pal.text_primary,
            &hdr,
        );
        return;
    };

    let hdr = format!(
        "{}: {} (+{} -{})",
        diff.display_branch, file.path, file.added_lines, file.removed_lines
    );
    let hdr_chars = (hdr_w / 7).max(12) as usize;
    let hdr_clip: String = hdr.chars().take(hdr_chars).collect();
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
        &hdr_clip,
    );
    if file.conflict && hdr_w > 120 {
        sb.badge(
            "Conflict",
            BadgeTone::Warning,
            right_cursor.saturating_sub(68),
            panel_y + 7,
            64,
            20,
            pal,
        );
    }
    sb.divider(pal, x + 1, panel_y + 34, card_w.saturating_sub(2));

    let (del_bg, del_fg, add_bg, add_fg) = diff_line_colors(pal);
    let pane_top = panel_y + 40;
    let inner_w = card_w.saturating_sub(20);
    let half_w = inner_w.saturating_sub(6) / 2;
    let left_x = x + 10;
    let right_x = left_x + half_w + 6;

    // Split pane headers.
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
        "STAGED (SANDBOX)",
    );

    let rows_y = pane_top + 24;
    let row_h = 18u64;
    let max_chars = (half_w.saturating_sub(36) / 7).max(8) as usize;
    let row_limit_y = panel_y + panel_h.saturating_sub(6);

    for (idx, row) in file.rows.iter().take(MAX_DIFF_ROWS).enumerate() {
        let ry = rows_y + (idx as u64) * row_h;
        if ry + row_h > row_limit_y {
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
            sb.fill_rect(left_x, ry, half_w, row_h, l_bg);
        }
        if r_bg != pal.bg_surface {
            sb.fill_rect(right_x, ry, half_w, row_h, r_bg);
        }

        if row.left_no > 0 || !row.left.is_empty() {
            let line = format!(
                "{:>2}{} {}",
                if row.left_no > 0 { row.left_no } else { 0 },
                l_sig,
                row.left.chars().take(max_chars).collect::<String>()
            );
            sb.text_px(
                left_x + 6,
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
                "{:>2}{} {}",
                if row.right_no > 0 { row.right_no } else { 0 },
                r_sig,
                row.right.chars().take(max_chars).collect::<String>()
            );
            sb.text_px(
                right_x + 6,
                ry + 3,
                11,
                WEIGHT_REGULAR,
                FAMILY_MONO,
                r_fg,
                &line,
            );
        }
    }
}
