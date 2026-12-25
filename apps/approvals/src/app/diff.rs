// SPDX-License-Identifier: Apache-2.0
//! Side-by-Side Visual Diff model, `mission.diff` response parser, and split-pane
//! renderer for Agent Guard's `Missions` review panel (M61).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_sdk::rbus::Value;

use super::{
    ALLOWED_TEXT, APPROVE_BG, BORDER_COLOR, CYAN_TEXT, DENIED_TEXT, DENY_BG, HEADER_BG,
    NODE_DIFF_MERGE_ACTIVE, NODE_DIFF_NEXT_FILE, NODE_DIFF_PREV_FILE, NODE_DIFF_ROLLBACK_ACTIVE,
    NODE_DIFF_VIEW_LABEL, REFRESH_BG, ROW_BG, TAB_INACTIVE_BG, TEXT_MUTED, TEXT_PRIMARY, WARN_TEXT,
    cmd_rect, cmd_text, make_node,
};

const DEL_BG: u32 = 0xFF3B_1820;
const DEL_TEXT: u32 = 0xFFFC_A5A5;
const ADD_BG: u32 = 0xFF14_3525;
const ADD_TEXT: u32 = 0xFF86_EFAC;
const EMPTY_CELL_BG: u32 = 0xFF15_1A24;
const LEFT_HDR_BG: u32 = 0xFF28_1B24;
const RIGHT_HDR_BG: u32 = 0xFF16_2822;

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

/// Renders the bottom Side-by-Side Visual Diff Split Pane inside the `Missions` tab.
#[allow(clippy::too_many_arguments)]
pub(super) fn render_side_by_side_panel(
    active: Option<&ActiveDiffView>,
    panel_y: u64,
    w: u64,
    h: u64,
    cmds: &mut Vec<Value>,
    child_ids: &mut Vec<Value>,
    row_nodes: &mut Vec<Value>,
) {
    let status_y = h.saturating_sub(24);
    let panel_h = status_y.saturating_sub(panel_y + 4);
    if panel_h < 60 {
        return;
    }

    cmds.push(cmd_rect("fill_rect", 0, panel_y, w, 24, HEADER_BG));
    let Some(diff) = active else {
        cmds.push(cmd_text(
            10,
            panel_y + 4,
            TEXT_PRIMARY,
            "Side-by-Side Visual Diff (select [Diff] on any mission)",
        ));
        cmds.push(cmd_rect(
            "fill_rect",
            8,
            panel_y + 30,
            w.saturating_sub(16),
            panel_h.saturating_sub(34),
            ROW_BG,
        ));
        cmds.push(cmd_text(
            16,
            panel_y + 42,
            TEXT_MUTED,
            "Live Workspace (BASE) vs Mission Sandbox (STAGED) will appear here.",
        ));
        child_ids.push(Value::U64(NODE_DIFF_VIEW_LABEL));
        row_nodes.push(make_node(
            NODE_DIFF_VIEW_LABEL,
            "label",
            "diff_view_summary",
            "No mission diff selected",
            (16, panel_y + 42, w.saturating_sub(32), 18),
            &[],
            Vec::new(),
        ));
        return;
    };

    // Action buttons on right side of diff header bar.
    let mut right_cursor = w.saturating_sub(8);
    if diff.mission_id > 0 && (diff.state == "open" || diff.state == "merged") {
        let rb_w = 72u64;
        right_cursor = right_cursor.saturating_sub(rb_w);
        let rb_x = right_cursor;
        cmds.push(cmd_rect("fill_rect", rb_x, panel_y + 2, rb_w, 20, DENY_BG));
        cmds.push(cmd_text(rb_x + 4, panel_y + 4, TEXT_PRIMARY, "Rollback"));
        child_ids.push(Value::U64(NODE_DIFF_ROLLBACK_ACTIVE));
        row_nodes.push(make_node(
            NODE_DIFF_ROLLBACK_ACTIVE,
            "button",
            "diff_rollback_active",
            "Rollback",
            (rb_x, panel_y + 2, rb_w, 20),
            &["focus", "click"],
            Vec::new(),
        ));
        right_cursor = right_cursor.saturating_sub(6);

        if diff.state == "open" {
            let mg_w = 56u64;
            right_cursor = right_cursor.saturating_sub(mg_w);
            let mg_x = right_cursor;
            cmds.push(cmd_rect(
                "fill_rect",
                mg_x,
                panel_y + 2,
                mg_w,
                20,
                APPROVE_BG,
            ));
            cmds.push(cmd_text(mg_x + 8, panel_y + 4, TEXT_PRIMARY, "Merge"));
            child_ids.push(Value::U64(NODE_DIFF_MERGE_ACTIVE));
            row_nodes.push(make_node(
                NODE_DIFF_MERGE_ACTIVE,
                "button",
                "diff_merge_active",
                "Merge",
                (mg_x, panel_y + 2, mg_w, 20),
                &["focus", "click"],
                Vec::new(),
            ));
            right_cursor = right_cursor.saturating_sub(8);
        }
    }

    if diff.files.len() > 1 {
        right_cursor = right_cursor.saturating_sub(24);
        let next_x = right_cursor;
        cmds.push(cmd_rect(
            "fill_rect",
            next_x,
            panel_y + 2,
            24,
            20,
            TAB_INACTIVE_BG,
        ));
        cmds.push(cmd_text(next_x + 8, panel_y + 4, TEXT_PRIMARY, ">"));
        child_ids.push(Value::U64(NODE_DIFF_NEXT_FILE));
        row_nodes.push(make_node(
            NODE_DIFF_NEXT_FILE,
            "button",
            "diff_next_file",
            ">",
            (next_x, panel_y + 2, 24, 20),
            &["focus", "click"],
            Vec::new(),
        ));

        let counter = format!("{}/{}", diff.selected_file + 1, diff.files.len());
        let cnt_w = (counter.len() as u64) * 8 + 8;
        right_cursor = right_cursor.saturating_sub(cnt_w);
        cmds.push(cmd_text(
            right_cursor + 4,
            panel_y + 4,
            TEXT_MUTED,
            &counter,
        ));

        right_cursor = right_cursor.saturating_sub(26);
        let prev_x = right_cursor;
        cmds.push(cmd_rect(
            "fill_rect",
            prev_x,
            panel_y + 2,
            24,
            20,
            TAB_INACTIVE_BG,
        ));
        cmds.push(cmd_text(prev_x + 8, panel_y + 4, TEXT_PRIMARY, "<"));
        child_ids.push(Value::U64(NODE_DIFF_PREV_FILE));
        row_nodes.push(make_node(
            NODE_DIFF_PREV_FILE,
            "button",
            "diff_prev_file",
            "<",
            (prev_x, panel_y + 2, 24, 20),
            &["focus", "click"],
            Vec::new(),
        ));
        right_cursor = right_cursor.saturating_sub(8);
    }

    let summary = diff.summary_text();
    child_ids.push(Value::U64(NODE_DIFF_VIEW_LABEL));
    row_nodes.push(make_node(
        NODE_DIFF_VIEW_LABEL,
        "label",
        "diff_view_summary",
        &summary,
        (10, panel_y + 4, right_cursor.saturating_sub(12), 18),
        &[],
        Vec::new(),
    ));

    let Some(file) = diff.files.get(diff.selected_file) else {
        let hdr = format!("Diff {}: clean (0 staged files)", diff.display_branch);
        cmds.push(cmd_text(10, panel_y + 4, TEXT_PRIMARY, &hdr));
        return;
    };

    let conf_tag = if file.conflict { " CONFLICT!" } else { "" };
    let hdr = format!(
        "{}: {} [{}] (+{} -{}){}",
        diff.display_branch, file.path, file.kind, file.added_lines, file.removed_lines, conf_tag
    );
    let hdr_chars = (right_cursor.saturating_sub(14) / 8).max(12) as usize;
    let hdr_clip: String = hdr.chars().take(hdr_chars).collect();
    let hdr_col = if file.conflict { WARN_TEXT } else { CYAN_TEXT };
    cmds.push(cmd_text(10, panel_y + 4, hdr_col, &hdr_clip));

    // Split pane geometry: Left = LIVE WORKSPACE (BASE), Right = MISSION SANDBOX (STAGED).
    let pane_top = panel_y + 26;
    let total_inner_w = w.saturating_sub(16);
    let half_w = total_inner_w.saturating_sub(4) / 2;
    let left_x = 8u64;
    let right_x = left_x + half_w + 4;

    cmds.push(cmd_rect(
        "fill_rect",
        left_x,
        pane_top,
        half_w,
        18,
        LEFT_HDR_BG,
    ));
    cmds.push(cmd_text(
        left_x + 6,
        pane_top + 2,
        DEL_TEXT,
        "LIVE WORKSPACE (BASE)",
    ));
    cmds.push(cmd_rect(
        "fill_rect",
        right_x,
        pane_top,
        half_w,
        18,
        RIGHT_HDR_BG,
    ));
    cmds.push(cmd_text(
        right_x + 6,
        pane_top + 2,
        ADD_TEXT,
        "MISSION SANDBOX (STAGED)",
    ));

    let rows_y = pane_top + 20;
    let row_h = 18u64;
    let max_chars = (half_w.saturating_sub(44) / 8).max(8) as usize;

    for (idx, row) in file.rows.iter().enumerate() {
        let y = rows_y + (idx as u64) * row_h;
        if y + row_h > status_y.saturating_sub(2) {
            break;
        }

        let (l_bg, l_fg, l_sig) = match row.kind.as_str() {
            "del" | "chg" => (DEL_BG, DEL_TEXT, '-'),
            "add" => (EMPTY_CELL_BG, TEXT_MUTED, ' '),
            _ => (ROW_BG, TEXT_PRIMARY, ' '),
        };
        let (r_bg, r_fg, r_sig) = match row.kind.as_str() {
            "add" | "chg" => (ADD_BG, ADD_TEXT, '+'),
            "del" => (EMPTY_CELL_BG, TEXT_MUTED, ' '),
            _ => (ROW_BG, TEXT_PRIMARY, ' '),
        };

        cmds.push(cmd_rect("fill_rect", left_x, y, half_w, row_h, l_bg));
        cmds.push(cmd_rect("fill_rect", right_x, y, half_w, row_h, r_bg));

        if row.left_no > 0 || !row.left.is_empty() {
            let ln = if row.left_no > 0 {
                format!("{:>2}{}", row.left_no, l_sig)
            } else {
                String::from("   ")
            };
            let clipped: String = row.left.chars().take(max_chars).collect();
            cmds.push(cmd_text(left_x + 4, y + 1, TEXT_MUTED, &ln));
            cmds.push(cmd_text(left_x + 34, y + 1, l_fg, &clipped));
        }

        if row.right_no > 0 || !row.right.is_empty() {
            let rn = if row.right_no > 0 {
                format!("{:>2}{}", row.right_no, r_sig)
            } else {
                String::from("   ")
            };
            let clipped: String = row.right.chars().take(max_chars).collect();
            cmds.push(cmd_text(right_x + 4, y + 1, TEXT_MUTED, &rn));
            cmds.push(cmd_text(right_x + 34, y + 1, r_fg, &clipped));
        }
    }

    // Crisp outer frame around both panes.
    let body_h = status_y.saturating_sub(pane_top + 4);
    cmds.push(cmd_rect(
        "border",
        left_x,
        pane_top,
        half_w,
        body_h,
        BORDER_COLOR,
    ));
    cmds.push(cmd_rect(
        "border",
        right_x,
        pane_top,
        half_w,
        body_h,
        BORDER_COLOR,
    ));
    let _ = (ALLOWED_TEXT, DENIED_TEXT, REFRESH_BG);
}
