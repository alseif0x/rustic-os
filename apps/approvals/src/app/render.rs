// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 semantic scene renderer for Agent Guard (`Pending`, `Branches`, `Audit`, `Firewall`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_sdk::rbus::Value;
use rustic_sdk::ui_kit::{
    BadgeTone, ButtonStyle, FAMILY_MONO, FAMILY_SANS, SceneBuilder, ThemePalette, WEIGHT_BOLD,
    WEIGHT_MEDIUM, WEIGHT_REGULAR, center_text_y, icon,
};

use super::diff::render_side_by_side_panel;
use super::state::{GuardState, GuardTab};
use super::{
    MAX_VISIBLE_AUDIT, MAX_VISIBLE_BRANCHES, MAX_VISIBLE_FW, MAX_VISIBLE_MISSIONS,
    MAX_VISIBLE_ROWS, MAX_VISIBLE_SNAPS, MAX_VISIBLE_SUBJECTS, NODE_APPROVAL_NEXT,
    NODE_APPROVAL_PREV, NODE_APPROVE_BASE, NODE_BR_DIFF_BASE, NODE_BR_DISCARD_BASE,
    NODE_BR_MERGE_BASE, NODE_DENY_BASE, NODE_DIFF_BASE, NODE_DIFF_LABEL, NODE_FW_ALLOW_BASE,
    NODE_FW_DENY_BASE, NODE_MISSION_DIFF_BASE, NODE_MISSION_MERGE_BASE, NODE_MISSION_ROLLBACK_BASE,
    NODE_REFRESH, NODE_REVOKE_BASE, NODE_ROLLBACK_BASE, NODE_STATUS_LABEL, NODE_TAB_APPROVALS,
    NODE_TAB_AUDIT, NODE_TAB_FIREWALL, NODE_TAB_MISSIONS, NODE_TICKET_LABEL_BASE,
};

const SIDEBAR_W: u64 = 152;

fn clip_chars(text: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    if text.chars().count() <= max_chars {
        return String::from(text);
    }
    if max_chars <= 3 {
        return text.chars().take(max_chars).collect();
    }
    let mut out: String = text.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

/// Wraps `text` into up to `max_lines` lines of at most `max_chars` characters, preferring
/// whitespace breaks so file paths, rename destinations, and SHA-256 hashes stay readable.
fn wrap_chars(text: &str, max_chars: usize, max_lines: usize) -> Vec<String> {
    let width = max_chars.max(12);
    let limit = max_lines.max(1);
    let chars: Vec<char> = text.chars().collect();
    if chars.is_empty() {
        return alloc::vec![String::new()];
    }
    let mut lines = Vec::new();
    let mut start = 0usize;
    while start < chars.len() && lines.len() < limit {
        let remaining = chars.len() - start;
        if remaining <= width {
            lines.push(chars[start..].iter().collect());
            return lines;
        }
        if lines.len() + 1 == limit {
            let mut last: String = chars[start..start + width.saturating_sub(3)]
                .iter()
                .collect();
            last.push_str("...");
            lines.push(last);
            return lines;
        }
        let end = start + width;
        let split = (start..end)
            .rev()
            .find(|&i| chars[i] == ' ')
            .filter(|&i| i > start + width / 3);
        if let Some(sp) = split {
            lines.push(chars[start..sp].iter().collect());
            start = sp + 1;
        } else {
            lines.push(chars[start..end].iter().collect());
            start = end;
        }
    }
    lines
}

impl GuardState {
    pub(super) fn render_scene(&self) -> (Vec<Value>, Vec<Value>) {
        let w = u64::from(self.client_w).max(320);
        let h = u64::from(self.client_h).max(240);
        let pal = self.theme.palette();
        let use_sidebar = w >= 540;
        let sidebar_w = if use_sidebar { SIDEBAR_W } else { 0 };
        let main_x = sidebar_w + 12;
        let card_w = w.saturating_sub(sidebar_w + 24);
        let status_y = h.saturating_sub(26);

        let mut sb = SceneBuilder::new();
        sb.window_bg(&pal, w, h);

        let content_y = if use_sidebar {
            self.render_sidebar(&mut sb, &pal, sidebar_w, h);
            self.render_main_header(&mut sb, &pal, sidebar_w, w, main_x);
            50u64
        } else {
            self.render_compact_top_tabs(&mut sb, &pal, w);
            46u64
        };

        let diff_y = match self.tab {
            GuardTab::Approvals => {
                self.render_approvals_tab(&mut sb, &pal, main_x, content_y, card_w, status_y)
            }
            GuardTab::Missions => {
                self.render_missions_tab(&mut sb, &pal, main_x, content_y, card_w, status_y);
                content_y
            }
            GuardTab::Audit => {
                self.render_audit_tab(&mut sb, &pal, main_x, content_y, card_w, status_y);
                content_y
            }
            GuardTab::Firewall => {
                self.render_firewall_tab(&mut sb, &pal, main_x, content_y, card_w, status_y);
                content_y
            }
        };

        if self.tab != GuardTab::Approvals {
            sb.push_node(
                NODE_DIFF_LABEL,
                "label",
                "diff_summary",
                &self.diff_summary,
                "",
                false,
                (main_x, diff_y, card_w, 16),
                &[],
            );
        }

        // Bottom status footer.
        sb.divider(
            &pal,
            sidebar_w,
            status_y.saturating_sub(4),
            w.saturating_sub(sidebar_w),
        );
        let status_clip = clip_chars(&self.status_line, (card_w / 7).max(16) as usize);
        sb.text_px(
            main_x,
            status_y + 2,
            11,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            pal.text_secondary,
            &status_clip,
        );
        sb.push_node(
            NODE_STATUS_LABEL,
            "label",
            "status",
            &self.status_line,
            "",
            false,
            (main_x, status_y, card_w, 20),
            &[],
        );

        sb.finish("Agent Guard", w, h)
    }

    fn render_sidebar(&self, sb: &mut SceneBuilder, pal: &ThemePalette, sw: u64, h: u64) {
        sb.sidebar(pal, sw, h);
        sb.icon(14, 13, 18, icon::SHIELD_CHECK, pal.accent);
        sb.text_px(
            36,
            14,
            13,
            WEIGHT_BOLD,
            FAMILY_SANS,
            pal.text_primary,
            "Agent Guard",
        );

        let item_w = sw.saturating_sub(20);
        sb.sidebar_item(
            NODE_TAB_APPROVALS,
            "tab_approvals",
            icon::SHIELD,
            "Pending",
            self.tab == GuardTab::Approvals,
            10,
            48,
            item_w,
            32,
            pal,
        );
        sb.sidebar_item(
            NODE_TAB_MISSIONS,
            "tab_missions",
            icon::SNAPSHOT,
            "Branches",
            self.tab == GuardTab::Missions,
            10,
            86,
            item_w,
            32,
            pal,
        );
        sb.sidebar_item(
            NODE_TAB_AUDIT,
            "tab_audit",
            icon::INSPECTOR,
            "Audit",
            self.tab == GuardTab::Audit,
            10,
            124,
            item_w,
            32,
            pal,
        );
        sb.sidebar_item(
            NODE_TAB_FIREWALL,
            "tab_firewall",
            icon::LOCK,
            "Firewall",
            self.tab == GuardTab::Firewall,
            10,
            162,
            item_w,
            32,
            pal,
        );

        if h >= 270 {
            let pending_cnt = self.items.iter().filter(|i| i.state == "pending").count();
            let foot_y = h.saturating_sub(62);
            sb.divider(pal, 14, foot_y, sw.saturating_sub(28));
            let pend_lbl = format!("{pending_cnt} pending");
            sb.badge(
                &pend_lbl,
                if pending_cnt > 0 {
                    BadgeTone::Warning
                } else {
                    BadgeTone::Success
                },
                14,
                foot_y + 12,
                84,
                20,
                pal,
            );
            let br_lbl = if self.orphans > 0 {
                format!("{} missions ({} orph)", self.missions.len(), self.orphans)
            } else {
                format!("{} missions", self.missions.len())
            };
            sb.text_px(
                14,
                foot_y + 38,
                11,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                pal.text_muted,
                &br_lbl,
            );
        }
    }

    fn render_main_header(
        &self,
        sb: &mut SceneBuilder,
        pal: &ThemePalette,
        sidebar_w: u64,
        w: u64,
        main_x: u64,
    ) {
        let area_w = w.saturating_sub(sidebar_w);
        sb.fill_rect(sidebar_w, 0, area_w, 42, pal.bg_surface);
        sb.divider(pal, sidebar_w, 41, area_w);

        let title = match self.tab {
            GuardTab::Approvals => "Pending Approvals & CoW Guard",
            GuardTab::Missions => "CoW Mission Branches & Diff",
            GuardTab::Audit => "Capability Grants & Forensic Audit",
            GuardTab::Firewall => "Per-App Network Egress Firewall",
        };
        let ref_w = 78u64;
        let ref_x = w.saturating_sub(ref_w + 12);
        let max_title = (ref_x.saturating_sub(main_x + 10) / 8).max(10) as usize;
        sb.text_px(
            main_x,
            13,
            14,
            WEIGHT_BOLD,
            FAMILY_SANS,
            pal.text_primary,
            &clip_chars(title, max_title),
        );
        sb.button(
            NODE_REFRESH,
            "refresh",
            "Refresh",
            ButtonStyle::Secondary,
            ref_x,
            7,
            ref_w,
            28,
            pal,
        );
    }

    fn render_compact_top_tabs(&self, sb: &mut SceneBuilder, pal: &ThemePalette, w: u64) {
        sb.fill_rect(0, 0, w, 40, pal.bg_surface);
        sb.divider(pal, 0, 39, w);
        let style = |t| {
            if self.tab == t {
                ButtonStyle::ActivePill
            } else {
                ButtonStyle::Ghost
            }
        };
        sb.button(
            NODE_TAB_APPROVALS,
            "tab_approvals",
            "Pending",
            style(GuardTab::Approvals),
            8,
            7,
            66,
            26,
            pal,
        );
        sb.button(
            NODE_TAB_MISSIONS,
            "tab_missions",
            "Branches",
            style(GuardTab::Missions),
            78,
            7,
            70,
            26,
            pal,
        );
        sb.button(
            NODE_TAB_AUDIT,
            "tab_audit",
            "Audit",
            style(GuardTab::Audit),
            152,
            7,
            52,
            26,
            pal,
        );
        sb.button(
            NODE_TAB_FIREWALL,
            "tab_firewall",
            "Net",
            style(GuardTab::Firewall),
            208,
            7,
            42,
            26,
            pal,
        );
        sb.button(
            NODE_REFRESH,
            "refresh",
            "Sync",
            ButtonStyle::Secondary,
            w.saturating_sub(56),
            7,
            48,
            26,
            pal,
        );
    }

    fn render_approvals_tab(
        &self,
        sb: &mut SceneBuilder,
        pal: &ThemePalette,
        x: u64,
        y0: u64,
        card_w: u64,
        status_y: u64,
    ) -> u64 {
        let total_h = status_y.saturating_sub(y0 + 8);
        let req_h = ((total_h * 46) / 100).clamp(132, 236);
        let br_y = y0 + req_h + 8;
        let br_h = ((total_h * 26) / 100).clamp(70, 116);
        let snap_y = br_y + br_h + 8;
        let snap_h = status_y.saturating_sub(snap_y + 6).max(74);

        // Card 1: Pending Approval Requests (pending prioritized first + wrapped resource lines).
        sb.card(pal, x, y0, card_w, req_h, 10);
        let pending_cnt = self.items.iter().filter(|i| i.state == "pending").count();
        let header = if self.items.len() > 1 {
            format!(
                "Approval Queue ({pending_cnt} pending, {}/{})",
                self.approval_offset + 1,
                self.items.len()
            )
        } else {
            format!("Approval Queue ({pending_cnt} pending)")
        };
        sb.text_px(
            x + 12,
            y0 + 8,
            12,
            WEIGHT_BOLD,
            FAMILY_SANS,
            pal.text_secondary,
            &clip_chars(&header, (card_w.saturating_sub(110) / 7).max(16) as usize),
        );
        if self.items.len() > 1 {
            let prev_x = x + card_w.saturating_sub(82);
            let next_x = x + card_w.saturating_sub(44);
            sb.button(
                NODE_APPROVAL_PREV,
                "approval_prev",
                "<",
                ButtonStyle::Secondary,
                prev_x,
                y0 + 5,
                34,
                20,
                pal,
            );
            sb.button(
                NODE_APPROVAL_NEXT,
                "approval_next",
                ">",
                ButtonStyle::Secondary,
                next_x,
                y0 + 5,
                34,
                20,
                pal,
            );
        }
        if self.items.is_empty() {
            sb.text_px(
                x + 12,
                y0 + 36,
                12,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                pal.text_muted,
                "No pending or recorded agent approval tickets.",
            );
        } else {
            let mut ry = y0 + 29;
            let bottom_limit = y0 + req_h.saturating_sub(4);
            let res_max_ch = (card_w.saturating_sub(28) / 7).max(20) as usize;
            let hdr_max_ch = (card_w.saturating_sub(156) / 7).max(14) as usize;
            for (slot, item) in self
                .items
                .iter()
                .skip(self.approval_offset)
                .take(MAX_VISIBLE_ROWS)
                .enumerate()
            {
                let avail_h = bottom_limit.saturating_sub(ry);
                if avail_h < 40 {
                    break;
                }
                let max_detail_lines = ((avail_h.saturating_sub(28)) / 14).clamp(1, 4) as usize;
                let wrapped = wrap_chars(&item.resource, res_max_ch, max_detail_lines);
                let row_h = 26 + (wrapped.len() as u64) * 14 + 4;
                if ry + row_h > bottom_limit {
                    break;
                }
                sb.rounded_rect(
                    x + 8,
                    ry,
                    card_w.saturating_sub(16),
                    row_h,
                    6,
                    pal.bg_elevated,
                );
                let state_col = match item.state.as_str() {
                    "pending" => pal.warning,
                    "approved" => pal.success,
                    "denied" | "expired" => pal.danger,
                    _ => pal.text_muted,
                };
                let head = format!(
                    "#{} [{}] pid={} {}.{}",
                    item.id, item.state, item.pid, item.service, item.action
                );
                sb.text_px(
                    x + 14,
                    ry + 5,
                    12,
                    WEIGHT_MEDIUM,
                    FAMILY_MONO,
                    state_col,
                    &clip_chars(&head, hdr_max_ch),
                );
                for (li, line) in wrapped.iter().enumerate() {
                    sb.text_px(
                        x + 14,
                        ry + 25 + (li as u64) * 14,
                        11,
                        WEIGHT_REGULAR,
                        FAMILY_MONO,
                        pal.text_primary,
                        line,
                    );
                }
                let full_summary = format!("{head} {}", item.resource);
                sb.push_node(
                    NODE_TICKET_LABEL_BASE + slot as u64,
                    "label",
                    &format!("ticket_{}", item.id),
                    &full_summary,
                    "",
                    false,
                    (
                        x + 14,
                        ry + 4,
                        card_w.saturating_sub(156),
                        row_h.saturating_sub(8),
                    ),
                    &[],
                );
                if item.state == "pending" {
                    let app_x = x + card_w.saturating_sub(136);
                    let den_x = x + card_w.saturating_sub(68);
                    sb.button(
                        NODE_APPROVE_BASE + slot as u64,
                        &format!("approve_{}", item.id),
                        "Allow",
                        ButtonStyle::Success,
                        app_x,
                        ry + 3,
                        62,
                        20,
                        pal,
                    );
                    sb.button(
                        NODE_DENY_BASE + slot as u64,
                        &format!("deny_{}", item.id),
                        "Deny",
                        ButtonStyle::Danger,
                        den_x,
                        ry + 3,
                        56,
                        20,
                        pal,
                    );
                }
                ry += row_h + 4;
            }
        }

        // Card 2: Active Persistent CoW Missions.
        sb.card(pal, x, br_y, card_w, br_h, 10);
        sb.text_px(
            x + 12,
            br_y + 8,
            12,
            WEIGHT_BOLD,
            FAMILY_SANS,
            pal.text_secondary,
            "Active CoW Missions",
        );
        let active_missions = self.active_missions();
        if active_missions.is_empty() {
            sb.text_px(
                x + 12,
                br_y + 32,
                12,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                pal.text_muted,
                "No open or submitted persistent missions.",
            );
        } else {
            for (idx, m) in active_missions
                .iter()
                .take(MAX_VISIBLE_BRANCHES)
                .enumerate()
            {
                let ry = br_y + 28 + (idx as u64) * 28;
                if ry + 24 > br_y + br_h.saturating_sub(4) {
                    break;
                }
                sb.rounded_rect(x + 8, ry, card_w.saturating_sub(16), 24, 6, pal.bg_elevated);
                let label = format!(
                    "{} [{}] ({} chg, {} conf)",
                    m.title, m.state, m.changes, m.conflicts
                );
                let max_ch = (card_w.saturating_sub(204) / 7).max(10) as usize;
                sb.text_px(
                    x + 14,
                    center_text_y(ry, 24, 12),
                    12,
                    WEIGHT_MEDIUM,
                    FAMILY_MONO,
                    if m.conflicts > 0 {
                        pal.warning
                    } else if m.state == "submitted" {
                        pal.accent
                    } else {
                        pal.text_primary
                    },
                    &clip_chars(&label, max_ch),
                );

                let diff_x = x + card_w.saturating_sub(192);
                let merge_x = x + card_w.saturating_sub(136);
                let disc_x = x + card_w.saturating_sub(74);
                sb.button(
                    NODE_BR_DIFF_BASE + idx as u64,
                    &format!("mission_card_diff_{}", m.title),
                    "Diff",
                    ButtonStyle::Secondary,
                    diff_x,
                    ry + 2,
                    50,
                    20,
                    pal,
                );
                sb.button(
                    NODE_BR_MERGE_BASE + idx as u64,
                    &format!("mission_card_merge_{}", m.title),
                    "Merge",
                    ButtonStyle::Primary,
                    merge_x,
                    ry + 2,
                    56,
                    20,
                    pal,
                );
                sb.button(
                    NODE_BR_DISCARD_BASE + idx as u64,
                    &format!("mission_card_discard_{}", m.title),
                    "Deny",
                    ButtonStyle::Danger,
                    disc_x,
                    ry + 2,
                    60,
                    20,
                    pal,
                );
            }
        }

        // Card 3: CoW Snapshots + Diff Summary.
        sb.card(pal, x, snap_y, card_w, snap_h, 10);
        sb.text_px(
            x + 12,
            snap_y + 8,
            12,
            WEIGHT_BOLD,
            FAMILY_SANS,
            pal.text_secondary,
            "CoW Snapshots (Diff & Rollback)",
        );
        let diff_y = snap_y + 26;
        let diff_clip = clip_chars(
            &self.diff_summary,
            (card_w.saturating_sub(24) / 7).max(14) as usize,
        );
        sb.text_px(
            x + 12,
            diff_y,
            11,
            WEIGHT_REGULAR,
            FAMILY_MONO,
            pal.accent,
            &diff_clip,
        );
        sb.push_node(
            NODE_DIFF_LABEL,
            "label",
            "diff_summary",
            &self.diff_summary,
            "",
            false,
            (x + 12, diff_y, card_w.saturating_sub(24), 16),
            &[],
        );

        for (idx, snap) in self.snapshots.iter().take(MAX_VISIBLE_SNAPS).enumerate() {
            let ry = diff_y + 18 + (idx as u64) * 26;
            if ry + 22 > snap_y + snap_h.saturating_sub(4) {
                break;
            }
            sb.rounded_rect(x + 8, ry, card_w.saturating_sub(16), 22, 6, pal.bg_elevated);
            sb.text_px(
                x + 14,
                center_text_y(ry, 22, 12),
                12,
                WEIGHT_MEDIUM,
                FAMILY_MONO,
                pal.text_primary,
                snap,
            );
            let diff_x = x + card_w.saturating_sub(148);
            let rb_x = x + card_w.saturating_sub(90);
            sb.button(
                NODE_DIFF_BASE + idx as u64,
                &format!("diff_{snap}"),
                "Diff",
                ButtonStyle::Secondary,
                diff_x,
                ry + 1,
                52,
                20,
                pal,
            );
            sb.button(
                NODE_ROLLBACK_BASE + idx as u64,
                &format!("rollback_{snap}"),
                "Rollback",
                ButtonStyle::Secondary,
                rb_x,
                ry + 1,
                76,
                20,
                pal,
            );
        }

        diff_y
    }

    fn render_missions_tab(
        &self,
        sb: &mut SceneBuilder,
        pal: &ThemePalette,
        x: u64,
        y0: u64,
        card_w: u64,
        status_y: u64,
    ) {
        let list_h = 114u64;
        sb.card(pal, x, y0, card_w, list_h, 10);
        sb.text_px(
            x + 12,
            y0 + 8,
            12,
            WEIGHT_BOLD,
            FAMILY_SANS,
            pal.text_secondary,
            "CoW Mission Sandboxes",
        );

        if self.missions.is_empty() {
            sb.text_px(
                x + 12,
                y0 + 36,
                12,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                pal.text_muted,
                "No CoW missions recorded. Create one via Copilot or `mission create`.",
            );
        } else {
            for (idx, m) in self.missions.iter().take(MAX_VISIBLE_MISSIONS).enumerate() {
                let ry = y0 + 28 + (idx as u64) * 28;
                if ry + 24 > y0 + list_h.saturating_sub(4) {
                    break;
                }
                sb.rounded_rect(x + 8, ry, card_w.saturating_sub(16), 24, 6, pal.bg_elevated);
                let col = match m.state.as_str() {
                    "open" | "submitted" if m.conflicts > 0 => pal.warning,
                    "submitted" => pal.accent,
                    "open" => pal.info,
                    "suspended" => pal.warning,
                    "merged" => pal.success,
                    _ => pal.text_muted,
                };
                let label = if m.reconcile_status != "ok" {
                    format!(
                        "#{} [{}|{}] {} | {} chg",
                        m.id, m.state, m.reconcile_status, m.title, m.changes
                    )
                } else {
                    format!(
                        "#{} [{}] {} | {}/{} stp | {} chg",
                        m.id, m.state, m.title, m.steps_used, m.max_steps, m.changes
                    )
                };
                let max_ch = (card_w.saturating_sub(206) / 7).max(12) as usize;
                sb.text_px(
                    x + 14,
                    center_text_y(ry, 24, 12),
                    12,
                    WEIGHT_MEDIUM,
                    FAMILY_MONO,
                    col,
                    &clip_chars(&label, max_ch),
                );

                let diff_x = x + card_w.saturating_sub(196);
                sb.button(
                    NODE_MISSION_DIFF_BASE + idx as u64,
                    &format!("mission_diff_{}", m.id),
                    "Diff",
                    ButtonStyle::Secondary,
                    diff_x,
                    ry + 2,
                    48,
                    20,
                    pal,
                );
                if m.state == "open" || m.state == "submitted" {
                    let mg_x = x + card_w.saturating_sub(142);
                    let rb_x = x + card_w.saturating_sub(80);
                    sb.button(
                        NODE_MISSION_MERGE_BASE + idx as u64,
                        &format!("mission_merge_{}", m.id),
                        "Merge",
                        ButtonStyle::Primary,
                        mg_x,
                        ry + 2,
                        56,
                        20,
                        pal,
                    );
                    sb.button(
                        NODE_MISSION_ROLLBACK_BASE + idx as u64,
                        &format!("mission_rollback_{}", m.id),
                        "Rollback",
                        ButtonStyle::Secondary,
                        rb_x,
                        ry + 2,
                        68,
                        20,
                        pal,
                    );
                } else if m.state == "merged" && m.undo_available {
                    let rb_x = x + card_w.saturating_sub(86);
                    sb.button(
                        NODE_MISSION_ROLLBACK_BASE + idx as u64,
                        &format!("mission_rollback_{}", m.id),
                        "Undo",
                        ButtonStyle::Secondary,
                        rb_x,
                        ry + 2,
                        74,
                        20,
                        pal,
                    );
                } else if m.state == "suspended" {
                    let rb_x = x + card_w.saturating_sub(86);
                    sb.button(
                        NODE_MISSION_ROLLBACK_BASE + idx as u64,
                        &format!("mission_rollback_{}", m.id),
                        "Discard",
                        ButtonStyle::Danger,
                        rb_x,
                        ry + 2,
                        74,
                        20,
                        pal,
                    );
                } else {
                    let badge_txt = match m.state.as_str() {
                        "undone" => "Undone",
                        "discarded" => "Discarded",
                        _ => "Restored",
                    };
                    sb.badge(
                        badge_txt,
                        BadgeTone::Neutral,
                        x + card_w.saturating_sub(82),
                        ry + 2,
                        70,
                        20,
                        pal,
                    );
                }
            }
        }

        render_side_by_side_panel(
            sb,
            pal,
            self.active_diff.as_ref(),
            x,
            y0 + list_h + 8,
            card_w,
            status_y.saturating_sub(6),
        );
    }

    fn render_audit_tab(
        &self,
        sb: &mut SceneBuilder,
        pal: &ThemePalette,
        x: u64,
        y0: u64,
        card_w: u64,
        status_y: u64,
    ) {
        let grants_h = 136u64;
        sb.card(pal, x, y0, card_w, grants_h, 10);
        sb.text_px(
            x + 12,
            y0 + 8,
            12,
            WEIGHT_BOLD,
            FAMILY_SANS,
            pal.text_secondary,
            "Active Ring-3 Capabilities (1-Click Revoke)",
        );
        if self.subjects.is_empty() {
            sb.text_px(
                x + 12,
                y0 + 36,
                12,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                pal.text_muted,
                "No active non-admin capability grants.",
            );
        } else {
            for (idx, sub) in self.subjects.iter().take(MAX_VISIBLE_SUBJECTS).enumerate() {
                let ry = y0 + 28 + (idx as u64) * 26;
                if ry + 22 > y0 + grants_h.saturating_sub(4) {
                    break;
                }
                sb.rounded_rect(x + 8, ry, card_w.saturating_sub(16), 22, 6, pal.bg_elevated);
                let summary = format!(
                    "PID {:<3} ({} grants): {}",
                    sub.pid, sub.grant_count, sub.scopes
                );
                let max_ch = (card_w.saturating_sub(100) / 7).max(12) as usize;
                sb.text_px(
                    x + 14,
                    center_text_y(ry, 22, 12),
                    12,
                    WEIGHT_REGULAR,
                    FAMILY_MONO,
                    pal.text_primary,
                    &clip_chars(&summary, max_ch),
                );
                sb.button(
                    NODE_REVOKE_BASE + idx as u64,
                    &format!("revoke_pid_{}", sub.pid),
                    "Revoke",
                    ButtonStyle::Danger,
                    x + card_w.saturating_sub(78),
                    ry + 1,
                    66,
                    20,
                    pal,
                );
            }
        }

        let log_y = y0 + grants_h + 8;
        let log_h = status_y.saturating_sub(log_y + 6).max(80);
        sb.card(pal, x, log_y, card_w, log_h, 10);
        sb.text_px(
            x + 12,
            log_y + 8,
            12,
            WEIGHT_BOLD,
            FAMILY_SANS,
            pal.text_secondary,
            "Live Forensic Audit Log (/var/audit.log)",
        );
        if self.audit_rows.is_empty() {
            sb.text_px(
                x + 12,
                log_y + 34,
                12,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                pal.text_muted,
                "No RBus audit entries recorded yet.",
            );
        } else {
            for (idx, row) in self.audit_rows.iter().take(MAX_VISIBLE_AUDIT).enumerate() {
                let ry = log_y + 30 + (idx as u64) * 20;
                if ry + 16 > log_y + log_h.saturating_sub(4) {
                    break;
                }
                let color = match row.outcome.as_str() {
                    "denied" | "revoked" => pal.danger,
                    "confirmation_required" | "expired" => pal.warning,
                    "allowed" => pal.success,
                    _ => pal.text_muted,
                };
                let line = format!(
                    "#{} [{}] pid={} {}.{} {}",
                    row.seq, row.outcome, row.pid, row.service, row.action, row.resource
                );
                let max_ch = (card_w.saturating_sub(24) / 7).max(16) as usize;
                sb.text_px(
                    x + 12,
                    ry,
                    11,
                    WEIGHT_REGULAR,
                    FAMILY_MONO,
                    color,
                    &clip_chars(&line, max_ch),
                );
            }
        }
    }

    fn render_firewall_tab(
        &self,
        sb: &mut SceneBuilder,
        pal: &ThemePalette,
        x: u64,
        y0: u64,
        card_w: u64,
        status_y: u64,
    ) {
        let card_h = status_y.saturating_sub(y0 + 6).max(100);
        sb.card(pal, x, y0, card_w, card_h, 10);
        let hdr = format!(
            "Network Egress Policies (allowed={}, blocked={})",
            self.fw_total_allowed, self.fw_total_blocked
        );
        sb.text_px(
            x + 12,
            y0 + 9,
            12,
            WEIGHT_BOLD,
            FAMILY_SANS,
            pal.text_secondary,
            &clip_chars(&hdr, (card_w.saturating_sub(24) / 7).max(16) as usize),
        );
        sb.divider(pal, x + 1, y0 + 30, card_w.saturating_sub(2));
        if self.fw_rows.is_empty() {
            sb.text_px(
                x + 12,
                y0 + 42,
                12,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                pal.text_muted,
                "No per-app network egress policies configured.",
            );
            return;
        }
        for (idx, row) in self.fw_rows.iter().take(MAX_VISIBLE_FW).enumerate() {
            let ry = y0 + 38 + (idx as u64) * 32;
            if ry + 26 > y0 + card_h.saturating_sub(6) {
                break;
            }
            sb.rounded_rect(x + 8, ry, card_w.saturating_sub(16), 26, 6, pal.bg_elevated);
            let pol_col = if row.policy == "deny" {
                pal.danger
            } else if row.policy == "allow_host" {
                pal.warning
            } else {
                pal.success
            };
            let host_part = if !row.host.is_empty() {
                if row.port > 0 {
                    format!(" ({}:{})", row.host, row.port)
                } else {
                    format!(" ({})", row.host)
                }
            } else {
                String::new()
            };
            let label = format!(
                "[{}] {} {} {} ok={} blk={}",
                row.kind, row.target, row.policy, host_part, row.allowed, row.blocked
            );
            let max_ch = (card_w.saturating_sub(148) / 7).max(12) as usize;
            sb.text_px(
                x + 14,
                center_text_y(ry, 26, 12),
                12,
                WEIGHT_REGULAR,
                FAMILY_MONO,
                pol_col,
                &clip_chars(&label, max_ch),
            );
            let allow_x = x + card_w.saturating_sub(132);
            let deny_x = x + card_w.saturating_sub(66);
            sb.button(
                NODE_FW_ALLOW_BASE + idx as u64,
                &format!("fw_allow_{}", row.target),
                "Allow",
                ButtonStyle::Success,
                allow_x,
                ry + 3,
                60,
                20,
                pal,
            );
            sb.button(
                NODE_FW_DENY_BASE + idx as u64,
                &format!("fw_deny_{}", row.target),
                "Deny",
                ButtonStyle::Danger,
                deny_x,
                ry + 3,
                54,
                20,
                pal,
            );
        }
    }
}
