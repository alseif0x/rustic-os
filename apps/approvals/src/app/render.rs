// SPDX-License-Identifier: Apache-2.0
//! 4-tab semantic scene renderer for Agent Guard (`Approvals`, `Missions`, `Audit/Grants`,
//! `Firewall`).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::Value;

use super::diff::render_side_by_side_panel;
use super::state::{GuardState, GuardTab};
use super::{
    ALLOWED_TEXT, APPROVE_BG, BG_COLOR, BORDER_COLOR, CYAN_TEXT, DENIED_TEXT, DENY_BG, HEADER_BG,
    MAX_VISIBLE_AUDIT, MAX_VISIBLE_BRANCHES, MAX_VISIBLE_FW, MAX_VISIBLE_MISSIONS,
    MAX_VISIBLE_ROWS, MAX_VISIBLE_SNAPS, MAX_VISIBLE_SUBJECTS, NODE_APPROVE_BASE,
    NODE_BR_DIFF_BASE, NODE_BR_DISCARD_BASE, NODE_BR_MERGE_BASE, NODE_DENY_BASE, NODE_DIFF_BASE,
    NODE_DIFF_LABEL, NODE_FW_ALLOW_BASE, NODE_FW_DENY_BASE, NODE_MISSION_DIFF_BASE,
    NODE_MISSION_MERGE_BASE, NODE_MISSION_ROLLBACK_BASE, NODE_REFRESH, NODE_REVOKE_BASE,
    NODE_ROLLBACK_BASE, NODE_STATUS_LABEL, NODE_TAB_APPROVALS, NODE_TAB_AUDIT, NODE_TAB_FIREWALL,
    NODE_TAB_MISSIONS, REFRESH_BG, ROW_BG, STATUS_BG, TAB_INACTIVE_BG, TEXT_MUTED, TEXT_PRIMARY,
    WARN_TEXT, cmd_rect, cmd_text, make_node,
};

impl GuardState {
    pub(super) fn render_scene(&self) -> (Vec<Value>, Vec<Value>) {
        let w = u64::from(self.client_w);
        let h = u64::from(self.client_h);
        let refresh_x = w.saturating_sub(80);
        let tab_fw_x = w.saturating_sub(164);
        let tab_aud_x = w.saturating_sub(274);
        let tab_mis_x = w.saturating_sub(358);
        let tab_app_x = w.saturating_sub(448);

        let mut child_ids = vec![
            Value::U64(NODE_TAB_APPROVALS),
            Value::U64(NODE_TAB_MISSIONS),
            Value::U64(NODE_TAB_AUDIT),
            Value::U64(NODE_TAB_FIREWALL),
            Value::U64(NODE_REFRESH),
            Value::U64(NODE_DIFF_LABEL),
            Value::U64(NODE_STATUS_LABEL),
        ];
        let mut nodes = Vec::new();
        let tab_bg = |t| {
            if self.tab == t {
                REFRESH_BG
            } else {
                TAB_INACTIVE_BG
            }
        };

        let mut cmds = vec![
            cmd_rect("fill_rect", 0, 0, w, h, BG_COLOR),
            cmd_rect("fill_rect", 0, 0, w, 34, HEADER_BG),
            cmd_text(10, 9, TEXT_PRIMARY, "Agent Guard"),
            cmd_rect(
                "fill_rect",
                tab_app_x,
                5,
                84,
                24,
                tab_bg(GuardTab::Approvals),
            ),
            cmd_text(tab_app_x + 6, 9, TEXT_PRIMARY, "Approvals"),
            cmd_rect(
                "fill_rect",
                tab_mis_x,
                5,
                78,
                24,
                tab_bg(GuardTab::Missions),
            ),
            cmd_text(tab_mis_x + 7, 9, TEXT_PRIMARY, "Missions"),
            cmd_rect("fill_rect", tab_aud_x, 5, 104, 24, tab_bg(GuardTab::Audit)),
            cmd_text(tab_aud_x + 4, 9, TEXT_PRIMARY, "Audit/Grants"),
            cmd_rect("fill_rect", tab_fw_x, 5, 78, 24, tab_bg(GuardTab::Firewall)),
            cmd_text(tab_fw_x + 7, 9, TEXT_PRIMARY, "Firewall"),
            cmd_rect("fill_rect", refresh_x, 5, 72, 24, REFRESH_BG),
            cmd_text(refresh_x + 8, 9, TEXT_PRIMARY, "Refresh"),
        ];

        let mut row_nodes = Vec::new();
        let diff_y = match self.tab {
            GuardTab::Firewall => {
                self.render_firewall_tab(w, h, &mut cmds, &mut child_ids, &mut row_nodes);
                38
            }
            GuardTab::Audit => {
                self.render_audit_tab(w, h, &mut cmds, &mut child_ids, &mut row_nodes);
                184
            }
            GuardTab::Missions => {
                self.render_missions_tab(w, h, &mut cmds, &mut child_ids, &mut row_nodes);
                156
            }
            GuardTab::Approvals => {
                self.render_approvals_tab(w, h, &mut cmds, &mut child_ids, &mut row_nodes)
            }
        };

        let status_y = h.saturating_sub(24);
        cmds.push(cmd_rect("fill_rect", 0, status_y, w, 24, STATUS_BG));
        cmds.push(cmd_text(10, status_y + 4, TEXT_MUTED, &self.status_line));

        nodes.push(make_node(
            0,
            "window",
            "Agent Guard",
            &self.status_line,
            (0, 0, w, h),
            &[],
            child_ids,
        ));
        nodes.push(make_node(
            NODE_TAB_APPROVALS,
            "button",
            "tab_approvals",
            "Approvals",
            (tab_app_x, 5, 84, 24),
            &["focus", "click"],
            Vec::new(),
        ));
        nodes.push(make_node(
            NODE_TAB_MISSIONS,
            "button",
            "tab_missions",
            "Missions",
            (tab_mis_x, 5, 78, 24),
            &["focus", "click"],
            Vec::new(),
        ));
        nodes.push(make_node(
            NODE_TAB_AUDIT,
            "button",
            "tab_audit",
            "Audit/Grants",
            (tab_aud_x, 5, 104, 24),
            &["focus", "click"],
            Vec::new(),
        ));
        nodes.push(make_node(
            NODE_TAB_FIREWALL,
            "button",
            "tab_firewall",
            "Firewall",
            (tab_fw_x, 5, 78, 24),
            &["focus", "click"],
            Vec::new(),
        ));
        nodes.push(make_node(
            NODE_REFRESH,
            "button",
            "refresh",
            "Refresh",
            (refresh_x, 5, 72, 24),
            &["focus", "click"],
            Vec::new(),
        ));
        nodes.push(make_node(
            NODE_DIFF_LABEL,
            "label",
            "diff_summary",
            &self.diff_summary,
            (12, diff_y, w.saturating_sub(24), 18),
            &[],
            Vec::new(),
        ));
        nodes.push(make_node(
            NODE_STATUS_LABEL,
            "label",
            "status",
            &self.status_line,
            (10, status_y + 4, w.saturating_sub(20), 18),
            &[],
            Vec::new(),
        ));
        nodes.extend(row_nodes);
        (nodes, cmds)
    }

    fn render_missions_tab(
        &self,
        w: u64,
        h: u64,
        cmds: &mut Vec<Value>,
        child_ids: &mut Vec<Value>,
        row_nodes: &mut Vec<Value>,
    ) {
        cmds.push(cmd_rect("fill_rect", 0, 36, w, 22, HEADER_BG));
        cmds.push(cmd_text(
            10,
            39,
            TEXT_PRIMARY,
            "CoW Mission Sandboxes (Branches / Budgets / 1-Click Merge & Rollback)",
        ));

        if self.missions.is_empty() {
            cmds.push(cmd_text(
                14,
                68,
                TEXT_MUTED,
                "No CoW missions recorded. Create one via Copilot [AI] or `mission create`.",
            ));
        } else {
            for (idx, m) in self.missions.iter().take(MAX_VISIBLE_MISSIONS).enumerate() {
                let y = 62 + (idx as u64) * 28;
                cmds.push(cmd_rect(
                    "fill_rect",
                    8,
                    y,
                    w.saturating_sub(16),
                    24,
                    ROW_BG,
                ));
                cmds.push(cmd_rect(
                    "border",
                    8,
                    y,
                    w.saturating_sub(16),
                    24,
                    BORDER_COLOR,
                ));

                let col = match m.state.as_str() {
                    "open" => {
                        if m.conflicts > 0 {
                            WARN_TEXT
                        } else {
                            CYAN_TEXT
                        }
                    }
                    "merged" => ALLOWED_TEXT,
                    _ => TEXT_MUTED,
                };
                let label = format!(
                    "#{} [{}] {} | pid={} {}/{} stp | {} chg | {}",
                    m.id,
                    m.state,
                    m.title,
                    m.subject_pid,
                    m.steps_used,
                    m.max_steps,
                    m.changes,
                    m.egress_policy
                );
                let max_ch = (w.saturating_sub(226) / 8).max(14) as usize;
                let clipped: String = label.chars().take(max_ch).collect();
                cmds.push(cmd_text(14, y + 4, col, &clipped));

                let diff_id = NODE_MISSION_DIFF_BASE + idx as u64;
                let merge_id = NODE_MISSION_MERGE_BASE + idx as u64;
                let rb_id = NODE_MISSION_ROLLBACK_BASE + idx as u64;

                let diff_x = w.saturating_sub(206);
                cmds.push(cmd_rect("fill_rect", diff_x, y + 2, 52, 20, REFRESH_BG));
                cmds.push(cmd_text(diff_x + 10, y + 4, TEXT_PRIMARY, "Diff"));
                child_ids.push(Value::U64(diff_id));
                row_nodes.push(make_node(
                    diff_id,
                    "button",
                    &format!("mission_diff_{}", m.id),
                    "Diff",
                    (diff_x, y + 2, 52, 20),
                    &["focus", "click"],
                    Vec::new(),
                ));

                if m.state == "open" {
                    let mg_x = w.saturating_sub(148);
                    let rb_x = w.saturating_sub(84);
                    cmds.push(cmd_rect("fill_rect", mg_x, y + 2, 58, 20, APPROVE_BG));
                    cmds.push(cmd_text(mg_x + 9, y + 4, TEXT_PRIMARY, "Merge"));
                    cmds.push(cmd_rect("fill_rect", rb_x, y + 2, 72, 20, DENY_BG));
                    cmds.push(cmd_text(rb_x + 4, y + 4, TEXT_PRIMARY, "Rollback"));
                    child_ids.push(Value::U64(merge_id));
                    child_ids.push(Value::U64(rb_id));
                    row_nodes.push(make_node(
                        merge_id,
                        "button",
                        &format!("mission_merge_{}", m.id),
                        "Merge",
                        (mg_x, y + 2, 58, 20),
                        &["focus", "click"],
                        Vec::new(),
                    ));
                    row_nodes.push(make_node(
                        rb_id,
                        "button",
                        &format!("mission_rollback_{}", m.id),
                        "Rollback",
                        (rb_x, y + 2, 72, 20),
                        &["focus", "click"],
                        Vec::new(),
                    ));
                } else if m.state == "merged" {
                    let rb_x = w.saturating_sub(92);
                    cmds.push(cmd_rect("fill_rect", rb_x, y + 2, 80, 20, DENY_BG));
                    cmds.push(cmd_text(rb_x + 8, y + 4, TEXT_PRIMARY, "Rollback"));
                    child_ids.push(Value::U64(rb_id));
                    row_nodes.push(make_node(
                        rb_id,
                        "button",
                        &format!("mission_rollback_{}", m.id),
                        "Rollback",
                        (rb_x, y + 2, 80, 20),
                        &["focus", "click"],
                        Vec::new(),
                    ));
                } else {
                    cmds.push(cmd_text(
                        w.saturating_sub(90),
                        y + 4,
                        TEXT_MUTED,
                        "Restored",
                    ));
                }
            }
        }

        render_side_by_side_panel(
            self.active_diff.as_ref(),
            152,
            w,
            h,
            cmds,
            child_ids,
            row_nodes,
        );
    }

    fn render_firewall_tab(
        &self,
        w: u64,
        h: u64,
        cmds: &mut Vec<Value>,
        child_ids: &mut Vec<Value>,
        row_nodes: &mut Vec<Value>,
    ) {
        let hdr = format!(
            "Per-App Network Egress Firewall (allowed={}, blocked={})",
            self.fw_total_allowed, self.fw_total_blocked
        );
        cmds.push(cmd_rect("fill_rect", 0, 38, w, 24, HEADER_BG));
        cmds.push(cmd_text(10, 42, TEXT_PRIMARY, &hdr));
        if self.fw_rows.is_empty() {
            cmds.push(cmd_text(
                14,
                72,
                TEXT_MUTED,
                "No per-app network egress policies configured.",
            ));
            return;
        }
        for (idx, row) in self.fw_rows.iter().take(MAX_VISIBLE_FW).enumerate() {
            let y = 68 + (idx as u64) * 34;
            if y + 30 > h.saturating_sub(28) {
                break;
            }
            cmds.push(cmd_rect(
                "fill_rect",
                8,
                y,
                w.saturating_sub(16),
                28,
                ROW_BG,
            ));
            cmds.push(cmd_rect(
                "border",
                8,
                y,
                w.saturating_sub(16),
                28,
                BORDER_COLOR,
            ));
            let pol_col = if row.policy == "deny" {
                DENIED_TEXT
            } else if row.policy == "allow_host" {
                WARN_TEXT
            } else {
                ALLOWED_TEXT
            };
            let host_part = if !row.host.is_empty() {
                if row.port > 0 {
                    format!("({}:{})", row.host, row.port)
                } else {
                    format!("({})", row.host)
                }
            } else {
                String::new()
            };
            let label = format!(
                "[{}] {:<10} {:<10}{} ok={} blk={}",
                row.kind, row.target, row.policy, host_part, row.allowed, row.blocked
            );
            let max_chars = ((w.saturating_sub(164)) / 8).max(12) as usize;
            let clipped: String = label.chars().take(max_chars).collect();
            cmds.push(cmd_text(14, y + 6, pol_col, &clipped));

            let allow_id = NODE_FW_ALLOW_BASE + idx as u64;
            let deny_id = NODE_FW_DENY_BASE + idx as u64;
            let allow_x = w.saturating_sub(148);
            let deny_x = w.saturating_sub(74);
            cmds.push(cmd_rect("fill_rect", allow_x, y + 4, 68, 20, APPROVE_BG));
            cmds.push(cmd_text(allow_x + 12, y + 6, TEXT_PRIMARY, "Allow"));
            cmds.push(cmd_rect("fill_rect", deny_x, y + 4, 60, 20, DENY_BG));
            cmds.push(cmd_text(deny_x + 12, y + 6, TEXT_PRIMARY, "Deny"));
            child_ids.push(Value::U64(allow_id));
            child_ids.push(Value::U64(deny_id));
            row_nodes.push(make_node(
                allow_id,
                "button",
                &format!("fw_allow_{}", row.target),
                "Allow",
                (allow_x, y + 4, 68, 20),
                &["focus", "click"],
                Vec::new(),
            ));
            row_nodes.push(make_node(
                deny_id,
                "button",
                &format!("fw_deny_{}", row.target),
                "Deny",
                (deny_x, y + 4, 60, 20),
                &["focus", "click"],
                Vec::new(),
            ));
        }
    }

    fn render_audit_tab(
        &self,
        w: u64,
        h: u64,
        cmds: &mut Vec<Value>,
        child_ids: &mut Vec<Value>,
        row_nodes: &mut Vec<Value>,
    ) {
        cmds.push(cmd_rect("fill_rect", 0, 38, w, 22, HEADER_BG));
        cmds.push(cmd_text(
            10,
            41,
            TEXT_PRIMARY,
            "Active Ring-3 Capabilities (1-Click Revoke)",
        ));
        if self.subjects.is_empty() {
            cmds.push(cmd_text(
                14,
                68,
                TEXT_MUTED,
                "No active non-admin capability grants.",
            ));
        } else {
            for (idx, sub) in self.subjects.iter().take(MAX_VISIBLE_SUBJECTS).enumerate() {
                let y = 64 + (idx as u64) * 28;
                cmds.push(cmd_rect(
                    "fill_rect",
                    8,
                    y,
                    w.saturating_sub(16),
                    24,
                    ROW_BG,
                ));
                cmds.push(cmd_rect(
                    "border",
                    8,
                    y,
                    w.saturating_sub(16),
                    24,
                    BORDER_COLOR,
                ));
                let summary = format!(
                    "PID {:<3} ({} grants): {}",
                    sub.pid, sub.grant_count, sub.scopes
                );
                let max_chars = ((w.saturating_sub(106)) / 8).max(12) as usize;
                let clipped: String = summary.chars().take(max_chars).collect();
                cmds.push(cmd_text(14, y + 4, TEXT_PRIMARY, &clipped));

                let rev_id = NODE_REVOKE_BASE + idx as u64;
                let rev_x = w.saturating_sub(84);
                cmds.push(cmd_rect("fill_rect", rev_x, y + 2, 70, 20, DENY_BG));
                cmds.push(cmd_text(rev_x + 11, y + 4, TEXT_PRIMARY, "Revoke"));
                child_ids.push(Value::U64(rev_id));
                row_nodes.push(make_node(
                    rev_id,
                    "button",
                    &format!("revoke_pid_{}", sub.pid),
                    "Revoke",
                    (rev_x, y + 2, 70, 20),
                    &["focus", "click"],
                    Vec::new(),
                ));
            }
        }

        let audit_y = 184u64;
        cmds.push(cmd_rect("fill_rect", 0, audit_y, w, 22, HEADER_BG));
        cmds.push(cmd_text(
            10,
            audit_y + 3,
            TEXT_PRIMARY,
            "Live Forensic Audit Log (/var/audit.log)",
        ));
        if self.audit_rows.is_empty() {
            cmds.push(cmd_text(
                14,
                audit_y + 28,
                TEXT_MUTED,
                "No RBus audit entries recorded yet.",
            ));
        } else {
            for (idx, row) in self.audit_rows.iter().take(MAX_VISIBLE_AUDIT).enumerate() {
                let y = audit_y + 26 + (idx as u64) * 22;
                if y + 18 > h.saturating_sub(26) {
                    break;
                }
                let color = match row.outcome.as_str() {
                    "denied" | "revoked" => DENIED_TEXT,
                    "confirmation_required" | "expired" => WARN_TEXT,
                    "allowed" => ALLOWED_TEXT,
                    _ => TEXT_MUTED,
                };
                let line = format!(
                    "#{} [{}] pid={} {}.{} {}",
                    row.seq, row.outcome, row.pid, row.service, row.action, row.resource
                );
                let max_chars = ((w.saturating_sub(20)) / 8).max(16) as usize;
                let clipped: String = line.chars().take(max_chars).collect();
                cmds.push(cmd_text(12, y, color, &clipped));
            }
        }
    }

    fn render_approvals_tab(
        &self,
        w: u64,
        h: u64,
        cmds: &mut Vec<Value>,
        child_ids: &mut Vec<Value>,
        row_nodes: &mut Vec<Value>,
    ) -> u64 {
        let branch_section_y = 136u64;
        let snap_section_y = h.saturating_sub(148).max(branch_section_y + 106);

        if self.items.is_empty() {
            cmds.push(cmd_text(
                14,
                52,
                TEXT_MUTED,
                "No pending or recorded agent approval tickets.",
            ));
        } else {
            for (idx, item) in self.items.iter().take(MAX_VISIBLE_ROWS).enumerate() {
                let y = 42 + (idx as u64) * 30;
                if y + 26 > branch_section_y.saturating_sub(6) {
                    break;
                }
                cmds.push(cmd_rect(
                    "fill_rect",
                    8,
                    y,
                    w.saturating_sub(16),
                    28,
                    ROW_BG,
                ));
                cmds.push(cmd_rect(
                    "border",
                    8,
                    y,
                    w.saturating_sub(16),
                    28,
                    BORDER_COLOR,
                ));
                let summary = format!(
                    "#{} [{}] pid={} {}.{} {}",
                    item.id, item.state, item.pid, item.service, item.action, item.resource
                );
                let max_chars = ((w.saturating_sub(176)) / 8).max(12) as usize;
                let clipped: String = summary.chars().take(max_chars).collect();
                cmds.push(cmd_text(14, y + 6, TEXT_PRIMARY, &clipped));

                if item.state == "pending" {
                    let approve_id = NODE_APPROVE_BASE + idx as u64;
                    let deny_id = NODE_DENY_BASE + idx as u64;
                    let app_x = w.saturating_sub(152);
                    let den_x = w.saturating_sub(74);
                    cmds.push(cmd_rect("fill_rect", app_x, y + 3, 72, 22, APPROVE_BG));
                    cmds.push(cmd_text(app_x + 8, y + 6, TEXT_PRIMARY, "Approve"));
                    cmds.push(cmd_rect("fill_rect", den_x, y + 3, 60, 22, DENY_BG));
                    cmds.push(cmd_text(den_x + 12, y + 6, TEXT_PRIMARY, "Deny"));

                    child_ids.push(Value::U64(approve_id));
                    child_ids.push(Value::U64(deny_id));
                    row_nodes.push(make_node(
                        approve_id,
                        "button",
                        &format!("approve_{}", item.id),
                        "Approve",
                        (app_x, y + 3, 72, 22),
                        &["focus", "click"],
                        Vec::new(),
                    ));
                    row_nodes.push(make_node(
                        deny_id,
                        "button",
                        &format!("deny_{}", item.id),
                        "Deny",
                        (den_x, y + 3, 60, 22),
                        &["focus", "click"],
                        Vec::new(),
                    ));
                }
            }
        }

        cmds.push(cmd_rect("fill_rect", 0, branch_section_y, w, 22, HEADER_BG));
        cmds.push(cmd_text(
            10,
            branch_section_y + 3,
            TEXT_PRIMARY,
            "CoW Sandbox Branches (Diff / Merge / Discard)",
        ));
        if self.branches.is_empty() {
            cmds.push(cmd_text(
                14,
                branch_section_y + 28,
                TEXT_MUTED,
                "No open agent sandbox branches.",
            ));
        } else {
            for (idx, br) in self.branches.iter().take(MAX_VISIBLE_BRANCHES).enumerate() {
                let y = branch_section_y + 26 + (idx as u64) * 26;
                if y + 22 > snap_section_y.saturating_sub(4) {
                    break;
                }
                cmds.push(cmd_rect(
                    "fill_rect",
                    8,
                    y,
                    w.saturating_sub(16),
                    22,
                    ROW_BG,
                ));
                let label = format!("{} ({} chg, {} conf)", br.name, br.changes, br.conflicts);
                let max_ch = (w.saturating_sub(232) / 8).max(10) as usize;
                let clip: String = label.chars().take(max_ch).collect();
                cmds.push(cmd_text(14, y + 3, TEXT_PRIMARY, &clip));

                let diff_id = NODE_BR_DIFF_BASE + idx as u64;
                let merge_id = NODE_BR_MERGE_BASE + idx as u64;
                let disc_id = NODE_BR_DISCARD_BASE + idx as u64;
                let diff_x = w.saturating_sub(212);
                let merge_x = w.saturating_sub(152);
                let disc_x = w.saturating_sub(84);
                cmds.push(cmd_rect("fill_rect", diff_x, y + 1, 54, 20, REFRESH_BG));
                cmds.push(cmd_text(diff_x + 10, y + 3, TEXT_PRIMARY, "Diff"));
                cmds.push(cmd_rect("fill_rect", merge_x, y + 1, 62, 20, APPROVE_BG));
                cmds.push(cmd_text(merge_x + 10, y + 3, TEXT_PRIMARY, "Merge"));
                cmds.push(cmd_rect("fill_rect", disc_x, y + 1, 72, 20, DENY_BG));
                cmds.push(cmd_text(disc_x + 8, y + 3, TEXT_PRIMARY, "Discard"));

                child_ids.push(Value::U64(diff_id));
                child_ids.push(Value::U64(merge_id));
                child_ids.push(Value::U64(disc_id));
                row_nodes.push(make_node(
                    diff_id,
                    "button",
                    &format!("br_diff_{}", br.name),
                    "Diff",
                    (diff_x, y + 1, 54, 20),
                    &["focus", "click"],
                    Vec::new(),
                ));
                row_nodes.push(make_node(
                    merge_id,
                    "button",
                    &format!("br_merge_{}", br.name),
                    "Merge",
                    (merge_x, y + 1, 62, 20),
                    &["focus", "click"],
                    Vec::new(),
                ));
                row_nodes.push(make_node(
                    disc_id,
                    "button",
                    &format!("br_discard_{}", br.name),
                    "Discard",
                    (disc_x, y + 1, 72, 20),
                    &["focus", "click"],
                    Vec::new(),
                ));
            }
        }

        cmds.push(cmd_rect("fill_rect", 0, snap_section_y, w, 24, HEADER_BG));
        cmds.push(cmd_text(
            10,
            snap_section_y + 4,
            TEXT_PRIMARY,
            "CoW Snapshots (1-Click Diff & Rollback)",
        ));
        let diff_y = snap_section_y + 28;
        let max_diff_chars = (w.saturating_sub(24) / 8).max(16) as usize;
        let diff_clip: String = self.diff_summary.chars().take(max_diff_chars).collect();
        cmds.push(cmd_text(12, diff_y, TEXT_MUTED, &diff_clip));

        for (idx, snap) in self.snapshots.iter().take(MAX_VISIBLE_SNAPS).enumerate() {
            let y = diff_y + 22 + (idx as u64) * 26;
            if y + 22 > h.saturating_sub(26) {
                break;
            }
            cmds.push(cmd_rect(
                "fill_rect",
                8,
                y,
                w.saturating_sub(16),
                22,
                ROW_BG,
            ));
            cmds.push(cmd_text(14, y + 3, TEXT_PRIMARY, snap));

            let diff_btn_id = NODE_DIFF_BASE + idx as u64;
            let rb_btn_id = NODE_ROLLBACK_BASE + idx as u64;
            let diff_x = w.saturating_sub(156);
            let rb_x = w.saturating_sub(92);
            cmds.push(cmd_rect("fill_rect", diff_x, y + 1, 56, 20, REFRESH_BG));
            cmds.push(cmd_text(diff_x + 12, y + 3, TEXT_PRIMARY, "Diff"));
            cmds.push(cmd_rect("fill_rect", rb_x, y + 1, 80, 20, DENY_BG));
            cmds.push(cmd_text(rb_x + 8, y + 3, TEXT_PRIMARY, "Rollback"));

            child_ids.push(Value::U64(diff_btn_id));
            child_ids.push(Value::U64(rb_btn_id));
            row_nodes.push(make_node(
                diff_btn_id,
                "button",
                &format!("diff_{snap}"),
                "Diff",
                (diff_x, y + 1, 56, 20),
                &["focus", "click"],
                Vec::new(),
            ));
            row_nodes.push(make_node(
                rb_btn_id,
                "button",
                &format!("rollback_{snap}"),
                "Rollback",
                (rb_x, y + 1, 80, 20),
                &["focus", "click"],
                Vec::new(),
            ));
        }

        diff_y
    }
}
