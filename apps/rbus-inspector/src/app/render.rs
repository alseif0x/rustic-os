// SPDX-License-Identifier: Apache-2.0
//! 4-tab semantic scene renderer for Live `RBus` Inspector
//! (`Subjects`, `Events`, `Services`, `UI Trees`).

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::Value;

use super::state::{InspectorState, InspectorTab};
use super::{
    AMBER_TEXT, BG_COLOR, BORDER_COLOR, CRIMSON_BG, CRIMSON_TEXT, CYAN_TEXT, EMERALD_BG,
    EMERALD_TEXT, HEADER_BG, MAX_VISIBLE_EVENTS, MAX_VISIBLE_FW, MAX_VISIBLE_MISSIONS,
    MAX_VISIBLE_SUBJECTS, MAX_VISIBLE_TREE_NODES, MAX_VISIBLE_WF_DEFS, MAX_VISIBLE_WINDOWS,
    NODE_REFRESH, NODE_REVOKE_BASE, NODE_STATUS_LABEL, NODE_SUMMARY_LABEL, NODE_TAB_EVENTS,
    NODE_TAB_SERVICES, NODE_TAB_SUBJECTS, NODE_TAB_TREES, NODE_TREE_ROW_BASE, NODE_WF_RUN_BASE,
    NODE_WIN_SEL_BASE, PANEL_BG, ROW_BG, ROW_SEL_BG, STATUS_BG, TAB_ACTIVE_BG, TAB_INACTIVE_BG,
    TEXT_MUTED, TEXT_PRIMARY, cmd_rect, cmd_text, make_node, truncate_ascii,
};

impl InspectorState {
    pub(super) fn render_scene(&self) -> (Vec<Value>, Vec<Value>) {
        let w = u64::from(self.client_w);
        let h = u64::from(self.client_h);

        let refresh_x = w.saturating_sub(76);
        let tab_trees_x = w.saturating_sub(162);
        let tab_svcs_x = w.saturating_sub(248);
        let tab_ev_x = w.saturating_sub(320);
        let tab_sub_x = w.saturating_sub(406);

        let tab_bg = |t| {
            if self.tab == t {
                TAB_ACTIVE_BG
            } else {
                TAB_INACTIVE_BG
            }
        };

        let mut child_ids = vec![
            Value::U64(NODE_TAB_SUBJECTS),
            Value::U64(NODE_TAB_EVENTS),
            Value::U64(NODE_TAB_SERVICES),
            Value::U64(NODE_TAB_TREES),
            Value::U64(NODE_REFRESH),
            Value::U64(NODE_SUMMARY_LABEL),
            Value::U64(NODE_STATUS_LABEL),
        ];

        let summary = self.summary_banner();
        let mut cmds = vec![
            cmd_rect("fill_rect", 0, 0, w, h, BG_COLOR),
            cmd_rect("fill_rect", 0, 0, w, 34, HEADER_BG),
            cmd_text(10, 9, CYAN_TEXT, "RBus Inspector"),
            cmd_rect(
                "fill_rect",
                tab_sub_x,
                5,
                80,
                24,
                tab_bg(InspectorTab::Subjects),
            ),
            cmd_text(tab_sub_x + 8, 9, TEXT_PRIMARY, "Subjects"),
            cmd_rect(
                "fill_rect",
                tab_ev_x,
                5,
                66,
                24,
                tab_bg(InspectorTab::Events),
            ),
            cmd_text(tab_ev_x + 9, 9, TEXT_PRIMARY, "Events"),
            cmd_rect(
                "fill_rect",
                tab_svcs_x,
                5,
                80,
                24,
                tab_bg(InspectorTab::Services),
            ),
            cmd_text(tab_svcs_x + 8, 9, TEXT_PRIMARY, "Services"),
            cmd_rect(
                "fill_rect",
                tab_trees_x,
                5,
                80,
                24,
                tab_bg(InspectorTab::Trees),
            ),
            cmd_text(tab_trees_x + 8, 9, TEXT_PRIMARY, "UI Trees"),
            cmd_rect("fill_rect", refresh_x, 5, 68, 24, TAB_ACTIVE_BG),
            cmd_text(refresh_x + 6, 9, TEXT_PRIMARY, "Refresh"),
            // Live summary strip
            cmd_rect("fill_rect", 8, 40, w.saturating_sub(16), 24, PANEL_BG),
            cmd_rect("border", 8, 40, w.saturating_sub(16), 24, BORDER_COLOR),
            cmd_text(16, 44, EMERALD_TEXT, &truncate_ascii(&summary, 88)),
        ];

        let mut extra_nodes = Vec::new();
        match self.tab {
            InspectorTab::Subjects => {
                self.render_subjects_tab(w, &mut cmds, &mut child_ids, &mut extra_nodes);
            }
            InspectorTab::Events => {
                self.render_events_tab(w, &mut cmds);
            }
            InspectorTab::Services => {
                self.render_services_tab(w, &mut cmds, &mut child_ids, &mut extra_nodes);
            }
            InspectorTab::Trees => {
                self.render_trees_tab(w, h, &mut cmds, &mut child_ids, &mut extra_nodes);
            }
        }

        let status_y = h.saturating_sub(24);
        cmds.push(cmd_rect("fill_rect", 0, status_y, w, 24, STATUS_BG));
        cmds.push(cmd_text(
            10,
            status_y + 4,
            TEXT_MUTED,
            &truncate_ascii(&self.status_line, 90),
        ));

        let mut nodes = vec![
            make_node(
                0,
                "window",
                "RBus Inspector",
                &self.status_line,
                (0, 0, w, h),
                &[],
                child_ids,
            ),
            make_node(
                NODE_TAB_SUBJECTS,
                "button",
                "tab_subjects",
                "Subjects",
                (tab_sub_x, 5, 80, 24),
                &["focus", "click"],
                Vec::new(),
            ),
            make_node(
                NODE_TAB_EVENTS,
                "button",
                "tab_events",
                "Events",
                (tab_ev_x, 5, 66, 24),
                &["focus", "click"],
                Vec::new(),
            ),
            make_node(
                NODE_TAB_SERVICES,
                "button",
                "tab_services",
                "Services",
                (tab_svcs_x, 5, 80, 24),
                &["focus", "click"],
                Vec::new(),
            ),
            make_node(
                NODE_TAB_TREES,
                "button",
                "tab_trees",
                "UI Trees",
                (tab_trees_x, 5, 80, 24),
                &["focus", "click"],
                Vec::new(),
            ),
            make_node(
                NODE_REFRESH,
                "button",
                "refresh",
                "Refresh",
                (refresh_x, 5, 68, 24),
                &["focus", "click"],
                Vec::new(),
            ),
            make_node(
                NODE_SUMMARY_LABEL,
                "label",
                "inspector_summary",
                &summary,
                (8, 40, w.saturating_sub(16), 24),
                &[],
                Vec::new(),
            ),
            make_node(
                NODE_STATUS_LABEL,
                "label",
                "inspector_status",
                &self.status_line,
                (0, status_y, w, 24),
                &[],
                Vec::new(),
            ),
        ];
        nodes.extend(extra_nodes);
        (nodes, cmds)
    }

    fn render_subjects_tab(
        &self,
        w: u64,
        cmds: &mut Vec<Value>,
        child_ids: &mut Vec<Value>,
        nodes: &mut Vec<Value>,
    ) {
        let inner_w = w.saturating_sub(16);
        cmds.push(cmd_text(
            12,
            72,
            CYAN_TEXT,
            "Active Subjects & Scoped ADR-0002 Capability Grants",
        ));

        let mut y = 92u64;
        if self.subjects.is_empty() {
            cmds.push(cmd_rect("fill_rect", 8, y, inner_w, 26, ROW_BG));
            cmds.push(cmd_text(
                16,
                y + 5,
                TEXT_MUTED,
                "No active non-revoked capability grants registered.",
            ));
            y += 32;
        } else {
            for (idx, sub) in self.subjects.iter().take(MAX_VISIBLE_SUBJECTS).enumerate() {
                let btn_w = 72u64;
                let btn_x = w.saturating_sub(btn_w + 14);
                cmds.push(cmd_rect("fill_rect", 8, y, inner_w, 26, ROW_BG));
                cmds.push(cmd_rect("border", 8, y, inner_w, 26, BORDER_COLOR));
                let line = format!(
                    "PID {:<3} | {:>2} grants | [{}] {} | {}",
                    sub.pid, sub.active_grants, sub.actions_mask, sub.ttl_label, sub.scopes
                );
                cmds.push(cmd_text(
                    16,
                    y + 5,
                    TEXT_PRIMARY,
                    &truncate_ascii(&line, 76),
                ));
                cmds.push(cmd_rect("fill_rect", btn_x, y + 3, btn_w, 20, CRIMSON_BG));
                cmds.push(cmd_text(btn_x + 12, y + 5, TEXT_PRIMARY, "Revoke"));

                let nid = NODE_REVOKE_BASE + idx as u64;
                child_ids.push(Value::U64(nid));
                nodes.push(make_node(
                    nid,
                    "button",
                    &format!("revoke_pid_{}", sub.pid),
                    "Revoke",
                    (btn_x, y + 3, btn_w, 20),
                    &["focus", "click"],
                    Vec::new(),
                ));
                y += 30;
            }
        }

        let m_header_y = y.max(276);
        cmds.push(cmd_text(
            12,
            m_header_y,
            AMBER_TEXT,
            "Active CoW Mission Sandboxes (M61/M63)",
        ));
        let mut my = m_header_y + 20;
        if self.missions.is_empty() {
            cmds.push(cmd_rect("fill_rect", 8, my, inner_w, 24, ROW_BG));
            cmds.push(cmd_text(
                16,
                my + 4,
                TEXT_MUTED,
                "No missions yet. Run an AI mission or offline workflow to inspect.",
            ));
        } else {
            for m in self.missions.iter().take(MAX_VISIBLE_MISSIONS) {
                cmds.push(cmd_rect("fill_rect", 8, my, inner_w, 24, ROW_BG));
                let color = match m.state.as_str() {
                    "open" | "active" => AMBER_TEXT,
                    "merged" => EMERALD_TEXT,
                    _ => CRIMSON_TEXT,
                };
                let line = format!(
                    "#{} {} [{}] {} steps={}/{} changes={}",
                    m.id, m.title, m.state, m.branch, m.steps_used, m.max_steps, m.changes
                );
                cmds.push(cmd_text(16, my + 4, color, &truncate_ascii(&line, 86)));
                my += 28;
            }
        }
    }

    fn render_events_tab(&self, w: u64, cmds: &mut Vec<Value>) {
        let inner_w = w.saturating_sub(16);
        cmds.push(cmd_text(
            12,
            72,
            CYAN_TEXT,
            "Unified Real-Time Event Stream (Offline Workflow Runs + Events + Audit Log)",
        ));
        let mut y = 94u64;
        if self.events.is_empty() {
            cmds.push(cmd_rect("fill_rect", 8, y, inner_w, 26, ROW_BG));
            cmds.push(cmd_text(
                16,
                y + 5,
                TEXT_MUTED,
                "No audit or workflow events recorded yet.",
            ));
            return;
        }
        for ev in self.events.iter().take(MAX_VISIBLE_EVENTS) {
            cmds.push(cmd_rect("fill_rect", 8, y, inner_w, 22, ROW_BG));
            let badge_color = match ev.source {
                "WF-RUN" => {
                    if ev.ok {
                        EMERALD_TEXT
                    } else {
                        CRIMSON_TEXT
                    }
                }
                "EVENT" => AMBER_TEXT,
                _ => {
                    if ev.ok {
                        CYAN_TEXT
                    } else {
                        CRIMSON_TEXT
                    }
                }
            };
            let tag = format!("[{:^6}] #{:<3}", ev.source, ev.seq);
            cmds.push(cmd_text(14, y + 3, badge_color, &tag));
            cmds.push(cmd_text(
                124,
                y + 3,
                TEXT_PRIMARY,
                &truncate_ascii(&ev.summary, 74),
            ));
            y += 24;
        }
    }

    fn render_services_tab(
        &self,
        w: u64,
        cmds: &mut Vec<Value>,
        child_ids: &mut Vec<Value>,
        nodes: &mut Vec<Value>,
    ) {
        let inner_w = w.saturating_sub(16);
        cmds.push(cmd_text(
            12,
            72,
            CYAN_TEXT,
            &format!("First-Party RBus Services ({} online)", self.services.len()),
        ));

        // Render compact 6-column badge grid (3 rows x 6 cols = 18 services)
        let col_w = (inner_w.saturating_sub(25)) / 6;
        for (i, svc) in self.services.iter().take(18).enumerate() {
            let col = (i % 6) as u64;
            let row = (i / 6) as u64;
            let bx = 8 + col * (col_w + 5);
            let by = 92 + row * 24;
            cmds.push(cmd_rect("fill_rect", bx, by, col_w, 20, ROW_BG));
            cmds.push(cmd_rect("border", bx, by, col_w, 20, BORDER_COLOR));
            cmds.push(cmd_text(
                bx + 6,
                by + 2,
                EMERALD_TEXT,
                &truncate_ascii(svc, 13),
            ));
        }

        // Deterministic Offline Rustic Workflows section
        let wf_y = 172u64;
        cmds.push(cmd_text(
            12,
            wf_y,
            EMERALD_TEXT,
            "Deterministic Offline Rustic Workflows (Zero AI / Zero Network)",
        ));
        let mut y = wf_y + 20;
        if self.workflows.is_empty() {
            cmds.push(cmd_rect("fill_rect", 8, y, inner_w, 24, ROW_BG));
            cmds.push(cmd_text(
                16,
                y + 4,
                TEXT_MUTED,
                "No workflows defined. Use 'workflow define <name> <scope> <steps_json>'.",
            ));
            y += 30;
        } else {
            for (idx, wf) in self.workflows.iter().take(MAX_VISIBLE_WF_DEFS).enumerate() {
                let btn_w = 104u64;
                let btn_x = w.saturating_sub(btn_w + 14);
                cmds.push(cmd_rect("fill_rect", 8, y, inner_w, 26, ROW_BG));
                cmds.push(cmd_rect("border", 8, y, inner_w, 26, BORDER_COLOR));
                let line = format!(
                    "{} ({}) steps={} runs={} - {}",
                    wf.name, wf.scope, wf.step_count, wf.run_count, wf.description
                );
                cmds.push(cmd_text(
                    16,
                    y + 5,
                    TEXT_PRIMARY,
                    &truncate_ascii(&line, 72),
                ));
                cmds.push(cmd_rect("fill_rect", btn_x, y + 3, btn_w, 20, EMERALD_BG));
                cmds.push(cmd_text(btn_x + 8, y + 5, TEXT_PRIMARY, "Run Offline"));

                let nid = NODE_WF_RUN_BASE + idx as u64;
                child_ids.push(Value::U64(nid));
                nodes.push(make_node(
                    nid,
                    "button",
                    &format!("wf_run_{}", wf.name),
                    "Run Offline",
                    (btn_x, y + 3, btn_w, 20),
                    &["focus", "click"],
                    Vec::new(),
                ));
                y += 30;
            }
        }

        // Firewall summary footer
        let fw_y = y.max(320);
        cmds.push(cmd_text(
            12,
            fw_y,
            AMBER_TEXT,
            &format!(
                "Per-App Firewall Egress Counters: allowed={} blocked={} rules={}",
                self.fw_allowed,
                self.fw_blocked,
                self.fw_rows.len()
            ),
        ));
        let mut fy = fw_y + 20;
        for row in self.fw_rows.iter().take(MAX_VISIBLE_FW) {
            cmds.push(cmd_rect("fill_rect", 8, fy, inner_w, 20, ROW_BG));
            let color = if row.policy == "deny" {
                CRIMSON_TEXT
            } else {
                EMERALD_TEXT
            };
            let line = format!(
                "{} [{}] host={} allow={} block={}",
                row.target, row.policy, row.host, row.allowed, row.blocked
            );
            cmds.push(cmd_text(16, fy + 2, color, &truncate_ascii(&line, 86)));
            fy += 23;
        }
    }

    fn render_trees_tab(
        &self,
        w: u64,
        h: u64,
        cmds: &mut Vec<Value>,
        child_ids: &mut Vec<Value>,
        nodes: &mut Vec<Value>,
    ) {
        let pane_h = h.saturating_sub(106);
        let left_w = 224u64;
        let right_x = left_w + 16;
        let right_w = w.saturating_sub(right_x + 8);

        // Left pane: Live Windows
        cmds.push(cmd_rect("fill_rect", 8, 72, left_w, pane_h, PANEL_BG));
        cmds.push(cmd_rect("border", 8, 72, left_w, pane_h, BORDER_COLOR));
        cmds.push(cmd_text(
            16,
            78,
            CYAN_TEXT,
            &format!("Windows ({})", self.windows.len()),
        ));

        let mut wy = 100u64;
        for (idx, win) in self.windows.iter().take(MAX_VISIBLE_WINDOWS).enumerate() {
            let selected = self.selected_window == Some(win.id);
            let bg = if selected { ROW_SEL_BG } else { ROW_BG };
            cmds.push(cmd_rect("fill_rect", 14, wy, left_w - 12, 24, bg));
            let label = format!("#{} {} ({}x{})", win.id, win.title, win.w, win.h);
            cmds.push(cmd_text(
                20,
                wy + 4,
                TEXT_PRIMARY,
                &truncate_ascii(&label, 24),
            ));

            let nid = NODE_WIN_SEL_BASE + idx as u64;
            child_ids.push(Value::U64(nid));
            nodes.push(make_node(
                nid,
                "button",
                &format!("win_sel_{}", win.id),
                &win.title,
                (14, wy, left_w - 12, 24),
                &["focus", "click"],
                Vec::new(),
            ));
            wy += 28;
        }

        // Right pane: Live Semantic DOM Tree of selected window
        cmds.push(cmd_rect(
            "fill_rect",
            right_x,
            72,
            right_w,
            pane_h,
            PANEL_BG,
        ));
        cmds.push(cmd_rect(
            "border",
            right_x,
            72,
            right_w,
            pane_h,
            BORDER_COLOR,
        ));
        let sel_title = self
            .selected_window
            .and_then(|wid| self.windows.iter().find(|w| w.id == wid))
            .map_or_else(
                || String::from("No window selected"),
                |w| {
                    format!(
                        "Window #{} '{}' ({} nodes)",
                        w.id,
                        w.title,
                        self.tree_nodes.len()
                    )
                },
            );
        cmds.push(cmd_text(
            right_x + 10,
            78,
            EMERALD_TEXT,
            &truncate_ascii(&sel_title, 60),
        ));

        let mut ny = 100u64;
        if self.tree_nodes.is_empty() {
            cmds.push(cmd_text(
                right_x + 12,
                ny + 4,
                TEXT_MUTED,
                "Click a window on the left to inspect its semantic UI tree.",
            ));
        } else {
            for (idx, node) in self
                .tree_nodes
                .iter()
                .take(MAX_VISIBLE_TREE_NODES)
                .enumerate()
            {
                let bg = if idx % 2 == 0 { ROW_BG } else { PANEL_BG };
                cmds.push(cmd_rect("fill_rect", right_x + 6, ny, right_w - 12, 20, bg));
                let row_str = format!(
                    "#{:<3} [{:<6}] {:<16} \"{}\" ({},{})",
                    node.id,
                    truncate_ascii(&node.role, 6),
                    truncate_ascii(&node.name, 16),
                    truncate_ascii(&node.text, 18),
                    node.w,
                    node.h
                );
                cmds.push(cmd_text(
                    right_x + 10,
                    ny + 2,
                    TEXT_PRIMARY,
                    &truncate_ascii(&row_str, 60),
                ));

                let nid = NODE_TREE_ROW_BASE + idx as u64;
                child_ids.push(Value::U64(nid));
                nodes.push(make_node(
                    nid,
                    "label",
                    &format!("tree_node_{}", node.id),
                    &row_str,
                    (right_x + 6, ny, right_w - 12, 20),
                    &[],
                    Vec::new(),
                ));
                ny += 22;
            }
        }
    }
}
