// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 4-view semantic scene renderer for Live `RBus` Inspector
//! (`Subjects`, `Events`, `Services`, `UI Trees`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_sdk::rbus::Value;
use rustic_sdk::ui_kit::{
    BadgeTone, ButtonStyle, FAMILY_MONO, FAMILY_SANS, SceneBuilder, ThemePalette, WEIGHT_BOLD,
    WEIGHT_MEDIUM, WEIGHT_REGULAR, center_text_y, icon,
};

use super::state::{InspectorState, InspectorTab};
use super::{
    MAX_VISIBLE_EVENTS, MAX_VISIBLE_FW, MAX_VISIBLE_MISSIONS, MAX_VISIBLE_SUBJECTS,
    MAX_VISIBLE_TREE_NODES, MAX_VISIBLE_WF_DEFS, MAX_VISIBLE_WINDOWS, NODE_FILTER_CLEAR,
    NODE_FILTER_INPUT, NODE_REFRESH, NODE_REVOKE_BASE, NODE_STATUS_LABEL, NODE_SUMMARY_LABEL,
    NODE_TAB_EVENTS, NODE_TAB_SERVICES, NODE_TAB_SUBJECTS, NODE_TAB_TREES, NODE_TREE_ROW_BASE,
    NODE_WF_RUN_BASE, NODE_WIN_SEL_BASE, truncate_ascii,
};

const SIDEBAR_W: u64 = 180;
const STATUS_H: u64 = 24;

impl InspectorState {
    pub(super) fn render_scene(&self) -> (Vec<Value>, Vec<Value>) {
        let w = u64::from(self.client_w).max(320);
        let h = u64::from(self.client_h).max(240);
        let pal = self.theme.palette();
        let use_sidebar = w >= 540;
        let sidebar_w = if use_sidebar { SIDEBAR_W } else { 0 };
        let main_x = sidebar_w + 12;
        let main_w = w.saturating_sub(sidebar_w + 24).max(120);
        let status_y = h.saturating_sub(STATUS_H);

        let mut sb = SceneBuilder::new();
        sb.window_bg(&pal, w, h);

        let filter_y = if use_sidebar {
            self.render_sidebar(&mut sb, &pal, sidebar_w, h);
            self.render_main_header(&mut sb, &pal, sidebar_w, w, main_x);
            48u64
        } else {
            self.render_compact_top_bar(&mut sb, &pal, w);
            42u64
        };

        let content_y = self.render_filter_bar(&mut sb, &pal, main_x, filter_y, main_w);
        let content_bottom = status_y.saturating_sub(6);

        match self.tab {
            InspectorTab::Subjects => {
                self.render_subjects_tab(&mut sb, &pal, main_x, content_y, main_w, content_bottom);
            }
            InspectorTab::Events => {
                self.render_events_tab(&mut sb, &pal, main_x, content_y, main_w, content_bottom);
            }
            InspectorTab::Services => {
                self.render_services_tab(&mut sb, &pal, main_x, content_y, main_w, content_bottom);
            }
            InspectorTab::Trees => {
                self.render_trees_tab(&mut sb, &pal, main_x, content_y, main_w, content_bottom);
            }
        }

        // Bottom live status footer.
        sb.divider(&pal, sidebar_w, status_y, w.saturating_sub(sidebar_w));
        let max_status_chars = (main_w / 7).max(16) as usize;
        sb.text_px(
            main_x,
            center_text_y(status_y, STATUS_H, 11),
            11,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            pal.text_secondary,
            &truncate_ascii(&self.status_line, max_status_chars),
        );
        sb.push_node(
            NODE_STATUS_LABEL,
            "label",
            "inspector_status",
            &self.status_line,
            "",
            false,
            (main_x, status_y, main_w, STATUS_H),
            &[],
        );

        sb.finish("RBus Inspector", w, h)
    }

    fn render_sidebar(&self, sb: &mut SceneBuilder, pal: &ThemePalette, sw: u64, h: u64) {
        sb.sidebar(pal, sw, h);
        sb.icon(14, 13, 18, icon::INSPECTOR, pal.accent);
        sb.text_px(
            38,
            14,
            13,
            WEIGHT_BOLD,
            FAMILY_SANS,
            pal.text_primary,
            "RBus Inspector",
        );

        sb.text_px(
            14,
            44,
            10,
            WEIGHT_BOLD,
            FAMILY_SANS,
            pal.text_muted,
            "TELEMETRY",
        );

        let item_w = sw.saturating_sub(24);
        sb.sidebar_item(
            NODE_TAB_SUBJECTS,
            "tab_subjects",
            icon::SHIELD,
            "Subjects",
            self.tab == InspectorTab::Subjects,
            12,
            62,
            item_w,
            32,
            pal,
        );
        sb.sidebar_item(
            NODE_TAB_EVENTS,
            "tab_events",
            icon::INSPECTOR,
            "Events",
            self.tab == InspectorTab::Events,
            12,
            98,
            item_w,
            32,
            pal,
        );
        sb.sidebar_item(
            NODE_TAB_SERVICES,
            "tab_services",
            icon::CODE,
            "Services",
            self.tab == InspectorTab::Services,
            12,
            134,
            item_w,
            32,
            pal,
        );
        sb.sidebar_item(
            NODE_TAB_TREES,
            "tab_trees",
            icon::OVERVIEW,
            "UI Trees",
            self.tab == InspectorTab::Trees,
            12,
            170,
            item_w,
            32,
            pal,
        );

        if h >= 300 {
            let foot_y = h.saturating_sub(84);
            sb.divider(pal, 14, foot_y, sw.saturating_sub(28));
            let svc_lbl = format!("{} services", self.services.len());
            sb.badge(&svc_lbl, BadgeTone::Info, 14, foot_y + 10, 92, 20, pal);
            let fw_lbl = if self.fw_blocked > 0 {
                format!("{} denied", self.fw_blocked)
            } else {
                String::from("OK")
            };
            let fw_tone = if self.fw_blocked > 0 {
                BadgeTone::Danger
            } else {
                BadgeTone::Success
            };
            sb.badge(&fw_lbl, fw_tone, 112, foot_y + 10, 56, 20, pal);
            let sub_lbl = format!(
                "{} grants | {} wins",
                self.subjects.len(),
                self.windows.len()
            );
            sb.text_px(
                14,
                foot_y + 38,
                11,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                pal.text_muted,
                &truncate_ascii(&sub_lbl, 22),
            );
            let wf_lbl = format!("{} offline workflows", self.workflows.len());
            sb.text_px(
                14,
                foot_y + 56,
                11,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                pal.text_muted,
                &truncate_ascii(&wf_lbl, 22),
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
            InspectorTab::Subjects => "Active Subjects & Capability Grants",
            InspectorTab::Events => "Unified Audit & Workflow Event Stream",
            InspectorTab::Services => "RBus Service Catalog & Workflows",
            InspectorTab::Trees => "Live Semantic UI DOM Explorer",
        };
        let ref_w = 78u64;
        let ref_x = w.saturating_sub(ref_w + 12);
        let max_title = (ref_x.saturating_sub(main_x + 8) / 8).max(12) as usize;
        sb.text_px(
            main_x,
            7,
            13,
            WEIGHT_BOLD,
            FAMILY_SANS,
            pal.text_primary,
            &truncate_ascii(title, max_title),
        );

        let summary = self.summary_banner();
        let max_sum = (ref_x.saturating_sub(main_x + 8) / 6).max(16) as usize;
        sb.text_px(
            main_x,
            24,
            10,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            pal.text_muted,
            &truncate_ascii(&summary, max_sum),
        );
        sb.push_node(
            NODE_SUMMARY_LABEL,
            "label",
            "inspector_summary",
            &summary,
            "",
            false,
            (main_x, 22, ref_x.saturating_sub(main_x + 8), 16),
            &[],
        );

        sb.button(
            NODE_REFRESH,
            "refresh",
            "Refresh",
            ButtonStyle::Primary,
            ref_x,
            8,
            ref_w,
            26,
            pal,
        );
    }

    fn render_compact_top_bar(&self, sb: &mut SceneBuilder, pal: &ThemePalette, w: u64) {
        sb.fill_rect(0, 0, w, 36, pal.bg_surface);
        sb.divider(pal, 0, 35, w);

        let gap = 4u64;
        let ref_w = 54u64;
        let tabs_avail = w.saturating_sub(ref_w + 16 + gap * 4);
        let tab_w = (tabs_avail / 4).max(46);
        let tabs = [
            (
                NODE_TAB_SUBJECTS,
                "tab_subjects",
                "Subj",
                InspectorTab::Subjects,
            ),
            (NODE_TAB_EVENTS, "tab_events", "Evts", InspectorTab::Events),
            (
                NODE_TAB_SERVICES,
                "tab_services",
                "Svcs",
                InspectorTab::Services,
            ),
            (NODE_TAB_TREES, "tab_trees", "Trees", InspectorTab::Trees),
        ];
        for (idx, (nid, name, label, kind)) in tabs.iter().enumerate() {
            let tx = 6 + (idx as u64) * (tab_w + gap);
            let style = if self.tab == *kind {
                ButtonStyle::ActivePill
            } else {
                ButtonStyle::Secondary
            };
            sb.button(*nid, name, label, style, tx, 6, tab_w, 24, pal);
        }
        sb.button(
            NODE_REFRESH,
            "refresh",
            "Sync",
            ButtonStyle::Primary,
            w.saturating_sub(ref_w + 6),
            6,
            ref_w,
            24,
            pal,
        );

        let summary = self.summary_banner();
        sb.push_node(
            NODE_SUMMARY_LABEL,
            "label",
            "inspector_summary",
            &summary,
            "",
            false,
            (6, 0, w.saturating_sub(12), 16),
            &[],
        );
    }

    fn render_filter_bar(
        &self,
        sb: &mut SceneBuilder,
        pal: &ThemePalette,
        x: u64,
        y: u64,
        w: u64,
    ) -> u64 {
        let bar_h = 28u64;
        let has_query = !self.filter_query.trim().is_empty();
        let clear_w = if has_query { 54u64 } else { 0 };
        let count_w = if w >= 360 { 72u64 } else { 0 };
        let right_pad =
            clear_w + count_w + if has_query { 6 } else { 0 } + if count_w > 0 { 6 } else { 0 };
        let input_w = w.saturating_sub(right_pad).max(120);

        let placeholder = if input_w >= 260 {
            "Filter PIDs, services, events, nodes..."
        } else {
            "Filter..."
        };
        sb.input_field(
            NODE_FILTER_INPUT,
            "filter_input",
            &self.filter_query,
            placeholder,
            self.filter_focused,
            false,
            x,
            y,
            input_w,
            bar_h,
            pal,
        );

        let mut rx = x + input_w + 6;
        if has_query {
            sb.button(
                NODE_FILTER_CLEAR,
                "filter_clear",
                "Clear",
                ButtonStyle::Ghost,
                rx,
                y,
                clear_w,
                bar_h,
                pal,
            );
            rx += clear_w + 6;
        }
        if count_w > 0 {
            let matched = self.active_tab_match_count();
            let count_lbl = format!("{matched} items");
            sb.badge(
                &count_lbl,
                if has_query {
                    BadgeTone::Accent
                } else {
                    BadgeTone::Neutral
                },
                rx,
                y + 4,
                count_w,
                20,
                pal,
            );
        }
        y + bar_h + 8
    }

    fn active_tab_match_count(&self) -> usize {
        match self.tab {
            InspectorTab::Subjects => self.filtered_subjects().len(),
            InspectorTab::Events => self.filtered_events().len(),
            InspectorTab::Services => self.filtered_services().len(),
            InspectorTab::Trees => self.filtered_tree_nodes().len(),
        }
    }

    fn render_subjects_tab(
        &self,
        sb: &mut SceneBuilder,
        pal: &ThemePalette,
        x: u64,
        y: u64,
        w: u64,
        bottom: u64,
    ) {
        let avail_h = bottom.saturating_sub(y);
        let show_detail = avail_h >= 190;
        let detail_h = if show_detail {
            (avail_h * 42 / 100).clamp(84, 152)
        } else {
            0
        };
        let top_h = if show_detail {
            avail_h.saturating_sub(detail_h + 8).max(76)
        } else {
            avail_h.max(60)
        };

        // Main Subjects elevated surface card.
        sb.card(pal, x, y, w, top_h, 10);
        sb.text_px(
            x + 12,
            y + 8,
            12,
            WEIGHT_BOLD,
            FAMILY_SANS,
            pal.text_primary,
            "Scoped ADR-0002 Capability Grants",
        );

        let subjects = self.filtered_subjects();
        let row_h = 28u64;
        let mut ry = y + 28;
        let inner_w = w.saturating_sub(16);

        if subjects.is_empty() {
            sb.text_px(
                x + 12,
                ry + 6,
                12,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                pal.text_muted,
                "No active capability grants match the current filter.",
            );
        } else {
            let max_rows = ((top_h.saturating_sub(32)) / (row_h + 2))
                .max(1)
                .min(MAX_VISIBLE_SUBJECTS as u64) as usize;
            let show_badge = w >= 410;
            let btn_w = 68u64;
            let badge_w = if show_badge { 58u64 } else { 0 };
            for (idx, sub) in subjects.iter().take(max_rows).enumerate() {
                if ry + row_h > y + top_h - 4 {
                    break;
                }
                if idx % 2 == 1 {
                    sb.fill_rect(x + 8, ry, inner_w, row_h, pal.bg_row_alt);
                }
                let btn_x = x + w.saturating_sub(btn_w + 10);
                let badge_x = btn_x.saturating_sub(badge_w + 6);
                let text_right = if show_badge { badge_x } else { btn_x };
                let text_w = text_right.saturating_sub(x + 16);
                let max_chars = (text_w / 7).max(14) as usize;
                let line = format!(
                    "PID {:<3} | {}g [{}] {} {}",
                    sub.pid, sub.active_grants, sub.actions_mask, sub.ttl_label, sub.scopes
                );
                sb.text_px(
                    x + 12,
                    center_text_y(ry, row_h, 12),
                    12,
                    WEIGHT_REGULAR,
                    FAMILY_MONO,
                    pal.text_primary,
                    &truncate_ascii(&line, max_chars),
                );
                if show_badge {
                    let expired = sub.ttl_label.contains("expired");
                    let (lbl, tone) = if expired {
                        ("Denied", BadgeTone::Danger)
                    } else {
                        ("OK", BadgeTone::Success)
                    };
                    sb.badge(lbl, tone, badge_x, ry + 4, badge_w, 20, pal);
                }
                sb.button(
                    NODE_REVOKE_BASE + idx as u64,
                    &format!("revoke_pid_{}", sub.pid),
                    "Revoke",
                    ButtonStyle::Danger,
                    btn_x,
                    ry + 3,
                    btn_w,
                    22,
                    pal,
                );
                ry += row_h + 2;
            }
        }

        // Detail card: CoW Mission Sandboxes.
        if show_detail {
            let dy = y + top_h + 8;
            sb.card(pal, x, dy, w, detail_h, 10);
            sb.text_px(
                x + 12,
                dy + 8,
                12,
                WEIGHT_BOLD,
                FAMILY_SANS,
                pal.text_primary,
                "Detail Card: CoW Mission Sandboxes",
            );
            let missions = self.filtered_missions();
            let mut my = dy + 28;
            if missions.is_empty() {
                sb.text_px(
                    x + 12,
                    my + 4,
                    11,
                    WEIGHT_REGULAR,
                    FAMILY_SANS,
                    pal.text_muted,
                    "No CoW missions active. Run an offline workflow or mission to inspect.",
                );
            } else {
                let m_row_h = 24u64;
                let max_m = ((detail_h.saturating_sub(32)) / (m_row_h + 2))
                    .max(1)
                    .min(MAX_VISIBLE_MISSIONS as u64) as usize;
                let badge_w = 64u64;
                let badge_x = x + w.saturating_sub(badge_w + 10);
                let max_chars = (badge_x.saturating_sub(x + 18) / 7).max(14) as usize;
                for (idx, m) in missions.iter().take(max_m).enumerate() {
                    if my + m_row_h > dy + detail_h - 4 {
                        break;
                    }
                    if idx % 2 == 1 {
                        sb.fill_rect(x + 8, my, inner_w, m_row_h, pal.bg_row_alt);
                    }
                    let (pill_lbl, tone) = mission_badge(&m.state);
                    let line = format!(
                        "#{} {} ({}) steps={}/{} chg={}",
                        m.id, m.title, m.branch, m.steps_used, m.max_steps, m.changes
                    );
                    sb.text_px(
                        x + 12,
                        center_text_y(my, m_row_h, 11),
                        11,
                        WEIGHT_REGULAR,
                        FAMILY_MONO,
                        pal.text_primary,
                        &truncate_ascii(&line, max_chars),
                    );
                    sb.badge(pill_lbl, tone, badge_x, my + 2, badge_w, 20, pal);
                    my += m_row_h + 2;
                }
            }
        }
    }

    fn render_events_tab(
        &self,
        sb: &mut SceneBuilder,
        pal: &ThemePalette,
        x: u64,
        y: u64,
        w: u64,
        bottom: u64,
    ) {
        let avail_h = bottom.saturating_sub(y);
        let show_detail = avail_h >= 180;
        let detail_h = if show_detail { 74u64 } else { 0 };
        let list_h = if show_detail {
            avail_h.saturating_sub(detail_h + 8).max(76)
        } else {
            avail_h.max(60)
        };

        sb.card(pal, x, y, w, list_h, 10);
        sb.text_px(
            x + 12,
            y + 8,
            12,
            WEIGHT_BOLD,
            FAMILY_SANS,
            pal.text_primary,
            "Audit & Workflow Event Stream",
        );

        let events = self.filtered_events();
        let inner_w = w.saturating_sub(16);
        let row_h = 24u64;
        let mut ry = y + 28;
        if events.is_empty() {
            sb.text_px(
                x + 12,
                ry + 6,
                12,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                pal.text_muted,
                "No audit or workflow events match the current filter.",
            );
        } else {
            let max_rows = ((list_h.saturating_sub(32)) / (row_h + 2))
                .max(1)
                .min(MAX_VISIBLE_EVENTS as u64) as usize;
            let badge_w = 60u64;
            let badge_x = x + w.saturating_sub(badge_w + 10);
            let show_tag = w >= 390;
            let sum_x = if show_tag { x + 114 } else { x + 12 };
            let max_sum = (badge_x.saturating_sub(sum_x + 8) / 7).max(12) as usize;

            for (idx, ev) in events.iter().take(max_rows).enumerate() {
                if ry + row_h > y + list_h - 4 {
                    break;
                }
                if idx % 2 == 1 {
                    sb.fill_rect(x + 8, ry, inner_w, row_h, pal.bg_row_alt);
                }
                if show_tag {
                    let tag = format!("{} #{}", ev.source, ev.seq);
                    let tag_col = match ev.source {
                        "WF-RUN" => pal.success,
                        "EVENT" => pal.warning,
                        _ => pal.info,
                    };
                    sb.text_px(
                        x + 12,
                        center_text_y(ry, row_h, 11),
                        11,
                        WEIGHT_BOLD,
                        FAMILY_MONO,
                        tag_col,
                        &truncate_ascii(&tag, 13),
                    );
                }
                sb.text_px(
                    sum_x,
                    center_text_y(ry, row_h, 11),
                    11,
                    WEIGHT_REGULAR,
                    FAMILY_MONO,
                    pal.text_primary,
                    &truncate_ascii(&ev.summary, max_sum),
                );
                let (lbl, tone) = event_badge(ev.ok, ev.pending);
                sb.badge(lbl, tone, badge_x, ry + 2, badge_w, 20, pal);
                ry += row_h + 2;
            }
        }

        // Detail card showing latest matched event and status totals.
        if show_detail {
            let dy = y + list_h + 8;
            sb.card(pal, x, dy, w, detail_h, 10);
            sb.text_px(
                x + 12,
                dy + 8,
                12,
                WEIGHT_BOLD,
                FAMILY_SANS,
                pal.text_primary,
                "Event Detail",
            );
            let ok_cnt = events.iter().filter(|e| e.ok && !e.pending).count();
            let deny_cnt = events.iter().filter(|e| !e.ok && !e.pending).count();
            let pend_cnt = events.iter().filter(|e| e.pending).count();
            if w >= 380 {
                sb.badge(
                    &format!("OK {ok_cnt}"),
                    BadgeTone::Success,
                    x + w.saturating_sub(212),
                    dy + 6,
                    60,
                    20,
                    pal,
                );
                sb.badge(
                    &format!("Pend {pend_cnt}"),
                    BadgeTone::Warning,
                    x + w.saturating_sub(146),
                    dy + 6,
                    66,
                    20,
                    pal,
                );
                sb.badge(
                    &format!("Deny {deny_cnt}"),
                    BadgeTone::Danger,
                    x + w.saturating_sub(74),
                    dy + 6,
                    64,
                    20,
                    pal,
                );
            }
            let detail_line = if let Some(ev) = events.first() {
                format!("[{} #{}] {}", ev.source, ev.seq, ev.summary)
            } else {
                String::from("Waiting for RBus audit or workflow stream activity.")
            };
            let max_chars = (w.saturating_sub(24) / 7).max(16) as usize;
            sb.text_px(
                x + 12,
                dy + 34,
                12,
                WEIGHT_REGULAR,
                FAMILY_MONO,
                pal.text_secondary,
                &truncate_ascii(&detail_line, max_chars),
            );
        }
    }

    fn render_services_tab(
        &self,
        sb: &mut SceneBuilder,
        pal: &ThemePalette,
        x: u64,
        y: u64,
        w: u64,
        bottom: u64,
    ) {
        let avail_h = bottom.saturating_sub(y);
        let svc_h = (avail_h * 26 / 100).clamp(62, 92);
        let show_fw = avail_h >= 220;
        let fw_h = if show_fw {
            (avail_h * 28 / 100).clamp(66, 114)
        } else {
            0
        };
        let wf_h = avail_h
            .saturating_sub(svc_h + fw_h + if show_fw { 16 } else { 8 })
            .max(64);

        // 1. Online RBus Services catalog card.
        sb.card(pal, x, y, w, svc_h, 10);
        let svcs = self.filtered_services();
        sb.text_px(
            x + 12,
            y + 8,
            12,
            WEIGHT_BOLD,
            FAMILY_SANS,
            pal.text_primary,
            &format!("First-Party RBus Services ({} online)", svcs.len()),
        );
        let cols: usize = if w >= 520 {
            6
        } else if w >= 360 {
            4
        } else {
            3
        };
        let max_rows = ((svc_h.saturating_sub(30)) / 24).clamp(1, 3) as usize;
        let chip_gap = 6u64;
        let chip_w = (w.saturating_sub(24 + chip_gap * (cols as u64 - 1)) / cols as u64).max(52);
        let chip_chars = (chip_w.saturating_sub(10) / 7).max(5) as usize;
        for (i, svc) in svcs.iter().take(cols * max_rows).enumerate() {
            let col = (i % cols) as u64;
            let row = (i / cols) as u64;
            let cx = x + 12 + col * (chip_w + chip_gap);
            let cy = y + 28 + row * 24;
            sb.rounded_rect(cx, cy, chip_w, 20, 6, pal.bg_elevated);
            sb.text_px(
                cx + 7,
                center_text_y(cy, 20, 11),
                11,
                WEIGHT_MEDIUM,
                FAMILY_MONO,
                pal.success,
                &truncate_ascii(svc, chip_chars),
            );
        }

        // 2. Deterministic Offline Workflows card.
        let wf_y = y + svc_h + 8;
        sb.card(pal, x, wf_y, w, wf_h, 10);
        sb.text_px(
            x + 12,
            wf_y + 8,
            12,
            WEIGHT_BOLD,
            FAMILY_SANS,
            pal.text_primary,
            "Deterministic Offline Workflows",
        );
        let workflows = self.filtered_workflows();
        let inner_w = w.saturating_sub(16);
        let row_h = 28u64;
        let mut ry = wf_y + 28;
        if workflows.is_empty() {
            sb.text_px(
                x + 12,
                ry + 4,
                11,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                pal.text_muted,
                "No workflows defined. Use 'workflow define <name> <scope> <steps>'.",
            );
        } else {
            let max_wf = ((wf_h.saturating_sub(32)) / (row_h + 2))
                .max(1)
                .min(MAX_VISIBLE_WF_DEFS as u64) as usize;
            let btn_w = 96u64;
            let btn_x = x + w.saturating_sub(btn_w + 10);
            let max_chars = (btn_x.saturating_sub(x + 18) / 7).max(12) as usize;
            for (idx, wf) in workflows.iter().take(max_wf).enumerate() {
                if ry + row_h > wf_y + wf_h - 4 {
                    break;
                }
                if idx % 2 == 1 {
                    sb.fill_rect(x + 8, ry, inner_w, row_h, pal.bg_row_alt);
                }
                let line = format!(
                    "{} ({}) steps={} runs={} - {}",
                    wf.name, wf.scope, wf.step_count, wf.run_count, wf.description
                );
                sb.text_px(
                    x + 12,
                    center_text_y(ry, row_h, 11),
                    11,
                    WEIGHT_REGULAR,
                    FAMILY_MONO,
                    pal.text_primary,
                    &truncate_ascii(&line, max_chars),
                );
                sb.button(
                    NODE_WF_RUN_BASE + idx as u64,
                    &format!("wf_run_{}", wf.name),
                    "Run Offline",
                    ButtonStyle::Success,
                    btn_x,
                    ry + 3,
                    btn_w,
                    22,
                    pal,
                );
                ry += row_h + 2;
            }
        }

        // 3. Detail Card: Per-App Firewall Egress Counters.
        if show_fw {
            let fw_y = wf_y + wf_h + 8;
            sb.card(pal, x, fw_y, w, fw_h, 10);
            sb.text_px(
                x + 12,
                fw_y + 8,
                12,
                WEIGHT_BOLD,
                FAMILY_SANS,
                pal.text_primary,
                "Detail Card: Per-App Firewall",
            );
            if w >= 380 {
                sb.badge(
                    &format!("OK {}", self.fw_allowed),
                    BadgeTone::Success,
                    x + w.saturating_sub(152),
                    fw_y + 6,
                    66,
                    20,
                    pal,
                );
                sb.badge(
                    &format!("Deny {}", self.fw_blocked),
                    BadgeTone::Danger,
                    x + w.saturating_sub(80),
                    fw_y + 6,
                    70,
                    20,
                    pal,
                );
            }
            let fw_rows = self.filtered_fw_rows();
            let mut fy = fw_y + 30;
            if fw_rows.is_empty() {
                sb.text_px(
                    x + 12,
                    fy + 2,
                    11,
                    WEIGHT_REGULAR,
                    FAMILY_SANS,
                    pal.text_muted,
                    &format!(
                        "Egress totals: {} allowed, {} blocked (0 app overrides)",
                        self.fw_allowed, self.fw_blocked
                    ),
                );
            } else {
                let f_row_h = 22u64;
                let max_fw = ((fw_h.saturating_sub(34)) / (f_row_h + 2))
                    .max(1)
                    .min(MAX_VISIBLE_FW as u64) as usize;
                let badge_w = 58u64;
                let badge_x = x + w.saturating_sub(badge_w + 10);
                let max_chars = (badge_x.saturating_sub(x + 18) / 7).max(12) as usize;
                for (idx, row) in fw_rows.iter().take(max_fw).enumerate() {
                    if fy + f_row_h > fw_y + fw_h - 4 {
                        break;
                    }
                    if idx % 2 == 1 {
                        sb.fill_rect(x + 8, fy, inner_w, f_row_h, pal.bg_row_alt);
                    }
                    let line = format!(
                        "{} host={} allow={} block={}",
                        row.target, row.host, row.allowed, row.blocked
                    );
                    sb.text_px(
                        x + 12,
                        center_text_y(fy, f_row_h, 11),
                        11,
                        WEIGHT_REGULAR,
                        FAMILY_MONO,
                        pal.text_primary,
                        &truncate_ascii(&line, max_chars),
                    );
                    let (lbl, tone) = if row.policy == "deny" {
                        ("Denied", BadgeTone::Danger)
                    } else {
                        ("OK", BadgeTone::Success)
                    };
                    sb.badge(lbl, tone, badge_x, fy + 1, badge_w, 20, pal);
                    fy += f_row_h + 2;
                }
            }
        }
    }

    fn render_trees_tab(
        &self,
        sb: &mut SceneBuilder,
        pal: &ThemePalette,
        x: u64,
        y: u64,
        w: u64,
        bottom: u64,
    ) {
        let pane_h = bottom.saturating_sub(y).max(80);
        let split = w >= 420;
        let left_w = if split {
            (w * 34 / 100).clamp(150, 224)
        } else {
            w
        };
        let left_h = if split {
            pane_h
        } else {
            (pane_h * 38 / 100).max(58)
        };
        let right_x = if split { x + left_w + 8 } else { x };
        let right_y = if split { y } else { y + left_h + 8 };
        let right_w = if split {
            w.saturating_sub(left_w + 8).max(120)
        } else {
            w
        };
        let right_h = if split {
            pane_h
        } else {
            pane_h.saturating_sub(left_h + 8).max(60)
        };

        // Left pane card: Live Windows.
        sb.card(pal, x, y, left_w, left_h, 10);
        sb.text_px(
            x + 10,
            y + 8,
            12,
            WEIGHT_BOLD,
            FAMILY_SANS,
            pal.text_primary,
            &format!("Windows ({})", self.windows.len()),
        );
        let mut wy = y + 28;
        let max_wins = ((left_h.saturating_sub(32)) / 28)
            .max(1)
            .min(MAX_VISIBLE_WINDOWS as u64) as usize;
        let btn_w = left_w.saturating_sub(16);
        let win_chars = (btn_w.saturating_sub(14) / 7).max(8) as usize;
        for (idx, win) in self.windows.iter().take(max_wins).enumerate() {
            if wy + 24 > y + left_h - 4 {
                break;
            }
            let selected = self.selected_window == Some(win.id);
            let label = truncate_ascii(&format!("#{} {}", win.id, win.title), win_chars);
            sb.button(
                NODE_WIN_SEL_BASE + idx as u64,
                &format!("win_sel_{}", win.id),
                &label,
                if selected {
                    ButtonStyle::ActivePill
                } else {
                    ButtonStyle::Secondary
                },
                x + 8,
                wy,
                btn_w,
                24,
                pal,
            );
            wy += 28;
        }

        // Right pane: Semantic DOM tree + compact window detail card.
        let show_detail = right_h >= 150;
        let detail_h = if show_detail { 48u64 } else { 0 };
        let tree_h = if show_detail {
            right_h.saturating_sub(detail_h + 8).max(64)
        } else {
            right_h
        };

        sb.card(pal, right_x, right_y, right_w, tree_h, 10);
        let sel_win = self
            .selected_window
            .and_then(|wid| self.windows.iter().find(|w| w.id == wid));
        let sel_title = sel_win.map_or_else(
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
        let max_hdr = (right_w.saturating_sub(24) / 7).max(14) as usize;
        sb.text_px(
            right_x + 10,
            right_y + 8,
            12,
            WEIGHT_BOLD,
            FAMILY_SANS,
            pal.accent,
            &truncate_ascii(&sel_title, max_hdr),
        );

        let tree_nodes = self.filtered_tree_nodes();
        let mut ny = right_y + 28;
        let row_w = right_w.saturating_sub(16);
        let row_h = 20u64;
        if tree_nodes.is_empty() {
            sb.text_px(
                right_x + 10,
                ny + 4,
                11,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                pal.text_muted,
                "Select a window on the left to inspect its semantic UI tree.",
            );
        } else {
            let max_nodes = ((tree_h.saturating_sub(32)) / (row_h + 2))
                .max(1)
                .min(MAX_VISIBLE_TREE_NODES as u64) as usize;
            let row_chars = (row_w.saturating_sub(10) / 7).max(16) as usize;
            for (idx, node) in tree_nodes.iter().take(max_nodes).enumerate() {
                if ny + row_h > right_y + tree_h - 4 {
                    break;
                }
                if idx % 2 == 1 {
                    sb.fill_rect(right_x + 8, ny, row_w, row_h, pal.bg_row_alt);
                }
                let row_str = format!(
                    "#{:<3} [{:<6}] {:<14} \"{}\" ({},{})",
                    node.id,
                    truncate_ascii(&node.role, 6),
                    truncate_ascii(&node.name, 14),
                    truncate_ascii(&node.text, 16),
                    node.w,
                    node.h
                );
                sb.text_px(
                    right_x + 12,
                    center_text_y(ny, row_h, 11),
                    11,
                    WEIGHT_REGULAR,
                    FAMILY_MONO,
                    pal.text_primary,
                    &truncate_ascii(&row_str, row_chars),
                );
                sb.push_node(
                    NODE_TREE_ROW_BASE + idx as u64,
                    "label",
                    &format!("tree_node_{}", node.id),
                    &row_str,
                    "",
                    false,
                    (right_x + 8, ny, row_w, row_h),
                    &[],
                );
                ny += row_h + 2;
            }
        }

        if show_detail {
            let dy = right_y + tree_h + 8;
            sb.card(pal, right_x, dy, right_w, detail_h, 10);
            if let Some(win) = sel_win {
                let info = format!(
                    "PID {} | {}x{} | {} semantic nodes",
                    win.owner_pid,
                    win.w,
                    win.h,
                    self.tree_nodes.len()
                );
                let max_info = (right_w.saturating_sub(90) / 7).max(12) as usize;
                sb.text_px(
                    right_x + 10,
                    center_text_y(dy, detail_h, 11),
                    11,
                    WEIGHT_REGULAR,
                    FAMILY_MONO,
                    pal.text_secondary,
                    &truncate_ascii(&info, max_info),
                );
                let (lbl, tone) = if win.active {
                    ("OK", BadgeTone::Success)
                } else {
                    ("Pending", BadgeTone::Warning)
                };
                sb.badge(
                    lbl,
                    tone,
                    right_x + right_w.saturating_sub(72),
                    dy + 14,
                    62,
                    20,
                    pal,
                );
            } else {
                sb.text_px(
                    right_x + 10,
                    center_text_y(dy, detail_h, 11),
                    11,
                    WEIGHT_REGULAR,
                    FAMILY_SANS,
                    pal.text_muted,
                    "No active desktop window selected.",
                );
            }
        }
    }
}

fn mission_badge(state: &str) -> (&'static str, BadgeTone) {
    match state {
        "merged" | "ok" | "approved" => ("OK", BadgeTone::Success),
        "submitted" => ("Review", BadgeTone::Info),
        "open" | "active" | "pending" => ("Pending", BadgeTone::Warning),
        "suspended" => ("Paused", BadgeTone::Warning),
        "undone" | "discarded" | "rolled_back" => ("Closed", BadgeTone::Neutral),
        _ => ("Denied", BadgeTone::Danger),
    }
}

fn event_badge(ok: bool, pending: bool) -> (&'static str, BadgeTone) {
    if pending {
        ("Pending", BadgeTone::Warning)
    } else if ok {
        ("OK", BadgeTone::Success)
    } else {
        ("Denied", BadgeTone::Danger)
    }
}
