// SPDX-License-Identifier: Apache-2.0
//! RusticOS Desktop v6 calm tonal root layout, Agents & Missions left sidebar rail, top tab
//! bar, and shared typography/badge helpers for the **Agents** app (`/bin/approvals.elf`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_sdk::rbus::Value;
use rustic_sdk::ui_kit::{
    BadgeTone, ButtonStyle, FAMILY_MONO, FAMILY_SANS, RADIUS_MD, RADIUS_SM, SceneBuilder,
    TEXT_ALIGN_LEFT, TYPE_CAPTION, TYPE_HEADING, ThemePalette, WEIGHT_MEDIUM, WEIGHT_REGULAR,
    WEIGHT_SEMIBOLD, center_text_y, icon,
};

use super::ecosystem_view::build_live_ecosystem_model;
use super::model::{AgentSessionItem, AgentsTab, MissionItem};
use super::state::GuardState;
use super::{
    MAX_SIDEBAR_MISSIONS, MAX_SIDEBAR_SESSIONS, NODE_DIFF_LABEL, NODE_MISSION_NEXT,
    NODE_MISSION_PREV, NODE_MISSION_SELECT_BASE, NODE_REFRESH, NODE_SESSION_NEXT,
    NODE_SESSION_PAUSE, NODE_SESSION_PREV, NODE_SESSION_SELECT_BASE, NODE_SESSION_STAGE_LABEL,
    NODE_SESSION_STOP, NODE_STATUS_LABEL, NODE_TAB_CHANGES, NODE_TAB_ECOSYSTEM, NODE_TAB_HISTORY,
    NODE_TAB_OBJECTIVES, NODE_TAB_PERMISSIONS, NODE_TAB_RUNS,
};

/// Draws compositor-measured v6 text with smooth ellipsis clipping (`CMD_TEXT_V6`).
#[allow(clippy::too_many_arguments)]
pub(super) fn draw_text_v6(
    sb: &mut SceneBuilder,
    x: u64,
    y: u64,
    max_w: u64,
    px: u16,
    weight: u64,
    family: u64,
    color: u32,
    text: &str,
) {
    let mw = max_w.min(u64::from(u16::MAX)) as u16;
    if mw > 0 && !text.is_empty() {
        sb.text_v6(
            x,
            y,
            mw,
            px,
            weight,
            family,
            TEXT_ALIGN_LEFT,
            true,
            color,
            text,
        );
    }
}

pub(super) fn session_state_tone(state: &str) -> BadgeTone {
    match state {
        "Active" => BadgeTone::Success,
        "Paused" | "Stopping" => BadgeTone::Warning,
        "Expired" => BadgeTone::Danger,
        _ => BadgeTone::Neutral,
    }
}

pub(super) fn mission_state_tone(state: &str, conflicts: u64) -> BadgeTone {
    match state {
        "open" | "submitted" if conflicts > 0 => BadgeTone::Warning,
        "submitted" => BadgeTone::Accent,
        "open" => BadgeTone::Info,
        "merged" => BadgeTone::Success,
        "suspended" => BadgeTone::Warning,
        "discarded" | "abandoned" => BadgeTone::Danger,
        _ => BadgeTone::Neutral,
    }
}

impl GuardState {
    #[allow(dead_code)]
    pub(super) fn render_scene(&self) -> (Vec<Value>, Vec<Value>) {
        let mut field = self.feedback_field.clone();
        self.render_scene_with_field(&mut field)
    }

    pub(super) fn render_scene_mut(&mut self) -> (Vec<Value>, Vec<Value>) {
        let mut field = core::mem::take(&mut self.feedback_field);
        let out = self.render_scene_with_field(&mut field);
        self.feedback_field = field;
        out
    }

    fn render_scene_with_field(
        &self,
        feedback_field: &mut rustic_sdk::ui_kit::TextFieldState,
    ) -> (Vec<Value>, Vec<Value>) {
        let w = u64::from(self.client_w).max(320);
        let h = u64::from(self.client_h).max(240);
        let pal = self.theme.palette();
        let use_sidebar = w >= 540;
        let sidebar_w = if !use_sidebar {
            0
        } else if w >= 880 {
            226
        } else if w >= 720 {
            206
        } else {
            184
        };
        let main_x = sidebar_w + 12;
        let card_w = w.saturating_sub(sidebar_w + 24);
        let status_y = h.saturating_sub(24);

        let mut sb = SceneBuilder::new();
        // Must remain cmds[0] with `pal.bg_window` for theme-sync tests.
        sb.window_bg(&pal, w, h);

        let content_y = if use_sidebar {
            self.render_sidebar(&mut sb, &pal, sidebar_w, h);
            self.render_main_header(&mut sb, &pal, sidebar_w, w, main_x);
            50u64
        } else {
            self.render_compact_top_tabs(&mut sb, &pal, w);
            44u64
        };

        let mut rendered_diff_label = false;
        match self.tab {
            AgentsTab::Changes => {
                self.render_changes_tab(
                    &mut sb,
                    &pal,
                    feedback_field,
                    main_x,
                    content_y,
                    card_w,
                    status_y,
                );
            }
            AgentsTab::Runs => {
                self.render_runs_tab(&mut sb, &pal, main_x, content_y, card_w, status_y);
            }
            AgentsTab::Permissions => {
                self.render_permissions_tab(&mut sb, &pal, main_x, content_y, card_w, status_y);
            }
            AgentsTab::History => {
                self.render_history_tab(&mut sb, &pal, main_x, content_y, card_w, status_y);
                rendered_diff_label = true;
            }
            AgentsTab::Objectives => {
                self.render_objectives_tab(&mut sb, &pal, main_x, content_y, card_w, status_y);
            }
            AgentsTab::Ecosystem => {
                let eco = build_live_ecosystem_model(self);
                let eco_h = status_y.saturating_sub(content_y + 8).max(168);
                eco.render_panel(&mut sb, &pal, (main_x, content_y, card_w, eco_h));
            }
        }

        if !rendered_diff_label {
            sb.push_node(
                NODE_DIFF_LABEL,
                "label",
                "diff_summary",
                &self.diff_summary,
                "",
                false,
                (main_x, content_y, card_w.min(240), 14),
                &[],
            );
        }

        // Calm bottom status footer.
        sb.divider(
            &pal,
            sidebar_w,
            status_y.saturating_sub(3),
            w.saturating_sub(sidebar_w),
        );
        draw_text_v6(
            &mut sb,
            main_x,
            status_y + 2,
            card_w,
            TYPE_CAPTION,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            pal.text_secondary,
            &self.status_line,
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

        sb.finish("Agents", w, h)
    }

    fn render_sidebar(&self, sb: &mut SceneBuilder, pal: &ThemePalette, sw: u64, h: u64) {
        sb.sidebar(pal, sw, h);

        // Brand bar (0..44) matching Settings/Files v6 sidebar header.
        sb.icon(12, 13, 17, icon::SHIELD_CHECK, pal.accent);
        draw_text_v6(
            sb,
            35,
            center_text_y(0, 44, TYPE_HEADING),
            sw.saturating_sub(106).max(40),
            TYPE_HEADING,
            WEIGHT_SEMIBOLD,
            FAMILY_SANS,
            pal.text_primary,
            "Agents",
        );
        let pending_cnt = self.pending_approval_count();
        if pending_cnt > 0 && sw >= 170 {
            let lbl = format!("{pending_cnt} pend");
            sb.badge(
                &lbl,
                BadgeTone::Warning,
                sw.saturating_sub(68),
                12,
                58,
                20,
                pal,
            );
        }
        sb.divider(pal, 0, 43, sw.saturating_sub(1));

        let footer_y = h.saturating_sub(24);
        let rail_top = 48u64;
        let rail_h = footer_y.saturating_sub(rail_top + 4);
        let sessions_h = ((rail_h * 46) / 100).clamp(96, 680);
        let missions_y = rail_top + sessions_h + 6;
        let missions_bottom = footer_y.saturating_sub(4);

        self.render_sessions_rail(sb, pal, sw, rail_top, rail_top + sessions_h);
        sb.divider(pal, 10, rail_top + sessions_h + 2, sw.saturating_sub(20));
        self.render_missions_rail(sb, pal, sw, missions_y, missions_bottom);

        // Sidebar footer summary.
        sb.divider(pal, 0, footer_y.saturating_sub(2), sw.saturating_sub(1));
        let active_runs = self.runs.iter().filter(|r| r.is_active()).count();
        let foot = format!("{pending_cnt} pend | {active_runs} runs");
        draw_text_v6(
            sb,
            12,
            footer_y + 3,
            sw.saturating_sub(24),
            10,
            WEIGHT_MEDIUM,
            FAMILY_MONO,
            pal.text_muted,
            &foot,
        );
    }

    fn render_sessions_rail(
        &self,
        sb: &mut SceneBuilder,
        pal: &ThemePalette,
        sw: u64,
        y0: u64,
        y_end: u64,
    ) {
        let inner_w = sw.saturating_sub(17);
        let hdr = format!("SESSIONS ({})", self.sessions.len());
        draw_text_v6(
            sb,
            10,
            y0 + 2,
            sw.saturating_sub(64),
            10,
            WEIGHT_SEMIBOLD,
            FAMILY_SANS,
            pal.text_muted,
            &hdr,
        );
        let selected = self.selected_session();
        let has_stage = selected.is_some_and(|s| s.stop_stage_display().is_some());
        let ctrl_h = if selected.is_some() {
            if has_stage { 52u64 } else { 28u64 }
        } else {
            0
        };
        let list_bottom = y_end.saturating_sub(ctrl_h + 2);
        let list_y = y0 + 20;
        let max_fit = (list_bottom.saturating_sub(list_y) / 42)
            .clamp(1, MAX_SIDEBAR_SESSIONS as u64) as usize;
        if self.sessions.len() > max_fit {
            sb.button(
                NODE_SESSION_PREV,
                "session_prev",
                "<",
                ButtonStyle::Ghost,
                sw.saturating_sub(50),
                y0,
                18,
                16,
                pal,
            );
            sb.button(
                NODE_SESSION_NEXT,
                "session_next",
                ">",
                ButtonStyle::Ghost,
                sw.saturating_sub(28),
                y0,
                18,
                16,
                pal,
            );
        }

        if self.sessions.is_empty() {
            draw_text_v6(
                sb,
                10,
                list_y + 6,
                inner_w,
                TYPE_CAPTION,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                pal.text_muted,
                "No agent sessions.",
            );
        } else {
            let max_off = self.sessions.len().saturating_sub(max_fit);
            let off = self.session_offset.min(max_off);
            for (slot, sess) in self.sessions.iter().skip(off).take(max_fit).enumerate() {
                let ry = list_y + (slot as u64) * 42;
                if ry + 38 > list_bottom {
                    break;
                }
                let is_sel = self.selected_session_id == Some(sess.id);
                self.render_session_card(sb, pal, sess, slot, 8, ry, inner_w, is_sel);
            }
        }

        if let Some(sess) = selected {
            let ctrl_y = y_end.saturating_sub(ctrl_h);
            let mut btn_y = ctrl_y + 2;
            if let Some(stage) = sess.stop_stage_display() {
                let stage_txt = if !sess.stop_pending_runs.is_empty() {
                    format!("Stage: {stage} ({})", sess.stop_pending_runs.len())
                } else {
                    format!("Stage: {stage}")
                };
                let (bg, fg) = if stage == "Stopped" {
                    (pal.bg_elevated, pal.text_secondary)
                } else {
                    (pal.warning_soft, pal.warning)
                };
                sb.rounded_rect(8, ctrl_y, inner_w, 20, RADIUS_SM, bg);
                draw_text_v6(
                    sb,
                    14,
                    ctrl_y + 4,
                    inner_w.saturating_sub(12),
                    10,
                    WEIGHT_SEMIBOLD,
                    FAMILY_MONO,
                    fg,
                    &stage_txt,
                );
                sb.push_node(
                    NODE_SESSION_STAGE_LABEL,
                    "label",
                    "session_stop_stage",
                    &stage_txt,
                    "",
                    false,
                    (8, ctrl_y, inner_w, 20),
                    &[],
                );
                btn_y = ctrl_y + 24;
            }
            let half_w = inner_w.saturating_sub(6) / 2;
            let pause_label = if self.is_session_paused(sess.id) || sess.state == "paused" {
                "Resume"
            } else {
                "Pause"
            };
            sb.button(
                NODE_SESSION_PAUSE,
                "session_pause",
                pause_label,
                ButtonStyle::Warning,
                8,
                btn_y,
                half_w,
                24,
                pal,
            );
            sb.button(
                NODE_SESSION_STOP,
                "session_stop",
                "Stop",
                ButtonStyle::Danger,
                8 + half_w + 6,
                btn_y,
                inner_w.saturating_sub(half_w + 6),
                24,
                pal,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn render_session_card(
        &self,
        sb: &mut SceneBuilder,
        pal: &ThemePalette,
        sess: &AgentSessionItem,
        slot: usize,
        x: u64,
        y: u64,
        w: u64,
        selected: bool,
    ) {
        let h = 38u64;
        // Calm tonal selection card (ZERO neon accent borders!).
        let bg = if selected {
            pal.accent_soft
        } else {
            pal.bg_surface
        };
        sb.rounded_rect(x, y, w, h, RADIUS_MD, bg);
        sb.rounded_border(x, y, w, h, RADIUS_MD, 1, pal.border_subtle);

        let eff = sess.effective_state(self.is_session_paused(sess.id));
        let badge_w = 56u64;
        sb.badge(
            eff,
            session_state_tone(eff),
            x + w.saturating_sub(badge_w + 5),
            y + 4,
            badge_w,
            16,
            pal,
        );
        draw_text_v6(
            sb,
            x + 7,
            y + 5,
            w.saturating_sub(badge_w + 18),
            TYPE_CAPTION,
            WEIGHT_SEMIBOLD,
            FAMILY_SANS,
            pal.text_primary,
            &sess.name,
        );

        let kind = sess.kind_label();
        let ttl = sess.ttl_label(self.last_tick);
        let meta = format!("{kind}  {ttl}");
        draw_text_v6(
            sb,
            x + 7,
            y + 22,
            w.saturating_sub(14),
            10,
            WEIGHT_REGULAR,
            FAMILY_MONO,
            pal.text_muted,
            &meta,
        );

        let node_text = format!("{} [{}] {} {}", sess.name, eff, kind, ttl);
        sb.push_node(
            NODE_SESSION_SELECT_BASE + slot as u64,
            "button",
            &format!("session_select_{}", sess.id),
            &node_text,
            "",
            selected,
            (x, y, w, h),
            &["click"],
        );
    }

    fn render_missions_rail(
        &self,
        sb: &mut SceneBuilder,
        pal: &ThemePalette,
        sw: u64,
        y0: u64,
        y_end: u64,
    ) {
        let inner_w = sw.saturating_sub(17);
        let hdr = if self.orphans.is_empty() {
            format!("MISSIONS ({})", self.missions.len())
        } else {
            format!("MISSIONS ({}) !{}", self.missions.len(), self.orphans.len())
        };
        draw_text_v6(
            sb,
            10,
            y0 + 2,
            sw.saturating_sub(64),
            10,
            WEIGHT_SEMIBOLD,
            FAMILY_SANS,
            if self.orphans.is_empty() {
                pal.text_muted
            } else {
                pal.warning
            },
            &hdr,
        );
        let list_y = y0 + 20;
        let max_fit =
            (y_end.saturating_sub(list_y) / 44).clamp(1, MAX_SIDEBAR_MISSIONS as u64) as usize;
        if self.missions.len() > max_fit {
            sb.button(
                NODE_MISSION_PREV,
                "mission_prev",
                "<",
                ButtonStyle::Ghost,
                sw.saturating_sub(50),
                y0,
                18,
                16,
                pal,
            );
            sb.button(
                NODE_MISSION_NEXT,
                "mission_next",
                ">",
                ButtonStyle::Ghost,
                sw.saturating_sub(28),
                y0,
                18,
                16,
                pal,
            );
        }
        if self.missions.is_empty() {
            draw_text_v6(
                sb,
                10,
                list_y + 6,
                inner_w,
                TYPE_CAPTION,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                pal.text_muted,
                "No CoW missions.",
            );
            return;
        }
        let max_off = self.missions.len().saturating_sub(max_fit);
        let off = self.mission_offset.min(max_off);
        for (slot, m) in self.missions.iter().skip(off).take(max_fit).enumerate() {
            let ry = list_y + (slot as u64) * 44;
            if ry + 40 > y_end {
                break;
            }
            let is_sel = self.selected_mission_id == Some(m.id);
            self.render_mission_card(sb, pal, m, slot, 8, ry, inner_w, is_sel);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn render_mission_card(
        &self,
        sb: &mut SceneBuilder,
        pal: &ThemePalette,
        m: &MissionItem,
        slot: usize,
        x: u64,
        y: u64,
        w: u64,
        selected: bool,
    ) {
        let h = 40u64;
        // Calm tonal selection card (ZERO neon accent borders!).
        let bg = if selected {
            pal.accent_soft
        } else {
            pal.bg_surface
        };
        sb.rounded_rect(x, y, w, h, RADIUS_MD, bg);
        sb.rounded_border(x, y, w, h, RADIUS_MD, 1, pal.border_subtle);

        let st = m.state_label();
        let badge_w = 62u64;
        sb.badge(
            st,
            mission_state_tone(&m.state, m.conflicts),
            x + w.saturating_sub(badge_w + 5),
            y + 4,
            badge_w,
            16,
            pal,
        );

        let title_str = format!("#{} {}", m.id, m.title);
        draw_text_v6(
            sb,
            x + 7,
            y + 5,
            w.saturating_sub(badge_w + 18),
            TYPE_CAPTION,
            WEIGHT_SEMIBOLD,
            FAMILY_SANS,
            pal.text_primary,
            &title_str,
        );

        let files_txt = if m.conflicts > 0 {
            format!("{}f !{}c", m.changes, m.conflicts)
        } else {
            format!("{} files", m.changes)
        };
        let meta = format!("{} | {files_txt}", m.scope);
        draw_text_v6(
            sb,
            x + 7,
            y + 23,
            w.saturating_sub(14),
            10,
            WEIGHT_REGULAR,
            FAMILY_MONO,
            if m.conflicts > 0 {
                pal.warning
            } else {
                pal.text_muted
            },
            &meta,
        );

        let node_text = format!("#{} {} [{}] {} ({})", m.id, m.title, st, m.scope, files_txt);
        sb.push_node(
            NODE_MISSION_SELECT_BASE + slot as u64,
            "button",
            &format!("mission_select_{}", m.id),
            &node_text,
            "",
            selected,
            (x, y, w, h),
            &["click"],
        );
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
        sb.fill_rect(sidebar_w, 0, area_w, 44, pal.bg_window);
        sb.divider(pal, sidebar_w, 43, area_w);

        let ref_w = 72u64;
        let ref_x = w.saturating_sub(ref_w + 12);
        sb.button(
            NODE_REFRESH,
            "refresh",
            "Refresh",
            ButtonStyle::Secondary,
            ref_x,
            8,
            ref_w,
            28,
            pal,
        );

        let pending = self.pending_approval_count();
        let active_runs = self.runs.iter().filter(|r| r.is_active()).count();
        let runs_lbl = if active_runs > 0 {
            format!("Runs ({active_runs})")
        } else {
            String::from("Runs")
        };
        let perms_lbl = if pending > 0 {
            format!("Perms ({pending})")
        } else {
            String::from("Permissions")
        };

        let tabs_avail = ref_x.saturating_sub(main_x + 8);
        let (w_chg, w_run, w_prm, w_his, w_obj, w_eco, gap) = if tabs_avail >= 520 {
            (72u64, 68u64, 92u64, 64u64, 82u64, 82u64, 5u64)
        } else {
            let unit = tabs_avail.saturating_sub(20) / 6;
            (unit, unit, unit, unit, unit, unit, 4u64)
        };

        let style = |t| {
            if self.tab == t {
                ButtonStyle::ActivePill
            } else {
                ButtonStyle::Ghost
            }
        };
        let mut tx = main_x;
        let specs = [
            (
                NODE_TAB_CHANGES,
                "tab_changes",
                "Changes",
                w_chg,
                AgentsTab::Changes,
            ),
            (
                NODE_TAB_RUNS,
                "tab_runs",
                runs_lbl.as_str(),
                w_run,
                AgentsTab::Runs,
            ),
            (
                NODE_TAB_PERMISSIONS,
                "tab_permissions",
                perms_lbl.as_str(),
                w_prm,
                AgentsTab::Permissions,
            ),
            (
                NODE_TAB_HISTORY,
                "tab_history",
                "History",
                w_his,
                AgentsTab::History,
            ),
            (
                NODE_TAB_OBJECTIVES,
                "tab_objectives",
                "Objectives",
                w_obj,
                AgentsTab::Objectives,
            ),
            (
                NODE_TAB_ECOSYSTEM,
                "tab_ecosystem",
                if w_eco >= 70 { "Ecosystem" } else { "Eco" },
                w_eco,
                AgentsTab::Ecosystem,
            ),
        ];
        for (nid, name, label, bw, tab) in specs {
            if bw < 32 || tx + bw > ref_x.saturating_sub(4) {
                break;
            }
            sb.button(nid, name, label, style(tab), tx, 8, bw, 28, pal);
            tx += bw + gap;
        }
    }

    fn render_compact_top_tabs(&self, sb: &mut SceneBuilder, pal: &ThemePalette, w: u64) {
        sb.fill_rect(0, 0, w, 40, pal.bg_window);
        sb.divider(pal, 0, 39, w);
        let style = |t| {
            if self.tab == t {
                ButtonStyle::ActivePill
            } else {
                ButtonStyle::Ghost
            }
        };
        let ref_w = 50u64;
        let ref_x = w.saturating_sub(ref_w + 6);
        let unit = ref_x.saturating_sub(30) / 6;
        let tabs = [
            (
                NODE_TAB_CHANGES,
                "tab_changes",
                "Changes",
                AgentsTab::Changes,
            ),
            (NODE_TAB_RUNS, "tab_runs", "Runs", AgentsTab::Runs),
            (
                NODE_TAB_PERMISSIONS,
                "tab_permissions",
                "Perms",
                AgentsTab::Permissions,
            ),
            (NODE_TAB_HISTORY, "tab_history", "Hist", AgentsTab::History),
            (
                NODE_TAB_OBJECTIVES,
                "tab_objectives",
                "Obj",
                AgentsTab::Objectives,
            ),
            (
                NODE_TAB_ECOSYSTEM,
                "tab_ecosystem",
                "Eco",
                AgentsTab::Ecosystem,
            ),
        ];
        let mut tx = 6u64;
        let bw = unit.max(34);
        for (nid, name, lbl, tab) in tabs {
            if tx + bw > ref_x.saturating_sub(4) {
                break;
            }
            sb.button(nid, name, lbl, style(tab), tx, 7, bw, 26, pal);
            tx += bw + 4;
        }
        sb.button(
            NODE_REFRESH,
            "refresh",
            "Sync",
            ButtonStyle::Secondary,
            ref_x,
            7,
            ref_w,
            26,
            pal,
        );
    }
}

pub(super) fn render_section_row_text(
    sb: &mut SceneBuilder,
    x: u64,
    y: u64,
    max_w: u64,
    h: u64,
    color: u32,
    text: &str,
) {
    draw_text_v6(
        sb,
        x,
        center_text_y(y, h, TYPE_CAPTION),
        max_w,
        TYPE_CAPTION,
        WEIGHT_REGULAR,
        FAMILY_MONO,
        color,
        text,
    );
}
