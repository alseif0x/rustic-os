// SPDX-License-Identifier: Apache-2.0
//! RusticOS Desktop v6 calm tonal renderers for the `Changes` (mission review + scrollable diff)
//! and `Runs` (clipped isolated execution list + clipped console output) tabs.

use alloc::format;
use alloc::string::String;

use rustic_sdk::ui_kit::{
    BadgeTone, ButtonStyle, FAMILY_MONO, FAMILY_SANS, RADIUS_LG, RADIUS_SM, SceneBuilder,
    ScrollState, TYPE_BODY, TYPE_CAPTION, TYPE_SMALL, TextFieldState, ThemePalette, UiRect,
    WEIGHT_MEDIUM, WEIGHT_REGULAR, WEIGHT_SEMIBOLD, center_text_y, text_width_family,
};

use super::diff::render_scrollable_diff_panel;
use super::model::RunItem;
use super::render::{draw_text_v6, mission_state_tone};
use super::state::GuardState;
use super::{
    MAX_VISIBLE_RUNS, NODE_FEEDBACK_CANCEL, NODE_FEEDBACK_INPUT, NODE_FEEDBACK_PRESET_BASE,
    NODE_MISSION_ABANDON_ACTIVE, NODE_MISSION_MERGE_ACTIVE, NODE_MISSION_REFRESH_ACTIVE,
    NODE_MISSION_REQUEST_CHANGES, NODE_MISSION_RESUME_ACTIVE, NODE_MISSION_SEND_CHANGES,
    NODE_MISSION_SUBMIT_ACTIVE, NODE_MISSION_UNDO_ACTIVE, NODE_RUN_CANCEL_ACTIVE,
    NODE_RUN_CANCEL_BASE, NODE_RUN_FILTER_TOGGLE, NODE_RUN_NEXT, NODE_RUN_OUT_DOWN,
    NODE_RUN_OUT_PGDN, NODE_RUN_OUT_PGUP, NODE_RUN_OUT_UP, NODE_RUN_PREV, NODE_RUN_SELECT_BASE,
};

fn run_state_tone(state: &str) -> BadgeTone {
    match state {
        "completed" => BadgeTone::Success,
        "running" => BadgeTone::Info,
        "timed_out" | "cancelled" => BadgeTone::Warning,
        "failed" | "killed" => BadgeTone::Danger,
        _ => BadgeTone::Neutral,
    }
}

impl GuardState {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn render_changes_tab(
        &self,
        sb: &mut SceneBuilder,
        pal: &ThemePalette,
        feedback_field: &mut TextFieldState,
        x: u64,
        y0: u64,
        card_w: u64,
        status_y: u64,
    ) {
        let Some(m) = self.selected_mission() else {
            let empty_h = if self.orphans.is_empty() {
                94u64
            } else {
                118u64
            };
            sb.card(pal, x, y0, card_w, empty_h, RADIUS_LG);
            draw_text_v6(
                sb,
                x + 14,
                y0 + 12,
                card_w.saturating_sub(28),
                TYPE_BODY,
                WEIGHT_SEMIBOLD,
                FAMILY_SANS,
                pal.text_primary,
                "No Mission Selected",
            );
            draw_text_v6(
                sb,
                x + 14,
                y0 + 36,
                card_w.saturating_sub(28),
                TYPE_SMALL,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                pal.text_muted,
                "Open a CoW mission via an MCP agent, Copilot, or `mission open` to review diffs.",
            );
            if let Some(orph) = self.orphans.first() {
                let alert = format!(
                    "Orphan RusticFS branch detected: #{} ({}, state={})",
                    orph.branch_id, orph.scope, orph.state
                );
                sb.rounded_rect(
                    x + 12,
                    y0 + 64,
                    card_w.saturating_sub(24),
                    24,
                    RADIUS_SM,
                    pal.warning_soft,
                );
                sb.rounded_border(
                    x + 12,
                    y0 + 64,
                    card_w.saturating_sub(24),
                    24,
                    RADIUS_SM,
                    1,
                    pal.border_subtle,
                );
                draw_text_v6(
                    sb,
                    x + 20,
                    y0 + 70,
                    card_w.saturating_sub(40),
                    TYPE_CAPTION,
                    WEIGHT_SEMIBOLD,
                    FAMILY_MONO,
                    pal.warning,
                    &alert,
                );
            }
            render_scrollable_diff_panel(
                sb,
                pal,
                None,
                x,
                y0 + empty_h + 8,
                card_w,
                status_y.saturating_sub(6),
            );
            return;
        };

        let has_alert = m.reconcile_status != "ok" || !self.orphans.is_empty() || m.conflicts > 0;
        let base_h = if has_alert { 114u64 } else { 90u64 };
        let header_h = if self.request_changes_open {
            base_h + 62
        } else {
            base_h
        };
        sb.card(pal, x, y0, card_w, header_h, RADIUS_LG);

        // Line 1: Mission title + State badge + short review_digest (from active diff when loaded).
        let mut right_x = x + card_w.saturating_sub(12);
        let digest = self
            .active_diff
            .as_ref()
            .filter(|d| d.mission_id == m.id && !d.review_digest.is_empty())
            .map(|d| {
                if d.review_digest.len() > 12 {
                    &d.review_digest[..12]
                } else {
                    d.review_digest.as_str()
                }
            })
            .unwrap_or_else(|| m.short_digest());
        if !digest.is_empty() && card_w >= 340 {
            let dig_lbl = format!("sha:{digest}");
            let dig_w =
                text_width_family(&dig_lbl, 10, WEIGHT_MEDIUM, FAMILY_MONO).saturating_add(14);
            right_x = right_x.saturating_sub(dig_w);
            sb.rounded_rect(right_x, y0 + 8, dig_w, 20, RADIUS_SM, pal.bg_elevated);
            draw_text_v6(
                sb,
                right_x + 6,
                y0 + 12,
                dig_w.saturating_sub(10),
                10,
                WEIGHT_MEDIUM,
                FAMILY_MONO,
                pal.text_secondary,
                &dig_lbl,
            );
            right_x = right_x.saturating_sub(8);
        }
        let st_w = 72u64;
        right_x = right_x.saturating_sub(st_w);
        sb.badge(
            m.state_label(),
            mission_state_tone(&m.state, m.conflicts),
            right_x,
            y0 + 8,
            st_w,
            20,
            pal,
        );
        let title_line = format!("#{} {}", m.id, m.title);
        let title_w = right_x.saturating_sub(x + 20).max(60);
        draw_text_v6(
            sb,
            x + 12,
            y0 + 10,
            title_w,
            TYPE_BODY,
            WEIGHT_SEMIBOLD,
            FAMILY_SANS,
            pal.text_primary,
            &title_line,
        );

        // Line 2: Scope, branch, file count, egress.
        let meta = format!(
            "Scope: {}  |  {}  |  {} files  |  egress: {}",
            m.scope, m.display_branch, m.changes, m.egress_policy
        );
        draw_text_v6(
            sb,
            x + 12,
            y0 + 32,
            card_w.saturating_sub(24),
            TYPE_CAPTION,
            WEIGHT_REGULAR,
            FAMILY_MONO,
            pal.text_secondary,
            &meta,
        );

        // Calm tonal reconcile / orphan / conflict alert banner (zero neon border!).
        if has_alert {
            let alert_txt = if m.reconcile_status != "ok" {
                format!(
                    "Reconcile warning [{}]: {}",
                    m.reconcile_status,
                    if m.reconcile_note.is_empty() {
                        "branch/metadata mismatch"
                    } else {
                        &m.reconcile_note
                    }
                )
            } else if m.conflicts > 0 {
                format!(
                    "Live conflict on {} file(s) — run Refresh to rebase onto live tree",
                    m.conflicts
                )
            } else {
                format!(
                    "Reconcile alert: {} orphan RusticFS branch(es) detected",
                    self.orphans.len()
                )
            };
            sb.rounded_rect(
                x + 10,
                y0 + 50,
                card_w.saturating_sub(20),
                20,
                RADIUS_SM,
                pal.warning_soft,
            );
            sb.rounded_border(
                x + 10,
                y0 + 50,
                card_w.saturating_sub(20),
                20,
                RADIUS_SM,
                1,
                pal.border_subtle,
            );
            draw_text_v6(
                sb,
                x + 16,
                y0 + 54,
                card_w.saturating_sub(32),
                10,
                WEIGHT_SEMIBOLD,
                FAMILY_MONO,
                pal.warning,
                &alert_txt,
            );
        }

        // Action bar for selected mission.
        let act_y = y0 + if has_alert { 76 } else { 54 };
        let mut bx = x + 12;
        let max_x = x + card_w.saturating_sub(10);
        let mut place_btn = |nid: u64, name: &str, label: &str, style: ButtonStyle, bw: u64| {
            if bx + bw <= max_x {
                sb.button(nid, name, label, style, bx, act_y, bw, 26, pal);
                bx += bw + 6;
            }
        };

        if m.state == "submitted" {
            if self.can_merge_selected_mission(m) {
                place_btn(
                    NODE_MISSION_MERGE_ACTIVE,
                    "mission_merge_active",
                    "Approve & Merge",
                    ButtonStyle::Primary,
                    146,
                );
            }
            place_btn(
                NODE_MISSION_REQUEST_CHANGES,
                "mission_request_changes",
                "Request Changes",
                ButtonStyle::Warning,
                146,
            );
            place_btn(
                NODE_MISSION_REFRESH_ACTIVE,
                "mission_refresh_active",
                "Refresh",
                ButtonStyle::Secondary,
                76,
            );
            place_btn(
                NODE_MISSION_ABANDON_ACTIVE,
                "mission_abandon_active",
                "Abandon",
                ButtonStyle::Danger,
                86,
            );
        } else if m.state == "open" {
            place_btn(
                NODE_MISSION_SUBMIT_ACTIVE,
                "mission_submit_active",
                "Submit for Review",
                ButtonStyle::Primary,
                156,
            );
            place_btn(
                NODE_MISSION_REFRESH_ACTIVE,
                "mission_refresh_active",
                "Refresh",
                ButtonStyle::Secondary,
                76,
            );
            place_btn(
                NODE_MISSION_ABANDON_ACTIVE,
                "mission_abandon_active",
                "Abandon",
                ButtonStyle::Danger,
                86,
            );
        } else if m.state == "merged" && m.undo_available {
            place_btn(
                NODE_MISSION_UNDO_ACTIVE,
                "mission_undo_active",
                "Undo Merge",
                ButtonStyle::Warning,
                110,
            );
        } else if m.state == "suspended" {
            place_btn(
                NODE_MISSION_RESUME_ACTIVE,
                "mission_resume_active",
                "Resume",
                ButtonStyle::Success,
                84,
            );
            place_btn(
                NODE_MISSION_ABANDON_ACTIVE,
                "mission_abandon_active",
                "Abandon",
                ButtonStyle::Danger,
                86,
            );
        } else {
            let note = format!("Mission is {} (read-only)", m.state_label());
            draw_text_v6(
                sb,
                bx,
                act_y + 6,
                max_x.saturating_sub(bx),
                TYPE_CAPTION,
                WEIGHT_MEDIUM,
                FAMILY_SANS,
                pal.text_muted,
                &note,
            );
        }

        // Expandable Request Changes composer with quick presets + v6 TextFieldState input.
        if self.request_changes_open {
            let comp_y = act_y + 32;
            let preset_labels = ["Fix tests", "Narrow scope", "Edge cases"];
            let mut px = x + 12;
            for (idx, lbl) in preset_labels.iter().enumerate() {
                let pw = 92u64;
                if px + pw <= max_x {
                    sb.button(
                        NODE_FEEDBACK_PRESET_BASE + idx as u64,
                        &format!("feedback_preset_{idx}"),
                        lbl,
                        ButtonStyle::Secondary,
                        px,
                        comp_y,
                        pw,
                        20,
                        pal,
                    );
                    px += pw + 6;
                }
            }
            let input_y = comp_y + 24;
            let send_w = 64u64;
            let cancel_w = 60u64;
            let input_w = card_w.saturating_sub(24 + send_w + cancel_w + 12).max(90);
            if feedback_field.text != self.feedback_note {
                feedback_field.set_text(&self.feedback_note);
            }
            feedback_field.focused = self.window_focused && self.feedback_focused;
            feedback_field.render(
                sb,
                NODE_FEEDBACK_INPUT,
                "feedback_note",
                UiRect::new(x + 12, input_y, input_w, 26),
                pal,
                false,
            );
            if self.pending_focus_request == Some(NODE_FEEDBACK_INPUT) {
                super::feedback_input::append_focus_request_to_last_node(sb);
            }
            let send_x = x + 12 + input_w + 6;
            sb.button(
                NODE_MISSION_SEND_CHANGES,
                "mission_send_changes",
                "Send",
                ButtonStyle::Warning,
                send_x,
                input_y,
                send_w,
                26,
                pal,
            );
            sb.button(
                NODE_FEEDBACK_CANCEL,
                "feedback_cancel",
                "Cancel",
                ButtonStyle::Ghost,
                send_x + send_w + 6,
                input_y,
                cancel_w,
                26,
                pal,
            );
        }

        // Full scrollable side-by-side diff panel filling the rest of the pane.
        render_scrollable_diff_panel(
            sb,
            pal,
            self.active_diff.as_ref(),
            x,
            y0 + header_h + 8,
            card_w,
            status_y.saturating_sub(6),
        );
    }

    pub(super) fn render_runs_tab(
        &self,
        sb: &mut SceneBuilder,
        pal: &ThemePalette,
        x: u64,
        y0: u64,
        card_w: u64,
        status_y: u64,
    ) {
        let total_h = status_y.saturating_sub(y0 + 6);
        let list_h = ((total_h * 44) / 100).clamp(112, 620);
        let out_y = y0 + list_h + 8;
        let out_h = status_y.saturating_sub(out_y + 6).max(96);

        // Card 1: Clipped runs list with mission scope filter toggle + 4dp scrollbar.
        sb.card(pal, x, y0, card_w, list_h, RADIUS_LG);
        let filter_lbl = if self.run_filter_mission {
            "Filter: Mission"
        } else {
            "Filter: All"
        };
        let filter_w = 104u64;
        let mut right_x = x + card_w.saturating_sub(10 + filter_w);
        sb.button(
            NODE_RUN_FILTER_TOGGLE,
            "run_filter_toggle",
            filter_lbl,
            if self.run_filter_mission {
                ButtonStyle::ActivePill
            } else {
                ButtonStyle::Secondary
            },
            right_x,
            y0 + 6,
            filter_w,
            22,
            pal,
        );
        let run_fit = (list_h.saturating_sub(42) / 30).clamp(1, MAX_VISIBLE_RUNS as u64) as usize;
        if self.runs.len() > run_fit {
            right_x = right_x.saturating_sub(26);
            sb.button(
                NODE_RUN_NEXT,
                "run_next",
                ">",
                ButtonStyle::Secondary,
                right_x,
                y0 + 6,
                22,
                22,
                pal,
            );
            right_x = right_x.saturating_sub(26);
            sb.button(
                NODE_RUN_PREV,
                "run_prev",
                "<",
                ButtonStyle::Secondary,
                right_x,
                y0 + 6,
                22,
                22,
                pal,
            );
        }
        let hdr = format!("Isolated Runs ({})", self.runs.len());
        draw_text_v6(
            sb,
            x + 12,
            y0 + 10,
            right_x.saturating_sub(x + 18),
            TYPE_SMALL,
            WEIGHT_SEMIBOLD,
            FAMILY_SANS,
            pal.text_secondary,
            &hdr,
        );
        sb.divider(pal, x + 1, y0 + 32, card_w.saturating_sub(2));

        let runs_vp = UiRect::new(
            x + 2,
            y0 + 34,
            card_w.saturating_sub(4),
            list_h.saturating_sub(38),
        );
        if !runs_vp.is_empty() {
            sb.push_clip(runs_vp.x, runs_vp.y, runs_vp.w, runs_vp.h, 0);
            if self.runs.is_empty() {
                draw_text_v6(
                    sb,
                    x + 12,
                    y0 + 44,
                    card_w.saturating_sub(24),
                    TYPE_SMALL,
                    WEIGHT_REGULAR,
                    FAMILY_SANS,
                    pal.text_muted,
                    "No isolated runs recorded for this scope.",
                );
            } else {
                let sb_pad = if self.runs.len() > run_fit {
                    6u64
                } else {
                    0u64
                };
                let max_off = self.runs.len().saturating_sub(run_fit);
                let run_off = self.run_offset.min(max_off);
                for (slot, run) in self.runs.iter().skip(run_off).take(run_fit).enumerate() {
                    let ry = y0 + 38 + (slot as u64) * 30;
                    if ry + 26 > y0 + list_h.saturating_sub(4) {
                        break;
                    }
                    let is_sel = self.selected_run_id == Some(run.id);
                    self.render_run_row(
                        sb,
                        pal,
                        run,
                        slot,
                        x + 8,
                        ry,
                        card_w.saturating_sub(16 + sb_pad),
                        is_sel,
                    );
                }
            }
            sb.pop_clip();
            if self.runs.len() > run_fit {
                let mut rs = ScrollState {
                    offset_y: (self.run_offset as u64).saturating_mul(30),
                    offset_x: 0,
                    content_h: (self.runs.len() as u64).saturating_mul(30),
                    content_w: runs_vp.w,
                    viewport_h: (run_fit as u64).saturating_mul(30),
                    viewport_w: runs_vp.w,
                };
                rs.clamp();
                rs.draw_scrollbar(sb, runs_vp, pal);
            }
        }

        // Card 2: Clipped Scrollable Captured Console Output Viewer.
        sb.card(pal, x, out_y, card_w, out_h, RADIUS_LG);
        let mut out_right = x + card_w.saturating_sub(10);
        if let Some(sel_run) = self.selected_run()
            && sel_run.is_active()
        {
            out_right = out_right.saturating_sub(68);
            sb.button(
                NODE_RUN_CANCEL_ACTIVE,
                "run_cancel_active",
                "Cancel",
                ButtonStyle::Danger,
                out_right,
                out_y + 6,
                68,
                22,
                pal,
            );
            out_right = out_right.saturating_sub(6);
        }
        let scroll_btns = [
            (NODE_RUN_OUT_PGDN, "run_out_pgdn", "PgDn", 42u64),
            (NODE_RUN_OUT_DOWN, "run_out_down", "Dn", 30u64),
            (NODE_RUN_OUT_UP, "run_out_up", "Up", 30u64),
            (NODE_RUN_OUT_PGUP, "run_out_pgup", "PgUp", 42u64),
        ];
        for (nid, name, lbl, bw) in scroll_btns {
            if out_right < x + bw + 110 {
                break;
            }
            out_right = out_right.saturating_sub(bw);
            sb.button(
                nid,
                name,
                lbl,
                ButtonStyle::Secondary,
                out_right,
                out_y + 6,
                bw,
                22,
                pal,
            );
            out_right = out_right.saturating_sub(4);
        }

        let (out_hdr, truncated) = match &self.run_output {
            Some(o) => (
                format!(
                    "Run #{} Console Output ({} B, {} lines)",
                    o.run_id,
                    o.output_bytes,
                    o.lines.len()
                ),
                o.truncated,
            ),
            None => (String::from("Console Output (select a run above)"), false),
        };
        if truncated && out_right > x + 220 {
            out_right = out_right.saturating_sub(86);
            sb.badge(
                "TRUNCATED",
                BadgeTone::Warning,
                out_right,
                out_y + 7,
                82,
                20,
                pal,
            );
            out_right = out_right.saturating_sub(6);
        }
        draw_text_v6(
            sb,
            x + 12,
            out_y + 10,
            out_right.saturating_sub(x + 18),
            TYPE_SMALL,
            WEIGHT_SEMIBOLD,
            FAMILY_SANS,
            pal.text_secondary,
            &out_hdr,
        );
        sb.divider(pal, x + 1, out_y + 33, card_w.saturating_sub(2));

        // Clipped terminal output viewport box + 4dp floating scrollbar.
        let box_x = x + 10;
        let box_y = out_y + 38;
        let box_w = card_w.saturating_sub(20);
        let box_h = out_h.saturating_sub(46);
        if box_h >= 24 && box_w >= 80 {
            sb.rounded_rect(box_x, box_y, box_w, box_h, RADIUS_SM, pal.bg_input);
            sb.rounded_border(box_x, box_y, box_w, box_h, RADIUS_SM, 1, pal.border_subtle);

            let out_vp = UiRect::new(
                box_x + 1,
                box_y + 1,
                box_w.saturating_sub(2),
                box_h.saturating_sub(2),
            );
            sb.push_clip(out_vp.x, out_vp.y, out_vp.w, out_vp.h, 0);

            if let Some(ref out) = self.run_output {
                if out.lines.is_empty() {
                    draw_text_v6(
                        sb,
                        box_x + 10,
                        box_y + 8,
                        box_w.saturating_sub(20),
                        TYPE_CAPTION,
                        WEIGHT_REGULAR,
                        FAMILY_MONO,
                        pal.text_muted,
                        "(no stdout/stderr output captured)",
                    );
                } else {
                    let line_h = 16u64;
                    let vis_lines = (box_h.saturating_sub(8) / line_h).clamp(1, 48) as usize;
                    let max_off = out.lines.len().saturating_sub(vis_lines);
                    let start = out.scroll_offset.min(max_off);
                    let end = (start + vis_lines).min(out.lines.len());
                    let text_w = box_w.saturating_sub(22);
                    for (idx, line) in out.lines[start..end].iter().enumerate() {
                        let ly = box_y + 5 + (idx as u64) * line_h;
                        draw_text_v6(
                            sb,
                            box_x + 8,
                            ly,
                            text_w,
                            TYPE_CAPTION,
                            WEIGHT_REGULAR,
                            FAMILY_MONO,
                            pal.text_primary,
                            line,
                        );
                    }
                    sb.pop_clip();
                    if out.lines.len() > vis_lines {
                        let mut os = ScrollState {
                            offset_y: (start as u64).saturating_mul(line_h),
                            offset_x: 0,
                            content_h: (out.lines.len() as u64).saturating_mul(line_h),
                            content_w: out_vp.w,
                            viewport_h: (vis_lines as u64).saturating_mul(line_h),
                            viewport_w: out_vp.w,
                        };
                        os.clamp();
                        os.draw_scrollbar(sb, out_vp, pal);
                    }
                    return;
                }
            } else {
                draw_text_v6(
                    sb,
                    box_x + 10,
                    box_y + 8,
                    box_w.saturating_sub(20),
                    TYPE_CAPTION,
                    WEIGHT_REGULAR,
                    FAMILY_SANS,
                    pal.text_muted,
                    "Click any isolated run row to fetch captured stdout/stderr via run.output.",
                );
            }
            sb.pop_clip();
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn render_run_row(
        &self,
        sb: &mut SceneBuilder,
        pal: &ThemePalette,
        run: &RunItem,
        slot: usize,
        x: u64,
        y: u64,
        w: u64,
        selected: bool,
    ) {
        let h = 26u64;
        // Calm tonal selection highlight (ZERO neon borders!).
        let bg = if selected {
            pal.accent_soft
        } else {
            pal.bg_elevated
        };
        sb.rounded_rect(x, y, w, h, RADIUS_SM, bg);

        let mut right_x = x + w.saturating_sub(4);
        if run.is_active() {
            let cw = 58u64;
            right_x = right_x.saturating_sub(cw);
            sb.button(
                NODE_RUN_CANCEL_BASE + slot as u64,
                &format!("run_cancel_{}", run.id),
                "Cancel",
                ButtonStyle::Danger,
                right_x,
                y + 3,
                cw,
                20,
                pal,
            );
            right_x = right_x.saturating_sub(6);
        }
        let st_w = 72u64;
        right_x = right_x.saturating_sub(st_w);
        sb.badge(
            run.state_label(),
            run_state_tone(&run.state),
            right_x,
            y + 4,
            st_w,
            18,
            pal,
        );
        right_x = right_x.saturating_sub(6);

        if run.truncated && right_x > x + 180 {
            let tw = 74u64;
            right_x = right_x.saturating_sub(tw);
            sb.badge("TRUNCATED", BadgeTone::Warning, right_x, y + 4, tw, 18, pal);
            right_x = right_x.saturating_sub(6);
        }

        sb.badge(run.kind_label(), BadgeTone::Info, x + 4, y + 4, 42, 18, pal);
        let exit_str = match run.exit_code {
            Some(c) => format!("exit={c}"),
            None => String::from("exit=-"),
        };
        let label = format!(
            "#{} m{} {} | {exit_str} | {} B",
            run.id, run.mission_id, run.entry, run.output_bytes
        );
        let text_x = x + 52;
        let text_w = right_x.saturating_sub(text_x + 4).max(40);
        draw_text_v6(
            sb,
            text_x,
            center_text_y(y, h, TYPE_CAPTION),
            text_w,
            TYPE_CAPTION,
            WEIGHT_MEDIUM,
            FAMILY_MONO,
            pal.text_primary,
            &label,
        );

        let sel_w = right_x.saturating_sub(x).max(40);
        let node_text = format!(
            "#{} {} {} [{}] {exit_str} {} B{}",
            run.id,
            run.kind_label(),
            run.entry,
            run.state_label(),
            run.output_bytes,
            if run.truncated { " [TRUNCATED]" } else { "" }
        );
        sb.push_node(
            NODE_RUN_SELECT_BASE + slot as u64,
            "button",
            &format!("run_select_{}", run.id),
            &node_text,
            "",
            selected,
            (x, y, sel_w, h),
            &["click"],
        );
    }
}
