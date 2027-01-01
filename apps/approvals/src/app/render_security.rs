// SPDX-License-Identifier: Apache-2.0
//! RusticOS Desktop v6 calm tonal renderers for the `Permissions` (exact-content approvals,
//! untrusted agent rationale container, active grants, `/etc/agents/policy`, App Firewall egress)
//! and `History` (merged/undone missions, CoW snapshots, chained audit log + `audit.verify`) tabs.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_sdk::ui_kit::{
    BadgeTone, ButtonStyle, FAMILY_MONO, FAMILY_SANS, RADIUS_LG, RADIUS_MD, RADIUS_SM,
    SceneBuilder, ScrollState, TYPE_CAPTION, TYPE_SMALL, ThemePalette, UiRect, WEIGHT_MEDIUM,
    WEIGHT_REGULAR, WEIGHT_SEMIBOLD, center_text_y,
};

use super::model::{ApprovalItem, AuditVerifyStatus, PermSubview};
use super::render::{draw_text_v6, mission_state_tone, render_section_row_text};
use super::state::GuardState;
use super::{
    MAX_HISTORY_MISSIONS, MAX_VISIBLE_APPROVALS, MAX_VISIBLE_AUDIT, MAX_VISIBLE_FW,
    MAX_VISIBLE_SNAPS, MAX_VISIBLE_SUBJECTS, NODE_APPROVAL_APPROVE_MISSION,
    NODE_APPROVAL_APPROVE_ONCE, NODE_APPROVAL_CONTENT_DOWN, NODE_APPROVAL_CONTENT_LABEL,
    NODE_APPROVAL_CONTENT_UP, NODE_APPROVAL_DENY, NODE_APPROVAL_LOAD_MORE, NODE_APPROVAL_NEXT,
    NODE_APPROVAL_PREV, NODE_APPROVAL_SELECT_BASE, NODE_APPROVE_BASE, NODE_AUDIT_VERIFY,
    NODE_AUDIT_VERIFY_LABEL, NODE_DENY_BASE, NODE_DIFF_BASE, NODE_DIFF_LABEL, NODE_FW_ALLOW_BASE,
    NODE_FW_DENY_BASE, NODE_HISTORY_UNDO_BASE, NODE_PERM_SUB_FIREWALL, NODE_PERM_SUB_GRANTS,
    NODE_PERM_SUB_POLICY, NODE_PERM_SUB_TRUST, NODE_POLICY_RELOAD, NODE_REVOKE_BASE,
    NODE_ROLLBACK_BASE, NODE_TRUST_ISOLATE_NET, NODE_TRUST_PRIVATE_MODE, NODE_TRUST_STOP_ALL,
    NODE_TRUST_SUMMARY_LABEL,
};

/// Wraps full approval payload text into an untruncated sequence of lines (preserving explicit
/// newlines) so humans can scroll and inspect long payloads without blind 120-char truncation.
pub(super) fn wrap_full_content_lines(text: &str, max_chars: usize) -> Vec<String> {
    let width = max_chars.max(12);
    if text.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for raw_line in text.split('\n') {
        let chars: Vec<char> = raw_line
            .trim_end_matches('\r')
            .chars()
            .map(|c| {
                if c == '\t' {
                    ' '
                } else if c.is_control() {
                    '?'
                } else {
                    c
                }
            })
            .collect();
        if chars.is_empty() {
            out.push(String::new());
            continue;
        }
        let mut start = 0usize;
        while start < chars.len() {
            let rem = chars.len() - start;
            if rem <= width {
                out.push(chars[start..].iter().collect());
                break;
            }
            let end = start + width;
            let split = (start..end)
                .rev()
                .find(|&i| chars[i] == ' ')
                .filter(|&i| i > start + width / 3);
            if let Some(sp) = split {
                out.push(chars[start..sp].iter().collect());
                start = sp + 1;
            } else {
                out.push(chars[start..end].iter().collect());
                start = end;
            }
        }
    }
    out
}

impl GuardState {
    pub(super) fn render_permissions_tab(
        &self,
        sb: &mut SceneBuilder,
        pal: &ThemePalette,
        x: u64,
        y0: u64,
        card_w: u64,
        status_y: u64,
    ) {
        let total_h = status_y.saturating_sub(y0 + 6);
        let appr_h = ((total_h * 58) / 100).clamp(198, 860);
        let sec_y = y0 + appr_h + 8;
        let sec_h = status_y.saturating_sub(sec_y + 6).max(112);

        self.render_approvals_queue_card(sb, pal, x, y0, card_w, appr_h);
        self.render_policy_grants_firewall_card(sb, pal, x, sec_y, card_w, sec_h);
    }

    fn render_approvals_queue_card(
        &self,
        sb: &mut SceneBuilder,
        pal: &ThemePalette,
        x: u64,
        y0: u64,
        card_w: u64,
        card_h: u64,
    ) {
        sb.card(pal, x, y0, card_w, card_h, RADIUS_LG);
        let pending_cnt = self.pending_approval_count();
        let header = if self.items.len() > 1 {
            format!(
                "Pending Approvals Queue ({pending_cnt} pending, {}/{})",
                self.approval_offset + 1,
                self.items.len()
            )
        } else {
            format!("Pending Approvals Queue ({pending_cnt} pending)")
        };
        draw_text_v6(
            sb,
            x + 12,
            y0 + 9,
            card_w.saturating_sub(110),
            TYPE_SMALL,
            WEIGHT_SEMIBOLD,
            FAMILY_SANS,
            pal.text_secondary,
            &header,
        );
        if self.items.len() > 1 {
            sb.button(
                NODE_APPROVAL_PREV,
                "approval_prev",
                "<",
                ButtonStyle::Secondary,
                x + card_w.saturating_sub(80),
                y0 + 5,
                32,
                20,
                pal,
            );
            sb.button(
                NODE_APPROVAL_NEXT,
                "approval_next",
                ">",
                ButtonStyle::Secondary,
                x + card_w.saturating_sub(42),
                y0 + 5,
                32,
                20,
                pal,
            );
        }
        sb.divider(pal, x + 1, y0 + 29, card_w.saturating_sub(2));

        if self.items.is_empty() {
            draw_text_v6(
                sb,
                x + 12,
                y0 + 42,
                card_w.saturating_sub(24),
                TYPE_SMALL,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                pal.text_muted,
                "No pending or recorded agent approval requests.",
            );
            return;
        }

        // Dynamic pending-first ticket list strip scaling cleanly with tall viewports.
        let det_min = if card_h >= 500 { card_h / 2 } else { 150 };
        let list_budget = card_h.saturating_sub(36 + det_min);
        let max_rows = (list_budget / 28).clamp(
            if card_h >= 278 { 3 } else { 2 },
            MAX_VISIBLE_APPROVALS as u64,
        ) as usize;
        let max_off = self.items.len().saturating_sub(max_rows);
        let appr_off = self.approval_offset.min(max_off);
        let mut ry = y0 + 34;
        let sel_id = self.selected_approval().map(|a| a.id);
        for (slot, item) in self.items.iter().skip(appr_off).take(max_rows).enumerate() {
            let row_h = 24u64;
            let is_sel = sel_id == Some(item.id);
            // Calm tonal selection highlight (ZERO neon accent borders!).
            sb.rounded_rect(
                x + 8,
                ry,
                card_w.saturating_sub(16),
                row_h,
                RADIUS_SM,
                if is_sel {
                    pal.accent_soft
                } else {
                    pal.bg_elevated
                },
            );
            let state_col = match item.state.as_str() {
                "pending" => pal.warning,
                "approved" => pal.success,
                "denied" | "expired" => pal.danger,
                _ => pal.text_muted,
            };
            let code_tag = if item.short_code.is_empty() {
                String::new()
            } else {
                format!(" [{}]", item.short_code)
            };
            let line = format!(
                "#{} [{}]{code_tag} {}.{} {}",
                item.id, item.state, item.service, item.action, item.resource
            );
            let btn_reserve = if item.is_pending() { 132u64 } else { 14u64 };
            let label_w = card_w.saturating_sub(btn_reserve + 20).max(60);
            draw_text_v6(
                sb,
                x + 14,
                center_text_y(ry, row_h, TYPE_CAPTION),
                label_w,
                TYPE_CAPTION,
                WEIGHT_MEDIUM,
                FAMILY_MONO,
                state_col,
                &line,
            );
            sb.push_node(
                NODE_APPROVAL_SELECT_BASE + slot as u64,
                "button",
                &format!("approval_select_{}", item.id),
                &line,
                "",
                is_sel,
                (x + 8, ry, label_w + 6, row_h),
                &["click"],
            );
            if item.is_pending() {
                let app_x = x + card_w.saturating_sub(130);
                let den_x = x + card_w.saturating_sub(66);
                let row_known_truncated = self
                    .selected_approval_detail
                    .as_ref()
                    .is_some_and(|d| d.id == item.id && d.detail_loaded && d.truncated);
                sb.button(
                    NODE_APPROVE_BASE + slot as u64,
                    &format!("approve_{}", item.id),
                    "Allow",
                    if row_known_truncated {
                        ButtonStyle::Secondary
                    } else {
                        ButtonStyle::Success
                    },
                    app_x,
                    ry + 2,
                    58,
                    20,
                    pal,
                );
                sb.button(
                    NODE_DENY_BASE + slot as u64,
                    &format!("deny_{}", item.id),
                    "Deny",
                    ButtonStyle::Danger,
                    den_x,
                    ry + 2,
                    54,
                    20,
                    pal,
                );
            }
            ry += row_h + 4;
        }

        // Exact-content detail box for selected ticket.
        if let Some(sel) = self.selected_approval() {
            let det_y = ry + 2;
            let det_h = (y0 + card_h).saturating_sub(det_y + 6);
            if det_h >= 68 {
                self.render_selected_approval_detail(
                    sb,
                    pal,
                    sel,
                    x + 8,
                    det_y,
                    card_w.saturating_sub(16),
                    det_h,
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn render_selected_approval_detail(
        &self,
        sb: &mut SceneBuilder,
        pal: &ThemePalette,
        sel: &ApprovalItem,
        x: u64,
        y: u64,
        w: u64,
        h: u64,
    ) {
        sb.rounded_rect(x, y, w, h, RADIUS_MD, pal.bg_elevated);
        sb.rounded_border(x, y, w, h, RADIUS_MD, 1, pal.border_subtle);

        let mut right_x = x + w.saturating_sub(8);
        if !sel.short_code.is_empty() {
            let code_lbl = format!("CODE {}", sel.short_code);
            let cw = 90u64;
            right_x = right_x.saturating_sub(cw);
            sb.badge(&code_lbl, BadgeTone::Accent, right_x, y + 6, cw, 18, pal);
            right_x = right_x.saturating_sub(6);
        }
        // Scroll controls (`Up` / `Down`) for full exact-content inspection (`P1 #6`).
        if right_x >= x + 150 {
            right_x = right_x.saturating_sub(34);
            sb.button(
                NODE_APPROVAL_CONTENT_DOWN,
                "approval_content_down",
                "Dn",
                ButtonStyle::Secondary,
                right_x,
                y + 5,
                34,
                18,
                pal,
            );
            right_x = right_x.saturating_sub(4);
            right_x = right_x.saturating_sub(34);
            sb.button(
                NODE_APPROVAL_CONTENT_UP,
                "approval_content_up",
                "Up",
                ButtonStyle::Secondary,
                right_x,
                y + 5,
                34,
                18,
                pal,
            );
            right_x = right_x.saturating_sub(6);
        }
        let call_summary = format!(
            "Ticket #{} [{}] pid={} {}.{}",
            sel.id, sel.status, sel.pid, sel.service, sel.action
        );
        draw_text_v6(
            sb,
            x + 10,
            y + 8,
            right_x.saturating_sub(x + 14),
            TYPE_CAPTION,
            WEIGHT_SEMIBOLD,
            FAMILY_MONO,
            pal.text_primary,
            &call_summary,
        );

        let mut cy = y + 25;
        let max_ch = (w.saturating_sub(24) / 7).max(18) as usize;
        let btn_reserve = if sel.is_pending() || sel.truncated {
            30u64
        } else {
            6u64
        };
        let reason_reserve = if sel.agent_reason.is_some() && h >= 132 {
            40u64
        } else {
            0u64
        };
        let pre_reserve = 14u64;

        // Target resource + line counter header.
        let content_raw = sel.inspectable_content();
        let all_lines = wrap_full_content_lines(content_raw, max_ch);
        let content_budget_h =
            (y + h).saturating_sub(cy + 14 + pre_reserve + reason_reserve + btn_reserve);
        let vis_lines = (content_budget_h / 13).clamp(1, 40) as usize;
        let total_lines = all_lines.len();
        let max_off = total_lines.saturating_sub(vis_lines);
        let start_idx = self.approval_content_scroll.min(max_off);
        let end_idx = (start_idx + vis_lines).min(total_lines);

        let target_hdr = if sel.truncated {
            if total_lines > vis_lines {
                format!(
                    "Target: {}  [lines {}-{}/{} | {}/{} B TRUNCATED]",
                    sel.resource,
                    start_idx + 1,
                    end_idx,
                    total_lines,
                    sel.loaded_bytes,
                    sel.content_bytes
                )
            } else {
                format!(
                    "Target: {}  [{}/{} B TRUNCATED]",
                    sel.resource, sel.loaded_bytes, sel.content_bytes
                )
            }
        } else if total_lines > vis_lines {
            format!(
                "Target: {}  [lines {}-{}/{} | {} B]",
                sel.resource,
                start_idx + 1,
                end_idx,
                total_lines,
                sel.content_bytes
            )
        } else if sel.detail_loaded && sel.content_bytes > 0 {
            format!("Target: {}  [{} B]", sel.resource, sel.content_bytes)
        } else {
            format!("Target: {}", sel.resource)
        };
        let (target_weight, target_color) = if sel.truncated {
            (
                WEIGHT_SEMIBOLD,
                if sel.reached_inspection_cap() {
                    pal.danger
                } else {
                    pal.warning
                },
            )
        } else {
            (WEIGHT_MEDIUM, pal.accent)
        };
        draw_text_v6(
            sb,
            x + 10,
            cy,
            w.saturating_sub(20),
            TYPE_CAPTION,
            target_weight,
            FAMILY_MONO,
            target_color,
            &target_hdr,
        );
        cy += 14;

        // Clipped scrollable full-content viewport + 4dp floating overlay scrollbar.
        let box_top = cy;
        let shown_slice = if all_lines.is_empty() {
            &[][..]
        } else {
            &all_lines[start_idx..end_idx]
        };
        let content_rows_h = (shown_slice.len().max(1) as u64) * 13;
        let content_limit_y = (y + h).saturating_sub(pre_reserve + reason_reserve + btn_reserve);
        let clip_h = content_limit_y.saturating_sub(box_top);
        let content_vp = UiRect::new(x + 8, box_top, w.saturating_sub(16), clip_h);
        let mut rendered_lines = Vec::new();
        if clip_h >= 13 {
            sb.push_clip(content_vp.x, content_vp.y, content_vp.w, content_vp.h, 0);
            let sb_pad = if total_lines > vis_lines { 8u64 } else { 0u64 };
            let line_max_w = w.saturating_sub(20 + sb_pad);
            for line in shown_slice {
                if cy + 13 > content_limit_y {
                    break;
                }
                draw_text_v6(
                    sb,
                    x + 10,
                    cy,
                    line_max_w,
                    TYPE_CAPTION,
                    WEIGHT_REGULAR,
                    FAMILY_MONO,
                    pal.text_primary,
                    line,
                );
                rendered_lines.push(line.as_str());
                cy += 13;
            }
            sb.pop_clip();
            if total_lines > vis_lines {
                let mut cs = ScrollState {
                    offset_y: (start_idx as u64).saturating_mul(13),
                    offset_x: 0,
                    content_h: (total_lines as u64).saturating_mul(13),
                    content_w: content_vp.w,
                    viewport_h: (vis_lines as u64).saturating_mul(13),
                    viewport_w: content_vp.w,
                };
                cs.clamp();
                cs.draw_scrollbar(sb, content_vp, pal);
            }
        }
        let semantic_content = rendered_lines.join("\n");
        sb.push_node(
            NODE_APPROVAL_CONTENT_LABEL,
            "label",
            "approval_content_view",
            &semantic_content,
            "",
            false,
            (
                x + 10,
                box_top,
                w.saturating_sub(20),
                content_rows_h.min(content_limit_y.saturating_sub(box_top).max(1)),
            ),
            &[],
        );

        let pre_txt = if !sel.precondition_summary.is_empty() {
            format!("Precondition: {}", sel.precondition_summary)
        } else if !sel.short_digest().is_empty() {
            format!("Digest: sha256:{}", sel.short_digest())
        } else {
            String::from("Precondition: none")
        };
        if cy + 13 <= y + h.saturating_sub(btn_reserve) {
            draw_text_v6(
                sb,
                x + 10,
                cy,
                w.saturating_sub(20),
                10,
                WEIGHT_REGULAR,
                FAMILY_MONO,
                pal.text_secondary,
                &pre_txt,
            );
            cy += 14;
        }

        // Calm tonal UNTRUSTED AGENT RATIONALE warning container (zero neon border!).
        let avail_for_reason = (y + h).saturating_sub(cy + btn_reserve);
        if let Some(ref reason) = sel.agent_reason
            && avail_for_reason >= 28
        {
            let box_h = avail_for_reason.min(38);
            sb.rounded_rect(
                x + 8,
                cy,
                w.saturating_sub(16),
                box_h,
                RADIUS_SM,
                pal.warning_soft,
            );
            sb.rounded_border(
                x + 8,
                cy,
                w.saturating_sub(16),
                box_h,
                RADIUS_SM,
                1,
                pal.border_subtle,
            );
            draw_text_v6(
                sb,
                x + 14,
                cy + 3,
                w.saturating_sub(28),
                10,
                WEIGHT_SEMIBOLD,
                FAMILY_SANS,
                pal.warning,
                "UNTRUSTED AGENT RATIONALE",
            );
            draw_text_v6(
                sb,
                x + 14,
                cy + 17,
                w.saturating_sub(28),
                TYPE_CAPTION,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                pal.text_primary,
                reason,
            );
        }

        // Exact decision & pagination controls: while `sel.truncated` is true, hide
        // Approve Once / For Mission and show Load More + calm warning pill (`P2 #4`).
        if sel.is_pending() || sel.truncated {
            let by = y + h.saturating_sub(26);
            let mut bx = x + 10;
            if sel.truncated {
                sb.button(
                    NODE_APPROVAL_LOAD_MORE,
                    "approval_load_more",
                    "Load More",
                    ButtonStyle::Primary,
                    bx,
                    by,
                    78,
                    22,
                    pal,
                );
                bx += 84;
                if sel.is_pending() {
                    sb.button(
                        NODE_APPROVAL_DENY,
                        &format!("deny_selected_{}", sel.id),
                        "Deny",
                        ButtonStyle::Danger,
                        bx,
                        by,
                        64,
                        22,
                        pal,
                    );
                    bx += 70;
                }
                let warn_w = (x + w.saturating_sub(10)).saturating_sub(bx);
                if warn_w >= 84 {
                    let warn_txt = if sel.reached_inspection_cap() {
                        "TRUNCATED - Exceeds 256 KiB cap (approval blocked)"
                    } else {
                        "TRUNCATED - Click Load More before approving"
                    };
                    let (wbg, wfg) = if sel.reached_inspection_cap() {
                        (pal.danger_soft, pal.danger)
                    } else {
                        (pal.warning_soft, pal.warning)
                    };
                    sb.rounded_rect(bx, by + 1, warn_w, 20, 10, wbg);
                    draw_text_v6(
                        sb,
                        bx + 8,
                        center_text_y(by + 1, 20, TYPE_CAPTION),
                        warn_w.saturating_sub(16),
                        TYPE_CAPTION,
                        WEIGHT_MEDIUM,
                        FAMILY_SANS,
                        wfg,
                        warn_txt,
                    );
                }
            } else {
                sb.button(
                    NODE_APPROVAL_APPROVE_ONCE,
                    &format!("approve_once_{}", sel.id),
                    "Approve Once",
                    ButtonStyle::Success,
                    bx,
                    by,
                    104,
                    22,
                    pal,
                );
                bx += 110;
                if !sel.disallows_for_mission() {
                    let has_mission = self.resolve_mission_for_approval(sel).is_some();
                    sb.button(
                        NODE_APPROVAL_APPROVE_MISSION,
                        &format!("approve_mission_{}", sel.id),
                        "For Mission",
                        if has_mission {
                            ButtonStyle::Primary
                        } else {
                            ButtonStyle::Secondary
                        },
                        bx,
                        by,
                        92,
                        22,
                        pal,
                    );
                    bx += 98;
                }
                sb.button(
                    NODE_APPROVAL_DENY,
                    &format!("deny_selected_{}", sel.id),
                    "Deny",
                    ButtonStyle::Danger,
                    bx,
                    by,
                    64,
                    22,
                    pal,
                );
            }
        }
    }

    fn render_policy_grants_firewall_card(
        &self,
        sb: &mut SceneBuilder,
        pal: &ThemePalette,
        x: u64,
        y0: u64,
        card_w: u64,
        card_h: u64,
    ) {
        sb.card(pal, x, y0, card_w, card_h, RADIUS_LG);
        let style = |sub| {
            if self.perm_subview == sub {
                ButtonStyle::ActivePill
            } else {
                ButtonStyle::Ghost
            }
        };
        let grants_lbl = format!("Grants ({})", self.subjects.len());
        let policy_lbl = format!("Policy ({})", self.policy_status.status);
        let fw_lbl = format!(
            "Firewall ({}/{})",
            self.fw_total_allowed, self.fw_total_blocked
        );

        let max_sub_x = x + card_w.saturating_sub(10);
        let mut sx = x + 10;
        let sub_specs = [
            (
                NODE_PERM_SUB_GRANTS,
                "perm_sub_grants",
                grants_lbl.as_str(),
                PermSubview::Grants,
                84u64,
            ),
            (
                NODE_PERM_SUB_POLICY,
                "perm_sub_policy",
                policy_lbl.as_str(),
                PermSubview::Policy,
                96u64,
            ),
            (
                NODE_PERM_SUB_FIREWALL,
                "perm_sub_firewall",
                fw_lbl.as_str(),
                PermSubview::Firewall,
                110u64,
            ),
            (
                NODE_PERM_SUB_TRUST,
                "perm_sub_trust",
                "Trust",
                PermSubview::TrustCenter,
                64u64,
            ),
        ];
        for (nid, name, lbl, sub, bw) in sub_specs {
            let fit_w = bw.min(max_sub_x.saturating_sub(sx));
            if fit_w >= 48 {
                sb.button(nid, name, lbl, style(sub), sx, y0 + 6, fit_w, 22, pal);
                sx += fit_w + 6;
            }
        }
        if self.perm_subview == PermSubview::Policy && sx + 68 <= max_sub_x {
            sb.button(
                NODE_POLICY_RELOAD,
                "policy_reload",
                "Reload",
                ButtonStyle::Secondary,
                max_sub_x.saturating_sub(64),
                y0 + 6,
                64,
                22,
                pal,
            );
        }
        sb.divider(pal, x + 1, y0 + 32, card_w.saturating_sub(2));

        // Always-visible summary line showing /etc/agents/policy & Firewall health.
        let summary = format!(
            "/etc/agents/policy: {} ({} rules)  |  Egress: {} allowed, {} blocked",
            self.policy_status.status,
            self.policy_status.rule_count,
            self.fw_total_allowed,
            self.fw_total_blocked
        );
        draw_text_v6(
            sb,
            x + 12,
            y0 + 37,
            card_w.saturating_sub(24),
            10,
            WEIGHT_MEDIUM,
            FAMILY_MONO,
            if self.policy_status.status == "corrupt" {
                pal.danger
            } else {
                pal.text_muted
            },
            &summary,
        );

        let body_y = y0 + 53;
        let body_limit = y0 + card_h.saturating_sub(6);
        match self.perm_subview {
            PermSubview::Grants => {
                if self.subjects.is_empty() {
                    draw_text_v6(
                        sb,
                        x + 12,
                        body_y + 4,
                        card_w.saturating_sub(24),
                        TYPE_CAPTION,
                        WEIGHT_REGULAR,
                        FAMILY_SANS,
                        pal.text_muted,
                        "No active non-admin capability grants.",
                    );
                } else {
                    for (idx, sub) in self.subjects.iter().take(MAX_VISIBLE_SUBJECTS).enumerate() {
                        let ry = body_y + (idx as u64) * 24;
                        if ry + 22 > body_limit {
                            break;
                        }
                        sb.rounded_rect(
                            x + 8,
                            ry,
                            card_w.saturating_sub(16),
                            22,
                            RADIUS_SM,
                            pal.bg_elevated,
                        );
                        let line = format!(
                            "PID {:<3} ({} grants): {}",
                            sub.pid, sub.grant_count, sub.scopes
                        );
                        render_section_row_text(
                            sb,
                            x + 14,
                            ry,
                            card_w.saturating_sub(108),
                            22,
                            pal.text_primary,
                            &line,
                        );
                        sb.button(
                            NODE_REVOKE_BASE + idx as u64,
                            &format!("revoke_pid_{}", sub.pid),
                            "Revoke",
                            ButtonStyle::Danger,
                            x + card_w.saturating_sub(86),
                            ry + 1,
                            74,
                            20,
                            pal,
                        );
                    }
                }
            }
            PermSubview::Policy => {
                if self.policy_status.status == "corrupt" {
                    let err_line = format!(
                        "FAIL-CLOSED ({}): {}",
                        self.policy_status.error_code, self.policy_status.error
                    );
                    draw_text_v6(
                        sb,
                        x + 12,
                        body_y + 4,
                        card_w.saturating_sub(24),
                        TYPE_CAPTION,
                        WEIGHT_SEMIBOLD,
                        FAMILY_MONO,
                        pal.danger,
                        &err_line,
                    );
                } else if self.policy_status.rules.is_empty() {
                    draw_text_v6(
                        sb,
                        x + 12,
                        body_y + 4,
                        card_w.saturating_sub(24),
                        TYPE_CAPTION,
                        WEIGHT_REGULAR,
                        FAMILY_SANS,
                        pal.text_muted,
                        "No concrete rules in /etc/agents/policy (deny-all default).",
                    );
                } else {
                    for (idx, r) in self.policy_status.rules.iter().enumerate() {
                        let ry = body_y + (idx as u64) * 20;
                        if ry + 18 > body_limit {
                            break;
                        }
                        let line = format!(
                            "{} [{}] {} -> {} (conf={}, ttl={}s)",
                            r.agent,
                            r.kind,
                            r.scope,
                            r.actions,
                            r.confirmation,
                            r.max_ttl_ms / 1000
                        );
                        draw_text_v6(
                            sb,
                            x + 12,
                            ry,
                            card_w.saturating_sub(24),
                            TYPE_CAPTION,
                            WEIGHT_REGULAR,
                            FAMILY_MONO,
                            pal.text_primary,
                            &line,
                        );
                    }
                }
            }
            PermSubview::Firewall => {
                if self.fw_rows.is_empty() {
                    draw_text_v6(
                        sb,
                        x + 12,
                        body_y + 4,
                        card_w.saturating_sub(24),
                        TYPE_CAPTION,
                        WEIGHT_REGULAR,
                        FAMILY_SANS,
                        pal.text_muted,
                        "No per-app network egress policies configured.",
                    );
                } else {
                    for (idx, row) in self.fw_rows.iter().take(MAX_VISIBLE_FW).enumerate() {
                        let ry = body_y + (idx as u64) * 24;
                        if ry + 22 > body_limit {
                            break;
                        }
                        sb.rounded_rect(
                            x + 8,
                            ry,
                            card_w.saturating_sub(16),
                            22,
                            RADIUS_SM,
                            pal.bg_elevated,
                        );
                        let pol_col = if row.policy == "deny" {
                            pal.danger
                        } else if row.policy == "allow_host" {
                            pal.warning
                        } else {
                            pal.success
                        };
                        let host = if !row.host.is_empty() {
                            if row.port > 0 {
                                format!(" ({}:{})", row.host, row.port)
                            } else {
                                format!(" ({})", row.host)
                            }
                        } else {
                            String::new()
                        };
                        let line = format!(
                            "[{}] {} {}{} ok={} blk={}",
                            row.kind, row.target, row.policy, host, row.allowed, row.blocked
                        );
                        render_section_row_text(
                            sb,
                            x + 14,
                            ry,
                            card_w.saturating_sub(142),
                            22,
                            pol_col,
                            &line,
                        );
                        sb.button(
                            NODE_FW_ALLOW_BASE + idx as u64,
                            &format!("fw_allow_{}", row.target),
                            "Allow",
                            ButtonStyle::Success,
                            x + card_w.saturating_sub(128),
                            ry + 1,
                            56,
                            20,
                            pal,
                        );
                        sb.button(
                            NODE_FW_DENY_BASE + idx as u64,
                            &format!("fw_deny_{}", row.target),
                            "Deny",
                            ButtonStyle::Danger,
                            x + card_w.saturating_sub(66),
                            ry + 1,
                            54,
                            20,
                            pal,
                        );
                    }
                }
            }
            PermSubview::TrustCenter => {
                self.render_trust_center_subview(sb, pal, x, body_y, card_w, body_limit);
            }
        }
    }

    pub(super) fn render_history_tab(
        &self,
        sb: &mut SceneBuilder,
        pal: &ThemePalette,
        x: u64,
        y0: u64,
        card_w: u64,
        status_y: u64,
    ) {
        let total_h = status_y.saturating_sub(y0 + 6);
        let hist_h = ((total_h * 26) / 100).clamp(84, 340);
        let snap_y = y0 + hist_h + 8;
        let snap_h = ((total_h * 28) / 100).clamp(92, 340);
        let audit_y = snap_y + snap_h + 8;
        let audit_h = status_y.saturating_sub(audit_y + 6).max(112);

        // Card 1: Completed / Merged / Undone Missions with 1-click Undo.
        sb.card(pal, x, y0, card_w, hist_h, RADIUS_LG);
        let hist = self.historical_missions();
        let hist_hdr = format!("Mission History ({})", hist.len());
        draw_text_v6(
            sb,
            x + 12,
            y0 + 8,
            card_w.saturating_sub(24),
            TYPE_SMALL,
            WEIGHT_SEMIBOLD,
            FAMILY_SANS,
            pal.text_secondary,
            &hist_hdr,
        );
        if hist.is_empty() {
            draw_text_v6(
                sb,
                x + 12,
                y0 + 34,
                card_w.saturating_sub(24),
                TYPE_CAPTION,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                pal.text_muted,
                "No merged, undone, or abandoned missions yet.",
            );
        } else {
            for (idx, m) in hist.iter().take(MAX_HISTORY_MISSIONS).enumerate() {
                let ry = y0 + 28 + (idx as u64) * 24;
                if ry + 22 > y0 + hist_h.saturating_sub(4) {
                    break;
                }
                sb.rounded_rect(
                    x + 8,
                    ry,
                    card_w.saturating_sub(16),
                    22,
                    RADIUS_SM,
                    pal.bg_elevated,
                );
                let line = format!("#{} {} [{}] {}", m.id, m.title, m.state_label(), m.scope);
                let reserve = if m.state == "merged" && m.undo_available {
                    84u64
                } else {
                    82u64
                };
                render_section_row_text(
                    sb,
                    x + 14,
                    ry,
                    card_w.saturating_sub(reserve + 16),
                    22,
                    pal.text_primary,
                    &line,
                );
                if m.state == "merged" && m.undo_available {
                    sb.button(
                        NODE_HISTORY_UNDO_BASE + idx as u64,
                        &format!("history_undo_{}", m.id),
                        "Undo",
                        ButtonStyle::Warning,
                        x + card_w.saturating_sub(74),
                        ry + 1,
                        62,
                        20,
                        pal,
                    );
                } else {
                    sb.badge(
                        m.state_label(),
                        mission_state_tone(&m.state, 0),
                        x + card_w.saturating_sub(78),
                        ry + 2,
                        66,
                        18,
                        pal,
                    );
                }
            }
        }

        // Card 2: CoW Snapshots (Diff & Rollback).
        sb.card(pal, x, snap_y, card_w, snap_h, RADIUS_LG);
        draw_text_v6(
            sb,
            x + 12,
            snap_y + 8,
            card_w.saturating_sub(24),
            TYPE_SMALL,
            WEIGHT_SEMIBOLD,
            FAMILY_SANS,
            pal.text_secondary,
            "CoW Snapshots (Diff & Rollback)",
        );
        let diff_y = snap_y + 26;
        draw_text_v6(
            sb,
            x + 12,
            diff_y,
            card_w.saturating_sub(24),
            TYPE_CAPTION,
            WEIGHT_REGULAR,
            FAMILY_MONO,
            pal.accent,
            &self.diff_summary,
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

        if self.snapshots.is_empty() {
            draw_text_v6(
                sb,
                x + 12,
                diff_y + 20,
                card_w.saturating_sub(24),
                TYPE_CAPTION,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                pal.text_muted,
                "No CoW snapshots available on /work.",
            );
        } else {
            for (idx, snap) in self.snapshots.iter().take(MAX_VISIBLE_SNAPS).enumerate() {
                let ry = diff_y + 18 + (idx as u64) * 24;
                if ry + 22 > snap_y + snap_h.saturating_sub(4) {
                    break;
                }
                sb.rounded_rect(
                    x + 8,
                    ry,
                    card_w.saturating_sub(16),
                    22,
                    RADIUS_SM,
                    pal.bg_elevated,
                );
                render_section_row_text(
                    sb,
                    x + 14,
                    ry,
                    card_w.saturating_sub(162),
                    22,
                    pal.text_primary,
                    snap,
                );
                sb.button(
                    NODE_DIFF_BASE + idx as u64,
                    &format!("diff_{snap}"),
                    "Diff",
                    ButtonStyle::Secondary,
                    x + card_w.saturating_sub(144),
                    ry + 1,
                    50,
                    20,
                    pal,
                );
                sb.button(
                    NODE_ROLLBACK_BASE + idx as u64,
                    &format!("rollback_{snap}"),
                    "Rollback",
                    ButtonStyle::Secondary,
                    x + card_w.saturating_sub(88),
                    ry + 1,
                    76,
                    20,
                    pal,
                );
            }
        }

        // Card 3: Chained Audit Log + [Verify Chain] status pill.
        sb.card(pal, x, audit_y, card_w, audit_h, RADIUS_LG);
        let ver_btn_w = 94u64;
        let ver_btn_x = x + card_w.saturating_sub(ver_btn_w + 10);
        sb.button(
            NODE_AUDIT_VERIFY,
            "audit_verify",
            "Verify Chain",
            ButtonStyle::Secondary,
            ver_btn_x,
            audit_y + 6,
            ver_btn_w,
            22,
            pal,
        );

        let (pill_lbl, pill_tone, pill_w, verify_summary) = match &self.audit_verify {
            AuditVerifyStatus::Unchecked => (
                "Unchecked",
                BadgeTone::Neutral,
                78u64,
                String::from("Audit chain not yet verified"),
            ),
            AuditVerifyStatus::Verified {
                entries_checked,
                tip_seq,
                ..
            } => (
                "Chain Verified",
                BadgeTone::Success,
                104u64,
                format!("Chain Verified ({entries_checked} entries, tip #{tip_seq})"),
            ),
            AuditVerifyStatus::Tampered {
                rollback_events,
                tampered_seq,
                error,
                ..
            } => (
                "Tamper / Rollback Detected",
                BadgeTone::Danger,
                172u64,
                format!(
                    "Tamper / Rollback Detected (rollbacks={rollback_events}, seq={tampered_seq:?}: {error})"
                ),
            ),
        };
        let pill_x = ver_btn_x.saturating_sub(pill_w + 8);
        if pill_x > x + 132 {
            sb.badge(pill_lbl, pill_tone, pill_x, audit_y + 7, pill_w, 20, pal);
        }
        sb.push_node(
            NODE_AUDIT_VERIFY_LABEL,
            "label",
            "audit_verify_status",
            &verify_summary,
            "",
            false,
            (
                pill_x.max(x + 12),
                audit_y + 7,
                pill_w.min(card_w.saturating_sub(24)),
                20,
            ),
            &[],
        );
        draw_text_v6(
            sb,
            x + 12,
            audit_y + 10,
            pill_x.saturating_sub(x + 18).max(80),
            TYPE_SMALL,
            WEIGHT_SEMIBOLD,
            FAMILY_SANS,
            pal.text_secondary,
            "Chained Audit Log",
        );
        sb.divider(pal, x + 1, audit_y + 32, card_w.saturating_sub(2));

        if self.audit_rows.is_empty() {
            draw_text_v6(
                sb,
                x + 12,
                audit_y + 42,
                card_w.saturating_sub(24),
                TYPE_CAPTION,
                WEIGHT_REGULAR,
                FAMILY_SANS,
                pal.text_muted,
                "No RBus audit entries recorded yet.",
            );
        } else {
            for (idx, row) in self.audit_rows.iter().take(MAX_VISIBLE_AUDIT).enumerate() {
                let ry = audit_y + 38 + (idx as u64) * 18;
                if ry + 15 > audit_y + audit_h.saturating_sub(4) {
                    break;
                }
                let color = match row.outcome.as_str() {
                    "denied" | "revoked" => pal.danger,
                    "confirmation_required" | "conflict" | "expired" => pal.warning,
                    "allowed" => pal.success,
                    _ => pal.text_muted,
                };
                let line = format!(
                    "#{} [{}] pid={} {}.{} {}",
                    row.seq, row.outcome, row.pid, row.service, row.action, row.resource
                );
                draw_text_v6(
                    sb,
                    x + 12,
                    ry,
                    card_w.saturating_sub(24),
                    TYPE_CAPTION,
                    WEIGHT_REGULAR,
                    FAMILY_MONO,
                    color,
                    &line,
                );
            }
        }
    }

    pub(super) fn render_trust_center_subview(
        &self,
        sb: &mut SceneBuilder,
        pal: &ThemePalette,
        x: u64,
        body_y: u64,
        card_w: u64,
        body_limit: u64,
    ) {
        let max_x = x + card_w.saturating_sub(10);
        let mut bx = x + 10;
        let (nl, ns) = if self.trust_center.net_isolated {
            ("Restore Net [N]", ButtonStyle::Success)
        } else {
            ("Isolate 15m [N]", ButtonStyle::Warning)
        };
        let (pl, ps) = if self.trust_center.private_mode {
            ("Private: ON [P]", ButtonStyle::Primary)
        } else {
            ("Private: OFF [P]", ButtonStyle::Secondary)
        };
        let specs = [
            (
                NODE_TRUST_STOP_ALL,
                "trust_stop_all",
                "Stop All [S]",
                ButtonStyle::Danger,
                112,
            ),
            (NODE_TRUST_ISOLATE_NET, "trust_isolate_net", nl, ns, 132),
            (NODE_TRUST_PRIVATE_MODE, "trust_private_mode", pl, ps, 136),
        ];
        if body_y + 22 <= body_limit {
            for (nid, name, lbl, style, bw) in specs {
                if bx + bw <= max_x {
                    sb.button(nid, name, lbl, style, bx, body_y, bw, 22, pal);
                    bx += bw + 8;
                }
            }
        }
        let (l1, l2) = (
            self.trust_center.policy_summary_line(),
            self.trust_center.coverage_gaps_line(),
        );
        if body_y + 38 <= body_limit {
            let col = if self.trust_center.net_isolated {
                pal.warning
            } else {
                pal.text_primary
            };
            draw_text_v6(
                sb,
                x + 12,
                body_y + 26,
                card_w.saturating_sub(24),
                10,
                WEIGHT_SEMIBOLD,
                FAMILY_MONO,
                col,
                &l1,
            );
        }
        if body_y + 52 <= body_limit {
            draw_text_v6(
                sb,
                x + 12,
                body_y + 40,
                card_w.saturating_sub(24),
                10,
                WEIGHT_MEDIUM,
                FAMILY_MONO,
                pal.text_muted,
                &l2,
            );
        }
        let y_lbl = body_y.min(body_limit.saturating_sub(14));
        let sum = format!("{l1} | {l2}");
        let rect = (x + 12, y_lbl, card_w.saturating_sub(24), 14);
        sb.push_node(
            NODE_TRUST_SUMMARY_LABEL,
            "label",
            "trust_center_summary",
            &sum,
            "",
            false,
            rect,
            &[],
        );
    }
}
