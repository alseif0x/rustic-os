// SPDX-License-Identifier: Apache-2.0
//! RusticOS Desktop v6 Calendar & Notification Center popover (`TrayPopup::Calendar`),
//! opened by clicking the Top Bar / Taskbar clock.

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::color::Color;
use crate::draw::{fill_circle, fill_rounded_rect_clipped};
use crate::glyph_atlas::{FontFamily, FontWeight};
use crate::icons::IconId;
use crate::shadow::ShadowElevation;
use crate::surface::Rect;

use super::render::{
    days_in_month, draw_frosted_card_clipped, draw_text_w, draw_vcentered_clipped, month_name,
    split_status_clock, weekday_mon0,
};
use super::shell_theme::{ShellLayoutMode, dp};
use super::{Desktop, TrayPopup};

const NOTIF_INBOX_W_DP: u32 = 282;
const NOTIF_CENTER_W_DP: u32 = NOTIF_INBOX_W_DP + super::CAL_POPUP_W + 22;
const NOTIF_CENTER_H_DP: u32 = super::CAL_POPUP_H + 80;

struct NotificationCenterLayout {
    card: Rect,
    inbox_pane: Rect,
    cal_pane: Rect,
    divider_x: Option<i32>,
    dnd_btn: Rect,
    clear_btn: Rect,
}

impl Desktop {
    fn compute_notification_center_layout(&self) -> Option<NotificationCenterLayout> {
        self.compute_notification_center_layout_offset(0)
    }

    fn compute_notification_center_layout_offset(
        &self,
        dy: i32,
    ) -> Option<NotificationCenterLayout> {
        let clk = self.clock_rect()?;
        let s = self.chrome_scale_pct();
        let gap = dp(6, s) as i32;
        let pad = dp(14, s);
        let wide = self.surface.width() >= dp(NOTIF_CENTER_W_DP + 16, s);
        let w = if wide {
            dp(NOTIF_CENTER_W_DP, s)
        } else {
            dp(260, s).min(self.surface.width().saturating_sub(12).max(160))
        };
        let h = if wide {
            dp(NOTIF_CENTER_H_DP, s)
        } else {
            dp(360, s)
        }
        .min(self.surface.height().saturating_sub(dp(48, s)).max(160));

        let max_x = self.surface.width().saturating_sub(w + 6) as i32;
        let (x, y) = if self.shell_config.layout_mode == ShellLayoutMode::FloatingDock {
            let cx = clk.x + (clk.w as i32 / 2) - (w as i32 / 2);
            let anchor_b = self.top_bar_rect().map_or(clk.bottom(), |b| b.bottom());
            let max_y = self.surface.height().saturating_sub(h + 6) as i32;
            (
                cx.clamp(6, max_x.max(6)),
                anchor_b.saturating_add(gap).clamp(6, max_y.max(6)),
            )
        } else {
            let anchor_y = self.dock_rect().map_or(clk.y, |b| b.y);
            (
                (clk.right() - w as i32).clamp(6, max_x.max(6)),
                anchor_y.saturating_sub(h as i32 + gap).max(6),
            )
        };
        let card = Rect::new(x, y.saturating_add(dy).max(0), w, h);

        if wide {
            let inbox_w = dp(NOTIF_INBOX_W_DP, s);
            let inner_h = card.h.saturating_sub(pad * 2);
            let inbox_pane = Rect::new(card.x + pad as i32, card.y + pad as i32, inbox_w, inner_h);
            let div_x = inbox_pane.right() + dp(10, s) as i32;
            let cal_x = div_x + dp(11, s) as i32;
            let cal_w = card.right().saturating_sub(cal_x + pad as i32).max(120) as u32;
            let cal_pane = Rect::new(cal_x, card.y + pad as i32, cal_w, inner_h);

            let bar_h = dp(30, s);
            let bar_y = inbox_pane.bottom() - bar_h as i32;
            let clear_w = dp(78, s);
            let bgap = dp(8, s);
            let dnd_w = inbox_pane.w.saturating_sub(clear_w + bgap).max(40);
            let dnd_btn = Rect::new(inbox_pane.x, bar_y, dnd_w, bar_h);
            let clear_btn = Rect::new(dnd_btn.right() + bgap as i32, bar_y, clear_w, bar_h);

            Some(NotificationCenterLayout {
                card,
                inbox_pane,
                cal_pane,
                divider_x: Some(div_x),
                dnd_btn,
                clear_btn,
            })
        } else {
            let inner_w = card.w.saturating_sub(pad * 2);
            let cal_h = dp(200, s).min(card.h.saturating_sub(pad * 2 + dp(70, s)));
            let cal_pane = Rect::new(card.x + pad as i32, card.y + pad as i32, inner_w, cal_h);
            let inbox_y = cal_pane.bottom() + dp(8, s) as i32;
            let inbox_h = card.bottom().saturating_sub(inbox_y + pad as i32).max(40) as u32;
            let inbox_pane = Rect::new(card.x + pad as i32, inbox_y, inner_w, inbox_h);
            let bar_h = dp(28, s);
            let bar_y = inbox_pane.bottom() - bar_h as i32;
            let clear_w = dp(76, s);
            let bgap = dp(8, s);
            let dnd_w = inbox_pane.w.saturating_sub(clear_w + bgap).max(40);
            let dnd_btn = Rect::new(inbox_pane.x, bar_y, dnd_w, bar_h);
            let clear_btn = Rect::new(dnd_btn.right() + bgap as i32, bar_y, clear_w, bar_h);

            Some(NotificationCenterLayout {
                card,
                inbox_pane,
                cal_pane,
                divider_x: None,
                dnd_btn,
                clear_btn,
            })
        }
    }

    /// Returns the anchored bounding rectangle of the Calendar & Notification Center popover.
    pub fn calendar_popup_rect(&self) -> Option<Rect> {
        self.compute_notification_center_layout().map(|l| l.card)
    }

    pub(super) fn calendar_popup_visual_rect(&self) -> Option<Rect> {
        let dy = self.popover_spring_dy(super::PopoverSpringKind::NotificationCenter);
        self.compute_notification_center_layout_offset(dy)
            .map(|l| l.card)
    }

    fn notification_list_geometry(&self, l: &NotificationCenterLayout) -> (Rect, usize, usize) {
        let s = self.chrome_scale_pct();
        let hdr_h = dp(22, s);
        let list_y = l.inbox_pane.y + (hdr_h + dp(10, s)) as i32;
        let list_bottom = l.dnd_btn.y - dp(10, s) as i32;
        let list_h = list_bottom.saturating_sub(list_y).max(0) as u32;
        let list_rect = Rect::new(l.inbox_pane.x, list_y, l.inbox_pane.w, list_h);
        let card_h = dp(48, s);
        let cgap = dp(6, s);
        let max_vis = if list_h >= card_h {
            (((list_h + cgap) / (card_h + cgap)) as usize).max(1)
        } else {
            1
        };
        let total = self.m92.notification_inbox.len();
        let scroll = self
            .m92
            .notif_scroll_offset
            .min(total.saturating_sub(max_vis));
        (list_rect, max_vis, scroll)
    }

    fn notification_visible_rows(
        &self,
        l: &NotificationCenterLayout,
    ) -> (Rect, usize, usize, Vec<(usize, Rect, Rect)>) {
        let s = self.chrome_scale_pct();
        let (list_rect, max_vis, scroll) = self.notification_list_geometry(l);
        let total = self.m92.notification_inbox.len();
        let show_bar = total > max_vis;
        let row_w = if show_bar {
            list_rect.w.saturating_sub(dp(7, s))
        } else {
            list_rect.w
        };
        let card_h = dp(48, s);
        let cgap = dp(6, s);
        let btn_sz = dp(18, s);
        let mut cy = list_rect.y;
        let mut rows = Vec::with_capacity(max_vis);
        for inbox_idx in scroll..(scroll + max_vis).min(total) {
            if cy + card_h as i32 > list_rect.bottom() {
                break;
            }
            let nr = Rect::new(list_rect.x, cy, row_w, card_h);
            let dismiss_r = Rect::new(
                nr.right() - (btn_sz + dp(5, s)) as i32,
                nr.y + dp(5, s) as i32,
                btn_sz,
                btn_sz,
            );
            rows.push((inbox_idx, nr, dismiss_r));
            cy += (card_h + cgap) as i32;
        }
        (list_rect, max_vis, scroll, rows)
    }

    /// Returns the clickable rectangle of `"dnd"` or `"clear_all"` inside the open Calendar &
    /// Notification Center popover.
    pub fn notification_center_item_rect(&self, id: &str) -> Option<Rect> {
        if self.tray_popup != Some(TrayPopup::Calendar) {
            return None;
        }
        let l = self.compute_notification_center_layout()?;
        match id {
            "dnd" => Some(l.dnd_btn),
            "clear_all" => Some(l.clear_btn),
            _ => None,
        }
    }

    /// Returns the clickable per-item dismiss (`×`) button rectangle for visible row `visible_idx`
    /// inside the open Notification Center inbox.
    pub fn notification_center_dismiss_rect(&self, visible_idx: usize) -> Option<Rect> {
        if self.tray_popup != Some(TrayPopup::Calendar) {
            return None;
        }
        let l = self.compute_notification_center_layout()?;
        let (_, _, _, rows) = self.notification_visible_rows(&l);
        rows.get(visible_idx).map(|&(_, _, dismiss_r)| dismiss_r)
    }

    /// Returns the current vertical scroll offset (first visible notification index) in the
    /// Notification Center inbox.
    pub const fn notification_center_scroll_offset(&self) -> usize {
        self.m92.notif_scroll_offset
    }

    pub(super) fn hit_calendar_popup_btn(&self, px: i32, py: i32) -> Option<u8> {
        if self.tray_popup != Some(TrayPopup::Calendar) {
            return None;
        }
        let l = self.compute_notification_center_layout()?;
        if l.dnd_btn.contains_point(px, py) {
            return Some(10);
        }
        if l.clear_btn.contains_point(px, py) {
            return Some(11);
        }
        let (_, _, _, rows) = self.notification_visible_rows(&l);
        for (vis_idx, &(_, _, dismiss_r)) in rows.iter().enumerate() {
            if dismiss_r.contains_point(px, py) {
                return Some(20u8.saturating_add(vis_idx as u8));
            }
        }
        None
    }

    pub(super) fn handle_calendar_popup_scroll(&mut self, delta: i32) -> bool {
        if self.tray_popup != Some(TrayPopup::Calendar) || delta == 0 {
            return false;
        }
        let Some(l) = self.compute_notification_center_layout() else {
            return false;
        };
        let (_, max_vis, cur_scroll) = self.notification_list_geometry(&l);
        let max_scroll = self.m92.notification_inbox.len().saturating_sub(max_vis);
        let next = if delta < 0 {
            cur_scroll
                .saturating_add(delta.unsigned_abs() as usize)
                .min(max_scroll)
        } else {
            cur_scroll.saturating_sub(delta as usize)
        };
        if next != self.m92.notif_scroll_offset {
            self.m92.notif_scroll_offset = next;
            self.hovered_tray_popup_btn =
                self.hit_calendar_popup_btn(self.pointer.x, self.pointer.y);
            self.mark_shadowed_dirty(l.card, ShadowElevation::Floating);
            return true;
        }
        false
    }

    pub(super) fn handle_calendar_popup_click(&mut self, px: i32, py: i32) -> bool {
        if self.tray_popup != Some(TrayPopup::Calendar) {
            return false;
        }
        let Some(l) = self.compute_notification_center_layout() else {
            return false;
        };
        if l.dnd_btn.contains_point(px, py) {
            let next = !self.do_not_disturb();
            self.set_do_not_disturb(next);
            self.mark_shadowed_dirty(l.card, ShadowElevation::Floating);
            return true;
        }
        if l.clear_btn.contains_point(px, py) {
            self.clear_notification_inbox();
            self.mark_shadowed_dirty(l.card, ShadowElevation::Floating);
            return true;
        }
        let (_, max_vis, _, rows) = self.notification_visible_rows(&l);
        for (inbox_idx, _, dismiss_r) in rows {
            if dismiss_r.contains_point(px, py) {
                if inbox_idx < self.m92.notification_inbox.len() {
                    self.m92.notification_inbox.remove(inbox_idx);
                    let max_scroll = self.m92.notification_inbox.len().saturating_sub(max_vis);
                    self.m92.notif_scroll_offset = self.m92.notif_scroll_offset.min(max_scroll);
                    self.hovered_tray_popup_btn = self.hit_calendar_popup_btn(px, py);
                    self.mark_shadowed_dirty(l.card, ShadowElevation::Floating);
                }
                return true;
            }
        }
        false
    }

    pub(super) fn render_calendar_popup_clipped(&mut self, clip: Rect) {
        let dy = self.popover_spring_dy(super::PopoverSpringKind::NotificationCenter);
        let Some(l) = self.compute_notification_center_layout_offset(dy) else {
            return;
        };
        let Some(clip) = clip.intersect(self.surface.bounds()) else {
            return;
        };
        if ShadowElevation::Floating
            .expand_bounds_scaled(l.card, self.display_scale)
            .intersect(clip)
            .is_none()
        {
            return;
        }
        let s = self.chrome_scale_pct();
        let pal = self.shell_palette();
        draw_frosted_card_clipped(self, l.card, dp(20, s), ShadowElevation::Floating, clip);
        let Some(vis_rect) = l.card.intersect(clip) else {
            return;
        };

        // Optional vertical hairline divider between Inbox and Calendar panes (HiDPI-scaled).
        if let Some(dx) = l.divider_x
            && let Some(sep) =
                Rect::new(dx, l.inbox_pane.y, dp(1, s), l.inbox_pane.h).intersect(clip)
        {
            self.surface.fill_rect(sep, pal.glass_border);
        }

        // --- Left Pane: Notification Inbox ---
        self.render_notification_inbox_pane(&l, vis_rect, &pal);

        // --- Right Pane: Monthly Calendar ---
        self.render_calendar_grid_pane(l.cal_pane, vis_rect, &pal);
    }

    fn render_notification_inbox_pane(
        &mut self,
        l: &NotificationCenterLayout,
        clip: Rect,
        pal: &super::shell_theme::ShellPalette,
    ) {
        let s = self.chrome_scale_pct();
        let pane = l.inbox_pane;
        let hdr_h = dp(22, s);
        let hdr = Rect::new(pane.x, pane.y, pane.w, hdr_h);

        let icon_sz = dp(14, s);
        let iy = hdr.y + (hdr.h.saturating_sub(icon_sz) / 2) as i32;
        self.icon_atlas.draw_icon(
            &mut self.surface,
            IconId::Bell,
            hdr.x,
            iy,
            icon_sz,
            pal.accent,
            clip,
        );
        draw_vcentered_clipped(
            self,
            hdr,
            hdr.x + dp(20, s) as i32,
            FontWeight::Bold,
            dp(13, s),
            pal.text_primary,
            "Notifications",
            clip,
        );

        let inbox_len = self.m92.notification_inbox.len();
        if inbox_len > 0 {
            let badge = format!("{inbox_len}");
            let fpx = dp(10, s);
            let (bw, _) = self.typography.measure_text_weighted(
                FontFamily::Sans,
                FontWeight::Bold,
                fpx,
                &badge,
            );
            let pill_w = bw.saturating_add(dp(12, s)).max(dp(20, s));
            let pill_h = dp(18, s);
            let pill = Rect::new(
                hdr.right() - pill_w as i32,
                hdr.y + (hdr.h.saturating_sub(pill_h) / 2) as i32,
                pill_w,
                pill_h,
            );
            fill_rounded_rect_clipped(&mut self.surface, pill, pill_h / 2, pal.accent, clip);
            draw_vcentered_clipped(
                self,
                pill,
                pill.x + (pill.w.saturating_sub(bw) / 2) as i32,
                FontWeight::Bold,
                fpx,
                Color::WHITE,
                &badge,
                clip,
            );
        }

        // Scrollable notification cards list area between header and bottom controls.
        let (list_rect, max_vis, scroll, rows) = self.notification_visible_rows(l);
        let items: Vec<(usize, Rect, Rect, String, String)> = rows
            .into_iter()
            .filter_map(|(inbox_idx, nr, dismiss_r)| {
                self.m92
                    .notification_inbox
                    .get(inbox_idx)
                    .map(|n| (inbox_idx, nr, dismiss_r, n.title.clone(), n.body.clone()))
            })
            .collect();

        if items.is_empty() {
            let empty_lbl = if self.do_not_disturb() {
                "Do Not Disturb is active"
            } else {
                "No notifications"
            };
            let fpx = dp(12, s);
            let (lw, _) = self
                .typography
                .measure_text(FontFamily::Sans, fpx, empty_lbl);
            draw_vcentered_clipped(
                self,
                list_rect,
                list_rect.x + (list_rect.w.saturating_sub(lw) / 2) as i32,
                FontWeight::Regular,
                fpx,
                pal.text_muted,
                empty_lbl,
                clip,
            );
        } else {
            let (mpx, mpy) = (self.pointer.x, self.pointer.y);
            let close_icon_sz = dp(10, s);
            for (vis_idx, (_inbox_idx, nr, dismiss_r, title, body)) in items.into_iter().enumerate()
            {
                fill_rounded_rect_clipped(&mut self.surface, nr, dp(10, s), pal.capsule_bg, clip);
                fill_rounded_rect_clipped(
                    &mut self.surface,
                    Rect::new(
                        nr.x + dp(4, s) as i32,
                        nr.y + dp(8, s) as i32,
                        dp(3, s),
                        nr.h.saturating_sub(dp(16, s)),
                    ),
                    dp(2, s),
                    pal.accent,
                    clip,
                );
                let tx = nr.x + dp(13, s) as i32;
                let title_w = dismiss_r.x.saturating_sub(tx + dp(4, s) as i32).max(0) as u32;
                let body_w = nr.w.saturating_sub(dp(20, s));
                if let Some(tc) = Rect::new(tx, nr.y, title_w, dp(22, s)).intersect(clip) {
                    draw_text_w(
                        &mut self.surface,
                        &mut self.typography,
                        FontWeight::Bold,
                        dp(11, s),
                        tx,
                        nr.y + dp(7, s) as i32,
                        pal.text_primary,
                        &title,
                        Some(tc),
                    );
                }
                if let Some(bc) = Rect::new(
                    tx,
                    nr.y + dp(22, s) as i32,
                    body_w,
                    nr.h.saturating_sub(dp(22, s)),
                )
                .intersect(clip)
                {
                    let body_fpx = dp(10, s);
                    let body_fit = fit_text_ellipsis(
                        &mut self.typography,
                        FontWeight::Regular,
                        body_fpx,
                        &body,
                        body_w,
                    );
                    draw_text_w(
                        &mut self.surface,
                        &mut self.typography,
                        FontWeight::Regular,
                        body_fpx,
                        tx,
                        nr.y + dp(25, s) as i32,
                        pal.text_secondary,
                        &body_fit,
                        Some(bc),
                    );
                }
                // Per-item dismiss `×` button.
                let btn_tag = 20u8.saturating_add(vis_idx as u8);
                let x_hov = self.hovered_tray_popup_btn == Some(btn_tag)
                    || dismiss_r.contains_point(mpx, mpy);
                if x_hov {
                    fill_rounded_rect_clipped(
                        &mut self.surface,
                        dismiss_r,
                        dismiss_r.h / 2,
                        pal.capsule_hover,
                        clip,
                    );
                }
                let ix = dismiss_r.x + (dismiss_r.w.saturating_sub(close_icon_sz) / 2) as i32;
                let iy = dismiss_r.y + (dismiss_r.h.saturating_sub(close_icon_sz) / 2) as i32;
                self.icon_atlas.draw_icon(
                    &mut self.surface,
                    IconId::Close,
                    ix,
                    iy,
                    close_icon_sz,
                    if x_hov {
                        pal.text_primary
                    } else {
                        pal.text_muted
                    },
                    clip,
                );
            }
            // Subtle vertical scrollbar thumb when more notifications exist than fit at once.
            if inbox_len > max_vis && list_rect.h > dp(16, s) {
                let sb_w = dp(3, s).max(2);
                let sb_x = list_rect.right() - sb_w as i32;
                let track = Rect::new(sb_x, list_rect.y, sb_w, list_rect.h);
                fill_rounded_rect_clipped(
                    &mut self.surface,
                    track,
                    sb_w / 2,
                    pal.glass_border,
                    clip,
                );
                let max_scroll = inbox_len.saturating_sub(max_vis).max(1);
                let thumb_h = ((list_rect.h as usize * max_vis) / inbox_len)
                    .max(dp(20, s) as usize)
                    .min(list_rect.h as usize) as u32;
                let travel = list_rect.h.saturating_sub(thumb_h);
                let thumb_y = list_rect.y + ((travel as usize * scroll) / max_scroll) as i32;
                fill_rounded_rect_clipped(
                    &mut self.surface,
                    Rect::new(sb_x, thumb_y, sb_w, thumb_h),
                    sb_w / 2,
                    pal.text_muted,
                    clip,
                );
            }
        }

        // Bottom Controls: [Do Not Disturb pill toggle]  [Clear All]
        let (px, py) = (self.pointer.x, self.pointer.y);
        let dnd_on = self.do_not_disturb();
        let dnd_hov = self.hovered_tray_popup_btn == Some(10) || l.dnd_btn.contains_point(px, py);
        let dnd_bg = if dnd_on {
            if dnd_hov {
                pal.accent_hover
            } else {
                pal.accent
            }
        } else if dnd_hov {
            pal.capsule_hover
        } else {
            pal.capsule_bg
        };
        let btn_r = dp(10, s);
        fill_rounded_rect_clipped(&mut self.surface, l.dnd_btn, btn_r, dnd_bg, clip);
        let dnd_fg = if dnd_on {
            Color::WHITE
        } else {
            pal.text_primary
        };
        draw_vcentered_clipped(
            self,
            l.dnd_btn,
            l.dnd_btn.x + dp(10, s) as i32,
            FontWeight::Medium,
            dp(11, s),
            dnd_fg,
            "Do Not Disturb",
            clip,
        );
        // Compact inline pill switch indicator inside DND button.
        let sw_w = dp(28, s);
        let sw_h = dp(16, s);
        let sw_x = l.dnd_btn.right() - (sw_w + dp(8, s)) as i32;
        let sw_y = l.dnd_btn.y + (l.dnd_btn.h.saturating_sub(sw_h) / 2) as i32;
        let sw_r = Rect::new(sw_x, sw_y, sw_w, sw_h);
        let sw_bg = if dnd_on {
            Color::WHITE.with_alpha(96)
        } else {
            pal.glass_border
        };
        fill_rounded_rect_clipped(&mut self.surface, sw_r, sw_h / 2, sw_bg, clip);
        let kr = (sw_h / 2).saturating_sub(2).max(3);
        let kx = if dnd_on {
            sw_r.right() - (kr + 2) as i32
        } else {
            sw_r.x + (kr + 2) as i32
        };
        fill_circle(
            &mut self.surface,
            kx,
            sw_r.y + (sw_r.h / 2) as i32,
            kr,
            Color::WHITE,
            clip,
        );

        let clr_hov = self.hovered_tray_popup_btn == Some(11) || l.clear_btn.contains_point(px, py);
        let clr_bg = if clr_hov && inbox_len > 0 {
            pal.capsule_hover
        } else {
            pal.capsule_bg
        };
        fill_rounded_rect_clipped(&mut self.surface, l.clear_btn, btn_r, clr_bg, clip);
        let clr_fg = if inbox_len > 0 {
            pal.text_primary
        } else {
            pal.text_muted
        };
        let clr_lbl = "Clear All";
        let fpx = dp(11, s);
        let (cw, _) = self.typography.measure_text_weighted(
            FontFamily::Sans,
            FontWeight::Medium,
            fpx,
            clr_lbl,
        );
        draw_vcentered_clipped(
            self,
            l.clear_btn,
            l.clear_btn.x + (l.clear_btn.w.saturating_sub(cw) / 2) as i32,
            FontWeight::Medium,
            fpx,
            clr_fg,
            clr_lbl,
            clip,
        );
    }

    fn render_calendar_grid_pane(
        &mut self,
        pane: Rect,
        clip: Rect,
        pal: &super::shell_theme::ShellPalette,
    ) {
        let s = self.chrome_scale_pct();
        let hdr_px = dp(13, s);
        let header = format!("{} {}", month_name(self.cal_month), self.cal_year);
        let (hw, _) = self.typography.measure_text_weighted(
            FontFamily::Sans,
            FontWeight::Bold,
            hdr_px,
            &header,
        );
        draw_text_w(
            &mut self.surface,
            &mut self.typography,
            FontWeight::Bold,
            hdr_px,
            pane.x + (pane.w.saturating_sub(hw) / 2) as i32,
            pane.y + dp(2, s) as i32,
            pal.text_primary,
            &header,
            Some(clip),
        );

        let col_w = (pane.w / 7).max(dp(20, s)) as i32;
        let grid_w = (col_w as u32) * 7;
        let gx = pane.x + (pane.w.saturating_sub(grid_w) / 2) as i32;
        let dow_y = pane.y + dp(30, s) as i32;
        let cell_px = dp(11, s);

        for (i, lbl) in ["Mo", "Tu", "We", "Th", "Fr", "Sa", "Su"]
            .iter()
            .enumerate()
        {
            let fg = if i >= 5 { pal.accent } else { pal.text_muted };
            let (lw, _) = self.typography.measure_text_weighted(
                FontFamily::Sans,
                FontWeight::Medium,
                cell_px,
                lbl,
            );
            let cx = gx + (i as i32) * col_w + ((col_w - lw as i32) / 2);
            draw_text_w(
                &mut self.surface,
                &mut self.typography,
                FontWeight::Medium,
                cell_px,
                cx,
                dow_y,
                fg,
                lbl,
                Some(clip),
            );
        }

        let sep_y = dow_y + dp(18, s) as i32;
        if let Some(sep) = Rect::new(pane.x, sep_y, pane.w, dp(1, s)).intersect(clip) {
            self.surface.fill_rect(sep, pal.glass_border);
        }

        let first_dow = weekday_mon0(self.cal_year, self.cal_month, 1) as i32;
        let row_h = dp(28, s) as i32;
        let cell_w = (col_w as u32).saturating_sub(dp(4, s)).max(16);
        let cell_h = dp(22, s);
        let grid_y = sep_y + dp(6, s) as i32;

        for d in 1..=days_in_month(self.cal_year, self.cal_month) {
            let slot = first_dow + i32::from(d - 1);
            let cell = Rect::new(
                gx + (slot % 7) * col_w + ((col_w - cell_w as i32) / 2),
                grid_y + (slot / 7) * row_h,
                cell_w,
                cell_h,
            );
            let Some(vis_cell) = cell.intersect(clip) else {
                continue;
            };
            let today = d == self.cal_day;
            if today {
                fill_rounded_rect_clipped(&mut self.surface, cell, cell.h / 2, pal.accent, clip);
            }
            let ds = format!("{d}");
            let fg = if today {
                Color::WHITE
            } else {
                pal.text_primary
            };
            let day_w = if today {
                FontWeight::Bold
            } else {
                FontWeight::Regular
            };
            let (dw, _) =
                self.typography
                    .measure_text_weighted(FontFamily::Sans, day_w, cell_px, &ds);
            draw_vcentered_clipped(
                self,
                cell,
                cell.x + (cell.w.saturating_sub(dw) / 2) as i32,
                day_w,
                cell_px,
                fg,
                &ds,
                vis_cell,
            );
        }

        let fy = pane.bottom() - dp(20, s) as i32;
        if let Some(sep) = Rect::new(pane.x, fy - dp(6, s) as i32, pane.w, dp(1, s)).intersect(clip)
        {
            self.surface.fill_rect(sep, pal.glass_border);
        }
        let (_, tok) = split_status_clock(&self.status_text);
        let footer = format!(
            "{:04}-{:02}-{:02}  ·  {}",
            self.cal_year,
            self.cal_month,
            self.cal_day,
            tok.unwrap_or("--:--")
        );
        let fpx = dp(11, s);
        let (fw, _) = self.typography.measure_text_weighted(
            FontFamily::Sans,
            FontWeight::Medium,
            fpx,
            &footer,
        );
        draw_text_w(
            &mut self.surface,
            &mut self.typography,
            FontWeight::Medium,
            fpx,
            pane.x + (pane.w.saturating_sub(fw) / 2) as i32,
            fy,
            pal.text_secondary,
            &footer,
            Some(clip),
        );
    }
}

fn fit_text_ellipsis(
    typo: &mut crate::glyph_atlas::TypographyEngine,
    weight: FontWeight,
    fpx: u32,
    text: &str,
    max_w: u32,
) -> String {
    if typo
        .measure_text_weighted(FontFamily::Sans, weight, fpx, text)
        .0
        <= max_w
    {
        return String::from(text);
    }
    let ellipsis = "...";
    let (ell_w, _) = typo.measure_text_weighted(FontFamily::Sans, weight, fpx, ellipsis);
    if ell_w >= max_w {
        return String::from(ellipsis);
    }
    let budget = max_w - ell_w;
    let mut end = 0usize;
    for (idx, ch) in text.char_indices() {
        let next = idx + ch.len_utf8();
        let (w, _) = typo.measure_text_weighted(FontFamily::Sans, weight, fpx, &text[..next]);
        if w > budget {
            break;
        }
        end = next;
    }
    let mut out = String::from(text[..end].trim_end());
    out.push_str(ellipsis);
    out
}
