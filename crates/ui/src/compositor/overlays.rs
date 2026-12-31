// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 floating overlays and tray popups (`M91`): snap preview, notifications,
//! Alt+Tab switcher HUD, context menu, Volume & Calendar popups, a11y pill, and magnifier lens.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::color::Color;
use crate::draw::{fill_rounded_rect_clipped, fill_rounded_rect_corners, stroke_rounded_rect};
use crate::glyph_atlas::{DEFAULT_UI_FONT_PX, FontFamily, FontWeight};
use crate::shadow::ShadowElevation;
use crate::surface::Rect;

use super::chrome::v5_client_rect;
use super::render::{
    days_in_month, draw_frosted_card, draw_frosted_card_clipped, draw_text_w, draw_vcentered,
    draw_vcentered_clipped, month_name, split_status_clock, weekday_mon0,
};
use super::shell_theme::{ShellLayoutMode, dp};
use super::*;

impl Desktop {
    /// Returns the bounding rectangle of the Volume tray popup anchored to the Volume icon.
    pub fn volume_popup_rect(&self) -> Option<Rect> {
        let vol_btn = self.tray_icon_rect(2)?;
        let scale = u32::from(self.scale_pct);
        let gap = dp(6, scale) as i32;
        let center_x = vol_btn.x + (vol_btn.w as i32 / 2);
        let max_x = self.surface.width().saturating_sub(VOL_POPUP_W + 6) as i32;
        let x = (center_x - (VOL_POPUP_W as i32 / 2)).clamp(6, max_x.max(6));
        let y = if self.shell_config.layout_mode == ShellLayoutMode::FloatingDock {
            let anchor_b = self.top_bar_rect().map_or(vol_btn.bottom(), |b| b.bottom());
            anchor_b.saturating_add(gap)
        } else {
            let anchor_y = self.dock_rect().map_or(vol_btn.y, |b| b.y);
            anchor_y.saturating_sub(VOL_POPUP_H as i32 + gap).max(6)
        };
        Some(Rect::new(x, y, VOL_POPUP_W, VOL_POPUP_H))
    }

    /// Returns the clickable rectangle of `"vol_down"`, `"vol_mute"`, or `"vol_up"` inside the
    /// Volume tray popup.
    pub fn volume_popup_button_rect(&self, id: &str) -> Option<Rect> {
        let r = self.volume_popup_rect()?;
        let (by, bh) = (r.y + 72, 30);
        match id {
            "vol_down" => Some(Rect::new(r.x + 12, by, 56, bh)),
            "vol_mute" => Some(Rect::new(r.x + 74, by, 64, bh)),
            "vol_up" => Some(Rect::new(r.x + 144, by, 56, bh)),
            _ => None,
        }
    }

    /// Returns the anchored bounding rectangle of the monthly Calendar tray popup.
    pub fn calendar_popup_rect(&self) -> Option<Rect> {
        let clk = self.clock_rect()?;
        let scale = u32::from(self.scale_pct);
        let gap = dp(6, scale) as i32;
        let max_x = self.surface.width().saturating_sub(CAL_POPUP_W + 6) as i32;
        let (x, y) = if self.shell_config.layout_mode == ShellLayoutMode::FloatingDock {
            let cx = clk.x + (clk.w as i32 / 2) - (CAL_POPUP_W as i32 / 2);
            let anchor_b = self.top_bar_rect().map_or(clk.bottom(), |b| b.bottom());
            (cx.clamp(6, max_x.max(6)), anchor_b.saturating_add(gap))
        } else {
            let anchor_y = self.dock_rect().map_or(clk.y, |b| b.y);
            (
                (clk.right() - CAL_POPUP_W as i32).clamp(6, max_x.max(6)),
                anchor_y.saturating_sub(CAL_POPUP_H as i32 + gap).max(6),
            )
        };
        Some(Rect::new(x, y, CAL_POPUP_W, CAL_POPUP_H))
    }

    pub(super) fn active_tray_popup_rect(&self) -> Option<Rect> {
        match self.tray_popup {
            Some(TrayPopup::Volume) => self.volume_popup_rect(),
            Some(TrayPopup::Calendar) => self.calendar_popup_rect(),
            None => None,
        }
    }

    pub(super) fn hit_tray_popup_btn(&self, px: i32, py: i32) -> Option<u8> {
        if self.tray_popup != Some(TrayPopup::Volume) {
            return None;
        }
        for (idx, id) in ["vol_down", "vol_mute", "vol_up"].into_iter().enumerate() {
            if self
                .volume_popup_button_rect(id)
                .is_some_and(|r| r.contains_point(px, py))
            {
                return Some(idx as u8);
            }
        }
        None
    }

    pub(super) fn dismiss_tray_popup(&mut self) -> bool {
        self.hovered_tray_popup_btn = None;
        if let Some(rect) = self.active_tray_popup_rect() {
            self.tray_popup = None;
            self.mark_shadowed_dirty(rect, ShadowElevation::Floating);
            self.mark_shell_bars_dirty();
            true
        } else {
            self.tray_popup = None;
            false
        }
    }

    /// Returns the bounding rectangle of the centered live resize dimension pill (`"{w} × {h}"`)
    /// while an interactive edge/corner resize drag is active.
    pub fn resize_dimension_pill_rect(&self) -> Option<Rect> {
        self.resize_dimension_pill_layout().map(|(r, _)| r)
    }

    fn resize_dimension_pill_layout(&self) -> Option<(Rect, String)> {
        let Some(DragMode::Resize { id, .. }) = self.drag else {
            return None;
        };
        let win = self.window(id)?;
        if !win.visible || win.workspace != self.active_workspace {
            return None;
        }
        let s = u32::from(self.scale_pct);
        let label = format!("{} × {}", win.bounds.w, win.bounds.h);
        let px = dp(13, s);
        let (lw, lh) = self.typography.measure_text(FontFamily::Sans, px, &label);
        let pw = lw
            .saturating_add(dp(24, s))
            .min(win.bounds.w.saturating_sub(dp(12, s)).max(48));
        let ph = lh.saturating_add(dp(12, s));
        let rect = Rect::new(
            win.bounds.x + (win.bounds.w.saturating_sub(pw) / 2) as i32,
            win.bounds.y + (win.bounds.h.saturating_sub(ph) / 2) as i32,
            pw,
            ph,
        );
        Some((rect, label))
    }

    pub(super) fn resize_dimension_pill_shadow_bounds(&self) -> Option<Rect> {
        let (pill, _) = self.resize_dimension_pill_layout()?;
        ShadowElevation::Card
            .expand_bounds(pill)
            .intersect(self.surface.bounds())
    }

    pub(super) fn render_resize_dimension_pill(&mut self) {
        let clip = self.surface.bounds();
        self.render_resize_dimension_pill_clipped(clip);
    }

    pub(super) fn render_resize_dimension_pill_clipped(&mut self, clip: Rect) {
        let Some((pill, label)) = self.resize_dimension_pill_layout() else {
            return;
        };
        let Some(clip) = clip.intersect(self.surface.bounds()) else {
            return;
        };
        if ShadowElevation::Card
            .expand_bounds(pill)
            .intersect(clip)
            .is_none()
        {
            return;
        }
        let s = u32::from(self.scale_pct);
        let pal = self.shell_palette();
        let px = dp(13, s);
        draw_frosted_card_clipped(self, pill, dp(10, s), ShadowElevation::Card, clip);
        if pill.intersect(clip).is_none() {
            return;
        }
        let (lw, _) = self.typography.measure_text(FontFamily::Sans, px, &label);
        draw_vcentered_clipped(
            self,
            pill,
            pill.x + (pill.w.saturating_sub(lw) / 2) as i32,
            FontWeight::Bold,
            px,
            pal.text_primary,
            &label,
            clip,
        );
    }

    pub(super) fn render_snap_preview(&mut self) {
        if self.render_extended_snap_preview() {
            return;
        }
        let Some(snap) = self.snap_preview else {
            return;
        };
        let target = self.snap_bounds(snap);
        let s = u32::from(self.scale_pct);
        let pal = self.shell_palette();
        let clip = self.surface.bounds();
        let r = dp(12, s);
        fill_rounded_rect_clipped(
            &mut self.surface,
            target,
            r,
            pal.accent.with_alpha(44),
            clip,
        );
        stroke_rounded_rect(&mut self.surface, target, r, 2, pal.accent, clip);

        let label = snap.label();
        let px = dp(13, s);
        let (lw, lh) = self.typography.measure_text(FontFamily::Sans, px, label);
        let pw = lw.saturating_add(dp(26, s)).min(target.w.saturating_sub(8));
        let ph = lh.saturating_add(dp(14, s));
        let pill = Rect::new(
            target.x + (target.w.saturating_sub(pw) / 2) as i32,
            target.y + (target.h.saturating_sub(ph) / 2) as i32,
            pw,
            ph,
        );
        draw_frosted_card(self, pill, dp(10, s), ShadowElevation::Floating);
        draw_vcentered(
            self,
            pill,
            pill.x + (pill.w.saturating_sub(lw) / 2) as i32,
            FontWeight::Medium,
            px,
            pal.text_primary,
            label,
        );
    }

    pub(super) fn render_file_drag_ghost(&mut self) {
        let Some(DragMode::FileDrop {
            source_win,
            path,
            active: true,
            ..
        }) = self.drag.clone()
        else {
            return;
        };
        let (px, py) = (self.pointer.x, self.pointer.y);
        let s = u32::from(self.scale_pct);
        let pal = self.shell_palette();
        let clip = self.surface.bounds();
        if let Some(tb) = self
            .windows
            .iter()
            .rev()
            .find(|w| {
                w.visible
                    && w.workspace == self.active_workspace
                    && w.id != source_win
                    && w.bounds.contains_point(px, py)
            })
            .map(|w| w.bounds)
        {
            stroke_rounded_rect(&mut self.surface, tb, dp(12, s), 3, pal.accent, clip);
        }
        let label = format!("Drop: {}", path.rsplit('/').next().unwrap_or(&path));
        let fpx = dp(12, s);
        let (lw, _) = self.typography.measure_text(FontFamily::Sans, fpx, &label);
        let bw = lw.saturating_add(dp(22, s)).clamp(dp(84, s), dp(260, s));
        let bh = dp(26, s);
        let work = self.work_area();
        let bx = (px + 14).clamp(
            work.x + 4,
            work.right().saturating_sub(bw as i32 + 4).max(work.x + 4),
        );
        let by = (py + 12).clamp(
            work.y + 4,
            work.bottom().saturating_sub(bh as i32 + 4).max(work.y + 4),
        );
        let rect = Rect::new(bx, by, bw, bh);
        draw_frosted_card(self, rect, dp(8, s), ShadowElevation::Card);
        fill_rounded_rect_clipped(
            &mut self.surface,
            Rect::new(bx + 3, by + 4, dp(3, s), bh.saturating_sub(8)),
            2,
            pal.accent,
            clip,
        );
        draw_vcentered(
            self,
            rect,
            bx + dp(10, s) as i32,
            FontWeight::Medium,
            fpx,
            pal.text_primary,
            &label,
        );
    }

    pub(super) fn render_alt_tab_switcher(&mut self) {
        let Some((selected_id, order_copy)) = self.alt_tab.as_ref().and_then(|sw| {
            (!sw.order.is_empty()).then(|| {
                (
                    sw.order.get(sw.index).copied(),
                    sw.order.iter().take(8).copied().collect::<Vec<_>>(),
                )
            })
        }) else {
            return;
        };
        let s = u32::from(self.scale_pct);
        let pal = self.shell_palette();
        let clip = self.surface.bounds();
        let work = self.work_area();
        let (hud_w, row_h, hdr_h) = (
            dp(468, s).min(work.w.saturating_sub(24)),
            dp(40, s),
            dp(36, s),
        );
        let hud_h = hdr_h + (order_copy.len() as u32) * row_h + dp(12, s);
        let rect = Rect::new(
            work.x + (work.w.saturating_sub(hud_w) / 2) as i32,
            work.y + (work.h.saturating_sub(hud_h) / 2) as i32,
            hud_w,
            hud_h,
        );
        let r = dp(16, s);
        draw_frosted_card(self, rect, r, ShadowElevation::Floating);
        let hdr = Rect::new(
            rect.x + 1,
            rect.y + 1,
            hud_w.saturating_sub(2),
            hdr_h.saturating_sub(2),
        );
        fill_rounded_rect_corners(
            &mut self.surface,
            hdr,
            [r.saturating_sub(1), r.saturating_sub(1), 0, 0],
            pal.title_active,
            clip,
        );
        draw_vcentered(
            self,
            hdr,
            rect.x + dp(14, s) as i32,
            FontWeight::Bold,
            dp(13, s),
            pal.text_primary,
            "Switch Window (Alt+Tab)",
        );

        let row_r = dp(8, s);
        for (idx, wid) in order_copy.into_iter().enumerate() {
            let Some(pos) = self.windows.iter().position(|w| w.id == wid) else {
                continue;
            };
            let (title, ws, bounds) = (
                self.windows[pos].title.clone(),
                self.windows[pos].workspace,
                self.windows[pos].bounds,
            );
            let ry = rect.y + hdr_h as i32 + dp(4, s) as i32 + (idx as i32) * (row_h as i32);
            let rr = Rect::new(
                rect.x + 8,
                ry,
                hud_w.saturating_sub(16),
                row_h.saturating_sub(4),
            );
            let is_sel = Some(wid) == selected_id;
            let row_bg = if is_sel {
                pal.accent_subtle
            } else {
                pal.capsule_bg
            };
            fill_rounded_rect_clipped(&mut self.surface, rr, row_r, row_bg, clip);
            if is_sel {
                stroke_rounded_rect(&mut self.surface, rr, row_r, 1, pal.accent, clip);
            }
            let thumb = Rect::new(rr.x + 8, rr.y + 4, dp(44, s), rr.h.saturating_sub(8));
            self.surface.fill_rect(thumb, pal.window_bg);
            if let Some(ref cs) = self.windows[pos].client_surface {
                let (sw, sh) = (cs.width().max(1), cs.height().max(1));
                for ty in 0..thumb.h {
                    let sy = (ty * sh) / thumb.h.max(1);
                    for tx in 0..thumb.w {
                        let sx = (tx * sw) / thumb.w.max(1);
                        if let Some(c) = cs.get_pixel(sx as i32, sy as i32) {
                            self.surface
                                .set_pixel(thumb.x + tx as i32, thumb.y + ty as i32, c);
                        }
                    }
                }
            }
            self.surface.draw_rect_outline(
                thumb,
                1,
                if is_sel {
                    pal.accent
                } else {
                    pal.border_inactive
                },
            );
            let wsb = Rect::new(
                thumb.right() + 8,
                rr.y + (rr.h.saturating_sub(dp(18, s)) / 2) as i32,
                dp(26, s),
                dp(18, s),
            );
            let cur_ws = ws == self.active_workspace;
            fill_rounded_rect_clipped(
                &mut self.surface,
                wsb,
                dp(5, s),
                if cur_ws {
                    pal.accent
                } else {
                    pal.capsule_hover
                },
                clip,
            );
            let ws_lbl = format!("W{}", ws + 1);
            let ws_px = dp(11, s);
            let (ww, _) = self
                .typography
                .measure_text(FontFamily::Sans, ws_px, &ws_lbl);
            draw_vcentered(
                self,
                wsb,
                wsb.x + (wsb.w.saturating_sub(ww) / 2) as i32,
                FontWeight::Bold,
                ws_px,
                if cur_ws {
                    Color::WHITE
                } else {
                    pal.text_primary
                },
                &ws_lbl,
            );

            let text_x = wsb.right() + 8;
            let tclip = Rect::new(
                text_x,
                rr.y,
                (rr.right() - text_x).saturating_sub(6).max(0) as u32,
                rr.h,
            );
            let label = format!("{title}  ({}x{})", bounds.w, bounds.h);
            let w = if is_sel {
                FontWeight::Bold
            } else {
                FontWeight::Regular
            };
            draw_vcentered(self, tclip, text_x, w, dp(12, s), pal.text_primary, &label);
        }
    }

    pub(super) fn render_context_menu(&mut self) {
        let clip = self.surface.bounds();
        self.render_context_menu_clipped(clip);
    }

    pub(super) fn render_context_menu_clipped(&mut self, clip: Rect) {
        let Some(menu) = self.context_menu else {
            return;
        };
        let Some(clip) = clip.intersect(self.surface.bounds()) else {
            return;
        };
        if ShadowElevation::Floating
            .expand_bounds(menu.rect)
            .intersect(clip)
            .is_none()
        {
            return;
        }
        let s = u32::from(self.scale_pct);
        let pal = self.shell_palette();
        draw_frosted_card_clipped(self, menu.rect, dp(12, s), ShadowElevation::Floating, clip);
        if menu.rect.intersect(clip).is_none() {
            return;
        }
        for (idx, item) in DESKTOP_CONTEXT_ITEMS.iter().enumerate() {
            let ir = menu.item_rect(idx);
            if ir.intersect(clip).is_none() {
                continue;
            }
            let hov = self.hovered_context_item == Some(idx)
                || ir.contains_point(self.pointer.x, self.pointer.y);
            if hov {
                fill_rounded_rect_clipped(&mut self.surface, ir, dp(6, s), pal.accent_subtle, clip);
            }
            let bar_c = if hov { pal.accent } else { pal.text_muted };
            fill_rounded_rect_clipped(
                &mut self.surface,
                Rect::new(ir.x + 4, ir.y + 7, 3, 12),
                1,
                bar_c,
                clip,
            );
            let w = if hov {
                FontWeight::Medium
            } else {
                FontWeight::Regular
            };
            draw_vcentered_clipped(
                self,
                ir,
                ir.x + 13,
                w,
                DEFAULT_UI_FONT_PX,
                pal.text_primary,
                item.label,
                clip,
            );
        }
    }

    pub(super) fn notification_rect_at(&self, idx: usize) -> Option<Rect> {
        if idx >= self.notifications.len() {
            return None;
        }
        let s = u32::from(self.scale_pct);
        let work = self.work_area();
        let (cw, ch) = (
            dp(348, s).min(self.surface.width().saturating_sub(24)),
            dp(56, s),
        );
        if cw < 80 {
            return None;
        }
        let x = (self.surface.width().saturating_sub(cw + dp(12, s))) as i32;
        let top_y = work.y + dp(12, s) as i32;
        let y = top_y + (idx as i32) * (ch as i32 + dp(8, s) as i32);
        Some(Rect::new(x, y, cw, ch))
    }

    pub(super) fn notifications_shadow_bounds(&self) -> Option<Rect> {
        let mut acc: Option<Rect> = None;
        for idx in 0..self.notifications.len() {
            if let Some(rect) = self.notification_rect_at(idx) {
                let expanded = ShadowElevation::Floating.expand_bounds(rect);
                acc = Some(match acc {
                    Some(cur) => cur.union(expanded),
                    None => expanded,
                });
            }
        }
        acc.and_then(|r| r.intersect(self.surface.bounds()))
    }

    pub(super) fn render_notifications(&mut self) {
        let clip = self.surface.bounds();
        self.render_notifications_clipped(clip);
    }

    pub(super) fn render_notifications_clipped(&mut self, clip: Rect) {
        if self.notifications.is_empty() {
            return;
        }
        let Some(clip) = clip.intersect(self.surface.bounds()) else {
            return;
        };
        let s = u32::from(self.scale_pct);
        let pal = self.shell_palette();
        let notifs: Vec<(Rect, String, String)> = self
            .notifications
            .iter()
            .enumerate()
            .filter_map(|(idx, n)| {
                let rect = self.notification_rect_at(idx)?;
                ShadowElevation::Floating
                    .expand_bounds(rect)
                    .intersect(clip)
                    .map(|_| (rect, n.title.clone(), n.body.clone()))
            })
            .collect();
        for (rect, title, body) in notifs {
            draw_frosted_card_clipped(self, rect, dp(12, s), ShadowElevation::Floating, clip);
            if rect.intersect(clip).is_none() {
                continue;
            }
            fill_rounded_rect_clipped(
                &mut self.surface,
                Rect::new(rect.x + 4, rect.y + 8, dp(3, s), rect.h.saturating_sub(16)),
                2,
                pal.accent,
                clip,
            );
            let tc = Rect::new(
                rect.x + dp(14, s) as i32,
                rect.y,
                rect.w.saturating_sub(dp(22, s)),
                rect.h,
            );
            if let Some(tclip) = tc.intersect(clip) {
                draw_text_w(
                    &mut self.surface,
                    &mut self.typography,
                    FontWeight::Bold,
                    dp(13, s),
                    tc.x,
                    rect.y + dp(8, s) as i32,
                    pal.accent,
                    &title,
                    Some(tclip),
                );
                draw_text_w(
                    &mut self.surface,
                    &mut self.typography,
                    FontWeight::Regular,
                    dp(12, s),
                    tc.x,
                    rect.y + dp(29, s) as i32,
                    pal.text_primary,
                    &body,
                    Some(tclip),
                );
            }
        }
    }

    pub(super) fn render_tray_popup(&mut self) {
        let clip = self.surface.bounds();
        self.render_tray_popup_clipped(clip);
    }

    pub(super) fn render_tray_popup_clipped(&mut self, clip: Rect) {
        match self.tray_popup {
            Some(TrayPopup::Volume) => self.render_volume_popup_clipped(clip),
            Some(TrayPopup::Calendar) => self.render_calendar_popup_clipped(clip),
            None => {}
        }
    }

    fn render_volume_popup_clipped(&mut self, clip: Rect) {
        let Some(rect) = self.volume_popup_rect() else {
            return;
        };
        let Some(clip) = clip.intersect(self.surface.bounds()) else {
            return;
        };
        if ShadowElevation::Floating
            .expand_bounds(rect)
            .intersect(clip)
            .is_none()
        {
            return;
        }
        let pal = self.shell_palette();
        draw_frosted_card_clipped(self, rect, 14, ShadowElevation::Floating, clip);
        let Some(vis_rect) = rect.intersect(clip) else {
            return;
        };
        draw_text_w(
            &mut self.surface,
            &mut self.typography,
            FontWeight::Bold,
            DEFAULT_UI_FONT_PX,
            rect.x + 12,
            rect.y + 10,
            pal.text_primary,
            "Audio Volume",
            Some(vis_rect),
        );
        let pct_str = if self.volume_pct == 0 {
            String::from("MUTED")
        } else {
            format!("{}%", self.volume_pct)
        };
        let (pw, _) = self
            .typography
            .measure_text(FontFamily::Sans, DEFAULT_UI_FONT_PX, &pct_str);
        draw_text_w(
            &mut self.surface,
            &mut self.typography,
            FontWeight::Bold,
            DEFAULT_UI_FONT_PX,
            rect.right() - pw as i32 - 12,
            rect.y + 10,
            if self.volume_pct == 0 {
                pal.danger
            } else {
                pal.success
            },
            &pct_str,
            Some(vis_rect),
        );
        let track = Rect::new(rect.x + 12, rect.y + 38, rect.w.saturating_sub(24), 16);
        fill_rounded_rect_clipped(&mut self.surface, track, 8, pal.capsule_bg, clip);
        stroke_rounded_rect(&mut self.surface, track, 8, 1, pal.border_inactive, clip);
        let fw = ((track.w.saturating_sub(2)) * u32::from(self.volume_pct)) / 100;
        if fw > 0 {
            let fc = if self.volume_pct >= 70 {
                pal.success
            } else {
                pal.accent
            };
            fill_rounded_rect_clipped(
                &mut self.surface,
                Rect::new(track.x + 1, track.y + 1, fw, track.h - 2),
                7,
                fc,
                clip,
            );
        }
        let mute_lbl = if self.volume_pct == 0 {
            "Unmute"
        } else {
            "Mute"
        };
        for (idx, (id, label, is_acc)) in [
            ("vol_down", "-10", false),
            ("vol_mute", mute_lbl, self.volume_pct == 0),
            ("vol_up", "+10", true),
        ]
        .into_iter()
        .enumerate()
        {
            if let Some(br) = self.volume_popup_button_rect(id)
                && br.intersect(clip).is_some()
            {
                let hov = self.hovered_tray_popup_btn == Some(idx as u8)
                    || br.contains_point(self.pointer.x, self.pointer.y);
                let muted_btn = id == "vol_mute" && self.volume_pct == 0;
                let fill = if hov {
                    pal.accent_hover
                } else if muted_btn {
                    pal.danger
                } else if is_acc {
                    pal.accent
                } else {
                    pal.capsule_hover
                };
                fill_rounded_rect_clipped(&mut self.surface, br, 8, fill, clip);
                let fg = if hov || is_acc || muted_btn {
                    Color::WHITE
                } else {
                    pal.text_primary
                };
                let (lw, _) =
                    self.typography
                        .measure_text(FontFamily::Sans, DEFAULT_UI_FONT_PX, label);
                draw_vcentered_clipped(
                    self,
                    br,
                    br.x + (br.w.saturating_sub(lw) / 2) as i32,
                    FontWeight::Medium,
                    DEFAULT_UI_FONT_PX,
                    fg,
                    label,
                    clip,
                );
            }
        }
    }

    fn render_calendar_popup_clipped(&mut self, clip: Rect) {
        let Some(rect) = self.calendar_popup_rect() else {
            return;
        };
        let Some(clip) = clip.intersect(self.surface.bounds()) else {
            return;
        };
        if ShadowElevation::Floating
            .expand_bounds(rect)
            .intersect(clip)
            .is_none()
        {
            return;
        }
        let pal = self.shell_palette();
        draw_frosted_card_clipped(self, rect, 14, ShadowElevation::Floating, clip);
        let Some(vis_rect) = rect.intersect(clip) else {
            return;
        };
        let header = format!("{} {}", month_name(self.cal_month), self.cal_year);
        let (hw, _) = self
            .typography
            .measure_text(FontFamily::Sans, DEFAULT_UI_FONT_PX, &header);
        draw_text_w(
            &mut self.surface,
            &mut self.typography,
            FontWeight::Bold,
            DEFAULT_UI_FONT_PX,
            rect.x + (rect.w.saturating_sub(hw) / 2) as i32,
            rect.y + 10,
            pal.text_primary,
            &header,
            Some(vis_rect),
        );
        let (col_w, gx, dow_y) = (30i32, rect.x + 13, rect.y + 36);
        for (i, lbl) in ["Mo", "Tu", "We", "Th", "Fr", "Sa", "Su"]
            .iter()
            .enumerate()
        {
            let fg = if i >= 5 { pal.accent } else { pal.text_muted };
            draw_text_w(
                &mut self.surface,
                &mut self.typography,
                FontWeight::Medium,
                DEFAULT_UI_FONT_PX,
                gx + (i as i32) * col_w + 5,
                dow_y,
                fg,
                lbl,
                Some(vis_rect),
            );
        }
        if let Some(sep) =
            Rect::new(rect.x + 10, rect.y + 54, rect.w.saturating_sub(20), 1).intersect(clip)
        {
            self.surface.fill_rect(sep, pal.border_inactive);
        }
        let first_dow = weekday_mon0(self.cal_year, self.cal_month, 1) as i32;
        for d in 1..=days_in_month(self.cal_year, self.cal_month) {
            let slot = first_dow + i32::from(d - 1);
            let cell = Rect::new(
                gx + (slot % 7) * col_w,
                rect.y + 58 + (slot / 7) * 22,
                26,
                19,
            );
            let Some(vis_cell) = cell.intersect(clip) else {
                continue;
            };
            let today = d == self.cal_day;
            if today {
                fill_rounded_rect_clipped(&mut self.surface, cell, 6, pal.accent, clip);
            }
            let ds = format!("{d:2}");
            let fg = if today {
                Color::WHITE
            } else {
                pal.text_primary
            };
            draw_text_w(
                &mut self.surface,
                &mut self.typography,
                FontWeight::Regular,
                DEFAULT_UI_FONT_PX,
                cell.x + 5,
                cell.y + 2,
                fg,
                &ds,
                Some(vis_cell),
            );
        }
        let fy = rect.bottom() - 24;
        if let Some(sep) =
            Rect::new(rect.x + 10, fy - 4, rect.w.saturating_sub(20), 1).intersect(clip)
        {
            self.surface.fill_rect(sep, pal.border_inactive);
        }
        let (_, tok) = split_status_clock(&self.status_text);
        let footer = format!(
            "{:04}-{:02}-{:02} | {}",
            self.cal_year,
            self.cal_month,
            self.cal_day,
            tok.unwrap_or("--:--")
        );
        let (fw, _) = self
            .typography
            .measure_text(FontFamily::Sans, DEFAULT_UI_FONT_PX, &footer);
        draw_text_w(
            &mut self.surface,
            &mut self.typography,
            FontWeight::Regular,
            DEFAULT_UI_FONT_PX,
            rect.x + (rect.w.saturating_sub(fw) / 2) as i32,
            fy,
            pal.text_secondary,
            &footer,
            Some(vis_rect),
        );
    }

    pub(super) fn render_a11y_pill(&mut self) {
        if !self.a11y.high_contrast && !self.a11y.screen_reader && self.scale_pct <= 100 {
            return;
        }
        let mut label = String::from("A11Y:");
        if self.a11y.high_contrast {
            label.push_str(" HC");
        }
        if self.a11y.screen_reader {
            label.push_str(" SR");
        }
        match self.scale_pct {
            150 => label.push_str(" 1.5x"),
            200 => label.push_str(" 2x"),
            _ => {}
        }
        let pw = self
            .typography
            .measure_text(FontFamily::Sans, DEFAULT_UI_FONT_PX, &label)
            .0
            + 20;
        let work = self.work_area();
        let y = if self.notifications.is_empty() {
            work.y + 8
        } else {
            work.y + 12 + (self.notifications.len() as i32) * 64
        };
        if pw + 24 > self.surface.width() || y + A11Y_PILL_H as i32 + 4 > work.bottom() {
            return;
        }
        let rect = Rect::new((self.surface.width() - pw - 12) as i32, y, pw, A11Y_PILL_H);
        self.surface.fill_rect(rect, HC_DESKTOP_BG);
        self.surface.draw_rect_outline(rect, 2, HC_STATUS_BORDER);
        draw_vcentered(
            self,
            rect,
            rect.x + 10,
            FontWeight::Regular,
            DEFAULT_UI_FONT_PX,
            HC_STATUS_BORDER,
            &label,
        );
    }

    pub(super) fn render_magnifier_lens(&mut self) {
        let Some(lens) = (self.a11y.magnifier_pct > 100)
            .then(|| self.magnifier_lens_rect())
            .flatten()
        else {
            return;
        };
        let (cx, cy) = self.magnifier_focus_center();
        let (vp_w, vp_h) = (lens.w - 4, lens.h - 4 - MAG_HEADER_H);
        let (mx, my) = (
            self.surface.width().saturating_sub(1) as i32,
            self.surface.height().saturating_sub(1) as i32,
        );
        let (mag, hw, hh) = (
            i32::from(self.a11y.magnifier_pct),
            (vp_w / 2) as i32,
            (vp_h / 2) as i32,
        );
        let mut sampled = Vec::with_capacity((vp_w * vp_h) as usize);
        for dy in 0..(vp_h as i32) {
            let sy = (cy + ((dy - hh) * 100) / mag).clamp(0, my);
            for dx in 0..(vp_w as i32) {
                let sx = (cx + ((dx - hw) * 100) / mag).clamp(0, mx);
                sampled.push(
                    self.surface
                        .get_pixel(sx, sy)
                        .unwrap_or(HC_DESKTOP_BG)
                        .to_argb_u32(),
                );
            }
        }
        self.surface.blit_argb_slice(
            lens.x + 2,
            lens.y + 2 + MAG_HEADER_H as i32,
            vp_w,
            vp_h,
            &sampled,
            Some(lens),
        );
        let hdr = Rect::new(lens.x + 2, lens.y + 2, lens.w - 4, MAG_HEADER_H);
        self.surface.fill_rect(hdr, HC_DESKTOP_BG);
        let p = self.a11y.magnifier_pct;
        let lbl = format!("MAG {}.{}x", p / 100, (p % 100) / 10);
        draw_vcentered(
            self,
            hdr,
            hdr.x + 6,
            FontWeight::Regular,
            DEFAULT_UI_FONT_PX,
            HC_MAG_BORDER,
            &lbl,
        );
        self.surface.draw_rect_outline(lens, 2, HC_MAG_BORDER);
    }

    fn magnifier_focus_center(&self) -> (i32, i32) {
        let s = u32::from(self.scale_pct);
        if let Some(win) = self.active_window_id().and_then(|id| self.window(id))
            && let Some(node) = win.tree.focused_node().and_then(|id| win.tree.get(id))
            && !node.bounds.is_empty()
        {
            let c = v5_client_rect(win.bounds, win.flags, s);
            return (
                c.x + node.bounds.x + (node.bounds.w / 2) as i32,
                c.y + node.bounds.y + (node.bounds.h / 2) as i32,
            );
        }
        (self.pointer.x, self.pointer.y)
    }

    pub(super) fn step_alt_tab(&mut self, reverse: bool) -> Option<WindowId> {
        let len = self.windows.len();
        if len == 0 {
            self.alt_tab = None;
            return None;
        }
        if len == 1 {
            let id = self.windows[0].id;
            let _ = self.activate_window(id);
            self.alt_tab = Some(AltTabState {
                order: alloc::vec![id],
                index: 0,
                original: Some(id),
            });
            self.mark_full_dirty();
            return Some(id);
        }
        if self.alt_tab.is_none() {
            let order: Vec<WindowId> = self.windows.iter().rev().map(|w| w.id).collect();
            let original = self.active_window_id();
            self.alt_tab = Some(AltTabState {
                order,
                index: 0,
                original,
            });
        }
        let target_id = {
            let sw = self.alt_tab.as_mut()?;
            sw.order
                .retain(|id| self.windows.iter().any(|w| w.id == *id));
            if sw.order.is_empty() {
                return None;
            }
            let n = sw.order.len();
            sw.index = if reverse {
                (sw.index + n - 1) % n
            } else {
                (sw.index + 1) % n
            };
            sw.order[sw.index]
        };
        let _ = self.activate_window(target_id);
        self.mark_full_dirty();
        Some(target_id)
    }
}
