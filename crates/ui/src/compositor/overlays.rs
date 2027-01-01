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

use super::render::{
    draw_frosted_card, draw_frosted_card_clipped, draw_text_w, draw_vcentered,
    draw_vcentered_clipped,
};
use super::shell_theme::{ShellLayoutMode, dp};
use super::*;

impl Desktop {
    /// Returns the bounding rectangle of the Volume tray popup anchored to the Volume icon.
    pub fn volume_popup_rect(&self) -> Option<Rect> {
        let vol_btn = self.tray_icon_rect(2)?;
        let scale = self.chrome_scale_pct();
        let pop_w = dp(VOL_POPUP_W, scale);
        let pop_h = dp(VOL_POPUP_H, scale);
        let margin = dp(6, scale);
        let gap = dp(6, scale) as i32;
        let center_x = vol_btn.x + (vol_btn.w as i32 / 2);
        let max_x = self.surface.width().saturating_sub(pop_w + margin) as i32;
        let x = (center_x - (pop_w as i32 / 2)).clamp(margin as i32, max_x.max(margin as i32));
        let y = if self.shell_config.layout_mode == ShellLayoutMode::FloatingDock {
            let anchor_b = self.top_bar_rect().map_or(vol_btn.bottom(), |b| b.bottom());
            anchor_b.saturating_add(gap)
        } else {
            let anchor_y = self.dock_rect().map_or(vol_btn.y, |b| b.y);
            anchor_y
                .saturating_sub(pop_h as i32 + gap)
                .max(margin as i32)
        };
        Some(Rect::new(x, y, pop_w, pop_h))
    }

    /// Returns the clickable rectangle of `"vol_down"`, `"vol_mute"`, or `"vol_up"` inside the
    /// Volume tray popup.
    pub fn volume_popup_button_rect(&self, id: &str) -> Option<Rect> {
        let r = self.volume_popup_rect()?;
        let s = self.chrome_scale_pct();
        let (by, bh) = (r.y + dp(72, s) as i32, dp(30, s));
        match id {
            "vol_down" => Some(Rect::new(r.x + dp(12, s) as i32, by, dp(56, s), bh)),
            "vol_mute" => Some(Rect::new(r.x + dp(74, s) as i32, by, dp(64, s), bh)),
            "vol_up" => Some(Rect::new(r.x + dp(144, s) as i32, by, dp(56, s), bh)),
            _ => None,
        }
    }

    pub(super) fn active_tray_popup_rect(&self) -> Option<Rect> {
        match self.tray_popup {
            Some(TrayPopup::Volume) => self.volume_popup_rect(),
            Some(TrayPopup::Calendar) => self.calendar_popup_rect(),
            None => None,
        }
    }

    pub(super) fn active_tray_popup_visual_rect(&self) -> Option<Rect> {
        match self.tray_popup {
            Some(TrayPopup::Volume) => self.volume_popup_rect(),
            Some(TrayPopup::Calendar) => self.calendar_popup_visual_rect(),
            None => None,
        }
    }

    pub(super) fn hit_tray_popup_btn(&self, px: i32, py: i32) -> Option<u8> {
        match self.tray_popup {
            Some(TrayPopup::Volume) => {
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
            Some(TrayPopup::Calendar) => self.hit_calendar_popup_btn(px, py),
            None => None,
        }
    }

    pub(super) fn dismiss_tray_popup(&mut self) -> bool {
        self.hovered_tray_popup_btn = None;
        let vis_rect = self.active_tray_popup_visual_rect();
        let log_rect = self.active_tray_popup_rect();
        let _ = self.cancel_popover_spring(super::PopoverSpringKind::NotificationCenter);
        if let Some(rect) = vis_rect.or(log_rect) {
            self.tray_popup = None;
            let dirty = match (vis_rect, log_rect) {
                (Some(a), Some(b)) => a.union(b),
                _ => rect,
            };
            self.mark_shadowed_dirty(dirty, ShadowElevation::Floating);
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
        let s = self.chrome_scale_pct();
        let label = format!("{} × {}", win.bounds.w, win.bounds.h);
        let px = dp(13, s);
        let (lw, lh) =
            self.typography
                .measure_text_weighted(FontFamily::Sans, FontWeight::Bold, px, &label);
        let pw = lw
            .saturating_add(dp(24, s))
            .min(win.bounds.w.saturating_sub(dp(12, s)).max(dp(48, s)));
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
            .expand_bounds_scaled(pill, self.display_scale)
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
            .expand_bounds_scaled(pill, self.display_scale)
            .intersect(clip)
            .is_none()
        {
            return;
        }
        let s = self.chrome_scale_pct();
        let pal = self.shell_palette();
        let px = dp(13, s);
        draw_frosted_card_clipped(self, pill, dp(10, s), ShadowElevation::Card, clip);
        if pill.intersect(clip).is_none() {
            return;
        }
        let (lw, _) =
            self.typography
                .measure_text_weighted(FontFamily::Sans, FontWeight::Bold, px, &label);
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

    pub(super) fn snap_preview_bounds(&self) -> Option<Rect> {
        let target = if let Some(zone) = self.m92.top_snap_bar_hover {
            self.extended_snap_bounds(zone)
        } else {
            self.snap_bounds(self.snap_preview?)
        };
        target.intersect(self.surface.bounds())
    }

    pub(super) fn render_snap_preview(&mut self) {
        let clip = self.surface.bounds();
        self.render_snap_preview_clipped(clip);
    }

    pub(super) fn render_snap_preview_clipped(&mut self, clip: Rect) {
        if self.render_extended_snap_preview_clipped(clip) {
            return;
        }
        let Some(snap) = self.snap_preview else {
            return;
        };
        let target = self.snap_bounds(snap);
        let Some(clip) = clip.intersect(self.surface.bounds()) else {
            return;
        };
        if target.intersect(clip).is_none() {
            return;
        }
        let s = self.chrome_scale_pct();
        let pal = self.shell_palette();
        let r = dp(12, s);
        fill_rounded_rect_clipped(
            &mut self.surface,
            target,
            r,
            pal.accent.with_alpha(44),
            clip,
        );
        stroke_rounded_rect(&mut self.surface, target, r, dp(2, s), pal.accent, clip);

        let label = snap.label();
        let px = dp(13, s);
        let (lw, lh) =
            self.typography
                .measure_text_weighted(FontFamily::Sans, FontWeight::Medium, px, label);
        let pw = lw
            .saturating_add(dp(26, s))
            .min(target.w.saturating_sub(dp(8, s)));
        let ph = lh.saturating_add(dp(14, s));
        let pill = Rect::new(
            target.x + (target.w.saturating_sub(pw) / 2) as i32,
            target.y + (target.h.saturating_sub(ph) / 2) as i32,
            pw,
            ph,
        );
        if ShadowElevation::Floating
            .expand_bounds_scaled(pill, self.display_scale)
            .intersect(clip)
            .is_some()
        {
            draw_frosted_card_clipped(self, pill, dp(10, s), ShadowElevation::Floating, clip);
            draw_vcentered_clipped(
                self,
                pill,
                pill.x + (pill.w.saturating_sub(lw) / 2) as i32,
                FontWeight::Medium,
                px,
                pal.text_primary,
                label,
                clip,
            );
        }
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
        let s = self.chrome_scale_pct();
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
            stroke_rounded_rect(&mut self.surface, tb, dp(12, s), dp(3, s), pal.accent, clip);
        }
        let label = format!("Drop: {}", path.rsplit('/').next().unwrap_or(&path));
        let fpx = dp(12, s);
        let (lw, _) = self.typography.measure_text_weighted(
            FontFamily::Sans,
            FontWeight::Medium,
            fpx,
            &label,
        );
        let bw = lw.saturating_add(dp(22, s)).clamp(dp(84, s), dp(260, s));
        let bh = dp(26, s);
        let work = self.work_area();
        let margin = dp(4, s) as i32;
        let bx = (px + dp(14, s) as i32).clamp(
            work.x + margin,
            work.right()
                .saturating_sub(bw as i32 + margin)
                .max(work.x + margin),
        );
        let by = (py + dp(12, s) as i32).clamp(
            work.y + margin,
            work.bottom()
                .saturating_sub(bh as i32 + margin)
                .max(work.y + margin),
        );
        let rect = Rect::new(bx, by, bw, bh);
        draw_frosted_card(self, rect, dp(8, s), ShadowElevation::Card);
        fill_rounded_rect_clipped(
            &mut self.surface,
            Rect::new(
                bx + dp(3, s) as i32,
                by + dp(4, s) as i32,
                dp(3, s),
                bh.saturating_sub(dp(8, s)),
            ),
            dp(2, s),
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
        let s = self.chrome_scale_pct();
        let pal = self.shell_palette();
        let clip = self.surface.bounds();
        let work = self.work_area();
        let (hud_w, row_h, hdr_h) = (
            dp(468, s).min(work.w.saturating_sub(dp(24, s))),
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
                rect.x + dp(8, s) as i32,
                ry,
                hud_w.saturating_sub(dp(16, s)),
                row_h.saturating_sub(dp(4, s)),
            );
            let is_sel = Some(wid) == selected_id;
            let row_bg = if is_sel {
                pal.accent_subtle
            } else {
                pal.capsule_bg
            };
            fill_rounded_rect_clipped(&mut self.surface, rr, row_r, row_bg, clip);
            if is_sel {
                stroke_rounded_rect(&mut self.surface, rr, row_r, dp(1, s), pal.accent, clip);
            }
            let thumb = Rect::new(
                rr.x + dp(8, s) as i32,
                rr.y + dp(4, s) as i32,
                dp(44, s),
                rr.h.saturating_sub(dp(8, s)),
            );
            super::render::draw_window_thumbnail(self, pos, thumb, dp(4, s), &pal);
            if is_sel {
                stroke_rounded_rect(
                    &mut self.surface,
                    thumb,
                    dp(4, s),
                    dp(1, s),
                    pal.accent,
                    clip,
                );
            }
            let wsb = Rect::new(
                thumb.right() + dp(8, s) as i32,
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
            let (ww, _) = self.typography.measure_text_weighted(
                FontFamily::Sans,
                FontWeight::Bold,
                ws_px,
                &ws_lbl,
            );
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

            let text_x = wsb.right() + dp(8, s) as i32;
            let tclip = Rect::new(
                text_x,
                rr.y,
                (rr.right() - text_x).saturating_sub(dp(6, s) as i32).max(0) as u32,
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
            .expand_bounds_scaled(menu.rect, self.display_scale)
            .intersect(clip)
            .is_none()
        {
            return;
        }
        let s = menu.scale_pct;
        let pal = self.shell_palette();
        let font_px = dp(DEFAULT_UI_FONT_PX, s);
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
                Rect::new(
                    ir.x + dp(4, s) as i32,
                    ir.y + dp(7, s) as i32,
                    dp(3, s),
                    ir.h.saturating_sub(dp(14, s)).max(dp(4, s)),
                ),
                dp(1, s),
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
                ir.x + dp(13, s) as i32,
                w,
                font_px,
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
        let s = self.chrome_scale_pct();
        let work = self.work_area();
        let (cw, ch) = (
            dp(348, s).min(self.surface.width().saturating_sub(dp(24, s))),
            dp(56, s),
        );
        if cw < dp(80, s) {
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
                let expanded =
                    ShadowElevation::Floating.expand_bounds_scaled(rect, self.display_scale);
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
        let s = self.chrome_scale_pct();
        let pal = self.shell_palette();
        let notifs: Vec<(Rect, String, String)> = self
            .notifications
            .iter()
            .enumerate()
            .filter_map(|(idx, n)| {
                let rect = self.notification_rect_at(idx)?;
                ShadowElevation::Floating
                    .expand_bounds_scaled(rect, self.display_scale)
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
                Rect::new(
                    rect.x + dp(4, s) as i32,
                    rect.y + dp(8, s) as i32,
                    dp(3, s),
                    rect.h.saturating_sub(dp(16, s)),
                ),
                dp(2, s),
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
            .expand_bounds_scaled(rect, self.display_scale)
            .intersect(clip)
            .is_none()
        {
            return;
        }
        let s = self.chrome_scale_pct();
        let font_px = dp(DEFAULT_UI_FONT_PX, s);
        let pad_x = dp(12, s);
        let pad_y = dp(10, s);
        let pal = self.shell_palette();
        draw_frosted_card_clipped(self, rect, dp(14, s), ShadowElevation::Floating, clip);
        let Some(vis_rect) = rect.intersect(clip) else {
            return;
        };
        draw_text_w(
            &mut self.surface,
            &mut self.typography,
            FontWeight::Bold,
            font_px,
            rect.x + pad_x as i32,
            rect.y + pad_y as i32,
            pal.text_primary,
            "Audio Volume",
            Some(vis_rect),
        );
        let pct_str = if self.volume_pct == 0 {
            String::from("MUTED")
        } else {
            format!("{}%", self.volume_pct)
        };
        let (pw, _) = self.typography.measure_text_weighted(
            FontFamily::Sans,
            FontWeight::Bold,
            font_px,
            &pct_str,
        );
        draw_text_w(
            &mut self.surface,
            &mut self.typography,
            FontWeight::Bold,
            font_px,
            rect.right() - pw as i32 - pad_x as i32,
            rect.y + pad_y as i32,
            if self.volume_pct == 0 {
                pal.danger
            } else {
                pal.success
            },
            &pct_str,
            Some(vis_rect),
        );
        let track = Rect::new(
            rect.x + pad_x as i32,
            rect.y + dp(38, s) as i32,
            rect.w.saturating_sub(pad_x * 2),
            dp(16, s),
        );
        let tr = dp(8, s);
        let bw = dp(1, s);
        fill_rounded_rect_clipped(&mut self.surface, track, tr, pal.capsule_bg, clip);
        stroke_rounded_rect(&mut self.surface, track, tr, bw, pal.border_inactive, clip);
        let fw = ((track.w.saturating_sub(bw * 2)) * u32::from(self.volume_pct)) / 100;
        if fw > 0 {
            let fc = if self.volume_pct >= 70 {
                pal.success
            } else {
                pal.accent
            };
            fill_rounded_rect_clipped(
                &mut self.surface,
                Rect::new(
                    track.x + bw as i32,
                    track.y + bw as i32,
                    fw,
                    track.h.saturating_sub(bw * 2),
                ),
                dp(7, s),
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
                fill_rounded_rect_clipped(&mut self.surface, br, dp(8, s), fill, clip);
                let fg = if hov || is_acc || muted_btn {
                    Color::WHITE
                } else {
                    pal.text_primary
                };
                let (lw, _) = self.typography.measure_text_weighted(
                    FontFamily::Sans,
                    FontWeight::Medium,
                    font_px,
                    label,
                );
                draw_vcentered_clipped(
                    self,
                    br,
                    br.x + (br.w.saturating_sub(lw) / 2) as i32,
                    FontWeight::Medium,
                    font_px,
                    fg,
                    label,
                    clip,
                );
            }
        }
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
            125 => label.push_str(" 1.25x"),
            150 => label.push_str(" 1.5x"),
            200 => label.push_str(" 2x"),
            _ => {}
        }
        let s = self.chrome_scale_pct();
        let fpx = dp(DEFAULT_UI_FONT_PX, s);
        let pill_h = dp(A11Y_PILL_H, s);
        let pw = self
            .typography
            .measure_text(FontFamily::Sans, fpx, &label)
            .0
            + dp(20, s);
        let work = self.work_area();
        let y = if let Some(last) = self
            .notifications
            .len()
            .checked_sub(1)
            .and_then(|idx| self.notification_rect_at(idx))
        {
            last.bottom() + dp(8, s) as i32
        } else {
            work.y + dp(8, s) as i32
        };
        if pw + dp(24, s) > self.surface.width()
            || y + pill_h as i32 + dp(4, s) as i32 > work.bottom()
        {
            return;
        }
        let rect = Rect::new(
            (self.surface.width() - pw - dp(12, s)) as i32,
            y,
            pw,
            pill_h,
        );
        self.surface.fill_rect(rect, HC_DESKTOP_BG);
        self.surface
            .draw_rect_outline(rect, dp(2, s), HC_STATUS_BORDER);
        draw_vcentered(
            self,
            rect,
            rect.x + dp(10, s) as i32,
            FontWeight::Regular,
            fpx,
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
        let s = self.chrome_scale_pct();
        let hdr_h = dp(MAG_HEADER_H, s).min(lens.h.saturating_sub(8));
        let (cx, cy) = self.magnifier_focus_center();
        let (vp_w, vp_h) = (lens.w - 4, lens.h - 4 - hdr_h);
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
            lens.y + 2 + hdr_h as i32,
            vp_w,
            vp_h,
            &sampled,
            Some(lens),
        );
        let hdr = Rect::new(lens.x + 2, lens.y + 2, lens.w - 4, hdr_h);
        self.surface.fill_rect(hdr, HC_DESKTOP_BG);
        let p = self.a11y.magnifier_pct;
        let lbl = format!("MAG {}.{}x", p / 100, (p % 100) / 10);
        draw_vcentered(
            self,
            hdr,
            hdr.x + dp(6, s) as i32,
            FontWeight::Regular,
            dp(DEFAULT_UI_FONT_PX, s),
            HC_MAG_BORDER,
            &lbl,
        );
        self.surface.draw_rect_outline(lens, 2, HC_MAG_BORDER);
    }

    fn magnifier_focus_center(&self) -> (i32, i32) {
        if let Some(win) = self.active_window_id().and_then(|id| self.window(id))
            && let Some(node) = win.tree.focused_node().and_then(|id| win.tree.get(id))
            && !node.bounds.is_empty()
        {
            let c = self.window_client_rect(win);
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
