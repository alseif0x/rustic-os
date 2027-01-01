// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 Mission Control Overview (`Super+Tab`, standalone `Super` tap, or Top Bar
//! `HexLogo`): blurred translucent backdrop, 4 workspace thumbnail strip with drag-to-workspace
//! support, and auto-arranged grid of live scaled window thumbnails with Forge Capsule close (`M92`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::color::Color;
use crate::draw::{fill_rounded_rect_clipped, stroke_rounded_rect};
use crate::glyph_atlas::{FontFamily, FontWeight};
use crate::icons::IconId;
use crate::semantic::WindowId;
use crate::shadow::ShadowElevation;
use crate::surface::Rect;

use super::render::{draw_frosted_card, draw_vcentered, draw_window_thumbnail};
use super::shell_bar_draw::draw_centered_icon;
use super::shell_theme::{ShellPalette, dp};
use super::{
    Desktop, DesktopOutcome, OverviewDragState, ShellOverlayKind, WIN_FLAG_OVERLAY,
    WORKSPACE_COUNT, WindowChrome,
};

const DRAG_THRESHOLD_PX: i32 = 8;

struct OverviewCard {
    win_id: WindowId,
    card: Rect,
    thumb: Rect,
    title_bar: Rect,
    close_btn: Rect,
}

impl Desktop {
    fn overview_workspace_rects(&self) -> [Rect; WORKSPACE_COUNT as usize] {
        let mut rects = [Rect::default(); WORKSPACE_COUNT as usize];
        if self.m92.active_overlay != ShellOverlayKind::MissionControl {
            return rects;
        }
        let s = self.chrome_scale_pct();
        let work = self.work_area();
        let pad_x = dp(24, s);
        let gap = dp(12, s);
        let avail_w = work.w.saturating_sub(pad_x * 2).max(dp(160, s));
        let card_w = dp(156, s).min(avail_w.saturating_sub(gap * 3) / 4);
        let card_h = dp(76, s).min(work.h / 4).max(dp(40, s));
        let strip_w = card_w * 4 + gap * 3;
        let sx = work.x + (work.w.saturating_sub(strip_w) / 2) as i32;
        let sy = work.y + dp(24, s) as i32;
        for (i, slot) in rects.iter_mut().enumerate() {
            *slot = Rect::new(sx + (i as i32) * (card_w + gap) as i32, sy, card_w, card_h);
        }
        rects
    }

    /// Returns the bounding rectangle of workspace thumbnail card `ws` (`0..4`) in Mission Control.
    pub fn overview_workspace_rect(&self, ws: u8) -> Option<Rect> {
        if self.m92.active_overlay != ShellOverlayKind::MissionControl || ws >= WORKSPACE_COUNT {
            return None;
        }
        let r = self.overview_workspace_rects()[ws as usize];
        (!r.is_empty()).then_some(r)
    }

    fn overview_window_cards(&self) -> Vec<OverviewCard> {
        if self.m92.active_overlay != ShellOverlayKind::MissionControl {
            return Vec::new();
        }
        let mut ids: Vec<WindowId> = self
            .windows
            .iter()
            .filter(|w| {
                w.visible
                    && w.workspace == self.active_workspace
                    && (w.flags & WIN_FLAG_OVERLAY) == 0
            })
            .map(|w| w.id)
            .collect();
        if ids.is_empty() {
            return Vec::new();
        }
        ids.sort_unstable();

        let s = self.chrome_scale_pct();
        let work = self.work_area();
        let ws_rects = self.overview_workspace_rects();
        let grid_top = ws_rects[0].bottom() + dp(22, s) as i32;
        let margin_x = dp(32, s);
        let margin_b = dp(24, s);
        let grid_w = work.w.saturating_sub(margin_x * 2).max(dp(120, s));
        let grid_h = work
            .bottom()
            .saturating_sub(grid_top + margin_b as i32)
            .max(dp(80, s) as i32) as u32;
        let gap = dp(18, s);

        let n = ids.len();
        let cols = if n <= 1 {
            1
        } else if n <= 4 {
            2
        } else if n <= 9 {
            3
        } else {
            4
        };
        let rows = n.div_ceil(cols);
        let max_cell_w = grid_w.saturating_sub(gap * (cols as u32 - 1)) / cols as u32;
        let max_cell_h = grid_h.saturating_sub(gap * (rows as u32 - 1)) / rows as u32;
        let cell_w = max_cell_w.min(dp(440, s)).max(dp(120, s).min(max_cell_w));
        let cell_h = max_cell_h.min(dp(300, s)).max(dp(90, s).min(max_cell_h));

        let total_h = (rows as u32) * cell_h + (rows as u32 - 1) * gap;
        let start_y = grid_top + (grid_h.saturating_sub(total_h) / 2) as i32;
        let title_h = dp(26, s).min(cell_h / 3);
        let cap_w = dp(24, s);
        let cap_h = dp(20, s).min(title_h.saturating_sub(dp(4, s)).max(dp(12, s)));
        let pad = dp(6, s);

        let mut cards = Vec::with_capacity(n);
        for (i, wid) in ids.into_iter().enumerate() {
            let row = i / cols;
            let col = i % cols;
            let row_items = if row + 1 == rows {
                n - row * cols
            } else {
                cols
            };
            let row_w = (row_items as u32) * cell_w + (row_items as u32 - 1) * gap;
            let row_x = work.x + (work.w.saturating_sub(row_w) / 2) as i32;
            let cx = row_x + (col as u32 * (cell_w + gap)) as i32;
            let cy = start_y + (row as u32 * (cell_h + gap)) as i32;
            let card = Rect::new(cx, cy, cell_w, cell_h);
            let title_bar = Rect::new(card.x, card.y, card.w, title_h);
            let thumb = Rect::new(
                card.x + pad as i32,
                title_bar.bottom() + dp(2, s) as i32,
                card.w.saturating_sub(pad * 2),
                card.h.saturating_sub(title_h + pad + dp(2, s)),
            );
            let close_btn = Rect::new(
                title_bar.right() - (cap_w + dp(6, s)) as i32,
                title_bar.y + (title_bar.h.saturating_sub(cap_h) / 2) as i32,
                cap_w,
                cap_h,
            );
            cards.push(OverviewCard {
                win_id: wid,
                card,
                thumb,
                title_bar,
                close_btn,
            });
        }
        cards
    }

    /// Returns the bounding rectangle of window `id`'s thumbnail card in Mission Control.
    pub fn overview_window_rect(&self, id: WindowId) -> Option<Rect> {
        self.overview_window_cards()
            .into_iter()
            .find(|c| c.win_id == id)
            .map(|c| c.card)
    }

    /// Returns the Forge Capsule `×` close button rectangle for window `id` in Mission Control.
    pub fn overview_window_close_rect(&self, id: WindowId) -> Option<Rect> {
        self.overview_window_cards()
            .into_iter()
            .find(|c| c.win_id == id)
            .map(|c| c.close_btn)
    }

    fn overview_drag_is_active(&self) -> bool {
        if let Some(d) = self.m92.overview_drag {
            let thresh = dp(DRAG_THRESHOLD_PX as u32, self.chrome_scale_pct()) as i32;
            (self.pointer.x - d.start_x).abs() >= thresh
                || (self.pointer.y - d.start_y).abs() >= thresh
        } else {
            false
        }
    }

    pub(super) fn render_mission_control(&mut self) {
        if self.m92.active_overlay != ShellOverlayKind::MissionControl {
            return;
        }
        let s = self.chrome_scale_pct();
        let pal = self.shell_palette();
        let full = self.surface.bounds();
        let scrim = if pal.is_light() {
            Color::rgba(235, 240, 248, 196)
        } else {
            Color::rgba(8, 10, 14, 180)
        };

        if self.a11y.high_contrast {
            self.surface.clear(pal.canvas_bg);
        } else if let Some(ref blur) = self.wallpaper_blur {
            blur.blit_glass_region(
                &mut self.surface,
                full,
                [0; 4],
                scrim,
                Color::TRANSPARENT,
                full,
            );
        } else {
            self.surface.fill_rect(full, scrim);
        }

        let (px, py) = (self.pointer.x, self.pointer.y);
        let dragging = self.overview_drag_is_active();
        let ws_rects = self.overview_workspace_rects();

        // 1. Top strip of 4 workspace thumbnail cards.
        for (ws_idx, rect) in ws_rects.into_iter().enumerate() {
            if rect.is_empty() {
                continue;
            }
            let ws = ws_idx as u8;
            let active = ws == self.active_workspace;
            let drop_hov = dragging && rect.contains_point(px, py);
            let card_hov = !dragging && rect.contains_point(px, py);
            self.render_workspace_card(ws, rect, active, drop_hov, card_hov, &pal);
        }

        // 2. Auto-arranged grid of live scaled window thumbnails.
        let cards = self.overview_window_cards();
        if cards.is_empty() {
            let work = self.work_area();
            let msg = format!("No open windows on Workspace {}", self.active_workspace + 1);
            let fpx = dp(13, s);
            let (mw, _) = self.typography.measure_text_weighted(
                FontFamily::Sans,
                FontWeight::Medium,
                fpx,
                &msg,
            );
            let pw = (mw + dp(32, s)).min(work.w.saturating_sub(dp(24, s)));
            let ph = dp(38, s);
            let pill = Rect::new(
                work.x + (work.w.saturating_sub(pw) / 2) as i32,
                work.y + (work.h.saturating_sub(ph) / 2) as i32,
                pw,
                ph,
            );
            draw_frosted_card(self, pill, dp(12, s), ShadowElevation::Floating);
            draw_vcentered(
                self,
                pill,
                pill.x + dp(16, s) as i32,
                FontWeight::Medium,
                fpx,
                pal.text_secondary,
                &msg,
            );
        } else {
            for c in cards {
                self.render_overview_window_card(&c, &pal);
            }
        }

        // 3. Floating drag ghost when dragging a window card toward a workspace card.
        if dragging && let Some(drag) = self.m92.overview_drag {
            let gw = dp(132, s);
            let gh = dp(82, s);
            let gx = (px - gw as i32 / 2).clamp(0, self.width().saturating_sub(gw) as i32);
            let gy = (py - gh as i32 / 2).clamp(0, self.height().saturating_sub(gh) as i32);
            let ghost = Rect::new(gx, gy, gw, gh);
            draw_frosted_card(self, ghost, dp(10, s), ShadowElevation::Floating);
            if let Some(pos) = self.windows.iter().position(|w| w.id == drag.win_id) {
                let inset = dp(4, s);
                let inner = Rect::new(
                    ghost.x + inset as i32,
                    ghost.y + inset as i32,
                    ghost.w.saturating_sub(inset * 2),
                    ghost.h.saturating_sub(inset * 2),
                );
                draw_window_thumbnail(self, pos, inner, dp(6, s), &pal);
            }
            stroke_rounded_rect(
                &mut self.surface,
                ghost,
                dp(10, s),
                dp(2, s),
                pal.accent,
                full,
            );
        }
    }

    fn render_workspace_card(
        &mut self,
        ws: u8,
        rect: Rect,
        active: bool,
        drop_hov: bool,
        hovered: bool,
        pal: &ShellPalette,
    ) {
        let s = self.chrome_scale_pct();
        let clip = self.surface.bounds();
        let r = dp(10, s);
        let bg = if drop_hov {
            pal.accent_subtle
        } else if active {
            pal.title_active
        } else if hovered {
            pal.capsule_hover
        } else {
            pal.glass_tint
        };
        fill_rounded_rect_clipped(&mut self.surface, rect, r, bg, clip);

        // Mini schematic preview of windows living on this workspace.
        let pad = dp(6, s);
        let lbl_h = dp(18, s);
        let preview = Rect::new(
            rect.x + pad as i32,
            rect.y + pad as i32,
            rect.w.saturating_sub(pad * 2),
            rect.h.saturating_sub(pad * 2 + lbl_h + dp(2, s)),
        );
        if !preview.is_empty() {
            fill_rounded_rect_clipped(
                &mut self.surface,
                preview,
                dp(4, s),
                pal.canvas_bg.with_alpha(170),
                clip,
            );
            let dw = self.width().max(1);
            let dh = self.height().max(1);
            let min_mw = dp(6, s);
            let min_mh = dp(4, s);
            let mini_rects: Vec<Rect> = self
                .windows
                .iter()
                .filter(|w| w.visible && w.workspace == ws && (w.flags & WIN_FLAG_OVERLAY) == 0)
                .map(|w| {
                    let mx = preview.x + ((w.bounds.x.max(0) as u32 * preview.w) / dw) as i32;
                    let my = preview.y + ((w.bounds.y.max(0) as u32 * preview.h) / dh) as i32;
                    let mw = ((w.bounds.w * preview.w) / dw).max(min_mw).min(preview.w);
                    let mh = ((w.bounds.h * preview.h) / dh).max(min_mh).min(preview.h);
                    Rect::new(mx, my, mw, mh)
                })
                .collect();
            for mr in mini_rects {
                if let Some(vis) = mr.intersect(preview) {
                    fill_rounded_rect_clipped(
                        &mut self.surface,
                        vis,
                        dp(2, s),
                        if active {
                            pal.accent.with_alpha(180)
                        } else {
                            pal.text_secondary.with_alpha(140)
                        },
                        clip,
                    );
                }
            }
        }

        let win_count = self
            .windows
            .iter()
            .filter(|w| w.visible && w.workspace == ws && (w.flags & WIN_FLAG_OVERLAY) == 0)
            .count();
        let lbl = match self.workspace_owner_label(ws as usize) {
            Some(owner) => format!("WS {} {owner} ({win_count})", ws + 1),
            None => format!("WS {} ({win_count})", ws + 1),
        };
        let lbl_pad_x = dp(8, s);
        let lbl_r = Rect::new(
            rect.x + lbl_pad_x as i32,
            rect.bottom() - (lbl_h + dp(4, s)) as i32,
            rect.w.saturating_sub(lbl_pad_x * 2),
            lbl_h,
        );
        draw_vcentered(
            self,
            lbl_r,
            lbl_r.x,
            if active || drop_hov {
                FontWeight::Bold
            } else {
                FontWeight::Medium
            },
            dp(11, s),
            if active || drop_hov {
                pal.accent
            } else {
                pal.text_primary
            },
            &lbl,
        );

        let bw = if active || drop_hov {
            dp(2, s)
        } else {
            dp(1, s)
        };
        let bc = if active || drop_hov {
            pal.accent
        } else if hovered {
            pal.border_active
        } else {
            pal.glass_border
        };
        stroke_rounded_rect(&mut self.surface, rect, r, bw, bc, clip);
    }

    fn render_overview_window_card(&mut self, c: &OverviewCard, pal: &ShellPalette) {
        let Some(pos) = self.windows.iter().position(|w| w.id == c.win_id) else {
            return;
        };
        let title = self.windows[pos].title.clone();
        let is_active = self.windows[pos].active;
        let is_hov = self.m92.overview_hover_win == Some(c.win_id)
            || c.card.contains_point(self.pointer.x, self.pointer.y);
        let s = self.chrome_scale_pct();
        let clip = self.surface.bounds();
        let r = dp(12, s);

        draw_frosted_card(self, c.card, r, ShadowElevation::Card);
        if !c.thumb.is_empty() {
            draw_window_thumbnail(self, pos, c.thumb, dp(7, s), pal);
            // Crisp bottom title badge pill on each thumbnail for instant visual scanability.
            if c.thumb.h >= dp(48, s) && c.thumb.w >= dp(64, s) {
                let badge_fpx = dp(11, s);
                let badge_weight = if is_hov || is_active {
                    FontWeight::Bold
                } else {
                    FontWeight::Medium
                };
                let (tw, _) = self.typography.measure_text_weighted(
                    FontFamily::Sans,
                    badge_weight,
                    badge_fpx,
                    &title,
                );
                let max_bw = c.thumb.w.saturating_sub(dp(16, s));
                let bw = (tw + dp(18, s)).min(max_bw);
                let bh = dp(22, s);
                let badge_r = Rect::new(
                    c.thumb.x + (c.thumb.w.saturating_sub(bw) / 2) as i32,
                    c.thumb.bottom() - (bh + dp(8, s)) as i32,
                    bw,
                    bh,
                );
                let badge_bg = if pal.is_light() {
                    Color::rgba(255, 255, 255, 224)
                } else {
                    Color::rgba(14, 17, 24, 214)
                };
                fill_rounded_rect_clipped(&mut self.surface, badge_r, bh / 2, badge_bg, clip);
                stroke_rounded_rect(
                    &mut self.surface,
                    badge_r,
                    bh / 2,
                    dp(1, s),
                    if is_hov { pal.accent } else { pal.glass_border },
                    clip,
                );
                let pad_x = dp(9, s);
                let inner_w = badge_r.w.saturating_sub(pad_x * 2);
                let tx = if tw <= inner_w {
                    badge_r.x + (badge_r.w.saturating_sub(tw) / 2) as i32
                } else {
                    badge_r.x + pad_x as i32
                };
                draw_vcentered(
                    self,
                    Rect::new(badge_r.x + pad_x as i32, badge_r.y, inner_w, badge_r.h),
                    tx,
                    badge_weight,
                    badge_fpx,
                    pal.text_primary,
                    &title,
                );
            }
        }

        // Title bar icon + window title.
        let icon_sz = dp(14, s);
        let icon = WindowChrome::app_icon_for_title(&title);
        draw_centered_icon(
            self,
            Rect::new(
                c.title_bar.x + dp(8, s) as i32,
                c.title_bar.y,
                icon_sz,
                c.title_bar.h,
            ),
            icon,
            icon_sz,
            if is_hov || is_active {
                pal.accent
            } else {
                pal.text_secondary
            },
        );
        let tx = c.title_bar.x + dp(26, s) as i32;
        let tw = c.close_btn.x.saturating_sub(tx + dp(6, s) as i32).max(0) as u32;
        draw_vcentered(
            self,
            Rect::new(tx, c.title_bar.y, tw, c.title_bar.h),
            tx,
            if is_hov || is_active {
                FontWeight::Bold
            } else {
                FontWeight::Medium
            },
            dp(12, s),
            pal.text_primary,
            &title,
        );

        // Hover Proposal A Forge Capsule `×` close button (ZERO macOS dots!).
        if is_hov {
            let close_hov = c.close_btn.contains_point(self.pointer.x, self.pointer.y);
            let cap_bg = if close_hov {
                pal.capsule_close_hover
            } else {
                pal.capsule_bg
            };
            let cap_fg = if close_hov {
                Color::WHITE
            } else {
                pal.text_secondary
            };
            fill_rounded_rect_clipped(
                &mut self.surface,
                c.close_btn,
                dp(WindowChrome::V5_CAPSULE_RADIUS, s),
                cap_bg,
                clip,
            );
            draw_centered_icon(self, c.close_btn, IconId::Close, dp(12, s), cap_fg);
        }

        let border_c = if is_hov {
            pal.accent
        } else if is_active {
            pal.border_active
        } else {
            pal.glass_border
        };
        stroke_rounded_rect(
            &mut self.surface,
            c.card,
            r,
            if is_hov { dp(2, s) } else { dp(1, s) },
            border_c,
            clip,
        );
    }

    pub(super) fn handle_mission_control_down(
        &mut self,
        px: i32,
        py: i32,
        outcomes: &mut Vec<DesktopOutcome>,
    ) -> bool {
        if self.m92.active_overlay != ShellOverlayKind::MissionControl {
            return false;
        }
        // 1. Workspace thumbnail strip clicks.
        let ws_rects = self.overview_workspace_rects();
        for (ws_idx, r) in ws_rects.into_iter().enumerate() {
            if r.contains_point(px, py) {
                let ws = ws_idx as u8;
                if ws == self.active_workspace {
                    self.set_shell_overlay(ShellOverlayKind::None);
                } else if self.switch_workspace(ws)
                    && let Some(aid) = self.active_window_id()
                {
                    outcomes.push(DesktopOutcome::WindowActivated(aid));
                }
                return true;
            }
        }
        // 2. Window card Forge Capsule `×` close or card press (click/drag start).
        for c in self.overview_window_cards() {
            if c.close_btn.contains_point(px, py) {
                self.request_user_close(c.win_id, outcomes);
                self.mark_full_dirty();
                return true;
            }
            if c.card.contains_point(px, py) {
                self.m92.overview_drag = Some(OverviewDragState {
                    win_id: c.win_id,
                    start_x: px,
                    start_y: py,
                });
                self.m92.overview_hover_win = Some(c.win_id);
                self.mark_full_dirty();
                return true;
            }
        }
        // 3. Empty backdrop click closes Mission Control.
        self.set_shell_overlay(ShellOverlayKind::None);
        true
    }

    pub(super) fn handle_mission_control_move(&mut self, px: i32, py: i32) -> bool {
        if self.m92.active_overlay != ShellOverlayKind::MissionControl {
            return false;
        }
        if self.m92.overview_drag.is_some() {
            self.mark_full_dirty();
            return true;
        }
        let next_hov = self
            .overview_window_cards()
            .into_iter()
            .find(|c| c.card.contains_point(px, py))
            .map(|c| c.win_id);
        if next_hov != self.m92.overview_hover_win {
            self.m92.overview_hover_win = next_hov;
            self.mark_full_dirty();
        } else if next_hov.is_some() {
            self.mark_full_dirty();
        }
        true
    }

    pub(super) fn handle_mission_control_up(
        &mut self,
        px: i32,
        py: i32,
        outcomes: &mut Vec<DesktopOutcome>,
    ) -> bool {
        if self.m92.active_overlay != ShellOverlayKind::MissionControl {
            return false;
        }
        let Some(drag) = self.m92.overview_drag.take() else {
            return false;
        };
        let thresh = dp(DRAG_THRESHOLD_PX as u32, self.chrome_scale_pct()) as i32;
        let dragged = (px - drag.start_x).abs() >= thresh || (py - drag.start_y).abs() >= thresh;
        if dragged {
            let ws_rects = self.overview_workspace_rects();
            for (ws_idx, r) in ws_rects.into_iter().enumerate() {
                if r.contains_point(px, py) {
                    let _ = self.move_window_to_workspace(drag.win_id, ws_idx as u8);
                    self.mark_full_dirty();
                    return true;
                }
            }
            self.mark_full_dirty();
            return true;
        }
        // Simple click on window card activates it and exits Mission Control.
        if self.activate_window(drag.win_id).is_ok() {
            outcomes.push(DesktopOutcome::WindowActivated(drag.win_id));
        }
        self.set_shell_overlay(ShellOverlayKind::None);
        true
    }

    /// Tags virtual desktop `desktop_idx` (`0..WORKSPACE_COUNT`) with a Space ID and owner label
    /// for Mission Control display (presentation only; OS Spaces and RBus enforce isolation).
    pub fn set_desktop_space_owner(
        &mut self,
        desktop_idx: usize,
        space_id: u32,
        label: &str,
    ) -> bool {
        if desktop_idx >= WORKSPACE_COUNT as usize {
            return false;
        }
        let clean: String = label
            .chars()
            .filter(|&c| !matches!(c, '\r' | '\n' | '\0'))
            .take(24)
            .collect();
        let trimmed = clean.trim();
        self.m92.workspace_space_owners[desktop_idx] = if trimmed.is_empty() {
            None
        } else {
            Some((space_id, String::from(trimmed)))
        };
        if self.m92.active_overlay == ShellOverlayKind::MissionControl {
            self.mark_full_dirty();
        }
        true
    }

    /// Returns the formatted Space/owner badge for virtual desktop `desktop_idx`, if tagged.
    pub fn workspace_owner_label(&self, desktop_idx: usize) -> Option<String> {
        let (space_id, label) = self.m92.workspace_space_owners.get(desktop_idx)?.as_ref()?;
        Some(format!("S{space_id}:{label}"))
    }

    /// Returns the raw `(space_id, owner_label)` tag for virtual desktop `desktop_idx`, if tagged.
    pub fn desktop_space_owner(&self, desktop_idx: usize) -> Option<(u32, &str)> {
        let (space_id, label) = self.m92.workspace_space_owners.get(desktop_idx)?.as_ref()?;
        Some((*space_id, label.as_str()))
    }
}
