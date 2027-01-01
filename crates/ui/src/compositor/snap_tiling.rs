// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 intelligent snapping, Top-Edge Snap Bar, Snap Layouts Picker (`Super+Z` /
//! right-click Maximize capsule), Snap Assist, Shared Divider Paired Resize, and Per-Workspace
//! Master-Stack Auto-Tiling (`Super+T`) (`M92`).

use alloc::vec::Vec;

use crate::draw::{fill_rounded_rect_clipped, stroke_rounded_rect};
use crate::glyph_atlas::{FontFamily, FontWeight};
use crate::icons::IconId;
use crate::semantic::WindowId;
use crate::shadow::ShadowElevation;
use crate::surface::Rect;

use super::render::{
    draw_frosted_card, draw_frosted_card_clipped, draw_vcentered, draw_vcentered_clipped,
    draw_window_thumbnail,
};
use super::shell_bar_draw::draw_centered_icon;
use super::shell_theme::{ShellPalette, dp};
use super::{
    Desktop, DesktopOutcome, ExtendedSnapZone, ResizeEdge, ShellOverlayKind, SnapAssistState,
    UiError, WIN_FLAG_FULLSCREEN, WIN_FLAG_OVERLAY, WindowSnap,
};

const SEAM_SNAP_TOLERANCE_PX: i32 = 8;
const SNAP_ASSIST_MAX_CANDIDATES: usize = 6;

#[derive(Clone, Copy)]
struct ZoneSlot {
    zone: ExtendedSnapZone,
    rect: Rect,
}

fn template_slots(template_idx: usize, card: Rect, gap: u32) -> Vec<ZoneSlot> {
    let g = gap.min(card.w / 4).min(card.h / 4);
    let mut out = Vec::with_capacity(4);
    match template_idx {
        // 50 / 50
        0 => {
            let lw = card.w.saturating_sub(g) / 2;
            let rw = card.w.saturating_sub(g).saturating_sub(lw);
            out.push(ZoneSlot {
                zone: ExtendedSnapZone::Left50,
                rect: Rect::new(card.x, card.y, lw, card.h),
            });
            out.push(ZoneSlot {
                zone: ExtendedSnapZone::Right50,
                rect: Rect::new(card.x + (lw + g) as i32, card.y, rw, card.h),
            });
        }
        // 65 / 35
        1 => {
            let avail = card.w.saturating_sub(g);
            let lw = ((avail * 65) / 100).max(1);
            let rw = avail.saturating_sub(lw).max(1);
            out.push(ZoneSlot {
                zone: ExtendedSnapZone::Left65,
                rect: Rect::new(card.x, card.y, lw, card.h),
            });
            out.push(ZoneSlot {
                zone: ExtendedSnapZone::Right35,
                rect: Rect::new(card.x + (lw + g) as i32, card.y, rw, card.h),
            });
        }
        // 3 columns
        2 => {
            let avail = card.w.saturating_sub(g * 2);
            let tw = (avail / 3).max(1);
            let tw3 = avail.saturating_sub(tw * 2).max(1);
            out.push(ZoneSlot {
                zone: ExtendedSnapZone::ThirdLeft,
                rect: Rect::new(card.x, card.y, tw, card.h),
            });
            out.push(ZoneSlot {
                zone: ExtendedSnapZone::ThirdCenter,
                rect: Rect::new(card.x + (tw + g) as i32, card.y, tw, card.h),
            });
            out.push(ZoneSlot {
                zone: ExtendedSnapZone::ThirdRight,
                rect: Rect::new(card.x + ((tw + g) * 2) as i32, card.y, tw3, card.h),
            });
        }
        // 2x2 quadrants
        _ => {
            let lw = card.w.saturating_sub(g) / 2;
            let rw = card.w.saturating_sub(g).saturating_sub(lw);
            let th = card.h.saturating_sub(g) / 2;
            let bh = card.h.saturating_sub(g).saturating_sub(th);
            out.push(ZoneSlot {
                zone: ExtendedSnapZone::TopLeft,
                rect: Rect::new(card.x, card.y, lw, th),
            });
            out.push(ZoneSlot {
                zone: ExtendedSnapZone::TopRight,
                rect: Rect::new(card.x + (lw + g) as i32, card.y, rw, th),
            });
            out.push(ZoneSlot {
                zone: ExtendedSnapZone::BottomLeft,
                rect: Rect::new(card.x, card.y + (th + g) as i32, lw, bh),
            });
            out.push(ZoneSlot {
                zone: ExtendedSnapZone::BottomRight,
                rect: Rect::new(card.x + (lw + g) as i32, card.y + (th + g) as i32, rw, bh),
            });
        }
    }
    out
}

fn spans_overlap(a0: i32, a1: i32, b0: i32, b1: i32) -> bool {
    a0.max(b0) < a1.min(b1)
}

/// Computes single-window edge/corner resize bounds clamped to minimum dimensions and work area.
pub(super) fn compute_edge_resize_bounds(
    start: Rect,
    edge: ResizeEdge,
    dx: i32,
    dy: i32,
    desk_w: u32,
    work: Rect,
    min_size: (u32, u32),
) -> Rect {
    let orig_l = start.x;
    let orig_r = start.right();
    let orig_t = start.y;
    let orig_b = start.bottom();
    let min_w = min_size.0.min(desk_w.max(1)) as i32;
    let min_h = min_size.1.min(work.h.max(1)) as i32;
    let max_r = (desk_w as i32).max(orig_l + min_w);
    let min_t = work.y.min(orig_t);
    let max_b = work.bottom().max(orig_t + min_h);

    let (left, right) = match edge {
        ResizeEdge::East | ResizeEdge::NorthEast | ResizeEdge::SouthEast => (
            orig_l,
            orig_r.saturating_add(dx).clamp(orig_l + min_w, max_r),
        ),
        ResizeEdge::West | ResizeEdge::NorthWest | ResizeEdge::SouthWest => {
            (orig_l.saturating_add(dx).clamp(0, orig_r - min_w), orig_r)
        }
        ResizeEdge::North | ResizeEdge::South => (orig_l, orig_r),
    };
    let (top, bottom) = match edge {
        ResizeEdge::South | ResizeEdge::SouthEast | ResizeEdge::SouthWest => (
            orig_t,
            orig_b.saturating_add(dy).clamp(orig_t + min_h, max_b),
        ),
        ResizeEdge::North | ResizeEdge::NorthEast | ResizeEdge::NorthWest => (
            orig_t.saturating_add(dy).clamp(min_t, orig_b - min_h),
            orig_b,
        ),
        ResizeEdge::East | ResizeEdge::West => (orig_t, orig_b),
    };
    Rect::new(left, top, (right - left) as u32, (bottom - top) as u32)
}

/// Maps a pointer position during window titlebar drag to an edge/corner [`WindowSnap`].
pub(super) fn edge_snap_at(px: i32, py: i32, work: Rect, scale_pct: u32) -> Option<WindowSnap> {
    let w = work.w as i32;
    let h = work.h as i32;
    if w < dp(320, scale_pct) as i32 || h < dp(200, scale_pct) as i32 {
        return None;
    }
    let edge_x = dp(10, scale_pct) as i32;
    let edge_top = dp(6, scale_pct) as i32;
    let corner_y = dp(44, scale_pct) as i32;
    let at_left = px <= work.x + edge_x;
    let at_right = px >= work.right() - edge_x - 1;
    let at_top = py <= work.y + edge_top;
    let near_top = py <= work.y + corner_y;
    let near_bottom = py >= work.bottom() - corner_y;
    if at_left && near_top {
        Some(WindowSnap::TopLeft)
    } else if at_right && near_top {
        Some(WindowSnap::TopRight)
    } else if at_left && near_bottom {
        Some(WindowSnap::BottomLeft)
    } else if at_right && near_bottom {
        Some(WindowSnap::BottomRight)
    } else if at_left {
        Some(WindowSnap::Left)
    } else if at_right {
        Some(WindowSnap::Right)
    } else if at_top {
        Some(WindowSnap::Maximize)
    } else {
        None
    }
}

impl Desktop {
    /// Computes exact target desktop bounds inside [`Self::work_area`] for any [`ExtendedSnapZone`]
    /// across all display resolutions (`1024x768` through `3840x2160`).
    pub fn extended_snap_bounds(&self, zone: ExtendedSnapZone) -> Rect {
        let work = self.work_area();
        let min_win_w = self.min_window_width_px();
        let min_win_h = self.min_window_height_px();
        let desk_w = work.w.max(min_win_w);
        let work_h = work.h.max(min_win_h);
        let min_w = min_win_w.min(desk_w);
        let min_h = min_win_h.min(work_h);

        let half_w = (desk_w / 2).max(min_w);
        let right_w = desk_w.saturating_sub(half_w).max(min_w);
        let right_x = work.x + desk_w.saturating_sub(right_w) as i32;

        let half_h = (work_h / 2).max(min_h);
        let bot_h = work_h.saturating_sub(half_h).max(min_h);
        let bot_y = work.y + work_h.saturating_sub(bot_h) as i32;

        let max_left65 = desk_w.saturating_sub(min_w).max(min_w);
        let left65_w = ((desk_w * 65) / 100).clamp(min_w, max_left65);
        let right35_w = desk_w.saturating_sub(left65_w).max(min_w);
        let right35_x = work.x + desk_w.saturating_sub(right35_w) as i32;

        let third_w = (desk_w / 3).max(min_w);
        let third_mid_w = (desk_w / 3).max(min_w);
        let third_right_w = desk_w.saturating_sub(third_w + third_mid_w).max(min_w);
        let third_mid_x = work.x + third_w as i32;
        let third_right_x = work.x + desk_w.saturating_sub(third_right_w) as i32;

        match zone {
            ExtendedSnapZone::Left50 => Rect::new(work.x, work.y, half_w, work_h),
            ExtendedSnapZone::Right50 => Rect::new(right_x, work.y, right_w, work_h),
            ExtendedSnapZone::Left65 => Rect::new(work.x, work.y, left65_w, work_h),
            ExtendedSnapZone::Right35 => Rect::new(right35_x, work.y, right35_w, work_h),
            ExtendedSnapZone::ThirdLeft => Rect::new(work.x, work.y, third_w, work_h),
            ExtendedSnapZone::ThirdCenter => Rect::new(third_mid_x, work.y, third_mid_w, work_h),
            ExtendedSnapZone::ThirdRight => Rect::new(third_right_x, work.y, third_right_w, work_h),
            ExtendedSnapZone::TopLeft => Rect::new(work.x, work.y, half_w, half_h),
            ExtendedSnapZone::TopRight => Rect::new(right_x, work.y, right_w, half_h),
            ExtendedSnapZone::BottomLeft => Rect::new(work.x, bot_y, half_w, bot_h),
            ExtendedSnapZone::BottomRight => Rect::new(right_x, bot_y, right_w, bot_h),
            ExtendedSnapZone::Maximize => Rect::new(work.x, work.y, desk_w, work_h),
        }
    }

    /// Snaps window `id` into `zone`, records the snap assignment, and optionally opens
    /// Snap Assist in `zone.complement()` when other visible windows exist on the workspace.
    pub fn snap_window_extended(
        &mut self,
        id: WindowId,
        zone: ExtendedSnapZone,
        offer_assist: bool,
    ) -> Result<Rect, UiError> {
        let pos = self
            .windows
            .iter()
            .position(|w| w.id == id)
            .ok_or(UiError::WindowNotFound)?;
        let old_bounds = self.windows[pos].bounds;
        if self.windows[pos].restore_bounds.is_none() {
            self.windows[pos].restore_bounds = Some(old_bounds);
        }
        let new_bounds = self.extended_snap_bounds(zone);
        self.windows[pos].bounds = new_bounds;
        self.windows[pos].visible = true;
        let new_client = self.window_client_rect(&self.windows[pos]);
        let root_id = self.windows[pos].tree.root;
        if let Some(root_node) = self.windows[pos].tree.get_mut(root_id) {
            root_node.bounds = Rect::new(0, 0, new_client.w, new_client.h);
        }

        self.m92.window_snaps.retain(|&(wid, _)| wid != id);
        self.m92.window_snaps.push((id, zone));
        self.m92.snap_assist = None;

        if offer_assist && let Some(target_zone) = zone.complement() {
            let candidates: Vec<WindowId> = self
                .windows
                .iter()
                .rev()
                .filter(|w| {
                    w.id != id
                        && w.visible
                        && w.workspace == self.active_workspace
                        && (w.flags & (WIN_FLAG_FULLSCREEN | WIN_FLAG_OVERLAY)) == 0
                })
                .take(SNAP_ASSIST_MAX_CANDIDATES)
                .map(|w| w.id)
                .collect();
            if !candidates.is_empty() {
                self.m92.snap_assist = Some(SnapAssistState {
                    anchor_win: id,
                    target_zone,
                    candidates,
                });
                self.mark_full_dirty();
            }
        }

        let flags = self.window(id).map_or(0, |w| w.flags);
        self.on_window_geom_anim(id, old_bounds, new_bounds, flags);
        self.mark_shell_bars_dirty();
        Ok(new_bounds)
    }

    /// Returns the recorded [`ExtendedSnapZone`] for window `id`, if snapped.
    pub fn window_snap_zone(&self, id: WindowId) -> Option<ExtendedSnapZone> {
        self.m92
            .window_snaps
            .iter()
            .find(|&&(wid, _)| wid == id)
            .map(|&(_, zone)| zone)
    }

    /// Returns the active [`SnapAssistState`], if open.
    pub fn snap_assist(&self) -> Option<&SnapAssistState> {
        self.m92.snap_assist.as_ref()
    }

    /// Returns whether the Top-Edge Snap Bar is currently visible during a window drag.
    pub const fn top_snap_bar_active(&self) -> bool {
        self.m92.top_snap_bar_active
    }

    /// Returns the currently hovered [`ExtendedSnapZone`] inside the Top-Edge Snap Bar.
    pub const fn top_snap_bar_hover(&self) -> Option<ExtendedSnapZone> {
        self.m92.top_snap_bar_hover
    }

    /// Opens the Snap Layouts Picker overlay anchored to `anchor` (or centered when `None`).
    pub fn open_snap_picker(&mut self, win_id: WindowId, anchor: Option<Rect>) {
        self.m92.snap_picker_win = Some(win_id);
        self.m92.snap_picker_anchor = anchor;
        self.set_shell_overlay(ShellOverlayKind::SnapLayoutsPicker);
        // Ensure target window & anchor survive `set_shell_overlay` even if picker was already open.
        self.m92.snap_picker_win = Some(win_id);
        self.m92.snap_picker_anchor = anchor;
        self.mark_full_dirty();
    }

    /// Arranges all visible non-fullscreen/non-overlay windows on the active workspace in a
    /// Master-Stack mosaic with `8dp` gaps when per-workspace Auto-Tiling is enabled.
    pub fn apply_workspace_tiling(&mut self) {
        if !self.workspace_tiling_enabled() {
            return;
        }
        let mut ids: Vec<WindowId> = self
            .windows
            .iter()
            .filter(|w| {
                w.visible
                    && w.workspace == self.active_workspace
                    && (w.flags & (WIN_FLAG_FULLSCREEN | WIN_FLAG_OVERLAY)) == 0
            })
            .map(|w| w.id)
            .collect();
        if ids.is_empty() {
            return;
        }
        ids.sort_unstable();

        let s = self.chrome_scale_pct();
        let gap = dp(8, s);
        let work = self.work_area();
        let ix = work.x + gap as i32;
        let iy = work.y + gap as i32;
        let iw = work.w.saturating_sub(gap * 2).max(1);
        let ih = work.h.saturating_sub(gap * 2).max(1);

        let n = ids.len();
        let mut targets: Vec<(WindowId, Rect)> = Vec::with_capacity(n);
        if n == 1 {
            targets.push((ids[0], Rect::new(ix, iy, iw, ih)));
        } else {
            let avail_w = iw.saturating_sub(gap);
            let master_w = ((avail_w * 55) / 100).max(1);
            let stack_w = avail_w.saturating_sub(master_w).max(1);
            let stack_x = ix + (master_w + gap) as i32;
            targets.push((ids[0], Rect::new(ix, iy, master_w, ih)));

            let k = (n - 1) as u32;
            let total_gaps = gap.saturating_mul(k.saturating_sub(1));
            let usable_h = ih.saturating_sub(total_gaps);
            let base_h = (usable_h / k).max(1);
            let rem = usable_h % k;
            let mut cy = iy;
            for (j, &wid) in ids[1..].iter().enumerate() {
                let sh = base_h + u32::from((j as u32) < rem);
                targets.push((wid, Rect::new(stack_x, cy, stack_w, sh)));
                cy += (sh + gap) as i32;
            }
        }

        for (wid, rect) in targets {
            let prev = self.window(wid).map(|w| (w.bounds, w.flags));
            if self.resize_window_bounds(wid, rect).is_ok()
                && let Some((old_b, flags)) = prev
                && old_b != rect
            {
                self.on_window_geom_anim(wid, old_b, rect, flags);
            }
        }
        self.hovered_dock_idx = None;
        self.dock_edge_reveal = false;
        self.mark_full_dirty();
    }

    pub(super) fn maybe_apply_workspace_tiling(&mut self) {
        if self.workspace_tiling_enabled() {
            self.apply_workspace_tiling();
        }
    }

    // -------------------------------------------------------------------------
    // Top-Edge Snap Bar geometry & rendering
    // -------------------------------------------------------------------------

    /// Returns the outer bounding rectangle of the Top-Edge Snap Bar when active.
    pub fn top_snap_bar_rect(&self) -> Option<Rect> {
        if !self.m92.top_snap_bar_active {
            return None;
        }
        Some(self.compute_top_snap_bar_rect())
    }

    fn compute_top_snap_bar_rect(&self) -> Rect {
        let s = self.chrome_scale_pct();
        let work = self.work_area();
        let pad = dp(10, s);
        let gap = dp(10, s);
        let max_bar_w = work.w.saturating_sub(dp(16, s)).max(dp(120, s));
        let card_w = dp(78, s).min(max_bar_w.saturating_sub(pad * 2 + gap * 3) / 4);
        let card_h = dp(46, s);
        let bar_w = (card_w * 4 + gap * 3 + pad * 2).min(max_bar_w);
        let bar_h = card_h + pad * 2 + dp(18, s);
        let bx = work.x + (work.w.saturating_sub(bar_w) / 2) as i32;
        let by = work.y + dp(4, s) as i32;
        Rect::new(bx, by, bar_w, bar_h)
    }

    fn top_snap_bar_slots(&self) -> Vec<ZoneSlot> {
        let bar = self.compute_top_snap_bar_rect();
        let s = self.chrome_scale_pct();
        let pad = dp(10, s);
        let gap = dp(10, s);
        let hdr_h = dp(18, s);
        let card_w = bar.w.saturating_sub(pad * 2 + gap * 3) / 4;
        let card_h = bar.h.saturating_sub(pad * 2 + hdr_h);
        let inner_gap = dp(3, s);
        let mut all = Vec::with_capacity(11);
        for t in 0..4 {
            let cx = bar.x + pad as i32 + (t as i32) * (card_w + gap) as i32;
            let cy = bar.y + (pad + hdr_h) as i32;
            all.extend(template_slots(
                t,
                Rect::new(cx, cy, card_w, card_h),
                inner_gap,
            ));
        }
        all
    }

    /// Returns the clickable/hoverable rectangle for `zone` inside the Top-Edge Snap Bar.
    pub fn top_snap_bar_zone_rect(&self, zone: ExtendedSnapZone) -> Option<Rect> {
        if !self.m92.top_snap_bar_active {
            return None;
        }
        self.top_snap_bar_slots()
            .into_iter()
            .find(|s| s.zone == zone)
            .map(|s| s.rect)
    }

    /// Returns the shadow-expanded bounding rectangle of the Top-Edge Snap Bar when active.
    pub(super) fn top_snap_bar_shadow_bounds(&self) -> Option<Rect> {
        let bar = self.top_snap_bar_rect()?;
        ShadowElevation::Floating
            .expand_bounds_scaled(bar, self.display_scale)
            .intersect(self.surface.bounds())
    }

    pub(super) fn update_top_snap_bar_drag(&mut self, px: i32, py: i32) {
        let work = self.work_area();
        let s = self.chrome_scale_pct();
        let bar = self.compute_top_snap_bar_rect();
        let should_active = if self.m92.top_snap_bar_active {
            py <= bar.bottom() + dp(16, s) as i32
        } else {
            py <= work.y + dp(12, s) as i32
        };
        let next_hover = if should_active {
            self.top_snap_bar_slots()
                .into_iter()
                .find(|slot| slot.rect.contains_point(px, py))
                .map(|slot| slot.zone)
        } else {
            None
        };
        if should_active != self.m92.top_snap_bar_active
            || next_hover != self.m92.top_snap_bar_hover
        {
            let old_hover = self.m92.top_snap_bar_hover;
            self.m92.top_snap_bar_active = should_active;
            self.m92.top_snap_bar_hover = next_hover;
            self.mark_shadowed_dirty(bar, ShadowElevation::Floating);
            if let Some(z) = old_hover {
                self.mark_clamped_dirty(self.extended_snap_bounds(z));
            }
            if let Some(z) = next_hover {
                self.mark_clamped_dirty(self.extended_snap_bounds(z));
            }
        }
    }

    pub(super) fn render_top_snap_bar(&mut self) {
        let Some(bar) = self.top_snap_bar_rect() else {
            return;
        };
        let s = self.chrome_scale_pct();
        let pal = self.shell_palette();
        draw_frosted_card(self, bar, dp(12, s), ShadowElevation::Floating);
        let hdr = Rect::new(
            bar.x + dp(10, s) as i32,
            bar.y + dp(4, s) as i32,
            bar.w.saturating_sub(dp(20, s)),
            dp(18, s),
        );
        let title = self
            .m92
            .top_snap_bar_hover
            .map_or("Drop onto a Snap Layout", ExtendedSnapZone::label);
        draw_vcentered(
            self,
            hdr,
            hdr.x,
            FontWeight::Medium,
            dp(11, s),
            pal.text_secondary,
            title,
        );
        let slots = self.top_snap_bar_slots();
        let hovered = self.m92.top_snap_bar_hover;
        self.draw_snap_template_slots(&slots, hovered, &pal);
    }

    // -------------------------------------------------------------------------
    // Snap Layouts Picker (`Super+Z` / right-click Maximize Forge Capsule)
    // -------------------------------------------------------------------------

    /// Returns the outer bounding rectangle of the Snap Layouts Picker when open.
    pub fn snap_picker_rect(&self) -> Option<Rect> {
        if self.m92.active_overlay != ShellOverlayKind::SnapLayoutsPicker {
            return None;
        }
        let s = self.chrome_scale_pct();
        let work = self.work_area();
        let w = dp(248, s).min(work.w.saturating_sub(dp(16, s)).max(dp(120, s)));
        let h = dp(164, s).min(work.h.saturating_sub(dp(16, s)).max(dp(100, s)));
        let margin = dp(6, s) as i32;
        let max_x = work.right().saturating_sub(w as i32 + margin);
        let max_y = work.bottom().saturating_sub(h as i32 + margin);
        let (x, y) = if let Some(anchor) = self.m92.snap_picker_anchor {
            let ax = (anchor.right() - w as i32).clamp(work.x + margin, max_x.max(work.x + margin));
            let ay = (anchor.bottom() + margin).clamp(work.y + margin, max_y.max(work.y + margin));
            (ax, ay)
        } else {
            let cx = work.x + (work.w.saturating_sub(w) / 2) as i32;
            let cy = work.y + (work.h.saturating_sub(h) / 2) as i32;
            (cx, cy)
        };
        Some(Rect::new(x, y, w, h))
    }

    fn snap_picker_slots(&self) -> Vec<ZoneSlot> {
        let Some(rect) = self.snap_picker_rect() else {
            return Vec::new();
        };
        let s = self.chrome_scale_pct();
        let pad = dp(12, s);
        let gap = dp(10, s);
        let hdr_h = dp(24, s);
        let card_w = rect.w.saturating_sub(pad * 2 + gap) / 2;
        let card_h = rect.h.saturating_sub(pad * 2 + hdr_h + gap) / 2;
        let inner_gap = dp(3, s);
        let mut all = Vec::with_capacity(11);
        for t in 0..4 {
            let col = (t % 2) as i32;
            let row = (t / 2) as i32;
            let cx = rect.x + pad as i32 + col * (card_w + gap) as i32;
            let cy = rect.y + (pad + hdr_h) as i32 + row * (card_h + gap) as i32;
            all.extend(template_slots(
                t,
                Rect::new(cx, cy, card_w, card_h),
                inner_gap,
            ));
        }
        all
    }

    /// Returns the clickable rectangle for `zone` inside the open Snap Layouts Picker.
    pub fn snap_picker_zone_rect(&self, zone: ExtendedSnapZone) -> Option<Rect> {
        self.snap_picker_slots()
            .into_iter()
            .find(|s| s.zone == zone)
            .map(|s| s.rect)
    }

    pub(super) fn snap_picker_zone_at(&self, px: i32, py: i32) -> Option<ExtendedSnapZone> {
        self.snap_picker_slots()
            .into_iter()
            .find(|s| s.rect.contains_point(px, py))
            .map(|s| s.zone)
    }

    pub(super) fn render_snap_layouts_picker(&mut self) {
        let Some(rect) = self.snap_picker_rect() else {
            return;
        };
        let s = self.chrome_scale_pct();
        let pal = self.shell_palette();
        draw_frosted_card(self, rect, dp(14, s), ShadowElevation::Floating);
        let hdr = Rect::new(
            rect.x + dp(12, s) as i32,
            rect.y + dp(8, s) as i32,
            rect.w.saturating_sub(dp(24, s)),
            dp(20, s),
        );
        draw_centered_icon(
            self,
            Rect::new(hdr.x, hdr.y, dp(16, s), hdr.h),
            IconId::SnapGrid,
            dp(14, s),
            pal.accent,
        );
        draw_vcentered(
            self,
            hdr,
            hdr.x + dp(20, s) as i32,
            FontWeight::Bold,
            dp(12, s),
            pal.text_primary,
            "Snap Layouts",
        );
        let slots = self.snap_picker_slots();
        let (px, py) = (self.pointer.x, self.pointer.y);
        let hovered = slots
            .iter()
            .find(|s| s.rect.contains_point(px, py))
            .map(|s| s.zone);
        self.draw_snap_template_slots(&slots, hovered, &pal);
    }

    fn draw_snap_template_slots(
        &mut self,
        slots: &[ZoneSlot],
        hovered: Option<ExtendedSnapZone>,
        pal: &ShellPalette,
    ) {
        let s = self.chrome_scale_pct();
        let clip = self.surface.bounds();
        let r = dp(5, s);
        for slot in slots {
            let is_hov = hovered == Some(slot.zone);
            let bg = if is_hov { pal.accent } else { pal.capsule_bg };
            let border = if is_hov {
                pal.accent_hover
            } else {
                pal.border_active
            };
            fill_rounded_rect_clipped(&mut self.surface, slot.rect, r, bg, clip);
            stroke_rounded_rect(&mut self.surface, slot.rect, r, dp(1, s), border, clip);
        }
    }

    pub(super) fn handle_snap_picker_click(
        &mut self,
        px: i32,
        py: i32,
        outcomes: &mut Vec<DesktopOutcome>,
    ) -> bool {
        let Some(rect) = self.snap_picker_rect() else {
            return false;
        };
        if !rect.contains_point(px, py) {
            self.set_shell_overlay(ShellOverlayKind::None);
            return true;
        }
        let target_win = self.m92.snap_picker_win.or_else(|| self.active_window_id());
        if let Some(slot) = self
            .snap_picker_slots()
            .into_iter()
            .find(|s| s.rect.contains_point(px, py))
        {
            self.set_shell_overlay(ShellOverlayKind::None);
            if let Some(wid) = target_win
                && let Ok(bounds) = self.snap_window_extended(wid, slot.zone, true)
            {
                self.emit_window_resize_outcomes(wid, bounds, outcomes);
            }
        }
        true
    }

    // -------------------------------------------------------------------------
    // Snap Assist (complementary free-zone candidate picker)
    // -------------------------------------------------------------------------

    /// Returns the outer container rectangle of Snap Assist when active.
    pub fn snap_assist_rect(&self) -> Option<Rect> {
        let assist = self.m92.snap_assist.as_ref()?;
        if self.m92.active_overlay != ShellOverlayKind::None {
            return None;
        }
        let s = self.chrome_scale_pct();
        let zone_r = self.extended_snap_bounds(assist.target_zone);
        let inset = dp(10, s);
        if zone_r.w <= inset * 2 || zone_r.h <= inset * 2 {
            return Some(zone_r);
        }
        Some(Rect::new(
            zone_r.x + inset as i32,
            zone_r.y + inset as i32,
            zone_r.w - inset * 2,
            zone_r.h - inset * 2,
        ))
    }

    fn snap_assist_candidate_rects(&self) -> Vec<(WindowId, Rect)> {
        let (Some(assist), Some(rect)) = (self.m92.snap_assist.as_ref(), self.snap_assist_rect())
        else {
            return Vec::new();
        };
        let valid: Vec<WindowId> = assist
            .candidates
            .iter()
            .copied()
            .filter(|&wid| {
                self.window(wid)
                    .is_some_and(|w| w.visible && w.workspace == self.active_workspace)
            })
            .collect();
        if valid.is_empty() {
            return Vec::new();
        }
        let s = self.chrome_scale_pct();
        let pad = dp(12, s);
        let hdr_h = dp(28, s);
        let gap = dp(10, s);
        let inner_w = rect.w.saturating_sub(pad * 2).max(1);
        let inner_h = rect.h.saturating_sub(pad * 2 + hdr_h).max(1);
        let n = valid.len();
        let cols = if n <= 1 || inner_w < dp(260, s) { 1 } else { 2 };
        let rows = n.div_ceil(cols);
        let cell_w = inner_w.saturating_sub(gap * (cols as u32 - 1)) / cols as u32;
        let cell_h = (inner_h.saturating_sub(gap * (rows as u32 - 1)) / rows as u32)
            .min(dp(160, s))
            .max(dp(48, s).min(inner_h));

        let mut out = Vec::with_capacity(n);
        for (i, wid) in valid.into_iter().enumerate() {
            let col = (i % cols) as u32;
            let row = (i / cols) as u32;
            let cx = rect.x + pad as i32 + (col * (cell_w + gap)) as i32;
            let cy = rect.y + (pad + hdr_h) as i32 + (row * (cell_h + gap)) as i32;
            out.push((wid, Rect::new(cx, cy, cell_w, cell_h)));
        }
        out
    }

    /// Returns the clickable thumbnail rectangle for candidate `win_id` inside Snap Assist.
    pub fn snap_assist_candidate_rect(&self, win_id: WindowId) -> Option<Rect> {
        self.snap_assist_candidate_rects()
            .into_iter()
            .find(|&(wid, _)| wid == win_id)
            .map(|(_, r)| r)
    }

    pub(super) fn snap_assist_candidate_at(&self, px: i32, py: i32) -> Option<WindowId> {
        self.snap_assist_candidate_rects()
            .into_iter()
            .find(|&(_, r)| r.contains_point(px, py))
            .map(|(wid, _)| wid)
    }

    pub(super) fn render_snap_assist(&mut self) {
        let Some(rect) = self.snap_assist_rect() else {
            return;
        };
        let cards = self.snap_assist_candidate_rects();
        if cards.is_empty() {
            return;
        }
        let s = self.chrome_scale_pct();
        let pal = self.shell_palette();
        let clip = self.surface.bounds();
        draw_frosted_card(self, rect, dp(14, s), ShadowElevation::Floating);
        let hdr = Rect::new(
            rect.x + dp(12, s) as i32,
            rect.y + dp(8, s) as i32,
            rect.w.saturating_sub(dp(24, s)),
            dp(22, s),
        );
        draw_vcentered(
            self,
            hdr,
            hdr.x,
            FontWeight::Bold,
            dp(12, s),
            pal.text_primary,
            "Snap Assist — Choose Window",
        );

        let (px, py) = (self.pointer.x, self.pointer.y);
        let card_r = dp(8, s);
        let title_h = dp(20, s);
        for (wid, cr) in cards {
            let Some(pos) = self.windows.iter().position(|w| w.id == wid) else {
                continue;
            };
            let title = self.windows[pos].title.clone();
            let hov = cr.contains_point(px, py);
            let bg = if hov {
                pal.accent_subtle
            } else {
                pal.capsule_bg
            };
            fill_rounded_rect_clipped(&mut self.surface, cr, card_r, bg, clip);
            let thumb = Rect::new(
                cr.x + 4,
                cr.y + 4,
                cr.w.saturating_sub(8),
                cr.h.saturating_sub(title_h + 6),
            );
            if !thumb.is_empty() {
                draw_window_thumbnail(self, pos, thumb, dp(5, s), &pal);
            }
            let lbl_r = Rect::new(
                cr.x + 6,
                cr.bottom() - title_h as i32,
                cr.w.saturating_sub(12),
                title_h,
            );
            draw_vcentered(
                self,
                lbl_r,
                lbl_r.x,
                FontWeight::Medium,
                dp(11, s),
                pal.text_primary,
                &title,
            );
            stroke_rounded_rect(
                &mut self.surface,
                cr,
                card_r,
                if hov { 2 } else { 1 },
                if hov { pal.accent } else { pal.border_inactive },
                clip,
            );
        }
    }

    pub(super) fn handle_snap_assist_click(
        &mut self,
        px: i32,
        py: i32,
        outcomes: &mut Vec<DesktopOutcome>,
    ) -> bool {
        let Some(rect) = self.snap_assist_rect() else {
            return false;
        };
        if !rect.contains_point(px, py) {
            self.m92.snap_assist = None;
            self.mark_full_dirty();
            return false;
        }
        let target_zone = self.m92.snap_assist.as_ref().map(|a| a.target_zone);
        let picked = self
            .snap_assist_candidate_rects()
            .into_iter()
            .find(|&(_, cr)| cr.contains_point(px, py))
            .map(|(wid, _)| wid);
        if let (Some(wid), Some(zone)) = (picked, target_zone) {
            self.m92.snap_assist = None;
            if let Ok(bounds) = self.snap_window_extended(wid, zone, false) {
                if self.activate_window(wid).is_ok() {
                    outcomes.push(DesktopOutcome::WindowActivated(wid));
                }
                self.emit_window_resize_outcomes(wid, bounds, outcomes);
            }
            self.mark_full_dirty();
            return true;
        }
        self.m92.snap_assist = None;
        self.mark_full_dirty();
        true
    }

    // -------------------------------------------------------------------------
    // Shared Divider Paired Resize
    // -------------------------------------------------------------------------

    pub(super) fn apply_paired_edge_resize(
        &mut self,
        id: WindowId,
        edge: ResizeEdge,
        old_bounds: Rect,
        desired: Rect,
        outcomes: &mut Vec<DesktopOutcome>,
    ) {
        let work = self.work_area();
        let min_w = self.min_window_width_px().min(self.width().max(1)) as i32;
        let min_h = self.min_window_height_px().min(work.h.max(1)) as i32;
        let seam_tol = dp(SEAM_SNAP_TOLERANCE_PX as u32, self.chrome_scale_pct()) as i32;
        let ws = self.active_workspace;

        let partners: Vec<(WindowId, Rect)> = match edge {
            ResizeEdge::East | ResizeEdge::West | ResizeEdge::North | ResizeEdge::South => self
                .windows
                .iter()
                .filter(|w| {
                    w.id != id
                        && w.visible
                        && w.workspace == ws
                        && (w.flags & (WIN_FLAG_FULLSCREEN | WIN_FLAG_OVERLAY)) == 0
                })
                .filter(|w| match edge {
                    ResizeEdge::East => {
                        (w.bounds.x - old_bounds.right()).abs() <= seam_tol
                            && spans_overlap(
                                old_bounds.y,
                                old_bounds.bottom(),
                                w.bounds.y,
                                w.bounds.bottom(),
                            )
                    }
                    ResizeEdge::West => {
                        (w.bounds.right() - old_bounds.x).abs() <= seam_tol
                            && spans_overlap(
                                old_bounds.y,
                                old_bounds.bottom(),
                                w.bounds.y,
                                w.bounds.bottom(),
                            )
                    }
                    ResizeEdge::South => {
                        (w.bounds.y - old_bounds.bottom()).abs() <= seam_tol
                            && spans_overlap(
                                old_bounds.x,
                                old_bounds.right(),
                                w.bounds.x,
                                w.bounds.right(),
                            )
                    }
                    ResizeEdge::North => {
                        (w.bounds.bottom() - old_bounds.y).abs() <= seam_tol
                            && spans_overlap(
                                old_bounds.x,
                                old_bounds.right(),
                                w.bounds.x,
                                w.bounds.right(),
                            )
                    }
                    _ => false,
                })
                .map(|w| (w.id, w.bounds))
                .collect(),
            _ => Vec::new(),
        };

        if partners.is_empty() {
            self.commit_resized_window(id, old_bounds, desired, outcomes);
            return;
        }

        let (primary_new, partner_updates): (Rect, Vec<(WindowId, Rect, Rect)>) = match edge {
            ResizeEdge::East => {
                let lo = old_bounds.x + min_w;
                let hi = partners
                    .iter()
                    .map(|(_, b)| b.right() - min_w)
                    .min()
                    .unwrap_or(lo);
                if lo > hi {
                    self.commit_resized_window(id, old_bounds, desired, outcomes);
                    return;
                }
                let seam = desired.right().clamp(lo, hi);
                let p = Rect::new(
                    old_bounds.x,
                    old_bounds.y,
                    (seam - old_bounds.x) as u32,
                    old_bounds.h,
                );
                let ups = partners
                    .into_iter()
                    .map(|(pid, pb)| {
                        (
                            pid,
                            pb,
                            Rect::new(seam, pb.y, (pb.right() - seam) as u32, pb.h),
                        )
                    })
                    .collect();
                (p, ups)
            }
            ResizeEdge::West => {
                let lo = partners.iter().map(|(_, b)| b.x + min_w).max().unwrap_or(0);
                let hi = old_bounds.right() - min_w;
                if lo > hi {
                    self.commit_resized_window(id, old_bounds, desired, outcomes);
                    return;
                }
                let seam = desired.x.clamp(lo, hi);
                let p = Rect::new(
                    seam,
                    old_bounds.y,
                    (old_bounds.right() - seam) as u32,
                    old_bounds.h,
                );
                let ups = partners
                    .into_iter()
                    .map(|(pid, pb)| (pid, pb, Rect::new(pb.x, pb.y, (seam - pb.x) as u32, pb.h)))
                    .collect();
                (p, ups)
            }
            ResizeEdge::South => {
                let lo = old_bounds.y + min_h;
                let hi = partners
                    .iter()
                    .map(|(_, b)| b.bottom() - min_h)
                    .min()
                    .unwrap_or(lo);
                if lo > hi {
                    self.commit_resized_window(id, old_bounds, desired, outcomes);
                    return;
                }
                let seam = desired.bottom().clamp(lo, hi);
                let p = Rect::new(
                    old_bounds.x,
                    old_bounds.y,
                    old_bounds.w,
                    (seam - old_bounds.y) as u32,
                );
                let ups = partners
                    .into_iter()
                    .map(|(pid, pb)| {
                        (
                            pid,
                            pb,
                            Rect::new(pb.x, seam, pb.w, (pb.bottom() - seam) as u32),
                        )
                    })
                    .collect();
                (p, ups)
            }
            ResizeEdge::North => {
                let lo = partners
                    .iter()
                    .map(|(_, b)| b.y + min_h)
                    .max()
                    .unwrap_or(work.y);
                let hi = old_bounds.bottom() - min_h;
                if lo > hi {
                    self.commit_resized_window(id, old_bounds, desired, outcomes);
                    return;
                }
                let seam = desired.y.clamp(lo, hi);
                let p = Rect::new(
                    old_bounds.x,
                    seam,
                    old_bounds.w,
                    (old_bounds.bottom() - seam) as u32,
                );
                let ups = partners
                    .into_iter()
                    .map(|(pid, pb)| (pid, pb, Rect::new(pb.x, pb.y, pb.w, (seam - pb.y) as u32)))
                    .collect();
                (p, ups)
            }
            _ => unreachable!(),
        };

        self.commit_resized_window(id, old_bounds, primary_new, outcomes);
        for (pid, p_old, p_new) in partner_updates {
            self.commit_resized_window(pid, p_old, p_new, outcomes);
            if !self.paired_resize_partners.contains(&pid) {
                self.paired_resize_partners.push(pid);
            }
        }
    }

    fn commit_resized_window(
        &mut self,
        id: WindowId,
        old_bounds: Rect,
        new_bounds: Rect,
        outcomes: &mut Vec<DesktopOutcome>,
    ) {
        if let Ok(actual) = self.resize_window_bounds(id, new_bounds) {
            if let Some(win) = self.windows.iter_mut().find(|w| w.id == id) {
                win.restore_bounds = None;
            }
            if actual.x != old_bounds.x || actual.y != old_bounds.y {
                outcomes.push(DesktopOutcome::WindowMoved {
                    id,
                    x: actual.x,
                    y: actual.y,
                });
            }
        }
    }

    /// Renders the frosted preview rectangle for Top-Edge Snap Bar hover clipped to `clip`.
    pub(super) fn render_extended_snap_preview_clipped(&mut self, clip: Rect) -> bool {
        let Some(zone) = self.m92.top_snap_bar_hover else {
            return false;
        };
        let target = self.extended_snap_bounds(zone);
        let Some(clip) = clip.intersect(self.surface.bounds()) else {
            return true;
        };
        if target.intersect(clip).is_none() {
            return true;
        }
        let s = self.chrome_scale_pct();
        let pal = self.shell_palette();
        let r = dp(12, s);
        fill_rounded_rect_clipped(
            &mut self.surface,
            target,
            r,
            pal.accent.with_alpha(48),
            clip,
        );
        stroke_rounded_rect(&mut self.surface, target, r, dp(2, s), pal.accent, clip);
        let label = zone.label();
        let px = dp(13, s);
        let (lw, lh) =
            self.typography
                .measure_text_weighted(FontFamily::Sans, FontWeight::Medium, px, label);
        let pw = lw.saturating_add(dp(26, s)).min(target.w.saturating_sub(8));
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
        true
    }
}
