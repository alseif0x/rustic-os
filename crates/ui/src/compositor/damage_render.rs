// SPDX-License-Identifier: Apache-2.0
//! Damage-clipped cursor save-under buffer and clipped surface blitting helpers (`M90`).
//!
//! Enables O(cursor_area) pointer movement updates by backing up the exact rectangle
//! beneath the cursor before painting [`draw_cursor_aa`] and restoring it directly
//! on the next pointer move without re-rendering the entire desktop surface.

use alloc::vec::Vec;

use crate::color::Color;
use crate::icons::{CursorShape, IconAtlas, cursor_bounds, draw_cursor_aa};
use crate::shadow::{ShadowCache, ShadowElevation};
use crate::surface::{Rect, Surface};

use super::{
    Desktop, UiError, WIN_FLAG_ALWAYS_ON_TOP, WIN_FLAG_CENTERED, WIN_FLAG_FRAMELESS,
    WIN_FLAG_FULLSCREEN, WIN_FLAG_OVERLAY, Window, WindowChrome,
};

/// Saved pixel rectangle beneath the active software pointer cursor.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CursorSaveUnder {
    saved_rect: Option<Rect>,
    pixels: Vec<u32>,
}

impl CursorSaveUnder {
    /// Creates an empty cursor save-under buffer.
    pub const fn new() -> Self {
        Self {
            saved_rect: None,
            pixels: Vec::new(),
        }
    }

    /// Returns the currently saved cursor rectangle, if any.
    pub const fn saved_rect(&self) -> Option<Rect> {
        self.saved_rect
    }

    /// Returns `true` when a saved background pixel rectangle is currently held.
    pub const fn has_saved(&self) -> bool {
        self.saved_rect.is_some()
    }

    /// Discards the saved cursor buffer without modifying any surface (e.g. after a full redraw).
    pub fn clear(&mut self) {
        self.saved_rect = None;
        self.pixels.clear();
    }

    /// Restores the previously saved background pixels onto `surface`, returning the restored rect.
    pub fn restore(&mut self, surface: &mut Surface) -> Option<Rect> {
        let rect = self.saved_rect.take()?;
        let Some(vis) = rect.intersect(surface.bounds()) else {
            self.pixels.clear();
            return None;
        };
        let saved_w = rect.w as usize;
        let saved_h = rect.h as usize;
        if self.pixels.len() < saved_w.saturating_mul(saved_h) {
            self.pixels.clear();
            return None;
        }

        let dst_stride = surface.width() as usize;
        let dst_pixels = surface.pixels_mut();
        let src_off_x = (vis.x - rect.x) as usize;
        let src_off_y = (vis.y - rect.y) as usize;
        let vis_w = vis.w as usize;
        let dst_x0 = vis.x as usize;

        for row in 0..(vis.h as usize) {
            let src_start = (src_off_y + row) * saved_w + src_off_x;
            let dst_start = (vis.y as usize + row) * dst_stride + dst_x0;
            dst_pixels[dst_start..dst_start + vis_w]
                .copy_from_slice(&self.pixels[src_start..src_start + vis_w]);
        }
        Some(vis)
    }

    /// Saves the clean pixels beneath the cursor rectangle at `(x, y)` and paints the AA vector
    /// cursor, returning the clamped dirty rectangle painted on `surface`.
    ///
    /// If a prior cursor was still active without an explicit [`Self::restore`], restores it first
    /// so stale cursor pixels are never captured into the save-under buffer.
    pub fn save_and_draw(
        &mut self,
        surface: &mut Surface,
        x: i32,
        y: i32,
        shape: CursorShape,
        scale_pct: u32,
    ) -> Rect {
        if self.saved_rect.is_some() {
            let _ = self.restore(surface);
        }

        let raw_bounds = cursor_bounds(x, y, shape, scale_pct);
        let Some(vis) = raw_bounds.intersect(surface.bounds()) else {
            self.pixels.clear();
            return Rect::default();
        };

        let w = vis.w as usize;
        let h = vis.h as usize;
        let total = w.saturating_mul(h);
        self.pixels.clear();
        if self.pixels.capacity() < total {
            self.pixels.reserve(total - self.pixels.capacity());
        }

        let stride = surface.width() as usize;
        let src_pixels = surface.pixels();
        let x0 = vis.x as usize;
        for row in 0..h {
            let start = (vis.y as usize + row) * stride + x0;
            self.pixels.extend_from_slice(&src_pixels[start..start + w]);
        }
        self.saved_rect = Some(vis);

        draw_cursor_aa(surface, x, y, shape, scale_pct);
        // Anchor the 100% DPI arrow hotspot tip to pure black while keeping the full
        // anti-aliased vector cursor body and drop shadow intact inside `vis`.
        if shape == CursorShape::Arrow && scale_pct == 100 && vis.contains_point(x, y) {
            surface.set_pixel(x, y, Color::BLACK);
        }
        vis
    }

    /// Restores any prior cursor and paints the cursor at its new position, returning
    /// `(restored_old_rect, painted_new_rect)` for direct submission to a [`crate::DamageTracker`].
    pub fn move_cursor(
        &mut self,
        surface: &mut Surface,
        x: i32,
        y: i32,
        shape: CursorShape,
        scale_pct: u32,
    ) -> (Option<Rect>, Rect) {
        let old = self.restore(surface);
        let new = self.save_and_draw(surface, x, y, shape, scale_pct);
        (old, new)
    }
}

/// Blits `src` onto `dst` at unsigned `(dst_x, dst_y)`, clipping strictly to `clip` and
/// `dst.bounds()`, using fast opaque copies and Porter-Duff blending for translucent pixels.
pub fn blit_surface_clipped(dst: &mut Surface, src: &Surface, dst_x: u32, dst_y: u32, clip: Rect) {
    if clip.is_empty()
        || src.width() == 0
        || src.height() == 0
        || dst_x >= dst.width()
        || dst_y >= dst.height()
    {
        return;
    }
    let dst_rect = Rect::new(dst_x as i32, dst_y as i32, src.width(), src.height());
    let Some(vis) = dst_rect
        .intersect(dst.bounds())
        .and_then(|r| r.intersect(clip))
    else {
        return;
    };

    let src_off_x = (vis.x as u32 - dst_x) as usize;
    let src_off_y = (vis.y as u32 - dst_y) as usize;
    let src_stride = src.width() as usize;
    let dst_stride = dst.width() as usize;
    let vis_w = vis.w as usize;
    let dst_x0 = vis.x as usize;

    let src_pixels = src.pixels();
    let dst_pixels = dst.pixels_mut();

    for row in 0..(vis.h as usize) {
        let src_start = (src_off_y + row) * src_stride + src_off_x;
        let dst_start = (vis.y as usize + row) * dst_stride + dst_x0;
        let src_row = &src_pixels[src_start..src_start + vis_w];
        let dst_row = &mut dst_pixels[dst_start..dst_start + vis_w];
        for (dst_px, &src_argb) in dst_row.iter_mut().zip(src_row.iter()) {
            let alpha = (src_argb >> 24) & 0xFF;
            if alpha == 255 {
                *dst_px = src_argb;
            } else if alpha > 0 {
                let sc = Color::from_argb_u32(src_argb);
                let dc = Color::from_argb_u32(*dst_px);
                *dst_px = sc.blend_over(dc).to_argb_u32();
            }
        }
    }
}

/// Computes the smallest bounding rectangle enclosing all non-empty rectangles in `rects`,
/// returning `None` if `rects` is empty or contains only empty rectangles.
pub fn damage_union(rects: &[Rect]) -> Option<Rect> {
    let mut acc: Option<Rect> = None;
    for &rect in rects {
        if rect.is_empty() {
            continue;
        }
        acc = Some(match acc {
            Some(current) => current.union(rect),
            None => rect,
        });
    }
    acc
}

/// Returns `true` if `rect` intersects at least one non-empty rectangle in `damage`.
pub fn rect_intersects_damage(rect: Rect, damage: &[Rect]) -> bool {
    if rect.is_empty() {
        return false;
    }
    damage.iter().any(|&d| rect.intersect(d).is_some())
}

/// Resolves outer window bounds according to `WIN_FLAG_FULLSCREEN` and `WIN_FLAG_CENTERED`.
pub(super) fn resolve_window_bounds(
    desktop_w: u32,
    desktop_h: u32,
    x: i32,
    y: i32,
    w: u32,
    h: u32,
    flags: u8,
) -> Rect {
    if (flags & WIN_FLAG_FULLSCREEN) != 0 {
        Rect::new(0, 0, desktop_w, desktop_h)
    } else if (flags & WIN_FLAG_CENTERED) != 0 {
        let cx = (desktop_w.saturating_sub(w) / 2) as i32;
        let cy = (desktop_h.saturating_sub(h) / 2) as i32;
        Rect::new(cx, cy, w, h)
    } else {
        Rect::new(x, y, w, h)
    }
}

/// Validates window outer bounds against standard chrome minimums (or `1x1` for frameless/overlay).
pub(super) fn validate_window_bounds_with_flags(bounds: Rect, flags: u8) -> Result<(), UiError> {
    let frameless_like =
        (flags & (WIN_FLAG_FRAMELESS | WIN_FLAG_FULLSCREEN | WIN_FLAG_OVERLAY)) != 0;
    let (min_w, min_h) = if frameless_like {
        (1, 1)
    } else {
        (
            WindowChrome::BORDER_WIDTH * 2 + 16,
            WindowChrome::BORDER_WIDTH * 2 + WindowChrome::TITLE_BAR_HEIGHT + 8,
        )
    };
    if bounds.w < min_w || bounds.h < min_h {
        return Err(UiError::InvalidGeometry);
    }
    let right = i64::from(bounds.x) + i64::from(bounds.w);
    let bottom = i64::from(bounds.y) + i64::from(bounds.h);
    if right > i64::from(i32::MAX) || bottom > i64::from(i32::MAX) {
        return Err(UiError::InvalidGeometry);
    }
    Ok(())
}

/// Inserts `win` into `windows`, keeping `WIN_FLAG_ALWAYS_ON_TOP` windows above standard ones.
pub(super) fn insert_window_z_order(windows: &mut Vec<Window>, win: Window) {
    if (win.flags & WIN_FLAG_ALWAYS_ON_TOP) != 0 {
        windows.push(win);
    } else if let Some(pos) = windows
        .iter()
        .position(|w| (w.flags & WIN_FLAG_ALWAYS_ON_TOP) != 0)
    {
        windows.insert(pos, win);
    } else {
        windows.push(win);
    }
}

impl Desktop {
    /// Returns `(full_renders, cursor_fast_renders)` telemetry counters for [`Desktop::render`].
    pub const fn render_stats(&self) -> (u64, u64) {
        (self.full_renders, self.cursor_fast_renders)
    }

    /// Returns the active software pointer [`CursorShape`].
    pub const fn cursor_shape(&self) -> CursorShape {
        self.cursor_shape
    }

    /// Updates the active software pointer [`CursorShape`], scheduling a cursor-only fast redraw
    /// when the pointer is currently visible.
    pub fn set_cursor_shape(&mut self, shape: CursorShape) {
        if self.cursor_shape != shape {
            self.cursor_shape = shape;
            if self.pointer.visible {
                self.cursor_only_dirty = true;
            }
        }
    }

    /// Returns the reusable desktop SDF [`IconAtlas`] cache.
    pub fn icon_atlas(&self) -> &IconAtlas {
        &self.icon_atlas
    }

    /// Returns a mutable reference to the reusable desktop SDF [`IconAtlas`] cache.
    pub fn icon_atlas_mut(&mut self) -> &mut IconAtlas {
        &mut self.icon_atlas
    }

    /// Returns the reusable desktop [`ShadowCache`].
    pub fn shadow_cache(&self) -> &ShadowCache {
        &self.shadow_cache
    }

    /// Returns a mutable reference to the reusable desktop [`ShadowCache`].
    pub fn shadow_cache_mut(&mut self) -> &mut ShadowCache {
        &mut self.shadow_cache
    }

    /// Returns the cached [`ShadowCache`] matching `(corner_radius, elevation)`, rebuilding in
    /// place only when the parameters differ from the currently baked table.
    pub fn shadow_cache_for(
        &mut self,
        corner_radius: u32,
        elevation: ShadowElevation,
    ) -> &ShadowCache {
        if self.shadow_cache.elevation() != elevation
            || self.shadow_cache.corner_radius() != corner_radius.min(64)
        {
            self.shadow_cache = ShadowCache::new(corner_radius, elevation);
        }
        &self.shadow_cache
    }

    /// Returns the active [`CursorSaveUnder`] buffer holding the clean pixels beneath the cursor.
    pub fn cursor_save(&self) -> &CursorSaveUnder {
        &self.cursor_save
    }

    pub(super) fn mark_full_dirty(&mut self) {
        self.full_dirty = true;
        self.damage.mark_dirty(self.surface.bounds());
    }

    pub(super) fn can_fast_cursor_render(&self) -> bool {
        !self.full_dirty
            && !self.damage.is_dirty()
            && self.cursor_only_dirty
            && (self.cursor_save.has_saved() || self.full_renders > 0)
            && self.a11y.magnifier_pct == 100
    }

    pub(super) fn render_cursor_fast_path(&mut self) {
        self.cursor_only_dirty = false;
        let bounds = self.surface.bounds();
        if self.pointer.visible {
            let (old_rect, new_rect) = self.cursor_save.move_cursor(
                &mut self.surface,
                self.pointer.x,
                self.pointer.y,
                self.cursor_shape,
                u32::from(self.scale_pct),
            );
            if let Some(old) = old_rect.and_then(|r| r.intersect(bounds)) {
                self.damage.mark_dirty(old);
            }
            if let Some(new) = new_rect.intersect(bounds) {
                self.damage.mark_dirty(new);
            }
        } else if let Some(old) = self
            .cursor_save
            .restore(&mut self.surface)
            .and_then(|r| r.intersect(bounds))
        {
            self.damage.mark_dirty(old);
        }
        self.last_damage = self.damage.take_damage();
        self.cursor_fast_renders = self.cursor_fast_renders.saturating_add(1);
    }

    pub(super) fn enqueue_pending_cursor_damage(&mut self) {
        if !self.cursor_only_dirty {
            return;
        }
        let bounds = self.surface.bounds();
        if let Some(prev) = self
            .cursor_save
            .saved_rect()
            .and_then(|r| r.intersect(bounds))
        {
            self.damage.mark_dirty(prev);
        }
        if self.pointer.visible {
            let next = cursor_bounds(
                self.pointer.x,
                self.pointer.y,
                self.cursor_shape,
                u32::from(self.scale_pct),
            );
            if let Some(clamped) = next.intersect(bounds) {
                self.damage.mark_dirty(clamped);
            }
        }
    }

    pub(super) fn finish_full_render_cursor(&mut self) {
        self.cursor_save.clear();
        if self.pointer.visible {
            let _ = self.cursor_save.save_and_draw(
                &mut self.surface,
                self.pointer.x,
                self.pointer.y,
                self.cursor_shape,
                u32::from(self.scale_pct),
            );
        }
        self.full_dirty = false;
        self.cursor_only_dirty = false;
        self.full_renders = self.full_renders.saturating_add(1);
    }
}
