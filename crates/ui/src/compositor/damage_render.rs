// SPDX-License-Identifier: Apache-2.0
//! Damage-clipped cursor save-under buffer and clipped surface blitting helpers (`M90`).
//!
//! Enables O(cursor_area) pointer movement updates by backing up the exact rectangle
//! beneath the cursor before painting [`draw_cursor_aa`] and restoring it directly
//! on the next pointer move without re-rendering the entire desktop surface.

use alloc::vec::Vec;

use crate::color::Color;
use crate::icons::{CursorShape, cursor_bounds, draw_cursor_aa};
use crate::surface::{Rect, Surface};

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
