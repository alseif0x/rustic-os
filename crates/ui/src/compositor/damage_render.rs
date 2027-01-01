// SPDX-License-Identifier: Apache-2.0
//! Damage-clipped cursor save-under buffer and clipped surface blitting helpers (`M90`).
//!
//! Enables O(cursor_area) pointer movement updates by backing up the exact rectangle
//! beneath the cursor before painting [`draw_cursor_aa`] and restoring it directly
//! on the next pointer move without re-rendering the entire desktop surface.

use alloc::vec::Vec;

use crate::color::{Color, blend_argb};
use crate::draw::span_all_opaque;
use crate::icons::{CursorShape, CursorSprite, IconAtlas, cursor_bounds};
use crate::shadow::{ShadowCache, ShadowElevation};
use crate::surface::{Rect, Surface};

use super::{
    Desktop, UiError, WIN_FLAG_ALWAYS_ON_TOP, WIN_FLAG_CENTERED, WIN_FLAG_FRAMELESS,
    WIN_FLAG_FULLSCREEN, WIN_FLAG_OVERLAY, Window, WindowChrome, WindowId,
};

/// Saved pixel rectangle beneath the active software pointer cursor.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CursorSaveUnder {
    saved_rect: Option<Rect>,
    pixels: Vec<u32>,
    cached_sprite: Option<CursorSprite>,
}

impl CursorSaveUnder {
    /// Creates an empty cursor save-under buffer.
    pub const fn new() -> Self {
        Self {
            saved_rect: None,
            pixels: Vec::new(),
            cached_sprite: None,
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
            rustic_simd_blit::copy_u32(
                &mut dst_pixels[dst_start..dst_start + vis_w],
                &self.pixels[src_start..src_start + vis_w],
            );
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

        let sprite_stale = self
            .cached_sprite
            .as_ref()
            .is_none_or(|s| !s.matches(shape, scale_pct));
        if sprite_stale {
            self.cached_sprite = Some(CursorSprite::bake(shape, scale_pct));
        }
        if let Some(ref sprite) = self.cached_sprite {
            sprite.blit_onto(surface, x, y);
        }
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
        if span_all_opaque(src_row) {
            rustic_simd_blit::copy_u32(dst_row, src_row);
        } else if span_all_opaque(dst_row) {
            rustic_simd_blit::blend_argb_over_opaque_row(dst_row, src_row);
        } else {
            for (dst_px, &src_argb) in dst_row.iter_mut().zip(src_row.iter()) {
                let alpha = src_argb >> 24;
                if alpha == 255 {
                    *dst_px = src_argb;
                } else if alpha > 0 {
                    *dst_px = blend_argb(src_argb, *dst_px);
                }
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

/// Clamps a normal decorated window's size and origin so oversized or off-edge windows stay
/// inside `work` without spawning past any screen edge, while preserving explicit in-screen
/// coordinates (such as low-level `ui open` / authorized `ui capture` API calls).
pub(super) fn clamp_normal_window_bounds(mut bounds: Rect, work: Rect) -> Rect {
    let max_w = work.w.max(1);
    let max_h = work.h.max(1);
    let oversized_h = bounds.h >= max_h;
    if bounds.w > max_w {
        bounds.w = max_w;
    }
    if bounds.h > max_h {
        bounds.h = max_h;
    }
    let max_x = work.right().saturating_sub(bounds.w as i32).max(work.x);
    let max_y = work.bottom().saturating_sub(bounds.h as i32).max(work.y);
    bounds.x = bounds.x.clamp(work.x, max_x);
    if bounds.y < 0 || oversized_h {
        bounds.y = work.y;
    } else if bounds.y > max_y {
        bounds.y = max_y;
    }
    bounds
}

/// Smart-cascades `bounds` by `(+28, +28)` (wrapping cleanly inside `work`) whenever another
/// visible non-overlay window on `active_workspace` already occupies the exact same `(x, y)`.
pub(super) fn cascade_window_bounds(
    mut bounds: Rect,
    windows: &[Window],
    active_workspace: u8,
    work: Rect,
) -> Rect {
    const CASCADE_STEP: i32 = 28;
    let max_x = work.right().saturating_sub(bounds.w as i32).max(work.x);
    let max_y = work.bottom().saturating_sub(bounds.h as i32).max(work.y);
    let span_x = (max_x - work.x + 1).max(1);
    let span_y = (max_y - work.y + 1).max(1);
    for _ in 0..super::MAX_WINDOWS {
        let collides = windows.iter().any(|existing| {
            existing.visible
                && existing.workspace == active_workspace
                && (existing.flags & WIN_FLAG_OVERLAY) == 0
                && existing.bounds.x == bounds.x
                && existing.bounds.y == bounds.y
        });
        if !collides {
            break;
        }
        let next_x = bounds.x.saturating_add(CASCADE_STEP);
        let next_y = bounds.y.saturating_add(CASCADE_STEP);
        bounds.x = if next_x <= max_x {
            next_x
        } else {
            work.x + (next_x - work.x).rem_euclid(span_x)
        };
        bounds.y = if next_y <= max_y {
            next_y
        } else {
            work.y + (next_y - work.y).rem_euclid(span_y)
        };
    }
    bounds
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
        self.shadow_cache.select_or_bake(corner_radius, elevation);
        &self.shadow_cache
    }

    /// Returns the active [`CursorSaveUnder`] buffer holding the clean pixels beneath the cursor.
    pub fn cursor_save(&self) -> &CursorSaveUnder {
        &self.cursor_save
    }

    /// Marks the entire desktop surface dirty so the next render pass blits every pixel.
    pub fn mark_full_dirty(&mut self) {
        self.full_dirty = true;
        self.cursor_only_dirty = false;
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
            let scale = self.chrome_scale_pct();
            let (old_rect, new_rect) = self.cursor_save.move_cursor(
                &mut self.surface,
                self.pointer.x,
                self.pointer.y,
                self.cursor_shape,
                scale,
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
        let bounds = self.surface.bounds();
        let prev = self
            .cursor_save
            .saved_rect()
            .and_then(|r| r.intersect(bounds));
        let next = self
            .pointer
            .visible
            .then(|| {
                cursor_bounds(
                    self.pointer.x,
                    self.pointer.y,
                    self.cursor_shape,
                    self.chrome_scale_pct(),
                )
                .intersect(bounds)
            })
            .flatten();
        if !self.cursor_only_dirty && prev == next {
            return;
        }
        if let Some(p) = prev {
            self.damage.mark_dirty(p);
        }
        if let Some(n) = next {
            self.damage.mark_dirty(n);
        }
    }

    pub(super) fn finish_full_render_cursor(&mut self) {
        self.cursor_save.clear();
        if self.pointer.visible {
            let scale = self.chrome_scale_pct();
            let _ = self.cursor_save.save_and_draw(
                &mut self.surface,
                self.pointer.x,
                self.pointer.y,
                self.cursor_shape,
                scale,
            );
        }
        self.full_dirty = false;
        self.cursor_only_dirty = false;
        self.full_renders = self.full_renders.saturating_add(1);
    }

    /// Blits a full-resolution 1:1 `0xAARRGGBB` dirty tile into `id`'s persistent client
    /// [`Surface`] at `(dst_x, dst_y)` without clearing prior pixels (`M102`).
    ///
    /// Re-allocates the window's client surface to match `client_rect` when `reset` is `true`
    /// or when the surface is missing or resized, copies `(width x height)` pixels 1:1, and
    /// marks only the damaged rectangle (or full window bounds on allocation/reset) dirty.
    #[allow(clippy::too_many_arguments)]
    pub fn blit_window_surface_rect(
        &mut self,
        id: WindowId,
        dst_x: u32,
        dst_y: u32,
        width: u32,
        height: u32,
        argb: &[u32],
        reset: bool,
    ) -> Result<(), UiError> {
        let pos = self
            .windows
            .iter()
            .position(|w| w.id == id)
            .ok_or(UiError::WindowNotFound)?;
        let client_rect = self.window_client_rect(&self.windows[pos]);
        let win_bounds = self.windows[pos].bounds;
        if client_rect.is_empty() || width == 0 || height == 0 {
            return Err(UiError::InvalidGeometry);
        }
        let end_x = dst_x.checked_add(width).ok_or(UiError::OutOfBounds)?;
        let end_y = dst_y.checked_add(height).ok_or(UiError::OutOfBounds)?;
        if end_x > client_rect.w || end_y > client_rect.h {
            return Err(UiError::OutOfBounds);
        }
        let expected_pixels = (width as usize)
            .checked_mul(height as usize)
            .ok_or(UiError::OutOfBounds)?;
        if argb.len() < expected_pixels {
            return Err(UiError::OutOfBounds);
        }

        let bg = Color::from_argb_u32(0xFF14_1922);
        let needs_alloc = reset
            || self.windows[pos]
                .client_surface
                .as_ref()
                .is_none_or(|s| s.width() != client_rect.w || s.height() != client_rect.h);
        if needs_alloc {
            self.windows[pos].client_surface = Some(Surface::new(client_rect.w, client_rect.h, bg));
        }

        let surf_w = client_rect.w as usize;
        let tile_w = width as usize;
        let tile_h = height as usize;
        let dx0 = dst_x as usize;
        let dy0 = dst_y as usize;
        if let Some(ref mut surf) = self.windows[pos].client_surface {
            let dst_pixels = surf.pixels_mut();
            for row in 0..tile_h {
                let src_start = row * tile_w;
                let dst_start = (dy0 + row) * surf_w + dx0;
                dst_pixels[dst_start..dst_start + tile_w]
                    .copy_from_slice(&argb[src_start..src_start + tile_w]);
            }
        }

        let tile_opaque = span_all_opaque(&argb[..expected_pixels]);
        if needs_alloc {
            self.set_client_opaque_flag(id, tile_opaque);
            self.mark_clamped_dirty(win_bounds);
        } else {
            if !tile_opaque {
                self.set_client_opaque_flag(id, false);
            }
            let dirty = Rect::new(
                client_rect.x.saturating_add(dst_x as i32),
                client_rect.y.saturating_add(dst_y as i32),
                width,
                height,
            );
            if let Some(in_win) = dirty.intersect(win_bounds) {
                self.mark_clamped_dirty(in_win);
            }
        }
        Ok(())
    }

    /// Replaces `id`'s client surface with `new_surface`, computing the exact SIMD row/column
    /// diff bounding box against the previous same-sized surface so `ui.set_scene` redraws only
    /// damage pixels that actually changed. Returns the previous [`Surface`] for zero-allocation
    /// scratch reuse.
    pub fn replace_window_surface_diff(
        &mut self,
        id: WindowId,
        new_surface: Surface,
    ) -> Result<Option<Surface>, UiError> {
        let opaque = span_all_opaque(new_surface.pixels());
        let pos = self
            .windows
            .iter()
            .position(|w| w.id == id)
            .ok_or(UiError::WindowNotFound)?;
        let win_bounds = self.windows[pos].bounds;
        let client_rect = self.window_client_rect(&self.windows[pos]);
        let was_opaque = self.is_client_opaque(id);

        let diff_rect: Option<Option<Rect>> = self.windows[pos]
            .client_surface
            .as_ref()
            .filter(|old| {
                old.width() == new_surface.width()
                    && old.height() == new_surface.height()
                    && was_opaque == opaque
            })
            .map(|old| surface_diff_bounds(old, &new_surface));

        let old_surface = self.windows[pos].client_surface.replace(new_surface);
        self.set_client_opaque_flag(id, opaque);

        match diff_rect {
            Some(Some(local_diff)) => {
                let dirty = Rect::new(
                    client_rect.x.saturating_add(local_diff.x),
                    client_rect.y.saturating_add(local_diff.y),
                    local_diff.w,
                    local_diff.h,
                );
                if let Some(in_win) = dirty.intersect(win_bounds) {
                    self.mark_clamped_dirty(in_win);
                }
            }
            Some(None) => {
                // Bit-identical client surface: skip marking redundant pixel damage.
            }
            None => {
                self.mark_clamped_dirty(win_bounds);
            }
        }
        Ok(old_surface)
    }

    /// Replaces `id`'s [`crate::SemanticTree`] right after a diffed client-surface update,
    /// keeping focus/caret bookkeeping in sync without clobbering tight surface damage with a
    /// full-window dirty rectangle unless focus/caret visuals actually changed.
    pub fn set_window_tree_after_surface(
        &mut self,
        id: WindowId,
        tree: crate::SemanticTree,
    ) -> Result<(), UiError> {
        let pos = self
            .windows
            .iter()
            .position(|w| w.id == id)
            .ok_or(UiError::WindowNotFound)?;
        let old_focused_id = self.windows[pos].tree.focused_node();
        let old_focused_bounds = old_focused_id
            .and_then(|fid| self.windows[pos].tree.get(fid))
            .map(|n| n.bounds);
        let old_focused_val = old_focused_id.and_then(|fid| {
            self.windows[pos]
                .tree
                .get(fid)
                .filter(|n| n.role == crate::Role::TextInput)
                .map(|n| (fid, n.value.clone()))
        });
        let new_focused_id = tree.focused_node();
        let new_focused_bounds = new_focused_id
            .and_then(|fid| tree.get(fid))
            .map(|n| n.bounds);
        let new_focused_val = new_focused_id.and_then(|fid| {
            tree.get(fid)
                .filter(|n| n.role == crate::Role::TextInput)
                .map(|n| (fid, n.value.clone()))
        });
        let old_caret = self.text_caret;
        let has_surface = self.windows[pos].client_surface.is_some();
        let client_rect = self.window_client_rect(&self.windows[pos]);
        let win_bounds = self.windows[pos].bounds;

        self.windows[pos].tree = tree;

        if let Some((hwid, hnid)) = self.hovered_node
            && hwid == id
            && self.windows[pos]
                .tree
                .get(hnid)
                .is_none_or(|n| n.is_disabled())
        {
            self.hovered_node = None;
        }
        if let Some((pwid, pnid)) = self.pressed_node
            && pwid == id
            && self.windows[pos]
                .tree
                .get(pnid)
                .is_none_or(|n| n.is_disabled())
        {
            self.pressed_node = None;
            self.pressed_inside = false;
        }

        if let Some((fid, new_val)) = new_focused_val {
            let char_len = new_val.chars().count();
            let same_val = old_focused_val
                .as_ref()
                .is_some_and(|(oid, ov)| *oid == fid && *ov == new_val);
            if same_val
                && let Some((cw, cn, pos_idx)) = self.text_caret
                && cw == id
                && cn == fid
            {
                self.text_caret = Some((id, fid, pos_idx.min(char_len)));
            } else if self.windows[pos].active || self.text_caret.is_some_and(|(w, _, _)| w == id) {
                self.text_caret = Some((id, fid, char_len));
                self.text_select_all = false;
                self.caret_blink_epoch_ms = self.clock_ms;
            }
        } else if self.text_caret.is_some_and(|(w, _, _)| w == id) {
            self.text_caret = None;
            self.text_select_all = false;
        }

        if !has_surface {
            self.mark_clamped_dirty(win_bounds);
        } else if old_focused_id != new_focused_id
            || old_focused_bounds != new_focused_bounds
            || old_caret != self.text_caret
        {
            let pad = 6i32;
            for b in [old_focused_bounds, new_focused_bounds]
                .into_iter()
                .flatten()
            {
                let r = Rect::new(
                    client_rect.x.saturating_add(b.x).saturating_sub(pad),
                    client_rect.y.saturating_add(b.y).saturating_sub(pad),
                    b.w.saturating_add((pad as u32) * 2),
                    b.h.saturating_add((pad as u32) * 2),
                );
                if let Some(in_win) = r.intersect(win_bounds) {
                    self.mark_clamped_dirty(in_win);
                }
            }
        }
        Ok(())
    }
}

/// Computes the exact tight bounding box of pixels that differ between two identically sized
/// [`Surface`]s using SIMD row comparisons (`rustic_simd_blit::diff_u32_span`).
pub fn surface_diff_bounds(old: &Surface, new: &Surface) -> Option<Rect> {
    if old.width() != new.width() || old.height() != new.height() {
        return Some(new.bounds());
    }
    let w = old.width() as usize;
    let h = old.height() as usize;
    if w == 0 || h == 0 {
        return None;
    }
    let old_px = old.pixels();
    let new_px = new.pixels();
    let mut min_x = usize::MAX;
    let mut min_y = usize::MAX;
    let mut max_x = 0usize;
    let mut max_y = 0usize;
    for y in 0..h {
        let start = y * w;
        if let Some((first, last)) =
            rustic_simd_blit::diff_u32_span(&old_px[start..start + w], &new_px[start..start + w])
        {
            if min_y == usize::MAX {
                min_y = y;
            }
            max_y = y + 1;
            min_x = min_x.min(first);
            max_x = max_x.max(last);
        }
    }
    if min_y == usize::MAX {
        None
    } else {
        Some(Rect::new(
            min_x as i32,
            min_y as i32,
            (max_x - min_x) as u32,
            (max_y - min_y) as u32,
        ))
    }
}

#[cfg(test)]
mod tests {
    use alloc::{string::String, vec};

    use super::*;

    #[test]
    fn blit_window_surface_rect_preserves_disjoint_tiles_resets_and_checks_bounds() {
        let mut desktop = Desktop::new(640, 480);
        let wid = desktop
            .open_window(7, String::from("Wayland"), Rect::new(20, 40, 200, 160))
            .unwrap();
        let client = desktop.window(wid).unwrap().client_rect();
        let _ = desktop.render();

        let red = 0xFFFF_1122u32;
        let blue = 0xFF33_44FFu32;
        let tile_a = vec![red; 16 * 12];
        let tile_b = vec![blue; 20 * 10];

        desktop
            .blit_window_surface_rect(wid, 4, 6, 16, 12, &tile_a, true)
            .unwrap();
        desktop
            .blit_window_surface_rect(wid, 40, 30, 20, 10, &tile_b, false)
            .unwrap();

        let surf = desktop
            .window(wid)
            .unwrap()
            .client_surface
            .as_ref()
            .unwrap();
        assert_eq!((surf.width(), surf.height()), (client.w, client.h));
        assert_eq!(surf.get_pixel(4, 6), Some(Color::from_argb_u32(red)));
        assert_eq!(surf.get_pixel(19, 17), Some(Color::from_argb_u32(red)));
        assert_eq!(surf.get_pixel(40, 30), Some(Color::from_argb_u32(blue)));
        assert_eq!(surf.get_pixel(59, 39), Some(Color::from_argb_u32(blue)));
        assert_eq!(
            surf.get_pixel(0, 0),
            Some(Color::from_argb_u32(0xFF14_1922))
        );

        // Drain damage, then blit one tile with reset=false and check exact dirty rect.
        let _ = desktop.render();
        let green = 0xFF11_CC55u32;
        desktop
            .blit_window_surface_rect(wid, 10, 10, 8, 6, &[green; 48], false)
            .unwrap();
        assert!(
            desktop
                .damage()
                .rects()
                .contains(&Rect::new(client.x + 10, client.y + 10, 8, 6))
        );
        let surf2 = desktop
            .window(wid)
            .unwrap()
            .client_surface
            .as_ref()
            .unwrap();
        assert_eq!(surf2.get_pixel(10, 10), Some(Color::from_argb_u32(green)));
        assert_eq!(surf2.get_pixel(40, 30), Some(Color::from_argb_u32(blue)));

        // Reset clears prior tiles.
        desktop
            .blit_window_surface_rect(wid, 0, 0, 4, 4, &[red; 16], true)
            .unwrap();
        let surf3 = desktop
            .window(wid)
            .unwrap()
            .client_surface
            .as_ref()
            .unwrap();
        assert_eq!(surf3.get_pixel(0, 0), Some(Color::from_argb_u32(red)));
        assert_eq!(
            surf3.get_pixel(40, 30),
            Some(Color::from_argb_u32(0xFF14_1922))
        );

        // Reject invalid geometry, out-of-bounds rects, truncated slices, and missing windows.
        assert_eq!(
            desktop.blit_window_surface_rect(wid, 0, 0, 0, 4, &tile_a, false),
            Err(UiError::InvalidGeometry)
        );
        assert_eq!(
            desktop.blit_window_surface_rect(wid, client.w, 0, 1, 1, &[red], false),
            Err(UiError::OutOfBounds)
        );
        assert_eq!(
            desktop.blit_window_surface_rect(wid, 0, client.h - 2, 4, 4, &tile_a, false),
            Err(UiError::OutOfBounds)
        );
        assert_eq!(
            desktop.blit_window_surface_rect(wid, u32::MAX, 0, 2, 1, &[red, red], false),
            Err(UiError::OutOfBounds)
        );
        assert_eq!(
            desktop.blit_window_surface_rect(wid, 0, 0, 4, 4, &[red; 15], false),
            Err(UiError::OutOfBounds)
        );
        assert_eq!(
            desktop.blit_window_surface_rect(999, 0, 0, 1, 1, &[red], false),
            Err(UiError::WindowNotFound)
        );
    }

    #[test]
    fn replace_window_surface_diff_marks_only_changed_textbox_bounds() {
        let mut desktop = Desktop::new(1024, 768);
        let wid = desktop
            .open_window(7, String::from("Editor"), Rect::new(40, 60, 640, 480))
            .unwrap();
        let client = desktop.window_client_rect(desktop.window(wid).unwrap());
        let bg = Color::rgb(0x18, 0x20, 0x2B);
        let s1 = Surface::new(client.w, client.h, bg);
        assert!(
            desktop
                .replace_window_surface_diff(wid, s1)
                .unwrap()
                .is_none()
        );
        let _ = desktop.render();

        // Mutate a small 64x24 text-box region inside the 640x480 window.
        let mut s2 = Surface::new(client.w, client.h, bg);
        s2.fill_rect(Rect::new(100, 80, 64, 24), Color::WHITE);
        let prev = desktop.replace_window_surface_diff(wid, s2).unwrap();
        assert!(prev.is_some());

        let expected = Rect::new(client.x + 100, client.y + 80, 64, 24);
        assert_eq!(desktop.damage().rects(), &[expected]);

        // Identical redraw produces zero damage.
        let _ = desktop.render();
        let mut s3 = prev.unwrap();
        s3.clear(bg);
        s3.fill_rect(Rect::new(100, 80, 64, 24), Color::WHITE);
        let _ = desktop.replace_window_surface_diff(wid, s3).unwrap();
        assert!(!desktop.damage().is_dirty());
    }
}
