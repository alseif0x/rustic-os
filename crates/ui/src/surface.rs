// SPDX-License-Identifier: Apache-2.0
//! 2D integer geometry, off-screen `0xAARRGGBB` pixel surfaces, damage tracking,
//! linear framebuffer blitting, and bounded region capture.

use alloc::collections::BTreeSet;
use alloc::vec;
use alloc::vec::Vec;

use crate::color::{Color, PixelFormat, blend_argb};
use crate::draw::span_all_opaque;

/// Maximum individual dirty rectangles tracked before coalescing into a bounding union.
pub const MAX_DAMAGE_RECTS: usize = 16;

const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV1A_PRIME: u64 = 0x0100_0000_01b3;

/// Axis-aligned integer rectangle with signed origin and unsigned extent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: u32,
    pub h: u32,
}

impl Rect {
    /// Creates a new rectangle.
    pub const fn new(x: i32, y: i32, w: u32, h: u32) -> Self {
        Self { x, y, w, h }
    }

    /// Returns `true` when the rectangle has zero width or zero height.
    pub const fn is_empty(self) -> bool {
        self.w == 0 || self.h == 0
    }

    /// Returns the exclusive right edge (`x + w`, saturated to `i32::MAX`).
    pub const fn right(self) -> i32 {
        self.x.saturating_add_unsigned(self.w)
    }

    /// Returns the exclusive bottom edge (`y + h`, saturated to `i32::MAX`).
    pub const fn bottom(self) -> i32 {
        self.y.saturating_add_unsigned(self.h)
    }

    /// Returns the non-empty intersection of `self` and `other`, or `None` if disjoint.
    pub const fn intersect(self, other: Self) -> Option<Self> {
        if self.is_empty() || other.is_empty() {
            return None;
        }
        let ax0 = self.x as i64;
        let ay0 = self.y as i64;
        let ax1 = ax0 + self.w as i64;
        let ay1 = ay0 + self.h as i64;

        let bx0 = other.x as i64;
        let by0 = other.y as i64;
        let bx1 = bx0 + other.w as i64;
        let by1 = by0 + other.h as i64;

        let x0 = if ax0 > bx0 { ax0 } else { bx0 };
        let y0 = if ay0 > by0 { ay0 } else { by0 };
        let x1 = if ax1 < bx1 { ax1 } else { bx1 };
        let y1 = if ay1 < by1 { ay1 } else { by1 };

        if x1 <= x0 || y1 <= y0 {
            return None;
        }
        Some(Self {
            x: x0 as i32,
            y: y0 as i32,
            w: (x1 - x0) as u32,
            h: (y1 - y0) as u32,
        })
    }

    /// Returns the smallest rectangle containing both `self` and `other`.
    pub const fn union(self, other: Self) -> Self {
        if self.is_empty() {
            return other;
        }
        if other.is_empty() {
            return self;
        }
        let ax0 = self.x as i64;
        let ay0 = self.y as i64;
        let ax1 = ax0 + self.w as i64;
        let ay1 = ay0 + self.h as i64;

        let bx0 = other.x as i64;
        let by0 = other.y as i64;
        let bx1 = bx0 + other.w as i64;
        let by1 = by0 + other.h as i64;

        let x0 = if ax0 < bx0 { ax0 } else { bx0 };
        let y0 = if ay0 < by0 { ay0 } else { by0 };
        let x1 = if ax1 > bx1 { ax1 } else { bx1 };
        let y1 = if ay1 > by1 { ay1 } else { by1 };

        let w_span = x1 - x0;
        let h_span = y1 - y0;
        let w = if w_span > u32::MAX as i64 {
            u32::MAX
        } else {
            w_span as u32
        };
        let h = if h_span > u32::MAX as i64 {
            u32::MAX
        } else {
            h_span as u32
        };
        Self {
            x: x0 as i32,
            y: y0 as i32,
            w,
            h,
        }
    }

    /// Returns `true` if point `(x, y)` lies strictly inside `[x, right) x [y, bottom)`.
    pub const fn contains_point(self, x: i32, y: i32) -> bool {
        if self.is_empty() {
            return false;
        }
        let px = x as i64;
        let py = y as i64;
        let x0 = self.x as i64;
        let y0 = self.y as i64;
        px >= x0 && px < x0 + self.w as i64 && py >= y0 && py < y0 + self.h as i64
    }

    /// Returns `true` if both rectangles are non-empty and `inner` lies wholly inside `self`.
    pub const fn contains_rect(self, inner: Self) -> bool {
        if self.is_empty() || inner.is_empty() {
            return false;
        }
        let ox0 = self.x as i64;
        let oy0 = self.y as i64;
        let ox1 = ox0 + self.w as i64;
        let oy1 = oy0 + self.h as i64;

        let ix0 = inner.x as i64;
        let iy0 = inner.y as i64;
        let ix1 = ix0 + inner.w as i64;
        let iy1 = iy0 + inner.h as i64;

        ix0 >= ox0 && iy0 >= oy0 && ix1 <= ox1 && iy1 <= oy1
    }
}

/// Captured pixel payload and verification metrics for a bounded region.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureResult {
    pub rect: Rect,
    pub rgb_bytes: Vec<u8>,
    pub fnv1a_hash: u64,
    pub non_bg_pixels: u32,
    pub distinct_colors: u32,
}

/// Bounded dirty-rectangle accumulator with automatic bounding-box coalescing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DamageTracker {
    rects: Vec<Rect>,
}

impl DamageTracker {
    /// Creates an empty damage tracker.
    pub const fn new() -> Self {
        Self { rects: Vec::new() }
    }

    /// Records `rect` as dirty, coalescing into a single union rect when capacity is reached.
    pub fn mark_dirty(&mut self, rect: Rect) {
        if rect.is_empty() {
            return;
        }
        if self
            .rects
            .iter()
            .any(|existing| existing.contains_rect(rect))
        {
            return;
        }
        if self.rects.len() < MAX_DAMAGE_RECTS {
            self.rects.push(rect);
        } else {
            let mut combined = rect;
            for &existing in &self.rects {
                combined = combined.union(existing);
            }
            self.rects.clear();
            self.rects.push(combined);
        }
    }

    /// Returns `true` if at least one dirty rectangle is queued.
    pub fn is_dirty(&self) -> bool {
        !self.rects.is_empty()
    }

    /// Returns the currently queued dirty rectangles.
    pub fn rects(&self) -> &[Rect] {
        &self.rects
    }

    /// Clears all queued dirty rectangles.
    pub fn clear(&mut self) {
        self.rects.clear();
    }

    /// Drains and returns all queued dirty rectangles, leaving the tracker clean.
    pub fn take_damage(&mut self) -> Vec<Rect> {
        core::mem::take(&mut self.rects)
    }

    /// Coalesces overlapping or redundant dirty rectangles in place whenever two rectangles
    /// share pixels and their bounding union adds no extra area (or eliminates overlap), while
    /// preserving disjoint bands (e.g. top bar + bottom dock) as separate rectangles.
    pub fn coalesce_rects(rects: &mut Vec<Rect>) {
        rects.retain(|r| !r.is_empty());
        let mut changed = true;
        while changed && rects.len() > 1 {
            changed = false;
            'outer: for i in 0..rects.len() {
                for j in (i + 1)..rects.len() {
                    let a = rects[i];
                    let b = rects[j];
                    if a.contains_rect(b) {
                        rects.swap_remove(j);
                        changed = true;
                        break 'outer;
                    }
                    if b.contains_rect(a) {
                        rects[i] = b;
                        rects.swap_remove(j);
                        changed = true;
                        break 'outer;
                    }
                    if a.intersect(b).is_some() {
                        let u = a.union(b);
                        let u_area = u64::from(u.w).saturating_mul(u64::from(u.h));
                        let sum_area = u64::from(a.w)
                            .saturating_mul(u64::from(a.h))
                            .saturating_add(u64::from(b.w).saturating_mul(u64::from(b.h)));
                        if u_area <= sum_area {
                            rects[i] = u;
                            rects.swap_remove(j);
                            changed = true;
                            break 'outer;
                        }
                    }
                }
            }
        }
    }
}

/// Software-rendered off-screen pixel buffer storing packed `0xAARRGGBB` pixels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Surface {
    width: u32,
    height: u32,
    pixels: Vec<u32>,
}

impl Surface {
    /// Allocates a `width x height` surface initialized to `fill`.
    pub fn new(width: u32, height: u32, fill: Color) -> Self {
        let len = (width as usize)
            .checked_mul(height as usize)
            .expect("surface pixel count overflow");
        Self {
            width,
            height,
            pixels: vec![fill.to_argb_u32(); len],
        }
    }

    /// Returns surface width in pixels.
    pub const fn width(&self) -> u32 {
        self.width
    }

    /// Returns surface height in pixels.
    pub const fn height(&self) -> u32 {
        self.height
    }

    /// Returns the surface bounding rectangle `(0, 0, width, height)`.
    pub const fn bounds(&self) -> Rect {
        Rect::new(0, 0, self.width, self.height)
    }

    /// Returns the immutable backing `0xAARRGGBB` pixel slice.
    pub fn pixels(&self) -> &[u32] {
        &self.pixels
    }

    /// Returns the mutable backing `0xAARRGGBB` pixel slice.
    pub fn pixels_mut(&mut self) -> &mut [u32] {
        &mut self.pixels
    }

    /// Fills the entire surface with `color`.
    pub fn clear(&mut self, color: Color) {
        rustic_simd_blit::fill_u32(&mut self.pixels, color.to_argb_u32());
    }

    /// Writes or alpha-blends a single pixel at `(x, y)`; out-of-bounds writes are ignored.
    pub fn set_pixel(&mut self, x: i32, y: i32, color: Color) {
        if x < 0 || y < 0 || color.a == 0 {
            return;
        }
        let ux = x as u32;
        let uy = y as u32;
        if ux >= self.width || uy >= self.height {
            return;
        }
        let idx = uy as usize * self.width as usize + ux as usize;
        if color.a == 255 {
            self.pixels[idx] = color.to_argb_u32();
        } else {
            let dst = Color::from_argb_u32(self.pixels[idx]);
            self.pixels[idx] = color.blend_over(dst).to_argb_u32();
        }
    }

    /// Reads the pixel color at `(x, y)`, returning `None` if out of bounds.
    pub fn get_pixel(&self, x: i32, y: i32) -> Option<Color> {
        if x < 0 || y < 0 {
            return None;
        }
        let ux = x as u32;
        let uy = y as u32;
        if ux >= self.width || uy >= self.height {
            return None;
        }
        let idx = uy as usize * self.width as usize + ux as usize;
        self.pixels.get(idx).copied().map(Color::from_argb_u32)
    }

    /// Fills `rect` (clamped to surface bounds) with `color`, blending if translucent.
    pub fn fill_rect(&mut self, rect: Rect, color: Color) {
        if color.a == 0 {
            return;
        }
        let Some(vis) = rect.intersect(self.bounds()) else {
            return;
        };
        let stride = self.width as usize;
        let x0 = vis.x as usize;
        let x1 = x0 + vis.w as usize;
        let argb = color.to_argb_u32();
        for row in 0..(vis.h as usize) {
            let row_start = (vis.y as usize + row) * stride;
            let span = &mut self.pixels[row_start + x0..row_start + x1];
            if color.a == 255 {
                rustic_simd_blit::fill_u32(span, argb);
            } else if span_all_opaque(span) {
                rustic_simd_blit::blend_solid_row(span, argb);
            } else {
                for px in span.iter_mut() {
                    let dst = Color::from_argb_u32(*px);
                    *px = color.blend_over(dst).to_argb_u32();
                }
            }
        }
    }

    /// Draws an inner rectangular outline of `thickness` pixels along the edges of `rect`.
    pub fn draw_rect_outline(&mut self, rect: Rect, thickness: u32, color: Color) {
        if rect.is_empty() || thickness == 0 || color.a == 0 {
            return;
        }
        let double_t = thickness.saturating_mul(2);
        if double_t >= rect.w || double_t >= rect.h {
            self.fill_rect(rect, color);
            return;
        }
        // Top and bottom full-width edges.
        self.fill_rect(Rect::new(rect.x, rect.y, rect.w, thickness), color);
        self.fill_rect(
            Rect::new(
                rect.x,
                rect.y.saturating_add_unsigned(rect.h - thickness),
                rect.w,
                thickness,
            ),
            color,
        );
        // Left and right middle edges (non-overlapping with corners).
        let mid_y = rect.y.saturating_add_unsigned(thickness);
        let mid_h = rect.h - double_t;
        self.fill_rect(Rect::new(rect.x, mid_y, thickness, mid_h), color);
        self.fill_rect(
            Rect::new(
                rect.x.saturating_add_unsigned(rect.w - thickness),
                mid_y,
                thickness,
                mid_h,
            ),
            color,
        );
    }

    /// Blits another [`Surface`] onto `self` at `(dst_x, dst_y)`, optionally clipped to `clip`.
    pub fn blit(&mut self, dst_x: i32, dst_y: i32, src: &Self, clip: Option<Rect>) {
        self.blit_argb_slice(dst_x, dst_y, src.width, src.height, &src.pixels, clip);
    }

    /// Blits a raw `0xAARRGGBB` pixel slice (`src_w x src_h`) onto `self` at `(dst_x, dst_y)`.
    pub fn blit_argb_slice(
        &mut self,
        dst_x: i32,
        dst_y: i32,
        src_w: u32,
        src_h: u32,
        src: &[u32],
        clip: Option<Rect>,
    ) {
        if src_w == 0 || src_h == 0 {
            return;
        }
        let Some(needed) = (src_w as usize).checked_mul(src_h as usize) else {
            return;
        };
        if src.len() < needed {
            return;
        }
        let dst_rect = Rect::new(dst_x, dst_y, src_w, src_h);
        let Some(mut vis) = dst_rect.intersect(self.bounds()) else {
            return;
        };
        if let Some(clip_rect) = clip {
            let Some(clipped) = vis.intersect(clip_rect) else {
                return;
            };
            vis = clipped;
        }

        let src_off_x = (vis.x as i64 - dst_x as i64) as usize;
        let src_off_y = (vis.y as i64 - dst_y as i64) as usize;
        let dst_stride = self.width as usize;
        let src_stride = src_w as usize;
        let vis_w = vis.w as usize;
        let dst_x0 = vis.x as usize;

        for row in 0..(vis.h as usize) {
            let sy = src_off_y + row;
            let dy = vis.y as usize + row;
            let src_start = sy * src_stride + src_off_x;
            let dst_start = dy * dst_stride + dst_x0;
            let src_row = &src[src_start..src_start + vis_w];
            let dst_row = &mut self.pixels[dst_start..dst_start + vis_w];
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

    /// Safely copies only clamped `dirty_rects` into an arbitrary linear framebuffer byte slice.
    pub fn copy_to_linear_fb(
        &self,
        fb: &mut [u8],
        pitch_bytes: usize,
        fmt: PixelFormat,
        dirty_rects: &[Rect],
    ) {
        let bpp = fmt.bytes_per_pixel as usize;
        if bpp == 0 || pitch_bytes == 0 || self.width == 0 || self.height == 0 {
            return;
        }
        let stride = self.width as usize;
        for &rect in dirty_rects {
            let Some(vis) = rect.intersect(self.bounds()) else {
                continue;
            };
            let Some(x_byte_off) = (vis.x as usize).checked_mul(bpp) else {
                continue;
            };
            if x_byte_off >= pitch_bytes {
                continue;
            }
            let avail_in_pitch = pitch_bytes - x_byte_off;

            for row in 0..(vis.h as usize) {
                let y = vis.y as usize + row;
                let Some(fb_row_start) = y.checked_mul(pitch_bytes) else {
                    break;
                };
                let Some(fb_start) = fb_row_start.checked_add(x_byte_off) else {
                    break;
                };
                if fb_start >= fb.len() {
                    break;
                }
                let avail_in_fb = fb.len() - fb_start;
                let max_cols = avail_in_pitch.min(avail_in_fb) / bpp;
                let cols = (vis.w as usize).min(max_cols);
                if cols == 0 {
                    continue;
                }

                let src_start = y * stride + vis.x as usize;
                let src_slice = &self.pixels[src_start..src_start + cols];
                let dst_slice = &mut fb[fb_start..fb_start + cols * bpp];

                if bpp == 4 {
                    let (chunks, _) = dst_slice.as_chunks_mut::<4>();
                    for (dst_px, &argb) in chunks.iter_mut().zip(src_slice.iter()) {
                        *dst_px = fmt.pack_u32(Color::from_argb_u32(argb)).to_le_bytes();
                    }
                } else {
                    for (i, &argb) in src_slice.iter().enumerate() {
                        fmt.write_pixel(
                            &mut dst_slice[i * bpp..(i + 1) * bpp],
                            Color::from_argb_u32(argb),
                        );
                    }
                }
            }
        }
    }

    /// Captures RGB bytes and deterministic verification metrics for `rect`.
    ///
    /// Returns `None` if `rect` is empty or extends outside `(0, 0, self.width, self.height)`.
    pub fn capture_region(&self, rect: Rect, bg: Color) -> Option<CaptureResult> {
        if rect.is_empty() || !self.bounds().contains_rect(rect) {
            return None;
        }
        let pixel_count = (rect.w as usize).checked_mul(rect.h as usize)?;
        let byte_count = pixel_count.checked_mul(3)?;
        let mut rgb_bytes = Vec::with_capacity(byte_count);
        let mut hash = FNV1A_OFFSET_BASIS;
        let mut non_bg_pixels: u32 = 0;
        let mut distinct = BTreeSet::<u32>::new();

        let stride = self.width as usize;
        let bg_rgb = (bg.r, bg.g, bg.b);

        for row in 0..(rect.h as usize) {
            let y = rect.y as usize + row;
            let row_start = y * stride + rect.x as usize;
            let span = &self.pixels[row_start..row_start + rect.w as usize];
            for &argb in span {
                let c = Color::from_argb_u32(argb);
                rgb_bytes.push(c.r);
                rgb_bytes.push(c.g);
                rgb_bytes.push(c.b);

                hash ^= u64::from(c.r);
                hash = hash.wrapping_mul(FNV1A_PRIME);
                hash ^= u64::from(c.g);
                hash = hash.wrapping_mul(FNV1A_PRIME);
                hash ^= u64::from(c.b);
                hash = hash.wrapping_mul(FNV1A_PRIME);

                if (c.r, c.g, c.b) != bg_rgb {
                    non_bg_pixels += 1;
                }
                let rgb24 = ((c.r as u32) << 16) | ((c.g as u32) << 8) | (c.b as u32);
                distinct.insert(rgb24);
            }
        }

        Some(CaptureResult {
            rect,
            rgb_bytes,
            fnv1a_hash: hash,
            non_bg_pixels,
            distinct_colors: distinct.len() as u32,
        })
    }
}
