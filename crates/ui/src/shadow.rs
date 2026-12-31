// SPDX-License-Identifier: Apache-2.0
//! Soft elevation drop shadows backed by compact pre-baked 8-bit alpha quadrants and 1D edge
//! strips (`#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! Only the outer perimeter band around a window/card is painted; interior pixels occluded by
//! the opaque window body are skipped completely.

use alloc::vec;
use alloc::vec::Vec;

use crate::color::{blend_argb, div255_round};
use crate::draw::corner_coverage;
use crate::surface::{Rect, Surface};

const MAX_CACHED_CORNER_RADIUS: u32 = 64;

/// Elevation tiers defining soft shadow geometry and opacity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ShadowElevation {
    Card,
    Window,
    ActiveWindow,
    Floating,
}

/// Shadow parameters for a [`ShadowElevation`] tier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ShadowSpec {
    pub blur_radius: u32,
    pub spread: i32,
    pub offset_y: i32,
    pub alpha: u8,
}

impl ShadowElevation {
    /// Returns the structured shadow specification `(blur_radius, spread, offset_y, alpha)`.
    pub const fn spec(self) -> ShadowSpec {
        let (blur_radius, spread, offset_y, alpha) = self.params();
        ShadowSpec {
            blur_radius,
            spread,
            offset_y,
            alpha,
        }
    }

    /// Returns `(blur_radius, spread, offset_y, alpha)` as a tuple.
    pub const fn params(self) -> (u32, i32, i32, u8) {
        match self {
            Self::Card => (6, 0, 2, 48),
            Self::Window => (16, 0, 7, 92),
            Self::ActiveWindow => (26, 2, 12, 142),
            Self::Floating => (30, 2, 14, 152),
        }
    }

    /// Returns the union of `rect` and its full drop-shadow bounding box so dirty-rect
    /// trackers invalidate every pixel painted outside `rect` by [`ShadowCache::draw`].
    pub const fn expand_bounds(self, rect: Rect) -> Rect {
        if rect.is_empty() {
            return rect;
        }
        let spec = self.spec();
        if spec.alpha == 0 {
            return rect;
        }
        let pad = (spec.blur_radius as i64) + (spec.spread as i64);
        let sx0 = (rect.x as i64) - pad;
        let sy0 = (rect.y as i64) + (spec.offset_y as i64) - pad;
        let sx1 = (rect.x as i64) + (rect.w as i64) + pad;
        let sy1 = (rect.y as i64) + (rect.h as i64) + (spec.offset_y as i64) + pad;

        let rx0 = rect.x as i64;
        let ry0 = rect.y as i64;
        let rx1 = rx0 + rect.w as i64;
        let ry1 = ry0 + rect.h as i64;

        let ux0 = if sx0 < rx0 { sx0 } else { rx0 };
        let uy0 = if sy0 < ry0 { sy0 } else { ry0 };
        let ux1 = if sx1 > rx1 { sx1 } else { rx1 };
        let uy1 = if sy1 > ry1 { sy1 } else { ry1 };

        let x = if ux0 < i32::MIN as i64 {
            i32::MIN
        } else if ux0 > i32::MAX as i64 {
            i32::MAX
        } else {
            ux0 as i32
        };
        let y = if uy0 < i32::MIN as i64 {
            i32::MIN
        } else if uy0 > i32::MAX as i64 {
            i32::MAX
        } else {
            uy0 as i32
        };
        let w_i64 = ux1 - (x as i64);
        let h_i64 = uy1 - (y as i64);
        let w = if w_i64 <= 0 {
            0
        } else if w_i64 > u32::MAX as i64 {
            u32::MAX
        } else {
            w_i64 as u32
        };
        let h = if h_i64 <= 0 {
            0
        } else if h_i64 > u32::MAX as i64 {
            u32::MAX
        } else {
            h_i64 as u32
        };
        Rect::new(x, y, w, h)
    }
}

const MAX_SHADOW_BANK_ENTRIES: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
struct BakedShadow {
    elevation: ShadowElevation,
    corner_radius: u32,
    quad_size: u32,
    quadrant: Vec<u8>,
    edge_strip: Vec<u8>,
}

/// Compact pre-baked 8-bit alpha shadow lookup table (one symmetric corner quadrant + one 1D
/// straight-edge strip) with an internal multi-slot variant bank for zero-allocation per-frame
/// shadow compositing across windows, top bar, dock, and cards.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShadowCache {
    elevation: ShadowElevation,
    corner_radius: u32,
    quad_size: u32,
    quadrant: Vec<u8>,
    edge_strip: Vec<u8>,
    bank: Vec<BakedShadow>,
}

impl ShadowCache {
    fn bake(corner_radius: u32, elevation: ShadowElevation) -> BakedShadow {
        let spec = elevation.spec();
        let blur = spec.blur_radius;
        let r = corner_radius.min(MAX_CACHED_CORNER_RADIUS);
        let q = (blur + r.max(blur)).max(1);
        let side = (q + blur) as usize;

        let mut mask = vec![0u8; side * side];
        for y in (blur as usize)..side {
            let ly = (y as u32) - blur;
            let row = y * side;
            for x in (blur as usize)..side {
                let lx = (x as u32) - blur;
                mask[row + x] = if lx < r && ly < r {
                    corner_coverage(2 * (r - 1 - lx) + 1, 2 * (r - 1 - ly) + 1, r)
                } else {
                    255
                };
            }
        }
        if blur > 0 {
            box_blur_alpha_2pass(&mut mask, side, (blur / 2).max(1) as usize);
        }

        let q_u = q as usize;
        let mut quadrant = vec![0u8; q_u * q_u];
        let mut edge_strip = vec![0u8; q_u];
        let max_a = spec.alpha as u32;
        for y in 0..q_u {
            let src_row = y * side;
            for x in 0..q_u {
                quadrant[y * q_u + x] = div255_round(mask[src_row + x] as u32 * max_a);
            }
            edge_strip[y] = div255_round(mask[src_row + (side - 1)] as u32 * max_a);
        }
        BakedShadow {
            elevation,
            corner_radius: r,
            quad_size: q,
            quadrant,
            edge_strip,
        }
    }

    /// Pre-bakes a compact 8-bit corner quadrant and 1D edge strip for `(corner_radius, elevation)`.
    pub fn new(corner_radius: u32, elevation: ShadowElevation) -> Self {
        let baked = Self::bake(corner_radius, elevation);
        Self {
            elevation: baked.elevation,
            corner_radius: baked.corner_radius,
            quad_size: baked.quad_size,
            quadrant: baked.quadrant,
            edge_strip: baked.edge_strip,
            bank: Vec::new(),
        }
    }

    /// Switches the active shadow table to `(corner_radius, elevation)` in O(1) from the
    /// internal variant bank, baking and caching a new table only on first miss.
    pub fn select_or_bake(&mut self, corner_radius: u32, elevation: ShadowElevation) {
        let r = corner_radius.min(MAX_CACHED_CORNER_RADIUS);
        if self.elevation == elevation && self.corner_radius == r {
            return;
        }
        let next = if let Some(idx) = self
            .bank
            .iter()
            .position(|b| b.elevation == elevation && b.corner_radius == r)
        {
            self.bank.swap_remove(idx)
        } else {
            Self::bake(r, elevation)
        };
        let prev = BakedShadow {
            elevation: self.elevation,
            corner_radius: self.corner_radius,
            quad_size: self.quad_size,
            quadrant: core::mem::replace(&mut self.quadrant, next.quadrant),
            edge_strip: core::mem::replace(&mut self.edge_strip, next.edge_strip),
        };
        self.elevation = next.elevation;
        self.corner_radius = next.corner_radius;
        self.quad_size = next.quad_size;
        if self.bank.len() >= MAX_SHADOW_BANK_ENTRIES {
            let _ = self.bank.remove(0);
        }
        self.bank.push(prev);
    }

    pub const fn elevation(&self) -> ShadowElevation {
        self.elevation
    }

    pub const fn corner_radius(&self) -> u32 {
        self.corner_radius
    }

    pub const fn quad_size(&self) -> u32 {
        self.quad_size
    }

    pub fn quadrant(&self) -> &[u8] {
        &self.quadrant
    }

    pub fn edge_strip(&self) -> &[u8] {
        &self.edge_strip
    }

    /// Composites a soft drop shadow around `rect` onto `surface`, painting only the outer
    /// perimeter band and skipping interior pixels occluded by the opaque window body.
    pub fn draw(&self, surface: &mut Surface, rect: Rect, clip: Rect) {
        let spec = self.elevation.spec();
        if rect.is_empty() || spec.alpha == 0 {
            return;
        }
        let Some(vis_clip) = surface.bounds().intersect(clip) else {
            return;
        };
        let (blur, spread) = (spec.blur_radius as i64, spec.spread as i64);
        let ox0 = rect.x as i64 - spread - blur;
        let oy0 = rect.y as i64 + spec.offset_y as i64 - spread - blur;
        let ox1 = rect.x as i64 + rect.w as i64 + spread + blur;
        let oy1 = rect.y as i64 + rect.h as i64 + spec.offset_y as i64 + spread + blur;
        let vx0 = ox0.max(vis_clip.x as i64);
        let vy0 = oy0.max(vis_clip.y as i64);
        let vx1 = ox1.min(vis_clip.x as i64 + vis_clip.w as i64);
        let vy1 = oy1.min(vis_clip.y as i64 + vis_clip.h as i64);
        if vx0 >= vx1 || vy0 >= vy1 {
            return;
        }

        let r_occ = self.corner_radius.min(rect.w / 2).min(rect.h / 2) as i64;
        let (rx0, ry0) = (rect.x as i64, rect.y as i64);
        let (rx1, ry1) = (rx0 + rect.w as i64, ry0 + rect.h as i64);
        let (q, stride) = (self.quad_size as usize, surface.width() as usize);
        let pixels = surface.pixels_mut();

        for y in vy0..vy1 {
            let ly = (y - oy0).min(oy1 - 1 - y) as usize;
            let row_base = (y as usize) * stride;
            let (skip_x0, skip_x1) = if y >= ry0 + r_occ && y < ry1 - r_occ {
                (rx0, rx1)
            } else if y >= ry0 && y < ry1 {
                (rx0 + r_occ, rx1 - r_occ)
            } else {
                (vx1, vx1)
            };
            let left_end = vx1.min(skip_x0.max(vx0));
            let right_start = vx0.max(skip_x1.max(left_end));
            for x in (vx0..left_end).chain(right_start..vx1) {
                let lx = (x - ox0).min(ox1 - 1 - x) as usize;
                let a = self.sample_alpha(lx, ly, q, spec.alpha);
                if a > 0 {
                    let px = &mut pixels[row_base + x as usize];
                    *px = blend_argb((a as u32) << 24, *px);
                }
            }
        }
    }

    #[inline]
    fn sample_alpha(&self, lx: usize, ly: usize, q: usize, peak: u8) -> u8 {
        if lx < q && ly < q {
            self.quadrant[ly * q + lx]
        } else if lx < q {
            self.edge_strip[lx]
        } else if ly < q {
            self.edge_strip[ly]
        } else {
            peak
        }
    }
}

/// Draws a soft drop shadow around `rect` with `corner_radius` and `elevation`, clipped to `clip`.
pub fn draw_drop_shadow(
    surface: &mut Surface,
    rect: Rect,
    corner_radius: u32,
    elevation: ShadowElevation,
    clip: Rect,
) {
    if rect.is_empty() || surface.bounds().intersect(clip).is_none() {
        return;
    }
    ShadowCache::new(corner_radius, elevation).draw(surface, rect, clip);
}

fn box_blur_alpha_2pass(buf: &mut [u8], side: usize, r: usize) {
    if side == 0 || r == 0 {
        return;
    }
    let k = (2 * r + 1) as u64;
    let inv_k = ((1u64 << 24) + (k / 2)) / k;
    let mut tmp = vec![0u8; side * side];
    for _ in 0..2 {
        blur_alpha_axis(buf, &mut tmp, side, r, inv_k, true);
        blur_alpha_axis(&tmp, buf, side, r, inv_k, false);
    }
}

fn blur_alpha_axis(src: &[u8], dst: &mut [u8], side: usize, r: usize, inv_k: u64, horiz: bool) {
    let (out_step, in_step) = if horiz { (side, 1) } else { (1, side) };
    let last = side - 1;
    let init_mult = (r + 1) as u32;
    for o in 0..side {
        let base = o * out_step;
        let mut sum = src[base] as u32 * init_mult;
        for i in 1..=r {
            sum += src[base + i.min(last) * in_step] as u32;
        }
        for i in 0..side {
            dst[base + i * in_step] = (((sum as u64) * inv_k + (1 << 23)) >> 24).min(255) as u8;
            sum = sum + src[base + (i + r + 1).min(last) * in_step] as u32
                - src[base + i.saturating_sub(r) * in_step] as u32;
        }
    }
}
