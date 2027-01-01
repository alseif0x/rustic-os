// SPDX-License-Identifier: Apache-2.0
//! Smooth dual-layer (Key + Ambient) elevation drop shadows backed by compact pre-baked
//! 8-bit alpha quadrants and 1D edge strips (`#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! Each elevation tier combines a wide, directional Gaussian-approximated **Key** light shadow
//! with a tight, grounded **Ambient** contact shadow in a single framebuffer pass. Interior
//! pixels occluded by the opaque window body are skipped completely.

use alloc::vec;
use alloc::vec::Vec;

use crate::color::{blend_argb, div255_round};
use crate::draw::{corner_coverage, span_all_opaque};
use crate::surface::{Rect, Surface};

const MAX_CACHED_CORNER_RADIUS: u32 = 128;
const MAX_DISPLAY_SCALE: u8 = 4;

/// Elevation tiers defining soft dual-layer shadow geometry and opacity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ShadowElevation {
    Card,
    Window,
    ActiveWindow,
    Floating,
}

/// Shadow parameters for a single [`ShadowElevation`] layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ShadowSpec {
    pub blur_radius: u32,
    pub spread: i32,
    pub offset_y: i32,
    pub alpha: u8,
}

impl ShadowSpec {
    /// Scales geometric shadow extents (`blur_radius`, `spread`, `offset_y`) by `display_scale`
    /// (`1..=4`), preserving peak opacity.
    pub const fn scaled(self, display_scale: u8) -> Self {
        let s = clamp_scale(display_scale) as u32;
        Self {
            blur_radius: self.blur_radius.saturating_mul(s),
            spread: self.spread.saturating_mul(s as i32),
            offset_y: self.offset_y.saturating_mul(s as i32),
            alpha: self.alpha,
        }
    }
}

impl ShadowElevation {
    /// Returns the structured primary Key-layer shadow specification at `1×` scale.
    pub const fn spec(self) -> ShadowSpec {
        let (blur_radius, spread, offset_y, alpha) = self.params();
        ShadowSpec {
            blur_radius,
            spread,
            offset_y,
            alpha,
        }
    }

    /// Returns the primary Key-layer shadow specification scaled for `display_scale` (`1..=4`).
    pub const fn spec_scaled(self, display_scale: u8) -> ShadowSpec {
        self.spec().scaled(display_scale)
    }

    /// Returns the secondary Ambient contact shadow specification at `1×` scale.
    ///
    /// Its footprint always lies strictly inside [`Self::spec`] so dirty-rect bounds never grow.
    pub const fn ambient_spec(self) -> ShadowSpec {
        match self {
            Self::Card => ShadowSpec {
                blur_radius: 2,
                spread: 0,
                offset_y: 1,
                alpha: 22,
            },
            Self::Window => ShadowSpec {
                blur_radius: 5,
                spread: 0,
                offset_y: 2,
                alpha: 36,
            },
            Self::ActiveWindow => ShadowSpec {
                blur_radius: 8,
                spread: 1,
                offset_y: 3,
                alpha: 52,
            },
            Self::Floating => ShadowSpec {
                blur_radius: 9,
                spread: 1,
                offset_y: 4,
                alpha: 56,
            },
        }
    }

    /// Returns the secondary Ambient contact shadow specification scaled for `display_scale`.
    pub const fn ambient_spec_scaled(self, display_scale: u8) -> ShadowSpec {
        self.ambient_spec().scaled(display_scale)
    }

    /// Returns `(blur_radius, spread, offset_y, alpha)` of the primary Key layer at `1×` scale.
    pub const fn params(self) -> (u32, i32, i32, u8) {
        match self {
            Self::Card => (6, 0, 2, 34),
            Self::Window => (16, 0, 7, 68),
            Self::ActiveWindow => (26, 2, 12, 108),
            Self::Floating => (30, 2, 14, 116),
        }
    }

    /// Returns the union of `rect` and its full drop-shadow bounding box at `1×` scale so
    /// dirty-rect trackers invalidate every pixel painted outside `rect` by [`ShadowCache::draw`].
    pub const fn expand_bounds(self, rect: Rect) -> Rect {
        self.expand_bounds_scaled(rect, 1)
    }

    /// Returns the union of `rect` and its full dual-layer drop-shadow bounding box at
    /// `display_scale` (`1..=4`).
    pub const fn expand_bounds_scaled(self, rect: Rect, display_scale: u8) -> Rect {
        if rect.is_empty() {
            return rect;
        }
        let key = self.spec_scaled(display_scale);
        let amb = self.ambient_spec_scaled(display_scale);
        if key.alpha == 0 && amb.alpha == 0 {
            return rect;
        }

        let rx0 = rect.x as i64;
        let ry0 = rect.y as i64;
        let rx1 = rx0 + rect.w as i64;
        let ry1 = ry0 + rect.h as i64;

        let k_pad = (key.blur_radius as i64) + (key.spread as i64);
        let a_pad = (amb.blur_radius as i64) + (amb.spread as i64);

        let kx0 = rx0 - k_pad;
        let ky0 = ry0 + (key.offset_y as i64) - k_pad;
        let kx1 = rx1 + k_pad;
        let ky1 = ry1 + (key.offset_y as i64) + k_pad;

        let ax0 = rx0 - a_pad;
        let ay0 = ry0 + (amb.offset_y as i64) - a_pad;
        let ax1 = rx1 + a_pad;
        let ay1 = ry1 + (amb.offset_y as i64) + a_pad;

        let ux0 = min_i64(min_i64(rx0, kx0), ax0);
        let uy0 = min_i64(min_i64(ry0, ky0), ay0);
        let ux1 = max_i64(max_i64(rx1, kx1), ax1);
        let uy1 = max_i64(max_i64(ry1, ky1), ay1);

        let x = clamp_i32(ux0);
        let y = clamp_i32(uy0);
        let w = clamp_u32(ux1 - (x as i64));
        let h = clamp_u32(uy1 - (y as i64));
        Rect::new(x, y, w, h)
    }
}

const MAX_SHADOW_BANK_ENTRIES: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
struct BakedLayer {
    quad_size: u32,
    quadrant: Vec<u8>,
    edge_strip: Vec<u8>,
}

impl BakedLayer {
    #[inline]
    fn sample(&self, lx: usize, ly: usize, peak: u8) -> u8 {
        let q = self.quad_size as usize;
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

#[derive(Clone, Debug, PartialEq, Eq)]
struct BakedShadow {
    elevation: ShadowElevation,
    corner_radius: u32,
    display_scale: u8,
    key: BakedLayer,
    ambient: BakedLayer,
}

/// Compact pre-baked dual-layer (Key + Ambient) 8-bit alpha shadow lookup table (symmetric corner
/// quadrants + 1D straight-edge strips) with an internal multi-slot variant bank for
/// zero-allocation per-frame shadow compositing across `1×` and `2×` HiDPI displays.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShadowCache {
    elevation: ShadowElevation,
    corner_radius: u32,
    display_scale: u8,
    key: BakedLayer,
    ambient: BakedLayer,
    bank: Vec<BakedShadow>,
}

impl ShadowCache {
    fn bake_layer(corner_radius: u32, spec: ShadowSpec) -> BakedLayer {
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
            box_blur_alpha_gaussian(&mut mask, side, blur as usize);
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
        BakedLayer {
            quad_size: q,
            quadrant,
            edge_strip,
        }
    }

    fn bake(corner_radius: u32, elevation: ShadowElevation, display_scale: u8) -> BakedShadow {
        let scale = clamp_scale(display_scale);
        let r = corner_radius.min(MAX_CACHED_CORNER_RADIUS);
        let key = Self::bake_layer(r, elevation.spec_scaled(scale));
        let ambient = Self::bake_layer(r, elevation.ambient_spec_scaled(scale));
        BakedShadow {
            elevation,
            corner_radius: r,
            display_scale: scale,
            key,
            ambient,
        }
    }

    /// Pre-bakes a compact dual-layer Key + Ambient shadow table at `1×` display scale.
    pub fn new(corner_radius: u32, elevation: ShadowElevation) -> Self {
        Self::new_scaled(corner_radius, elevation, 1)
    }

    /// Pre-bakes a compact dual-layer Key + Ambient shadow table with blur, offset, and spread
    /// scaled cleanly by `display_scale` (`1..=4`) for native HiDPI surfaces.
    pub fn new_scaled(corner_radius: u32, elevation: ShadowElevation, display_scale: u8) -> Self {
        let baked = Self::bake(corner_radius, elevation, display_scale);
        Self {
            elevation: baked.elevation,
            corner_radius: baked.corner_radius,
            display_scale: baked.display_scale,
            key: baked.key,
            ambient: baked.ambient,
            bank: Vec::new(),
        }
    }

    /// Switches the active shadow table to `(corner_radius, elevation)` at the cache's current
    /// `display_scale` in O(1) from the internal variant bank, baking only on first miss.
    pub fn select_or_bake(&mut self, corner_radius: u32, elevation: ShadowElevation) {
        self.select_or_bake_scaled(corner_radius, elevation, self.display_scale);
    }

    /// Switches the active shadow table to `(corner_radius, elevation, display_scale)` in O(1)
    /// from the internal variant bank, baking only on first miss.
    pub fn select_or_bake_scaled(
        &mut self,
        corner_radius: u32,
        elevation: ShadowElevation,
        display_scale: u8,
    ) {
        let r = corner_radius.min(MAX_CACHED_CORNER_RADIUS);
        let scale = clamp_scale(display_scale);
        if self.elevation == elevation && self.corner_radius == r && self.display_scale == scale {
            return;
        }
        let next = if let Some(idx) = self.bank.iter().position(|b| {
            b.elevation == elevation && b.corner_radius == r && b.display_scale == scale
        }) {
            self.bank.swap_remove(idx)
        } else {
            Self::bake(r, elevation, scale)
        };
        let prev = BakedShadow {
            elevation: self.elevation,
            corner_radius: self.corner_radius,
            display_scale: self.display_scale,
            key: core::mem::replace(&mut self.key, next.key),
            ambient: core::mem::replace(&mut self.ambient, next.ambient),
        };
        self.elevation = next.elevation;
        self.corner_radius = next.corner_radius;
        self.display_scale = next.display_scale;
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

    pub const fn display_scale(&self) -> u8 {
        self.display_scale
    }

    pub const fn quad_size(&self) -> u32 {
        self.key.quad_size
    }

    pub fn quadrant(&self) -> &[u8] {
        &self.key.quadrant
    }

    pub fn edge_strip(&self) -> &[u8] {
        &self.key.edge_strip
    }

    /// Composites the smooth dual-layer (Key + Ambient) drop shadow around `rect` onto `surface`
    /// in a single pass, painting only the outer perimeter band and skipping occluded interior
    /// pixels completely.
    pub fn draw(&self, surface: &mut Surface, rect: Rect, clip: Rect) {
        let key_spec = self.elevation.spec_scaled(self.display_scale);
        let amb_spec = self.elevation.ambient_spec_scaled(self.display_scale);
        if rect.is_empty() || (key_spec.alpha == 0 && amb_spec.alpha == 0) {
            return;
        }
        let Some(vis_clip) = surface.bounds().intersect(clip) else {
            return;
        };

        let (rx0, ry0) = (rect.x as i64, rect.y as i64);
        let (rx1, ry1) = (rx0 + rect.w as i64, ry0 + rect.h as i64);

        let k_pad = key_spec.blur_radius as i64 + key_spec.spread as i64;
        let kx0 = rx0 - k_pad;
        let ky0 = ry0 + key_spec.offset_y as i64 - k_pad;
        let kx1 = rx1 + k_pad;
        let ky1 = ry1 + key_spec.offset_y as i64 + k_pad;

        let a_pad = amb_spec.blur_radius as i64 + amb_spec.spread as i64;
        let ax0 = rx0 - a_pad;
        let ay0 = ry0 + amb_spec.offset_y as i64 - a_pad;
        let ax1 = rx1 + a_pad;
        let ay1 = ry1 + amb_spec.offset_y as i64 + a_pad;

        let ux0 = kx0.min(ax0);
        let uy0 = ky0.min(ay0);
        let ux1 = kx1.max(ax1);
        let uy1 = ky1.max(ay1);

        let vx0 = ux0.max(vis_clip.x as i64);
        let vy0 = uy0.max(vis_clip.y as i64);
        let vx1 = ux1.min(vis_clip.x as i64 + vis_clip.w as i64);
        let vy1 = uy1.min(vis_clip.y as i64 + vis_clip.h as i64);
        if vx0 >= vx1 || vy0 >= vy1 {
            return;
        }

        let r_occ = self.corner_radius.min(rect.w / 2).min(rect.h / 2) as i64;
        let stride = surface.width() as usize;
        let pixels = surface.pixels_mut();

        for y in vy0..vy1 {
            let in_key_y = y >= ky0 && y < ky1;
            let kly = if in_key_y {
                (y - ky0).min(ky1 - 1 - y) as usize
            } else {
                0
            };
            let in_amb_y = y >= ay0 && y < ay1;
            let aly = if in_amb_y {
                (y - ay0).min(ay1 - 1 - y) as usize
            } else {
                0
            };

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

            let mut alpha_buf = [0u8; 256];
            for (seg_x0, seg_x1) in [(vx0, left_end), (right_start, vx1)] {
                let mut cx = seg_x0;
                while cx < seg_x1 {
                    let chunk_len = ((seg_x1 - cx) as usize).min(alpha_buf.len());
                    let mut any_nonzero = false;
                    for (i, slot) in alpha_buf[..chunk_len].iter_mut().enumerate() {
                        let x = cx + i as i64;
                        let a_key = if in_key_y && x >= kx0 && x < kx1 {
                            let klx = (x - kx0).min(kx1 - 1 - x) as usize;
                            self.key.sample(klx, kly, key_spec.alpha)
                        } else {
                            0
                        };
                        let a_amb = if in_amb_y && x >= ax0 && x < ax1 {
                            let alx = (x - ax0).min(ax1 - 1 - x) as usize;
                            self.ambient.sample(alx, aly, amb_spec.alpha)
                        } else {
                            0
                        };
                        let a = combine_shadow_alpha(a_key, a_amb);
                        *slot = a;
                        if a > 0 {
                            any_nonzero = true;
                        }
                    }
                    if any_nonzero {
                        let dst_start = row_base + cx as usize;
                        let dst_chunk = &mut pixels[dst_start..dst_start + chunk_len];
                        if span_all_opaque(dst_chunk) {
                            rustic_simd_blit::blend_shadow_alpha_row(
                                dst_chunk,
                                &alpha_buf[..chunk_len],
                                0,
                            );
                        } else {
                            for (px, &a) in dst_chunk.iter_mut().zip(&alpha_buf[..chunk_len]) {
                                if a > 0 {
                                    *px = blend_argb((a as u32) << 24, *px);
                                }
                            }
                        }
                    }
                    cx += chunk_len as i64;
                }
            }
        }
    }
}

/// Draws a soft dual-layer drop shadow around `rect` with `corner_radius` and `elevation`,
/// clipped to `clip` (`1×` scale).
pub fn draw_drop_shadow(
    surface: &mut Surface,
    rect: Rect,
    corner_radius: u32,
    elevation: ShadowElevation,
    clip: Rect,
) {
    draw_drop_shadow_scaled(surface, rect, corner_radius, elevation, 1, clip);
}

/// Draws a soft dual-layer drop shadow around `rect` scaled for `display_scale` (`1..=4`).
pub fn draw_drop_shadow_scaled(
    surface: &mut Surface,
    rect: Rect,
    corner_radius: u32,
    elevation: ShadowElevation,
    display_scale: u8,
    clip: Rect,
) {
    if rect.is_empty() || surface.bounds().intersect(clip).is_none() {
        return;
    }
    ShadowCache::new_scaled(corner_radius, elevation, display_scale).draw(surface, rect, clip);
}

/// Exact single-pass Porter-Duff union of two black shadow layers: `a + b - a*b / 255`.
#[inline]
const fn combine_shadow_alpha(a: u8, b: u8) -> u8 {
    if a == 0 {
        return b;
    }
    if b == 0 {
        return a;
    }
    let a_u = a as u32;
    let b_u = b as u32;
    let prod = div255_round(a_u * b_u) as u32;
    let combined = a_u + b_u - prod;
    if combined > 255 { 255 } else { combined as u8 }
}

/// Smooth Gaussian-approximating 3-pass sliding-window box blur whose per-pass radii sum
/// exactly to `blur` (so zero non-zero alpha escapes beyond `blur` pixels).
fn box_blur_alpha_gaussian(buf: &mut [u8], side: usize, blur: usize) {
    if side == 0 || blur == 0 {
        return;
    }
    let passes: [usize; 3] = if blur >= 3 {
        let r1 = blur / 3;
        let r2 = (blur - r1) / 2;
        let r3 = blur - r1 - r2;
        [r1, r2, r3]
    } else if blur == 2 {
        [1, 1, 0]
    } else {
        [1, 0, 0]
    };

    let mut tmp = vec![0u8; side * side];
    for r in passes {
        if r == 0 {
            continue;
        }
        let k = (2 * r + 1) as u64;
        let inv_k = ((1u64 << 24) + (k / 2)) / k;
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

const fn clamp_scale(scale: u8) -> u8 {
    if scale < 1 {
        1
    } else if scale > MAX_DISPLAY_SCALE {
        MAX_DISPLAY_SCALE
    } else {
        scale
    }
}

const fn min_i64(a: i64, b: i64) -> i64 {
    if a < b { a } else { b }
}

const fn max_i64(a: i64, b: i64) -> i64 {
    if a > b { a } else { b }
}

const fn clamp_i32(v: i64) -> i32 {
    if v < i32::MIN as i64 {
        i32::MIN
    } else if v > i32::MAX as i64 {
        i32::MAX
    } else {
        v as i32
    }
}

const fn clamp_u32(v: i64) -> u32 {
    if v <= 0 {
        0
    } else if v > u32::MAX as i64 {
        u32::MAX
    } else {
        v as u32
    }
}
