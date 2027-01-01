// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` `#![forbid(unsafe_code)]` scanline analytic trapezoidal area coverage
//! TrueType outline rasterizer (`Q8` fixed-point, 256 alpha levels, exact non-zero winding)
//! and gamma-correct glyph surface blitter.

use alloc::vec;
use alloc::vec::Vec;

use crate::color::{Color, div255_round};
use crate::gamma::blend_glyph_linear_srgb;
use crate::surface::{Rect, Surface};
use crate::ttf::{OutlinePoint, RasterizedGlyph};

/// Maximum rasterized glyph bitmap dimension in pixels (supports native 2× HiDPI Display text).
pub(crate) const MAX_GLYPH_DIM: i32 = 192;

const SUBPIXEL_SHIFT: u32 = 8;
const SUBPIXEL_ONE: i64 = 1 << SUBPIXEL_SHIFT; // 256 subpixels per pixel (Q8)
const TWO_SUBPIXEL_ONE: i64 = SUBPIXEL_ONE * 2; // 512
const FULL_COVERAGE: u32 = (SUBPIXEL_ONE * TWO_SUBPIXEL_ONE) as u32; // 131_072 = 1 << 17
const HALF_COVERAGE: u64 = (FULL_COVERAGE / 2) as u64; // 65_536

/// Rasterizes parsed TrueType `contours` at `px_size` using integer fixed-point scanline
/// analytic trapezoidal area coverage with exact non-zero winding (`0..=255` alpha levels).
pub(crate) fn rasterize_contours(
    contours: &[Vec<OutlinePoint>],
    px_size: u32,
    units_per_em: u16,
    advance: i32,
) -> RasterizedGlyph {
    if contours.is_empty() {
        return empty_glyph(advance);
    }

    let (mut x_min, mut y_min, mut x_max, mut y_max) = (i32::MAX, i32::MAX, i32::MIN, i32::MIN);
    for contour in contours {
        for pt in contour {
            x_min = x_min.min(pt.x);
            y_min = y_min.min(pt.y);
            x_max = x_max.max(pt.x);
            y_max = y_max.max(pt.y);
        }
    }
    if x_min > x_max || y_min > y_max {
        return empty_glyph(advance);
    }

    let (px_x0, px_x1) = (
        scale_unit_floor(x_min, px_size, units_per_em),
        scale_unit_ceil(x_max, px_size, units_per_em),
    );
    let (px_y0, px_y1) = (
        scale_unit_floor(y_min, px_size, units_per_em),
        scale_unit_ceil(y_max, px_size, units_per_em),
    );
    let (width, height) = (
        (px_x1 - px_x0).clamp(1, MAX_GLYPH_DIM) as u32,
        (px_y1 - px_y0).clamp(1, MAX_GLYPH_DIM) as u32,
    );

    let (w_usize, h_usize) = (width as usize, height as usize);
    let stride = w_usize + 1;
    let mut deltas = vec![0i32; stride * h_usize];

    let ctx = RasterCtx {
        px_size: i64::from(px_size),
        upem_2: 2 * i64::from(units_per_em),
        px_x0_sub: i64::from(px_x0) * SUBPIXEL_ONE,
        px_y1_sub: i64::from(px_y1) * SUBPIXEL_ONE,
        width: w_usize,
        height: h_usize,
        stride,
        bezier_steps: i64::from((px_size / 4).clamp(4, 16)),
    };

    for contour in contours {
        rasterize_contour(contour, &ctx, &mut deltas);
    }

    // Prefix-sum signed winding coverage across each scanline into 0..=255 alpha.
    let mut alpha = vec![0u8; w_usize * h_usize];
    for py in 0..h_usize {
        let d_row = &deltas[py * stride..py * stride + w_usize];
        let a_row = &mut alpha[py * w_usize..(py + 1) * w_usize];
        let mut acc = 0i32;
        for (dst, &delta) in a_row.iter_mut().zip(d_row.iter()) {
            acc = acc.saturating_add(delta);
            let mag = acc.unsigned_abs();
            *dst = if mag >= FULL_COVERAGE {
                255
            } else {
                ((u64::from(mag) * 255 + HALF_COVERAGE) >> 17) as u8
            };
        }
    }

    RasterizedGlyph {
        width,
        height,
        bearing_x: px_x0,
        bearing_y: px_y1,
        advance,
        alpha,
    }
}

struct RasterCtx {
    px_size: i64,
    upem_2: i64,
    px_x0_sub: i64,
    px_y1_sub: i64,
    width: usize,
    height: usize,
    stride: usize,
    bezier_steps: i64,
}

impl RasterCtx {
    #[inline]
    fn scale_x(&self, v2: i64) -> i64 {
        div_round_signed(v2 * self.px_size * SUBPIXEL_ONE, self.upem_2) - self.px_x0_sub
    }

    #[inline]
    fn scale_y(&self, v2: i64) -> i64 {
        self.px_y1_sub - div_round_signed(v2 * self.px_size * SUBPIXEL_ONE, self.upem_2)
    }
}

fn rasterize_contour(contour: &[OutlinePoint], ctx: &RasterCtx, deltas: &mut [i32]) {
    if contour.len() < 2 {
        return;
    }

    // Expand implicit on-curve midpoints between consecutive off-curve control points without
    // losing the 0.5 design-unit bit (all coordinates scaled in 2x design units with rounding).
    let n = contour.len();
    let mut expanded: Vec<(i64, i64, bool)> = Vec::with_capacity(n * 2);
    for i in 0..n {
        let a = contour[i];
        let b = contour[(i + 1) % n];
        expanded.push((
            ctx.scale_x(2 * i64::from(a.x)),
            ctx.scale_y(2 * i64::from(a.y)),
            a.on_curve,
        ));
        if !a.on_curve && !b.on_curve {
            expanded.push((
                ctx.scale_x(i64::from(a.x) + i64::from(b.x)),
                ctx.scale_y(i64::from(a.y) + i64::from(b.y)),
                true,
            ));
        }
    }

    let Some(first_on) = expanded.iter().position(|&(_, _, on)| on) else {
        return;
    };
    let m = expanded.len();
    let steps = ctx.bezier_steps;
    let denom = steps * steps;
    let mut i = 0usize;
    let mut cur = expanded[first_on];
    while i < m {
        let next = expanded[(first_on + i + 1) % m];
        if next.2 {
            accumulate_edge(deltas, ctx, cur.0, cur.1, next.0, next.1);
            cur = next;
            i += 1;
        } else {
            let end_pt = expanded[(first_on + i + 2) % m];
            let (mut px, mut py) = (cur.0, cur.1);
            for step in 1..=steps {
                let (t, inv) = (step, steps - step);
                let qx = div_round_signed(
                    inv * inv * cur.0 + 2 * inv * t * next.0 + t * t * end_pt.0,
                    denom,
                );
                let qy = div_round_signed(
                    inv * inv * cur.1 + 2 * inv * t * next.1 + t * t * end_pt.1,
                    denom,
                );
                accumulate_edge(deltas, ctx, px, py, qx, qy);
                px = qx;
                py = qy;
            }
            cur = end_pt;
            i += 2;
        }
    }
}

#[inline]
fn add_cell_trapezoid(row_buf: &mut [i32], col: i64, signed_dy: i64, sum_x: i64) {
    let two_xm = sum_x - col * TWO_SUBPIXEL_ONE;
    let c = col as usize;
    row_buf[c] += (signed_dy * (TWO_SUBPIXEL_ONE - two_xm)) as i32;
    row_buf[c + 1] += (signed_dy * two_xm) as i32;
}

/// Accumulates exact signed trapezoidal area coverage of a directed Q8 edge `(x0, y0) -> (x1, y1)`
/// into the prefix-sum delta grid `deltas` (preserving exact winding conservation across rows and
/// columns with zero 0.5-pixel truncation bias).
fn accumulate_edge(deltas: &mut [i32], ctx: &RasterCtx, x0: i64, y0: i64, x1: i64, y1: i64) {
    if y0 == y1 {
        return;
    }
    let (ax, ay, bx, by, dir) = if y0 < y1 {
        (x0, y0, x1, y1, 1i64)
    } else {
        (x1, y1, x0, y0, -1i64)
    };

    let max_y = (ctx.height as i64) << SUBPIXEL_SHIFT;
    if by <= 0 || ay >= max_y {
        return;
    }

    let (y_start, y_end) = (ay.max(0), by.min(max_y));
    let row_start = (y_start >> SUBPIXEL_SHIFT) as usize;
    let row_end = ((y_end - 1) >> SUBPIXEL_SHIFT) as usize;
    let (total_dx, total_dy, w_i64) = (bx - ax, by - ay, ctx.width as i64);
    let interp_x = |ry: i64| -> i64 {
        if ry == ay {
            ax
        } else if ry == by {
            bx
        } else {
            ax + div_round_signed(total_dx * (ry - ay), total_dy)
        }
    };

    for row in row_start..=row_end {
        let ry0 = y_start.max((row as i64) << SUBPIXEL_SHIFT);
        let ry1 = y_end.min(((row + 1) as i64) << SUBPIXEL_SHIFT);
        let seg_dy = ry1 - ry0;
        if seg_dy <= 0 {
            continue;
        }

        let (rx0, rx1) = (interp_x(ry0), interp_x(ry1));
        let row_buf = &mut deltas[row * ctx.stride..(row + 1) * ctx.stride];

        if rx0 == rx1 {
            let col = rx0.div_euclid(SUBPIXEL_ONE);
            if col < 0 {
                row_buf[0] += (dir * seg_dy * TWO_SUBPIXEL_ONE) as i32;
            } else if col < w_i64 {
                add_cell_trapezoid(row_buf, col, dir * seg_dy, 2 * rx0);
            }
            continue;
        }

        let (x_lo, x_hi) = if rx0 < rx1 { (rx0, rx1) } else { (rx1, rx0) };
        let c0 = x_lo.div_euclid(SUBPIXEL_ONE);
        let c1 = (x_hi - 1).div_euclid(SUBPIXEL_ONE);
        if c1 < 0 {
            row_buf[0] += (dir * seg_dy * TWO_SUBPIXEL_ONE) as i32;
            continue;
        }
        if c0 >= w_i64 {
            continue;
        }
        if c0 == c1 {
            add_cell_trapezoid(row_buf, c0, dir * seg_dy, rx0 + rx1);
            continue;
        }

        // Multi-column crossing inside this scanline: telescope `sub_dy` cumulatively so total
        // winding across all crossed columns equals `dir * seg_dy` exactly.
        let (span_x, half_span, mut prev_dy) = (x_hi - x_lo, (x_hi - x_lo) / 2, 0i64);
        if c0 < 0 {
            prev_dy = (seg_dy * (-x_lo) + half_span) / span_x;
            row_buf[0] += (dir * prev_dy * TWO_SUBPIXEL_ONE) as i32;
        }
        for col in c0.max(0)..=c1.min(w_i64 - 1) {
            let cell_x0 = col << SUBPIXEL_SHIFT;
            let (sx_lo, sx_hi) = (x_lo.max(cell_x0), x_hi.min(cell_x0 + SUBPIXEL_ONE));
            let cur_dy = if col == c1 {
                seg_dy
            } else {
                (seg_dy * (sx_hi - x_lo) + half_span) / span_x
            };
            let sub_dy = cur_dy - prev_dy;
            prev_dy = cur_dy;
            if sub_dy != 0 {
                add_cell_trapezoid(row_buf, col, dir * sub_dy, sx_lo + sx_hi);
            }
        }
    }
}

/// Alpha-blends a pre-rasterized [`RasterizedGlyph`] onto `surface` at `(pen_x, baseline_y)`
/// using gamma-correct linear-sRGB blending with `alpha == 0` / `255` fast paths and exact
/// viewport/clip-rectangle bounds clipping.
pub(crate) fn blit_alpha_glyph(
    surface: &mut Surface,
    pen_x: i32,
    baseline_y: i32,
    glyph: &RasterizedGlyph,
    color: Color,
    clip: Option<Rect>,
) {
    if glyph.width == 0 || glyph.height == 0 || glyph.alpha.is_empty() || color.a == 0 {
        return;
    }
    let gx0 = pen_x.saturating_add(glyph.bearing_x);
    let gy0 = baseline_y.saturating_sub(glyph.bearing_y);
    let Some(vis) = Rect::new(gx0, gy0, glyph.width, glyph.height)
        .intersect(surface.bounds())
        .and_then(|r| match clip {
            Some(c) => r.intersect(c),
            None => Some(r),
        })
    else {
        return;
    };

    let (surf_w, glyph_w) = (surface.width() as usize, glyph.width as usize);
    let pixels = surface.pixels_mut();
    let fg_opaque = color.a == 255;
    let fg_argb = Color::rgb(color.r, color.g, color.b).to_argb_u32();

    for py in vis.y..vis.bottom() {
        let g_row = (py - gy0) as usize * glyph_w;
        let s_row = py as usize * surf_w;
        for px in vis.x..vis.right() {
            let a = glyph.alpha[g_row + (px - gx0) as usize];
            if a == 0 {
                continue;
            }
            let eff_a = if fg_opaque {
                a
            } else {
                div255_round(u32::from(color.a) * u32::from(a))
            };
            if eff_a == 0 {
                continue;
            }
            let dst_slot = &mut pixels[s_row + px as usize];
            if eff_a == 255 {
                *dst_slot = fg_argb;
            } else {
                let dst = Color::from_argb_u32(*dst_slot);
                *dst_slot = if dst.a == 255 {
                    blend_glyph_linear_srgb(dst, color, eff_a).to_argb_u32()
                } else {
                    Color::rgba(color.r, color.g, color.b, eff_a)
                        .blend_over(dst)
                        .to_argb_u32()
                };
            }
        }
    }
}

fn empty_glyph(advance: i32) -> RasterizedGlyph {
    RasterizedGlyph {
        width: 0,
        height: 0,
        bearing_x: 0,
        bearing_y: 0,
        advance,
        alpha: Vec::new(),
    }
}

#[inline]
fn div_round_signed(num: i64, den: i64) -> i64 {
    if num >= 0 {
        (num + den / 2) / den
    } else {
        (num - den / 2) / den
    }
}

fn scale_unit_floor(value: i32, px_size: u32, units_per_em: u16) -> i32 {
    (i64::from(value) * i64::from(px_size)).div_euclid(i64::from(units_per_em)) as i32
}

fn scale_unit_ceil(value: i32, px_size: u32, units_per_em: u16) -> i32 {
    let (num, den) = (
        i64::from(value) * i64::from(px_size),
        i64::from(units_per_em),
    );
    if num >= 0 {
        ((num + den - 1) / den) as i32
    } else {
        (num / den) as i32
    }
}
