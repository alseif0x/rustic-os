// SPDX-License-Identifier: Apache-2.0
//! Anti-aliased integer-SDF 2D vector drawing primitives (`#![no_std]`, `#![forbid(unsafe_code)]`).
//!
//! Interior rows of rounded rectangles and blits use fast horizontal span fills / SWAR blends;
//! fixed-point `16.16` integer `isqrt` SDF coverage runs only on the 1-pixel boundary ring of the
//! four corner boxes.

use crate::color::{Color, blend_argb, div255_round};
use crate::surface::{Rect, Surface};

const ONE_Q16: i64 = 1 << 16;
const HALF_Q16: i64 = 1 << 15;
const SQRT3_HALF_Q16: i64 = 56_756;
const SQRT3_Q16: i64 = 113_512;

/// Clamps `[tl, tr, br, bl]` radii so adjacent corners never overlap along any edge.
pub(crate) fn clamp_radii(w: u32, h: u32, r: [u32; 4]) -> [u32; 4] {
    if w == 0 || h == 0 {
        return [0; 4];
    }
    let lim = w.min(h);
    let [mut tl, mut tr, mut br, mut bl] = r.map(|v| v.min(lim));
    let scale = |a: &mut u32, b: &mut u32, m: u32| {
        if *a + *b > m {
            let s = (*a + *b) as u64;
            *a = ((*a as u64 * m as u64) / s) as u32;
            *b = ((*b as u64 * m as u64) / s) as u32;
        }
    };
    scale(&mut tl, &mut tr, w);
    scale(&mut bl, &mut br, w);
    scale(&mut tl, &mut bl, h);
    scale(&mut tr, &mut br, h);
    [tl, tr, br, bl]
}

#[inline]
pub(crate) const fn sdf_to_coverage(sd_q16: i64) -> u8 {
    if sd_q16 <= -HALF_Q16 {
        255
    } else if sd_q16 >= HALF_Q16 {
        0
    } else {
        (((HALF_Q16 - sd_q16) * 255 + HALF_Q16) >> 16) as u8
    }
}

/// Computes `16.16` fixed-point SDF coverage (`0..=255`) for half-pixel corner offsets `(dx_h, dy_h)`.
#[inline]
pub(crate) fn corner_coverage(dx_h: u32, dy_h: u32, radius: u32) -> u8 {
    if radius == 0 {
        return 255;
    }
    let d2 = (dx_h as u64) * (dx_h as u64) + (dy_h as u64) * (dy_h as u64);
    let (outer, inner) = (2 * radius as u64 + 1, 2 * radius as u64 - 1);
    if d2 >= outer * outer {
        return 0;
    }
    if d2 <= inner * inner {
        return 255;
    }
    let dist_q16 = if d2 <= (u64::MAX >> 30) {
        (d2 << 30).isqrt() as i64
    } else {
        ((d2 as u128) << 30).isqrt() as i64
    };
    sdf_to_coverage(dist_q16 - ((radius as i64) << 16))
}

#[inline]
const fn side_corner(ly: u32, h: u32, top_r: u32, bot_r: u32) -> (u32, u32) {
    if ly < top_r {
        (top_r, 2 * (top_r - 1 - ly) + 1)
    } else if bot_r > 0 && ly >= h - bot_r {
        (bot_r, 2 * (ly - (h - bot_r)) + 1)
    } else {
        (0, 0)
    }
}

#[inline]
pub(crate) const fn row_corners(ly: u32, h: u32, radii: [u32; 4]) -> (u32, u32, u32, u32) {
    let (lr, ldy) = side_corner(ly, h, radii[0], radii[3]);
    let (rr, rdy) = side_corner(ly, h, radii[1], radii[2]);
    (lr, ldy, rr, rdy)
}

#[inline]
pub(crate) fn rounded_corner_coverage(lx: u32, ly: u32, w: u32, h: u32, radii: [u32; 4]) -> u8 {
    let (lr, ldy, rr, rdy) = row_corners(ly, h, radii);
    if lx < lr {
        corner_coverage(2 * (lr - 1 - lx) + 1, ldy, lr)
    } else if rr > 0 && lx >= w - rr {
        corner_coverage(2 * (lx - (w - rr)) + 1, rdy, rr)
    } else {
        255
    }
}

#[inline]
pub(crate) fn fill_span_color(span: &mut [u32], color: Color) {
    if span.is_empty() || color.a == 0 {
        return;
    }
    let argb = color.to_argb_u32();
    if color.a == 255 {
        rustic_simd_blit::fill_u32(span, argb);
    } else if span_all_opaque(span) {
        rustic_simd_blit::blend_solid_row(span, argb);
    } else {
        for px in span.iter_mut() {
            *px = blend_argb(argb, *px);
        }
    }
}

#[inline]
pub(crate) fn blend_argb_cov(dst_px: &mut u32, src_argb: u32, cov: u8) {
    let sa = (src_argb >> 24) as u8;
    if cov == 0 || sa == 0 {
        return;
    }
    let eff_a = if cov == 255 {
        sa
    } else if sa == 255 {
        cov
    } else {
        div255_round(sa as u32 * cov as u32)
    };
    if eff_a > 0 {
        *dst_px = blend_argb(((eff_a as u32) << 24) | (src_argb & 0x00FF_FFFF), *dst_px);
    }
}

#[inline]
pub(crate) fn blend_pixel_cov(dst_px: &mut u32, color: Color, cov: u8) {
    blend_argb_cov(dst_px, color.to_argb_u32(), cov);
}

#[inline]
pub(crate) fn visible_rect(surface: &Surface, rect: Rect, clip: Rect) -> Option<Rect> {
    rect.intersect(surface.bounds())?.intersect(clip)
}

/// Walks visible rows of a rounded rect: fast `on_span` on interior runs, `on_corner` on corners.
pub(crate) fn walk_rounded_rect<FS, FC>(
    surface: &mut Surface,
    rect: Rect,
    radii: [u32; 4],
    clip: Rect,
    mut on_span: FS,
    mut on_corner: FC,
) where
    FS: FnMut(&mut [u32], u32, u32, usize, usize),
    FC: FnMut(&mut u32, u32, u32, usize, usize, u8),
{
    let Some(vis) = visible_rect(surface, rect, clip) else {
        return;
    };
    let clamped = clamp_radii(rect.w, rect.h, radii);
    let stride = surface.width() as usize;
    let pixels = surface.pixels_mut();
    let lx0 = (vis.x as i64 - rect.x as i64) as u32;
    let (lx1, ly0) = (lx0 + vis.w, (vis.y as i64 - rect.y as i64) as u32);

    for row in 0..vis.h {
        let (ly, dy) = (ly0 + row, (vis.y as usize) + (row as usize));
        let row_base = dy * stride;
        let (lr, ldy, rr, rdy) = row_corners(ly, rect.h, clamped);

        if lr == 0 && rr == 0 {
            let dx0 = vis.x as usize;
            let s0 = row_base + dx0;
            on_span(&mut pixels[s0..s0 + vis.w as usize], lx0, ly, dx0, dy);
            continue;
        }
        for lx in lx0..lr.min(lx1) {
            let cov = corner_coverage(2 * (lr - 1 - lx) + 1, ldy, lr);
            let dx = (rect.x + lx as i32) as usize;
            on_corner(&mut pixels[row_base + dx], lx, ly, dx, dy, cov);
        }
        let (mid0, mid1) = (lx0.max(lr), lx1.min(rect.w - rr));
        if mid0 < mid1 {
            let (dx0, dx1) = (
                (rect.x + mid0 as i32) as usize,
                (rect.x + mid1 as i32) as usize,
            );
            on_span(
                &mut pixels[row_base + dx0..row_base + dx1],
                mid0,
                ly,
                dx0,
                dy,
            );
        }
        let edge_x = rect.w - rr;
        for lx in edge_x.max(lx0)..lx1 {
            let cov = corner_coverage(2 * (lx - edge_x) + 1, rdy, rr);
            let dx = (rect.x + lx as i32) as usize;
            on_corner(&mut pixels[row_base + dx], lx, ly, dx, dy, cov);
        }
    }
}

/// Fills an anti-aliased rounded rectangle with uniform corner `radius`.
pub fn fill_rounded_rect(surface: &mut Surface, rect: Rect, radius: u32, color: Color) {
    let bounds = surface.bounds();
    fill_rounded_rect_corners(surface, rect, [radius; 4], color, bounds);
}

/// Fills an anti-aliased rounded rectangle with uniform corner `radius`, clipped to `clip`.
pub fn fill_rounded_rect_clipped(
    surface: &mut Surface,
    rect: Rect,
    radius: u32,
    color: Color,
    clip: Rect,
) {
    fill_rounded_rect_corners(surface, rect, [radius; 4], color, clip);
}

/// Fills an anti-aliased rounded rectangle with per-corner `radii = [tl, tr, br, bl]`.
pub fn fill_rounded_rect_corners(
    surface: &mut Surface,
    rect: Rect,
    radii: [u32; 4],
    color: Color,
    clip: Rect,
) {
    if color.a == 0 || rect.is_empty() {
        return;
    }
    let Some(vis) = visible_rect(surface, rect, clip) else {
        return;
    };
    let clamped = clamp_radii(rect.w, rect.h, radii);
    let stride = surface.width() as usize;
    let pixels = surface.pixels_mut();
    let lx0 = (vis.x as i64 - rect.x as i64) as u32;
    let (lx1, ly0) = (lx0 + vis.w, (vis.y as i64 - rect.y as i64) as u32);
    let argb = color.to_argb_u32();
    let mut cov_buf = [0u8; 128];

    for row in 0..vis.h {
        let (ly, dy) = (ly0 + row, (vis.y as usize) + (row as usize));
        let row_base = dy * stride;
        let (lr, ldy, rr, rdy) = row_corners(ly, rect.h, clamped);

        if lr == 0 && rr == 0 {
            let dx0 = vis.x as usize;
            fill_span_color(
                &mut pixels[row_base + dx0..row_base + dx0 + vis.w as usize],
                color,
            );
            continue;
        }
        let mut l_cur = lx0;
        let l_end = lr.min(lx1);
        while l_cur < l_end {
            let n = ((l_end - l_cur) as usize).min(cov_buf.len());
            for (i, slot) in cov_buf[..n].iter_mut().enumerate() {
                let lx = l_cur + i as u32;
                *slot = corner_coverage(2 * (lr - 1 - lx) + 1, ldy, lr);
            }
            let d0 = row_base + (rect.x + l_cur as i32) as usize;
            let dst_span = &mut pixels[d0..d0 + n];
            if span_all_opaque(dst_span) {
                rustic_simd_blit::blend_solid_cov_row(dst_span, &cov_buf[..n], argb);
            } else {
                for (px, &cov) in dst_span.iter_mut().zip(&cov_buf[..n]) {
                    blend_argb_cov(px, argb, cov);
                }
            }
            l_cur += n as u32;
        }
        let (mid0, mid1) = (lx0.max(lr), lx1.min(rect.w - rr));
        if mid0 < mid1 {
            let (dx0, dx1) = (
                (rect.x + mid0 as i32) as usize,
                (rect.x + mid1 as i32) as usize,
            );
            fill_span_color(&mut pixels[row_base + dx0..row_base + dx1], color);
        }
        let edge_x = rect.w - rr;
        let mut r_cur = edge_x.max(lx0);
        while r_cur < lx1 {
            let n = ((lx1 - r_cur) as usize).min(cov_buf.len());
            for (i, slot) in cov_buf[..n].iter_mut().enumerate() {
                let lx = r_cur + i as u32;
                *slot = corner_coverage(2 * (lx - edge_x) + 1, rdy, rr);
            }
            let d0 = row_base + (rect.x + r_cur as i32) as usize;
            let dst_span = &mut pixels[d0..d0 + n];
            if span_all_opaque(dst_span) {
                rustic_simd_blit::blend_solid_cov_row(dst_span, &cov_buf[..n], argb);
            } else {
                for (px, &cov) in dst_span.iter_mut().zip(&cov_buf[..n]) {
                    blend_argb_cov(px, argb, cov);
                }
            }
            r_cur += n as u32;
        }
    }
}

/// Draws an inner anti-aliased rounded rectangle outline of `thickness` pixels with uniform `radius`.
pub fn stroke_rounded_rect(
    surface: &mut Surface,
    rect: Rect,
    radius: u32,
    thickness: u32,
    color: Color,
    clip: Rect,
) {
    stroke_rounded_rect_corners(surface, rect, [radius; 4], thickness, color, clip);
}

/// Draws an inner anti-aliased rounded rectangle outline with per-corner `radii = [tl, tr, br, bl]`.
pub fn stroke_rounded_rect_corners(
    surface: &mut Surface,
    rect: Rect,
    radii: [u32; 4],
    thickness: u32,
    color: Color,
    clip: Rect,
) {
    if color.a == 0 || thickness == 0 || rect.is_empty() {
        return;
    }
    let Some(vis) = visible_rect(surface, rect, clip) else {
        return;
    };
    let dt = thickness.saturating_mul(2);
    if dt >= rect.w || dt >= rect.h {
        fill_rounded_rect_corners(surface, rect, radii, color, clip);
        return;
    }

    let (w, h, t) = (rect.w, rect.h, thickness);
    let out_r = clamp_radii(w, h, radii);
    let (iw, ih) = (w - dt, h - dt);
    let in_r = clamp_radii(iw, ih, out_r.map(|r| r.saturating_sub(t)));
    let (top_b, bot_b) = (out_r[0].max(out_r[1]).max(t), out_r[2].max(out_r[3]).max(t));
    let (stride, pixels) = (surface.width() as usize, surface.pixels_mut());
    let (lx0, ly0) = ((vis.x - rect.x) as u32, (vis.y - rect.y) as u32);
    let (lx1, argb) = (lx0 + vis.w, color.to_argb_u32());

    for row in 0..vis.h {
        let ly = ly0 + row;
        let row_s = &mut pixels[((vis.y as usize) + (row as usize)) * stride..];
        let mut span = |a: u32, b: u32| {
            if a < b {
                let (d0, d1) = ((rect.x + a as i32) as usize, (rect.x + b as i32) as usize);
                fill_span_color(&mut row_s[d0..d1], color);
            }
        };
        if ly >= top_b && ly < h - bot_b {
            span(lx0, t.min(lx1));
            span((w - t).max(lx0), lx1);
            continue;
        }
        let (lb, rb) = if ly < top_b {
            (out_r[0].max(t), out_r[1].max(t))
        } else {
            (out_r[3].max(t), out_r[2].max(t))
        };
        if ly < t || ly >= h - t {
            span(lx0.max(lb), lx1.min(w.saturating_sub(rb)));
        }
        let l_end = lb.min(lx1);
        for lx in (lx0..l_end).chain(w.saturating_sub(rb).max(lx0).max(l_end)..lx1) {
            let oc = rounded_corner_coverage(lx, ly, w, h, out_r);
            if oc == 0 {
                continue;
            }
            let ic = if lx >= t && lx < w - t && ly >= t && ly < h - t {
                rounded_corner_coverage(lx - t, ly - t, iw, ih, in_r)
            } else {
                0
            };
            let dx = (rect.x + lx as i32) as usize;
            blend_argb_cov(&mut row_s[dx], argb, oc.saturating_sub(ic));
        }
    }
}

/// Draws a crisp 1px specular rim along the top edge and upper shoulders of a rounded rectangle.
pub(crate) fn draw_top_specular_rim(
    surface: &mut Surface,
    rect: Rect,
    radii: [u32; 4],
    color: Color,
    clip: Rect,
) {
    if color.a == 0 || rect.is_empty() {
        return;
    }
    let Some(vis) = visible_rect(surface, rect, clip) else {
        return;
    };
    let [r_tl, r_tr, _, _] = clamp_radii(rect.w, rect.h, radii);
    let (stride, pixels) = (surface.width() as usize, surface.pixels_mut());
    let (lx0, ly0) = ((vis.x - rect.x) as u32, (vis.y - rect.y) as u32);
    let (lx1, ly1, argb) = (lx0 + vis.w, ly0 + vis.h, color.to_argb_u32());
    if ly0 == 0 {
        let (m0, m1) = (lx0.max(r_tl), lx1.min(rect.w - r_tr));
        if m0 < m1 {
            let b = (rect.y as usize) * stride;
            let (d0, d1) = ((rect.x + m0 as i32) as usize, (rect.x + m1 as i32) as usize);
            fill_span_color(&mut pixels[b + d0..b + d1], color);
        }
    }
    for ly in ly0..r_tl.max(r_tr).min(ly1) {
        let row = &mut pixels[((rect.y + ly as i32) as usize) * stride..];
        for (r, lo, hi, left) in [
            (r_tl, lx0, r_tl.min(lx1), true),
            (r_tr, (rect.w - r_tr).max(lx0), lx1, false),
        ] {
            if ly >= r {
                continue;
            }
            let dy_h = 2 * (r - 1 - ly) + 1;
            for lx in lo..hi {
                let dx_h = if left {
                    2 * (r - 1 - lx) + 1
                } else {
                    2 * (lx - (rect.w - r)) + 1
                };
                if dy_h >= dx_h {
                    let inn = if r > 1 {
                        corner_coverage(dx_h, dy_h, r - 1)
                    } else {
                        0
                    };
                    let cov = corner_coverage(dx_h, dy_h, r).saturating_sub(inn);
                    blend_argb_cov(&mut row[(rect.x + lx as i32) as usize], argb, cov);
                }
            }
        }
    }
}

#[inline]
fn clip_box(cx: i32, cy: i32, rx: i64, ry: i64, vis: Rect) -> Option<((i64, i64), (i64, i64))> {
    let bx0 = (cx as i64 - rx).max(vis.x as i64);
    let by0 = (cy as i64 - ry).max(vis.y as i64);
    let bx1 = (cx as i64 + rx + 1).min(vis.x as i64 + vis.w as i64);
    let by1 = (cy as i64 + ry + 1).min(vis.y as i64 + vis.h as i64);
    (bx0 < bx1 && by0 < by1).then_some(((bx0, bx1), (by0, by1)))
}

#[inline]
fn paint_sym_row<F: Fn(i64) -> u8>(
    row: &mut [u32],
    cx: i64,
    bx: (i64, i64),
    dx: (i64, i64),
    color: Color,
    cov_fn: F,
) {
    let (rx0, rx1) = (bx.0.max(cx - dx.0), bx.1.min(cx + dx.0 + 1));
    if rx0 >= rx1 {
        return;
    }
    let argb = color.to_argb_u32();
    let (sx0, sx1) = if dx.1 >= 0 {
        (rx0.max(cx - dx.1), rx1.min(cx + dx.1 + 1))
    } else {
        (0, 0)
    };
    if sx0 < sx1 {
        for x in (rx0..sx0).chain(sx1.max(rx0)..rx1) {
            blend_argb_cov(&mut row[x as usize], argb, cov_fn(x));
        }
        fill_span_color(&mut row[sx0 as usize..sx1 as usize], color);
    } else {
        for x in rx0..rx1 {
            blend_argb_cov(&mut row[x as usize], argb, cov_fn(x));
        }
    }
}

/// Fills an anti-aliased solid circle centered at `(cx, cy)` with `radius`, clipped to `clip`.
pub fn fill_circle(surface: &mut Surface, cx: i32, cy: i32, radius: u32, color: Color, clip: Rect) {
    if radius == 0 || color.a == 0 {
        return;
    }
    let Some(vis) = surface.bounds().intersect(clip) else {
        return;
    };
    let r = radius as i64;
    let Some((bx, (by0, by1))) = clip_box(cx, cy, r, r, vis) else {
        return;
    };
    let r_u = radius as u64;
    let (out4, in4) = (
        (2 * r_u + 1).saturating_mul(2 * r_u + 1),
        (2 * r_u - 1).saturating_mul(2 * r_u - 1),
    );
    let (r_q16, stride, pixels) = (r << 16, surface.width() as usize, surface.pixels_mut());

    for y in by0..by1 {
        let dy = (y - cy as i64).unsigned_abs();
        let dy2_4 = 4u64.saturating_mul(dy.saturating_mul(dy));
        if dy2_4 >= out4 {
            continue;
        }
        let outer_dx = (((out4 - 1) - dy2_4) / 4).isqrt() as i64;
        let solid_dx = if dy2_4 <= in4 {
            ((in4 - dy2_4) / 4).isqrt() as i64
        } else {
            -1
        };
        let row = &mut pixels[(y as usize) * stride..(y as usize + 1) * stride];
        paint_sym_row(row, cx as i64, bx, (outer_dx, solid_dx), color, |x| {
            let dx = (x - cx as i64).unsigned_abs();
            let d2 = dx.saturating_mul(dx).saturating_add(dy.saturating_mul(dy));
            let dist = if d2 <= (u64::MAX >> 32) {
                (d2 << 32).isqrt() as i64
            } else {
                ((d2 as u128) << 32).isqrt() as i64
            };
            sdf_to_coverage(dist - r_q16)
        });
    }
}

/// Draws a 1px anti-aliased line segment from `(x0, y0)` to `(x1, y1)` using `16.16` Xiaolin Wu.
pub fn draw_line_aa(
    surface: &mut Surface,
    x0: i32,
    y0: i32,
    x1: i32,
    y1: i32,
    color: Color,
    clip: Rect,
) {
    if color.a == 0 {
        return;
    }
    let Some(vis) = surface.bounds().intersect(clip) else {
        return;
    };
    let (vx0, vy0) = (vis.x as i64, vis.y as i64);
    let (vx1, vy1) = (vx0 + vis.w as i64, vy0 + vis.h as i64);
    let (stride, argb, pixels) = (
        surface.width() as usize,
        color.to_argb_u32(),
        surface.pixels_mut(),
    );

    if y0 == y1 {
        let y = y0 as i64;
        let lo = (x0.min(x1) as i64).max(vx0);
        let hi = (x0.max(x1) as i64 + 1).min(vx1);
        if y >= vy0 && y < vy1 && lo < hi {
            fill_span_color(
                &mut pixels
                    [(y as usize) * stride + lo as usize..(y as usize) * stride + hi as usize],
                color,
            );
        }
        return;
    }
    if x0 == x1 {
        let x = x0 as i64;
        if x >= vx0 && x < vx1 {
            for y in (y0.min(y1) as i64).max(vy0)..(y0.max(y1) as i64 + 1).min(vy1) {
                blend_argb_cov(&mut pixels[(y as usize) * stride + x as usize], argb, 255);
            }
        }
        return;
    }

    let steep = (y1 as i64 - y0 as i64).abs() > (x1 as i64 - x0 as i64).abs();
    let (mut a0, mut b0, mut a1, mut b1) = if steep {
        (y0 as i64, x0 as i64, y1 as i64, x1 as i64)
    } else {
        (x0 as i64, y0 as i64, x1 as i64, y1 as i64)
    };
    if a0 > a1 {
        (a0, a1, b0, b1) = (a1, a0, b1, b0);
    }
    let (da, db, m0, m1) = if steep {
        (a1 - a0, b1 - b0, vy0, vy1 - 1)
    } else {
        (a1 - a0, b1 - b0, vx0, vx1 - 1)
    };
    let mut plot = |x: i64, y: i64, cov: u8| {
        if cov > 0 && x >= vx0 && x < vx1 && y >= vy0 && y < vy1 {
            blend_argb_cov(&mut pixels[(y as usize) * stride + x as usize], argb, cov);
        }
    };
    for a in a0.max(m0)..=a1.min(m1) {
        let b_q16 = (b0 << 16) + (((a - a0) * db) << 16) / da;
        let (bi, frac) = (
            b_q16 >> 16,
            (((b_q16 & 0xFFFF) * 255 + HALF_Q16) >> 16) as u8,
        );
        let (x_a, y_a, x_b, y_b) = if steep {
            (bi, a, bi + 1, a)
        } else {
            (a, bi, a, bi + 1)
        };
        plot(x_a, y_a, 255 - frac);
        plot(x_b, y_b, frac);
    }
}

/// Fills an anti-aliased pointy-top regular hexagon centered at `(cx, cy)` with circumradius `radius`.
pub fn fill_hexagon(
    surface: &mut Surface,
    cx: i32,
    cy: i32,
    radius: u32,
    color: Color,
    clip: Rect,
) {
    if radius == 0 || color.a == 0 {
        return;
    }
    let Some(vis) = surface.bounds().intersect(clip) else {
        return;
    };
    let inr = radius as i64 * SQRT3_HALF_Q16;
    let (half_r, rad_q16) = ((radius as i64) << 15, (radius as i64) << 16);
    let max_x = ((inr + ONE_Q16 - 1) >> 16) + 1;
    let Some((bx, (by0, by1))) = clip_box(cx, cy, max_x, radius as i64 + 1, vis) else {
        return;
    };
    let (stride, pixels) = (surface.width() as usize, surface.pixels_mut());
    for y in by0..by1 {
        let py_q16 = (y - cy as i64).abs() << 16;
        if py_q16 > rad_q16 + HALF_Q16 {
            continue;
        }
        let hw = if py_q16 <= half_r {
            inr
        } else {
            (((rad_q16 - py_q16).max(0)) * SQRT3_Q16) >> 16
        };
        let outer_dx = ((hw + ONE_Q16) >> 16) + 1;
        let solid_dx = if py_q16 <= rad_q16 - (ONE_Q16 + HALF_Q16) {
            (hw - (ONE_Q16 + HALF_Q16)) >> 16
        } else {
            -1
        };
        let row = &mut pixels[(y as usize) * stride..(y as usize + 1) * stride];
        paint_sym_row(row, cx as i64, bx, (outer_dx, solid_dx), color, |x| {
            let (mut px, mut py) = ((x - cx as i64).abs() << 16, py_q16);
            let dot = ((-HALF_Q16 * px) + (SQRT3_HALF_Q16 * py)) >> 16;
            if dot > 0 {
                px += dot;
                py = (py - ((2 * dot * SQRT3_HALF_Q16) >> 16)).abs();
            }
            let sd = if py <= half_r {
                px - inr
            } else {
                let (dx, dy) = ((px - inr) as i128, (py - half_r) as i128);
                ((dx * dx + dy * dy) as u128).isqrt() as i64
            };
            sdf_to_coverage(sd)
        });
    }
}

/// Branchless 4-wide opacity check returning `true` when every `0xAARRGGBB` pixel in `span`
/// has `alpha == 0xFF`, enabling direct `copy_from_slice` blits without per-pixel branching.
#[inline]
pub(crate) fn span_all_opaque(span: &[u32]) -> bool {
    let mut acc = 0xFF00_0000u32;
    let (chunks, rem) = span.as_chunks::<4>();
    for &[a, b, c, d] in chunks {
        acc &= a & b & c & d;
    }
    for &p in rem {
        acc &= p;
    }
    (acc >> 24) == 0xFF
}

/// Blits `src` onto `dst` at `(dst_x, dst_y)` clipping cleanly to rounded corners without allocating.
pub fn blit_rounded(
    dst: &mut Surface,
    src: &Surface,
    dst_x: u32,
    dst_y: u32,
    radii: [u32; 4],
    clip: Rect,
) {
    let (w, h) = (src.width(), src.height());
    if w == 0 || h == 0 || dst_x >= dst.width() || dst_y >= dst.height() {
        return;
    }
    let (Ok(dx), Ok(dy)) = (i32::try_from(dst_x), i32::try_from(dst_y)) else {
        return;
    };
    let (src_stride, src_px) = (w as usize, src.pixels());
    walk_rounded_rect(
        dst,
        Rect::new(dx, dy, w, h),
        radii,
        clip,
        |dst_span, lx0, ly, _, _| {
            let n = dst_span.len();
            let s0 = (ly as usize) * src_stride + lx0 as usize;
            let src_span = &src_px[s0..s0 + n];
            if span_all_opaque(src_span) {
                rustic_simd_blit::copy_u32(dst_span, src_span);
            } else if span_all_opaque(dst_span) {
                rustic_simd_blit::blend_argb_over_opaque_row(dst_span, src_span);
            } else {
                for (d, &s) in dst_span.iter_mut().zip(src_span) {
                    if (s >> 24) == 0xFF {
                        *d = s;
                    } else if (s >> 24) != 0 {
                        *d = blend_argb(s, *d);
                    }
                }
            }
        },
        |dst_px, lx, ly, _, _, cov| {
            blend_argb_cov(
                dst_px,
                src_px[(ly as usize) * src_stride + lx as usize],
                cov,
            );
        },
    );
}
