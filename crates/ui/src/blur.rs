// SPDX-License-Identifier: Apache-2.0
//! Resolution-independent 2-pass O(1) separable sliding-window box blur, cached blurred
//! wallpaper glass blitting, and live frosted-glass floating panels (`#![no_std]`,
//! `#![forbid(unsafe_code)]`).

use alloc::vec;
use alloc::vec::Vec;

use crate::color::{Color, blend_argb, blend_argb_over_opaque};
use crate::draw::{
    clamp_radii, corner_coverage, draw_top_specular_rim, row_corners, stroke_rounded_rect_corners,
    visible_rect,
};
use crate::surface::{Rect, Surface};

const MAX_BLUR_RADIUS: u32 = 1024;

/// Returns the resolution-independent blur downsample factor (`2` for `<= 1920px`, `4` for
/// `> 1920px`, so 4K 3840px downsamples to 960px).
pub const fn adaptive_blur_scale(fb_width: u32) -> u32 {
    if fb_width <= 1920 { 2 } else { 4 }
}

/// Applies an O(1)-per-pixel 2-pass separable sliding-window box blur (2 full horizontal +
/// vertical iterations approximating a Gaussian kernel) in-place on `0xAARRGGBB` `pixels`.
pub fn box_blur_rgba_2pass(pixels: &mut [u32], width: u32, height: u32, radius: u32) {
    if radius == 0 || width == 0 || height == 0 {
        return;
    }
    let (w, h) = (width as usize, height as usize);
    let Some(len) = w.checked_mul(h) else {
        return;
    };
    if pixels.len() < len {
        return;
    }

    let r = radius.min(MAX_BLUR_RADIUS) as usize;
    let k = (2 * r + 1) as u64;
    let inv_k = ((1u64 << 24) + (k / 2)) / k;
    let mut tmp = vec![0u32; len];
    for _ in 0..2 {
        blur_axis(&pixels[..len], &mut tmp, w, h, r, inv_k, true);
        blur_axis(&tmp, &mut pixels[..len], w, h, r, inv_k, false);
    }
}

#[inline]
fn unpack(px: u32) -> [u32; 4] {
    [
        (px >> 24) & 0xFF,
        (px >> 16) & 0xFF,
        (px >> 8) & 0xFF,
        px & 0xFF,
    ]
}

#[inline]
fn pack_avg(s: [u32; 4], inv_k: u64) -> u32 {
    let ch = |v: u32| (((v as u64) * inv_k + (1 << 23)) >> 24).min(255) as u32;
    (ch(s[0]) << 24) | (ch(s[1]) << 16) | (ch(s[2]) << 8) | ch(s[3])
}

/// Separable O(1) sliding-window pass along rows (`horizontal = true`) or columns (`false`).
fn blur_axis(src: &[u32], dst: &mut [u32], w: usize, h: usize, r: usize, inv_k: u64, horiz: bool) {
    let (outer, inner, out_step, in_step) = if horiz { (h, w, w, 1) } else { (w, h, 1, w) };
    let last = inner - 1;
    let init_mult = (r + 1) as u32;

    for o in 0..outer {
        let base = o * out_step;
        let first = unpack(src[base]);
        let mut s = [
            first[0] * init_mult,
            first[1] * init_mult,
            first[2] * init_mult,
            first[3] * init_mult,
        ];
        for i in 1..=r {
            let p = unpack(src[base + i.min(last) * in_step]);
            for c in 0..4 {
                s[c] += p[c];
            }
        }
        for i in 0..inner {
            dst[base + i * in_step] = pack_avg(s, inv_k);
            let add = unpack(src[base + (i + r + 1).min(last) * in_step]);
            let sub = unpack(src[base + i.saturating_sub(r) * in_step]);
            for c in 0..4 {
                s[c] = s[c] + add[c] - sub[c];
            }
        }
    }
}

fn downsample_region(src: &Surface, region: Rect, scale: u32) -> (u32, u32, Vec<u32>) {
    let s = scale.max(1);
    let (bw, bh) = (region.w.div_ceil(s), region.h.div_ceil(s));
    if bw == 0 || bh == 0 {
        return (0, 0, Vec::new());
    }
    let mut out = vec![0xFF00_0000u32; (bw as usize) * (bh as usize)];
    let (src_stride, src_px) = (src.width() as usize, src.pixels());
    let (rx0, ry0) = (region.x as usize, region.y as usize);
    let (rx1, ry1) = (rx0 + region.w as usize, ry0 + region.h as usize);
    let step = s as usize;

    for by in 0..(bh as usize) {
        let sy0 = ry0 + by * step;
        let sy1 = (sy0 + step).min(ry1);
        for bx in 0..(bw as usize) {
            let sx0 = rx0 + bx * step;
            let sx1 = (sx0 + step).min(rx1);
            let (mut sr, mut sg, mut sb, mut n) = (0u32, 0u32, 0u32, 0u32);
            for sy in sy0..sy1 {
                let row = sy * src_stride;
                for &px in &src_px[row + sx0..row + sx1] {
                    sr += (px >> 16) & 0xFF;
                    sg += (px >> 8) & 0xFF;
                    sb += px & 0xFF;
                    n += 1;
                }
            }
            if n > 0 {
                let half = n / 2;
                let r = (sr + half) / n;
                let g = (sg + half) / n;
                let b = (sb + half) / n;
                out[by * (bw as usize) + bx] = 0xFF00_0000 | (r << 16) | (g << 8) | b;
            }
        }
    }
    (bw, bh, out)
}

#[inline]
fn sample_bilinear_q8(buf: &[u32], bw: usize, bh: usize, u_q8: i32, v_q8: i32) -> u32 {
    let cu = u_q8.clamp(0, ((bw - 1) as i32) << 8);
    let cv = v_q8.clamp(0, ((bh - 1) as i32) << 8);
    let (x0, y0) = ((cu >> 8) as usize, (cv >> 8) as usize);
    let (x1, y1) = ((x0 + 1).min(bw - 1), (y0 + 1).min(bh - 1));
    let (wx, wy) = ((cu & 0xFF) as u32, (cv & 0xFF) as u32);
    let (ix, iy) = (256 - wx, 256 - wy);

    let (p00, p10) = (buf[y0 * bw + x0], buf[y0 * bw + x1]);
    let (p01, p11) = (buf[y1 * bw + x0], buf[y1 * bw + x1]);
    let t_rb =
        (((p00 & 0x00FF_00FF) * ix + (p10 & 0x00FF_00FF) * wx + 0x0080_0080) >> 8) & 0x00FF_00FF;
    let b_rb =
        (((p01 & 0x00FF_00FF) * ix + (p11 & 0x00FF_00FF) * wx + 0x0080_0080) >> 8) & 0x00FF_00FF;
    let rb = ((t_rb * iy + b_rb * wy + 0x0080_0080) >> 8) & 0x00FF_00FF;

    let t_g = (((p00 >> 8) & 0xFF) * ix + ((p10 >> 8) & 0xFF) * wx + 128) >> 8;
    let b_g = (((p01 >> 8) & 0xFF) * ix + ((p11 >> 8) & 0xFF) * wx + 128) >> 8;
    let g = ((t_g * iy + b_g * wy + 128) >> 8) & 0xFF;
    0xFF00_0000 | rb | (g << 8)
}

struct BlurSource<'a> {
    buf: &'a [u32],
    bw: u32,
    bh: u32,
    origin_x: i32,
    origin_y: i32,
    scale: u32,
}

fn composite_blurred_glass(
    dst: &mut Surface,
    src: &BlurSource<'_>,
    rect: Rect,
    radii: [u32; 4],
    tint: Color,
    clip: Rect,
) {
    if src.bw == 0 || src.bh == 0 || src.buf.is_empty() || rect.is_empty() {
        return;
    }
    let Some(vis) = visible_rect(dst, rect, clip) else {
        return;
    };
    let clamped = clamp_radii(rect.w, rect.h, radii);
    let stride = dst.width() as usize;
    let pixels = dst.pixels_mut();
    let (bw_u, bh_u) = (src.bw as usize, src.bh as usize);
    let lx0 = (vis.x as i64 - rect.x as i64) as u32;
    let lx1 = lx0 + vis.w;
    let ly0 = (vis.y as i64 - rect.y as i64) as u32;
    let tint_argb = tint.to_argb_u32();
    let scale_u32 = src.scale.max(1);
    let s2 = (scale_u32 as i64) * 2;
    let exact_u_step = (256 % scale_u32 == 0).then_some((256 / scale_u32) as i32);
    let mut row_buf = [0u32; 256];

    for row in 0..vis.h {
        let ly = ly0 + row;
        let dy = vis.y + row as i32;
        let row_base = (dy as usize) * stride;
        let v_q8 = ((((dy - src.origin_y) as i64 * 2 + 1) << 8) / s2 - 128) as i32;
        let (lr, ldy, rr, rdy) = row_corners(ly, rect.h, clamped);
        let dx0 = rect.x + lx0 as i32;
        let mut u_q8_acc = ((((dx0 - src.origin_x) as i64 * 2 + 1) << 8) / s2 - 128) as i32;

        // Fast interior SIMD-tinted span when `cov == 255`.
        let l_end = lr.min(lx1);
        let mid0 = lx0.max(lr);
        let mid1 = lx1.min(rect.w - rr);
        let r_start = (rect.w - rr).max(lx0).max(l_end);

        for lx in lx0..l_end {
            let u_q8 = if let Some(step) = exact_u_step {
                let cur = u_q8_acc;
                u_q8_acc = u_q8_acc.wrapping_add(step);
                cur
            } else {
                let dx = rect.x + lx as i32;
                ((((dx - src.origin_x) as i64 * 2 + 1) << 8) / s2 - 128) as i32
            };
            let cov = corner_coverage(2 * (lr - 1 - lx) + 1, ldy, lr);
            if cov == 0 {
                continue;
            }
            let dx = rect.x + lx as i32;
            let blurred = sample_bilinear_q8(src.buf, bw_u, bh_u, u_q8, v_q8);
            let tinted = if tint.a == 0 {
                blurred
            } else if tint.a == 255 {
                tint_argb
            } else {
                blend_argb_over_opaque(tint_argb, blurred)
            };
            let dst_px = &mut pixels[row_base + dx as usize];
            *dst_px = if cov == 255 {
                tinted
            } else {
                blend_argb(((cov as u32) << 24) | (tinted & 0x00FF_FFFF), *dst_px)
            };
        }

        if mid0 < mid1 {
            let mut cur = mid0;
            while cur < mid1 {
                let n = ((mid1 - cur) as usize).min(row_buf.len());
                if tint.a == 255 {
                    let d0 = row_base + (rect.x + cur as i32) as usize;
                    rustic_simd_blit::fill_u32(&mut pixels[d0..d0 + n], tint_argb);
                    if let Some(step) = exact_u_step {
                        u_q8_acc = u_q8_acc.wrapping_add(step.wrapping_mul(n as i32));
                    }
                } else {
                    for (i, slot) in row_buf[..n].iter_mut().enumerate() {
                        let u_q8 = if let Some(step) = exact_u_step {
                            let c = u_q8_acc;
                            u_q8_acc = u_q8_acc.wrapping_add(step);
                            c
                        } else {
                            let dx = rect.x + (cur + i as u32) as i32;
                            ((((dx - src.origin_x) as i64 * 2 + 1) << 8) / s2 - 128) as i32
                        };
                        *slot = sample_bilinear_q8(src.buf, bw_u, bh_u, u_q8, v_q8);
                    }
                    if tint.a > 0 {
                        rustic_simd_blit::blend_solid_row(&mut row_buf[..n], tint_argb);
                    }
                    let d0 = row_base + (rect.x + cur as i32) as usize;
                    rustic_simd_blit::copy_u32(&mut pixels[d0..d0 + n], &row_buf[..n]);
                }
                cur += n as u32;
            }
        }

        for lx in r_start..lx1 {
            let u_q8 = if let Some(step) = exact_u_step {
                let cur = u_q8_acc;
                u_q8_acc = u_q8_acc.wrapping_add(step);
                cur
            } else {
                let dx = rect.x + lx as i32;
                ((((dx - src.origin_x) as i64 * 2 + 1) << 8) / s2 - 128) as i32
            };
            let cov = corner_coverage(2 * (lx - (rect.w - rr)) + 1, rdy, rr);
            if cov == 0 {
                continue;
            }
            let dx = rect.x + lx as i32;
            let blurred = sample_bilinear_q8(src.buf, bw_u, bh_u, u_q8, v_q8);
            let tinted = if tint.a == 0 {
                blurred
            } else if tint.a == 255 {
                tint_argb
            } else {
                blend_argb_over_opaque(tint_argb, blurred)
            };
            let dst_px = &mut pixels[row_base + dx as usize];
            *dst_px = if cov == 255 {
                tinted
            } else {
                blend_argb(((cov as u32) << 24) | (tinted & 0x00FF_FFFF), *dst_px)
            };
        }
    }
}

/// Pre-blurred, adaptively downsampled wallpaper cache for fast frosted Top Bar and Dock glass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedBlurWallpaper {
    src_width: u32,
    src_height: u32,
    scale: u32,
    buf_width: u32,
    buf_height: u32,
    pixels: Vec<u32>,
}

impl CachedBlurWallpaper {
    /// Builds a downsampled blurred cache from `wallpaper` using [`adaptive_blur_scale`].
    pub fn build_from_wallpaper(wallpaper: &Surface, radius: u32) -> Self {
        let (src_width, src_height) = (wallpaper.width(), wallpaper.height());
        let scale = adaptive_blur_scale(src_width);
        let (buf_width, buf_height, mut pixels) =
            downsample_region(wallpaper, wallpaper.bounds(), scale);
        if radius > 0 && buf_width > 0 && buf_height > 0 {
            box_blur_rgba_2pass(&mut pixels, buf_width, buf_height, (radius / scale).max(1));
        }
        Self {
            src_width,
            src_height,
            scale,
            buf_width,
            buf_height,
            pixels,
        }
    }

    pub const fn scale(&self) -> u32 {
        self.scale
    }

    pub const fn width(&self) -> u32 {
        self.buf_width
    }

    pub const fn height(&self) -> u32 {
        self.buf_height
    }

    pub const fn source_size(&self) -> (u32, u32) {
        (self.src_width, self.src_height)
    }

    /// Blits a frosted-glass region from this cached blurred wallpaper onto `dst`, masked by
    /// `radii`, tinted by `tint`, with a 1px `specular_top` highlight rim.
    pub fn blit_glass_region(
        &self,
        dst: &mut Surface,
        rect: Rect,
        radii: [u32; 4],
        tint: Color,
        specular_top: Color,
        clip: Rect,
    ) {
        let src = BlurSource {
            buf: &self.pixels,
            bw: self.buf_width,
            bh: self.buf_height,
            origin_x: 0,
            origin_y: 0,
            scale: self.scale,
        };
        composite_blurred_glass(dst, &src, rect, radii, tint, clip);
        if specular_top.a > 0 {
            draw_top_specular_rim(dst, rect, radii, specular_top, clip);
        }
    }
}

/// Renders a live frosted-glass floating panel (Control Center, Quick Access Drawer, Spotlight)
/// using adaptive 2x/4x downsample -> 2-pass blur -> bilinear upsample + tint + border + 1px
/// specular top rim.
pub fn frosted_glass_panel(
    surface: &mut Surface,
    rect: Rect,
    radii: [u32; 4],
    tint: Color,
    border: Color,
    specular_top: Color,
    clip: Rect,
) {
    if rect.is_empty() || visible_rect(surface, rect, clip).is_none() {
        return;
    }
    let scale = adaptive_blur_scale(surface.width());
    let down_r = if scale == 2 { 6 } else { 4 };
    let pad = (down_r * scale) as i32;
    let padded = Rect::new(
        rect.x.saturating_sub(pad),
        rect.y.saturating_sub(pad),
        rect.w.saturating_add((pad as u32).saturating_mul(2)),
        rect.h.saturating_add((pad as u32).saturating_mul(2)),
    );
    let Some(cap) = padded.intersect(surface.bounds()) else {
        return;
    };
    let (bw, bh, mut buf) = downsample_region(surface, cap, scale);
    if bw == 0 || bh == 0 {
        return;
    }
    box_blur_rgba_2pass(&mut buf, bw, bh, down_r);

    let src = BlurSource {
        buf: &buf,
        bw,
        bh,
        origin_x: cap.x,
        origin_y: cap.y,
        scale,
    };
    composite_blurred_glass(surface, &src, rect, radii, tint, clip);
    if border.a > 0 {
        stroke_rounded_rect_corners(surface, rect, radii, 1, border, clip);
    }
    if specular_top.a > 0 {
        draw_top_specular_rim(surface, rect, radii, specular_top, clip);
    }
}
