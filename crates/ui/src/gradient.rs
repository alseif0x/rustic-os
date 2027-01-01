// SPDX-License-Identifier: Apache-2.0
//! Multi-stop linear and radial gradients with 4x4 Bayer ordered dithering and resolution-
//! independent Aurora Forge atmospheric mesh wallpapers (`#![no_std]`, `#![forbid(unsafe_code)]`).

use crate::color::{Color, blend_argb};
use crate::draw::{blend_pixel_cov, span_all_opaque, walk_rounded_rect};
use crate::surface::{Rect, Surface};

/// Maximum stops supported by [`LinearGradient`] and [`RadialGradient`].
pub const MAX_GRADIENT_STOPS: usize = 6;

const BAYER_4X4: [[u16; 4]; 4] = [[0, 8, 2, 10], [12, 4, 14, 6], [3, 11, 1, 9], [15, 7, 13, 5]];

/// A single color stop along a gradient axis (`pos_u8` in `0..=255`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GradientStop {
    pub pos_u8: u8,
    pub color: Color,
}

impl GradientStop {
    pub const fn new(pos_u8: u8, color: Color) -> Self {
        Self { pos_u8, color }
    }
}

/// Direction of a [`LinearGradient`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum GradientDir {
    #[default]
    Vertical,
    Horizontal,
    Diagonal,
}

/// Multi-stop linear gradient (up to [`MAX_GRADIENT_STOPS`] = 6 stops).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinearGradient {
    pub dir: GradientDir,
    pub stops: [GradientStop; MAX_GRADIENT_STOPS],
    pub count: usize,
}

impl LinearGradient {
    pub fn new(dir: GradientDir, input: &[GradientStop]) -> Self {
        let (stops, count) = pack_stops(input);
        Self { dir, stops, count }
    }

    pub const fn two_stop(dir: GradientDir, start: Color, end: Color) -> Self {
        let stops = two_stops(start, end);
        Self {
            dir,
            stops,
            count: 2,
        }
    }

    pub fn sample(&self, t_u8: u8) -> Color {
        sample_u8(&self.stops[..self.count], t_u8)
    }
}

/// Elliptical multi-stop radial gradient (up to [`MAX_GRADIENT_STOPS`] = 6 stops).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RadialGradient {
    pub cx: i32,
    pub cy: i32,
    pub rx: u32,
    pub ry: u32,
    pub stops: [GradientStop; MAX_GRADIENT_STOPS],
    pub count: usize,
}

impl RadialGradient {
    pub const fn new(cx: i32, cy: i32, rx: u32, ry: u32, inner: Color, outer: Color) -> Self {
        let stops = two_stops(inner, outer);
        Self {
            cx,
            cy,
            rx,
            ry,
            stops,
            count: 2,
        }
    }

    pub fn with_stops(cx: i32, cy: i32, rx: u32, ry: u32, input: &[GradientStop]) -> Self {
        let (stops, count) = pack_stops(input);
        Self {
            cx,
            cy,
            rx,
            ry,
            stops,
            count,
        }
    }

    pub fn sample(&self, t_u8: u8) -> Color {
        sample_u8(&self.stops[..self.count], t_u8)
    }
}

fn sample_u8(stops: &[GradientStop], t_u8: u8) -> Color {
    quantize_fp4(sample_stops_fp4(stops, ((t_u8 as u32) << 16) / 255), 8)
}

/// Built-in Aurora Forge procedural wallpaper presets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum WallpaperPreset {
    EmberDusk,
    #[default]
    NordicFjord,
    AlabasterDawn,
    MonolithCarbon,
}

const fn two_stops(a: Color, b: Color) -> [GradientStop; MAX_GRADIENT_STOPS] {
    let mut s = [GradientStop::new(0, Color::TRANSPARENT); MAX_GRADIENT_STOPS];
    s[0] = GradientStop::new(0, a);
    s[1] = GradientStop::new(255, b);
    s
}

fn pack_stops(input: &[GradientStop]) -> ([GradientStop; MAX_GRADIENT_STOPS], usize) {
    let mut stops = [GradientStop::new(0, Color::TRANSPARENT); MAX_GRADIENT_STOPS];
    let count = input.len().min(MAX_GRADIENT_STOPS);
    stops[..count].copy_from_slice(&input[..count]);
    for i in 1..count {
        let mut j = i;
        while j > 0 && stops[j - 1].pos_u8 > stops[j].pos_u8 {
            stops.swap(j - 1, j);
            j -= 1;
        }
    }
    (stops, count)
}

#[inline]
const fn fp4(c: Color) -> [u16; 4] {
    [
        (c.r as u16) << 4,
        (c.g as u16) << 4,
        (c.b as u16) << 4,
        c.a as u16,
    ]
}

#[inline]
fn sample_stops_fp4(stops: &[GradientStop], t_q16: u32) -> [u16; 4] {
    if stops.is_empty() {
        return [0; 4];
    }
    let t = t_q16.min(65_536);
    if stops.len() == 1 || t <= ((stops[0].pos_u8 as u32) << 16) / 255 {
        return fp4(stops[0].color);
    }
    for pair in stops.windows(2) {
        let p0 = ((pair[0].pos_u8 as u32) << 16) / 255;
        let p1 = ((pair[1].pos_u8 as u32) << 16) / 255;
        if t <= p1 {
            if p1 <= p0 {
                return fp4(pair[1].color);
            }
            let frac = (((t - p0) as u64) << 16) / (p1 - p0) as u64;
            let inv = 65_536 - frac;
            let (c0, c1) = (pair[0].color, pair[1].color);
            let mix = |a: u8, b: u8| ((a as u64 * inv + b as u64 * frac) >> 12) as u16;
            let a = ((c0.a as u64 * inv + c1.a as u64 * frac + 32_768) >> 16) as u16;
            return [mix(c0.r, c1.r), mix(c0.g, c1.g), mix(c0.b, c1.b), a];
        }
    }
    fp4(stops[stops.len() - 1].color)
}

#[inline]
fn quantize_fp4(fp: [u16; 4], bias: u16) -> Color {
    let q = |v: u16| ((v + bias) >> 4).min(255) as u8;
    Color::rgba(q(fp[0]), q(fp[1]), q(fp[2]), fp[3] as u8)
}

fn paint_dithered<F: Fn(u32, u32, usize, usize) -> Color>(
    surface: &mut Surface,
    rect: Rect,
    radius: u32,
    clip: Rect,
    color_at: F,
) {
    walk_rounded_rect(
        surface,
        rect,
        [radius; 4],
        clip,
        |span, lx0, ly, dx0, dy| {
            for (i, px) in span.iter_mut().enumerate() {
                blend_pixel_cov(px, color_at(lx0 + i as u32, ly, dx0 + i, dy), 255);
            }
        },
        |px, lx, ly, dx, dy, cov| blend_pixel_cov(px, color_at(lx, ly, dx, dy), cov),
    );
}

struct PreparedStops {
    count: usize,
    all_opaque: bool,
    pos_q16: [u32; MAX_GRADIENT_STOPS],
    inv_span_q32: [u64; MAX_GRADIENT_STOPS],
    colors: [Color; MAX_GRADIENT_STOPS],
}

impl PreparedStops {
    fn new(stops: &[GradientStop]) -> Self {
        let count = stops.len().min(MAX_GRADIENT_STOPS);
        let mut pos_q16 = [0u32; MAX_GRADIENT_STOPS];
        let mut inv_span_q32 = [0u64; MAX_GRADIENT_STOPS];
        let mut colors = [Color::TRANSPARENT; MAX_GRADIENT_STOPS];
        let mut all_opaque = count > 0;
        for i in 0..count {
            pos_q16[i] = ((stops[i].pos_u8 as u32) << 16) / 255;
            colors[i] = stops[i].color;
            if stops[i].color.a != 255 {
                all_opaque = false;
            }
        }
        for i in 0..count.saturating_sub(1) {
            let span = pos_q16[i + 1].saturating_sub(pos_q16[i]) as u64;
            if span > 0 {
                inv_span_q32[i] = (1u64 << 32).div_ceil(span);
            }
        }
        Self {
            count,
            all_opaque,
            pos_q16,
            inv_span_q32,
            colors,
        }
    }

    #[inline]
    fn sample_fp4(&self, t_q16: u32) -> [u16; 4] {
        if self.count == 0 {
            return [0; 4];
        }
        let t = t_q16.min(65_536);
        if self.count == 1 || t <= self.pos_q16[0] {
            return fp4(self.colors[0]);
        }
        for i in 0..(self.count - 1) {
            let p1 = self.pos_q16[i + 1];
            if t <= p1 {
                let p0 = self.pos_q16[i];
                if p1 <= p0 {
                    return fp4(self.colors[i + 1]);
                }
                let frac = (((t - p0) as u64 * self.inv_span_q32[i]) >> 16).min(65_536);
                let inv = 65_536 - frac;
                let (c0, c1) = (self.colors[i], self.colors[i + 1]);
                let mix = |a: u8, b: u8| ((a as u64 * inv + b as u64 * frac) >> 12) as u16;
                let a = ((c0.a as u64 * inv + c1.a as u64 * frac + 32_768) >> 16) as u16;
                return [mix(c0.r, c1.r), mix(c0.g, c1.g), mix(c0.b, c1.b), a];
            }
        }
        fp4(self.colors[self.count - 1])
    }
}

/// Fills a rounded rectangle with a multi-stop [`LinearGradient`] using 4x4 Bayer RGB dithering.
pub fn fill_linear_gradient(
    surface: &mut Surface,
    rect: Rect,
    grad: &LinearGradient,
    radius: u32,
    clip: Rect,
) {
    if grad.count == 0 || rect.is_empty() {
        return;
    }
    let prep = PreparedStops::new(&grad.stops[..grad.count]);
    let w_den = rect.w.saturating_sub(1).max(1) as u64;
    let h_den = rect.h.saturating_sub(1).max(1) as u64;
    let d_den = (rect.w.saturating_sub(1) + rect.h.saturating_sub(1)).max(1) as u64;
    if grad.dir == GradientDir::Vertical {
        let step_y_q32 = (1u64 << 32).div_ceil(h_den);
        walk_rounded_rect(
            surface,
            rect,
            [radius; 4],
            clip,
            |span, _, ly, dx0, dy| {
                let t = ((ly as u64 * step_y_q32) >> 16).min(65_536) as u32;
                let fp = prep.sample_fp4(t);
                let pat = BAYER_4X4[dy & 3].map(|b| quantize_fp4(fp, b));
                if prep.all_opaque {
                    let argb = pat.map(Color::to_argb_u32);
                    for (i, px) in span.iter_mut().enumerate() {
                        *px = argb[(dx0 + i) & 3];
                    }
                } else {
                    for (i, px) in span.iter_mut().enumerate() {
                        blend_pixel_cov(px, pat[(dx0 + i) & 3], 255);
                    }
                }
            },
            |px, _, ly, dx, dy, cov| {
                let t = ((ly as u64 * step_y_q32) >> 16).min(65_536) as u32;
                let fp = prep.sample_fp4(t);
                blend_pixel_cov(px, quantize_fp4(fp, BAYER_4X4[dy & 3][dx & 3]), cov);
            },
        );
        return;
    }

    let step_q32 = if grad.dir == GradientDir::Horizontal {
        (1u64 << 32).div_ceil(w_den)
    } else {
        (1u64 << 32).div_ceil(d_den)
    };
    let is_diag = grad.dir == GradientDir::Diagonal;

    walk_rounded_rect(
        surface,
        rect,
        [radius; 4],
        clip,
        |span, lx0, ly, dx0, dy| {
            let bayer_row = &BAYER_4X4[dy & 3];
            let start_idx = if is_diag {
                (lx0 + ly) as u64
            } else {
                lx0 as u64
            };
            let mut acc = start_idx * step_q32;
            if prep.all_opaque {
                for (i, px) in span.iter_mut().enumerate() {
                    let t = (acc >> 16).min(65_536) as u32;
                    acc += step_q32;
                    *px = quantize_fp4(prep.sample_fp4(t), bayer_row[(dx0 + i) & 3]).to_argb_u32();
                }
            } else {
                for (i, px) in span.iter_mut().enumerate() {
                    let t = (acc >> 16).min(65_536) as u32;
                    acc += step_q32;
                    let c = quantize_fp4(prep.sample_fp4(t), bayer_row[(dx0 + i) & 3]);
                    blend_pixel_cov(px, c, 255);
                }
            }
        },
        |px, lx, ly, dx, dy, cov| {
            let idx = if is_diag { (lx + ly) as u64 } else { lx as u64 };
            let t = ((idx * step_q32) >> 16).min(65_536) as u32;
            let c = quantize_fp4(prep.sample_fp4(t), BAYER_4X4[dy & 3][dx & 3]);
            blend_pixel_cov(px, c, cov);
        },
    );
}

/// Fills a rounded rectangle with a [`RadialGradient`] using 4x4 Bayer dithering, clipped to `clip`.
pub fn fill_radial_gradient(
    surface: &mut Surface,
    rect: Rect,
    grad: &RadialGradient,
    radius: u32,
    clip: Rect,
) {
    if grad.count == 0 || grad.rx == 0 || grad.ry == 0 || rect.is_empty() {
        return;
    }
    let prep = PreparedStops::new(&grad.stops[..grad.count]);
    let inv_rx_q28 = ((1u64 << 28) + grad.rx as u64 / 2) / grad.rx as u64;
    let inv_ry_q28 = ((1u64 << 28) + grad.ry as u64 / 2) / grad.ry as u64;
    paint_dithered(surface, rect, radius, clip, |_, _, dx, dy| {
        let nx = ((dx as i64 - grad.cx as i64).unsigned_abs() * inv_rx_q28) >> 16;
        let ny = ((dy as i64 - grad.cy as i64).unsigned_abs() * inv_ry_q28) >> 16;
        let d2 = nx.saturating_mul(nx).saturating_add(ny.saturating_mul(ny));
        let fp = prep.sample_fp4((d2.isqrt().min(4096) << 4) as u32);
        quantize_fp4(fp, BAYER_4X4[dy & 3][dx & 3])
    });
}

/// Blends a soft elliptical atmospheric glow centered at `(cx, cy)` with radii `(rx, ry)`
/// using smooth quartic falloff `(1 - d^2)^2`, 4x4 Bayer alpha dithering, and SIMD blending.
pub fn blend_radial_glow(
    surface: &mut Surface,
    cx: i32,
    cy: i32,
    rx: u32,
    ry: u32,
    color: Color,
    clip: Rect,
) {
    if rx == 0 || ry == 0 || color.a == 0 {
        return;
    }
    let Some(vis) = surface.bounds().intersect(clip) else {
        return;
    };
    let bx0 = (cx as i64 - rx as i64).max(vis.x as i64);
    let by0 = (cy as i64 - ry as i64).max(vis.y as i64);
    let bx1 = (cx as i64 + rx as i64 + 1).min(vis.x as i64 + vis.w as i64);
    let by1 = (cy as i64 + ry as i64 + 1).min(vis.y as i64 + vis.h as i64);
    if bx0 >= bx1 || by0 >= by1 {
        return;
    }
    let (stride, pixels) = (surface.width() as usize, surface.pixels_mut());
    let (rgb, base_a) = (color.to_argb_u32() & 0x00FF_FFFF, color.a as u64);
    let (rx_u, ry_u) = (rx as u64, ry as u64);
    let inv_rx_q28 = ((1u64 << 28) + rx_u / 2) / rx_u;
    let inv_ry_q28 = ((1u64 << 28) + ry_u / 2) / ry_u;
    let mut alpha_buf = [0u8; 256];

    for y in by0..by1 {
        let ny = ((y - cy as i64).unsigned_abs() * inv_ry_q28) >> 16;
        let ny2 = (ny * ny) >> 12;
        if ny2 >= 4096 {
            continue;
        }
        let max_dx = ((((4096 - ny2) << 12).isqrt() * rx_u) >> 12) as i64 + 1;
        let (row_base, bayer_row) = ((y as usize) * stride, &BAYER_4X4[(y as usize) & 3]);
        let row_x0 = bx0.max(cx as i64 - max_dx);
        let row_x1 = bx1.min(cx as i64 + max_dx + 1);
        let mut x_cur = row_x0;
        while x_cur < row_x1 {
            let chunk_len = ((row_x1 - x_cur) as usize).min(alpha_buf.len());
            let mut any_nonzero = false;
            for (i, slot) in alpha_buf[..chunk_len].iter_mut().enumerate() {
                let x = x_cur + i as i64;
                let nx = ((x - cx as i64).unsigned_abs() * inv_rx_q28) >> 16;
                let d2 = ((nx * nx) >> 12) + ny2;
                if d2 >= 4096 {
                    *slot = 0;
                    continue;
                }
                let om = 4096 - d2;
                let a_fp4 = ((base_a * ((om * om) >> 12)) >> 8) as u16;
                let eff_a = ((a_fp4 + bayer_row[(x as usize) & 3]) >> 4).min(255) as u8;
                *slot = eff_a;
                if eff_a > 0 {
                    any_nonzero = true;
                }
            }
            if any_nonzero {
                let dst_start = row_base + x_cur as usize;
                let dst_chunk = &mut pixels[dst_start..dst_start + chunk_len];
                if span_all_opaque(dst_chunk) {
                    rustic_simd_blit::blend_shadow_alpha_row(
                        dst_chunk,
                        &alpha_buf[..chunk_len],
                        rgb,
                    );
                } else {
                    for (px, &eff_a) in dst_chunk.iter_mut().zip(&alpha_buf[..chunk_len]) {
                        if eff_a > 0 {
                            *px = blend_argb(((eff_a as u32) << 24) | rgb, *px);
                        }
                    }
                }
            }
            x_cur += chunk_len as i64;
        }
    }
}

type Glow = (u32, u32, u32, u32, u32); // (cx%, cy%, rx%, ry%, 0xAARRGGBB)
type PresetSpec = ([(u8, u32); 3], &'static [Glow]);

const PRESETS: [PresetSpec; 4] = [
    // EmberDusk: deep obsidian-plum twilight with warm copper-amber corona & sapphire shadow
    (
        [(0, 0xFF09_0C14), (130, 0xFF13_1828), (255, 0xFF1C_1220)],
        &[
            (76, 22, 54, 48, 0x54E8_6D38),
            (62, 34, 38, 32, 0x36F5_9E42),
            (20, 76, 54, 48, 0x4826_558C),
            (46, 58, 56, 30, 0x2C6D_3A8A),
        ],
    ),
    // NordicFjord: midnight indigo-navy with glacier cyan, aurora teal, sapphire violet & ice sheen
    (
        [(0, 0xFF0A_101D), (128, 0xFF11_1C30), (255, 0xFF0B_1424)],
        &[
            (26, 20, 60, 50, 0x5225_89C8),
            (72, 28, 54, 42, 0x4410_B981),
            (68, 78, 56, 48, 0x3E4F_46E5),
            (44, 46, 42, 32, 0x2838_BDF8),
        ],
    ),
    // AlabasterDawn: luminous silk-alabaster daylight with warm sunrise peach, sky azure & pearl
    (
        [(0, 0xFFF7_F4EF), (128, 0xFFEE_F3FA), (255, 0xFFE3_EBF7)],
        &[
            (76, 20, 56, 48, 0x5CF6_B890),
            (22, 74, 58, 50, 0x5288_B8F2),
            (52, 42, 46, 38, 0x48FF_FAF4),
            (74, 78, 44, 36, 0x34B8_A8F4),
        ],
    ),
    // MonolithCarbon: architectural obsidian-graphite with cool steel blue & forged bronze rim
    (
        [(0, 0xFF0A_0C10), (128, 0xFF13_1720), (255, 0xFF0C_0F15)],
        &[
            (24, 22, 56, 46, 0x3C4B_6282),
            (78, 76, 52, 46, 0x343B_485E),
            (66, 26, 34, 28, 0x24C9_7A48),
            (36, 72, 40, 32, 0x2038_7898),
        ],
    ),
];

/// Renders a resolution-independent Aurora Forge mesh wallpaper onto `surface`.
pub fn render_wallpaper(surface: &mut Surface, preset: WallpaperPreset) {
    let (w, h) = (surface.width(), surface.height());
    if w == 0 || h == 0 {
        return;
    }
    let (raw_stops, glows) = PRESETS[preset as usize];
    let stops = raw_stops.map(|(p, argb)| GradientStop::new(p, Color::from_argb_u32(argb)));
    let bounds = surface.bounds();
    let grad = LinearGradient::new(GradientDir::Diagonal, &stops);
    fill_linear_gradient(surface, bounds, &grad, 0, bounds);
    let pct = |d: u32, p: u32| (d as u64 * p as u64) / 100;
    for &(cx_p, cy_p, rx_p, ry_p, argb) in glows {
        let (cx, cy) = (pct(w, cx_p) as i32, pct(h, cy_p) as i32);
        let (rx, ry) = ((pct(w, rx_p) as u32).max(1), (pct(h, ry_p) as u32).max(1));
        blend_radial_glow(surface, cx, cy, rx, ry, Color::from_argb_u32(argb), bounds);
    }
}
