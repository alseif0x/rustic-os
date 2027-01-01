// SPDX-License-Identifier: Apache-2.0
//! Desktop v6 scene rasterizer (`ClipStack`, `Circle`, `CircleStroke`, `Line`, `TextV6`)
//! and in-place event queue coalescing for [`super::CompositorService`].

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use rustic_ui::compositor::hidpi::unscale_u32;
use rustic_ui::draw::{draw_line_aa, fill_circle};
use rustic_ui::glyph_atlas::{FontFamily, FontWeight, TypographyEngine};
use rustic_ui::{
    ActionEvent, Color, DEFAULT_MONO_FONT_PX, DEFAULT_UI_FONT_PX, Desktop, InputOrigin, Rect,
    Surface, WindowId, scaled_px_size,
};

use crate::wire::{SceneCmd, TEXT_ALIGN_CENTER, TEXT_ALIGN_RIGHT, TEXT_FLAG_ELLIPSIS};

use super::hidpi;
use super::scene_v5::{SceneV5State, decode_font_family, decode_font_weight};
use super::{BlitSink, CompositorService, MAX_EVENTS_PER_WINDOW, QueuedEvent};

/// Maximum nested `CMD_PUSH_CLIP` depth enforced by [`ClipStack`].
pub const MAX_CLIP_DEPTH: usize = 16;

const HALF_Q16: i64 = 1 << 15;

#[inline]
const fn sdf_to_coverage(sd_q16: i64) -> u8 {
    if sd_q16 <= -HALF_Q16 {
        255
    } else if sd_q16 >= HALF_Q16 {
        0
    } else {
        (((HALF_Q16 - sd_q16) * 255 + HALF_Q16) >> 16) as u8
    }
}

#[inline]
const fn div255_round(x: u32) -> u8 {
    ((x + 128 + ((x + 128) >> 8)) >> 8) as u8
}

#[inline]
fn blend_argb_cov(dst_px: &mut u32, src: Color, cov: u8) {
    if cov == 0 || src.a == 0 {
        return;
    }
    let eff_a = if cov == 255 {
        src.a
    } else if src.a == 255 {
        cov
    } else {
        div255_round(u32::from(src.a) * u32::from(cov))
    };
    if eff_a == 0 {
        return;
    }
    if eff_a == 255 {
        *dst_px = Color::rgb(src.r, src.g, src.b).to_argb_u32();
        return;
    }
    let dst = Color::from_argb_u32(*dst_px);
    let a = u32::from(eff_a);
    let inv = 255 - a;
    let r = div255_round(u32::from(src.r) * a + u32::from(dst.r) * inv);
    let g = div255_round(u32::from(src.g) * a + u32::from(dst.g) * inv);
    let b = div255_round(u32::from(src.b) * a + u32::from(dst.b) * inv);
    *dst_px = Color::rgb(r, g, b).to_argb_u32();
}

#[inline]
fn lerp_argb(bg: u32, fg: u32, cov: u8) -> u32 {
    if cov == 0 {
        return bg;
    }
    if cov == 255 {
        return fg;
    }
    let b = Color::from_argb_u32(bg);
    let f = Color::from_argb_u32(fg);
    let t = u32::from(cov);
    let inv = 255 - t;
    let a = div255_round(u32::from(b.a) * inv + u32::from(f.a) * t);
    let r = div255_round(u32::from(b.r) * inv + u32::from(f.r) * t);
    let g = div255_round(u32::from(b.g) * inv + u32::from(f.g) * t);
    let bl = div255_round(u32::from(b.b) * inv + u32::from(f.b) * t);
    Color::rgba(r, g, bl, a).to_argb_u32()
}

#[inline]
fn corner_coverage(dx_h: u32, dy_h: u32, radius: u32) -> u8 {
    if radius == 0 {
        return 255;
    }
    let d2 = u64::from(dx_h) * u64::from(dx_h) + u64::from(dy_h) * u64::from(dy_h);
    let outer = 2 * u64::from(radius) + 1;
    let inner = 2 * u64::from(radius) - 1;
    if d2 >= outer * outer {
        return 0;
    }
    if d2 <= inner * inner {
        return 255;
    }
    let dist_q16 = if d2 <= (u64::MAX >> 30) {
        (d2 << 30).isqrt() as i64
    } else {
        (u128::from(d2) << 30).isqrt() as i64
    };
    sdf_to_coverage(dist_q16 - (i64::from(radius) << 16))
}

struct RoundedMask {
    shape_rect: Rect,
    radius: u32,
    saved_rect: Rect,
    saved_pixels: Vec<u32>,
}

struct ClipEntry {
    rect: Rect,
    rounded: Option<RoundedMask>,
}

/// Bounded hierarchical clip stack supporting rectangular intersection and AA rounded masks.
pub(super) struct ClipStack {
    base: Rect,
    entries: Vec<ClipEntry>,
    overflow_depth: usize,
}

impl ClipStack {
    /// Creates a new [`ClipStack`] rooted at `base` (typically `surface.bounds()`).
    pub(super) fn new(base: Rect) -> Self {
        Self {
            base,
            entries: Vec::new(),
            overflow_depth: 0,
        }
    }

    /// Returns the currently active axis-aligned clip rectangle (empty when disjoint).
    pub(super) fn current(&self) -> Rect {
        self.entries.last().map_or(self.base, |e| e.rect)
    }

    /// Pushes a new clip rectangle intersected with the active clip; when `radius > 0`,
    /// snapshots pre-clip pixels so corners are masked cleanly with AA on [`Self::pop`].
    pub(super) fn push(&mut self, surface: &Surface, rect: Rect, radius: u32) {
        if self.entries.len() >= MAX_CLIP_DEPTH {
            self.overflow_depth = self.overflow_depth.saturating_add(1);
            return;
        }
        let eff = self
            .current()
            .intersect(rect)
            .unwrap_or_else(|| Rect::new(0, 0, 0, 0));
        let clamped_r = radius.min(rect.w / 2).min(rect.h / 2);
        let rounded = if clamped_r > 0 && !eff.is_empty() {
            let stride = surface.width() as usize;
            let src = surface.pixels();
            let mut saved = Vec::with_capacity((eff.w as usize).saturating_mul(eff.h as usize));
            for row in 0..eff.h {
                let y = (eff.y + row as i32) as usize;
                let x0 = eff.x as usize;
                let start = y * stride + x0;
                saved.extend_from_slice(&src[start..start + eff.w as usize]);
            }
            Some(RoundedMask {
                shape_rect: rect,
                radius: clamped_r,
                saved_rect: eff,
                saved_pixels: saved,
            })
        } else {
            None
        };
        self.entries.push(ClipEntry { rect: eff, rounded });
    }

    /// Pops the top clip entry, applying any saved rounded-corner mask back onto `surface`.
    pub(super) fn pop(&mut self, surface: &mut Surface) {
        if self.overflow_depth > 0 {
            self.overflow_depth -= 1;
            return;
        }
        let Some(entry) = self.entries.pop() else {
            return;
        };
        if let Some(mask) = entry.rounded {
            apply_rounded_mask(surface, &mask);
        }
    }

    /// Unwinds any remaining pushed clips at the end of a scene so rounded masks always finalize.
    pub(super) fn finish(&mut self, surface: &mut Surface) {
        self.overflow_depth = 0;
        while !self.entries.is_empty() {
            self.pop(surface);
        }
    }
}

fn apply_rounded_mask(surface: &mut Surface, mask: &RoundedMask) {
    let vis = mask.saved_rect;
    let shape = mask.shape_rect;
    let r = mask.radius;
    if r == 0 || vis.is_empty() {
        return;
    }
    let stride = surface.width() as usize;
    let pixels = surface.pixels_mut();
    let vis_w = vis.w as usize;

    for row in 0..vis.h {
        let sy = vis.y + row as i32;
        let ly = (sy - shape.y) as u32;
        let dy_h = if ly < r {
            2 * (r - 1 - ly) + 1
        } else if ly >= shape.h.saturating_sub(r) {
            2 * (ly - (shape.h - r)) + 1
        } else {
            continue;
        };
        let surf_row = (sy as usize) * stride;
        let saved_row = (row as usize) * vis_w;
        for col in 0..vis.w {
            let sx = vis.x + col as i32;
            let lx = (sx - shape.x) as u32;
            let dx_h = if lx < r {
                2 * (r - 1 - lx) + 1
            } else if lx >= shape.w.saturating_sub(r) {
                2 * (lx - (shape.w - r)) + 1
            } else {
                continue;
            };
            let cov = corner_coverage(dx_h, dy_h, r);
            if cov < 255 {
                let dst = &mut pixels[surf_row + sx as usize];
                let bg = mask.saved_pixels[saved_row + col as usize];
                *dst = lerp_argb(bg, *dst, cov);
            }
        }
    }
}

/// Draws a 1px+ clipped rectangular border (`CMD_BORDER`) respecting `clip`.
fn draw_clipped_border(
    surface: &mut Surface,
    rect: Rect,
    thickness: u32,
    color: Color,
    clip: Rect,
) {
    if rect.is_empty() || thickness == 0 || color.a == 0 {
        return;
    }
    if thickness.saturating_mul(2) >= rect.w || thickness.saturating_mul(2) >= rect.h {
        if let Some(vis) = rect.intersect(clip) {
            surface.fill_rect(vis, color);
        }
        return;
    }
    let strips = [
        Rect::new(rect.x, rect.y, rect.w, thickness),
        Rect::new(rect.x, rect.bottom() - thickness as i32, rect.w, thickness),
        Rect::new(
            rect.x,
            rect.y + thickness as i32,
            thickness,
            rect.h - thickness * 2,
        ),
        Rect::new(
            rect.right() - thickness as i32,
            rect.y + thickness as i32,
            thickness,
            rect.h - thickness * 2,
        ),
    ];
    for strip in strips {
        if let Some(vis) = strip.intersect(clip) {
            surface.fill_rect(vis, color);
        }
    }
}

/// Draws an anti-aliased circle stroke (`CMD_CIRCLE_STROKE`) using 16.16 integer SDF coverage.
pub(super) fn stroke_circle_aa(
    surface: &mut Surface,
    cx: i32,
    cy: i32,
    radius: u32,
    thickness: u32,
    color: Color,
    clip: Rect,
) {
    if radius == 0 || thickness == 0 || color.a == 0 {
        return;
    }
    if thickness >= radius {
        fill_circle(surface, cx, cy, radius, color, clip);
        return;
    }
    let Some(vis) = surface.bounds().intersect(clip) else {
        return;
    };
    let r_out = i64::from(radius);
    let r_in = i64::from(radius - thickness);
    let bx0 = (i64::from(cx) - r_out - 1).max(i64::from(vis.x));
    let by0 = (i64::from(cy) - r_out - 1).max(i64::from(vis.y));
    let bx1 = (i64::from(cx) + r_out + 2).min(i64::from(vis.x) + i64::from(vis.w));
    let by1 = (i64::from(cy) + r_out + 2).min(i64::from(vis.y) + i64::from(vis.h));
    if bx0 >= bx1 || by0 >= by1 {
        return;
    }
    let r_out_q16 = r_out << 16;
    let r_in_q16 = r_in << 16;
    let out_lim2 = (r_out + 1).saturating_mul(r_out + 1) as u64;
    let in_lim = (r_in - 1).max(0) as u64;
    let in_lim2 = in_lim.saturating_mul(in_lim);
    let stride = surface.width() as usize;
    let pixels = surface.pixels_mut();

    for y in by0..by1 {
        let dy = (y - i64::from(cy)).unsigned_abs();
        let dy2 = dy.saturating_mul(dy);
        if dy2 > out_lim2 {
            continue;
        }
        let row_base = (y as usize) * stride;
        for x in bx0..bx1 {
            let dx = (x - i64::from(cx)).unsigned_abs();
            let d2 = dx.saturating_mul(dx).saturating_add(dy2);
            if d2 > out_lim2 || (in_lim > 0 && d2 < in_lim2) {
                continue;
            }
            let dist_q16 = if d2 <= (u64::MAX >> 32) {
                (d2 << 32).isqrt() as i64
            } else {
                (u128::from(d2) << 32).isqrt() as i64
            };
            let oc = sdf_to_coverage(dist_q16 - r_out_q16);
            let ic = sdf_to_coverage(dist_q16 - r_in_q16);
            let cov = oc.saturating_sub(ic);
            if cov > 0 {
                blend_argb_cov(&mut pixels[row_base + x as usize], color, cov);
            }
        }
    }
}

/// Draws an anti-aliased line segment (`CMD_LINE`) of `thickness >= 1` pixels, clipped to `clip`.
pub(super) fn draw_line_thick_aa(
    surface: &mut Surface,
    p0: (i32, i32),
    p1: (i32, i32),
    thickness: u32,
    color: Color,
    clip: Rect,
) {
    let ((x0, y0), (x1, y1)) = (p0, p1);
    if color.a == 0 {
        return;
    }
    let t = thickness.max(1);
    if t == 1 {
        draw_line_aa(surface, x0, y0, x1, y1, color, clip);
        return;
    }
    let vx = i64::from(x1) - i64::from(x0);
    let vy = i64::from(y1) - i64::from(y0);
    let len2 = i128::from(vx) * i128::from(vx) + i128::from(vy) * i128::from(vy);
    if len2 == 0 {
        fill_circle(surface, x0, y0, (t / 2).max(1), color, clip);
        return;
    }
    let Some(vis) = surface.bounds().intersect(clip) else {
        return;
    };
    let half_t_q16 = i64::from(t) << 15;
    let pad = i64::from(t / 2 + 2);
    let bx0 = i64::from(x0.min(x1))
        .saturating_sub(pad)
        .max(i64::from(vis.x));
    let by0 = i64::from(y0.min(y1))
        .saturating_sub(pad)
        .max(i64::from(vis.y));
    let bx1 = i64::from(x0.max(x1))
        .saturating_add(pad + 1)
        .min(i64::from(vis.x) + i64::from(vis.w));
    let by1 = i64::from(y0.max(y1))
        .saturating_add(pad + 1)
        .min(i64::from(vis.y) + i64::from(vis.h));
    if bx0 >= bx1 || by0 >= by1 {
        return;
    }
    let stride = surface.width() as usize;
    let pixels = surface.pixels_mut();

    for y in by0..by1 {
        let wy = y - i64::from(y0);
        let row_base = (y as usize) * stride;
        for x in bx0..bx1 {
            let wx = x - i64::from(x0);
            let dot = i128::from(wx) * i128::from(vx) + i128::from(wy) * i128::from(vy);
            let dist2_q32: u128 = if dot <= 0 {
                let d2 = (i128::from(wx) * i128::from(wx) + i128::from(wy) * i128::from(wy))
                    .unsigned_abs();
                d2 << 32
            } else if dot >= len2 {
                let ex = x - i64::from(x1);
                let ey = y - i64::from(y1);
                let d2 = (i128::from(ex) * i128::from(ex) + i128::from(ey) * i128::from(ey))
                    .unsigned_abs();
                d2 << 32
            } else {
                let cross = i128::from(wx) * i128::from(vy) - i128::from(wy) * i128::from(vx);
                let num = (cross * cross).unsigned_abs() << 32;
                num / len2.unsigned_abs()
            };
            let dist_q16 = dist2_q32.isqrt() as i64;
            let cov = sdf_to_coverage(dist_q16 - half_t_q16);
            if cov > 0 {
                blend_argb_cov(&mut pixels[row_base + x as usize], color, cov);
            }
        }
    }
}

/// Truncates `text` to the longest prefix that fits `max_w` with a trailing `"…"` (`U+2026`).
fn ellipsize_text(
    engine: &TypographyEngine,
    family: FontFamily,
    weight: FontWeight,
    px: u32,
    text: &str,
    max_w: u32,
) -> String {
    let mut boundaries: Vec<usize> = text.char_indices().map(|(idx, _)| idx).collect();
    boundaries.push(text.len());
    let mut lo = 0usize;
    let mut hi = boundaries.len().saturating_sub(1);
    let mut best = 0usize;
    let mut candidate = String::with_capacity(text.len() + 3);

    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        let end = boundaries[mid];
        candidate.clear();
        candidate.push_str(&text[..end]);
        candidate.push('…');
        let (w, _) = engine.measure_text_weighted(family, weight, px, &candidate);
        if w <= max_w {
            best = end;
            lo = mid + 1;
        } else if mid == 0 {
            break;
        } else {
            hi = mid - 1;
        }
    }

    let mut out = String::with_capacity(best + 3);
    out.push_str(&text[..best]);
    out.push('…');
    out
}

#[allow(clippy::too_many_arguments)]
fn draw_text_v6(
    scene_v5: &mut SceneV5State,
    surface: &mut Surface,
    x: i32,
    y: i32,
    max_w: u16,
    px_size: u16,
    weight: u8,
    family: u8,
    align: u8,
    flags: u8,
    color: u32,
    text: &str,
    clip: Rect,
) -> u64 {
    if clip.is_empty() || text.is_empty() {
        return 0;
    }
    let px = u32::from(px_size).clamp(8, 144);
    let fam = decode_font_family(family);
    let wt = decode_font_weight(weight);
    let engine = scene_v5.typography_mut();

    let owned_buf: String;
    let (draw_str, draw_x, eff_clip) = if max_w > 0 {
        let mw = u32::from(max_w);
        let Some(c) = clip.intersect(Rect::new(x, clip.y, mw, clip.h)) else {
            return 0;
        };
        let (full_w, _) = engine.measure_text_weighted(fam, wt, px, text);
        let (s, measured_w) = if full_w > mw && (flags & TEXT_FLAG_ELLIPSIS) != 0 {
            owned_buf = ellipsize_text(engine, fam, wt, px, text, mw);
            let (ew, _) = engine.measure_text_weighted(fam, wt, px, &owned_buf);
            (owned_buf.as_str(), ew)
        } else {
            (text, full_w)
        };
        let dx = match align {
            TEXT_ALIGN_CENTER => x.saturating_add((mw.saturating_sub(measured_w) / 2) as i32),
            TEXT_ALIGN_RIGHT => x.saturating_add(mw.saturating_sub(measured_w) as i32),
            _ => x,
        };
        (s, dx, c)
    } else {
        (text, x, clip)
    };

    let stats = engine.draw_text_weighted(
        surface,
        fam,
        wt,
        px,
        draw_x,
        y,
        draw_str,
        Color::from_argb_u32(color),
        Some(eff_clip),
    );
    u64::from(stats.replaced_count)
}

/// Rasterizes a complete list of `SceneCmd`s (opcodes `1..=19`) onto `surface` with HiDPI scaling
/// and full [`ClipStack`] enforcement across every draw primitive.
pub(super) fn rasterize_scene(
    desktop: &mut Desktop,
    scene_v5: &mut SceneV5State,
    surface: &mut Surface,
    cmds: Vec<SceneCmd>,
    ds: u8,
) -> u64 {
    let mut replaced_chars: u64 = 0;
    let mut clips = ClipStack::new(surface.bounds());
    let dsu = u32::from(ds.max(1));

    for raw_cmd in cmds {
        let clip = clips.current();
        match hidpi::scale_scene_cmd(raw_cmd, ds) {
            SceneCmd::PushClip { x, y, w, h, radius } => {
                clips.push(surface, Rect::new(x, y, w, h), u32::from(radius));
            }
            SceneCmd::PopClip => {
                clips.pop(surface);
            }
            SceneCmd::FillRect { x, y, w, h, color } => {
                if let Some(vis) = Rect::new(x, y, w, h).intersect(clip) {
                    surface.fill_rect(vis, Color::from_argb_u32(color));
                }
            }
            SceneCmd::Border { x, y, w, h, color } => {
                draw_clipped_border(
                    surface,
                    Rect::new(x, y, w, h),
                    dsu,
                    Color::from_argb_u32(color),
                    clip,
                );
            }
            SceneCmd::Text { x, y, color, text } => {
                if !clip.is_empty() {
                    let stats = desktop.draw_scene_text(
                        surface,
                        FontFamily::Sans,
                        DEFAULT_UI_FONT_PX.saturating_mul(dsu),
                        x,
                        y,
                        Color::from_argb_u32(color),
                        &text,
                        Some(clip),
                    );
                    replaced_chars = replaced_chars.saturating_add(u64::from(stats.replaced_count));
                }
            }
            SceneCmd::TextScaled {
                x,
                y,
                color,
                scale,
                text,
            } => {
                if !clip.is_empty() {
                    let stats = desktop.draw_scene_text(
                        surface,
                        FontFamily::Sans,
                        scaled_px_size(scale).saturating_mul(dsu),
                        x,
                        y,
                        Color::from_argb_u32(color),
                        &text,
                        Some(clip),
                    );
                    replaced_chars = replaced_chars.saturating_add(u64::from(stats.replaced_count));
                }
            }
            SceneCmd::TextMono { x, y, color, text } => {
                if !clip.is_empty() {
                    let stats = desktop.draw_scene_text(
                        surface,
                        FontFamily::Mono,
                        DEFAULT_MONO_FONT_PX.saturating_mul(dsu),
                        x,
                        y,
                        Color::from_argb_u32(color),
                        &text,
                        Some(clip),
                    );
                    replaced_chars = replaced_chars.saturating_add(u64::from(stats.replaced_count));
                }
            }
            SceneCmd::Image { x, y, w, h, argb } => {
                if !clip.is_empty() {
                    surface.blit_argb_slice(x, y, w, h, &argb, Some(clip));
                }
            }
            SceneCmd::Circle {
                cx,
                cy,
                radius,
                color,
            } => {
                if !clip.is_empty() {
                    fill_circle(
                        surface,
                        cx,
                        cy,
                        u32::from(radius),
                        Color::from_argb_u32(color),
                        clip,
                    );
                }
            }
            SceneCmd::CircleStroke {
                cx,
                cy,
                radius,
                thickness,
                color,
            } => {
                if !clip.is_empty() {
                    stroke_circle_aa(
                        surface,
                        cx,
                        cy,
                        u32::from(radius),
                        u32::from(thickness.max(1)),
                        Color::from_argb_u32(color),
                        clip,
                    );
                }
            }
            SceneCmd::Line {
                x0,
                y0,
                x1,
                y1,
                thickness,
                color,
            } => {
                if !clip.is_empty() {
                    draw_line_thick_aa(
                        surface,
                        (x0, y0),
                        (x1, y1),
                        u32::from(thickness.max(1)),
                        Color::from_argb_u32(color),
                        clip,
                    );
                }
            }
            SceneCmd::TextV6 {
                x,
                y,
                max_w,
                px_size,
                weight,
                family,
                align,
                flags,
                color,
                text,
            } => {
                let rep = draw_text_v6(
                    scene_v5, surface, x, y, max_w, px_size, weight, family, align, flags, color,
                    &text, clip,
                );
                replaced_chars = replaced_chars.saturating_add(rep);
            }
            other => {
                if !clip.is_empty() {
                    let rep = scene_v5.rasterize_cmd_scaled(surface, other, clip, ds);
                    replaced_chars = replaced_chars.saturating_add(rep);
                }
            }
        }
    }

    clips.finish(surface);
    replaced_chars
}

/// Coalesces `"resize"` at ANY position in `queue` (rather than only `back_mut()`) so live
/// resize events never pile up behind mouse moves, focus transitions, or scroll bursts.
fn push_coalesced_resize(
    queue: &mut VecDeque<QueuedEvent>,
    window_id: WindowId,
    arg: String,
    origin: InputOrigin,
) {
    if let Some(existing) = queue.iter_mut().rev().find(|e| e.event.action == "resize") {
        existing.event.arg = arg;
        return;
    }
    if queue.len() >= MAX_EVENTS_PER_WINDOW {
        let _ = queue.pop_front();
    }
    queue.push_back(QueuedEvent {
        event: ActionEvent {
            window_id,
            node_id: 0,
            action: String::from("resize"),
            arg,
        },
        origin,
        admin_synthetic: false,
    });
}

/// Pushes (or updates in-place) a logical `"resize"` action event for `window_id`.
pub(super) fn push_window_resize_event<S: BlitSink>(
    svc: &mut CompositorService<S>,
    window_id: WindowId,
) {
    let Some(client) = svc
        .desktop
        .window(window_id)
        .map(|w| svc.desktop.window_client_rect(w))
    else {
        return;
    };
    let ds = svc.desktop.display_scale();
    let arg = format!(
        "{}x{}",
        unscale_u32(client.w, ds),
        unscale_u32(client.h, ds)
    );
    let q = svc.events.entry(window_id).or_default();
    push_coalesced_resize(q, window_id, arg, InputOrigin::Hardware);
}

/// Enqueues a compositor-generated [`ActionEvent`] onto `svc`, unscaling HiDPI coordinates
/// and coalescing `"resize"`, `"scroll"`, and `"scroll_h"` in-place at any queue position.
pub(super) fn enqueue_window_action<S: BlitSink>(
    svc: &mut CompositorService<S>,
    mut ev: ActionEvent,
    origin: InputOrigin,
) {
    hidpi::unscale_action_event(&mut ev, svc.desktop.display_scale());
    let win_id = ev.window_id;
    if svc.desktop.window(win_id).is_some() {
        let q = svc.events.entry(win_id).or_default();
        if ev.action == "resize" {
            push_coalesced_resize(q, win_id, ev.arg, origin);
            return;
        }
        if (ev.action == "scroll" || ev.action == "scroll_h")
            && let Ok(delta) = ev.arg.parse::<i32>()
            && let Some(existing) = q
                .iter_mut()
                .rev()
                .find(|e| e.event.action == ev.action && e.event.node_id == ev.node_id)
            && let Ok(prev) = existing.event.arg.parse::<i32>()
        {
            existing.event.arg = format!("{}", prev.saturating_add(delta));
            return;
        }
        if q.len() >= MAX_EVENTS_PER_WINDOW {
            let _ = q.pop_front();
        }
        q.push_back(QueuedEvent {
            event: ev,
            origin,
            admin_synthetic: false,
        });
    } else {
        let owner_pid = svc
            .window_owners
            .remove(&win_id)
            .or_else(|| svc.closed_events.get(&win_id).map(|(pid, _)| *pid))
            .unwrap_or(0);
        svc.record_closed_event(
            win_id,
            owner_pid,
            QueuedEvent {
                event: ev,
                origin,
                admin_synthetic: false,
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::service::{CompositorService, HeadlessSink};
    use crate::wire::{
        FONT_FAMILY_SANS, FONT_WEIGHT_REGULAR, FONT_WEIGHT_SEMIBOLD, Request, TEXT_ALIGN_CENTER,
        TEXT_ALIGN_LEFT, TEXT_ALIGN_RIGHT, UI_STATUS_OK, decode_action_payload, encode_scene,
    };
    use rustic_ui::{EV_REL, REL_HWHEEL, REL_WHEEL, Role, SemanticNode};

    #[test]
    fn clip_stack_clips_rect_and_rounded_corners_across_commands() {
        let mut desktop = Desktop::new(128, 128);
        let mut v5 = SceneV5State::new();
        let bg = Color::rgb(0x10, 0x18, 0x20);
        let mut surface = Surface::new(128, 128, bg);

        let cmds = vec![
            SceneCmd::PushClip {
                x: 20,
                y: 20,
                w: 40,
                h: 40,
                radius: 12,
            },
            SceneCmd::FillRect {
                x: 0,
                y: 0,
                w: 128,
                h: 128,
                color: 0xFF33_88EE,
            },
            SceneCmd::PopClip,
            // Draw after pop must not be clipped.
            SceneCmd::FillRect {
                x: 4,
                y: 4,
                w: 6,
                h: 6,
                color: 0xFFAA_BBCC,
            },
        ];
        rasterize_scene(&mut desktop, &mut v5, &mut surface, cmds, 1);

        // Inside center of rounded clip -> painted.
        assert_eq!(
            surface.get_pixel(40, 40),
            Some(Color::rgb(0x33, 0x88, 0xEE))
        );
        // Outside clip -> untouched bg.
        assert_eq!(surface.get_pixel(15, 40), Some(bg));
        assert_eq!(surface.get_pixel(70, 40), Some(bg));
        // Very corner of the 40x40 clip box (20, 20) is outside radius=12 -> masked back to bg!
        assert_eq!(surface.get_pixel(20, 20), Some(bg));
        assert_eq!(surface.get_pixel(59, 59), Some(bg));
        // Post-pop rect painted outside old clip.
        assert_eq!(surface.get_pixel(6, 6), Some(Color::rgb(0xAA, 0xBB, 0xCC)));
    }

    #[test]
    fn rasterizes_circle_circle_stroke_line_and_text_v6_alignment_ellipsis() {
        let mut desktop = Desktop::new(240, 140);
        let mut v5 = SceneV5State::new();
        let bg = Color::rgb(0xF4, 0xF5, 0xF8);
        let mut surface = Surface::new(240, 140, bg);

        let cmds = vec![
            SceneCmd::Circle {
                cx: 30,
                cy: 30,
                radius: 14,
                color: 0xFF22_66CC,
            },
            SceneCmd::CircleStroke {
                cx: 80,
                cy: 30,
                radius: 14,
                thickness: 2,
                color: 0xFFCC_3344,
            },
            SceneCmd::Line {
                x0: 110,
                y0: 20,
                x1: 210,
                y1: 40,
                thickness: 3,
                color: 0xFF11_9955,
            },
            SceneCmd::TextV6 {
                x: 10,
                y: 70,
                max_w: 80,
                px_size: 16,
                weight: FONT_WEIGHT_SEMIBOLD,
                family: FONT_FAMILY_SANS,
                align: TEXT_ALIGN_LEFT,
                flags: TEXT_FLAG_ELLIPSIS,
                color: 0xFF10_141C,
                text: String::from("SuperLongFileNameThatMustTruncateWithEllipsis"),
            },
            SceneCmd::TextV6 {
                x: 10,
                y: 100,
                max_w: 200,
                px_size: 16,
                weight: FONT_WEIGHT_REGULAR,
                family: FONT_FAMILY_SANS,
                align: TEXT_ALIGN_RIGHT,
                flags: 0,
                color: 0xFF10_141C,
                text: String::from("Hi"),
            },
        ];
        rasterize_scene(&mut desktop, &mut v5, &mut surface, cmds, 1);

        // Filled circle center is solid blue.
        assert_eq!(
            surface.get_pixel(30, 30),
            Some(Color::rgb(0x22, 0x66, 0xCC))
        );
        // Stroked circle center is untouched bg while ring top pixel is red.
        assert_eq!(surface.get_pixel(80, 30), Some(bg));
        assert_ne!(surface.get_pixel(80, 17), Some(bg));
        // Thick AA line hits midpoint (160, 30).
        assert_eq!(
            surface.get_pixel(160, 30),
            Some(Color::rgb(0x11, 0x99, 0x55))
        );
        // Ellipsized text must never leak ink beyond x + max_w (90).
        let leaked = (92..230).any(|x| (68..92).any(|y| surface.get_pixel(x, y) != Some(bg)));
        assert!(!leaked, "ellipsized TextV6 must stay within max_w");
        // Right-aligned "Hi" in [10, 210) places ink near the right side, none on far left.
        let left_ink = (10..120).any(|x| (98..124).any(|y| surface.get_pixel(x, y) != Some(bg)));
        let right_ink = (150..210).any(|x| (98..124).any(|y| surface.get_pixel(x, y) != Some(bg)));
        assert!(!left_ink && right_ink);

        // Center alignment check.
        let mut s_center = Surface::new(220, 40, bg);
        rasterize_scene(
            &mut desktop,
            &mut v5,
            &mut s_center,
            vec![SceneCmd::TextV6 {
                x: 10,
                y: 8,
                max_w: 200,
                px_size: 16,
                weight: FONT_WEIGHT_SEMIBOLD,
                family: FONT_FAMILY_SANS,
                align: TEXT_ALIGN_CENTER,
                flags: 0,
                color: 0xFF10_141C,
                text: String::from("OK"),
            }],
            1,
        );
        let center_ink = (80..140).any(|x| (8..32).any(|y| s_center.get_pixel(x, y) != Some(bg)));
        let edge_ink = (10..60).any(|x| (8..32).any(|y| s_center.get_pixel(x, y) != Some(bg)));
        assert!(center_ink && !edge_ink);
    }

    #[test]
    fn coalesces_non_adjacent_resize_and_wheel_scroll_events() {
        let mut svc = CompositorService::new(1024, 768, HeadlessSink);
        let mut vmo = vec![0u8; 65_536];
        vmo[..4].copy_from_slice(b"View");
        let open = svc.dispatch(
            Request::OpenWindow {
                owner_pid: 9,
                title_offset: 0,
                title_len: 4,
                bounds: Rect::new(40, 40, 320, 240),
                flags: 0,
            },
            Some(&mut vmo),
        );
        assert_eq!(open.status, UI_STATUS_OK);
        let wid = open.w1 as u32;
        let root = SemanticNode::new(0, Role::Window, "View", Rect::new(0, 0, 318, 200));
        let sc = encode_scene(&[root], &[]).unwrap();
        vmo[..sc.len()].copy_from_slice(&sc);
        assert_eq!(
            svc.dispatch(
                Request::SetScene {
                    window_id: wid,
                    caller_pid: 9,
                    is_admin: false,
                    in_offset: 0,
                    in_len: sc.len() as u64,
                },
                Some(&mut vmo),
            )
            .status,
            UI_STATUS_OK
        );

        // Enqueue resize, then an unrelated action, then another resize -> must coalesce in-place!
        svc.push_window_resize_event(wid);
        enqueue_window_action(
            &mut svc,
            ActionEvent {
                window_id: wid,
                node_id: 0,
                action: String::from("scroll"),
                arg: String::from("-2"),
            },
            InputOrigin::Hardware,
        );
        enqueue_window_action(
            &mut svc,
            ActionEvent {
                window_id: wid,
                node_id: 0,
                action: String::from("resize"),
                arg: String::from("500x360"),
            },
            InputOrigin::Hardware,
        );
        enqueue_window_action(
            &mut svc,
            ActionEvent {
                window_id: wid,
                node_id: 0,
                action: String::from("scroll"),
                arg: String::from("-3"),
            },
            InputOrigin::Hardware,
        );
        enqueue_window_action(
            &mut svc,
            ActionEvent {
                window_id: wid,
                node_id: 0,
                action: String::from("scroll_h"),
                arg: String::from("4"),
            },
            InputOrigin::Hardware,
        );
        enqueue_window_action(
            &mut svc,
            ActionEvent {
                window_id: wid,
                node_id: 0,
                action: String::from("scroll_h"),
                arg: String::from("2"),
            },
            InputOrigin::Hardware,
        );

        let mut polled = Vec::new();
        loop {
            let r = svc.dispatch(
                Request::PollEvent {
                    window_id: wid,
                    caller_pid: 9,
                    is_admin: false,
                    out_offset: 0,
                    out_cap: 1024,
                },
                Some(&mut vmo),
            );
            if r.w1 == 0 {
                break;
            }
            polled.push(decode_action_payload(&vmo[..r.w3 as usize]).unwrap());
        }
        // Only 1 resize (updated to 500x360), 1 summed scroll (-5), 1 summed scroll_h (6).
        let resizes: Vec<_> = polled.iter().filter(|(a, _)| a == "resize").collect();
        let scrolls: Vec<_> = polled.iter().filter(|(a, _)| a == "scroll").collect();
        let scroll_hs: Vec<_> = polled.iter().filter(|(a, _)| a == "scroll_h").collect();
        assert_eq!(resizes.len(), 1);
        assert_eq!(resizes[0].1, "500x360");
        assert_eq!(scrolls.len(), 1);
        assert_eq!(scrolls[0].1, "-5");
        assert_eq!(scroll_hs.len(), 1);
        assert_eq!(scroll_hs[0].1, "6");

        // Raw evdev wheel burst coalescing accumulates deltas before flush_pending_rel().
        svc.handle_raw_evdev_deferred(EV_REL, REL_WHEEL, 1);
        svc.handle_raw_evdev_deferred(EV_REL, REL_WHEEL, 2);
        svc.handle_raw_evdev_deferred(EV_REL, REL_HWHEEL, (-1i32) as u32);
        svc.handle_raw_evdev_deferred(EV_REL, REL_HWHEEL, (-2i32) as u32);
        assert_eq!((svc.rel_wheel, svc.rel_hwheel), (3, -3));
        svc.flush_pending_rel();
        assert_eq!((svc.rel_wheel, svc.rel_hwheel), (0, 0));
    }
}
