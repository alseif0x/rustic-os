// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` inline `<svg>` vector rasterizer producing ARGB8888 [`DecodedImage`]s.
//!
//! Supports `<svg width height viewBox>` with `<rect>`, `<circle>`, `<line>`,
//! `<polygon>`, `<polyline>`, and `<path d="M/m L/l H/h V/v Z/z">`.

use alloc::vec;
use alloc::vec::Vec;

use crate::css::{Rgba, parse_color};
use crate::dom::{Dom, NodeId, NodeKind};
use crate::image::DecodedImage;

/// Hard dimension cap per inline `<svg>` rasterized buffer to stay within bounded memory.
pub const MAX_SVG_DIM: u32 = 256;
const DEFAULT_SVG_W: u32 = 64;
const DEFAULT_SVG_H: u32 = 64;

#[derive(Clone, Copy, Debug)]
struct ViewBox {
    min_x: f32,
    min_y: f32,
    width: f32,
    height: f32,
}

#[derive(Clone, Copy, Debug)]
struct Transform {
    scale_x: f32,
    scale_y: f32,
    off_x: f32,
    off_y: f32,
}

impl Transform {
    fn map_x(self, x: f32) -> f32 {
        (x - self.off_x) * self.scale_x
    }

    fn map_y(self, y: f32) -> f32 {
        (y - self.off_y) * self.scale_y
    }

    fn map_w(self, w: f32) -> f32 {
        w * self.scale_x
    }

    fn map_h(self, h: f32) -> f32 {
        h * self.scale_y
    }
}

/// Returns the deterministic cache key used to bind an inline `<svg>` DOM node to its rasterized image.
pub fn svg_node_src(node_id: NodeId) -> alloc::string::String {
    alloc::format!("svg://node/{node_id}")
}

/// Rasterizes an `<svg>` element subtree from `dom` into a bounded ARGB8888 [`DecodedImage`].
pub fn rasterize_svg_node(dom: &Dom, svg_id: NodeId) -> Option<DecodedImage> {
    if dom.tag_name(svg_id) != Some("svg") {
        return None;
    }

    let vb = dom.attr(svg_id, "viewbox").and_then(parse_viewbox);
    let raw_w = dom
        .attr(svg_id, "width")
        .and_then(parse_f32_px)
        .or_else(|| vb.map(|v| v.width))
        .unwrap_or(DEFAULT_SVG_W as f32);
    let raw_h = dom
        .attr(svg_id, "height")
        .and_then(parse_f32_px)
        .or_else(|| vb.map(|v| v.height))
        .unwrap_or(DEFAULT_SVG_H as f32);

    let width = (round_i32(raw_w).clamp(1, MAX_SVG_DIM as i32)) as u32;
    let height = (round_i32(raw_h).clamp(1, MAX_SVG_DIM as i32)) as u32;

    let tf = match vb {
        Some(v) if v.width > 0.0 && v.height > 0.0 => Transform {
            scale_x: (width as f32) / v.width,
            scale_y: (height as f32) / v.height,
            off_x: v.min_x,
            off_y: v.min_y,
        },
        _ => Transform {
            scale_x: 1.0,
            scale_y: 1.0,
            off_x: 0.0,
            off_y: 0.0,
        },
    };

    // Transparent canvas (background comes from the page or an explicit `<rect>`).
    let mut canvas = SvgCanvas::new(width, height);
    if let Some(bg) = dom
        .attr(svg_id, "fill")
        .filter(|s| !s.eq_ignore_ascii_case("none"))
        .and_then(parse_color)
    {
        canvas.fill_rect(0, 0, width as i32, height as i32, bg);
    }

    rasterize_children(dom, svg_id, tf, &mut canvas, 0);

    Some(DecodedImage {
        width,
        height,
        pixels_argb: canvas.pixels,
    })
}

fn rasterize_children(
    dom: &Dom,
    parent_id: NodeId,
    tf: Transform,
    canvas: &mut SvgCanvas,
    depth: usize,
) {
    if depth > 16 {
        return;
    }
    let Some(node) = dom.get(parent_id) else {
        return;
    };
    for &child_id in &node.children {
        let Some(child) = dom.get(child_id) else {
            continue;
        };
        let NodeKind::Element(el) = &child.kind else {
            continue;
        };
        match el.tag.as_str() {
            "g" => rasterize_children(dom, child_id, tf, canvas, depth + 1),
            "rect" => draw_rect(dom, child_id, tf, canvas),
            "circle" => draw_circle(dom, child_id, tf, canvas),
            "line" => draw_line_elem(dom, child_id, tf, canvas),
            "polygon" => draw_poly(dom, child_id, tf, canvas, true),
            "polyline" => draw_poly(dom, child_id, tf, canvas, false),
            "path" => draw_path(dom, child_id, tf, canvas),
            _ => {}
        }
    }
}

fn resolve_paint(
    dom: &Dom,
    node_id: NodeId,
    attr: &str,
    default_fill: Option<Rgba>,
) -> Option<Rgba> {
    match dom.attr(node_id, attr) {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.eq_ignore_ascii_case("none") || trimmed.eq_ignore_ascii_case("transparent") {
                None
            } else {
                parse_color(trimmed)
            }
        }
        None => default_fill,
    }
}

fn draw_rect(dom: &Dom, node_id: NodeId, tf: Transform, canvas: &mut SvgCanvas) {
    let x = dom.attr(node_id, "x").and_then(parse_f32_px).unwrap_or(0.0);
    let y = dom.attr(node_id, "y").and_then(parse_f32_px).unwrap_or(0.0);
    let w = dom
        .attr(node_id, "width")
        .and_then(parse_f32_px)
        .unwrap_or(0.0);
    let h = dom
        .attr(node_id, "height")
        .and_then(parse_f32_px)
        .unwrap_or(0.0);
    if w <= 0.0 || h <= 0.0 {
        return;
    }

    let x0 = round_i32(tf.map_x(x));
    let y0 = round_i32(tf.map_y(y));
    let x1 = round_i32(tf.map_x(x + w));
    let y1 = round_i32(tf.map_y(y + h));

    if let Some(fill) = resolve_paint(dom, node_id, "fill", Some(Rgba::rgb(0, 0, 0))) {
        canvas.fill_rect(x0, y0, x1, y1, fill);
    }
    if let Some(stroke) = resolve_paint(dom, node_id, "stroke", None) {
        canvas.stroke_rect(x0, y0, x1, y1, stroke);
    }
}

fn draw_circle(dom: &Dom, node_id: NodeId, tf: Transform, canvas: &mut SvgCanvas) {
    let cx = dom
        .attr(node_id, "cx")
        .and_then(parse_f32_px)
        .unwrap_or(0.0);
    let cy = dom
        .attr(node_id, "cy")
        .and_then(parse_f32_px)
        .unwrap_or(0.0);
    let r = dom.attr(node_id, "r").and_then(parse_f32_px).unwrap_or(0.0);
    if r <= 0.0 {
        return;
    }

    let mcx = tf.map_x(cx);
    let mcy = tf.map_y(cy);
    let rx = tf.map_w(r).max(0.5);
    let ry = tf.map_h(r).max(0.5);

    if let Some(fill) = resolve_paint(dom, node_id, "fill", Some(Rgba::rgb(0, 0, 0))) {
        canvas.fill_ellipse(mcx, mcy, rx, ry, fill);
    }
    if let Some(stroke) = resolve_paint(dom, node_id, "stroke", None) {
        let sw = dom
            .attr(node_id, "stroke-width")
            .and_then(parse_f32_px)
            .unwrap_or(1.0)
            .max(1.0);
        canvas.stroke_ellipse(mcx, mcy, rx, ry, sw, stroke);
    }
}

fn draw_line_elem(dom: &Dom, node_id: NodeId, tf: Transform, canvas: &mut SvgCanvas) {
    let x1 = dom
        .attr(node_id, "x1")
        .and_then(parse_f32_px)
        .unwrap_or(0.0);
    let y1 = dom
        .attr(node_id, "y1")
        .and_then(parse_f32_px)
        .unwrap_or(0.0);
    let x2 = dom
        .attr(node_id, "x2")
        .and_then(parse_f32_px)
        .unwrap_or(0.0);
    let y2 = dom
        .attr(node_id, "y2")
        .and_then(parse_f32_px)
        .unwrap_or(0.0);
    let Some(stroke) = resolve_paint(dom, node_id, "stroke", Some(Rgba::rgb(0, 0, 0))) else {
        return;
    };
    let sw = dom
        .attr(node_id, "stroke-width")
        .and_then(parse_f32_px)
        .map(round_i32)
        .unwrap_or(1)
        .clamp(1, 8);
    canvas.draw_line(
        round_i32(tf.map_x(x1)),
        round_i32(tf.map_y(y1)),
        round_i32(tf.map_x(x2)),
        round_i32(tf.map_y(y2)),
        sw,
        stroke,
    );
}

fn draw_poly(dom: &Dom, node_id: NodeId, tf: Transform, canvas: &mut SvgCanvas, closed: bool) {
    let Some(raw) = dom.attr(node_id, "points") else {
        return;
    };
    let nums = parse_number_list(raw);
    let mut pts = Vec::with_capacity(nums.len() / 2);
    let mut i = 0;
    while i + 1 < nums.len() {
        pts.push((tf.map_x(nums[i]), tf.map_y(nums[i + 1])));
        i += 2;
    }
    if pts.len() < 2 {
        return;
    }
    let default_fill = if closed {
        Some(Rgba::rgb(0, 0, 0))
    } else {
        None
    };
    if let Some(fill) = resolve_paint(dom, node_id, "fill", default_fill)
        && pts.len() >= 3
    {
        canvas.fill_polygon(&pts, fill);
    }
    if let Some(stroke) = resolve_paint(dom, node_id, "stroke", None) {
        let sw = dom
            .attr(node_id, "stroke-width")
            .and_then(parse_f32_px)
            .map(round_i32)
            .unwrap_or(1)
            .clamp(1, 8);
        canvas.stroke_polyline(&pts, closed, sw, stroke);
    }
}

fn draw_path(dom: &Dom, node_id: NodeId, tf: Transform, canvas: &mut SvgCanvas) {
    let Some(d) = dom.attr(node_id, "d") else {
        return;
    };
    let subpaths = parse_svg_path(d, tf);
    let fill = resolve_paint(dom, node_id, "fill", Some(Rgba::rgb(0, 0, 0)));
    let stroke = resolve_paint(dom, node_id, "stroke", None);
    let sw = dom
        .attr(node_id, "stroke-width")
        .and_then(parse_f32_px)
        .map(round_i32)
        .unwrap_or(1)
        .clamp(1, 8);

    for (pts, closed) in subpaths {
        if pts.len() < 2 {
            continue;
        }
        if let Some(f) = fill
            && pts.len() >= 3
        {
            canvas.fill_polygon(&pts, f);
        }
        if let Some(s) = stroke {
            canvas.stroke_polyline(&pts, closed, sw, s);
        }
    }
}

fn parse_svg_path(d: &str, tf: Transform) -> Vec<(Vec<(f32, f32)>, bool)> {
    let bytes = d.as_bytes();
    let len = bytes.len();
    let mut pos = 0usize;
    let mut subpaths: Vec<(Vec<(f32, f32)>, bool)> = Vec::new();
    let mut cur_pts: Vec<(f32, f32)> = Vec::new();
    let mut cur_x = 0.0f32;
    let mut cur_y = 0.0f32;
    let mut start_x = 0.0f32;
    let mut start_y = 0.0f32;
    let mut cmd: u8 = 0;

    while pos < len {
        skip_sep(bytes, &mut pos);
        if pos >= len {
            break;
        }
        let b = bytes[pos];
        if b.is_ascii_alphabetic() {
            cmd = b;
            pos += 1;
            if cmd == b'Z' || cmd == b'z' {
                cur_x = start_x;
                cur_y = start_y;
                if !cur_pts.is_empty() {
                    subpaths.push((core::mem::take(&mut cur_pts), true));
                }
                continue;
            }
        }
        match cmd {
            b'M' | b'm' => {
                let (Some(x), Some(y)) = (next_f32(d, &mut pos), next_f32(d, &mut pos)) else {
                    break;
                };
                if !cur_pts.is_empty() {
                    subpaths.push((core::mem::take(&mut cur_pts), false));
                }
                if cmd == b'm' {
                    cur_x += x;
                    cur_y += y;
                } else {
                    cur_x = x;
                    cur_y = y;
                }
                start_x = cur_x;
                start_y = cur_y;
                cur_pts.push((tf.map_x(cur_x), tf.map_y(cur_y)));
                // Subsequent coordinate pairs after M/m are implicit L/l.
                cmd = if cmd == b'm' { b'l' } else { b'L' };
            }
            b'L' | b'l' => {
                let (Some(x), Some(y)) = (next_f32(d, &mut pos), next_f32(d, &mut pos)) else {
                    break;
                };
                if cmd == b'l' {
                    cur_x += x;
                    cur_y += y;
                } else {
                    cur_x = x;
                    cur_y = y;
                }
                cur_pts.push((tf.map_x(cur_x), tf.map_y(cur_y)));
            }
            b'H' | b'h' => {
                let Some(x) = next_f32(d, &mut pos) else {
                    break;
                };
                cur_x = if cmd == b'h' { cur_x + x } else { x };
                cur_pts.push((tf.map_x(cur_x), tf.map_y(cur_y)));
            }
            b'V' | b'v' => {
                let Some(y) = next_f32(d, &mut pos) else {
                    break;
                };
                cur_y = if cmd == b'v' { cur_y + y } else { y };
                cur_pts.push((tf.map_x(cur_x), tf.map_y(cur_y)));
            }
            _ => {
                // Gracefully skip unsupported curve command tokens without failing.
                if next_f32(d, &mut pos).is_none() {
                    pos += 1;
                }
            }
        }
    }
    if !cur_pts.is_empty() {
        subpaths.push((cur_pts, false));
    }
    subpaths
}

struct SvgCanvas {
    width: u32,
    height: u32,
    pixels: Vec<u32>,
}

impl SvgCanvas {
    fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            pixels: vec![0x0000_0000; (width as usize) * (height as usize)],
        }
    }

    fn blend_pixel(&mut self, x: i32, y: i32, color: Rgba) {
        if x < 0 || y < 0 || x >= self.width as i32 || y >= self.height as i32 || color.a == 0 {
            return;
        }
        let idx = (y as usize) * (self.width as usize) + (x as usize);
        if color.a == 255 {
            self.pixels[idx] = color.to_argb_u32();
            return;
        }
        let dst = self.pixels[idx];
        let da = (dst >> 24) & 0xff;
        let dr = (dst >> 16) & 0xff;
        let dg = (dst >> 8) & 0xff;
        let db = dst & 0xff;
        let sa = u32::from(color.a);
        let inv = 255 - sa;
        let out_a = (sa + (da * inv + 127) / 255).min(255);
        let out_r = (u32::from(color.r) * sa + dr * inv + 127) / 255;
        let out_g = (u32::from(color.g) * sa + dg * inv + 127) / 255;
        let out_b = (u32::from(color.b) * sa + db * inv + 127) / 255;
        self.pixels[idx] = (out_a << 24) | (out_r << 16) | (out_g << 8) | out_b;
    }

    fn fill_rect(&mut self, x0: i32, y0: i32, x1: i32, y1: i32, color: Rgba) {
        let sx = x0.max(0);
        let sy = y0.max(0);
        let ex = x1.min(self.width as i32);
        let ey = y1.min(self.height as i32);
        for y in sy..ey {
            for x in sx..ex {
                self.blend_pixel(x, y, color);
            }
        }
    }

    fn stroke_rect(&mut self, x0: i32, y0: i32, x1: i32, y1: i32, color: Rgba) {
        if x1 <= x0 || y1 <= y0 {
            return;
        }
        for x in x0..x1 {
            self.blend_pixel(x, y0, color);
            self.blend_pixel(x, y1 - 1, color);
        }
        for y in y0..y1 {
            self.blend_pixel(x0, y, color);
            self.blend_pixel(x1 - 1, y, color);
        }
    }

    fn fill_ellipse(&mut self, cx: f32, cy: f32, rx: f32, ry: f32, color: Rgba) {
        let min_x = floor_i32(cx - rx - 1.0).max(0);
        let max_x = ceil_i32(cx + rx + 1.0).min(self.width as i32 - 1);
        let min_y = floor_i32(cy - ry - 1.0).max(0);
        let max_y = ceil_i32(cy + ry + 1.0).min(self.height as i32 - 1);
        let inv_rx2 = 1.0 / (rx * rx);
        let inv_ry2 = 1.0 / (ry * ry);
        for y in min_y..=max_y {
            let dy = (y as f32 + 0.5) - cy;
            let dy2 = dy * dy * inv_ry2;
            for x in min_x..=max_x {
                let dx = (x as f32 + 0.5) - cx;
                if dx * dx * inv_rx2 + dy2 <= 1.0 {
                    self.blend_pixel(x, y, color);
                }
            }
        }
    }

    fn stroke_ellipse(&mut self, cx: f32, cy: f32, rx: f32, ry: f32, sw: f32, color: Rgba) {
        let half = (sw * 0.5).max(0.5);
        let out_rx = rx + half;
        let out_ry = ry + half;
        let in_rx = (rx - half).max(0.0);
        let in_ry = (ry - half).max(0.0);
        let min_x = floor_i32(cx - out_rx - 1.0).max(0);
        let max_x = ceil_i32(cx + out_rx + 1.0).min(self.width as i32 - 1);
        let min_y = floor_i32(cy - out_ry - 1.0).max(0);
        let max_y = ceil_i32(cy + out_ry + 1.0).min(self.height as i32 - 1);
        for y in min_y..=max_y {
            let dy = (y as f32 + 0.5) - cy;
            for x in min_x..=max_x {
                let dx = (x as f32 + 0.5) - cx;
                let outer = (dx * dx) / (out_rx * out_rx) + (dy * dy) / (out_ry * out_ry);
                if outer > 1.0 {
                    continue;
                }
                let inside_hole = in_rx > 0.0
                    && in_ry > 0.0
                    && (dx * dx) / (in_rx * in_rx) + (dy * dy) / (in_ry * in_ry) < 1.0;
                if !inside_hole {
                    self.blend_pixel(x, y, color);
                }
            }
        }
    }

    fn draw_line(&mut self, mut x0: i32, mut y0: i32, x1: i32, y1: i32, sw: i32, color: Rgba) {
        let dx = (x1 - x0).abs();
        let sx = if x0 < x1 { 1 } else { -1 };
        let dy = -(y1 - y0).abs();
        let sy = if y0 < y1 { 1 } else { -1 };
        let mut err = dx + dy;
        let r = sw / 2;
        for _ in 0..(dx - dy + 2).min(2048) {
            if sw <= 1 {
                self.blend_pixel(x0, y0, color);
            } else {
                self.fill_rect(x0 - r, y0 - r, x0 - r + sw, y0 - r + sw, color);
            }
            if x0 == x1 && y0 == y1 {
                break;
            }
            let e2 = 2 * err;
            if e2 >= dy {
                err += dy;
                x0 += sx;
            }
            if e2 <= dx {
                err += dx;
                y0 += sy;
            }
        }
    }

    fn stroke_polyline(&mut self, pts: &[(f32, f32)], closed: bool, sw: i32, color: Rgba) {
        if pts.len() < 2 {
            return;
        }
        for pair in pts.windows(2) {
            self.draw_line(
                round_i32(pair[0].0),
                round_i32(pair[0].1),
                round_i32(pair[1].0),
                round_i32(pair[1].1),
                sw,
                color,
            );
        }
        if closed && pts.len() >= 3 {
            let last = pts[pts.len() - 1];
            let first = pts[0];
            self.draw_line(
                round_i32(last.0),
                round_i32(last.1),
                round_i32(first.0),
                round_i32(first.1),
                sw,
                color,
            );
        }
    }

    fn fill_polygon(&mut self, pts: &[(f32, f32)], color: Rgba) {
        let mut min_y = self.height as f32;
        let mut max_y = 0.0f32;
        for &(_, y) in pts {
            if y < min_y {
                min_y = y;
            }
            if y > max_y {
                max_y = y;
            }
        }
        let y_start = floor_i32(min_y).max(0);
        let y_end = ceil_i32(max_y).min(self.height as i32 - 1);
        let mut xs: Vec<f32> = Vec::new();
        for y in y_start..=y_end {
            let fy = y as f32 + 0.5;
            xs.clear();
            let n = pts.len();
            for i in 0..n {
                let (x0, y0) = pts[i];
                let (x1, y1) = pts[(i + 1) % n];
                if (y0 <= fy && y1 > fy) || (y1 <= fy && y0 > fy) {
                    let t = (fy - y0) / (y1 - y0);
                    xs.push(x0 + t * (x1 - x0));
                }
            }
            xs.sort_by(|a, b| a.total_cmp(b));
            let mut k = 0;
            while k + 1 < xs.len() {
                let x_start = ceil_i32(xs[k] - 0.5).max(0);
                let x_end = floor_i32(xs[k + 1] - 0.5).min(self.width as i32 - 1);
                for x in x_start..=x_end {
                    self.blend_pixel(x, y, color);
                }
                k += 2;
            }
        }
    }
}

fn parse_viewbox(raw: &str) -> Option<ViewBox> {
    let nums = parse_number_list(raw);
    if nums.len() < 4 || nums[2] <= 0.0 || nums[3] <= 0.0 {
        return None;
    }
    Some(ViewBox {
        min_x: nums[0],
        min_y: nums[1],
        width: nums[2],
        height: nums[3],
    })
}

fn parse_f32_px(raw: &str) -> Option<f32> {
    let trimmed = raw.trim();
    let core = trimmed.strip_suffix("px").unwrap_or(trimmed).trim();
    core.parse::<f32>().ok().filter(|v| v.is_finite())
}

fn parse_number_list(raw: &str) -> Vec<f32> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while let Some(v) = next_f32(raw, &mut pos) {
        out.push(v);
    }
    out
}

fn skip_sep(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && (bytes[*pos].is_ascii_whitespace() || bytes[*pos] == b',') {
        *pos += 1;
    }
}

fn next_f32(src: &str, pos: &mut usize) -> Option<f32> {
    let bytes = src.as_bytes();
    skip_sep(bytes, pos);
    if *pos >= bytes.len() {
        return None;
    }
    let start = *pos;
    if bytes[*pos] == b'+' || bytes[*pos] == b'-' {
        *pos += 1;
    }
    let mut has_digit = false;
    while *pos < bytes.len() && bytes[*pos].is_ascii_digit() {
        has_digit = true;
        *pos += 1;
    }
    if *pos < bytes.len() && bytes[*pos] == b'.' {
        *pos += 1;
        while *pos < bytes.len() && bytes[*pos].is_ascii_digit() {
            has_digit = true;
            *pos += 1;
        }
    }
    if !has_digit {
        *pos = start;
        return None;
    }
    src[start..*pos]
        .parse::<f32>()
        .ok()
        .filter(|v| v.is_finite())
}

fn round_i32(v: f32) -> i32 {
    if v >= 0.0 {
        (v + 0.5) as i32
    } else {
        (v - 0.5) as i32
    }
}

fn floor_i32(v: f32) -> i32 {
    let i = v as i32;
    if (i as f32) > v { i - 1 } else { i }
}

fn ceil_i32(v: f32) -> i32 {
    let i = v as i32;
    if (i as f32) < v { i + 1 } else { i }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::html::parse_html;

    #[test]
    fn rasterizes_inline_svg_rect_circle_line_and_path_with_viewbox() {
        let dom = parse_html(
            r##"<svg width="40" height="40" viewBox="0 0 20 20">
                <rect x="0" y="0" width="20" height="20" fill="#102030" />
                <circle cx="10" cy="10" r="5" fill="#ff0000" />
                <line x1="0" y1="0" x2="19" y2="0" stroke="#00ff00" />
                <path d="M 2 18 L 10 12 L 18 18 Z" fill="#0000ff" />
            </svg>"##,
        );
        let svg_id = dom.find_by_tag("svg")[0];
        let img = rasterize_svg_node(&dom, svg_id).expect("svg rasterized");
        assert_eq!(img.width, 40);
        assert_eq!(img.height, 40);
        // Center pixel (20, 20) must be red from the scaled circle.
        assert_eq!(img.pixels_argb[20 * 40 + 20], 0xFFFF_0000);
        // Top-left line pixel (5, 0) must be green.
        assert_eq!(img.pixels_argb[5], 0xFF00_FF00);
        // Bottom triangle interior (20, 34) must be blue.
        assert_eq!(img.pixels_argb[34 * 40 + 20], 0xFF00_00FF);
        // Corner background pixel (39, 10) must be #102030.
        assert_eq!(img.pixels_argb[10 * 40 + 39], 0xFF10_2030);
    }
}
