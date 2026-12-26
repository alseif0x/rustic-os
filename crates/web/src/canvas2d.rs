// SPDX-License-Identifier: Apache-2.0
//! Bounded `#![no_std]` HTML5 Canvas2D ARGB pixel renderer and JS runtime bridge.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use crate::css::{Rgba, parse_color};
use crate::dom::NodeId;
use crate::image::DecodedImage;

pub const MAX_CANVAS_WIDTH: u32 = 320;
pub const MAX_CANVAS_HEIGHT: u32 = 240;
pub const DEFAULT_CANVAS_WIDTH: u32 = 160;
pub const DEFAULT_CANVAS_HEIGHT: u32 = 100;

pub(crate) const CANVAS_JS_ATTR: &str = "data-rustic-c2d";
pub(crate) const TIMER_JS_ATTR: &str = "data-rustic-timers";
pub(crate) const TIMER_CODE_ATTR_PREFIX: &str = "data-rustic-tcode-";

/// Synthetic image source key for an inline `<canvas>` element in `LayoutResult`.
pub fn canvas_node_src(node_id: NodeId) -> String {
    format!("canvas://node/{node_id}")
}

/// Pure-JS prelude installed once into `JsRuntime` providing Canvas2D & timer bindings.
pub(crate) const JS_V9_PRELUDE: &str = concat!(
    "function __rustic_ctx(el){return el;}\n",
    "function __rustic_c2d(el,op,a,b,c,d){if(!el)return;let p=el.getAttribute(\"data-rustic-c2d\");if(!p)p=\"\";el.setAttribute(\"data-rustic-c2d\",p+op+\"|\"+a+\"|\"+b+\"|\"+c+\"|\"+d+\"\\n\");}\n",
    "let __rustic_cbs=[];let __rustic_next_tid=1;\n",
    "function __rustic_sched(kind,cb,delay){let id=__rustic_cbs.length;__rustic_cbs.push(cb);let tid=__rustic_next_tid;__rustic_next_tid=__rustic_next_tid+1;let d=delay?delay:0;let r=document.querySelector(\"*\");if(r){let p=r.getAttribute(\"data-rustic-timers\");if(!p)p=\"\";let m=(typeof cb===\"string\")?\"S\":\"F\";if(m===\"S\"){r.setAttribute(\"data-rustic-tcode-\"+id,cb);}r.setAttribute(\"data-rustic-timers\",p+kind+\"|\"+m+\"|\"+id+\"|\"+d+\"|\"+tid+\"\\n\");}return tid;}\n",
    "function setTimeout(cb,delay){return __rustic_sched(\"T\",cb,delay);}\n",
    "function requestAnimationFrame(cb){return __rustic_sched(\"R\",cb,16);}\n",
    "function __rustic_fire_cb(id,ts){let cb=__rustic_cbs[id];if(typeof cb===\"function\"){cb(ts);}}\n",
);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PathOp {
    MoveTo(i32, i32),
    LineTo(i32, i32),
    Arc(i32, i32, i32),
}

/// Bounded HTML5 2D canvas drawing surface (`max 320x240`, ARGB8888).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Canvas2d {
    width: u32,
    height: u32,
    pixels: Vec<u32>,
    pub fill_style: Rgba,
    pub stroke_style: Rgba,
    pub line_width: u32,
    path: Vec<PathOp>,
}

impl Canvas2d {
    pub fn new(width: u32, height: u32) -> Self {
        let (w, h) = (
            width.clamp(1, MAX_CANVAS_WIDTH),
            height.clamp(1, MAX_CANVAS_HEIGHT),
        );
        Self {
            width: w,
            height: h,
            pixels: vec![0u32; (w as usize) * (h as usize)],
            fill_style: Rgba::rgb(0, 0, 0),
            stroke_style: Rgba::rgb(0, 0, 0),
            line_width: 1,
            path: Vec::new(),
        }
    }

    pub const fn width(&self) -> u32 {
        self.width
    }
    pub const fn height(&self) -> u32 {
        self.height
    }
    pub fn pixels(&self) -> &[u32] {
        &self.pixels
    }
    pub fn pixel(&self, x: u32, y: u32) -> Option<u32> {
        (x < self.width && y < self.height)
            .then(|| self.pixels[(y as usize) * (self.width as usize) + (x as usize)])
    }
    pub fn set_fill_style_str(&mut self, css: &str) -> bool {
        parse_color(css).map(|c| self.fill_style = c).is_some()
    }
    pub fn set_stroke_style_str(&mut self, css: &str) -> bool {
        parse_color(css).map(|c| self.stroke_style = c).is_some()
    }
    pub fn set_line_width(&mut self, width: u32) {
        self.line_width = width.clamp(1, 16);
    }
    pub fn clear_rect(&mut self, x: i32, y: i32, w: i32, h: i32) {
        self.fill_rect_raw(x, y, w, h, 0x0000_0000);
    }
    pub fn fill_rect(&mut self, x: i32, y: i32, w: i32, h: i32) {
        self.fill_rect_raw(x, y, w, h, self.fill_style.to_argb_u32());
    }

    pub fn stroke_rect(&mut self, x: i32, y: i32, w: i32, h: i32) {
        if w <= 0 || h <= 0 {
            return;
        }
        let (argb, lw) = (
            self.stroke_style.to_argb_u32(),
            self.line_width.clamp(1, 16) as i32,
        );
        self.fill_rect_raw(x, y, w, lw.min(h), argb);
        self.fill_rect_raw(x, y + h - lw.min(h), w, lw.min(h), argb);
        self.fill_rect_raw(x, y, lw.min(w), h, argb);
        self.fill_rect_raw(x + w - lw.min(w), y, lw.min(w), h, argb);
    }

    pub fn begin_path(&mut self) {
        self.path.clear();
    }
    pub fn move_to(&mut self, x: i32, y: i32) {
        if self.path.len() < 512 {
            self.path.push(PathOp::MoveTo(x, y));
        }
    }
    pub fn line_to(&mut self, x: i32, y: i32) {
        if self.path.len() < 512 {
            self.path.push(PathOp::LineTo(x, y));
        }
    }
    pub fn arc(&mut self, cx: i32, cy: i32, r: i32) {
        if r > 0 && self.path.len() < 512 {
            self.path.push(PathOp::Arc(cx, cy, r));
        }
    }

    pub fn fill_circle(&mut self, cx: i32, cy: i32, r: i32) {
        if r <= 0 {
            return;
        }
        let (argb, r2) = (self.fill_style.to_argb_u32(), i64::from(r).pow(2));
        for py in (cy - r).max(0)..=(cy + r).min(self.height as i32 - 1) {
            let dy2 = i64::from(py - cy).pow(2);
            for px in (cx - r).max(0)..=(cx + r).min(self.width as i32 - 1) {
                if i64::from(px - cx).pow(2) + dy2 <= r2 {
                    self.put_pixel(px, py, argb);
                }
            }
        }
    }

    pub fn fill(&mut self) {
        for op in self.path.clone() {
            if let PathOp::Arc(cx, cy, r) = op {
                self.fill_circle(cx, cy, r);
            }
        }
    }

    pub fn stroke(&mut self) {
        let argb = self.stroke_style.to_argb_u32();
        let mut pen: Option<(i32, i32)> = None;
        for op in self.path.clone() {
            match op {
                PathOp::MoveTo(x, y) => pen = Some((x, y)),
                PathOp::LineTo(x, y) => {
                    if let Some((px, py)) = pen {
                        self.draw_thick_line(px, py, x, y, argb);
                    }
                    pen = Some((x, y));
                }
                PathOp::Arc(cx, cy, r) => self.stroke_circle(cx, cy, r, argb),
            }
        }
    }

    pub fn to_decoded_image(&self) -> DecodedImage {
        DecodedImage {
            width: self.width,
            height: self.height,
            pixels_argb: self.pixels.clone(),
        }
    }

    pub(crate) fn apply_js_op_log(&mut self, log: &str) {
        for line in log.lines() {
            let mut it = line.split('|');
            let Some(op) = it.next() else { continue };
            let [a, b, c, d] = core::array::from_fn(|_| it.next().unwrap_or(""));
            let [ia, ib, ic, id] = [a, b, c, d].map(js_i32);
            match (op, ia, ib, ic, id) {
                ("fillStyle", ..) => {
                    self.set_fill_style_str(a);
                }
                ("strokeStyle", ..) => {
                    self.set_stroke_style_str(a);
                }
                ("lineWidth", Some(v), ..) if v > 0 => self.set_line_width(v as u32),
                ("clearRect", Some(x), Some(y), Some(w), Some(h)) => self.clear_rect(x, y, w, h),
                ("fillRect", Some(x), Some(y), Some(w), Some(h)) => self.fill_rect(x, y, w, h),
                ("strokeRect", Some(x), Some(y), Some(w), Some(h)) => self.stroke_rect(x, y, w, h),
                ("beginPath", ..) => self.begin_path(),
                ("moveTo", Some(x), Some(y), ..) => self.move_to(x, y),
                ("lineTo", Some(x), Some(y), ..) => self.line_to(x, y),
                ("stroke", ..) => self.stroke(),
                ("fill", ..) => self.fill(),
                ("arc", Some(x), Some(y), Some(r), _) => self.arc(x, y, r),
                ("fillCircle", Some(x), Some(y), Some(r), _) => self.fill_circle(x, y, r),
                _ => {}
            }
        }
    }

    fn put_pixel(&mut self, x: i32, y: i32, argb: u32) {
        if x >= 0 && y >= 0 && (x as u32) < self.width && (y as u32) < self.height {
            self.pixels[(y as usize) * (self.width as usize) + (x as usize)] = argb;
        }
    }

    fn fill_rect_raw(&mut self, x: i32, y: i32, w: i32, h: i32, argb: u32) {
        if w <= 0 || h <= 0 {
            return;
        }
        let (x0, y0) = (x.max(0), y.max(0));
        let (x1, y1) = (
            x.saturating_add(w).min(self.width as i32),
            y.saturating_add(h).min(self.height as i32),
        );
        for py in y0..y1 {
            let row = (py as usize) * (self.width as usize);
            for px in x0..x1 {
                self.pixels[row + (px as usize)] = argb;
            }
        }
    }

    fn draw_thick_line(&mut self, mut x0: i32, mut y0: i32, x1: i32, y1: i32, argb: u32) {
        let (dx, sx) = ((x1 - x0).abs(), if x0 < x1 { 1 } else { -1 });
        let (dy, sy) = (-(y1 - y0).abs(), if y0 < y1 { 1 } else { -1 });
        let (mut err, lw) = (dx + dy, self.line_width.clamp(1, 16) as i32);
        loop {
            self.fill_rect_raw(x0 - lw / 2, y0 - lw / 2, lw, lw, argb);
            if x0 == x1 && y0 == y1 {
                break;
            }
            let e2 = err * 2;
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

    fn stroke_circle(&mut self, cx: i32, cy: i32, r: i32, argb: u32) {
        let lw = self.line_width.clamp(1, 16) as i32;
        let (o2, i2) = (
            i64::from(r + lw / 2).pow(2),
            i64::from((r - (lw + 1) / 2).max(0)).pow(2),
        );
        for py in (cy - r - lw).max(0)..=(cy + r + lw).min(self.height as i32 - 1) {
            let dy2 = i64::from(py - cy).pow(2);
            for px in (cx - r - lw).max(0)..=(cx + r + lw).min(self.width as i32 - 1) {
                let d2 = i64::from(px - cx).pow(2) + dy2;
                if d2 <= o2 && d2 >= i2 {
                    self.put_pixel(px, py, argb);
                }
            }
        }
    }
}

fn js_i32(s: &str) -> Option<i32> {
    s.trim().split('.').next()?.parse::<i32>().ok()
}

const C2D_PROPS: &[&str] = &["fillStyle", "strokeStyle", "lineWidth"];
const C2D_METHODS: &[&str] = &[
    "clearRect",
    "fillRect",
    "strokeRect",
    "beginPath",
    "moveTo",
    "lineTo",
    "stroke",
    "fillCircle",
    "fill",
    "arc",
];

/// Rewrites Canvas2D calls and property assignments into `__rustic_ctx`/`__rustic_c2d` calls.
pub(crate) fn rewrite_canvas_js(src: &str) -> String {
    if !src.contains("getContext")
        && !C2D_PROPS.iter().any(|p| src.contains(p))
        && !C2D_METHODS.iter().any(|m| src.contains(m))
    {
        return src.to_string();
    }
    let mut cur = src.to_string();
    for _ in 0..160 {
        let Some((dot, kind)) = find_next_c2d(&cur) else {
            break;
        };
        let Some(start) = find_recv_start(&cur, dot) else {
            break;
        };
        let recv = cur[start..dot].trim();
        let (repl, end) = match kind {
            C2dMatch::GetCtx(c) => (format!("__rustic_ctx({recv})"), c + 1),
            C2dMatch::Prop(p, eq, e) => (
                format!("__rustic_c2d({recv}, \"{p}\", {})", cur[eq..e].trim()),
                e,
            ),
            C2dMatch::Method(m, o, c) => {
                let args = cur[o + 1..c].trim();
                let sep = if args.is_empty() { "" } else { ", " };
                (format!("__rustic_c2d({recv}, \"{m}\"{sep}{args})"), c + 1)
            }
        };
        cur = format!("{}{repl}{}", &cur[..start], &cur[end..]);
    }
    cur
}

enum C2dMatch {
    GetCtx(usize),
    Prop(&'static str, usize, usize),
    Method(&'static str, usize, usize),
}

fn find_next_c2d(s: &str) -> Option<(usize, C2dMatch)> {
    let (b, mut i, mut q) = (s.as_bytes(), 0usize, 0u8);
    while i < b.len() {
        if q != 0 {
            if b[i] == b'\\' {
                i += 2;
                continue;
            }
            if b[i] == q {
                q = 0;
            }
        } else if b[i] == b'"' || b[i] == b'\'' {
            q = b[i];
        } else if b[i] == b'.' {
            let rest = &s[i + 1..];
            if rest.starts_with("getContext(")
                && let Some(c) = scan_balanced(s, i + 11, true)
            {
                return Some((i, C2dMatch::GetCtx(c)));
            }
            for &p in C2D_PROPS {
                let a = i + 1 + p.len();
                if rest.starts_with(p) && b.get(a).is_none_or(|c| !is_id(*c)) {
                    let j = a + b[a..]
                        .iter()
                        .take_while(|c| c.is_ascii_whitespace())
                        .count();
                    if b.get(j) == Some(&b'=') && b.get(j + 1) != Some(&b'=') {
                        return Some((
                            i,
                            C2dMatch::Prop(
                                p,
                                j + 1,
                                scan_balanced(s, j + 1, false).unwrap_or(b.len()),
                            ),
                        ));
                    }
                }
            }
            for &m in C2D_METHODS {
                let a = i + 1 + m.len();
                if rest.starts_with(m)
                    && b.get(a) == Some(&b'(')
                    && let Some(c) = scan_balanced(s, a, true)
                {
                    return Some((i, C2dMatch::Method(m, a, c)));
                }
            }
        }
        i += 1;
    }
    None
}

fn find_recv_start(s: &str, dot: usize) -> Option<usize> {
    let (b, mut i, mut depth) = (s.as_bytes(), dot, 0i32);
    while i > 0 {
        i -= 1;
        match b[i] {
            b')' | b']' => depth += 1,
            b'(' | b'[' if depth == 0 => return Some(i + 1),
            b'(' | b'[' => depth -= 1,
            _ if depth > 0 || is_id(b[i]) || b[i] == b'.' => {}
            _ => return Some(i + 1),
        }
    }
    (i < dot).then_some(0)
}

fn scan_balanced(s: &str, start: usize, match_paren: bool) -> Option<usize> {
    let (b, mut depth, mut q, mut i) = (s.as_bytes(), 0usize, 0u8, start);
    while i < b.len() {
        if q != 0 {
            if b[i] == b'\\' {
                i += 2;
                continue;
            }
            if b[i] == q {
                q = 0;
            }
        } else {
            match b[i] {
                b'"' | b'\'' => q = b[i],
                b'(' | b'[' => depth += 1,
                b')' | b']' => {
                    depth = depth.saturating_sub(1);
                    if match_paren && depth == 0 && b[i] == b')' {
                        return Some(i);
                    }
                }
                b';' | b'\n' | b'}' if !match_paren && depth == 0 => return Some(i),
                _ => {}
            }
        }
        i += 1;
    }
    (!match_paren).then_some(b.len())
}

const fn is_id(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}
