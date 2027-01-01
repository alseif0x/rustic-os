// SPDX-License-Identifier: Apache-2.0
//! Compact Aurora Forge v5 & Desktop v6 RBus scene builder (`nodes` + `cmds` / `scene_bin`)
//! for native RusticOS GUI apps.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::rbus::{CallRequest, Value};

use super::text_metrics::text_width;
use super::tokens::ThemePalette;

/// Semantic button emphasis styles in Aurora Forge v5/v6.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ButtonStyle {
    Primary,
    Secondary,
    Ghost,
    ActivePill,
    Success,
    Warning,
    Danger,
}

/// Optional interaction state overrides for [`SceneBuilder::button_with_opts`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ButtonOpts {
    pub focused: bool,
    pub disabled: bool,
}

/// Semantic pill/badge tones in Aurora Forge v5/v6.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadgeTone {
    Accent,
    Success,
    Warning,
    Danger,
    Info,
    Neutral,
}

/// Gradient direction constants matching `apps/compositor/src/wire/v5_scene.rs`.
pub const GRADIENT_VERTICAL: u64 = 0;
pub const GRADIENT_HORIZONTAL: u64 = 1;
pub const GRADIENT_DIAGONAL: u64 = 2;

/// Drop shadow elevation constants matching `apps/compositor/src/wire/v5_scene.rs`.
pub const SHADOW_CARD: u64 = 0;
pub const SHADOW_WINDOW: u64 = 1;
pub const SHADOW_ACTIVE: u64 = 2;
pub const SHADOW_FLOATING: u64 = 3;

/// Font weight constants matching Wire v6 (`0=Regular, 1=Medium, 2=Bold, 3=SemiBold`).
pub const WEIGHT_REGULAR: u64 = 0;
pub const WEIGHT_MEDIUM: u64 = 1;
pub const WEIGHT_BOLD: u64 = 2;
pub const WEIGHT_SEMIBOLD: u64 = 3;

/// Font family constants matching Wire v6 (`0=Sans, 1=Mono`).
pub const FAMILY_SANS: u64 = 0;
pub const FAMILY_MONO: u64 = 1;

/// Text alignment constants for `CMD_TEXT_V6` (`0=Left, 1=Center, 2=Right`).
pub const TEXT_ALIGN_LEFT: u8 = 0;
pub const TEXT_ALIGN_CENTER: u8 = 1;
pub const TEXT_ALIGN_RIGHT: u8 = 2;

/// Text rendering flags for `CMD_TEXT_V6`.
pub const TEXT_FLAG_ELLIPSIS: u8 = 1 << 0;

/// Binary `scene_bin` command opcodes (bit-identical lockstep with `apps/compositor/src/wire/`).
pub const CMD_FILL_RECT: u8 = 1;
pub const CMD_BORDER: u8 = 2;
pub const CMD_TEXT: u8 = 3;
pub const CMD_IMAGE: u8 = 4;
pub const CMD_TEXT_SCALED: u8 = 5;
pub const CMD_TEXT_MONO: u8 = 6;
pub const CMD_ROUNDED_RECT: u8 = 7;
pub const CMD_ROUNDED_BORDER: u8 = 8;
pub const CMD_GRADIENT: u8 = 9;
pub const CMD_SHADOW: u8 = 10;
pub const CMD_ICON: u8 = 11;
pub const CMD_TEXT_PX: u8 = 12;
pub const CMD_PUSH_CLIP: u8 = 13;
pub const CMD_POP_CLIP: u8 = 14;
pub const CMD_CIRCLE: u8 = 15;
pub const CMD_CIRCLE_STROKE: u8 = 16;
pub const CMD_LINE: u8 = 18;
pub const CMD_TEXT_V6: u8 = 19;

/// Maximum UTF-8 string bytes per wire draw command (matches `MAX_STR_BYTES` in compositor wire).
pub const MAX_SCENE_STR_BYTES: usize = 4096;

#[inline]
fn kv(k: &str, v: Value) -> (String, Value) {
    (String::from(k), v)
}

#[inline]
fn kvu(k: &str, v: u64) -> (String, Value) {
    (String::from(k), Value::U64(v))
}

#[inline]
fn kvs(k: &str, v: &str) -> (String, Value) {
    (String::from(k), Value::Str(String::from(v)))
}

fn rect_map<const N: usize>(kind: &str, r: [u64; 4], extra: [(String, Value); N]) -> Value {
    let mut m = Vec::with_capacity(5 + N);
    m.extend([
        kvs("kind", kind),
        kvu("x", r[0]),
        kvu("y", r[1]),
        kvu("w", r[2]),
        kvu("h", r[3]),
    ]);
    m.extend(extra);
    Value::Map(m)
}

/// Builder accumulating semantic accessibility nodes and v5/v6 draw commands in either legacy
/// `Value::List` mode (`SceneBuilder::new`) or zero-`Value::Map` binary `scene_bin` fast-path
/// mode (`SceneBuilder::new_binary`).
#[derive(Clone, Debug)]
pub struct SceneBuilder {
    pub nodes: Vec<Value>,
    pub cmds: Vec<Value>,
    root_children: Vec<Value>,
    binary_mode: bool,
    bin_buf: Vec<u8>,
    bin_cmd_count: u32,
}

impl Default for SceneBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl SceneBuilder {
    /// Creates a scene builder in legacy `Value::List` command mode (100% v5-compatible).
    pub fn new() -> Self {
        Self {
            nodes: Vec::with_capacity(32),
            cmds: Vec::with_capacity(96),
            root_children: Vec::with_capacity(32),
            binary_mode: false,
            bin_buf: Vec::new(),
            bin_cmd_count: 0,
        }
    }

    /// Creates a scene builder in v6 compact `scene_bin` fast-path mode (encodes every draw
    /// command directly into a little-endian byte stream with zero `Value::Map` allocations).
    pub fn new_binary() -> Self {
        let mut bin_buf = Vec::with_capacity(2048);
        bin_buf.extend_from_slice(&0u32.to_le_bytes());
        Self {
            nodes: Vec::with_capacity(32),
            cmds: Vec::new(),
            root_children: Vec::with_capacity(32),
            binary_mode: true,
            bin_buf,
            bin_cmd_count: 0,
        }
    }

    /// Returns `true` when encoding draw commands directly into the compact `scene_bin` buffer.
    pub const fn is_binary(&self) -> bool {
        self.binary_mode
    }

    /// Returns the number of draw commands emitted so far in either mode.
    pub fn cmd_count(&self) -> usize {
        if self.binary_mode {
            self.bin_cmd_count as usize
        } else {
            self.cmds.len()
        }
    }

    fn insert_root(&mut self, title: &str, w: u64, h: u64) {
        let ch = core::mem::take(&mut self.root_children);
        let root = Self::make_node(
            0,
            "document",
            title,
            "",
            "",
            false,
            [0, 0, w, h],
            Vec::new(),
            ch,
        );
        self.nodes.insert(0, root);
    }

    /// Finalizes the scene with root document node `id=0` and returns `(nodes, cmds)`.
    pub fn finish(mut self, title: &str, w: u64, h: u64) -> (Vec<Value>, Vec<Value>) {
        self.insert_root(title, w, h);
        (self.nodes, self.cmds)
    }

    /// Finalizes the scene with root document node `id=0` and returns `(nodes, scene_bin)`.
    pub fn finish_binary(mut self, title: &str, w: u64, h: u64) -> (Vec<Value>, Vec<u8>) {
        self.insert_root(title, w, h);
        if self.binary_mode {
            if self.bin_buf.len() < 4 {
                self.bin_buf.resize(4, 0);
            }
            self.bin_buf[..4].copy_from_slice(&self.bin_cmd_count.to_le_bytes());
            (self.nodes, self.bin_buf)
        } else {
            let encoded = encode_cmds_to_binary(&self.cmds);
            (self.nodes, encoded)
        }
    }

    /// Appends a raw semantic node and registers its `id` as a child of the root document.
    #[allow(clippy::too_many_arguments)]
    pub fn push_node(
        &mut self,
        id: u64,
        role: &str,
        name: &str,
        text: &str,
        value: &str,
        focused: bool,
        bounds: (u64, u64, u64, u64),
        actions: &[&str],
    ) {
        self.root_children.push(Value::U64(id));
        let acts = actions
            .iter()
            .map(|a| Value::Str(String::from(*a)))
            .collect();
        let b = [bounds.0, bounds.1, bounds.2, bounds.3];
        self.nodes.push(Self::make_node(
            id,
            role,
            name,
            text,
            value,
            focused,
            b,
            acts,
            Vec::new(),
        ));
    }

    #[allow(clippy::too_many_arguments)]
    fn make_node(
        id: u64,
        role: &str,
        name: &str,
        text: &str,
        value: &str,
        focused: bool,
        b: [u64; 4],
        actions: Vec<Value>,
        children: Vec<Value>,
    ) -> Value {
        Value::Map(vec![
            kvu("id", id),
            kvs("role", role),
            kvs("name", name),
            kvs("text", text),
            kvs("value", value),
            kvs("href", ""),
            kv("focused", Value::Bool(focused)),
            kvu("x", b[0]),
            kvu("y", b[1]),
            kvu("w", b[2]),
            kvu("h", b[3]),
            kv("actions", Value::List(actions)),
            kv("children", Value::List(children)),
        ])
    }

    fn emit_bin(&mut self, write: impl FnOnce(&mut Vec<u8>)) {
        write(&mut self.bin_buf);
        self.bin_cmd_count = self.bin_cmd_count.saturating_add(1);
    }

    fn emit_rect_color(&mut self, tag: u8, kind: &str, r: [u64; 4], color: u32) {
        if r[2] == 0 || r[3] == 0 {
            return;
        }
        if self.binary_mode {
            self.emit_bin(|b| {
                push_rect(b, tag, r);
                push_u32(b, color);
            });
        } else {
            self.cmds
                .push(rect_map(kind, r, [kvu("color", u64::from(color))]));
        }
    }

    /// Low-level `fill_rect` command (`CMD_FILL_RECT = 1`).
    pub fn fill_rect(&mut self, x: u64, y: u64, w: u64, h: u64, color: u32) {
        self.emit_rect_color(CMD_FILL_RECT, "fill_rect", [x, y, w, h], color);
    }

    /// Low-level 1px rectangular `border` command (`CMD_BORDER = 2`).
    pub fn border(&mut self, x: u64, y: u64, w: u64, h: u64, color: u32) {
        self.emit_rect_color(CMD_BORDER, "border", [x, y, w, h], color);
    }

    /// Low-level ARGB8888 bitmap `image` command (`CMD_IMAGE = 4`).
    pub fn image(&mut self, x: u64, y: u64, w: u64, h: u64, argb: &[u32]) {
        if w == 0 || h == 0 || argb.len() as u64 != w.saturating_mul(h) {
            return;
        }
        let mut bytes = Vec::with_capacity(argb.len().saturating_mul(4));
        for &px in argb {
            push_u32(&mut bytes, px);
        }
        self.image_bytes(x, y, w, h, bytes);
    }

    fn image_bytes(&mut self, x: u64, y: u64, w: u64, h: u64, bytes: Vec<u8>) {
        let r = [x, y, w, h];
        if self.binary_mode {
            self.emit_bin(|b| {
                push_rect(b, CMD_IMAGE, r);
                push_u32(b, bytes.len() as u32);
                b.extend_from_slice(&bytes);
            });
        } else {
            self.cmds
                .push(rect_map("image", r, [kv("argb", Value::Bytes(bytes))]));
        }
    }

    /// Low-level v5 `rounded_rect` command (`CMD_ROUNDED_RECT = 7`).
    pub fn rounded_rect(&mut self, x: u64, y: u64, w: u64, h: u64, radius: u16, color: u32) {
        if w == 0 || h == 0 {
            return;
        }
        let r = [x, y, w, h];
        if self.binary_mode {
            self.emit_bin(|b| {
                push_rect_r(b, CMD_ROUNDED_RECT, r, radius);
                push_u32(b, color);
            });
        } else {
            self.cmds.push(rect_map(
                "rounded_rect",
                r,
                [
                    kvu("radius", u64::from(radius)),
                    kvu("color", u64::from(color)),
                ],
            ));
        }
    }

    /// Low-level v5 `rounded_border` command (`CMD_ROUNDED_BORDER = 8`).
    #[allow(clippy::too_many_arguments)]
    pub fn rounded_border(
        &mut self,
        x: u64,
        y: u64,
        w: u64,
        h: u64,
        radius: u16,
        thickness: u8,
        color: u32,
    ) {
        if w == 0 || h == 0 || thickness == 0 {
            return;
        }
        let r = [x, y, w, h];
        if self.binary_mode {
            self.emit_bin(|b| {
                push_rect_r(b, CMD_ROUNDED_BORDER, r, radius);
                b.push(thickness);
                push_u32(b, color);
            });
        } else {
            self.cmds.push(rect_map(
                "rounded_border",
                r,
                [
                    kvu("radius", u64::from(radius)),
                    kvu("thickness", u64::from(thickness)),
                    kvu("color", u64::from(color)),
                ],
            ));
        }
    }

    /// Low-level v5 `gradient` command (`CMD_GRADIENT = 9`).
    #[allow(clippy::too_many_arguments)]
    pub fn gradient(
        &mut self,
        x: u64,
        y: u64,
        w: u64,
        h: u64,
        radius: u16,
        dir: u64,
        c0: u32,
        c1: u32,
    ) {
        if w == 0 || h == 0 {
            return;
        }
        let (d, r) = (dir.min(GRADIENT_DIAGONAL), [x, y, w, h]);
        if self.binary_mode {
            self.emit_bin(|b| {
                push_rect_r(b, CMD_GRADIENT, r, radius);
                b.push(d as u8);
                push_u32(b, c0);
                push_u32(b, c1);
            });
        } else {
            self.cmds.push(rect_map(
                "gradient",
                r,
                [
                    kvu("radius", u64::from(radius)),
                    kvu("dir", d),
                    kvu("c0", u64::from(c0)),
                    kvu("c1", u64::from(c1)),
                ],
            ));
        }
    }

    /// Low-level v5 `shadow` command (`CMD_SHADOW = 10`).
    pub fn shadow(&mut self, x: u64, y: u64, w: u64, h: u64, radius: u16, elevation: u64) {
        if w == 0 || h == 0 {
            return;
        }
        let (elev, r) = (elevation.min(SHADOW_FLOATING), [x, y, w, h]);
        if self.binary_mode {
            self.emit_bin(|b| {
                push_rect_r(b, CMD_SHADOW, r, radius);
                b.push(elev as u8);
            });
        } else {
            self.cmds.push(rect_map(
                "shadow",
                r,
                [kvu("radius", u64::from(radius)), kvu("elevation", elev)],
            ));
        }
    }

    /// Low-level v5 `icon` command (`CMD_ICON = 11`, `icon_id` from [`super::tokens::icon`]).
    pub fn icon(&mut self, x: u64, y: u64, size: u16, icon_id: u16, color: u32) {
        if size == 0 || icon_id == 0 {
            return;
        }
        if self.binary_mode {
            self.emit_bin(|b| {
                b.push(CMD_ICON);
                push_xy(b, x, y);
                push_u16(b, size);
                push_u16(b, icon_id);
                push_u32(b, color);
            });
        } else {
            self.cmds.push(Value::Map(vec![
                kvs("kind", "icon"),
                kvu("x", x),
                kvu("y", y),
                kvu("size", u64::from(size)),
                kvu("icon_id", u64::from(icon_id)),
                kvu("color", u64::from(color)),
            ]));
        }
    }

    /// Low-level v5/v6 `text_px` command (`CMD_TEXT_PX = 12`) with size, weight (`0..=3`), and family.
    #[allow(clippy::too_many_arguments)]
    pub fn text_px(
        &mut self,
        x: u64,
        y: u64,
        px_size: u16,
        weight: u64,
        family: u64,
        color: u32,
        text: &str,
    ) {
        if text.is_empty() {
            return;
        }
        let (w, f) = (weight.min(WEIGHT_SEMIBOLD), family.min(FAMILY_MONO));
        if self.binary_mode {
            self.emit_bin(|b| {
                b.push(CMD_TEXT_PX);
                push_xy(b, x, y);
                push_u16(b, px_size);
                b.extend_from_slice(&[w as u8, f as u8]);
                push_u32(b, color);
                push_str(b, text);
            });
        } else {
            self.cmds.push(Value::Map(vec![
                kvs("kind", "text_px"),
                kvu("x", x),
                kvu("y", y),
                kvu("px_size", u64::from(px_size)),
                kvu("weight", w),
                kvu("family", f),
                kvu("color", u64::from(color)),
                kvs("text", text),
            ]));
        }
    }

    /// Low-level v6 `push_clip` command (`CMD_PUSH_CLIP = 13`).
    pub fn push_clip(&mut self, x: u64, y: u64, w: u64, h: u64, radius: u16) {
        let r = [x, y, w, h];
        if self.binary_mode {
            self.emit_bin(|b| push_rect_r(b, CMD_PUSH_CLIP, r, radius));
        } else {
            self.cmds
                .push(rect_map("push_clip", r, [kvu("radius", u64::from(radius))]));
        }
    }

    /// Low-level v6 `pop_clip` command (`CMD_POP_CLIP = 14`).
    pub fn pop_clip(&mut self) {
        if self.binary_mode {
            self.emit_bin(|b| b.push(CMD_POP_CLIP));
        } else {
            self.cmds.push(Value::Map(vec![kvs("kind", "pop_clip")]));
        }
    }

    /// Low-level v6 filled anti-aliased `circle` command (`CMD_CIRCLE = 15`).
    pub fn circle(&mut self, cx: u64, cy: u64, radius: u16, color: u32) {
        if radius == 0 {
            return;
        }
        if self.binary_mode {
            self.emit_bin(|b| {
                b.push(CMD_CIRCLE);
                push_xy(b, cx, cy);
                push_u16(b, radius);
                push_u32(b, color);
            });
        } else {
            self.cmds.push(Value::Map(vec![
                kvs("kind", "circle"),
                kvu("cx", cx),
                kvu("cy", cy),
                kvu("radius", u64::from(radius)),
                kvu("color", u64::from(color)),
            ]));
        }
    }

    /// Low-level v6 stroked anti-aliased `circle_stroke` command (`CMD_CIRCLE_STROKE = 16`).
    pub fn circle_stroke(&mut self, cx: u64, cy: u64, radius: u16, thickness: u8, color: u32) {
        if radius == 0 || thickness == 0 {
            return;
        }
        if self.binary_mode {
            self.emit_bin(|b| {
                b.push(CMD_CIRCLE_STROKE);
                push_xy(b, cx, cy);
                push_u16(b, radius);
                b.push(thickness);
                push_u32(b, color);
            });
        } else {
            self.cmds.push(Value::Map(vec![
                kvs("kind", "circle_stroke"),
                kvu("cx", cx),
                kvu("cy", cy),
                kvu("radius", u64::from(radius)),
                kvu("thickness", u64::from(thickness)),
                kvu("color", u64::from(color)),
            ]));
        }
    }

    /// Low-level v6 anti-aliased `line` command (`CMD_LINE = 18`).
    #[allow(clippy::too_many_arguments)]
    pub fn line(&mut self, x0: u64, y0: u64, x1: u64, y1: u64, thickness: u8, color: u32) {
        if thickness == 0 {
            return;
        }
        if self.binary_mode {
            self.emit_bin(|b| {
                b.push(CMD_LINE);
                push_xy(b, x0, y0);
                push_xy(b, x1, y1);
                b.push(thickness);
                push_u32(b, color);
            });
        } else {
            self.cmds.push(Value::Map(vec![
                kvs("kind", "line"),
                kvu("x0", x0),
                kvu("y0", y0),
                kvu("x1", x1),
                kvu("y1", y1),
                kvu("thickness", u64::from(thickness)),
                kvu("color", u64::from(color)),
            ]));
        }
    }

    /// Low-level v6 aligned & optionally ellipsized `text_v6` command (`CMD_TEXT_V6 = 19`).
    #[allow(clippy::too_many_arguments)]
    pub fn text_v6(
        &mut self,
        x: u64,
        y: u64,
        max_w: u16,
        px: u16,
        weight: u64,
        family: u64,
        align: u8,
        ellipsis: bool,
        color: u32,
        text: &str,
    ) {
        if text.is_empty() {
            return;
        }
        let (w, f, a) = (
            weight.min(WEIGHT_SEMIBOLD),
            family.min(FAMILY_MONO),
            align.min(TEXT_ALIGN_RIGHT),
        );
        let flags = if ellipsis { TEXT_FLAG_ELLIPSIS } else { 0 };
        if self.binary_mode {
            self.emit_bin(|b| {
                b.push(CMD_TEXT_V6);
                push_xy(b, x, y);
                push_u16(b, max_w);
                push_u16(b, px);
                b.extend_from_slice(&[w as u8, f as u8, a, flags]);
                push_u32(b, color);
                push_str(b, text);
            });
        } else {
            self.cmds.push(Value::Map(vec![
                kvs("kind", "text_v6"),
                kvu("x", x),
                kvu("y", y),
                kvu("max_w", u64::from(max_w)),
                kvu("px_size", u64::from(px)),
                kvu("weight", w),
                kvu("family", f),
                kvu("align", u64::from(a)),
                kvu("flags", u64::from(flags)),
                kvu("color", u64::from(color)),
                kvs("text", text),
            ]));
        }
    }

    /// Legacy crisp `text` command (13px regular sans).
    pub fn text(&mut self, x: u64, y: u64, color: u32, text: &str) {
        self.text_px(x, y, 13, WEIGHT_REGULAR, FAMILY_SANS, color, text);
    }

    /// Legacy crisp `text_mono` command (13px regular mono).
    pub fn text_mono(&mut self, x: u64, y: u64, color: u32, text: &str) {
        self.text_px(x, y, 13, WEIGHT_REGULAR, FAMILY_MONO, color, text);
    }

    /// Draws the clean Aurora Forge window background canvas.
    pub fn window_bg(&mut self, pal: &ThemePalette, w: u64, h: u64) {
        self.fill_rect(0, 0, w, h, pal.bg_window);
    }

    /// Draws a calm left sidebar with a 1px right divider.
    pub fn sidebar(&mut self, pal: &ThemePalette, w: u64, h: u64) {
        self.fill_rect(0, 0, w, h, pal.bg_sidebar);
        if w > 0 {
            self.fill_rect(w.saturating_sub(1), 0, 1, h, pal.border_subtle);
        }
    }

    /// Draws an interactive sidebar navigation row with icon, active accent pill, and semantic button node.
    #[allow(clippy::too_many_arguments)]
    pub fn sidebar_item(
        &mut self,
        id: u64,
        name: &str,
        icon_id: u16,
        label: &str,
        active: bool,
        x: u64,
        y: u64,
        w: u64,
        h: u64,
        pal: &ThemePalette,
    ) {
        if active {
            let active_bg = if pal.dark { pal.bg_hover } else { 0xFFD8_DCE4 };
            self.rounded_rect(x, y, w, h, 6, active_bg);
            self.rounded_rect(x + 2, y + h / 4, 3, h / 2, 1, pal.accent);
        }
        let fg = if active {
            pal.text_primary
        } else {
            pal.text_secondary
        };
        let icon_fg = if active && !pal.dark { pal.accent } else { fg };
        self.icon(x + 13, y + h.saturating_sub(16) / 2, 16, icon_id, icon_fg);
        let weight = if active {
            WEIGHT_MEDIUM
        } else {
            WEIGHT_REGULAR
        };
        self.text_px(
            x + 37,
            center_text_y(y, h, 13),
            13,
            weight,
            FAMILY_SANS,
            fg,
            label,
        );
        self.push_node(
            id,
            "button",
            name,
            label,
            "",
            false,
            (x, y, w, h),
            &["click"],
        );
    }

    /// Draws an elevated surface card with `radius` corners and a 1px subtle border.
    pub fn card(&mut self, pal: &ThemePalette, x: u64, y: u64, w: u64, h: u64, radius: u16) {
        self.rounded_rect(x, y, w, h, radius, pal.bg_surface);
        self.rounded_border(x, y, w, h, radius, 1, pal.border_subtle);
    }

    /// Draws a horizontal 1px hairline divider.
    pub fn divider(&mut self, pal: &ThemePalette, x: u64, y: u64, w: u64) {
        self.fill_rect(x, y, w, 1, pal.border_subtle);
    }

    /// Draws an interactive rounded button with `focused: false` by default.
    #[allow(clippy::too_many_arguments)]
    pub fn button(
        &mut self,
        id: u64,
        name: &str,
        label: &str,
        style: ButtonStyle,
        x: u64,
        y: u64,
        w: u64,
        h: u64,
        pal: &ThemePalette,
    ) {
        self.button_with_opts(
            id,
            name,
            label,
            style,
            x,
            y,
            w,
            h,
            pal,
            ButtonOpts::default(),
        );
    }

    /// Draws a disabled rounded button with muted visuals and semantic `actions: ["disabled"]`.
    #[allow(clippy::too_many_arguments)]
    pub fn button_disabled(
        &mut self,
        id: u64,
        name: &str,
        label: &str,
        style: ButtonStyle,
        x: u64,
        y: u64,
        w: u64,
        h: u64,
        pal: &ThemePalette,
    ) {
        let opts = ButtonOpts {
            focused: false,
            disabled: true,
        };
        self.button_with_opts(id, name, label, style, x, y, w, h, pal, opts);
    }

    /// Draws a rounded button with explicit focus/disabled options.
    #[allow(clippy::too_many_arguments)]
    pub fn button_with_opts(
        &mut self,
        id: u64,
        name: &str,
        label: &str,
        style: ButtonStyle,
        x: u64,
        y: u64,
        w: u64,
        h: u64,
        pal: &ThemePalette,
        opts: ButtonOpts,
    ) {
        let (bg, mut border, fg, weight) = button_colors(style, opts.disabled, pal);
        let focused = !opts.disabled && opts.focused;
        let thick = if focused {
            border = pal.accent;
            2
        } else {
            1
        };
        let radius = if style == ButtonStyle::ActivePill {
            (h / 2).min(10) as u16
        } else if h <= 24 {
            4
        } else {
            6
        };
        self.rounded_rect(x, y, w, h, radius, bg);
        self.rounded_border(x, y, w, h, radius, thick, border);
        let px: u16 = if h <= 24 { 12 } else { 13 };
        let tx = x + w.saturating_sub(text_width(label, px, weight)) / 2;
        self.text_px(
            tx.max(x + 6),
            center_text_y(y, h, px),
            px,
            weight,
            FAMILY_SANS,
            fg,
            label,
        );
        let acts: &[&str] = if opts.disabled {
            &["disabled"]
        } else {
            &["click"]
        };
        self.push_node(id, "button", name, label, "", focused, (x, y, w, h), acts);
    }

    /// Draws an icon-only rounded button and registers its semantic `"button"` node.
    #[allow(clippy::too_many_arguments)]
    pub fn icon_button(
        &mut self,
        id: u64,
        name: &str,
        label: &str,
        icon_id: u16,
        active: bool,
        x: u64,
        y: u64,
        w: u64,
        h: u64,
        pal: &ThemePalette,
    ) {
        let (bg, fg) = if active {
            (pal.accent_soft, pal.accent)
        } else {
            (pal.bg_elevated, pal.text_primary)
        };
        self.rounded_rect(x, y, w, h, 6, bg);
        self.rounded_border(x, y, w, h, 6, 1, pal.border_subtle);
        let sz = h.min(w).saturating_sub(10).clamp(12, 20) as u16;
        let (ix, iy) = (
            x + w.saturating_sub(u64::from(sz)) / 2,
            y + h.saturating_sub(u64::from(sz)) / 2,
        );
        self.icon(ix, iy, sz, icon_id, fg);
        self.push_node(
            id,
            "button",
            name,
            label,
            "",
            false,
            (x, y, w, h),
            &["click"],
        );
    }

    /// Draws a legacy v5 rounded text input field and registers its semantic `"text_input"` node.
    #[allow(clippy::too_many_arguments)]
    pub fn input_field(
        &mut self,
        id: u64,
        name: &str,
        value: &str,
        placeholder: &str,
        focused: bool,
        masked: bool,
        x: u64,
        y: u64,
        w: u64,
        h: u64,
        pal: &ThemePalette,
    ) {
        self.rounded_rect(x, y, w, h, 6, pal.bg_input);
        let (border, thick) = if focused {
            (pal.accent, 2)
        } else {
            (pal.border_subtle, 1)
        };
        self.rounded_border(x, y, w, h, 6, thick, border);
        let mut display = if value.is_empty() {
            String::from(placeholder)
        } else if masked {
            value.chars().map(|_| '*').collect()
        } else {
            String::from(value)
        };
        if !value.is_empty() && focused {
            display.push('|');
        }
        let fg = if value.is_empty() {
            pal.text_muted
        } else {
            pal.text_primary
        };
        self.text_px(
            x + 12,
            center_text_y(y, h, 13),
            13,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            fg,
            &display,
        );
        self.push_node(
            id,
            "text_input",
            name,
            &display,
            value,
            focused,
            (x, y, w, h),
            &["focus", "click", "set_value", "submit"],
        );
    }

    /// Draws a soft semantic status pill badge (non-interactive).
    #[allow(clippy::too_many_arguments)]
    pub fn badge(
        &mut self,
        label: &str,
        tone: BadgeTone,
        x: u64,
        y: u64,
        w: u64,
        h: u64,
        pal: &ThemePalette,
    ) {
        let (bg, fg) = match tone {
            BadgeTone::Accent => (pal.accent_soft, pal.accent),
            BadgeTone::Success => (pal.success_soft, pal.success),
            BadgeTone::Warning => (pal.warning_soft, pal.warning),
            BadgeTone::Danger => (pal.danger_soft, pal.danger),
            BadgeTone::Info => (pal.info_soft, pal.info),
            BadgeTone::Neutral => (pal.bg_row_alt, pal.text_muted),
        };
        self.rounded_rect(x, y, w, h, (h / 2).min(12) as u16, bg);
        let tx = x + w.saturating_sub(text_width(label, 11, WEIGHT_MEDIUM)) / 2;
        self.text_px(
            tx.max(x + 6),
            center_text_y(y, h, 11),
            11,
            WEIGHT_MEDIUM,
            FAMILY_SANS,
            fg,
            label,
        );
    }

    /// Draws a rounded progress bar (`pct` clamped to `0..=100`).
    pub fn progress_bar(&mut self, pct: u8, x: u64, y: u64, w: u64, h: u64, pal: &ThemePalette) {
        let r = (h / 2).min(8) as u16;
        self.rounded_rect(x, y, w, h, r, pal.bg_elevated);
        let fill_w = w.saturating_mul(u64::from(pct.min(100))) / 100;
        if fill_w > 0 {
            self.rounded_rect(x, y, fill_w.max(h.min(w)), h, r, pal.accent);
        }
    }
}

const fn button_colors(
    style: ButtonStyle,
    disabled: bool,
    pal: &ThemePalette,
) -> (u32, u32, u32, u64) {
    let b = pal.border_subtle;
    if disabled {
        return (pal.bg_row_alt, b, pal.text_muted, WEIGHT_REGULAR);
    }
    match style {
        ButtonStyle::Primary => (pal.accent, pal.accent, pal.text_on_accent, WEIGHT_MEDIUM),
        ButtonStyle::Secondary => (pal.bg_elevated, b, pal.text_primary, WEIGHT_MEDIUM),
        ButtonStyle::Ghost => (pal.bg_row_alt, b, pal.text_secondary, WEIGHT_MEDIUM),
        ButtonStyle::ActivePill => (pal.accent_soft, b, pal.text_primary, WEIGHT_BOLD),
        ButtonStyle::Success => (pal.success_soft, b, pal.success, WEIGHT_MEDIUM),
        ButtonStyle::Warning => (pal.warning_soft, b, pal.warning, WEIGHT_MEDIUM),
        ButtonStyle::Danger => (pal.danger_soft, b, pal.danger, WEIGHT_MEDIUM),
    }
}

/// Builds a v6 `ui.set_scene` [`CallRequest`] using the compact binary `scene_bin` fast-path.
pub fn set_scene_binary_request(
    window_id: u64,
    nodes: Vec<Value>,
    scene_bin: Vec<u8>,
) -> CallRequest {
    CallRequest {
        service: String::from("ui"),
        action: String::from("set_scene"),
        resource: String::from("service:ui"),
        args: vec![
            kvu("window_id", window_id),
            kv("nodes", Value::List(nodes)),
            kv("scene_bin", Value::Bytes(scene_bin)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

/// Encodes a slice of legacy `Value::Map` scene commands into the compact wire v6 `scene_bin`
/// byte layout (`[cmd_count: u32 LE][cmd_0]...[cmd_n]`).
pub fn encode_cmds_to_binary(cmds: &[Value]) -> Vec<u8> {
    let mut sb = SceneBuilder::new_binary();
    for cmd in cmds {
        let Some(kind) = cmd.get("kind").and_then(Value::as_str) else {
            continue;
        };
        let u = |k: &str| cmd.get(k).and_then(Value::as_u64).unwrap_or(0);
        let u16f = |k: &str| u(k) as u16;
        let u32f = |k: &str| u(k) as u32;
        let s = |k: &str| cmd.get(k).and_then(Value::as_str).unwrap_or("");
        let (x, y, w, h) = (u("x"), u("y"), u("w"), u("h"));
        let col = u32f("color");
        match kind {
            "fill_rect" => sb.fill_rect(x, y, w, h, col),
            "border" => sb.border(x, y, w, h, col),
            "text" | "text_mono" => sb.emit_bin(|b| {
                b.push(if kind == "text" {
                    CMD_TEXT
                } else {
                    CMD_TEXT_MONO
                });
                push_xy(b, x, y);
                push_u32(b, col);
                push_str(b, s("text"));
            }),
            "text_scaled" => sb.emit_bin(|b| {
                b.push(CMD_TEXT_SCALED);
                push_xy(b, x, y);
                push_u32(b, col);
                b.push(u("scale").clamp(1, 3) as u8);
                push_str(b, s("text"));
            }),
            "image" => {
                if let Some(Value::Bytes(raw)) = cmd.get("argb") {
                    sb.image_bytes(x, y, w, h, raw.clone());
                }
            }
            "rounded_rect" => sb.rounded_rect(x, y, w, h, u16f("radius"), col),
            "rounded_border" => {
                let t = u("thickness").max(1) as u8;
                sb.rounded_border(x, y, w, h, u16f("radius"), t, col);
            }
            "gradient" => {
                let (c0, c1) = (u32f("c0"), u32f("c1"));
                sb.gradient(x, y, w, h, u16f("radius"), u("dir"), c0, c1);
            }
            "shadow" => sb.shadow(x, y, w, h, u16f("radius"), u("elevation")),
            "icon" => sb.icon(x, y, u16f("size"), u16f("icon_id"), col),
            "text_px" => sb.text_px(
                x,
                y,
                u16f("px_size"),
                u("weight"),
                u("family"),
                col,
                s("text"),
            ),
            "push_clip" => sb.push_clip(x, y, w, h, u16f("radius")),
            "pop_clip" => sb.pop_clip(),
            "circle" => sb.circle(u("cx"), u("cy"), u16f("radius"), col),
            "circle_stroke" => {
                let t = u("thickness").max(1) as u8;
                sb.circle_stroke(u("cx"), u("cy"), u16f("radius"), t, col);
            }
            "line" => {
                let t = u("thickness").max(1) as u8;
                sb.line(u("x0"), u("y0"), u("x1"), u("y1"), t, col);
            }
            "text_v6" => {
                let ellip = (u("flags") as u8 & TEXT_FLAG_ELLIPSIS) != 0;
                let (mw, px, a) = (u16f("max_w"), u16f("px_size"), u("align") as u8);
                sb.text_v6(
                    x,
                    y,
                    mw,
                    px,
                    u("weight"),
                    u("family"),
                    a,
                    ellip,
                    col,
                    s("text"),
                );
            }
            _ => {}
        }
    }
    sb.bin_buf[..4].copy_from_slice(&sb.bin_cmd_count.to_le_bytes());
    sb.bin_buf
}

#[inline]
fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_le_bytes());
}

#[inline]
fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

#[inline]
fn push_xy(out: &mut Vec<u8>, x: u64, y: u64) {
    out.extend_from_slice(&(x.min(i32::MAX as u64) as i32).to_le_bytes());
    out.extend_from_slice(&(y.min(i32::MAX as u64) as i32).to_le_bytes());
}

fn push_rect(out: &mut Vec<u8>, tag: u8, r: [u64; 4]) {
    out.push(tag);
    push_xy(out, r[0], r[1]);
    push_u32(out, r[2].min(u64::from(u32::MAX)) as u32);
    push_u32(out, r[3].min(u64::from(u32::MAX)) as u32);
}

fn push_rect_r(out: &mut Vec<u8>, tag: u8, r: [u64; 4], radius: u16) {
    push_rect(out, tag, r);
    push_u16(out, radius);
}

fn push_str(out: &mut Vec<u8>, text: &str) {
    let mut end = text.len().min(MAX_SCENE_STR_BYTES);
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let slice = &text.as_bytes()[..end];
    push_u16(out, slice.len() as u16);
    out.extend_from_slice(slice);
}

/// Computes the vertical top `y` to center `px_size` text inside a box `[y, y + h)`.
pub const fn center_text_y(y: u64, h: u64, px_size: u16) -> u64 {
    let px = px_size as u64;
    if h <= px { y } else { y + (h - px) / 2 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui_kit::tokens::icon;

    #[test]
    fn scene_builder_v5_backwards_compat_and_focus_grammar() {
        let pal = ThemePalette::dark();
        let mut sb = SceneBuilder::new();
        sb.window_bg(&pal, 800, 600);
        sb.sidebar(&pal, 180, 600);
        sb.sidebar_item(
            10,
            "nav",
            icon::SETTINGS,
            "App",
            true,
            12,
            16,
            156,
            34,
            &pal,
        );
        sb.card(&pal, 196, 16, 588, 220, 12);
        sb.button(
            11,
            "ok",
            "OK",
            ButtonStyle::Primary,
            212,
            180,
            100,
            32,
            &pal,
        );
        sb.button_disabled(
            12,
            "dis",
            "Off",
            ButtonStyle::Primary,
            320,
            180,
            90,
            32,
            &pal,
        );
        sb.input_field(13, "q", "hi", "Find", true, false, 212, 120, 260, 34, &pal);
        sb.badge("Active", BadgeTone::Success, 420, 186, 72, 22, &pal);
        sb.progress_bar(64, 212, 80, 260, 8, &pal);
        let (nodes, cmds) = sb.finish("Test App", 800, 600);
        assert_eq!(nodes.len(), 5);
        assert_eq!(
            nodes[2].get("focused").and_then(Value::as_bool),
            Some(false)
        );
        let has = |k| {
            cmds.iter()
                .any(|c| c.get("kind").and_then(Value::as_str) == Some(k))
        };
        assert!(has("icon") && has("text_px") && has("rounded_rect"));
    }

    #[test]
    fn scene_bin_binary_mode_is_bit_identical_to_legacy_and_decodes_all_v6_opcodes() {
        let mut legacy = SceneBuilder::new();
        let mut binary = SceneBuilder::new_binary();
        for sb in [&mut legacy, &mut binary] {
            sb.fill_rect(1, 2, 100, 50, 0xFF11_2233);
            sb.border(3, 4, 80, 40, 0xFF44_5566);
            sb.image(5, 6, 2, 1, &[0xFFAA_BBCC, 0xFFDD_EEFF]);
            sb.rounded_rect(10, 20, 120, 48, 12, 0xFF2C_2C32);
            sb.rounded_border(10, 20, 120, 48, 12, 2, 0xFF38_3840);
            sb.gradient(
                0,
                0,
                300,
                100,
                8,
                GRADIENT_DIAGONAL,
                0xFF10_1010,
                0xFF20_2020,
            );
            sb.shadow(8, 8, 200, 120, 16, SHADOW_FLOATING);
            sb.icon(16, 16, 18, icon::WIFI_4, 0xFFF4_F4F6);
            sb.text_px(
                20,
                30,
                14,
                WEIGHT_SEMIBOLD,
                FAMILY_SANS,
                0xFFF4_F4F6,
                "SemiBold",
            );
            sb.push_clip(4, 4, 240, 180, 8);
            sb.circle(50, 60, 9, 0xFFFF_FFFF);
            sb.circle_stroke(80, 60, 8, 2, 0xFF35_84E4);
            sb.line(10, 90, 210, 90, 2, 0xFF57_E389);
            sb.text_v6(
                12,
                100,
                140,
                13,
                WEIGHT_SEMIBOLD,
                FAMILY_MONO,
                TEXT_ALIGN_CENTER,
                true,
                0xFFC0_CAF5,
                "Hi",
            );
            sb.pop_clip();
        }
        assert!(binary.is_binary() && binary.cmds.is_empty());
        assert_eq!((binary.cmd_count(), legacy.cmd_count()), (15, 15));

        let (nodes_a, bin_a) = legacy.finish_binary("Bin", 800, 600);
        let (nodes_b, bin_b) = binary.finish_binary("Bin", 800, 600);
        assert_eq!((nodes_a, bin_a), (nodes_b.clone(), bin_b.clone()));

        let count = u32::from_le_bytes(bin_b[0..4].try_into().unwrap());
        assert_eq!(count, 15);
        let (mut pos, mut tags) = (4usize, Vec::new());
        let r16 = |b: &[u8], p: &mut usize| {
            let v = u16::from_le_bytes(b[*p..*p + 2].try_into().unwrap());
            *p += 2;
            v
        };
        let r32 = |b: &[u8], p: &mut usize| {
            let v = u32::from_le_bytes(b[*p..*p + 4].try_into().unwrap());
            *p += 4;
            v
        };
        for _ in 0..count {
            let tag = bin_b[pos];
            pos += 1;
            tags.push(tag);
            match tag {
                CMD_FILL_RECT | CMD_BORDER => pos += 20,
                CMD_IMAGE => {
                    pos += 16;
                    let blen = r32(&bin_b, &mut pos) as usize;
                    assert_eq!(blen, 8);
                    pos += blen;
                }
                CMD_ROUNDED_RECT => pos += 22,
                CMD_ROUNDED_BORDER => pos += 23,
                CMD_GRADIENT => pos += 27,
                CMD_SHADOW => pos += 19,
                CMD_ICON => pos += 16,
                CMD_TEXT_PX => {
                    pos += 8;
                    assert_eq!(r16(&bin_b, &mut pos), 14);
                    assert_eq!(
                        &bin_b[pos..pos + 2],
                        &[WEIGHT_SEMIBOLD as u8, FAMILY_SANS as u8]
                    );
                    pos += 2;
                    assert_eq!(r32(&bin_b, &mut pos), 0xFFF4_F4F6);
                    let slen = r16(&bin_b, &mut pos) as usize;
                    assert_eq!(&bin_b[pos..pos + slen], b"SemiBold");
                    pos += slen;
                }
                CMD_PUSH_CLIP => pos += 18,
                CMD_POP_CLIP => {}
                CMD_CIRCLE => pos += 14,
                CMD_CIRCLE_STROKE => pos += 15,
                CMD_LINE => pos += 21,
                CMD_TEXT_V6 => {
                    pos += 8;
                    assert_eq!((r16(&bin_b, &mut pos), r16(&bin_b, &mut pos)), (140, 13));
                    assert_eq!(
                        &bin_b[pos..pos + 4],
                        &[3, 1, TEXT_ALIGN_CENTER, TEXT_FLAG_ELLIPSIS]
                    );
                    pos += 4;
                    assert_eq!(r32(&bin_b, &mut pos), 0xFFC0_CAF5);
                    let slen = r16(&bin_b, &mut pos) as usize;
                    assert_eq!(&bin_b[pos..pos + slen], b"Hi");
                    pos += slen;
                }
                other => panic!("unexpected opcode {other}"),
            }
        }
        assert_eq!(pos, bin_b.len());
        assert_eq!(tags, [1, 2, 4, 7, 8, 9, 10, 11, 12, 13, 15, 16, 18, 19, 14]);

        // Also verify legacy opcodes 3 (text), 5 (text_scaled), and 6 (text_mono) encode cleanly.
        let mk = |k, t, extra: Option<(&str, u64)>| {
            let mut m = vec![
                kvs("kind", k),
                kvu("x", 1),
                kvu("y", 2),
                kvu("color", 3),
                kvs("text", t),
            ];
            if let Some((ek, ev)) = extra {
                m.push(kvu(ek, ev));
            }
            Value::Map(m)
        };
        let enc = encode_cmds_to_binary(&[
            mk("text", "a", None),
            mk("text_scaled", "b", Some(("scale", 2))),
            mk("text_mono", "c", None),
        ]);
        assert_eq!(u32::from_le_bytes(enc[0..4].try_into().unwrap()), 3);
        assert_eq!(
            (enc[4], enc[20], enc[37]),
            (CMD_TEXT, CMD_TEXT_SCALED, CMD_TEXT_MONO)
        );

        let req = set_scene_binary_request(7, nodes_b, bin_b.clone());
        assert_eq!(req.arg("window_id").and_then(Value::as_u64), Some(7));
        assert!(matches!(req.arg("scene_bin"), Some(Value::Bytes(b)) if b == &bin_b));
    }
}
