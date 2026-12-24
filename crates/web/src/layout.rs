// SPDX-License-Identifier: Apache-2.0
//! Deterministic block/inline flow layout engine and display-list builder.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::css::{
    AlignItems, ComputedStyle, DisplayMode, Edges, FlexDirection, GridTrack, JustifyContent, Rgba,
    StyleSheet, compute_style,
};
use crate::dom::{Dom, NodeId, NodeKind};
use crate::image::DecodedImage;
use crate::svg::svg_node_src;
use crate::url::resolve_url;

/// Character cell width in pixels (matching `crates/ui::font::GLYPH_WIDTH`).
pub const CHAR_WIDTH: u32 = 8;
/// Line height in pixels (matching `crates/ui::font::GLYPH_HEIGHT`).
pub const LINE_HEIGHT: u32 = 16;

const FOCUS_RING_COLOR: Rgba = Rgba::rgb(0, 120, 215);
const DEFAULT_TEXT_COLOR: Rgba = Rgba::rgb(24, 24, 24);
const PLACEHOLDER_COLOR: Rgba = Rgba::rgb(130, 130, 130);
const DEFAULT_IMG_WIDTH: u32 = 64;
const DEFAULT_IMG_HEIGHT: u32 = 48;

/// Laid-out bounding box and resolved visual properties for a DOM element.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayoutBox {
    pub node_id: NodeId,
    pub x: i32,
    pub y: i32,
    pub w: u32,
    pub h: u32,
    pub margin: Edges,
    pub padding: Edges,
    pub bg_color: Option<Rgba>,
    pub fg_color: Rgba,
    pub border_color: Option<Rgba>,
}

/// Painter's-order rendering command emitted by [`compute_layout`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DrawCmd {
    FillRect {
        x: i32,
        y: i32,
        w: u32,
        h: u32,
        color: Rgba,
    },
    DrawBorder {
        x: i32,
        y: i32,
        w: u32,
        h: u32,
        color: Rgba,
    },
    DrawText {
        x: i32,
        y: i32,
        color: Rgba,
        text: String,
    },
    DrawTextScaled {
        x: i32,
        y: i32,
        color: Rgba,
        scale: u8,
        text: String,
    },
    DrawImage {
        x: i32,
        y: i32,
        w: u32,
        h: u32,
        src: String,
    },
}

/// Complete layout boxes, painter's-order display list, and document content height.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LayoutResult {
    pub boxes: Vec<LayoutBox>,
    pub display_list: Vec<DrawCmd>,
    pub content_height: u32,
}

impl LayoutResult {
    /// Looks up the laid-out box for `node_id`, if visible.
    pub fn box_for_node(&self, node_id: NodeId) -> Option<&LayoutBox> {
        self.boxes.iter().find(|b| b.node_id == node_id)
    }
}

/// Computes block/inline layout and emits a deterministic display list.
pub fn compute_layout(
    dom: &Dom,
    sheet: &StyleSheet,
    base_url: &str,
    images: &BTreeMap<String, DecodedImage>,
    focused_node: Option<NodeId>,
    viewport_w: u32,
    viewport_h: u32,
) -> LayoutResult {
    let mut ctx = LayoutCtx {
        dom,
        sheet,
        base_url,
        images,
        focused_node,
        viewport_w: viewport_w.max(CHAR_WIDTH),
        viewport_h,
        result: LayoutResult {
            boxes: Vec::new(),
            display_list: Vec::new(),
            content_height: 0,
        },
    };

    // Reserve viewport background fill at index 0.
    ctx.result.display_list.push(DrawCmd::FillRect {
        x: 0,
        y: 0,
        w: ctx.viewport_w,
        h: viewport_h,
        color: Rgba::rgb(255, 255, 255),
    });

    let mut cursor_y = 0i32;
    if let Some(root) = dom.get(Dom::ROOT_ID) {
        let mut inline = InlineCursor::new(0, 0, ctx.viewport_w);
        for &child in &root.children {
            ctx.layout_child_in_flow(
                child,
                0,
                ctx.viewport_w,
                DEFAULT_TEXT_COLOR,
                &mut inline,
                &mut cursor_y,
            );
        }
        inline.flush(&mut cursor_y);
    }

    ctx.result.content_height = ctx.result.content_height.max(cursor_y.max(0) as u32);
    let bg_h = ctx.result.content_height.max(viewport_h);
    if let Some(DrawCmd::FillRect { h, .. }) = ctx.result.display_list.get_mut(0) {
        *h = bg_h;
    }

    ctx.result
}

struct InlineCursor {
    left_x: i32,
    x: i32,
    y: i32,
    avail_w: u32,
    has_content: bool,
}

impl InlineCursor {
    fn new(left_x: i32, y: i32, avail_w: u32) -> Self {
        Self {
            left_x,
            x: left_x,
            y,
            avail_w: avail_w.max(CHAR_WIDTH),
            has_content: false,
        }
    }

    fn flush(&mut self, block_y: &mut i32) {
        if self.has_content {
            *block_y = (*block_y).max(self.y + LINE_HEIGHT as i32);
            self.y = *block_y;
            self.x = self.left_x;
            self.has_content = false;
        }
    }

    fn sync_to_block(&mut self, block_y: i32) {
        self.y = block_y;
        self.x = self.left_x;
        self.has_content = false;
    }

    fn line_break(&mut self, block_y: &mut i32) {
        self.y += LINE_HEIGHT as i32;
        self.x = self.left_x;
        self.has_content = false;
        *block_y = (*block_y).max(self.y);
    }
}

struct LayoutCtx<'a> {
    dom: &'a Dom,
    sheet: &'a StyleSheet,
    base_url: &'a str,
    images: &'a BTreeMap<String, DecodedImage>,
    focused_node: Option<NodeId>,
    viewport_w: u32,
    viewport_h: u32,
    result: LayoutResult,
}

impl<'a> LayoutCtx<'a> {
    fn layout_child_in_flow(
        &mut self,
        node_id: NodeId,
        container_x: i32,
        avail_w: u32,
        parent_color: Rgba,
        inline: &mut InlineCursor,
        block_y: &mut i32,
    ) {
        let Some(node) = self.dom.get(node_id) else {
            return;
        };
        match &node.kind {
            NodeKind::Document => {
                for &child in &node.children {
                    self.layout_child_in_flow(
                        child,
                        container_x,
                        avail_w,
                        parent_color,
                        inline,
                        block_y,
                    );
                }
            }
            NodeKind::Text(raw_text) => {
                let text = collapse_inline_text(raw_text, !inline.has_content);
                if !text.is_empty() {
                    self.emit_wrapped_text(&text, parent_color, inline);
                }
            }
            NodeKind::Element(el) => {
                if el.tag == "html" {
                    for &child in &node.children {
                        self.layout_child_in_flow(
                            child,
                            container_x,
                            avail_w,
                            parent_color,
                            inline,
                            block_y,
                        );
                    }
                    return;
                }
                if el.tag == "br" {
                    inline.line_break(block_y);
                    return;
                }

                let style = compute_style(self.dom, node_id, self.sheet, parent_color);
                if style.display == DisplayMode::None {
                    return;
                }

                if style.display == DisplayMode::Inline {
                    self.layout_inline_element(node_id, &style, inline);
                } else {
                    inline.flush(block_y);
                    let next_y = self.layout_block_element(
                        node_id,
                        &el.tag,
                        &style,
                        container_x,
                        *block_y,
                        avail_w,
                    );
                    *block_y = next_y;
                    inline.sync_to_block(*block_y);
                }
            }
        }
    }

    fn layout_inline_element(
        &mut self,
        node_id: NodeId,
        style: &ComputedStyle,
        inline: &mut InlineCursor,
    ) {
        let Some(node) = self.dom.get(node_id) else {
            return;
        };

        let start_x = inline.x;
        let start_y = inline.y;
        let box_idx = self.result.boxes.len();
        let is_focused = self.focused_node == Some(node_id);
        let border = if is_focused {
            Some(FOCUS_RING_COLOR)
        } else {
            style.border_color
        };

        self.result.boxes.push(LayoutBox {
            node_id,
            x: start_x,
            y: start_y,
            w: 0,
            h: LINE_HEIGHT,
            margin: style.margin,
            padding: style.padding,
            bg_color: style.bg_color,
            fg_color: style.color,
            border_color: border,
        });

        let bg_idx = style.bg_color.map(|color| {
            let idx = self.result.display_list.len();
            self.result.display_list.push(DrawCmd::FillRect {
                x: start_x,
                y: start_y,
                w: 0,
                h: LINE_HEIGHT,
                color,
            });
            idx
        });

        let border_idx = border.map(|color| {
            let idx = self.result.display_list.len();
            self.result.display_list.push(DrawCmd::DrawBorder {
                x: start_x,
                y: start_y,
                w: 0,
                h: LINE_HEIGHT,
                color,
            });
            idx
        });

        for &child in &node.children {
            let Some(child_node) = self.dom.get(child) else {
                continue;
            };
            match &child_node.kind {
                NodeKind::Text(raw_text) => {
                    let text = collapse_inline_text(raw_text, !inline.has_content);
                    if !text.is_empty() {
                        self.emit_wrapped_text(&text, style.color, inline);
                    }
                }
                NodeKind::Element(el) => {
                    if el.tag == "br" {
                        inline.y += LINE_HEIGHT as i32;
                        inline.x = inline.left_x;
                        inline.has_content = false;
                    } else {
                        let child_style = compute_style(self.dom, child, self.sheet, style.color);
                        if child_style.display != DisplayMode::None {
                            self.layout_inline_element(child, &child_style, inline);
                        }
                    }
                }
                NodeKind::Document => {}
            }
        }

        let (box_w, box_h) = if inline.y == start_y {
            let w = (inline.x - start_x).max(0) as u32;
            (
                style.width.unwrap_or(w),
                style.height.unwrap_or(LINE_HEIGHT),
            )
        } else {
            let h = ((inline.y - start_y).max(0) as u32) + LINE_HEIGHT;
            (
                style.width.unwrap_or(inline.avail_w),
                style.height.unwrap_or(h),
            )
        };

        self.result.boxes[box_idx].w = box_w;
        self.result.boxes[box_idx].h = box_h;

        if let Some(idx) = bg_idx
            && let DrawCmd::FillRect { w, h, .. } = &mut self.result.display_list[idx]
        {
            *w = box_w;
            *h = box_h;
        }
        if let Some(idx) = border_idx
            && let DrawCmd::DrawBorder { w, h, .. } = &mut self.result.display_list[idx]
        {
            *w = box_w;
            *h = box_h;
        }

        let bottom = (start_y + box_h as i32).max(0) as u32;
        self.result.content_height = self.result.content_height.max(bottom);
    }

    fn layout_block_element(
        &mut self,
        node_id: NodeId,
        tag: &str,
        style: &ComputedStyle,
        container_x: i32,
        cursor_y: i32,
        avail_w: u32,
    ) -> i32 {
        match tag {
            "img" => self.layout_img(node_id, style, container_x, cursor_y),
            "svg" => self.layout_svg(node_id, style, container_x, cursor_y),
            "hr" => self.layout_hr(node_id, style, container_x, cursor_y, avail_w),
            "button" => self.layout_button(node_id, style, container_x, cursor_y, avail_w),
            "input" | "textarea" => {
                self.layout_input(node_id, tag, style, container_x, cursor_y, avail_w)
            }
            "select" => self.layout_select(node_id, style, container_x, cursor_y, avail_w),
            "table" => self.layout_table(node_id, style, container_x, cursor_y, avail_w),
            "pre" => self.layout_pre(node_id, style, container_x, cursor_y, avail_w),
            _ if style.display == DisplayMode::Flex => {
                self.layout_flex_container(node_id, style, container_x, cursor_y, avail_w)
            }
            _ if style.display == DisplayMode::Grid => {
                self.layout_grid_container(node_id, style, container_x, cursor_y, avail_w)
            }
            _ => self.layout_block_container(node_id, tag, style, container_x, cursor_y, avail_w),
        }
    }

    fn layout_svg(
        &mut self,
        node_id: NodeId,
        style: &ComputedStyle,
        container_x: i32,
        cursor_y: i32,
    ) -> i32 {
        let src = svg_node_src(node_id);
        let decoded = self.images.get(&src);
        let svg_w = style
            .width
            .or_else(|| parse_u32_attr(self.dom, node_id, "width"))
            .or_else(|| decoded.map(|i| i.width))
            .unwrap_or(DEFAULT_IMG_WIDTH);
        let svg_h = style
            .height
            .or_else(|| parse_u32_attr(self.dom, node_id, "height"))
            .or_else(|| decoded.map(|i| i.height))
            .unwrap_or(DEFAULT_IMG_HEIGHT);

        let pad_h = nonneg_u32(style.padding.left) + nonneg_u32(style.padding.right);
        let pad_v = nonneg_u32(style.padding.top) + nonneg_u32(style.padding.bottom);
        let box_x = container_x + style.margin.left;
        let box_y = cursor_y + style.margin.top;
        let box_w = svg_w + pad_h;
        let box_h = svg_h + pad_v;

        self.result.boxes.push(LayoutBox {
            node_id,
            x: box_x,
            y: box_y,
            w: box_w,
            h: box_h,
            margin: style.margin,
            padding: style.padding,
            bg_color: style.bg_color,
            fg_color: style.color,
            border_color: style.border_color,
        });

        if let Some(bg) = style.bg_color {
            self.result.display_list.push(DrawCmd::FillRect {
                x: box_x,
                y: box_y,
                w: box_w,
                h: box_h,
                color: bg,
            });
        }
        self.result.display_list.push(DrawCmd::DrawImage {
            x: box_x + style.padding.left,
            y: box_y + style.padding.top,
            w: svg_w,
            h: svg_h,
            src,
        });
        if let Some(border) = style.border_color {
            self.result.display_list.push(DrawCmd::DrawBorder {
                x: box_x,
                y: box_y,
                w: box_w,
                h: box_h,
                color: border,
            });
        }

        let next_y = box_y + box_h as i32 + style.margin.bottom;
        self.result.content_height = self.result.content_height.max(next_y.max(0) as u32);
        next_y
    }

    fn layout_flex_container(
        &mut self,
        node_id: NodeId,
        style: &ComputedStyle,
        container_x: i32,
        cursor_y: i32,
        avail_w: u32,
    ) -> i32 {
        let horiz_margin = nonneg_u32(style.margin.left) + nonneg_u32(style.margin.right);
        let pad_h = nonneg_u32(style.padding.left) + nonneg_u32(style.padding.right);
        let pad_v = nonneg_u32(style.padding.top) + nonneg_u32(style.padding.bottom);

        let box_x = container_x + style.margin.left;
        let box_y = cursor_y + style.margin.top;
        let box_w = style
            .width
            .unwrap_or_else(|| avail_w.saturating_sub(horiz_margin));

        let box_idx = self.result.boxes.len();
        self.result.boxes.push(LayoutBox {
            node_id,
            x: box_x,
            y: box_y,
            w: box_w,
            h: style.height.unwrap_or(0),
            margin: style.margin,
            padding: style.padding,
            bg_color: style.bg_color,
            fg_color: style.color,
            border_color: style.border_color,
        });

        let bg_idx = style.bg_color.map(|color| {
            let idx = self.result.display_list.len();
            self.result.display_list.push(DrawCmd::FillRect {
                x: box_x,
                y: box_y,
                w: box_w,
                h: style.height.unwrap_or(0),
                color,
            });
            idx
        });

        let border_idx = style.border_color.map(|color| {
            let idx = self.result.display_list.len();
            self.result.display_list.push(DrawCmd::DrawBorder {
                x: box_x,
                y: box_y,
                w: box_w,
                h: style.height.unwrap_or(0),
                color,
            });
            idx
        });

        let inner_x = box_x + style.padding.left;
        let inner_y = box_y + style.padding.top;
        let inner_w = box_w.saturating_sub(pad_h).max(CHAR_WIDTH);

        let mut flex_items: Vec<NodeId> = Vec::new();
        if let Some(node) = self.dom.get(node_id) {
            for &child_id in &node.children {
                let Some(child) = self.dom.get(child_id) else {
                    continue;
                };
                match &child.kind {
                    NodeKind::Element(_) => {
                        let cstyle = compute_style(self.dom, child_id, self.sheet, style.color);
                        if cstyle.display != DisplayMode::None {
                            flex_items.push(child_id);
                        }
                    }
                    NodeKind::Text(t) if !t.trim().is_empty() => {
                        flex_items.push(child_id);
                    }
                    _ => {}
                }
            }
        }

        let item_count = flex_items.len();
        let gap = style.gap;
        let total_gaps = if item_count > 1 {
            gap.saturating_mul((item_count - 1) as u32)
        } else {
            0
        };

        let mut fragments: Vec<(LayoutResult, u32, u32)> = Vec::with_capacity(item_count);
        for &child_id in &flex_items {
            let item_avail_w = match style.flex_direction {
                FlexDirection::Row => {
                    let per_slot = inner_w
                        .saturating_sub(total_gaps)
                        .checked_div(item_count as u32)
                        .unwrap_or(inner_w)
                        .max(CHAR_WIDTH);
                    if let Some(NodeKind::Element(_)) = self.dom.get(child_id).map(|n| &n.kind) {
                        let cs = compute_style(self.dom, child_id, self.sheet, style.color);
                        cs.width.unwrap_or(per_slot).min(inner_w)
                    } else {
                        per_slot
                    }
                }
                FlexDirection::Column => inner_w,
            };

            let mut sub = LayoutCtx {
                dom: self.dom,
                sheet: self.sheet,
                base_url: self.base_url,
                images: self.images,
                focused_node: self.focused_node,
                viewport_w: item_avail_w,
                viewport_h: self.viewport_h,
                result: LayoutResult::default(),
            };
            let mut sub_y = 0i32;
            let mut sub_inline = InlineCursor::new(0, 0, item_avail_w);
            sub.layout_child_in_flow(
                child_id,
                0,
                item_avail_w,
                style.color,
                &mut sub_inline,
                &mut sub_y,
            );
            sub_inline.flush(&mut sub_y);
            let frag_h = sub.result.content_height.max(sub_y.max(0) as u32);
            let frag_w = sub
                .result
                .boxes
                .first()
                .map(|b| (b.x.max(0) as u32).saturating_add(b.w))
                .unwrap_or(item_avail_w);
            fragments.push((sub.result, frag_w, frag_h));
        }

        let content_h = match style.flex_direction {
            FlexDirection::Row => {
                let sum_w: u32 = fragments
                    .iter()
                    .map(|(_, w, _)| *w)
                    .fold(0u32, u32::saturating_add);
                let row_h = fragments.iter().map(|(_, _, h)| *h).max().unwrap_or(0);
                let total_used = sum_w.saturating_add(total_gaps);
                let free_w = inner_w.saturating_sub(total_used);

                let (mut cur_x, step_gap) = match style.justify_content {
                    JustifyContent::FlexStart => (inner_x, gap),
                    JustifyContent::Center => (inner_x + (free_w / 2) as i32, gap),
                    JustifyContent::FlexEnd => (inner_x + free_w as i32, gap),
                    JustifyContent::SpaceBetween => {
                        if item_count > 1 {
                            (inner_x, gap + free_w / ((item_count - 1) as u32))
                        } else {
                            (inner_x, gap)
                        }
                    }
                };

                for (frag, fw, fh) in fragments {
                    let dy = match style.align_items {
                        AlignItems::Stretch | AlignItems::FlexStart => inner_y,
                        AlignItems::Center => inner_y + (row_h.saturating_sub(fh) / 2) as i32,
                        AlignItems::FlexEnd => inner_y + row_h.saturating_sub(fh) as i32,
                    };
                    self.append_shifted_fragment(frag, cur_x, dy);
                    cur_x += fw as i32 + step_gap as i32;
                }
                row_h
            }
            FlexDirection::Column => {
                let mut cur_y = inner_y;
                for (idx, (frag, fw, fh)) in fragments.into_iter().enumerate() {
                    if idx > 0 {
                        cur_y += gap as i32;
                    }
                    let dx = match style.align_items {
                        AlignItems::Stretch | AlignItems::FlexStart => inner_x,
                        AlignItems::Center => inner_x + (inner_w.saturating_sub(fw) / 2) as i32,
                        AlignItems::FlexEnd => inner_x + inner_w.saturating_sub(fw) as i32,
                    };
                    self.append_shifted_fragment(frag, dx, cur_y);
                    cur_y += fh as i32;
                }
                (cur_y - inner_y).max(0) as u32
            }
        };

        let box_h = style.height.unwrap_or_else(|| content_h + pad_v);
        self.result.boxes[box_idx].h = box_h;
        if let Some(idx) = bg_idx
            && let DrawCmd::FillRect { h, .. } = &mut self.result.display_list[idx]
        {
            *h = box_h;
        }
        if let Some(idx) = border_idx
            && let DrawCmd::DrawBorder { h, .. } = &mut self.result.display_list[idx]
        {
            *h = box_h;
        }
        if self.dom.tag_name(node_id) == Some("blockquote") && box_h > 0 {
            self.result.display_list.push(DrawCmd::FillRect {
                x: box_x,
                y: box_y,
                w: 4,
                h: box_h,
                color: Rgba::rgb(59, 130, 246),
            });
        }

        let next_y = box_y + box_h as i32 + style.margin.bottom;
        self.result.content_height = self.result.content_height.max(next_y.max(0) as u32);
        next_y
    }

    fn layout_grid_container(
        &mut self,
        node_id: NodeId,
        style: &ComputedStyle,
        container_x: i32,
        cursor_y: i32,
        avail_w: u32,
    ) -> i32 {
        let horiz_margin = nonneg_u32(style.margin.left) + nonneg_u32(style.margin.right);
        let pad_h = nonneg_u32(style.padding.left) + nonneg_u32(style.padding.right);
        let pad_v = nonneg_u32(style.padding.top) + nonneg_u32(style.padding.bottom);

        let box_x = container_x + style.margin.left;
        let box_y = cursor_y + style.margin.top;
        let box_w = style
            .width
            .unwrap_or_else(|| avail_w.saturating_sub(horiz_margin));

        let box_idx = self.result.boxes.len();
        self.result.boxes.push(LayoutBox {
            node_id,
            x: box_x,
            y: box_y,
            w: box_w,
            h: style.height.unwrap_or(0),
            margin: style.margin,
            padding: style.padding,
            bg_color: style.bg_color,
            fg_color: style.color,
            border_color: style.border_color,
        });

        let bg_idx = style.bg_color.map(|color| {
            let idx = self.result.display_list.len();
            self.result.display_list.push(DrawCmd::FillRect {
                x: box_x,
                y: box_y,
                w: box_w,
                h: style.height.unwrap_or(0),
                color,
            });
            idx
        });

        let border_idx = style.border_color.map(|color| {
            let idx = self.result.display_list.len();
            self.result.display_list.push(DrawCmd::DrawBorder {
                x: box_x,
                y: box_y,
                w: box_w,
                h: style.height.unwrap_or(0),
                color,
            });
            idx
        });

        let inner_x = box_x + style.padding.left;
        let inner_y = box_y + style.padding.top;
        let inner_w = box_w.saturating_sub(pad_h).max(CHAR_WIDTH);

        let mut grid_items: Vec<NodeId> = Vec::new();
        if let Some(node) = self.dom.get(node_id) {
            for &child_id in &node.children {
                let Some(child) = self.dom.get(child_id) else {
                    continue;
                };
                match &child.kind {
                    NodeKind::Element(_) => {
                        let cstyle = compute_style(self.dom, child_id, self.sheet, style.color);
                        if cstyle.display != DisplayMode::None {
                            grid_items.push(child_id);
                        }
                    }
                    NodeKind::Text(t) if !t.trim().is_empty() => {
                        grid_items.push(child_id);
                    }
                    _ => {}
                }
            }
        }

        let tracks = if style.grid_columns.is_empty() {
            alloc::vec![GridTrack::Fr(1)]
        } else {
            style.grid_columns.clone()
        };
        let col_count = tracks.len().max(1);
        let gap = style.gap;
        let col_gaps = gap.saturating_mul((col_count.saturating_sub(1)) as u32);
        let fixed_sum: u32 = tracks
            .iter()
            .filter_map(|t| match *t {
                GridTrack::Px(px) => Some(px),
                GridTrack::Fr(_) => None,
            })
            .fold(0u32, u32::saturating_add);
        let fr_sum: u32 = tracks
            .iter()
            .filter_map(|t| match *t {
                GridTrack::Fr(f) => Some(f.max(1)),
                GridTrack::Px(_) => None,
            })
            .fold(0u32, u32::saturating_add);
        let rem_w = inner_w.saturating_sub(col_gaps.saturating_add(fixed_sum));
        let col_widths: Vec<u32> = tracks
            .iter()
            .map(|t| match *t {
                GridTrack::Px(px) => px.max(CHAR_WIDTH),
                GridTrack::Fr(f) => {
                    if fr_sum == 0 {
                        CHAR_WIDTH
                    } else {
                        ((rem_w as u64 * u64::from(f.max(1))) / u64::from(fr_sum))
                            .max(u64::from(CHAR_WIDTH)) as u32
                    }
                }
            })
            .collect();

        let mut col_x = Vec::with_capacity(col_count);
        let mut x_acc = inner_x;
        for &w in &col_widths {
            col_x.push(x_acc);
            x_acc += w as i32 + gap as i32;
        }

        let mut cur_y = inner_y;
        for row_items in grid_items.chunks(col_count) {
            let mut row_h = 0u32;
            let mut row_frags: Vec<(usize, LayoutResult)> = Vec::with_capacity(row_items.len());
            for (c_idx, &child_id) in row_items.iter().enumerate() {
                let cell_w = col_widths[c_idx];
                let mut sub = LayoutCtx {
                    dom: self.dom,
                    sheet: self.sheet,
                    base_url: self.base_url,
                    images: self.images,
                    focused_node: self.focused_node,
                    viewport_w: cell_w,
                    viewport_h: self.viewport_h,
                    result: LayoutResult::default(),
                };
                let mut sub_y = 0i32;
                let mut sub_inline = InlineCursor::new(0, 0, cell_w);
                sub.layout_child_in_flow(
                    child_id,
                    0,
                    cell_w,
                    style.color,
                    &mut sub_inline,
                    &mut sub_y,
                );
                sub_inline.flush(&mut sub_y);
                let fh = sub.result.content_height.max(sub_y.max(0) as u32);
                row_h = row_h.max(fh);
                row_frags.push((c_idx, sub.result));
            }
            for (c_idx, frag) in row_frags {
                self.append_shifted_fragment(frag, col_x[c_idx], cur_y);
            }
            cur_y += row_h as i32 + gap as i32;
        }

        let content_h = if grid_items.is_empty() {
            0
        } else {
            (cur_y - inner_y - gap as i32).max(0) as u32
        };
        let box_h = style.height.unwrap_or_else(|| content_h + pad_v);
        self.result.boxes[box_idx].h = box_h;
        if let Some(idx) = bg_idx
            && let DrawCmd::FillRect { h, .. } = &mut self.result.display_list[idx]
        {
            *h = box_h;
        }
        if let Some(idx) = border_idx
            && let DrawCmd::DrawBorder { h, .. } = &mut self.result.display_list[idx]
        {
            *h = box_h;
        }
        if self.dom.tag_name(node_id) == Some("blockquote") && box_h > 0 {
            self.result.display_list.push(DrawCmd::FillRect {
                x: box_x,
                y: box_y,
                w: 4,
                h: box_h,
                color: Rgba::rgb(59, 130, 246),
            });
        }

        let next_y = box_y + box_h as i32 + style.margin.bottom;
        self.result.content_height = self.result.content_height.max(next_y.max(0) as u32);
        next_y
    }

    fn append_shifted_fragment(&mut self, frag: LayoutResult, dx: i32, dy: i32) {
        for mut b in frag.boxes {
            b.x += dx;
            b.y += dy;
            let bottom = (b.y + b.h as i32).max(0) as u32;
            self.result.content_height = self.result.content_height.max(bottom);
            self.result.boxes.push(b);
        }
        for cmd in frag.display_list {
            let shifted = match cmd {
                DrawCmd::FillRect { x, y, w, h, color } => DrawCmd::FillRect {
                    x: x + dx,
                    y: y + dy,
                    w,
                    h,
                    color,
                },
                DrawCmd::DrawBorder { x, y, w, h, color } => DrawCmd::DrawBorder {
                    x: x + dx,
                    y: y + dy,
                    w,
                    h,
                    color,
                },
                DrawCmd::DrawText { x, y, color, text } => DrawCmd::DrawText {
                    x: x + dx,
                    y: y + dy,
                    color,
                    text,
                },
                DrawCmd::DrawTextScaled {
                    x,
                    y,
                    color,
                    scale,
                    text,
                } => DrawCmd::DrawTextScaled {
                    x: x + dx,
                    y: y + dy,
                    color,
                    scale,
                    text,
                },
                DrawCmd::DrawImage { x, y, w, h, src } => DrawCmd::DrawImage {
                    x: x + dx,
                    y: y + dy,
                    w,
                    h,
                    src,
                },
            };
            self.result.display_list.push(shifted);
        }
    }

    fn layout_img(
        &mut self,
        node_id: NodeId,
        style: &ComputedStyle,
        container_x: i32,
        cursor_y: i32,
    ) -> i32 {
        let raw_src = self.dom.attr(node_id, "src").unwrap_or("");
        let resolved = resolve_url(self.base_url, raw_src);
        let decoded = self
            .images
            .get(&resolved)
            .or_else(|| self.images.get(raw_src));

        let img_w = style
            .width
            .or_else(|| parse_u32_attr(self.dom, node_id, "width"))
            .or_else(|| decoded.map(|i| i.width))
            .unwrap_or(DEFAULT_IMG_WIDTH);
        let img_h = style
            .height
            .or_else(|| parse_u32_attr(self.dom, node_id, "height"))
            .or_else(|| decoded.map(|i| i.height))
            .unwrap_or(DEFAULT_IMG_HEIGHT);

        let pad_h = nonneg_u32(style.padding.left) + nonneg_u32(style.padding.right);
        let pad_v = nonneg_u32(style.padding.top) + nonneg_u32(style.padding.bottom);
        let box_x = container_x + style.margin.left;
        let box_y = cursor_y + style.margin.top;
        let box_w = img_w + pad_h;
        let box_h = img_h + pad_v;

        self.result.boxes.push(LayoutBox {
            node_id,
            x: box_x,
            y: box_y,
            w: box_w,
            h: box_h,
            margin: style.margin,
            padding: style.padding,
            bg_color: style.bg_color,
            fg_color: style.color,
            border_color: style.border_color,
        });

        if let Some(bg) = style.bg_color {
            self.result.display_list.push(DrawCmd::FillRect {
                x: box_x,
                y: box_y,
                w: box_w,
                h: box_h,
                color: bg,
            });
        }
        self.result.display_list.push(DrawCmd::DrawImage {
            x: box_x + style.padding.left,
            y: box_y + style.padding.top,
            w: img_w,
            h: img_h,
            src: raw_src.to_string(),
        });
        if let Some(border) = style.border_color {
            self.result.display_list.push(DrawCmd::DrawBorder {
                x: box_x,
                y: box_y,
                w: box_w,
                h: box_h,
                color: border,
            });
        }

        let next_y = box_y + box_h as i32 + style.margin.bottom;
        self.result.content_height = self.result.content_height.max(next_y.max(0) as u32);
        next_y
    }

    fn layout_hr(
        &mut self,
        node_id: NodeId,
        style: &ComputedStyle,
        container_x: i32,
        cursor_y: i32,
        avail_w: u32,
    ) -> i32 {
        let horiz_margin = nonneg_u32(style.margin.left) + nonneg_u32(style.margin.right);
        let box_x = container_x + style.margin.left;
        let box_y = cursor_y + style.margin.top;
        let box_w = style
            .width
            .unwrap_or_else(|| avail_w.saturating_sub(horiz_margin));
        let box_h = style.height.unwrap_or(2).max(1);
        let color = style
            .bg_color
            .or(style.border_color)
            .unwrap_or(Rgba::rgb(180, 180, 180));

        self.result.boxes.push(LayoutBox {
            node_id,
            x: box_x,
            y: box_y,
            w: box_w,
            h: box_h,
            margin: style.margin,
            padding: style.padding,
            bg_color: Some(color),
            fg_color: style.color,
            border_color: style.border_color,
        });
        self.result.display_list.push(DrawCmd::FillRect {
            x: box_x,
            y: box_y,
            w: box_w,
            h: box_h,
            color,
        });

        let next_y = box_y + box_h as i32 + style.margin.bottom;
        self.result.content_height = self.result.content_height.max(next_y.max(0) as u32);
        next_y
    }

    fn layout_button(
        &mut self,
        node_id: NodeId,
        style: &ComputedStyle,
        container_x: i32,
        cursor_y: i32,
        avail_w: u32,
    ) -> i32 {
        let label = collapse_inline_text(&self.dom.text_content(node_id), true)
            .trim()
            .to_string();
        let pad_h = nonneg_u32(style.padding.left) + nonneg_u32(style.padding.right);
        let pad_v = nonneg_u32(style.padding.top) + nonneg_u32(style.padding.bottom);
        let text_w = (label.chars().count() as u32).max(1) * CHAR_WIDTH;
        let horiz_margin = nonneg_u32(style.margin.left) + nonneg_u32(style.margin.right);
        let max_w = avail_w.saturating_sub(horiz_margin).max(48);

        let box_x = container_x + style.margin.left;
        let box_y = cursor_y + style.margin.top;
        let box_w = style
            .width
            .unwrap_or_else(|| (text_w + pad_h).max(48).min(max_w));
        let box_h = style.height.unwrap_or_else(|| LINE_HEIGHT + pad_v);
        let is_focused = self.focused_node == Some(node_id);
        let border = if is_focused {
            Some(FOCUS_RING_COLOR)
        } else {
            style.border_color
        };

        self.result.boxes.push(LayoutBox {
            node_id,
            x: box_x,
            y: box_y,
            w: box_w,
            h: box_h,
            margin: style.margin,
            padding: style.padding,
            bg_color: style.bg_color,
            fg_color: style.color,
            border_color: border,
        });

        if let Some(bg) = style.bg_color {
            self.result.display_list.push(DrawCmd::FillRect {
                x: box_x,
                y: box_y,
                w: box_w,
                h: box_h,
                color: bg,
            });
        }
        if let Some(bc) = border {
            self.result.display_list.push(DrawCmd::DrawBorder {
                x: box_x,
                y: box_y,
                w: box_w,
                h: box_h,
                color: bc,
            });
        }
        if !label.is_empty() {
            self.result.display_list.push(DrawCmd::DrawText {
                x: box_x + style.padding.left,
                y: box_y + style.padding.top,
                color: style.color,
                text: label,
            });
        }

        let next_y = box_y + box_h as i32 + style.margin.bottom;
        self.result.content_height = self.result.content_height.max(next_y.max(0) as u32);
        next_y
    }

    fn layout_input(
        &mut self,
        node_id: NodeId,
        tag: &str,
        style: &ComputedStyle,
        container_x: i32,
        cursor_y: i32,
        avail_w: u32,
    ) -> i32 {
        let input_type = self.dom.attr(node_id, "type").unwrap_or("text");
        let is_button_input = tag == "input"
            && (input_type.eq_ignore_ascii_case("submit")
                || input_type.eq_ignore_ascii_case("button")
                || input_type.eq_ignore_ascii_case("reset"));
        let is_checkbox = tag == "input" && input_type.eq_ignore_ascii_case("checkbox");
        let is_radio = tag == "input" && input_type.eq_ignore_ascii_case("radio");

        let value = if tag == "textarea" {
            self.dom
                .attr(node_id, "value")
                .map(ToString::to_string)
                .unwrap_or_else(|| self.dom.text_content(node_id))
        } else {
            self.dom.attr(node_id, "value").unwrap_or("").to_string()
        };

        let (display_text, text_color) = if is_checkbox {
            let checked = self.dom.attr(node_id, "checked").is_some();
            let mark = if checked { "[x]" } else { "[ ]" };
            let lbl = crate::forms::accessible_label(self.dom, node_id);
            let txt = if lbl.is_empty() {
                String::from(mark)
            } else {
                format!("{mark} {lbl}")
            };
            (txt, style.color)
        } else if is_radio {
            let checked = self.dom.attr(node_id, "checked").is_some();
            let mark = if checked { "(*)" } else { "( )" };
            let lbl = crate::forms::accessible_label(self.dom, node_id);
            let txt = if lbl.is_empty() {
                String::from(mark)
            } else {
                format!("{mark} {lbl}")
            };
            (txt, style.color)
        } else if is_button_input {
            let text = if value.is_empty() {
                String::from("Submit")
            } else {
                value
            };
            (text, style.color)
        } else if input_type.eq_ignore_ascii_case("password") && !value.is_empty() {
            ("*".repeat(value.chars().count()), style.color)
        } else if value.is_empty() {
            let ph = self.dom.attr(node_id, "placeholder").unwrap_or("");
            (ph.to_string(), PLACEHOLDER_COLOR)
        } else {
            (value, style.color)
        };

        let pad_h = nonneg_u32(style.padding.left) + nonneg_u32(style.padding.right);
        let pad_v = nonneg_u32(style.padding.top) + nonneg_u32(style.padding.bottom);
        let horiz_margin = nonneg_u32(style.margin.left) + nonneg_u32(style.margin.right);
        let max_w = avail_w.saturating_sub(horiz_margin).max(64);

        let default_w = if is_button_input || is_checkbox || is_radio {
            let text_w = (display_text.chars().count() as u32).max(4) * CHAR_WIDTH;
            (text_w + pad_h).max(56).min(max_w)
        } else if tag == "textarea" {
            280u32.min(max_w)
        } else {
            200u32.min(max_w)
        };
        let default_h = if tag == "textarea" {
            LINE_HEIGHT * 3 + pad_v
        } else {
            LINE_HEIGHT + pad_v
        };

        let box_x = container_x + style.margin.left;
        let box_y = cursor_y + style.margin.top;
        let box_w = style.width.unwrap_or(default_w);
        let box_h = style.height.unwrap_or(default_h);
        let is_focused = self.focused_node == Some(node_id);
        let border = if is_focused {
            Some(FOCUS_RING_COLOR)
        } else {
            style.border_color
        };

        self.result.boxes.push(LayoutBox {
            node_id,
            x: box_x,
            y: box_y,
            w: box_w,
            h: box_h,
            margin: style.margin,
            padding: style.padding,
            bg_color: style.bg_color,
            fg_color: style.color,
            border_color: border,
        });

        if let Some(bg) = style.bg_color {
            self.result.display_list.push(DrawCmd::FillRect {
                x: box_x,
                y: box_y,
                w: box_w,
                h: box_h,
                color: bg,
            });
        }
        if let Some(bc) = border {
            self.result.display_list.push(DrawCmd::DrawBorder {
                x: box_x,
                y: box_y,
                w: box_w,
                h: box_h,
                color: bc,
            });
        }
        if !display_text.is_empty() {
            let max_chars = (box_w.saturating_sub(pad_h) / CHAR_WIDTH).max(1) as usize;
            if tag == "textarea" {
                let max_lines = (box_h.saturating_sub(pad_v) / LINE_HEIGHT).max(1) as usize;
                let mut row = 0usize;
                for raw_line in display_text.split('\n') {
                    let mut rest = raw_line;
                    if rest.is_empty() {
                        row += 1;
                        if row >= max_lines {
                            break;
                        }
                        continue;
                    }
                    while !rest.is_empty() && row < max_lines {
                        let (chunk, next) = split_line_chunk(rest, max_chars, true);
                        let shown = if chunk.is_empty() {
                            let take_bytes = rest
                                .char_indices()
                                .nth(max_chars)
                                .map_or(rest.len(), |(i, _)| i);
                            rest = &rest[take_bytes..];
                            &raw_line[..0]
                        } else {
                            rest = next;
                            chunk
                        };
                        if !shown.is_empty() {
                            self.result.display_list.push(DrawCmd::DrawText {
                                x: box_x + style.padding.left,
                                y: box_y + style.padding.top + (row as i32) * (LINE_HEIGHT as i32),
                                color: text_color,
                                text: shown.to_string(),
                            });
                        }
                        row += 1;
                    }
                    if row >= max_lines {
                        break;
                    }
                }
            } else {
                let visible: String = display_text.chars().take(max_chars).collect();
                self.result.display_list.push(DrawCmd::DrawText {
                    x: box_x + style.padding.left,
                    y: box_y + style.padding.top,
                    color: text_color,
                    text: visible,
                });
            }
        }

        let next_y = box_y + box_h as i32 + style.margin.bottom;
        self.result.content_height = self.result.content_height.max(next_y.max(0) as u32);
        next_y
    }

    fn layout_select(
        &mut self,
        node_id: NodeId,
        style: &ComputedStyle,
        container_x: i32,
        cursor_y: i32,
        avail_w: u32,
    ) -> i32 {
        let label = crate::forms::selected_option(self.dom, node_id)
            .map(|(_, l)| l)
            .unwrap_or_else(|| String::from("(none)"));
        let display_text = format!("{label}  v");
        let pad_h = nonneg_u32(style.padding.left) + nonneg_u32(style.padding.right);
        let pad_v = nonneg_u32(style.padding.top) + nonneg_u32(style.padding.bottom);
        let horiz_margin = nonneg_u32(style.margin.left) + nonneg_u32(style.margin.right);
        let max_w = avail_w.saturating_sub(horiz_margin).max(64);
        let box_w = style.width.unwrap_or_else(|| 200u32.min(max_w));
        let box_h = style.height.unwrap_or(LINE_HEIGHT + pad_v);
        let box_x = container_x + style.margin.left;
        let box_y = cursor_y + style.margin.top;
        let is_focused = self.focused_node == Some(node_id);
        let border = if is_focused {
            Some(FOCUS_RING_COLOR)
        } else {
            style.border_color
        };

        self.result.boxes.push(LayoutBox {
            node_id,
            x: box_x,
            y: box_y,
            w: box_w,
            h: box_h,
            margin: style.margin,
            padding: style.padding,
            bg_color: style.bg_color,
            fg_color: style.color,
            border_color: border,
        });
        if let Some(bg) = style.bg_color {
            self.result.display_list.push(DrawCmd::FillRect {
                x: box_x,
                y: box_y,
                w: box_w,
                h: box_h,
                color: bg,
            });
        }
        if let Some(bc) = border {
            self.result.display_list.push(DrawCmd::DrawBorder {
                x: box_x,
                y: box_y,
                w: box_w,
                h: box_h,
                color: bc,
            });
        }
        let max_chars = (box_w.saturating_sub(pad_h) / CHAR_WIDTH).max(1) as usize;
        let visible: String = display_text.chars().take(max_chars).collect();
        self.result.display_list.push(DrawCmd::DrawText {
            x: box_x + style.padding.left,
            y: box_y + style.padding.top,
            color: style.color,
            text: visible,
        });

        let next_y = box_y + box_h as i32 + style.margin.bottom;
        self.result.content_height = self.result.content_height.max(next_y.max(0) as u32);
        next_y
    }

    fn layout_pre(
        &mut self,
        node_id: NodeId,
        style: &ComputedStyle,
        container_x: i32,
        cursor_y: i32,
        avail_w: u32,
    ) -> i32 {
        let horiz_margin = nonneg_u32(style.margin.left) + nonneg_u32(style.margin.right);
        let pad_h = nonneg_u32(style.padding.left) + nonneg_u32(style.padding.right);
        let pad_v = nonneg_u32(style.padding.top) + nonneg_u32(style.padding.bottom);
        let box_x = container_x + style.margin.left;
        let box_y = cursor_y + style.margin.top;
        let box_w = style
            .width
            .unwrap_or_else(|| avail_w.saturating_sub(horiz_margin))
            .max(CHAR_WIDTH * 4);
        let inner_w = box_w.saturating_sub(pad_h).max(CHAR_WIDTH);
        let max_chars = (inner_w / CHAR_WIDTH).max(1) as usize;

        let raw = self.dom.text_content(node_id);
        let trimmed = raw.trim_matches('\n');
        let mut lines: Vec<String> = Vec::new();
        for src_line in trimmed.split('\n') {
            let expanded = src_line.replace('\r', "").replace('\t', "  ");
            if expanded.is_empty() {
                lines.push(String::new());
                continue;
            }
            let mut cur = String::new();
            let mut count = 0usize;
            for ch in expanded.chars() {
                if count >= max_chars {
                    lines.push(core::mem::take(&mut cur));
                    count = 0;
                }
                cur.push(ch);
                count += 1;
            }
            if !cur.is_empty() {
                lines.push(cur);
            }
        }
        if lines.is_empty() {
            lines.push(String::new());
        }

        let content_h = (lines.len() as u32) * LINE_HEIGHT;
        let box_h = style.height.unwrap_or(content_h + pad_v);

        self.result.boxes.push(LayoutBox {
            node_id,
            x: box_x,
            y: box_y,
            w: box_w,
            h: box_h,
            margin: style.margin,
            padding: style.padding,
            bg_color: style.bg_color,
            fg_color: style.color,
            border_color: style.border_color,
        });
        if let Some(bg) = style.bg_color {
            self.result.display_list.push(DrawCmd::FillRect {
                x: box_x,
                y: box_y,
                w: box_w,
                h: box_h,
                color: bg,
            });
        }
        if let Some(bc) = style.border_color {
            self.result.display_list.push(DrawCmd::DrawBorder {
                x: box_x,
                y: box_y,
                w: box_w,
                h: box_h,
                color: bc,
            });
        }
        let text_x = box_x + style.padding.left;
        let text_y0 = box_y + style.padding.top;
        for (idx, line) in lines.into_iter().enumerate() {
            if !line.is_empty() {
                self.result.display_list.push(DrawCmd::DrawText {
                    x: text_x,
                    y: text_y0 + (idx as i32) * (LINE_HEIGHT as i32),
                    color: style.color,
                    text: line,
                });
            }
        }

        let next_y = box_y + box_h as i32 + style.margin.bottom;
        self.result.content_height = self.result.content_height.max(next_y.max(0) as u32);
        next_y
    }

    fn layout_table(
        &mut self,
        node_id: NodeId,
        style: &ComputedStyle,
        container_x: i32,
        cursor_y: i32,
        avail_w: u32,
    ) -> i32 {
        let horiz_margin = nonneg_u32(style.margin.left) + nonneg_u32(style.margin.right);
        let box_x = container_x + style.margin.left;
        let box_y = cursor_y + style.margin.top;
        let box_w = style
            .width
            .unwrap_or_else(|| avail_w.saturating_sub(horiz_margin))
            .max(CHAR_WIDTH * 4);

        let mut rows: Vec<(NodeId, Vec<NodeId>)> = Vec::new();
        if let Some(table_node) = self.dom.get(node_id) {
            for &child in &table_node.children {
                match self.dom.tag_name(child) {
                    Some("tr") => {
                        rows.push((child, collect_table_cells(self.dom, child)));
                    }
                    Some("thead" | "tbody" | "tfoot") => {
                        if let Some(sec) = self.dom.get(child) {
                            for &tr_id in &sec.children {
                                if self.dom.tag_name(tr_id) == Some("tr") {
                                    rows.push((tr_id, collect_table_cells(self.dom, tr_id)));
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        let max_cols = rows.iter().map(|(_, c)| c.len()).max().unwrap_or(1).max(1);
        let col_w = (box_w / max_cols as u32).max(CHAR_WIDTH * 2);

        let box_idx = self.result.boxes.len();
        self.result.boxes.push(LayoutBox {
            node_id,
            x: box_x,
            y: box_y,
            w: box_w,
            h: 0,
            margin: style.margin,
            padding: style.padding,
            bg_color: style.bg_color,
            fg_color: style.color,
            border_color: style.border_color,
        });
        let bg_idx = style.bg_color.map(|color| {
            let idx = self.result.display_list.len();
            self.result.display_list.push(DrawCmd::FillRect {
                x: box_x,
                y: box_y,
                w: box_w,
                h: 0,
                color,
            });
            idx
        });
        let border_idx = style.border_color.map(|color| {
            let idx = self.result.display_list.len();
            self.result.display_list.push(DrawCmd::DrawBorder {
                x: box_x,
                y: box_y,
                w: box_w,
                h: 0,
                color,
            });
            idx
        });

        let mut cur_y = box_y;
        for (_, cells) in rows {
            let row_start_box = self.result.boxes.len();
            let row_start_cmd = self.result.display_list.len();
            let mut row_bottom = cur_y + (LINE_HEIGHT + 8) as i32;
            let mut cell_records: Vec<(usize, Option<usize>, Option<usize>)> = Vec::new();

            for (col_idx, cell_id) in cells.into_iter().enumerate() {
                let cell_x = box_x + (col_idx as i32) * (col_w as i32);
                let cell_w = if col_idx + 1 == max_cols {
                    box_w.saturating_sub((col_idx as u32) * col_w).max(col_w)
                } else {
                    col_w
                };
                let mut cell_style = compute_style(self.dom, cell_id, self.sheet, style.color);
                cell_style.margin = Edges::default();
                cell_style.width = Some(cell_w);
                let before_boxes = self.result.boxes.len();
                let before_cmds = self.result.display_list.len();
                let tag = self.dom.tag_name(cell_id).unwrap_or("td");
                let cell_end =
                    self.layout_block_container(cell_id, tag, &cell_style, cell_x, cur_y, cell_w);
                row_bottom = row_bottom.max(cell_end);
                let c_bg = (before_cmds..self.result.display_list.len()).find(|&i| {
                    matches!(self.result.display_list[i], DrawCmd::FillRect { x, y, .. } if x == cell_x && y == cur_y)
                });
                let c_border = (before_cmds..self.result.display_list.len()).find(|&i| {
                    matches!(self.result.display_list[i], DrawCmd::DrawBorder { x, y, .. } if x == cell_x && y == cur_y)
                });
                if before_boxes < self.result.boxes.len() {
                    cell_records.push((before_boxes, c_bg, c_border));
                }
            }
            let _ = (row_start_box, row_start_cmd);
            let row_h = (row_bottom - cur_y).max(LINE_HEIGHT as i32) as u32;
            for (b_idx, c_bg, c_border) in cell_records {
                self.result.boxes[b_idx].h = row_h;
                if let Some(ci) = c_bg
                    && let DrawCmd::FillRect { h, .. } = &mut self.result.display_list[ci]
                {
                    *h = row_h;
                }
                if let Some(ci) = c_border
                    && let DrawCmd::DrawBorder { h, .. } = &mut self.result.display_list[ci]
                {
                    *h = row_h;
                }
            }
            cur_y += row_h as i32;
        }

        let box_h = ((cur_y - box_y).max(0) as u32).max(LINE_HEIGHT);
        self.result.boxes[box_idx].h = box_h;
        if let Some(idx) = bg_idx
            && let DrawCmd::FillRect { h, .. } = &mut self.result.display_list[idx]
        {
            *h = box_h;
        }
        if let Some(idx) = border_idx
            && let DrawCmd::DrawBorder { h, .. } = &mut self.result.display_list[idx]
        {
            *h = box_h;
        }

        let next_y = box_y + box_h as i32 + style.margin.bottom;
        self.result.content_height = self.result.content_height.max(next_y.max(0) as u32);
        next_y
    }

    fn layout_block_container(
        &mut self,
        node_id: NodeId,
        tag: &str,
        style: &ComputedStyle,
        container_x: i32,
        cursor_y: i32,
        avail_w: u32,
    ) -> i32 {
        let horiz_margin = nonneg_u32(style.margin.left) + nonneg_u32(style.margin.right);
        let pad_h = nonneg_u32(style.padding.left) + nonneg_u32(style.padding.right);
        let pad_v = nonneg_u32(style.padding.top) + nonneg_u32(style.padding.bottom);

        let box_x = container_x + style.margin.left;
        let box_y = cursor_y + style.margin.top;
        let box_w = style
            .width
            .unwrap_or_else(|| avail_w.saturating_sub(horiz_margin));

        let box_idx = self.result.boxes.len();
        self.result.boxes.push(LayoutBox {
            node_id,
            x: box_x,
            y: box_y,
            w: box_w,
            h: style.height.unwrap_or(0),
            margin: style.margin,
            padding: style.padding,
            bg_color: style.bg_color,
            fg_color: style.color,
            border_color: style.border_color,
        });

        let bg_idx = style.bg_color.map(|color| {
            let idx = self.result.display_list.len();
            self.result.display_list.push(DrawCmd::FillRect {
                x: box_x,
                y: box_y,
                w: box_w,
                h: style.height.unwrap_or(0),
                color,
            });
            idx
        });

        let border_idx = style.border_color.map(|color| {
            let idx = self.result.display_list.len();
            self.result.display_list.push(DrawCmd::DrawBorder {
                x: box_x,
                y: box_y,
                w: box_w,
                h: style.height.unwrap_or(0),
                color,
            });
            idx
        });

        let inner_x = box_x + style.padding.left;
        let inner_y = box_y + style.padding.top;
        let inner_w = box_w.saturating_sub(pad_h).max(CHAR_WIDTH);

        let (content_x, content_w) = if tag == "li" {
            let marker = list_item_marker(self.dom, node_id);
            let marker_px = (marker.chars().count() as u32) * CHAR_WIDTH;
            self.result.display_list.push(DrawCmd::DrawText {
                x: inner_x,
                y: inner_y,
                color: style.color,
                text: marker,
            });
            (
                inner_x + marker_px as i32,
                inner_w.saturating_sub(marker_px).max(CHAR_WIDTH),
            )
        } else {
            (inner_x, inner_w)
        };

        let mut block_y = inner_y;
        let has_interactive_child = self.dom.get(node_id).is_some_and(|n| {
            n.children.iter().any(|&cid| {
                matches!(
                    self.dom.tag_name(cid),
                    Some("a" | "button" | "input" | "select" | "textarea" | "img" | "svg")
                )
            })
        });
        if tag == "h1" && !has_interactive_child {
            let heading_text = crate::engine::collapse_ws(&self.dom.text_content(node_id));
            if !heading_text.is_empty() {
                let scale = 2u8;
                let char_w = CHAR_WIDTH * u32::from(scale);
                let line_h = LINE_HEIGHT * u32::from(scale);
                let cap_chars = (content_w / char_w).max(1) as usize;
                let mut rest = heading_text.as_str();
                while !rest.is_empty() {
                    let (chunk, next_rest) = split_line_chunk(rest, cap_chars, true);
                    if !chunk.is_empty() {
                        self.result.display_list.push(DrawCmd::DrawTextScaled {
                            x: content_x,
                            y: block_y,
                            color: style.color,
                            scale,
                            text: chunk.to_string(),
                        });
                    }
                    block_y += line_h as i32;
                    rest = next_rest.trim_start_matches(' ');
                }
            }
        } else {
            let mut inline = InlineCursor::new(content_x, inner_y, content_w);

            if let Some(node) = self.dom.get(node_id) {
                for &child in &node.children {
                    self.layout_child_in_flow(
                        child,
                        content_x,
                        content_w,
                        style.color,
                        &mut inline,
                        &mut block_y,
                    );
                }
            }
            inline.flush(&mut block_y);
        }

        let min_content_h = if tag == "li" { LINE_HEIGHT } else { 0 };
        let content_h = ((block_y - inner_y).max(0) as u32).max(min_content_h);
        let mut box_h = style.height.unwrap_or_else(|| content_h + pad_v);
        if tag == "body" {
            box_h = box_h.max(self.viewport_h);
        }

        self.result.boxes[box_idx].h = box_h;
        if let Some(idx) = bg_idx
            && let DrawCmd::FillRect { h, .. } = &mut self.result.display_list[idx]
        {
            *h = box_h;
        }
        if let Some(idx) = border_idx
            && let DrawCmd::DrawBorder { h, .. } = &mut self.result.display_list[idx]
        {
            *h = box_h;
        }
        if self.dom.tag_name(node_id) == Some("blockquote") && box_h > 0 {
            self.result.display_list.push(DrawCmd::FillRect {
                x: box_x,
                y: box_y,
                w: 4,
                h: box_h,
                color: Rgba::rgb(59, 130, 246),
            });
        }

        let next_y = box_y + box_h as i32 + style.margin.bottom;
        self.result.content_height = self.result.content_height.max(next_y.max(0) as u32);
        next_y
    }

    fn emit_wrapped_text(&mut self, text: &str, color: Rgba, inline: &mut InlineCursor) {
        let right_edge = inline.left_x + inline.avail_w as i32;
        let mut rest = text;

        while !rest.is_empty() {
            let remaining_px = (right_edge - inline.x).max(0) as u32;
            let cap_chars = (remaining_px / CHAR_WIDTH) as usize;

            if cap_chars == 0 {
                inline.y += LINE_HEIGHT as i32;
                inline.x = inline.left_x;
                inline.has_content = false;
                rest = rest.trim_start_matches(' ');
                continue;
            }

            let (chunk, next_rest) = split_line_chunk(rest, cap_chars, inline.x == inline.left_x);
            if chunk.is_empty() {
                inline.y += LINE_HEIGHT as i32;
                inline.x = inline.left_x;
                inline.has_content = false;
                rest = rest.trim_start_matches(' ');
                continue;
            }

            let char_count = chunk.chars().count() as u32;
            self.result.display_list.push(DrawCmd::DrawText {
                x: inline.x,
                y: inline.y,
                color,
                text: chunk.to_string(),
            });
            inline.x += (char_count * CHAR_WIDTH) as i32;
            inline.has_content = true;

            if !next_rest.is_empty() {
                inline.y += LINE_HEIGHT as i32;
                inline.x = inline.left_x;
                inline.has_content = false;
                rest = next_rest.trim_start_matches(' ');
            } else {
                break;
            }
        }
    }
}

fn split_line_chunk(text: &str, max_chars: usize, at_line_start: bool) -> (&str, &str) {
    let mut last_fit_byte = 0usize;
    let mut last_space_byte = None;

    for (count, (idx, ch)) in text.char_indices().enumerate() {
        if count == max_chars {
            if let Some(space_idx) = last_space_byte
                && space_idx > 0
            {
                return (&text[..space_idx], &text[space_idx + 1..]);
            }
            if !at_line_start && text.chars().next().is_some_and(|c| c != ' ') {
                return ("", text);
            }
            return (&text[..last_fit_byte], &text[last_fit_byte..]);
        }
        if ch == ' ' {
            last_space_byte = Some(idx);
        }
        last_fit_byte = idx + ch.len_utf8();
    }

    (text, "")
}

fn collapse_inline_text(raw: &str, strip_leading_space: bool) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_ws = strip_leading_space;
    for ch in raw.chars() {
        if ch.is_ascii_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    out
}

fn list_item_marker(dom: &Dom, li_id: NodeId) -> String {
    let Some(parent_id) = dom.get(li_id).and_then(|n| n.parent) else {
        return String::from("• ");
    };
    if dom.tag_name(parent_id) == Some("ol")
        && let Some(parent) = dom.get(parent_id)
    {
        let mut index = 1usize;
        for &sibling in &parent.children {
            if sibling == li_id {
                return format!("{index}. ");
            }
            if dom.tag_name(sibling) == Some("li") {
                index += 1;
            }
        }
    }
    String::from("• ")
}

fn parse_u32_attr(dom: &Dom, node_id: NodeId, name: &str) -> Option<u32> {
    let val = dom.attr(node_id, name)?.trim();
    let num = val.strip_suffix("px").unwrap_or(val).trim();
    num.parse::<u32>().ok()
}

fn nonneg_u32(v: i32) -> u32 {
    v.max(0) as u32
}

fn collect_table_cells(dom: &Dom, tr_id: NodeId) -> Vec<NodeId> {
    let Some(tr) = dom.get(tr_id) else {
        return Vec::new();
    };
    tr.children
        .iter()
        .copied()
        .filter(|&cid| matches!(dom.tag_name(cid), Some("td" | "th")))
        .collect()
}
