// SPDX-License-Identifier: Apache-2.0
//! CSS color parsing, stylesheet parsing, selector matching, and style cascade.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::dom::{Dom, NodeId, NodeKind};
use crate::layout_v9::{
    CssLength, OverflowMode, PositionMode, parse_css_length, parse_overflow_mode,
    parse_position_mode, resolve_length,
};

/// 8-bit sRGBA color.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rgba {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl Rgba {
    /// Constructs an opaque RGBA color.
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 255 }
    }

    /// Constructs an RGBA color with explicit alpha.
    pub const fn new(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    /// Packs this color as `0xAARRGGBB`.
    pub const fn to_argb_u32(self) -> u32 {
        ((self.a as u32) << 24) | ((self.r as u32) << 16) | ((self.g as u32) << 8) | (self.b as u32)
    }
}

/// Box-model edge insets (margin or padding) in pixels.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Edges {
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
    pub left: i32,
}

impl Edges {
    /// Uniform edge insets on all four sides.
    pub const fn all(v: i32) -> Self {
        Self {
            top: v,
            right: v,
            bottom: v,
            left: v,
        }
    }

    /// Symmetric vertical (`top`/`bottom`) and horizontal (`left`/`right`) insets.
    pub const fn symmetric(vertical: i32, horizontal: i32) -> Self {
        Self {
            top: vertical,
            right: horizontal,
            bottom: vertical,
            left: horizontal,
        }
    }
}

/// CSS `display` layout participation mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DisplayMode {
    Block,
    Flex,
    Grid,
    Inline,
    None,
}

/// Single column track specification parsed from `grid-template-columns`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GridTrack {
    Px(u32),
    Fr(u32),
}

/// CSS `flex-direction` axis orientation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlexDirection {
    Row,
    Column,
}

/// CSS `justify-content` main-axis alignment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JustifyContent {
    FlexStart,
    Center,
    FlexEnd,
    SpaceBetween,
}

/// CSS `align-items` cross-axis alignment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlignItems {
    Stretch,
    FlexStart,
    Center,
    FlexEnd,
}

/// Resolved CSS properties for a DOM element.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComputedStyle {
    pub display: DisplayMode,
    pub flex_direction: FlexDirection,
    pub justify_content: JustifyContent,
    pub align_items: AlignItems,
    pub gap: u32,
    pub grid_columns: Vec<GridTrack>,
    pub border_radius: u32,
    pub color: Rgba,
    pub bg_color: Option<Rgba>,
    pub border_color: Option<Rgba>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub width_len: Option<CssLength>,
    pub height_len: Option<CssLength>,
    pub position: PositionMode,
    pub top: Option<CssLength>,
    pub left: Option<CssLength>,
    pub right: Option<CssLength>,
    pub bottom: Option<CssLength>,
    pub z_index: i32,
    pub overflow: OverflowMode,
    pub margin: Edges,
    pub padding: Edges,
    pub font_scale: u32,
    pub font_mono: bool,
}

/// Compound simple CSS selector (`tag`, `.class`, `#id`, `tag.class`, `tag#id`, `*`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimpleSelector {
    pub tag: Option<String>,
    pub id: Option<String>,
    pub classes: Vec<String>,
}

/// CSS selector supporting simple selectors and optional descendant chains (`a b`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Selector {
    pub parts: Vec<SimpleSelector>,
}

impl Selector {
    /// Returns CSS specificity `(ids, classes, tags)`.
    pub fn specificity(&self) -> (u32, u32, u32) {
        let mut ids = 0u32;
        let mut classes = 0u32;
        let mut tags = 0u32;
        for part in &self.parts {
            if part.id.is_some() {
                ids += 1;
            }
            classes += part.classes.len() as u32;
            if part.tag.is_some() {
                tags += 1;
            }
        }
        (ids, classes, tags)
    }

    /// Evaluates whether this selector matches `node_id` in `dom`.
    pub fn matches(&self, dom: &Dom, node_id: NodeId) -> bool {
        let Some(last) = self.parts.last() else {
            return false;
        };
        if !matches_simple(dom, node_id, last) {
            return false;
        }
        if self.parts.len() == 1 {
            return true;
        }
        let mut cur = dom.get(node_id).and_then(|n| n.parent);
        for part in self.parts[..self.parts.len() - 1].iter().rev() {
            let mut found = false;
            while let Some(pid) = cur {
                let next_parent = dom.get(pid).and_then(|n| n.parent);
                if matches_simple(dom, pid, part) {
                    cur = next_parent;
                    found = true;
                    break;
                }
                cur = next_parent;
            }
            if !found {
                return false;
            }
        }
        true
    }
}

/// Single `property: value` CSS declaration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Declaration {
    pub property: String,
    pub value: String,
}

/// Parsed CSS rule pairing comma-separated selectors with declarations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CssRule {
    pub selectors: Vec<Selector>,
    pub declarations: Vec<Declaration>,
}

/// Parsed CSS stylesheet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StyleSheet {
    pub rules: Vec<CssRule>,
}

impl StyleSheet {
    /// Parses CSS source text into a [`StyleSheet`].
    pub fn parse(css: &str) -> Self {
        let cleaned = strip_css_comments(css);
        let mut rules = Vec::new();
        let bytes = cleaned.as_bytes();
        let len = bytes.len();
        let mut pos = 0usize;

        while pos < len {
            skip_ws(bytes, &mut pos);
            if pos >= len {
                break;
            }

            // Skip @-rules safely without crashing.
            if bytes[pos] == b'@' {
                while pos < len && bytes[pos] != b';' && bytes[pos] != b'{' {
                    pos += 1;
                }
                if pos < len && bytes[pos] == b';' {
                    pos += 1;
                } else if pos < len && bytes[pos] == b'{' {
                    skip_balanced_braces(bytes, &mut pos);
                }
                continue;
            }

            let sel_start = pos;
            while pos < len && bytes[pos] != b'{' {
                pos += 1;
            }
            if pos >= len {
                break;
            }
            let sel_text = cleaned[sel_start..pos].trim();
            pos += 1; // skip '{'

            let decl_start = pos;
            while pos < len && bytes[pos] != b'}' {
                pos += 1;
            }
            let decl_text = &cleaned[decl_start..pos];
            if pos < len {
                pos += 1; // skip '}'
            }

            let selectors: Vec<Selector> = sel_text
                .split(',')
                .filter_map(|s| parse_selector(s.trim()))
                .collect();
            let declarations = parse_declarations(decl_text);
            if !selectors.is_empty() && !declarations.is_empty() {
                rules.push(CssRule {
                    selectors,
                    declarations,
                });
            }
        }

        Self { rules }
    }
}

/// Parses `#rgb`, `#rgba`, `#rrggbb`, `#rrggbbaa`, `rgb(...)`, `rgba(...)`, or named CSS colors.
pub fn parse_color(s: &str) -> Option<Rgba> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Some(hex) = trimmed.strip_prefix('#') {
        return parse_hex_color(hex);
    }

    let lower = trimmed.to_ascii_lowercase();
    if let Some(inner) = lower.strip_prefix("rgb(").and_then(|v| v.strip_suffix(')')) {
        return parse_rgb_func(inner, false);
    }
    if let Some(inner) = lower
        .strip_prefix("rgba(")
        .and_then(|v| v.strip_suffix(')'))
    {
        return parse_rgb_func(inner, true);
    }

    match lower.as_str() {
        "transparent" => Some(Rgba::new(0, 0, 0, 0)),
        "black" => Some(Rgba::rgb(0, 0, 0)),
        "white" => Some(Rgba::rgb(255, 255, 255)),
        "red" => Some(Rgba::rgb(255, 0, 0)),
        "green" => Some(Rgba::rgb(0, 128, 0)),
        "lime" => Some(Rgba::rgb(0, 255, 0)),
        "blue" => Some(Rgba::rgb(0, 0, 255)),
        "yellow" => Some(Rgba::rgb(255, 255, 0)),
        "cyan" | "aqua" => Some(Rgba::rgb(0, 255, 255)),
        "magenta" | "fuchsia" => Some(Rgba::rgb(255, 0, 255)),
        "gray" | "grey" => Some(Rgba::rgb(128, 128, 128)),
        "silver" => Some(Rgba::rgb(192, 192, 192)),
        "maroon" => Some(Rgba::rgb(128, 0, 0)),
        "olive" => Some(Rgba::rgb(128, 128, 0)),
        "teal" => Some(Rgba::rgb(0, 128, 128)),
        "navy" => Some(Rgba::rgb(0, 0, 128)),
        "purple" => Some(Rgba::rgb(128, 0, 128)),
        "orange" => Some(Rgba::rgb(255, 165, 0)),
        "pink" => Some(Rgba::rgb(255, 192, 203)),
        "brown" => Some(Rgba::rgb(165, 42, 42)),
        "gold" => Some(Rgba::rgb(255, 215, 0)),
        "indigo" => Some(Rgba::rgb(75, 0, 130)),
        "violet" => Some(Rgba::rgb(238, 130, 238)),
        "coral" => Some(Rgba::rgb(255, 127, 80)),
        "crimson" => Some(Rgba::rgb(220, 20, 60)),
        "darkblue" => Some(Rgba::rgb(0, 0, 139)),
        "darkgreen" => Some(Rgba::rgb(0, 100, 0)),
        "darkred" => Some(Rgba::rgb(139, 0, 0)),
        "darkgray" | "darkgrey" => Some(Rgba::rgb(169, 169, 169)),
        "lightblue" => Some(Rgba::rgb(173, 216, 230)),
        "lightgreen" => Some(Rgba::rgb(144, 238, 144)),
        "lightgray" | "lightgrey" => Some(Rgba::rgb(211, 211, 211)),
        "skyblue" => Some(Rgba::rgb(135, 206, 235)),
        "slategray" | "slategrey" => Some(Rgba::rgb(112, 128, 144)),
        "steelblue" => Some(Rgba::rgb(70, 130, 180)),
        "tomato" => Some(Rgba::rgb(255, 99, 71)),
        "rebeccapurple" => Some(Rgba::rgb(102, 51, 153)),
        _ => None,
    }
}

/// Computes the cascaded style of `node_id` from user-agent defaults, matching
/// stylesheet rules ordered by specificity, and inline `style="..."` overrides.
pub fn compute_style(
    dom: &Dom,
    node_id: NodeId,
    sheet: &StyleSheet,
    parent_color: Rgba,
) -> ComputedStyle {
    let mut style = user_agent_style(dom, node_id, parent_color);
    let Some(node) = dom.get(node_id) else {
        return style;
    };
    if !matches!(node.kind, NodeKind::Element(_)) {
        return style;
    }

    let custom_vars = collect_custom_properties(dom, node_id, sheet);
    let mut matched: Vec<MatchedRule<'_>> = Vec::new();
    for (order, rule) in sheet.rules.iter().enumerate() {
        let mut best_spec: Option<Specificity> = None;
        for selector in &rule.selectors {
            if selector.matches(dom, node_id) {
                let spec = selector.specificity();
                if best_spec.is_none_or(|prev| spec > prev) {
                    best_spec = Some(spec);
                }
            }
        }
        if let Some(specificity) = best_spec {
            matched.push(MatchedRule {
                specificity,
                order,
                declarations: &rule.declarations,
            });
        }
    }
    matched.sort_by_key(|rule| (rule.specificity, rule.order));

    for rule in matched {
        for decl in rule.declarations {
            apply_declaration(&mut style, decl, &custom_vars);
        }
    }

    if let Some(inline_css) = dom.attr(node_id, "style") {
        for decl in parse_declarations(inline_css) {
            apply_declaration(&mut style, &decl, &custom_vars);
        }
    }

    style
}

fn collect_custom_properties(
    dom: &Dom,
    node_id: NodeId,
    sheet: &StyleSheet,
) -> BTreeMap<String, String> {
    let mut chain = Vec::new();
    let mut cur = Some(node_id);
    while let Some(id) = cur {
        chain.push(id);
        cur = dom.get(id).and_then(|n| n.parent);
    }
    chain.reverse();

    let mut vars = BTreeMap::new();
    for id in chain {
        if !matches!(dom.get(id).map(|n| &n.kind), Some(NodeKind::Element(_))) {
            continue;
        }
        let mut matched: Vec<MatchedRule<'_>> = Vec::new();
        for (order, rule) in sheet.rules.iter().enumerate() {
            let mut best_spec: Option<Specificity> = None;
            for selector in &rule.selectors {
                if selector.matches(dom, id) {
                    let spec = selector.specificity();
                    if best_spec.is_none_or(|prev| spec > prev) {
                        best_spec = Some(spec);
                    }
                }
            }
            if let Some(specificity) = best_spec {
                matched.push(MatchedRule {
                    specificity,
                    order,
                    declarations: &rule.declarations,
                });
            }
        }
        matched.sort_by_key(|r| (r.specificity, r.order));
        for rule in matched {
            for decl in rule.declarations {
                if decl.property.starts_with("--") {
                    vars.insert(
                        decl.property.clone(),
                        strip_important(&decl.value).to_string(),
                    );
                }
            }
        }
        if let Some(inline_css) = dom.attr(id, "style") {
            for decl in parse_declarations(inline_css) {
                if decl.property.starts_with("--") {
                    vars.insert(decl.property, strip_important(&decl.value).to_string());
                }
            }
        }
    }
    vars
}

fn resolve_css_vars(raw: &str, vars: &BTreeMap<String, String>) -> String {
    let mut out = String::from(raw);
    for _ in 0..4 {
        let Some(start) = out.find("var(") else {
            break;
        };
        let rest = &out[start + 4..];
        let Some(rel_end) = rest.find(')') else {
            break;
        };
        let inner = rest[..rel_end].trim();
        let (var_name, fallback) = match inner.split_once(',') {
            Some((name, fb)) => (name.trim(), Some(fb.trim())),
            None => (inner, None),
        };
        let replacement = vars
            .get(var_name)
            .map(String::as_str)
            .or(fallback)
            .unwrap_or("");
        let mut next = String::with_capacity(out.len());
        next.push_str(&out[..start]);
        next.push_str(replacement);
        next.push_str(&rest[rel_end + 1..]);
        out = next;
    }
    out
}

type Specificity = (u32, u32, u32);

struct MatchedRule<'a> {
    specificity: Specificity,
    order: usize,
    declarations: &'a [Declaration],
}

fn user_agent_style(dom: &Dom, node_id: NodeId, parent_color: Rgba) -> ComputedStyle {
    let mut style = ComputedStyle {
        display: DisplayMode::Inline,
        flex_direction: FlexDirection::Row,
        justify_content: JustifyContent::FlexStart,
        align_items: AlignItems::Stretch,
        gap: 0,
        grid_columns: Vec::new(),
        border_radius: 0,
        color: parent_color,
        bg_color: None,
        border_color: None,
        width: None,
        height: None,
        width_len: None,
        height_len: None,
        position: PositionMode::Static,
        top: None,
        left: None,
        right: None,
        bottom: None,
        z_index: 0,
        overflow: OverflowMode::Visible,
        margin: Edges::default(),
        padding: Edges::default(),
        font_scale: 1,
        font_mono: false,
    };

    let Some(tag) = dom.tag_name(node_id) else {
        return style;
    };

    match tag {
        "head" | "title" | "meta" | "link" | "script" | "style" => {
            style.display = DisplayMode::None;
        }
        "html" | "div" | "section" | "main" | "header" | "footer" | "form" | "hr" => {
            style.display = DisplayMode::Block;
        }
        "body" => {
            style.display = DisplayMode::Block;
            style.color = Rgba::rgb(24, 24, 24);
            style.bg_color = Some(Rgba::rgb(255, 255, 255));
            style.padding = Edges::all(8);
        }
        "h1" => {
            style.display = DisplayMode::Block;
            style.margin = Edges::symmetric(8, 0);
            style.font_scale = 2;
        }
        "h2" | "h3" | "h4" | "h5" | "h6" => {
            style.display = DisplayMode::Block;
            style.margin = Edges::symmetric(6, 0);
        }
        "p" => {
            style.display = DisplayMode::Block;
            style.margin = Edges {
                top: 4,
                right: 0,
                bottom: 8,
                left: 0,
            };
        }
        "ul" | "ol" => {
            style.display = DisplayMode::Block;
            style.margin = Edges {
                top: 4,
                right: 0,
                bottom: 8,
                left: 0,
            };
            style.padding = Edges {
                top: 0,
                right: 0,
                bottom: 0,
                left: 16,
            };
        }
        "li" => {
            style.display = DisplayMode::Block;
            style.margin = Edges::symmetric(2, 0);
        }
        "a" => {
            style.display = DisplayMode::Inline;
            style.color = Rgba::rgb(0, 80, 200);
        }
        "label" => {
            style.display = DisplayMode::Block;
            style.margin = Edges {
                top: 4,
                right: 0,
                bottom: 2,
                left: 0,
            };
        }
        "img" | "svg" | "canvas" => {
            style.display = DisplayMode::Block;
            style.margin = Edges::symmetric(4, 0);
        }
        "button" => {
            style.display = DisplayMode::Block;
            style.color = Rgba::rgb(20, 20, 20);
            style.bg_color = Some(Rgba::rgb(228, 232, 240));
            style.border_color = Some(Rgba::rgb(90, 100, 115));
            style.padding = Edges::symmetric(4, 8);
            style.margin = Edges::symmetric(4, 0);
        }
        "input" => {
            let input_type = dom.attr(node_id, "type").unwrap_or("text");
            if input_type.eq_ignore_ascii_case("hidden") {
                style.display = DisplayMode::None;
            } else if input_type.eq_ignore_ascii_case("submit")
                || input_type.eq_ignore_ascii_case("button")
                || input_type.eq_ignore_ascii_case("reset")
            {
                style.display = DisplayMode::Block;
                style.color = Rgba::rgb(20, 20, 20);
                style.bg_color = Some(Rgba::rgb(228, 232, 240));
                style.border_color = Some(Rgba::rgb(90, 100, 115));
                style.padding = Edges::symmetric(4, 8);
                style.margin = Edges::symmetric(4, 0);
            } else {
                style.display = DisplayMode::Block;
                style.color = Rgba::rgb(20, 20, 20);
                style.bg_color = Some(Rgba::rgb(255, 255, 255));
                style.border_color = Some(Rgba::rgb(110, 120, 135));
                style.padding = Edges::symmetric(4, 6);
                style.margin = Edges {
                    top: 2,
                    right: 0,
                    bottom: 6,
                    left: 0,
                };
            }
        }
        "textarea" => {
            style.display = DisplayMode::Block;
            style.color = Rgba::rgb(20, 20, 20);
            style.bg_color = Some(Rgba::rgb(255, 255, 255));
            style.border_color = Some(Rgba::rgb(110, 120, 135));
            style.padding = Edges::symmetric(4, 6);
            style.margin = Edges {
                top: 2,
                right: 0,
                bottom: 6,
                left: 0,
            };
        }
        "select" => {
            style.display = DisplayMode::Block;
            style.color = Rgba::rgb(20, 20, 20);
            style.bg_color = Some(Rgba::rgb(248, 250, 252));
            style.border_color = Some(Rgba::rgb(100, 116, 139));
            style.padding = Edges::symmetric(4, 6);
            style.margin = Edges {
                top: 2,
                right: 0,
                bottom: 6,
                left: 0,
            };
        }
        "table" => {
            style.display = DisplayMode::Block;
            style.bg_color = Some(Rgba::rgb(255, 255, 255));
            style.border_color = Some(Rgba::rgb(148, 163, 184));
            style.margin = Edges::symmetric(6, 0);
        }
        "thead" | "tbody" | "tfoot" | "tr" => {
            style.display = DisplayMode::Block;
        }
        "th" => {
            style.display = DisplayMode::Block;
            style.color = Rgba::rgb(15, 23, 42);
            style.bg_color = Some(Rgba::rgb(226, 232, 240));
            style.border_color = Some(Rgba::rgb(148, 163, 184));
            style.padding = Edges::symmetric(4, 6);
        }
        "td" => {
            style.display = DisplayMode::Block;
            style.border_color = Some(Rgba::rgb(203, 213, 225));
            style.padding = Edges::symmetric(4, 6);
        }
        "pre" => {
            style.display = DisplayMode::Block;
            style.color = Rgba::rgb(226, 232, 240);
            style.bg_color = Some(Rgba::rgb(24, 34, 48));
            style.border_color = Some(Rgba::rgb(71, 85, 105));
            style.padding = Edges::all(8);
            style.margin = Edges::symmetric(6, 0);
            style.font_mono = true;
        }
        "code" | "kbd" | "tt" => {
            style.display = DisplayMode::Inline;
            style.color = Rgba::rgb(180, 35, 24);
            style.bg_color = Some(Rgba::rgb(226, 232, 240));
            style.font_mono = true;
        }
        "blockquote" => {
            style.display = DisplayMode::Block;
            style.color = Rgba::rgb(51, 65, 85);
            style.bg_color = Some(Rgba::rgb(241, 245, 249));
            style.padding = Edges {
                top: 6,
                right: 8,
                bottom: 6,
                left: 12,
            };
            style.margin = Edges::symmetric(6, 0);
        }
        _ => {}
    }

    style
}

fn apply_declaration(
    style: &mut ComputedStyle,
    decl: &Declaration,
    vars: &BTreeMap<String, String>,
) {
    if decl.property.starts_with("--") {
        return;
    }
    let expanded = resolve_css_vars(strip_important(&decl.value), vars);
    let raw_val = expanded.trim();
    match decl.property.as_str() {
        "color" => {
            if let Some(c) = parse_color(raw_val) {
                style.color = c;
            }
        }
        "background" | "background-color" => {
            if raw_val.eq_ignore_ascii_case("none") || raw_val.eq_ignore_ascii_case("transparent") {
                style.bg_color = None;
            } else if let Some(c) = parse_color(raw_val) {
                style.bg_color = if c.a == 0 { None } else { Some(c) };
            } else {
                for tok in raw_val.split_whitespace() {
                    if let Some(c) = parse_color(tok) {
                        style.bg_color = if c.a == 0 { None } else { Some(c) };
                        break;
                    }
                }
            }
        }
        "border" => {
            if raw_val.eq_ignore_ascii_case("none") || raw_val == "0" {
                style.border_color = None;
            } else {
                for tok in raw_val.split_whitespace() {
                    if let Some(c) = parse_color(tok) {
                        style.border_color = if c.a == 0 { None } else { Some(c) };
                        break;
                    }
                }
            }
        }
        "border-color" => {
            if raw_val.eq_ignore_ascii_case("none") || raw_val.eq_ignore_ascii_case("transparent") {
                style.border_color = None;
            } else if let Some(c) = parse_color(raw_val) {
                style.border_color = if c.a == 0 { None } else { Some(c) };
            }
        }
        "width" => {
            if raw_val.eq_ignore_ascii_case("auto") {
                style.width = None;
                style.width_len = None;
            } else if let Some(len) = parse_css_length(raw_val) {
                style.width_len = Some(len);
                if matches!(len, CssLength::Px(_) | CssLength::Rem(_) | CssLength::Em(_)) {
                    let px = resolve_length(len, 0, 0, 0, style.font_scale.max(1) * 16);
                    if px >= 0 {
                        style.width = Some(px as u32);
                    }
                }
            }
        }
        "height" => {
            if raw_val.eq_ignore_ascii_case("auto") {
                style.height = None;
                style.height_len = None;
            } else if let Some(len) = parse_css_length(raw_val) {
                style.height_len = Some(len);
                if matches!(len, CssLength::Px(_) | CssLength::Rem(_) | CssLength::Em(_)) {
                    let px = resolve_length(len, 0, 0, 0, style.font_scale.max(1) * 16);
                    if px >= 0 {
                        style.height = Some(px as u32);
                    }
                }
            }
        }
        "position" => {
            if let Some(pos) = parse_position_mode(raw_val) {
                style.position = pos;
            }
        }
        "top" => style.top = parse_css_length(raw_val),
        "left" => style.left = parse_css_length(raw_val),
        "right" => style.right = parse_css_length(raw_val),
        "bottom" => style.bottom = parse_css_length(raw_val),
        "z-index" => {
            if raw_val.eq_ignore_ascii_case("auto") {
                style.z_index = 0;
            } else if let Ok(z) = raw_val.parse::<i32>() {
                style.z_index = z;
            }
        }
        "overflow" | "overflow-x" | "overflow-y" => {
            if let Some(tok) = raw_val.split_whitespace().next()
                && let Some(ov) = parse_overflow_mode(tok)
            {
                style.overflow = ov;
            }
        }
        "margin" => {
            if let Some(edges) = parse_edges_shorthand(raw_val) {
                style.margin = edges;
            }
        }
        "margin-top" => {
            if let Some(v) = parse_px_signed(raw_val) {
                style.margin.top = v;
            }
        }
        "margin-right" => {
            if let Some(v) = parse_px_signed(raw_val) {
                style.margin.right = v;
            }
        }
        "margin-bottom" => {
            if let Some(v) = parse_px_signed(raw_val) {
                style.margin.bottom = v;
            }
        }
        "margin-left" => {
            if let Some(v) = parse_px_signed(raw_val) {
                style.margin.left = v;
            }
        }
        "padding" => {
            if let Some(edges) = parse_edges_shorthand(raw_val) {
                style.padding = edges;
            }
        }
        "padding-top" => {
            if let Some(v) = parse_px_signed(raw_val) {
                style.padding.top = v.max(0);
            }
        }
        "padding-right" => {
            if let Some(v) = parse_px_signed(raw_val) {
                style.padding.right = v.max(0);
            }
        }
        "padding-bottom" => {
            if let Some(v) = parse_px_signed(raw_val) {
                style.padding.bottom = v.max(0);
            }
        }
        "padding-left" => {
            if let Some(v) = parse_px_signed(raw_val) {
                style.padding.left = v.max(0);
            }
        }
        "display" => {
            let lower = raw_val.to_ascii_lowercase();
            match lower.as_str() {
                "flex" | "inline-flex" => style.display = DisplayMode::Flex,
                "grid" | "inline-grid" => style.display = DisplayMode::Grid,
                "block" | "list-item" => style.display = DisplayMode::Block,
                "inline" | "inline-block" => style.display = DisplayMode::Inline,
                "none" => style.display = DisplayMode::None,
                _ => {}
            }
        }
        "grid-template-columns" => {
            let tracks = parse_grid_template_columns(raw_val);
            if !tracks.is_empty() {
                style.grid_columns = tracks;
            }
        }
        "border-radius" => {
            if let Some(first_tok) = raw_val.split_whitespace().next()
                && let Some(px) = parse_px_nonneg(first_tok)
            {
                style.border_radius = px.min(32);
            }
        }
        "flex-direction" => {
            let lower = raw_val.to_ascii_lowercase();
            match lower.as_str() {
                "row" | "row-reverse" => style.flex_direction = FlexDirection::Row,
                "column" | "column-reverse" => style.flex_direction = FlexDirection::Column,
                _ => {}
            }
        }
        "justify-content" => {
            let lower = raw_val.to_ascii_lowercase();
            match lower.as_str() {
                "flex-start" | "start" | "left" => {
                    style.justify_content = JustifyContent::FlexStart
                }
                "center" => style.justify_content = JustifyContent::Center,
                "flex-end" | "end" | "right" => style.justify_content = JustifyContent::FlexEnd,
                "space-between" | "space-around" | "space-evenly" => {
                    style.justify_content = JustifyContent::SpaceBetween
                }
                _ => {}
            }
        }
        "align-items" => {
            let lower = raw_val.to_ascii_lowercase();
            match lower.as_str() {
                "stretch" => style.align_items = AlignItems::Stretch,
                "flex-start" | "start" => style.align_items = AlignItems::FlexStart,
                "center" => style.align_items = AlignItems::Center,
                "flex-end" | "end" => style.align_items = AlignItems::FlexEnd,
                _ => {}
            }
        }
        "gap" | "row-gap" | "column-gap" => {
            if let Some(first_tok) = raw_val.split_whitespace().next()
                && let Some(px) = parse_px_nonneg(first_tok)
            {
                style.gap = px;
            }
        }
        "font-size" => {
            if let Some(px) = parse_px_nonneg(raw_val) {
                style.font_scale = if px >= 30 {
                    3
                } else if px >= 20 {
                    2
                } else {
                    1
                };
            }
        }
        "font-family" => {
            style.font_mono = crate::typography::is_monospace_font_family(raw_val);
        }
        _ => {}
    }
}

fn matches_simple(dom: &Dom, node_id: NodeId, sel: &SimpleSelector) -> bool {
    let Some(node) = dom.get(node_id) else {
        return false;
    };
    let NodeKind::Element(el) = &node.kind else {
        return false;
    };
    if let Some(tag) = &sel.tag
        && !el.tag.eq_ignore_ascii_case(tag)
    {
        return false;
    }
    if let Some(id) = &sel.id {
        let Some(node_id_attr) = dom.attr(node_id, "id") else {
            return false;
        };
        if node_id_attr != id {
            return false;
        }
    }
    if !sel.classes.is_empty() {
        let Some(class_attr) = dom.attr(node_id, "class") else {
            return false;
        };
        for required in &sel.classes {
            if !class_attr.split_whitespace().any(|c| c == required) {
                return false;
            }
        }
    }
    true
}

pub(crate) fn parse_selector(input: &str) -> Option<Selector> {
    let mut parts = Vec::new();
    for raw_part in input.split_whitespace() {
        if raw_part == ">" || raw_part == "+" || raw_part == "~" {
            continue;
        }
        parts.push(parse_simple_selector(raw_part)?);
    }
    if parts.is_empty() {
        None
    } else {
        Some(Selector { parts })
    }
}

fn parse_simple_selector(input: &str) -> Option<SimpleSelector> {
    if input.is_empty() {
        return None;
    }
    if input == "*" {
        return Some(SimpleSelector {
            tag: None,
            id: None,
            classes: Vec::new(),
        });
    }
    if input.eq_ignore_ascii_case(":root") {
        return Some(SimpleSelector {
            tag: Some(String::from("html")),
            id: None,
            classes: Vec::new(),
        });
    }

    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut pos = 0usize;
    let mut tag = None;
    let mut id = None;
    let mut classes = Vec::new();

    if bytes[pos] != b'.' && bytes[pos] != b'#' {
        let start = pos;
        while pos < len && bytes[pos] != b'.' && bytes[pos] != b'#' {
            pos += 1;
        }
        let raw_tag = &input[start..pos];
        if raw_tag != "*" {
            if !raw_tag.bytes().all(is_ident_byte) {
                return None;
            }
            tag = Some(raw_tag.to_ascii_lowercase());
        }
    }

    while pos < len {
        let marker = bytes[pos];
        pos += 1;
        let start = pos;
        while pos < len && bytes[pos] != b'.' && bytes[pos] != b'#' {
            pos += 1;
        }
        let name = &input[start..pos];
        if name.is_empty() || !name.bytes().all(is_ident_byte) {
            return None;
        }
        match marker {
            b'#' => id = Some(name.to_string()),
            b'.' => classes.push(name.to_string()),
            _ => return None,
        }
    }

    Some(SimpleSelector { tag, id, classes })
}

fn parse_declarations(input: &str) -> Vec<Declaration> {
    let mut decls = Vec::new();
    for part in input.split(';') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((prop, val)) = trimmed.split_once(':') else {
            continue;
        };
        let prop = prop.trim().to_ascii_lowercase();
        let val = val.trim();
        if !prop.is_empty() && !val.is_empty() {
            decls.push(Declaration {
                property: prop,
                value: val.to_string(),
            });
        }
    }
    decls
}

fn strip_css_comments(css: &str) -> String {
    let bytes = css.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut pos = 0usize;

    while pos < len {
        if pos + 1 < len && bytes[pos] == b'/' && bytes[pos + 1] == b'*' {
            pos += 2;
            while pos + 1 < len && !(bytes[pos] == b'*' && bytes[pos + 1] == b'/') {
                pos += 1;
            }
            pos = if pos + 1 < len { pos + 2 } else { len };
        } else {
            let start = pos;
            while pos < len && !(pos + 1 < len && bytes[pos] == b'/' && bytes[pos + 1] == b'*') {
                pos += 1;
            }
            out.push_str(&css[start..pos]);
        }
    }
    out
}

fn strip_important(val: &str) -> &str {
    let trimmed = val.trim();
    if trimmed.len() >= 10 {
        let split = trimmed.len() - 10;
        if trimmed.is_char_boundary(split) && trimmed[split..].eq_ignore_ascii_case("!important") {
            return trimmed[..split].trim();
        }
    }
    trimmed
}

fn parse_hex_color(hex: &str) -> Option<Rgba> {
    let bytes = hex.as_bytes();
    match bytes.len() {
        3 => {
            let r = hex_nibble(bytes[0])? * 17;
            let g = hex_nibble(bytes[1])? * 17;
            let b = hex_nibble(bytes[2])? * 17;
            Some(Rgba::rgb(r, g, b))
        }
        4 => {
            let r = hex_nibble(bytes[0])? * 17;
            let g = hex_nibble(bytes[1])? * 17;
            let b = hex_nibble(bytes[2])? * 17;
            let a = hex_nibble(bytes[3])? * 17;
            Some(Rgba::new(r, g, b, a))
        }
        6 => {
            let r = hex_byte(bytes[0], bytes[1])?;
            let g = hex_byte(bytes[2], bytes[3])?;
            let b = hex_byte(bytes[4], bytes[5])?;
            Some(Rgba::rgb(r, g, b))
        }
        8 => {
            let r = hex_byte(bytes[0], bytes[1])?;
            let g = hex_byte(bytes[2], bytes[3])?;
            let b = hex_byte(bytes[4], bytes[5])?;
            let a = hex_byte(bytes[6], bytes[7])?;
            Some(Rgba::new(r, g, b, a))
        }
        _ => None,
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn hex_byte(hi: u8, lo: u8) -> Option<u8> {
    Some((hex_nibble(hi)? << 4) | hex_nibble(lo)?)
}

fn parse_rgb_func(inner: &str, expect_alpha: bool) -> Option<Rgba> {
    let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
    if expect_alpha {
        if parts.len() != 4 {
            return None;
        }
        let r = parts[0].parse::<u8>().ok()?;
        let g = parts[1].parse::<u8>().ok()?;
        let b = parts[2].parse::<u8>().ok()?;
        let a = parse_alpha_component(parts[3])?;
        Some(Rgba::new(r, g, b, a))
    } else {
        if parts.len() != 3 {
            return None;
        }
        let r = parts[0].parse::<u8>().ok()?;
        let g = parts[1].parse::<u8>().ok()?;
        let b = parts[2].parse::<u8>().ok()?;
        Some(Rgba::rgb(r, g, b))
    }
}

fn parse_alpha_component(s: &str) -> Option<u8> {
    if let Ok(v) = s.parse::<u8>() {
        return Some(if v <= 1 { v * 255 } else { v });
    }
    let (whole, frac) = s.split_once('.')?;
    let whole_num = if whole.is_empty() {
        0u32
    } else {
        whole.parse::<u32>().ok()?
    };
    if whole_num >= 1 {
        return Some(255);
    }
    let mut scaled = 0u32;
    let mut weight = 100u32;
    for b in frac.bytes().take(3) {
        if !b.is_ascii_digit() {
            return None;
        }
        scaled += u32::from(b - b'0') * weight;
        weight /= 10;
    }
    Some(((scaled * 255 + 500) / 1000).min(255) as u8)
}

fn parse_edges_shorthand(raw: &str) -> Option<Edges> {
    let mut vals = Vec::new();
    for tok in raw.split_whitespace() {
        if tok.eq_ignore_ascii_case("auto") {
            vals.push(0);
        } else {
            vals.push(parse_px_signed(tok)?);
        }
    }
    match vals.as_slice() {
        [a] => Some(Edges::all(*a)),
        [v, h] => Some(Edges::symmetric(*v, *h)),
        [t, h, b] => Some(Edges {
            top: *t,
            right: *h,
            bottom: *b,
            left: *h,
        }),
        [t, r, b, l] => Some(Edges {
            top: *t,
            right: *r,
            bottom: *b,
            left: *l,
        }),
        _ => None,
    }
}

fn parse_px_nonneg(raw: &str) -> Option<u32> {
    let v = parse_px_signed(raw)?;
    if v < 0 { None } else { Some(v as u32) }
}

fn parse_px_signed(raw: &str) -> Option<i32> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(num) = strip_suffix_ci(trimmed, "px") {
        return parse_integer_like(num);
    }
    if let Some(num) = strip_suffix_ci(trimmed, "rem").or_else(|| strip_suffix_ci(trimmed, "em")) {
        return parse_integer_like(num).map(|v| v.saturating_mul(16));
    }
    parse_integer_like(trimmed)
}

fn parse_integer_like(s: &str) -> Option<i32> {
    let trimmed = s.trim();
    let int_part = trimmed.split('.').next()?;
    int_part.parse::<i32>().ok()
}

fn strip_suffix_ci<'a>(s: &'a str, suffix: &str) -> Option<&'a str> {
    if s.len() < suffix.len() {
        return None;
    }
    let split = s.len() - suffix.len();
    if !s.is_char_boundary(split) {
        return None;
    }
    s[split..]
        .eq_ignore_ascii_case(suffix)
        .then_some(&s[..split])
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

fn skip_ws(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
}

fn parse_grid_template_columns(raw: &str) -> Vec<GridTrack> {
    let mut tracks = Vec::new();
    let trimmed = raw.trim();
    // Handle `repeat(N, <track>)` cleanly.
    if let Some(rest) = trimmed
        .strip_prefix("repeat(")
        .and_then(|s| s.strip_suffix(')'))
        && let Some((cnt_s, track_s)) = rest.split_once(',')
        && let Ok(cnt) = cnt_s.trim().parse::<usize>()
        && let Some(track) = parse_single_grid_track(track_s.trim())
    {
        for _ in 0..cnt.clamp(1, 16) {
            tracks.push(track);
        }
        return tracks;
    }
    for tok in trimmed.split_whitespace().take(16) {
        if let Some(t) = parse_single_grid_track(tok) {
            tracks.push(t);
        }
    }
    tracks
}

fn parse_single_grid_track(tok: &str) -> Option<GridTrack> {
    if let Some(num) = strip_suffix_ci(tok, "fr") {
        let n = num.trim().split('.').next()?.parse::<u32>().ok()?;
        return Some(GridTrack::Fr(n.max(1)));
    }
    if let Some(px) = parse_px_nonneg(tok) {
        return Some(GridTrack::Px(px.max(1)));
    }
    if tok.eq_ignore_ascii_case("auto") {
        return Some(GridTrack::Fr(1));
    }
    None
}

fn skip_balanced_braces(bytes: &[u8], pos: &mut usize) {
    let mut depth = 0usize;
    while *pos < bytes.len() {
        match bytes[*pos] {
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    *pos += 1;
                    return;
                }
            }
            _ => {}
        }
        *pos += 1;
    }
}
