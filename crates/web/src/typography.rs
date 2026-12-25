// SPDX-License-Identifier: Apache-2.0
//! Web typography helpers, scaled heading metrics, and line-wrapping primitives
//! for RusticBrowser's TrueType (`FontFamily::Sans` / `FontFamily::Mono`) display list.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::css::ComputedStyle;
use crate::dom::{Dom, NodeId};

/// Resolves the TrueType display scale (`1..=3`) for a block element based on its
/// HTML tag (`<h1>` defaults to `2`) and computed CSS `font-size` (`font_scale`).
pub(crate) fn effective_block_text_scale(tag: &str, style: &ComputedStyle) -> u8 {
    let css_scale = style.font_scale.clamp(1, 3) as u8;
    if css_scale > 1 {
        css_scale
    } else if tag == "h1" {
        2
    } else {
        1
    }
}

/// Returns whether a CSS `font-family` declaration requests a monospace TrueType face.
pub(crate) fn is_monospace_font_family(raw_val: &str) -> bool {
    let lower = raw_val.to_ascii_lowercase();
    lower.contains("mono")
        || lower.contains("courier")
        || lower.contains("consolas")
        || lower.contains("menlo")
}

/// Splits `text` at a word boundary fitting within `max_chars`.
pub(crate) fn split_line_chunk(text: &str, max_chars: usize, at_line_start: bool) -> (&str, &str) {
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

pub(crate) fn collapse_inline_text(raw: &str, strip_leading_space: bool) -> String {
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

pub(crate) fn list_item_marker(dom: &Dom, li_id: NodeId) -> String {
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

pub(crate) fn parse_u32_attr(dom: &Dom, node_id: NodeId, name: &str) -> Option<u32> {
    let val = dom.attr(node_id, name)?.trim();
    let num = val.strip_suffix("px").unwrap_or(val).trim();
    num.parse::<u32>().ok()
}

pub(crate) fn nonneg_u32(v: i32) -> u32 {
    v.max(0) as u32
}

pub(crate) fn collect_table_cells(dom: &Dom, tr_id: NodeId) -> Vec<NodeId> {
    let Some(tr) = dom.get(tr_id) else {
        return Vec::new();
    };
    tr.children
        .iter()
        .copied()
        .filter(|&cid| matches!(dom.tag_name(cid), Some("td" | "th")))
        .collect()
}
