// SPDX-License-Identifier: Apache-2.0
//! Bounded HTML5 tokenizer, entity decoder, and tree builder.

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use crate::dom::{Dom, NodeId};

/// Hard cap on DOM element nesting depth to prevent stack/memory blowup on malformed input.
pub const MAX_HTML_DEPTH: usize = 128;

/// Parses an HTML5 document into a [`Dom`], preserving all valid UTF-8 codepoints verbatim.
pub fn parse_html(input: &str) -> Dom {
    let mut dom = Dom::new();
    let mut open_stack: Vec<NodeId> = vec![Dom::ROOT_ID];
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut pos = 0usize;

    while pos < len {
        if bytes[pos] != b'<' {
            let start = pos;
            while pos < len && bytes[pos] != b'<' {
                pos += 1;
            }
            let raw = &input[start..pos];
            let decoded = decode_html_entities(raw);
            if !decoded.is_empty() {
                let text_id = dom.create_text(&decoded);
                let parent = *open_stack.last().unwrap_or(&Dom::ROOT_ID);
                dom.append_child(parent, text_id);
            }
            continue;
        }

        // Comment: <!-- ... -->
        if input[pos..].starts_with("<!--") {
            pos += 4;
            if let Some(end_rel) = input[pos..].find("-->") {
                pos += end_rel + 3;
            } else {
                pos = len;
            }
            continue;
        }

        // Declaration or DOCTYPE: <!...> or <?...>
        if pos + 1 < len && (bytes[pos + 1] == b'!' || bytes[pos + 1] == b'?') {
            pos += 2;
            while pos < len && bytes[pos] != b'>' {
                pos += 1;
            }
            if pos < len {
                pos += 1;
            }
            continue;
        }

        // End tag: </tag>
        if pos + 1 < len && bytes[pos + 1] == b'/' {
            pos += 2;
            skip_ascii_ws(bytes, &mut pos);
            let name_start = pos;
            while pos < len && is_tag_name_byte(bytes[pos]) {
                pos += 1;
            }
            let tag = input[name_start..pos].to_ascii_lowercase();
            while pos < len && bytes[pos] != b'>' {
                pos += 1;
            }
            if pos < len {
                pos += 1;
            }
            if !tag.is_empty() {
                close_tag(&dom, &mut open_stack, &tag);
            }
            continue;
        }

        // Start tag: <tag ...>
        if pos + 1 < len && bytes[pos + 1].is_ascii_alphabetic() {
            let (tag, attrs, self_closing, next_pos) = parse_start_tag(input, pos);
            pos = next_pos;

            auto_close_before_open(&dom, &mut open_stack, &tag);
            let elem_id = dom.create_element(&tag, attrs);
            let parent = *open_stack.last().unwrap_or(&Dom::ROOT_ID);
            dom.append_child(parent, elem_id);

            let is_void = self_closing || is_void_tag(&tag);
            if !is_void && (tag == "script" || tag == "style") {
                let (raw_body, after_close) = consume_raw_text(input, pos, &tag);
                if !raw_body.is_empty() {
                    let text_id = dom.create_text(raw_body);
                    dom.append_child(elem_id, text_id);
                }
                pos = after_close;
            } else if !is_void && open_stack.len() <= MAX_HTML_DEPTH {
                open_stack.push(elem_id);
            }
            continue;
        }

        // Lone '<' not starting a tag: emit verbatim as text.
        let text_id = dom.create_text("<");
        let parent = *open_stack.last().unwrap_or(&Dom::ROOT_ID);
        dom.append_child(parent, text_id);
        pos += 1;
    }

    dom
}

/// Decodes named (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`, `&nbsp;`, ...) and numeric
/// (`&#DEC;`, `&#xHEX;`) HTML character references while preserving all UTF-8 codepoints.
pub fn decode_html_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut pos = 0usize;

    while pos < len {
        if bytes[pos] != b'&' {
            let start = pos;
            while pos < len && bytes[pos] != b'&' {
                pos += 1;
            }
            out.push_str(&input[start..pos]);
            continue;
        }

        let remaining = &input[pos + 1..];
        let search_limit = remaining.len().min(32);
        let semi_pos = remaining.as_bytes()[..search_limit]
            .iter()
            .position(|&b| b == b';');

        if let Some(semi) = semi_pos {
            let entity = &remaining[..semi];
            if let Some(ch) = decode_single_entity(entity) {
                out.push(ch);
                pos += 1 + semi + 1;
                continue;
            }
        }

        out.push('&');
        pos += 1;
    }

    out
}

fn decode_single_entity(entity: &str) -> Option<char> {
    if let Some(num) = entity.strip_prefix('#') {
        let codepoint = if let Some(hex) = num.strip_prefix('x').or_else(|| num.strip_prefix('X')) {
            if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            u32::from_str_radix(hex, 16).ok()?
        } else {
            if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            num.parse::<u32>().ok()?
        };
        if codepoint == 0 {
            return None;
        }
        return char::from_u32(codepoint);
    }

    match entity {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        "nbsp" => Some('\u{00A0}'),
        "copy" => Some('\u{00A9}'),
        "mdash" => Some('\u{2014}'),
        "ndash" => Some('\u{2013}'),
        "hellip" => Some('\u{2026}'),
        "laquo" => Some('\u{00AB}'),
        "raquo" => Some('\u{00BB}'),
        "iexcl" => Some('\u{00A1}'),
        "iquest" => Some('\u{00BF}'),
        "ntilde" => Some('\u{00F1}'),
        "Ntilde" => Some('\u{00D1}'),
        _ => None,
    }
}

fn parse_start_tag(input: &str, start: usize) -> (String, Vec<(String, String)>, bool, usize) {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut pos = start + 1; // skip '<'

    let name_start = pos;
    while pos < len && is_tag_name_byte(bytes[pos]) {
        pos += 1;
    }
    let tag = input[name_start..pos].to_ascii_lowercase();
    let mut attrs = Vec::new();
    let mut self_closing = false;

    while pos < len {
        skip_ascii_ws(bytes, &mut pos);
        if pos >= len {
            break;
        }
        if bytes[pos] == b'>' {
            pos += 1;
            break;
        }
        if bytes[pos] == b'/' {
            self_closing = true;
            pos += 1;
            if pos < len && bytes[pos] == b'>' {
                pos += 1;
                break;
            }
            continue;
        }

        let attr_start = pos;
        while pos < len
            && !bytes[pos].is_ascii_whitespace()
            && !matches!(bytes[pos], b'=' | b'>' | b'/')
        {
            pos += 1;
        }
        if pos == attr_start {
            pos += 1;
            continue;
        }
        let attr_name = input[attr_start..pos].to_ascii_lowercase();
        skip_ascii_ws(bytes, &mut pos);

        let attr_val = if pos < len && bytes[pos] == b'=' {
            pos += 1;
            skip_ascii_ws(bytes, &mut pos);
            if pos < len && (bytes[pos] == b'"' || bytes[pos] == b'\'') {
                let quote = bytes[pos];
                pos += 1;
                let val_start = pos;
                while pos < len && bytes[pos] != quote {
                    pos += 1;
                }
                let raw_val = &input[val_start..pos];
                if pos < len {
                    pos += 1;
                }
                decode_html_entities(raw_val)
            } else {
                let val_start = pos;
                while pos < len && !bytes[pos].is_ascii_whitespace() && bytes[pos] != b'>' {
                    pos += 1;
                }
                decode_html_entities(&input[val_start..pos])
            }
        } else {
            String::new()
        };

        attrs.push((attr_name, attr_val));
    }

    (tag, attrs, self_closing, pos)
}

fn consume_raw_text<'a>(input: &'a str, start: usize, tag: &str) -> (&'a str, usize) {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let tag_len = tag.len();
    let mut pos = start;

    while pos + 2 + tag_len <= len {
        if bytes[pos] == b'<'
            && bytes[pos + 1] == b'/'
            && input[pos + 2..pos + 2 + tag_len].eq_ignore_ascii_case(tag)
        {
            let after_name = pos + 2 + tag_len;
            if after_name >= len
                || bytes[after_name] == b'>'
                || bytes[after_name].is_ascii_whitespace()
                || bytes[after_name] == b'/'
            {
                let mut end = after_name;
                while end < len && bytes[end] != b'>' {
                    end += 1;
                }
                if end < len {
                    end += 1;
                }
                return (&input[start..pos], end);
            }
        }
        pos += 1;
    }

    (&input[start..], len)
}

fn close_tag(dom: &Dom, open_stack: &mut Vec<NodeId>, tag: &str) {
    for idx in (1..open_stack.len()).rev() {
        if dom.tag_name(open_stack[idx]) == Some(tag) {
            open_stack.truncate(idx);
            return;
        }
    }
}

fn auto_close_before_open(dom: &Dom, open_stack: &mut Vec<NodeId>, new_tag: &str) {
    if let Some(&top) = open_stack.last()
        && let Some(top_tag) = dom.tag_name(top)
        && ((top_tag == "p" && is_p_closing_tag(new_tag)) || (top_tag == "li" && new_tag == "li"))
    {
        open_stack.pop();
    }
}

fn is_void_tag(tag: &str) -> bool {
    matches!(
        tag,
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

fn is_p_closing_tag(tag: &str) -> bool {
    matches!(
        tag,
        "p" | "h1"
            | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "div"
            | "ul"
            | "ol"
            | "li"
            | "form"
            | "section"
            | "main"
            | "header"
            | "footer"
            | "hr"
    )
}

fn is_tag_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b':' || b == b'_'
}

fn skip_ascii_ws(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() && bytes[*pos].is_ascii_whitespace() {
        *pos += 1;
    }
}
