// SPDX-License-Identifier: Apache-2.0
//! Accessible form label resolution and `GET`/`POST` `application/x-www-form-urlencoded` submission.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use crate::dom::{Dom, NodeId, NodeKind};
use crate::error::WebError;
use crate::url::{percent_encode_form, resolve_url};

/// HTTP request method produced by HTML form submission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HttpMethod {
    Get,
    Post,
}

/// Serialized HTML form submission payload ready for network dispatch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormSubmission {
    pub method: HttpMethod,
    pub url: String,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

/// Resolves the accessible label of an `<input>` or `<textarea>` control via
/// `aria-label`, `<label for="id">`, enclosing `<label>`, `placeholder`, or `name`.
pub fn accessible_label(dom: &Dom, node_id: NodeId) -> String {
    if let Some(aria) = dom.attr(node_id, "aria-label") {
        let trimmed = collapse_ws(aria);
        if !trimmed.is_empty() {
            return trimmed;
        }
    }

    if let Some(id_attr) = dom.attr(node_id, "id")
        && !id_attr.is_empty()
    {
        for label_id in dom.find_by_tag("label") {
            if dom.attr(label_id, "for") == Some(id_attr) {
                let text = collapse_ws(&dom.text_content(label_id));
                if !text.is_empty() {
                    return text;
                }
            }
        }
    }

    if let Some(label_id) = dom.ancestor_by_tag(node_id, "label") {
        let text = collapse_ws(&label_text_excluding_controls(dom, label_id));
        if !text.is_empty() {
            return text;
        }
    }

    if let Some(placeholder) = dom.attr(node_id, "placeholder") {
        let trimmed = collapse_ws(placeholder);
        if !trimmed.is_empty() {
            return trimmed;
        }
    }

    if let Some(name) = dom.attr(node_id, "name") {
        let trimmed = collapse_ws(name);
        if !trimmed.is_empty() {
            return trimmed;
        }
    }

    String::new()
}

/// Returns `true` if `node_id` is a form submit button (`<input type="submit">` or
/// submit-capable `<button>`) enclosed inside a `<form>`.
pub fn is_submit_control(dom: &Dom, node_id: NodeId) -> bool {
    if dom.ancestor_by_tag(node_id, "form").is_none() {
        return false;
    }
    match dom.tag_name(node_id) {
        Some("input") => dom
            .attr(node_id, "type")
            .is_some_and(|t| t.eq_ignore_ascii_case("submit")),
        Some("button") => match dom.attr(node_id, "type") {
            None => true,
            Some(t) => t.eq_ignore_ascii_case("submit"),
        },
        _ => false,
    }
}

/// Builds a [`FormSubmission`] for the `<form>` containing (or equal to) `trigger_node_id`.
pub fn build_form_submission(
    dom: &Dom,
    base_url: &str,
    trigger_node_id: NodeId,
) -> Result<FormSubmission, WebError> {
    let form_id = if dom.tag_name(trigger_node_id) == Some("form") {
        trigger_node_id
    } else {
        dom.ancestor_by_tag(trigger_node_id, "form")
            .ok_or(WebError::NoForm)?
    };

    let method = match dom.attr(form_id, "method") {
        Some(m) if m.trim().eq_ignore_ascii_case("post") => HttpMethod::Post,
        _ => HttpMethod::Get,
    };

    let raw_action = dom.attr(form_id, "action").unwrap_or("").trim();
    let mut action_url = resolve_url(base_url, raw_action);
    if raw_action.is_empty()
        && method == HttpMethod::Get
        && let Some((without_query, _)) = action_url.split_once('?')
    {
        action_url = without_query.to_string();
    }

    let pairs = collect_form_pairs(dom, form_id, trigger_node_id);
    let encoded = encode_form_pairs(&pairs);

    match method {
        HttpMethod::Get => {
            let base_no_frag = action_url.split('#').next().unwrap_or(&action_url);
            let url = if encoded.is_empty() {
                base_no_frag.to_string()
            } else if base_no_frag.contains('?') {
                if base_no_frag.ends_with('?') || base_no_frag.ends_with('&') {
                    format!("{base_no_frag}{encoded}")
                } else {
                    format!("{base_no_frag}&{encoded}")
                }
            } else {
                format!("{base_no_frag}?{encoded}")
            };
            Ok(FormSubmission {
                method: HttpMethod::Get,
                url,
                content_type: None,
                body: Vec::new(),
            })
        }
        HttpMethod::Post => Ok(FormSubmission {
            method: HttpMethod::Post,
            url: action_url,
            content_type: Some(String::from("application/x-www-form-urlencoded")),
            body: encoded.into_bytes(),
        }),
    }
}

fn collect_form_pairs(
    dom: &Dom,
    form_id: NodeId,
    trigger_node_id: NodeId,
) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    let mut stack = vec![form_id];

    while let Some(id) = stack.pop() {
        let Some(node) = dom.get(id) else {
            continue;
        };
        if id != form_id
            && let NodeKind::Element(el) = &node.kind
            && dom.attr(id, "disabled").is_none()
        {
            match el.tag.as_str() {
                "input" => {
                    if let Some(name) = dom.attr(id, "name")
                        && !name.is_empty()
                    {
                        let ty = dom.attr(id, "type").unwrap_or("text");
                        if ty.eq_ignore_ascii_case("button") || ty.eq_ignore_ascii_case("reset") {
                            // Non-submittable buttons are excluded.
                        } else if ty.eq_ignore_ascii_case("submit") {
                            if id == trigger_node_id {
                                let val = dom.attr(id, "value").unwrap_or("");
                                pairs.push((name.to_string(), val.to_string()));
                            }
                        } else if ty.eq_ignore_ascii_case("checkbox")
                            || ty.eq_ignore_ascii_case("radio")
                        {
                            if dom.attr(id, "checked").is_some() {
                                let val = dom.attr(id, "value").unwrap_or("on");
                                pairs.push((name.to_string(), val.to_string()));
                            }
                        } else {
                            let val = dom.attr(id, "value").unwrap_or("");
                            pairs.push((name.to_string(), val.to_string()));
                        }
                    }
                }
                "textarea" => {
                    if let Some(name) = dom.attr(id, "name")
                        && !name.is_empty()
                    {
                        let val = dom
                            .attr(id, "value")
                            .map(ToString::to_string)
                            .unwrap_or_else(|| dom.text_content(id));
                        pairs.push((name.to_string(), val));
                    }
                }
                "select" => {
                    if let Some(name) = dom.attr(id, "name")
                        && !name.is_empty()
                        && let Some((val, _)) = selected_option(dom, id)
                    {
                        pairs.push((name.to_string(), val));
                    }
                }
                "button" => {
                    if id == trigger_node_id
                        && is_submit_control(dom, id)
                        && let Some(name) = dom.attr(id, "name")
                        && !name.is_empty()
                    {
                        let val = dom.attr(id, "value").unwrap_or("");
                        pairs.push((name.to_string(), val.to_string()));
                    }
                }
                _ => {}
            }
        }

        for &child in node.children.iter().rev() {
            stack.push(child);
        }
    }

    pairs
}

fn encode_form_pairs(pairs: &[(String, String)]) -> String {
    let mut out = String::new();
    for (idx, (name, value)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        out.push_str(&percent_encode_form(name));
        out.push('=');
        out.push_str(&percent_encode_form(value));
    }
    out
}

fn label_text_excluding_controls(dom: &Dom, label_id: NodeId) -> String {
    let mut out = String::new();
    let mut stack = vec![label_id];
    while let Some(id) = stack.pop() {
        let Some(node) = dom.get(id) else {
            continue;
        };
        match &node.kind {
            NodeKind::Text(t) => out.push_str(t),
            NodeKind::Element(el) => {
                if matches!(el.tag.as_str(), "input" | "button" | "textarea" | "select") {
                    continue;
                }
                for &child in node.children.iter().rev() {
                    stack.push(child);
                }
            }
            NodeKind::Document => {}
        }
    }
    out
}

fn collapse_ws(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_ws = true;
    for ch in s.chars() {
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
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Collects `(value, label)` pairs from direct or nested `<option>` elements of `select_id`.
pub fn select_options(dom: &Dom, select_id: NodeId) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut stack = vec![select_id];
    while let Some(id) = stack.pop() {
        let Some(node) = dom.get(id) else {
            continue;
        };
        if id != select_id
            && let NodeKind::Element(el) = &node.kind
            && el.tag == "option"
        {
            let label = collapse_ws(&dom.text_content(id));
            let val = dom
                .attr(id, "value")
                .map(ToString::to_string)
                .unwrap_or_else(|| label.clone());
            out.push((
                val,
                if label.is_empty() {
                    String::from(" ")
                } else {
                    label
                },
            ));
            continue;
        }
        for &child in node.children.iter().rev() {
            stack.push(child);
        }
    }
    out
}

/// Resolves the currently selected `(value, label)` of a `<select>` control.
pub fn selected_option(dom: &Dom, select_id: NodeId) -> Option<(String, String)> {
    let opts = select_options(dom, select_id);
    if opts.is_empty() {
        return None;
    }
    if let Some(cur) = dom.attr(select_id, "value")
        && let Some(found) = opts.iter().find(|(v, _)| v == cur)
    {
        return Some(found.clone());
    }
    // Check explicit `<option selected>` attribute in DOM order.
    let mut stack = vec![select_id];
    while let Some(id) = stack.pop() {
        let Some(node) = dom.get(id) else {
            continue;
        };
        if id != select_id
            && let NodeKind::Element(el) = &node.kind
            && el.tag == "option"
            && dom.attr(id, "selected").is_some()
        {
            let label = collapse_ws(&dom.text_content(id));
            let val = dom
                .attr(id, "value")
                .map(ToString::to_string)
                .unwrap_or_else(|| label.clone());
            return Some((val, label));
        }
        for &child in node.children.iter().rev() {
            stack.push(child);
        }
    }
    opts.into_iter().next()
}
