// SPDX-License-Identifier: Apache-2.0
//! Arena-backed DOM tree representation with lossless UTF-8 text extraction.

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

/// Opaque index of a node inside a [`Dom`] arena.
pub type NodeId = usize;

/// Element tag name and attributes (lowercased on insertion).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ElementData {
    pub tag: String,
    pub attrs: Vec<(String, String)>,
}

/// Payload carried by a [`DomNode`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeKind {
    Document,
    Element(ElementData),
    Text(String),
}

/// Single node inside a [`Dom`] arena.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomNode {
    pub id: NodeId,
    pub parent: Option<NodeId>,
    pub children: Vec<NodeId>,
    pub kind: NodeKind,
}

/// Arena-allocated DOM tree rooted at [`Dom::ROOT_ID`] (`0`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dom {
    nodes: Vec<DomNode>,
}

impl Dom {
    /// Fixed node ID of the root [`NodeKind::Document`] node.
    pub const ROOT_ID: NodeId = 0;

    /// Creates a new DOM containing only the root `Document` node.
    pub fn new() -> Self {
        Self {
            nodes: vec![DomNode {
                id: Self::ROOT_ID,
                parent: None,
                children: Vec::new(),
                kind: NodeKind::Document,
            }],
        }
    }

    /// Returns the root `Document` node ID (`0`).
    pub const fn root(&self) -> NodeId {
        Self::ROOT_ID
    }

    /// Returns the total number of allocated nodes in the arena.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Returns `true` if the arena has no nodes (always `false` after [`Dom::new`]).
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Returns a slice of all allocated DOM nodes.
    pub fn nodes(&self) -> &[DomNode] {
        &self.nodes
    }

    /// Allocates a detached element node with lowercased tag and attribute names.
    pub fn create_element(&mut self, tag: &str, attrs: Vec<(String, String)>) -> NodeId {
        let id = self.nodes.len();
        let norm_attrs = attrs
            .into_iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v))
            .collect();
        self.nodes.push(DomNode {
            id,
            parent: None,
            children: Vec::new(),
            kind: NodeKind::Element(ElementData {
                tag: tag.to_ascii_lowercase(),
                attrs: norm_attrs,
            }),
        });
        id
    }

    /// Allocates a detached text node preserving `text` UTF-8 codepoints verbatim.
    pub fn create_text(&mut self, text: &str) -> NodeId {
        let id = self.nodes.len();
        self.nodes.push(DomNode {
            id,
            parent: None,
            children: Vec::new(),
            kind: NodeKind::Text(text.to_string()),
        });
        id
    }

    /// Appends `child` to `parent`'s child list, detaching from any previous parent.
    pub fn append_child(&mut self, parent: NodeId, child: NodeId) {
        if parent >= self.nodes.len() || child >= self.nodes.len() || parent == child {
            return;
        }
        if let Some(old_parent) = self.nodes[child].parent
            && let Some(old_node) = self.nodes.get_mut(old_parent)
        {
            old_node.children.retain(|&c| c != child);
        }
        self.nodes[child].parent = Some(parent);
        self.nodes[parent].children.push(child);
    }

    /// Removes `child` from `parent`'s child list if attached, returning `true` if removed.
    pub fn remove_child(&mut self, parent: NodeId, child: NodeId) -> bool {
        if parent >= self.nodes.len() || child >= self.nodes.len() {
            return false;
        }
        let before = self.nodes[parent].children.len();
        self.nodes[parent].children.retain(|&c| c != child);
        let removed = self.nodes[parent].children.len() < before;
        if removed && self.nodes[child].parent == Some(parent) {
            self.nodes[child].parent = None;
        }
        removed
    }

    /// Returns a shared reference to node `id`.
    pub fn get(&self, id: NodeId) -> Option<&DomNode> {
        self.nodes.get(id)
    }

    /// Returns a mutable reference to node `id`.
    pub fn get_mut(&mut self, id: NodeId) -> Option<&mut DomNode> {
        self.nodes.get_mut(id)
    }

    /// Returns the element tag name if `id` is an [`NodeKind::Element`].
    pub fn tag_name(&self, id: NodeId) -> Option<&str> {
        match &self.nodes.get(id)?.kind {
            NodeKind::Element(el) => Some(el.tag.as_str()),
            _ => None,
        }
    }

    /// Finds the first element in document order whose `id` attribute matches `target_id`.
    pub fn get_element_by_id(&self, target_id: &str) -> Option<NodeId> {
        let mut stack = vec![Self::ROOT_ID];
        while let Some(id) = stack.pop() {
            let Some(node) = self.nodes.get(id) else {
                continue;
            };
            if let NodeKind::Element(el) = &node.kind
                && el
                    .attrs
                    .iter()
                    .any(|(k, v)| k.eq_ignore_ascii_case("id") && v == target_id)
            {
                return Some(id);
            }
            for &child in node.children.iter().rev() {
                stack.push(child);
            }
        }
        None
    }

    /// Reads an attribute value by ASCII case-insensitive `name`.
    pub fn attr(&self, id: NodeId, name: &str) -> Option<&str> {
        let node = self.nodes.get(id)?;
        let NodeKind::Element(el) = &node.kind else {
            return None;
        };
        el.attrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Sets or updates an attribute on element `id`. Returns `false` if `id` is not an element.
    pub fn set_attr(&mut self, id: NodeId, name: &str, val: &str) -> bool {
        let Some(node) = self.nodes.get_mut(id) else {
            return false;
        };
        let NodeKind::Element(el) = &mut node.kind else {
            return false;
        };
        for (k, v) in &mut el.attrs {
            if k.eq_ignore_ascii_case(name) {
                *v = val.to_string();
                return true;
            }
        }
        el.attrs.push((name.to_ascii_lowercase(), val.to_string()));
        true
    }

    /// Removes an attribute by ASCII case-insensitive `name`, returning `true` if present.
    pub fn remove_attr(&mut self, id: NodeId, name: &str) -> bool {
        let Some(node) = self.nodes.get_mut(id) else {
            return false;
        };
        let NodeKind::Element(el) = &mut node.kind else {
            return false;
        };
        let before = el.attrs.len();
        el.attrs.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        el.attrs.len() < before
    }

    /// Returns all attributes on element `id`, or `None` if `id` is not an element.
    pub fn attrs(&self, id: NodeId) -> Option<&[(String, String)]> {
        let node = self.nodes.get(id)?;
        let NodeKind::Element(el) = &node.kind else {
            return None;
        };
        Some(el.attrs.as_slice())
    }

    /// Concatenates all descendant text content of node `id` in document order.
    pub fn text_content(&self, id: NodeId) -> String {
        let mut out = String::new();
        let mut stack = vec![id];
        while let Some(cur) = stack.pop() {
            let Some(node) = self.nodes.get(cur) else {
                continue;
            };
            match &node.kind {
                NodeKind::Text(text) => out.push_str(text),
                NodeKind::Document | NodeKind::Element(_) => {
                    for &child in node.children.iter().rev() {
                        stack.push(child);
                    }
                }
            }
        }
        out
    }

    /// Replaces the children of node `id` with a single [`NodeKind::Text`] child
    /// (or replaces the string directly if `id` is itself a text node).
    pub fn set_text_content(&mut self, id: NodeId, text: &str) -> bool {
        let Some(node) = self.nodes.get(id) else {
            return false;
        };
        if matches!(node.kind, NodeKind::Text(_)) {
            if let Some(NodeKind::Text(existing)) = self.nodes.get_mut(id).map(|n| &mut n.kind) {
                *existing = text.to_string();
            }
            return true;
        }

        let old_children = core::mem::take(&mut self.nodes[id].children);
        for old_child in old_children {
            if let Some(child_node) = self.nodes.get_mut(old_child)
                && child_node.parent == Some(id)
            {
                child_node.parent = None;
            }
        }
        let text_id = self.create_text(text);
        self.append_child(id, text_id);
        true
    }

    /// Returns all element node IDs matching `tag` (ASCII case-insensitive) in document order.
    pub fn find_by_tag(&self, tag: &str) -> Vec<NodeId> {
        let mut result = Vec::new();
        let mut stack = vec![Self::ROOT_ID];
        while let Some(id) = stack.pop() {
            let Some(node) = self.nodes.get(id) else {
                continue;
            };
            if let NodeKind::Element(el) = &node.kind
                && el.tag.eq_ignore_ascii_case(tag)
            {
                result.push(id);
            }
            for &child in node.children.iter().rev() {
                stack.push(child);
            }
        }
        result
    }

    /// Finds the nearest strict ancestor of `id` whose tag matches `tag` (ASCII case-insensitive).
    pub fn ancestor_by_tag(&self, id: NodeId, tag: &str) -> Option<NodeId> {
        let mut cur = self.nodes.get(id)?.parent;
        while let Some(pid) = cur {
            let node = self.nodes.get(pid)?;
            if let NodeKind::Element(el) = &node.kind
                && el.tag.eq_ignore_ascii_case(tag)
            {
                return Some(pid);
            }
            cur = node.parent;
        }
        None
    }

    /// Extracts visible document text in reading order, skipping `<script>`, `<style>`,
    /// `<head>`, and `<title>` subtrees while preserving every UTF-8 codepoint verbatim.
    pub fn extract_visible_text(&self) -> String {
        let mut out = String::new();
        self.collect_visible_text(Self::ROOT_ID, &mut out);
        trim_ascii_spaces_and_newlines(&out)
    }

    fn collect_visible_text(&self, id: NodeId, out: &mut String) {
        let Some(node) = self.nodes.get(id) else {
            return;
        };
        match &node.kind {
            NodeKind::Text(text) => {
                append_collapsed_ascii_ws(text, out);
            }
            NodeKind::Element(el) => {
                if matches!(el.tag.as_str(), "script" | "style" | "head" | "title") {
                    return;
                }
                if el.tag == "br" {
                    push_line_break(out);
                    return;
                }
                let is_block = is_visible_block_tag(&el.tag);
                if is_block {
                    push_line_break(out);
                }
                for &child in &node.children {
                    self.collect_visible_text(child, out);
                }
                if is_block {
                    push_line_break(out);
                }
            }
            NodeKind::Document => {
                for &child in &node.children {
                    self.collect_visible_text(child, out);
                }
            }
        }
    }
}

impl Default for Dom {
    fn default() -> Self {
        Self::new()
    }
}

fn is_visible_block_tag(tag: &str) -> bool {
    matches!(
        tag,
        "h1" | "h2"
            | "h3"
            | "h4"
            | "h5"
            | "h6"
            | "p"
            | "div"
            | "li"
            | "ul"
            | "ol"
            | "section"
            | "main"
            | "header"
            | "footer"
            | "form"
            | "label"
            | "hr"
    )
}

fn push_line_break(out: &mut String) {
    while out.ends_with(' ') {
        out.pop();
    }
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
}

fn append_collapsed_ascii_ws(text: &str, out: &mut String) {
    let mut prev_ws = out.is_empty() || out.ends_with(' ') || out.ends_with('\n');
    for ch in text.chars() {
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
}

fn trim_ascii_spaces_and_newlines(s: &str) -> String {
    let trimmed = s.trim_matches(|c: char| c.is_ascii_whitespace());
    let mut result = String::with_capacity(trimmed.len());
    for (idx, line) in trimmed.split('\n').enumerate() {
        if idx > 0 {
            result.push('\n');
        }
        result.push_str(line.trim_matches(|c: char| c == ' ' || c == '\t' || c == '\r'));
    }
    result
}
