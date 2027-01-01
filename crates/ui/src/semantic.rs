// SPDX-License-Identifier: Apache-2.0
//! First-class semantic UI tree (`ADR-0006`) shared by human keyboard/pointer navigation,
//! native widgets, browser tabs, and `RBus` inspection.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::{self, Write};

use crate::color::Color;
use crate::surface::Rect;

/// Unique compositor window identifier.
pub type WindowId = u32;

/// Unique semantic node identifier within a window's [`SemanticTree`].
pub type NodeId = u32;

/// Semantic role of a native widget or web document element.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    Window,
    Document,
    Heading,
    Paragraph,
    Link,
    List,
    ListItem,
    Container,
    Image,
    Button,
    Form,
    Label,
    TextInput,
    StatusBar,
}

impl Role {
    /// Returns the canonical lowercase snake_case name of this role.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Window => "window",
            Self::Document => "document",
            Self::Heading => "heading",
            Self::Paragraph => "paragraph",
            Self::Link => "link",
            Self::List => "list",
            Self::ListItem => "list_item",
            Self::Container => "container",
            Self::Image => "image",
            Self::Button => "button",
            Self::Form => "form",
            Self::Label => "label",
            Self::TextInput => "text_input",
            Self::StatusBar => "status_bar",
        }
    }

    /// Parses a role name (case-insensitive) into a [`Role`].
    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Option<Self> {
        if s.eq_ignore_ascii_case("window") {
            Some(Self::Window)
        } else if s.eq_ignore_ascii_case("document") {
            Some(Self::Document)
        } else if s.eq_ignore_ascii_case("heading") {
            Some(Self::Heading)
        } else if s.eq_ignore_ascii_case("paragraph") {
            Some(Self::Paragraph)
        } else if s.eq_ignore_ascii_case("link") {
            Some(Self::Link)
        } else if s.eq_ignore_ascii_case("list") {
            Some(Self::List)
        } else if s.eq_ignore_ascii_case("list_item") || s.eq_ignore_ascii_case("listitem") {
            Some(Self::ListItem)
        } else if s.eq_ignore_ascii_case("container") {
            Some(Self::Container)
        } else if s.eq_ignore_ascii_case("image") {
            Some(Self::Image)
        } else if s.eq_ignore_ascii_case("button")
            || s.eq_ignore_ascii_case("slider")
            || s.eq_ignore_ascii_case("switch")
            || s.eq_ignore_ascii_case("checkbox")
            || s.eq_ignore_ascii_case("tab")
            || s.eq_ignore_ascii_case("menu_item")
        {
            Some(Self::Button)
        } else if s.eq_ignore_ascii_case("form") {
            Some(Self::Form)
        } else if s.eq_ignore_ascii_case("label") {
            Some(Self::Label)
        } else if s.eq_ignore_ascii_case("text_input")
            || s.eq_ignore_ascii_case("textinput")
            || s.eq_ignore_ascii_case("textbox")
        {
            Some(Self::TextInput)
        } else if s.eq_ignore_ascii_case("status_bar") || s.eq_ignore_ascii_case("statusbar") {
            Some(Self::StatusBar)
        } else {
            None
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Single node in a window's semantic UI tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SemanticNode {
    pub id: NodeId,
    pub role: Role,
    pub name: String,
    pub text: String,
    pub value: String,
    pub href: String,
    pub focused: bool,
    pub disabled: bool,
    pub bounds: Rect,
    pub bg_color: Option<Color>,
    pub fg_color: Color,
    pub actions: Vec<String>,
    pub children: Vec<NodeId>,
}

impl SemanticNode {
    /// Creates a node with standard default foreground color and empty metadata fields.
    pub fn new(id: NodeId, role: Role, name: impl Into<String>, bounds: Rect) -> Self {
        Self {
            id,
            role,
            name: name.into(),
            text: String::new(),
            value: String::new(),
            href: String::new(),
            focused: false,
            disabled: false,
            bounds,
            bg_color: None,
            fg_color: Color::TEXT_PRIMARY,
            actions: Vec::new(),
            children: Vec::new(),
        }
    }

    /// Returns `true` if this node is disabled (via `self.disabled` or a `"disabled"` action).
    pub fn is_disabled(&self) -> bool {
        self.disabled || self.actions.iter().any(|a| a == "disabled")
    }

    /// Returns `true` if this node accepts keyboard/API focus.
    pub fn is_focusable(&self) -> bool {
        if self.is_disabled() {
            return false;
        }
        matches!(self.role, Role::Button | Role::TextInput | Role::Link)
            || self
                .actions
                .iter()
                .any(|a| matches!(a.as_str(), "focus" | "click" | "set_value" | "submit"))
    }

    /// Returns `true` if `Enter`/`Space` should click this node: buttons, links and any
    /// other clickable role, except text fields and documents that consume raw keys.
    pub fn is_pressable(&self) -> bool {
        if self.is_disabled() {
            return false;
        }
        match self.role {
            Role::Button | Role::Link => true,
            Role::TextInput | Role::Document => false,
            _ => {
                self.actions.iter().any(|a| a == "click")
                    && !self.actions.iter().any(|a| a == "key")
            }
        }
    }
}

/// Rooted semantic UI hierarchy for one window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SemanticTree {
    pub root: NodeId,
    pub nodes: Vec<SemanticNode>,
}

impl SemanticTree {
    /// Creates a new semantic tree with `root_node` as its root.
    pub fn new(root_node: SemanticNode) -> Self {
        let root = root_node.id;
        Self {
            root,
            nodes: vec![root_node],
        }
    }

    /// Convenience constructor for a window's default root node in client-local coordinates.
    pub fn for_window(title: impl Into<String>, client_bounds: Rect) -> Self {
        let root_bounds = Rect::new(0, 0, client_bounds.w, client_bounds.h);
        Self::new(SemanticNode::new(0, Role::Window, title, root_bounds))
    }

    /// Inserts `node` as a child of `parent_id` and returns its assigned [`NodeId`].
    ///
    /// If `node.id` is `0` or collides with an existing node, the next unused [`NodeId`] is
    /// automatically allocated.
    pub fn add_node(&mut self, parent_id: NodeId, mut node: SemanticNode) -> NodeId {
        if node.id == 0 || self.get(node.id).is_some() {
            node.id = self.next_unused_id();
        }
        let id = node.id;
        if node.is_disabled() {
            node.focused = false;
        }
        if node.focused {
            for existing in &mut self.nodes {
                existing.focused = false;
            }
        }
        if let Some(parent) = self.get_mut(parent_id)
            && !parent.children.contains(&id)
        {
            parent.children.push(id);
        }
        self.nodes.push(node);
        id
    }

    /// Returns an immutable reference to the node with identifier `id`.
    pub fn get(&self, id: NodeId) -> Option<&SemanticNode> {
        self.nodes.iter().find(|n| n.id == id)
    }

    /// Returns a mutable reference to the node with identifier `id`.
    pub fn get_mut(&mut self, id: NodeId) -> Option<&mut SemanticNode> {
        self.nodes.iter_mut().find(|n| n.id == id)
    }

    /// Returns the IDs of all nodes matching `role` in deterministic traversal order.
    pub fn find_by_role(&self, role: Role) -> Vec<NodeId> {
        self.ordered_ids()
            .into_iter()
            .filter(|&id| self.get(id).is_some_and(|n| n.role == role))
            .collect()
    }

    /// Returns the first node in deterministic traversal order whose `name` equals `name`.
    pub fn find_by_name(&self, name: &str) -> Option<NodeId> {
        self.ordered_ids()
            .into_iter()
            .find(|&id| self.get(id).is_some_and(|n| n.name == name))
    }

    /// Returns all node IDs in deterministic pre-order starting from `self.root`,
    /// followed by any unlinked nodes in storage order.
    pub fn ordered_ids(&self) -> Vec<NodeId> {
        let mut order = Vec::with_capacity(self.nodes.len());
        let mut visited = BTreeSet::new();
        let mut stack = vec![self.root];

        while let Some(id) = stack.pop() {
            if !visited.insert(id) {
                continue;
            }
            if let Some(node) = self.get(id) {
                order.push(id);
                for &child_id in node.children.iter().rev() {
                    if !visited.contains(&child_id) {
                        stack.push(child_id);
                    }
                }
            }
        }

        for node in &self.nodes {
            if visited.insert(node.id) {
                order.push(node.id);
            }
        }
        order
    }

    /// Returns all focusable node IDs in deterministic keyboard-navigation order.
    pub fn focusable_ids(&self) -> Vec<NodeId> {
        self.ordered_ids()
            .into_iter()
            .filter(|&id| self.get(id).is_some_and(SemanticNode::is_focusable))
            .collect()
    }

    /// Returns the currently focused node ID, if any.
    pub fn focused_node(&self) -> Option<NodeId> {
        self.nodes
            .iter()
            .find(|n| n.focused && !n.is_disabled())
            .map(|n| n.id)
    }

    /// Clears focus from all nodes in the tree and returns the previously focused node ID, if any.
    pub fn clear_focus(&mut self) -> Option<NodeId> {
        let mut prev = None;
        for node in &mut self.nodes {
            if node.focused {
                if !node.is_disabled() && prev.is_none() {
                    prev = Some(node.id);
                }
                node.focused = false;
            }
        }
        prev
    }

    /// Moves focus exclusively to `id`. Returns `false` if `id` is missing or not focusable.
    pub fn set_focus(&mut self, id: NodeId) -> bool {
        if !self.get(id).is_some_and(SemanticNode::is_focusable) {
            return false;
        }
        for node in &mut self.nodes {
            node.focused = node.id == id;
        }
        true
    }

    /// Advances focus cyclically to the next focusable node and returns its ID.
    pub fn focus_next(&mut self) -> Option<NodeId> {
        let ids = self.focusable_ids();
        if ids.is_empty() {
            return None;
        }
        let next = match self
            .focused_node()
            .and_then(|cur| ids.iter().position(|&id| id == cur))
        {
            Some(idx) => ids[(idx + 1) % ids.len()],
            None => ids[0],
        };
        self.set_focus(next);
        Some(next)
    }

    /// Moves focus cyclically to the previous focusable node and returns its ID.
    pub fn focus_prev(&mut self) -> Option<NodeId> {
        let ids = self.focusable_ids();
        if ids.is_empty() {
            return None;
        }
        let prev = match self
            .focused_node()
            .and_then(|cur| ids.iter().position(|&id| id == cur))
        {
            Some(idx) => ids[(idx + ids.len() - 1) % ids.len()],
            None => ids[ids.len() - 1],
        };
        self.set_focus(prev);
        Some(prev)
    }

    /// Encodes a compact, deterministic, line-oriented summary for human and `RBus` inspection.
    pub fn encode_summary(&self) -> String {
        let mut out = String::new();
        for id in self.ordered_ids() {
            let Some(node) = self.get(id) else {
                continue;
            };
            if !out.is_empty() {
                out.push('\n');
            }
            let _ = write!(out, "node id={} role={} name=\"", node.id, node.role);
            write_escaped(&mut out, &node.name);
            out.push('"');
            if !node.text.is_empty() {
                out.push_str(" text=\"");
                write_escaped(&mut out, &node.text);
                out.push('"');
            }
            if !node.value.is_empty() {
                out.push_str(" value=\"");
                write_escaped(&mut out, &node.value);
                out.push('"');
            }
            if !node.href.is_empty() {
                out.push_str(" href=\"");
                write_escaped(&mut out, &node.href);
                out.push('"');
            }
            let _ = write!(
                out,
                " bounds={},{},{},{} focused={} actions=[",
                node.bounds.x, node.bounds.y, node.bounds.w, node.bounds.h, node.focused,
            );
            for (a_idx, action) in node.actions.iter().enumerate() {
                if a_idx > 0 {
                    out.push(',');
                }
                write_escaped(&mut out, action);
            }
            out.push(']');
        }
        out
    }

    fn next_unused_id(&self) -> NodeId {
        let max_id = self.nodes.iter().map(|n| n.id).max().unwrap_or(0);
        max_id.saturating_add(1).max(1)
    }
}

fn write_escaped(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            other => out.push(other),
        }
    }
}
