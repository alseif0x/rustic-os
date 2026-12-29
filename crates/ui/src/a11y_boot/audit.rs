// SPDX-License-Identifier: Apache-2.0
//! Boot-to-Rescue focus order, role/name/value, error announcement, and focus-trap auditor
//! across all 6 lifecycle surfaces (`Installer`, `Login`, `Desktop`, `TrustedPrompt`, `Settings`,
//! `Rescue`) (`#284`).

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::compositor::TrustedPromptRequest;
use crate::semantic::{NodeId, Role, SemanticNode, SemanticTree};
use crate::surface::Rect;

use super::A11ySurfaceKind;
use super::screen_reader::{
    is_error_semantic_node, is_private_semantic_node, sanitize_screen_reader_fields,
};

/// Specific accessibility defect detected by [`audit_surface_accessibility`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AuditIssueKind {
    NoFocusableControls,
    UnlabeledControl,
    FocusTrap,
    ZeroSizedFocusable,
    UnlinkedNode,
    EmptyErrorAnnouncement,
    MissingEscapePath,
}

impl AuditIssueKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoFocusableControls => "no_focusable_controls",
            Self::UnlabeledControl => "unlabeled_control",
            Self::FocusTrap => "focus_trap",
            Self::ZeroSizedFocusable => "zero_sized_focusable",
            Self::UnlinkedNode => "unlinked_node",
            Self::EmptyErrorAnnouncement => "empty_error_announcement",
            Self::MissingEscapePath => "missing_escape_path",
        }
    }
}

/// One structured accessibility defect entry inside [`FocusAuditReport`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditIssue {
    pub kind: AuditIssueKind,
    pub node_id: Option<NodeId>,
    pub detail: String,
}

/// Structured result of auditing one boot-to-rescue surface's [`SemanticTree`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FocusAuditReport {
    pub surface: A11ySurfaceKind,
    pub total_nodes: usize,
    pub focusable_count: usize,
    pub focus_order: Vec<NodeId>,
    pub keyboard_reachable_count: usize,
    pub unlabeled_controls: usize,
    pub focus_traps: usize,
    pub zero_sized_focusables: usize,
    pub unlinked_nodes: usize,
    pub empty_error_announcements: usize,
    pub value_controls: usize,
    pub private_controls: usize,
    pub error_announcements: Vec<String>,
    pub issues: Vec<AuditIssue>,
}

impl FocusAuditReport {
    /// Returns `true` iff the surface has keyboard-reachable focusable controls with zero focus
    /// traps, zero unlabeled controls, and zero remaining accessibility issues.
    pub fn passed(&self) -> bool {
        self.focusable_count > 0
            && self.keyboard_reachable_count == self.focusable_count
            && self.focus_traps == 0
            && self.unlabeled_controls == 0
            && self.zero_sized_focusables == 0
            && self.unlinked_nodes == 0
            && self.empty_error_announcements == 0
            && self.issues.is_empty()
    }
}

/// Aggregated report verifying accessibility continuity across all 6 boot-to-rescue surfaces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootToRescueAuditSummary {
    pub reports: Vec<FocusAuditReport>,
    pub missing_surfaces: Vec<A11ySurfaceKind>,
    pub total_focusable_controls: usize,
    pub total_focus_traps: usize,
    pub total_unlabeled_controls: usize,
    pub all_passed: bool,
}

/// Audits a [`SemanticTree`] on `surface` for focus order, roles, non-empty names, values,
/// sanitized error announcements, keyboard reachability, and focus-trap freedom.
pub fn audit_surface_accessibility(
    surface: A11ySurfaceKind,
    tree: &SemanticTree,
) -> FocusAuditReport {
    let mut issues = Vec::new();
    let mut focus_traps = 0usize;
    let mut unlabeled_controls = 0usize;
    let mut zero_sized_focusables = 0usize;
    let mut empty_error_announcements = 0usize;
    let mut value_controls = 0usize;
    let mut private_controls = 0usize;
    let mut error_announcements = Vec::new();

    // 1. Walk child graph from root to detect cycles (focus traps) and unlinked orphan nodes.
    let (reachable_from_root, cycle_nodes) = walk_root_graph(tree);
    for nid in cycle_nodes {
        focus_traps += 1;
        issues.push(AuditIssue {
            kind: AuditIssueKind::FocusTrap,
            node_id: Some(nid),
            detail: format!("cycle detected in semantic child graph at node {nid}"),
        });
    }
    let mut unlinked_nodes = 0usize;
    for node in &tree.nodes {
        if !reachable_from_root.contains(&node.id) {
            unlinked_nodes += 1;
            issues.push(AuditIssue {
                kind: AuditIssueKind::UnlinkedNode,
                node_id: Some(node.id),
                detail: format!("node {} is detached from root {}", node.id, tree.root),
            });
        }
    }

    // 2. Verify focus order and forward/reverse keyboard cycle reachability.
    let focus_order = tree.focusable_ids();
    let focusable_count = focus_order.len();
    if focusable_count == 0 {
        issues.push(AuditIssue {
            kind: AuditIssueKind::NoFocusableControls,
            node_id: None,
            detail: format!("surface {} has no focusable controls", surface.as_str()),
        });
    }

    let keyboard_reachable_count = if focusable_count == 0 {
        0
    } else {
        verify_keyboard_cycle_reachability(tree, &focus_order)
    };
    if keyboard_reachable_count < focusable_count {
        let trapped = focusable_count - keyboard_reachable_count;
        focus_traps += trapped;
        issues.push(AuditIssue {
            kind: AuditIssueKind::FocusTrap,
            node_id: None,
            detail: format!(
                "{trapped} focusable control(s) unreachable via Tab/Shift+Tab cycling on {}",
                surface.as_str()
            ),
        });
    }

    // 3. Audit every node's role, label, geometry, value, error announcement, and trap behavior.
    let mut has_trusted_escape = false;
    for id in tree.ordered_ids() {
        let Some(node) = tree.get(id) else {
            continue;
        };
        let focusable = node.is_focusable();
        if focusable {
            if node.name.trim().is_empty() {
                unlabeled_controls += 1;
                issues.push(AuditIssue {
                    kind: AuditIssueKind::UnlabeledControl,
                    node_id: Some(id),
                    detail: format!(
                        "focusable {} node {id} has empty accessible name",
                        node.role
                    ),
                });
            }
            if node.bounds.is_empty() {
                zero_sized_focusables += 1;
                issues.push(AuditIssue {
                    kind: AuditIssueKind::ZeroSizedFocusable,
                    node_id: Some(id),
                    detail: format!("focusable node {id} has zero-sized bounds"),
                });
            }
            if is_focus_trap_node(node) {
                focus_traps += 1;
                issues.push(AuditIssue {
                    kind: AuditIssueKind::FocusTrap,
                    node_id: Some(id),
                    detail: format!(
                        "node {id} ({}) captures Tab without an escape/exit action",
                        node.role
                    ),
                });
            }
            if surface == A11ySurfaceKind::TrustedPrompt && is_escape_or_deny_node(node) {
                has_trusted_escape = true;
            }
        } else if node.role == Role::Image && node.name.trim().is_empty() {
            unlabeled_controls += 1;
            issues.push(AuditIssue {
                kind: AuditIssueKind::UnlabeledControl,
                node_id: Some(id),
                detail: format!("image node {id} is missing alt-text accessible name"),
            });
        }

        if node.role == Role::TextInput || !node.value.is_empty() {
            value_controls += 1;
        }
        let private = is_private_semantic_node(node);
        if private {
            private_controls += 1;
        }
        if is_error_semantic_node(node) {
            if node.text.trim().is_empty() && node.value.trim().is_empty() {
                empty_error_announcements += 1;
                issues.push(AuditIssue {
                    kind: AuditIssueKind::EmptyErrorAnnouncement,
                    node_id: Some(id),
                    detail: format!("error region node {id} has empty announcement text"),
                });
            } else {
                let (safe_name, safe_text, safe_value, _) = sanitize_screen_reader_fields(
                    node.role.as_str(),
                    &node.name,
                    &node.text,
                    &node.value,
                    private,
                );
                let msg = if !safe_text.is_empty() {
                    format!("{safe_name}: {safe_text}")
                } else {
                    format!("{safe_name}: {safe_value}")
                };
                error_announcements.push(msg);
            }
        }
    }

    if surface == A11ySurfaceKind::TrustedPrompt && focusable_count > 0 && !has_trusted_escape {
        focus_traps += 1;
        issues.push(AuditIssue {
            kind: AuditIssueKind::MissingEscapePath,
            node_id: None,
            detail: String::from(
                "TrustedPrompt surface must expose a keyboard-reachable Deny/Escape exit control",
            ),
        });
    }

    FocusAuditReport {
        surface,
        total_nodes: tree.nodes.len(),
        focusable_count,
        focus_order,
        keyboard_reachable_count,
        unlabeled_controls,
        focus_traps,
        zero_sized_focusables,
        unlinked_nodes,
        empty_error_announcements,
        value_controls,
        private_controls,
        error_announcements,
        issues,
    }
}

/// Audits a collection of `(surface, tree)` pairs and verifies all 6 boot-to-rescue surfaces
/// (`Installer`, `Login`, `Desktop`, `TrustedPrompt`, `Settings`, `Rescue`) are covered and green.
pub fn audit_boot_to_rescue_surfaces(
    surfaces: &[(A11ySurfaceKind, &SemanticTree)],
) -> BootToRescueAuditSummary {
    let mut reports = Vec::with_capacity(surfaces.len());
    let mut covered = BTreeSet::new();
    let mut total_focusable_controls = 0usize;
    let mut total_focus_traps = 0usize;
    let mut total_unlabeled_controls = 0usize;

    for &(surface, tree) in surfaces {
        covered.insert(surface);
        let rep = audit_surface_accessibility(surface, tree);
        total_focusable_controls += rep.focusable_count;
        total_focus_traps += rep.focus_traps;
        total_unlabeled_controls += rep.unlabeled_controls;
        reports.push(rep);
    }

    let missing_surfaces: Vec<A11ySurfaceKind> = A11ySurfaceKind::ALL
        .into_iter()
        .filter(|s| !covered.contains(s))
        .collect();
    let all_passed = missing_surfaces.is_empty() && reports.iter().all(FocusAuditReport::passed);

    BootToRescueAuditSummary {
        reports,
        missing_surfaces,
        total_focusable_controls,
        total_focus_traps,
        total_unlabeled_controls,
        all_passed,
    }
}

/// Constructs a read-only semantic accessibility projection of an active compositor
/// [`TrustedPromptRequest`] for local screen-reader announcement and auditing.
///
/// This projection is NEVER inserted into `Desktop::windows` and marks both footer buttons with
/// `"human_only"` to preserve the `ADR-0007` hardware-only confirmation boundary.
pub fn build_trusted_prompt_semantic_tree(req: &TrustedPromptRequest) -> SemanticTree {
    let mut tree = SemanticTree::for_window(req.title.clone(), Rect::new(0, 0, 540, 360));
    let mut heading = SemanticNode::new(
        1,
        Role::Heading,
        "Trusted Prompt Title",
        Rect::new(16, 16, 508, 28),
    );
    heading.text = req.title.clone();
    tree.add_node(0, heading);

    let mut summary = SemanticNode::new(
        2,
        Role::Paragraph,
        "Action Summary",
        Rect::new(16, 52, 508, 28),
    );
    summary.text = format!(
        "Actor {} requests {}: {}",
        req.actor,
        req.kind.as_str(),
        req.action_summary
    );
    tree.add_node(0, summary);

    let mut next_id = 3u32;
    let mut y = 88i32;
    for (idx, line) in req.detail_lines.iter().enumerate() {
        let mut detail = SemanticNode::new(
            next_id,
            Role::Label,
            format!("Detail {}", idx + 1),
            Rect::new(16, y, 508, 20),
        );
        detail.text = line.clone();
        tree.add_node(0, detail);
        next_id += 1;
        y += 22;
    }

    if let Some(reason) = req.agent_reason.as_ref().filter(|r| !r.is_empty()) {
        let mut rnode = SemanticNode::new(
            next_id,
            Role::Paragraph,
            "Untrusted Agent Reason",
            Rect::new(16, y, 508, 24),
        );
        rnode.text = format!("Agent states: {reason}");
        tree.add_node(0, rnode);
        next_id += 1;
        y += 28;
    }

    let mut deny = SemanticNode::new(
        next_id,
        Role::Button,
        if req.deny_label.is_empty() {
            "Deny"
        } else {
            req.deny_label.as_str()
        },
        Rect::new(250, y + 12, 124, 38),
    );
    deny.text = deny.name.clone();
    deny.actions = vec![
        String::from("focus"),
        String::from("escape"),
        String::from("deny"),
        String::from("human_only"),
    ];
    tree.add_node(0, deny);
    next_id += 1;

    let mut allow = SemanticNode::new(
        next_id,
        Role::Button,
        if req.allow_label.is_empty() {
            "Allow"
        } else {
            req.allow_label.as_str()
        },
        Rect::new(384, y + 12, 124, 38),
    );
    allow.text = allow.name.clone();
    allow.actions = vec![
        String::from("focus"),
        String::from("human_only"),
        String::from("hardware_confirm"),
    ];
    tree.add_node(0, allow);

    tree
}

fn walk_root_graph(tree: &SemanticTree) -> (BTreeSet<NodeId>, Vec<NodeId>) {
    let mut visited = BTreeSet::new();
    let mut on_path = BTreeSet::new();
    let mut cycles = Vec::new();
    // Explicit stack: (node_id, exiting)
    let mut stack: Vec<(NodeId, bool)> = vec![(tree.root, false)];

    while let Some((id, exiting)) = stack.pop() {
        if exiting {
            on_path.remove(&id);
            continue;
        }
        if !visited.insert(id) {
            continue;
        }
        on_path.insert(id);
        stack.push((id, true));
        if let Some(node) = tree.get(id) {
            for &child in node.children.iter().rev() {
                if on_path.contains(&child) {
                    if !cycles.contains(&child) {
                        cycles.push(child);
                    }
                } else if !visited.contains(&child) {
                    stack.push((child, false));
                }
            }
        }
    }
    (visited, cycles)
}

fn verify_keyboard_cycle_reachability(tree: &SemanticTree, expected: &[NodeId]) -> usize {
    let mut fwd_tree = tree.clone();
    for node in &mut fwd_tree.nodes {
        node.focused = false;
    }
    let mut fwd_seen = BTreeSet::new();
    for _ in 0..expected.len() {
        if let Some(id) = fwd_tree.focus_next() {
            fwd_seen.insert(id);
        }
    }
    let wraps_fwd = fwd_tree.focus_next() == expected.first().copied();

    let mut rev_tree = tree.clone();
    for node in &mut rev_tree.nodes {
        node.focused = false;
    }
    let mut rev_seen = BTreeSet::new();
    for _ in 0..expected.len() {
        if let Some(id) = rev_tree.focus_prev() {
            rev_seen.insert(id);
        }
    }
    let wraps_rev = rev_tree.focus_prev() == expected.last().copied();

    if !wraps_fwd || !wraps_rev {
        return 0;
    }
    expected
        .iter()
        .filter(|id| fwd_seen.contains(id) && rev_seen.contains(id))
        .count()
}

fn is_focus_trap_node(node: &SemanticNode) -> bool {
    if node
        .actions
        .iter()
        .any(|a| a.eq_ignore_ascii_case("focus_trap"))
    {
        return true;
    }
    let captures_tab =
        node.role == Role::Document && node.actions.iter().any(|a| a.eq_ignore_ascii_case("key"));
    let has_escape = node.actions.iter().any(|a| {
        a.eq_ignore_ascii_case("escape")
            || a.eq_ignore_ascii_case("exit_focus")
            || a.eq_ignore_ascii_case("close")
    });
    captures_tab && !has_escape
}

fn is_escape_or_deny_node(node: &SemanticNode) -> bool {
    if node.actions.iter().any(|a| {
        a.eq_ignore_ascii_case("escape")
            || a.eq_ignore_ascii_case("deny")
            || a.eq_ignore_ascii_case("cancel")
            || a.eq_ignore_ascii_case("dismiss")
    }) {
        return true;
    }
    let lower = node.name.to_ascii_lowercase();
    lower.contains("deny") || lower.contains("cancel") || lower.contains("dismiss")
}
