// SPDX-License-Identifier: Apache-2.0
//! Window focus/blur lifecycle delivery, scene focus preservation across redraws,
//! and bounded exponential backoff for hardware input driver polling.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use rustic_ui::{ActionEvent, InputOrigin, Role, SemanticTree, WindowId};

use super::{BlitSink, CompositorService, MAX_EVENTS_PER_WINDOW, QueuedEvent};

/// Lifecycle actions that must NEVER be evicted when a window's FIFO hits `MAX_EVENTS_PER_WINDOW`.
pub(super) fn is_protected_lifecycle_action(action: &str) -> bool {
    matches!(
        action,
        "close" | "window_focus" | "window_blur" | "resize" | "shell_config_changed"
    )
}

/// Coalesces high-frequency events (`"resize"`, `"shell_config_changed"`, `"scroll"`,
/// `"scroll_h"`, consecutive `"drag"`) in-place and protects lifecycle events from eviction.
pub(super) fn push_bounded_event(queue: &mut VecDeque<QueuedEvent>, ev: QueuedEvent) {
    let action = ev.event.action.as_str();
    if action == "resize" {
        if let Some(existing) = queue.iter_mut().rev().find(|e| e.event.action == "resize") {
            existing.event.arg = ev.event.arg;
            return;
        }
    } else if action == "shell_config_changed" {
        if let Some(existing) = queue
            .iter_mut()
            .rev()
            .find(|e| e.event.action == "shell_config_changed")
        {
            existing.event.arg = ev.event.arg;
            return;
        }
    } else if (action == "scroll" || action == "scroll_h")
        && let Ok(delta) = ev.event.arg.parse::<i32>()
        && let Some(existing) = queue
            .iter_mut()
            .rev()
            .find(|e| e.event.action == action && e.event.node_id == ev.event.node_id)
        && let Ok(prev) = existing.event.arg.parse::<i32>()
    {
        existing.event.arg = format!("{}", prev.saturating_add(delta));
        return;
    } else if action == "drag"
        && let Some(last) = queue.back_mut()
        && last.event.action == "drag"
        && last.event.node_id == ev.event.node_id
    {
        last.event.arg = ev.event.arg;
        return;
    }

    if queue.len() >= MAX_EVENTS_PER_WINDOW {
        if let Some(evict_idx) = queue
            .iter()
            .position(|e| !is_protected_lifecycle_action(&e.event.action))
        {
            let _ = queue.remove(evict_idx);
        } else if is_protected_lifecycle_action(&ev.event.action) {
            // Queue is 100% full of lifecycle events: only evict an older non-close entry.
            if let Some(evict_idx) = queue.iter().position(|e| e.event.action != "close") {
                let _ = queue.remove(evict_idx);
            } else {
                return;
            }
        } else {
            // Drop incoming low-priority noise rather than evicting protected lifecycle events.
            return;
        }
    }
    queue.push_back(ev);
}

/// Exponential timeout backoff tracker (`5 -> 20 -> 50 -> 100` ticks) for guest input drivers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InputBackoffState {
    pub consecutive_timeouts: u32,
    pub backoff_until_tick: u64,
}

impl InputBackoffState {
    /// Returns `true` when polling must be skipped until `backoff_until_tick` is reached.
    pub const fn is_backed_off(self, now_tick: u64) -> bool {
        now_tick < self.backoff_until_tick
    }

    /// Clears backoff state immediately on the first successful poll.
    pub const fn record_success(&mut self) {
        self.consecutive_timeouts = 0;
        self.backoff_until_tick = 0;
    }

    /// Advances exponential backoff (`5 -> 20 -> 50 -> 100` ticks) after a poll timeout,
    /// returning the scheduled delay in ticks.
    pub const fn record_timeout(&mut self, now_tick: u64) -> u64 {
        self.consecutive_timeouts = self.consecutive_timeouts.saturating_add(1);
        let delay = match self.consecutive_timeouts {
            1 => 5,
            2 => 20,
            3 => 50,
            _ => 100,
        };
        self.backoff_until_tick = now_tick.saturating_add(delay);
        delay
    }
}

impl<S: BlitSink> CompositorService<S> {
    /// Records the newly opened window as active and sends `window_blur` to the previously active
    /// window (if any and distinct) without spamming a redundant `window_focus` on creation.
    pub(super) fn on_window_opened_focus_sync(&mut self, new_id: WindowId) {
        let prev = self.last_active_window;
        let next = self.desktop.active_window_id();
        self.last_active_window = next;
        if let Some(old_id) = prev
            && old_id != new_id
            && self.desktop.window(old_id).is_some()
        {
            self.enqueue_lifecycle_event(old_id, "window_blur", InputOrigin::Synthetic);
        }
    }

    /// Synchronizes tracked active window identity against [`Desktop::active_window_id`],
    /// enqueueing `window_blur` for the deactivated window and `window_focus` for the newly
    /// activated window whenever active focus changes.
    pub(super) fn sync_active_window_focus_events(&mut self, origin: InputOrigin) {
        let next = self.desktop.active_window_id();
        if next == self.last_active_window {
            return;
        }
        let prev = self.last_active_window;
        self.last_active_window = next;
        if let Some(old_id) = prev
            && self.desktop.window(old_id).is_some()
        {
            self.enqueue_lifecycle_event(old_id, "window_blur", origin);
        }
        if let Some(new_id) = next
            && self.desktop.window(new_id).is_some()
        {
            self.enqueue_lifecycle_event(new_id, "window_focus", origin);
        }
    }

    pub(super) fn enqueue_lifecycle_event(
        &mut self,
        window_id: WindowId,
        action: &'static str,
        origin: InputOrigin,
    ) {
        let q = self.events.entry(window_id).or_default();
        if q.back().is_some_and(|last| last.event.action == action) {
            return;
        }
        push_bounded_event(
            q,
            QueuedEvent {
                event: ActionEvent {
                    window_id,
                    node_id: 0,
                    action: String::from(action),
                    arg: String::new(),
                },
                origin,
                admin_synthetic: false,
            },
        );
    }

    /// Preserves live `TextInput` buffers and compositor-owned focus across stale `set_scene`
    /// redraws while honoring explicit `focus_request` actions and empty-space `focus_changed("0")`
    /// blur events.
    pub(super) fn preserve_scene_focus_and_text(
        &mut self,
        window_id: WindowId,
        tree: &mut SemanticTree,
    ) {
        let explicit_focus = tree
            .nodes
            .iter()
            .find(|n| n.actions.iter().any(|a| a == "focus_request"))
            .map(|n| n.id);
        if explicit_focus.is_some() {
            for node in &mut tree.nodes {
                node.actions.retain(|a| a != "focus_request");
            }
        }
        let declared = explicit_focus.or_else(|| tree.focused_node());
        let previously_declared = self.declared_focus.insert(window_id, declared);
        if let Some(old_win) = self.desktop.window(window_id) {
            let mut preserve_focus = explicit_focus.is_none()
                && (declared.is_none() || previously_declared == Some(declared));
            let mut pending_blur = false;
            for queued in self.events.get(&window_id).into_iter().flatten() {
                let ev = &queued.event;
                if matches!(
                    ev.action.as_str(),
                    "focus"
                        | "click"
                        | "double_click"
                        | "triple_click"
                        | "drag"
                        | "text"
                        | "key"
                        | "paste"
                        | "select_all"
                        | "clipboard_cut"
                ) {
                    if explicit_focus.is_none() {
                        preserve_focus = true;
                        pending_blur = false;
                    }
                } else if ev.action == "focus_changed" && ev.arg == "0" {
                    if explicit_focus.is_none() {
                        preserve_focus = true;
                        pending_blur = true;
                    }
                } else if ev.action == "set_value" {
                    if explicit_focus.is_none() {
                        preserve_focus = true;
                    }
                    if let Some(old_node) = old_win.tree.get(ev.node_id)
                        && old_node.role == Role::TextInput
                        && let Some(new_node) = tree.get_mut(ev.node_id)
                        && new_node.role == Role::TextInput
                        && !new_node.actions.iter().any(|a| a == "self_caret")
                    {
                        new_node.value = old_node.value.clone();
                    }
                }
            }
            let old_focused = old_win.tree.focused_node();
            if explicit_focus.is_none()
                && old_focused.is_none()
                && (pending_blur || (declared.is_some() && previously_declared == Some(declared)))
            {
                let _ = tree.clear_focus();
                return;
            }
            let kept = old_focused
                .filter(|_| preserve_focus)
                .is_some_and(|fid| tree.set_focus(fid));
            if !kept && let Some(id) = declared {
                tree.set_focus(id);
            }
        } else if let Some(id) = explicit_focus {
            tree.set_focus(id);
        }
    }
}
