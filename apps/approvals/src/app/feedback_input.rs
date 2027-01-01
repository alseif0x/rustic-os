// SPDX-License-Identifier: Apache-2.0
//! Persistent `TextFieldState` editing and RBus clipboard dispatch for the Agents
//! `Request Changes` feedback composer (`NODE_FEEDBACK_INPUT`).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::Value;
use rustic_sdk::ui_kit::TextFieldOutcome;

use super::state::GuardState;
use super::{GuardBus, NODE_FEEDBACK_INPUT, ui_req};

fn clipboard_get(bus: &mut impl GuardBus) -> Option<String> {
    let resp = bus.call(&ui_req("clipboard_get", Vec::new())).ok()?;
    if resp.status.is_err() {
        return None;
    }
    resp.payload
        .get("text")
        .and_then(Value::as_str)
        .map(String::from)
}

fn clipboard_set(bus: &mut impl GuardBus, text: &str) {
    let _ = bus.call(&ui_req(
        "clipboard_set",
        vec![(String::from("text"), Value::Str(String::from(text)))],
    ));
}

pub(super) fn is_feedback_edit_action(action: &str) -> bool {
    matches!(
        action,
        "set_value"
            | "text"
            | "key"
            | "key_down"
            | "double_click"
            | "triple_click"
            | "drag"
            | "paste"
            | "clipboard_paste"
            | "copy"
            | "clipboard_copy"
            | "cut"
            | "clipboard_cut"
            | "select_all"
            | "shortcut"
            | "blur"
    )
}

/// Dispatches an editing action to `state.feedback_field`, bridging `ui.clipboard_get` /
/// `ui.clipboard_set` and keeping `state.feedback_note` synchronized.
pub(super) fn dispatch_feedback_action(
    state: &mut GuardState,
    action: &str,
    arg: &str,
    bus: &mut impl GuardBus,
) -> TextFieldOutcome {
    if state.feedback_field.text != state.feedback_note {
        state.feedback_field.set_text(&state.feedback_note);
    }
    let needs_clip = matches!(action, "paste" | "clipboard_paste")
        || (matches!(action, "key" | "key_down" | "shortcut")
            && arg.to_ascii_lowercase().ends_with("ctrl+v"));
    let pre_clip = if (needs_clip && arg.is_empty())
        || (needs_clip && action != "paste" && action != "clipboard_paste")
    {
        clipboard_get(bus)
    } else {
        None
    };
    let mut copied: Option<String> = None;
    let out = state.feedback_field.handle_action(
        action,
        arg,
        || pre_clip.clone(),
        |s| copied = Some(String::from(s)),
    );
    if let Some(c) = copied {
        clipboard_set(bus, &c);
    }
    state.feedback_note = state.feedback_field.text.clone();
    if matches!(out, TextFieldOutcome::FocusChanged(false)) {
        state.feedback_focused = false;
        state.sync_feedback_focus();
    }
    out
}

/// Appends `"focus_request"` to the most recently emitted semantic node in `sb`.
pub(super) fn append_focus_request_to_last_node(sb: &mut rustic_sdk::ui_kit::SceneBuilder) {
    if let Some(Value::Map(fields)) = sb.nodes.last_mut() {
        for (k, v) in fields.iter_mut() {
            if k == "actions"
                && let Value::List(list) = v
                && !list.iter().any(|a| a.as_str() == Some("focus_request"))
            {
                list.push(Value::Str(String::from("focus_request")));
                return;
            }
        }
    }
}

pub(super) fn should_route_to_feedback(state: &GuardState, node_id: u64, action: &str) -> bool {
    if !state.request_changes_open || !is_feedback_edit_action(action) {
        return false;
    }
    if node_id == NODE_FEEDBACK_INPUT {
        return true;
    }
    state.window_focused
        && state.feedback_focused
        && !matches!(action, "blur" | "double_click" | "triple_click" | "drag")
}
