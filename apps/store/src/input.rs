// SPDX-License-Identifier: Apache-2.0
//! Persistent `TextFieldState` editing and RBus clipboard dispatch for `/bin/store.elf`.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::Value;
use rustic_sdk::ui_kit::{TextFieldOutcome, TextFieldState};

use crate::app::{NODE_INPUT_REPO_URL, NODE_INPUT_UPGRADE_PATH, StoreBus, StoreState, rbus_req};

fn clipboard_get(bus: &mut impl StoreBus) -> Option<String> {
    let resp = bus
        .call(&rbus_req("ui", "clipboard_get", "service:ui", Vec::new()))
        .ok()?;
    if resp.status.is_err() {
        return None;
    }
    resp.payload
        .get("text")
        .and_then(Value::as_str)
        .map(String::from)
}

fn clipboard_set(bus: &mut impl StoreBus, text: &str) {
    let _ = bus.call(&rbus_req(
        "ui",
        "clipboard_set",
        "service:ui",
        vec![(String::from("text"), Value::Str(String::from(text)))],
    ));
}

pub(crate) fn is_text_field_action(action: &str) -> bool {
    matches!(
        action,
        "focus"
            | "blur"
            | "click"
            | "double_click"
            | "triple_click"
            | "drag"
            | "set_value"
            | "text"
            | "key"
            | "key_down"
            | "paste"
            | "clipboard_paste"
            | "copy"
            | "clipboard_copy"
            | "cut"
            | "clipboard_cut"
            | "select_all"
            | "shortcut"
            | "submit"
    )
}

/// Dispatches an editing action to `field`, bridging `ui.clipboard_get` / `ui.clipboard_set`.
pub(crate) fn dispatch_field_action(
    field: &mut TextFieldState,
    action: &str,
    arg: &str,
    bus: &mut impl StoreBus,
) -> TextFieldOutcome {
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
    let out = field.handle_action(
        action,
        arg,
        || pre_clip.clone(),
        |s| copied = Some(String::from(s)),
    );
    if let Some(c) = copied {
        clipboard_set(bus, &c);
    }
    out
}

/// Routes a Store input event to the matching persistent [`TextFieldState`] (`NODE_INPUT_REPO_URL`
/// or `NODE_INPUT_UPGRADE_PATH`) and keeps `state.repo_url` / `state.upgrade_path` synchronized.
/// Returns `Some((target_node_id, outcome))` when handled.
pub(crate) fn handle_store_text_event(
    state: &mut StoreState,
    node_id: u64,
    action: &str,
    arg: &str,
    bus: &mut impl StoreBus,
) -> Option<(u64, TextFieldOutcome)> {
    if !is_text_field_action(action) {
        return None;
    }
    let target = match node_id {
        NODE_INPUT_REPO_URL | NODE_INPUT_UPGRADE_PATH => node_id,
        _ if matches!(
            action,
            "text"
                | "key"
                | "key_down"
                | "paste"
                | "clipboard_paste"
                | "copy"
                | "clipboard_copy"
                | "cut"
                | "clipboard_cut"
                | "select_all"
                | "shortcut"
        ) && matches!(
            state.focused_input,
            NODE_INPUT_REPO_URL | NODE_INPUT_UPGRADE_PATH
        ) =>
        {
            state.focused_input
        }
        _ => return None,
    };

    state.window_focused = true;
    state.focused_input = target;
    state.sync_input_focus();

    let out = if target == NODE_INPUT_REPO_URL {
        if state.repo_url_field.text != state.repo_url {
            state.repo_url_field.set_text(&state.repo_url);
        }
        let out = dispatch_field_action(&mut state.repo_url_field, action, arg, bus);
        state.repo_url = state.repo_url_field.text.clone();
        out
    } else {
        if state.upgrade_path_field.text != state.upgrade_path {
            state.upgrade_path_field.set_text(&state.upgrade_path);
        }
        let out = dispatch_field_action(&mut state.upgrade_path_field, action, arg, bus);
        state.upgrade_path = state.upgrade_path_field.text.clone();
        out
    };
    if matches!(out, TextFieldOutcome::FocusChanged(false)) {
        state.focused_input = 0;
        state.sync_input_focus();
    }
    Some((target, out))
}
