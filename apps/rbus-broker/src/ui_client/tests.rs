// SPDX-License-Identifier: Apache-2.0
//! Unit tests for `ui_client` wire codecs.

use super::*;
use alloc::vec;

#[test]
fn ui_wire_helpers_and_status_mappings_match_compositor() {
    assert_eq!(
        map_capture_status(UI_STATUS_UNAUTHORIZED),
        UiCallError::new(RBusError::Denied, "capture_unauthorized")
    );
    assert_eq!(
        map_capture_status(UI_STATUS_OUT_OF_BOUNDS),
        UiCallError::new(RBusError::Denied, "capture_out_of_bounds")
    );
    assert_eq!(
        map_ui_status(UI_STATUS_NOT_FOUND),
        UiCallError::new(RBusError::NotFound, "not_found")
    );

    let node = UiNode {
        id: 3,
        role: String::from("button"),
        name: String::from("Send"),
        text: String::from("Enviar ¡España!"),
        value: String::new(),
        href: String::new(),
        focused: true,
        x: 10,
        y: 20,
        w: 80,
        h: 24,
        actions: vec![String::from("click")],
        children: vec![],
    };
    let encoded = encode_scene_payload(
        core::slice::from_ref(&node),
        &[UiSceneCmd::Text {
            x: 4,
            y: 8,
            color: 0xFF10_2030,
            text: String::from("日本語"),
        }],
    )
    .unwrap();
    // Leading node list portion decodes cleanly via decode_tree_payload when sliced.
    let mut tree_only = Vec::new();
    tree_only.extend_from_slice(&1u32.to_le_bytes());
    write_node(&mut tree_only, &node).unwrap();
    assert_eq!(decode_tree_payload(&tree_only), Ok(vec![node]));
    assert!(encoded.len() > tree_only.len());

    let act = encode_action_payload("set_value", "hola").unwrap();
    assert_eq!(
        decode_event_payload(&act),
        Ok((String::from("set_value"), String::from("hola")))
    );

    assert_eq!(
        map_ui_status(UI_STATUS_DENIED),
        UiCallError::new(RBusError::Denied, "trusted_prompt_active")
    );
    assert_eq!(
        map_capture_status(UI_STATUS_DENIED),
        UiCallError::new(RBusError::Denied, "trusted_prompt_active")
    );
    assert_eq!(
        decode_event_origin_flags(0),
        Ok((UiInputOrigin::Hardware, false))
    );
    assert_eq!(
        decode_event_origin_flags(EVENT_ORIGIN_FLAG_SYNTHETIC),
        Ok((UiInputOrigin::Synthetic, false))
    );
    assert_eq!(
        decode_event_origin_flags(EVENT_ORIGIN_FLAG_SYNTHETIC | EVENT_ORIGIN_FLAG_ADMIN_SYNTHETIC),
        Ok((UiInputOrigin::Synthetic, true))
    );
    assert!(decode_event_origin_flags(EVENT_ORIGIN_FLAG_ADMIN_SYNTHETIC).is_err());

    let tp = UiTrustedPromptRequest {
        prompt_id: 7,
        kind: 1,
        title: String::from("Pair"),
        actor: String::from("mcp"),
        action_summary: String::from("Confirm code"),
        detail_lines: vec![String::from("Code: 123-456")],
        agent_reason: Some(String::from("IDE")),
        digest_short: String::from("abc123"),
        allow_label: String::from("Allow"),
        deny_label: String::from("Deny"),
        created_ms: 0,
    };
    assert!(!encode_trusted_prompt_payload(&tp).unwrap().is_empty());

    let poll = decode_trusted_prompt_poll_reply([
        UI_STATUS_OK,
        TRUSTED_PROMPT_FLAG_HAS_DECISION,
        0,
        0,
        7,
        1,
        0,
        0,
    ])
    .unwrap();
    assert!(!poll.active && poll.has_decision);
    assert_eq!(
        (poll.decision_prompt_id, poll.decision_str()),
        (7, "approved")
    );
}
