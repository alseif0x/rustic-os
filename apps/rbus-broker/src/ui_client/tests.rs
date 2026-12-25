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
}
