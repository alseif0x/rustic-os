// SPDX-License-Identifier: Apache-2.0
//! Keyboard focus ownership across application redraws.

use super::tests::MockGopSink;
use super::*;
use crate::wire::{UI_STATUS_OK, encode_scene};
use alloc::vec;
use rustic_ui::{Role, SemanticNode};

#[test]
fn keyboard_focus_survives_app_redraws_until_app_moves_it() {
    let mut svc = CompositorService::new(640, 480, MockGopSink::new(640, 480));
    let win = svc
        .desktop
        .open_window(42, String::from("Form"), Rect::new(20, 20, 360, 200))
        .unwrap();
    let mut vmo = vec![0u8; 8192];
    let mut push = |svc: &mut CompositorService<MockGopSink>, ids: &[u32], declared: &[u32]| {
        let mut root = SemanticNode::new(0, Role::Window, "Form", Rect::new(0, 0, 356, 172));
        root.children = ids.to_vec();
        let mut nodes = vec![root];
        for &id in ids {
            let y = 10 + (id as i32 - 10) * 30;
            let mut b = SemanticNode::new(id, Role::Button, "B", Rect::new(10, y, 80, 24));
            b.actions = vec![String::from("click")];
            b.focused = declared.contains(&id);
            nodes.push(b);
        }
        let scene = encode_scene(&nodes, &[]).unwrap();
        vmo[..scene.len()].copy_from_slice(&scene);
        let reply = svc.dispatch(
            Request::SetScene {
                window_id: win,
                caller_pid: 42,
                is_admin: false,
                in_offset: 0,
                in_len: scene.len() as u64,
            },
            Some(&mut vmo),
        );
        assert_eq!(reply.status, UI_STATUS_OK);
        svc.desktop().window(win).unwrap().tree.focused_node()
    };
    let tab = |svc: &mut CompositorService<MockGopSink>| {
        svc.handle_raw_evdev(rustic_ui::EV_KEY, 15, 1);
        svc.handle_raw_evdev(rustic_ui::EV_KEY, 15, 0);
        // The app has consumed everything: only the ownership rule may keep focus now.
        svc.events.remove(&win);
        svc.desktop().window(win).unwrap().tree.focused_node()
    };

    // The app's default focus is honoured once, then belongs to the user.
    assert_eq!(push(&mut svc, &[10, 11, 12], &[10]), Some(10));
    assert_eq!(tab(&mut svc), Some(11));
    assert_eq!(push(&mut svc, &[10, 11, 12], &[10]), Some(11));
    assert_eq!(tab(&mut svc), Some(12));
    // A scene that declares nothing keeps the user's position too.
    assert_eq!(push(&mut svc, &[10, 11, 12], &[]), Some(12));
    // A different declaration is a real request and wins.
    assert_eq!(push(&mut svc, &[10, 11, 12], &[11]), Some(11));
    // Releasing the declaration first turns a repeated one into a request (login retry).
    assert_eq!(tab(&mut svc), Some(12));
    assert_eq!(push(&mut svc, &[10, 11, 12], &[]), Some(12));
    assert_eq!(push(&mut svc, &[10, 11, 12], &[11]), Some(11));
    // If the focused control disappears, fall back to the declared one.
    assert_eq!(push(&mut svc, &[10, 12], &[]), None);
    assert_eq!(tab(&mut svc), Some(10));
    assert_eq!(push(&mut svc, &[12], &[12]), Some(12));
}
