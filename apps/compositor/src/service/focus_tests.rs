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

#[test]
fn ev_rel_burst_coalesces_across_syn_and_flushes_before_button_click() {
    let mut svc = CompositorService::new(1024, 768, MockGopSink::new(1024, 768));
    let start = svc.desktop().pointer();
    let before_blits = svc.blits();

    // Feed 5 touchpad motion reports (REL_X, REL_Y, EV_SYN) via deferred handler.
    for _ in 0..5 {
        svc.handle_raw_evdev_deferred(rustic_ui::EV_REL, rustic_ui::REL_X, 10);
        svc.handle_raw_evdev_deferred(rustic_ui::EV_REL, rustic_ui::REL_Y, 6);
        svc.handle_raw_evdev_deferred(rustic_ui::EV_SYN, 0, 0);
    }
    // Deferred burst has not dispatched individual steps yet; flushing on render coalesces into 1 move.
    assert_eq!(svc.desktop().pointer(), start);
    svc.render_and_blit();
    assert_eq!(svc.desktop().pointer().x, start.x + 50);
    assert_eq!(svc.desktop().pointer().y, start.y + 30);
    assert_eq!(svc.blits(), before_blits + 1);

    // Move cursor over a newly opened window's close button via deferred REL burst + immediate BTN_LEFT.
    let win = svc
        .desktop
        .open_window(7, String::from("CloseMe"), Rect::new(100, 100, 260, 180))
        .unwrap();
    svc.render_and_blit();
    let close_rect = rustic_ui::WindowChrome::v5_button_rects(
        svc.desktop().window(win).unwrap().bounds,
        svc.desktop().shell_config().controls_side,
        u32::from(svc.desktop().scale_pct()),
    )
    .into_iter()
    .find(|&(b, _)| b == rustic_ui::ChromeButton::Close)
    .unwrap()
    .1;
    let cur = svc.desktop().pointer();
    let dx = (close_rect.x + close_rect.w as i32 / 2) - cur.x;
    let dy = (close_rect.y + close_rect.h as i32 / 2) - cur.y;
    svc.handle_raw_evdev_deferred(rustic_ui::EV_REL, rustic_ui::REL_X, dx as u32);
    svc.handle_raw_evdev_deferred(rustic_ui::EV_REL, rustic_ui::REL_Y, dy as u32);
    svc.handle_raw_evdev_deferred(rustic_ui::EV_SYN, 0, 0);
    // Button press MUST flush pending relative motion first so the click hits the close capsule.
    svc.handle_raw_evdev_deferred(rustic_ui::EV_KEY, 0x110, 1);
    svc.handle_raw_evdev_deferred(rustic_ui::EV_KEY, 0x110, 0);
    svc.render_and_blit();
    assert!(
        svc.desktop().window(win).is_none(),
        "button click must land at flushed EV_REL position and close window"
    );
}

#[test]
fn sync_clock_ms_expires_desktop_notifications_via_compositor_service() {
    let mut svc = CompositorService::new(800, 600, HeadlessSink);
    svc.desktop
        .push_notification(String::from("RusticOS"), String::from("Ready"));
    assert_eq!(svc.desktop().notifications().len(), 1);
    assert!(!svc.sync_clock_ms(500));
    assert_eq!(svc.desktop().notifications().len(), 1);
    assert!(svc.sync_clock_ms(500 + rustic_ui::NOTIFICATION_TOAST_LIFETIME_MS));
    assert!(svc.desktop().notifications().is_empty());
}

#[test]
fn explicit_focus_request_transfers_focus_after_row_click_and_redacts_password_tree() {
    let mut svc = CompositorService::new(640, 480, MockGopSink::new(640, 480));
    let win = svc
        .desktop
        .open_window(42, String::from("WiFi"), Rect::new(20, 20, 400, 240))
        .unwrap();
    let mut vmo = vec![0u8; 8192];

    let push_scene = |svc: &mut CompositorService<MockGopSink>,
                      vmo: &mut [u8],
                      pass_val: &str,
                      request_pass_focus: bool| {
        let mut root = SemanticNode::new(0, Role::Window, "WiFi", Rect::new(0, 0, 396, 212));
        root.children = vec![80, 74];
        let mut row = SemanticNode::new(80, Role::Button, "WifiRow0", Rect::new(10, 10, 200, 24));
        row.actions = vec![String::from("focus"), String::from("click")];
        let mut pass = SemanticNode::new(
            74,
            Role::TextInput,
            "WifiPassphrase",
            Rect::new(10, 44, 200, 24),
        );
        pass.value = String::from(pass_val);
        pass.focused = true;
        pass.actions = vec![
            String::from("focus"),
            String::from("click"),
            String::from("set_value"),
            String::from("submit"),
            String::from("password"),
        ];
        if request_pass_focus {
            pass.actions.push(String::from("focus_request"));
        }
        let scene = encode_scene(&[root, row, pass], &[]).unwrap();
        vmo[..scene.len()].copy_from_slice(&scene);
        let rep = svc.dispatch(
            Request::SetScene {
                window_id: win,
                caller_pid: 42,
                is_admin: false,
                in_offset: 0,
                in_len: scene.len() as u64,
            },
            Some(vmo),
        );
        assert_eq!(rep.status, UI_STATUS_OK);
    };

    // Initial scene declares focus on password input (74).
    push_scene(&mut svc, &mut vmo, "", false);
    assert_eq!(
        svc.desktop().window(win).unwrap().tree.focused_node(),
        Some(74)
    );

    // User clicks AP row (80) -> compositor moves real keyboard focus to row 80.
    let _ = svc.desktop.dispatch_action(win, 80, "focus", "").unwrap();
    assert_eq!(
        svc.desktop().window(win).unwrap().tree.focused_node(),
        Some(80)
    );
    svc.events.remove(&win);

    // App responds to the AP row click by setting `focus_request` on password input (74)
    // EVEN THOUGH previously_declared was already Some(74)! Focus MUST transfer to 74.
    push_scene(&mut svc, &mut vmo, "", true);
    assert_eq!(
        svc.desktop().window(win).unwrap().tree.focused_node(),
        Some(74),
        "explicit focus_request must transfer keyboard focus from clicked AP row to password field"
    );

    // Type multi-character password 'a', 'b', 'c' (EV_KEY codes 30, 48, 46) into focused field 74.
    for key in [30u16, 48, 46] {
        svc.handle_raw_evdev(rustic_ui::EV_KEY, key, 1);
        svc.handle_raw_evdev(rustic_ui::EV_KEY, key, 0);
    }
    assert_eq!(
        svc.desktop()
            .window(win)
            .unwrap()
            .tree
            .get(74)
            .unwrap()
            .value,
        "abc"
    );

    // Ctrl+C and Ctrl+X on password field MUST NOT copy secret into clipboard!
    svc.desktop.set_clipboard("previous-safe-clip");
    // Left Ctrl down (29), 'c' (46), 'x' (45), Left Ctrl up.
    svc.handle_raw_evdev(rustic_ui::EV_KEY, 29, 1);
    svc.handle_raw_evdev(rustic_ui::EV_KEY, 46, 1);
    svc.handle_raw_evdev(rustic_ui::EV_KEY, 46, 0);
    svc.handle_raw_evdev(rustic_ui::EV_KEY, 45, 1);
    svc.handle_raw_evdev(rustic_ui::EV_KEY, 45, 0);
    svc.handle_raw_evdev(rustic_ui::EV_KEY, 29, 0);
    assert_eq!(svc.desktop().clipboard(), "previous-safe-clip");

    // GetTree (ui.tree) MUST redact password value!
    let rep = svc.dispatch(
        Request::GetTree {
            window_id: win,
            out_offset: 0,
            out_cap: vmo.len() as u64,
        },
        Some(&mut vmo),
    );
    assert_eq!(rep.status, UI_STATUS_OK);
    let raw_tree = &vmo[..rep.w1 as usize];
    assert!(
        raw_tree
            .windows(b"[REDACTED]".len())
            .any(|w| w == b"[REDACTED]"),
        "expected [REDACTED] in GetTree output for private password field"
    );
    assert!(
        !raw_tree.windows(3).any(|w| w == b"abc"),
        "plaintext password leaked into GetTree output"
    );
}
