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

#[test]
fn window_focus_blur_lifecycle_empty_space_blur_hidpi_and_input_backoff() {
    use crate::wire::{decode_action_payload, decode_scene};
    use rustic_ui::{
        ABS_MAX, ABS_X, ABS_Y, BTN_LEFT, EV_ABS, EV_KEY, EV_SYN, WIN_FLAG_FRAMELESS,
        WIN_FLAG_OVERLAY,
    };

    let mut svc = CompositorService::new(1024, 768, MockGopSink::new(1024, 768));
    let mut vmo = vec![0u8; 131_072];

    let poll_one = |svc: &mut CompositorService<MockGopSink>,
                    vmo: &mut [u8],
                    wid: u32,
                    pid: u64|
     -> Option<(u32, String, String)> {
        let rep = svc.dispatch(
            Request::PollEvent {
                window_id: wid,
                caller_pid: pid,
                is_admin: false,
                out_offset: 65_536,
                out_cap: 4096,
            },
            Some(vmo),
        );
        if rep.status != UI_STATUS_OK || rep.w1 == 0 {
            return None;
        }
        let (act, arg) = decode_action_payload(&vmo[65_536..65_536 + rep.w3 as usize]).unwrap();
        Some((rep.w2 as u32, act, arg))
    };

    // 1. Open w1 (PID 10) -> starts active cleanly with empty initial queue.
    vmo[..4].copy_from_slice(b"Win1");
    let w1 = svc
        .dispatch(
            Request::OpenWindow {
                owner_pid: 10,
                title_offset: 0,
                title_len: 4,
                bounds: Rect::new(40, 80, 360, 240),
                flags: 0,
            },
            Some(&mut vmo),
        )
        .w1 as u32;
    assert_eq!(poll_one(&mut svc, &mut vmo, w1, 10), None);

    // 2. Open w2 (PID 20) -> w1 receives window_blur, w2 starts active cleanly!
    vmo[..4].copy_from_slice(b"Win2");
    let w2 = svc
        .dispatch(
            Request::OpenWindow {
                owner_pid: 20,
                title_offset: 0,
                title_len: 4,
                bounds: Rect::new(440, 80, 360, 240),
                flags: 0,
            },
            Some(&mut vmo),
        )
        .w1 as u32;
    assert_eq!(
        poll_one(&mut svc, &mut vmo, w1, 10),
        Some((0, String::from("window_blur"), String::new()))
    );
    assert_eq!(poll_one(&mut svc, &mut vmo, w2, 20), None);

    // 3. Activate w1 -> w2 receives window_blur, w1 receives window_focus; repeating does NOT spam!
    assert_eq!(
        svc.dispatch(Request::ActivateWindow { window_id: w1 }, Some(&mut vmo))
            .status,
        UI_STATUS_OK
    );
    assert_eq!(
        svc.dispatch(Request::ActivateWindow { window_id: w1 }, Some(&mut vmo))
            .status,
        UI_STATUS_OK
    );
    assert_eq!(
        poll_one(&mut svc, &mut vmo, w2, 20),
        Some((0, String::from("window_blur"), String::new()))
    );
    assert_eq!(poll_one(&mut svc, &mut vmo, w2, 20), None);
    assert_eq!(
        poll_one(&mut svc, &mut vmo, w1, 10),
        Some((0, String::from("window_focus"), String::new()))
    );
    assert_eq!(poll_one(&mut svc, &mut vmo, w1, 10), None);

    // 4. Spotlight overlay (WIN_FLAG_OVERLAY) receives window_blur on empty wallpaper click!
    vmo[..9].copy_from_slice(b"Spotlight");
    let w_spot = svc
        .dispatch(
            Request::OpenWindow {
                owner_pid: 30,
                title_offset: 0,
                title_len: 9,
                bounds: Rect::new(300, 380, 420, 220),
                flags: WIN_FLAG_FRAMELESS | WIN_FLAG_OVERLAY,
            },
            Some(&mut vmo),
        )
        .w1 as u32;
    assert_eq!(
        poll_one(&mut svc, &mut vmo, w1, 10),
        Some((0, String::from("window_blur"), String::new()))
    );
    // Click empty desktop wallpaper at (10, 600).
    svc.handle_raw_evdev_deferred(EV_ABS, ABS_X, (10 * u32::from(ABS_MAX)) / 1023);
    svc.handle_raw_evdev_deferred(EV_ABS, ABS_Y, (600 * u32::from(ABS_MAX)) / 767);
    svc.handle_raw_evdev(EV_SYN, 0, 0);
    svc.handle_raw_evdev(EV_KEY, BTN_LEFT, 1);
    svc.handle_raw_evdev(EV_KEY, BTN_LEFT, 0);
    assert_eq!(
        poll_one(&mut svc, &mut vmo, w_spot, 30),
        Some((0, String::from("window_blur"), String::new()))
    );
    let _ = svc.dispatch(
        Request::CloseWindow {
            window_id: w_spot,
            caller_pid: 30,
            is_admin: false,
        },
        Some(&mut vmo),
    );

    // 5. Empty-space click clears focus (`focus_changed("0")`) and survives a stale `set_scene`!
    assert_eq!(
        svc.dispatch(Request::ActivateWindow { window_id: w1 }, Some(&mut vmo))
            .status,
        UI_STATUS_OK
    );
    let _ = poll_one(&mut svc, &mut vmo, w1, 10);
    let w1_client = svc
        .desktop()
        .window_client_rect(svc.desktop().window(w1).unwrap());
    let mut root = SemanticNode::new(
        0,
        Role::Window,
        "Win1",
        Rect::new(0, 0, w1_client.w, w1_client.h),
    );
    root.children = vec![10, 11];
    let mut inp = SemanticNode::new(10, Role::TextInput, "Search", Rect::new(12, 12, 140, 28));
    inp.focused = true;
    inp.actions = vec![String::from("focus"), String::from("set_value")];
    let mut dis = SemanticNode::new(11, Role::Button, "DisabledBtn", Rect::new(12, 52, 120, 28));
    dis.disabled = true;
    dis.actions = vec![String::from("click")];
    let scene = encode_scene(&[root, inp, dis], &[]).unwrap();
    // Wire round-trip preserves `disabled` cleanly without breaking binary format!
    let (decoded_nodes, _) = decode_scene(&scene).unwrap();
    assert!(decoded_nodes[2].disabled);
    assert!(decoded_nodes[2].is_disabled());

    vmo[..scene.len()].copy_from_slice(&scene);
    assert_eq!(
        svc.dispatch(
            Request::SetScene {
                window_id: w1,
                caller_pid: 10,
                is_admin: false,
                in_offset: 0,
                in_len: scene.len() as u64,
            },
            Some(&mut vmo),
        )
        .status,
        UI_STATUS_OK
    );
    assert_eq!(
        svc.desktop().window(w1).unwrap().tree.focused_node(),
        Some(10)
    );

    // Click empty space inside w1 client -> emits focus_changed("0") and clears focus.
    let ex = (w1_client.x + 260) as u32;
    let ey = (w1_client.y + 140) as u32;
    svc.handle_raw_evdev_deferred(EV_ABS, ABS_X, (ex * u32::from(ABS_MAX)).div_ceil(1023));
    svc.handle_raw_evdev_deferred(EV_ABS, ABS_Y, (ey * u32::from(ABS_MAX)).div_ceil(767));
    svc.handle_raw_evdev(EV_SYN, 0, 0);
    svc.handle_raw_evdev(EV_KEY, BTN_LEFT, 1);
    svc.handle_raw_evdev(EV_KEY, BTN_LEFT, 0);
    assert_eq!(svc.desktop().window(w1).unwrap().tree.focused_node(), None);

    // Stale `set_scene` still marking node 10 focused arrives before app polls `focus_changed("0")`!
    vmo[..scene.len()].copy_from_slice(&scene);
    assert_eq!(
        svc.dispatch(
            Request::SetScene {
                window_id: w1,
                caller_pid: 10,
                is_admin: false,
                in_offset: 0,
                in_len: scene.len() as u64,
            },
            Some(&mut vmo),
        )
        .status,
        UI_STATUS_OK
    );
    assert_eq!(
        svc.desktop().window(w1).unwrap().tree.focused_node(),
        None,
        "stale set_scene must not re-focus input after empty-space blur"
    );
    assert_eq!(
        poll_one(&mut svc, &mut vmo, w1, 10),
        Some((0, String::from("focus_changed"), String::from("0")))
    );

    // 6. InputBackoffState follows 5 -> 20 -> 50 -> 100 exponential backoff and resets on success!
    let mut backoff = InputBackoffState::default();
    assert!(!backoff.is_backed_off(100));
    assert_eq!(backoff.record_timeout(100), 5);
    assert!(backoff.is_backed_off(104));
    assert!(!backoff.is_backed_off(105));
    assert_eq!(backoff.record_timeout(105), 20);
    assert_eq!(backoff.backoff_until_tick, 125);
    assert_eq!(backoff.record_timeout(125), 50);
    assert_eq!(backoff.backoff_until_tick, 175);
    assert_eq!(backoff.record_timeout(175), 100);
    assert_eq!(backoff.backoff_until_tick, 275);
    assert_eq!(backoff.record_timeout(275), 100);
    backoff.record_success();
    assert_eq!(backoff.consecutive_timeouts, 0);
    assert!(!backoff.is_backed_off(275));
}

#[test]
fn wifi_ssid_ext_wire_roundtrip_and_self_caret_password_focus_preservation() {
    use crate::wire::{ExtRequest, UI_OP_SET_WIFI_SSID};

    let mut svc = CompositorService::new(640, 480, MockGopSink::new(640, 480));
    let mut vmo = vec![0u8; 8192];

    // 1. UI_OP_SET_WIFI_SSID (40) wire encode/decode + dispatch updates Desktop wifi_ssid.
    let ssid = b"RusticLab-5G";
    vmo[..ssid.len()].copy_from_slice(ssid);
    let req = Request::Ext(ExtRequest::SetWifiSsid(0, ssid.len() as u64));
    let words = req.encode();
    assert_eq!(
        u64::from_le_bytes(words[0..8].try_into().unwrap()),
        UI_OP_SET_WIFI_SSID
    );
    assert_eq!(Request::decode(&words), Ok(req));
    let rep = svc.dispatch(req, Some(&mut vmo));
    assert_eq!(rep.status, UI_STATUS_OK);
    assert_eq!(svc.desktop().wifi_ssid(), "RusticLab-5G");

    // 2. self_caret + password field keeps empty node.value, queues "text" events, and preserves focus across set_scene.
    let win = svc
        .desktop
        .open_window(55, String::from("Login"), Rect::new(40, 40, 400, 260))
        .unwrap();
    let mut root = SemanticNode::new(0, Role::Window, "Login", Rect::new(0, 0, 396, 224));
    root.children = vec![10];
    let mut pw = SemanticNode::new(10, Role::TextInput, "Password", Rect::new(20, 40, 220, 32));
    pw.focused = true;
    pw.actions = vec![
        String::from("focus"),
        String::from("click"),
        String::from("drag"),
        String::from("set_value"),
        String::from("submit"),
        String::from("password"),
        String::from("self_caret"),
    ];
    let scene = encode_scene(&[root, pw], &[]).unwrap();
    vmo[..scene.len()].copy_from_slice(&scene);
    assert_eq!(
        svc.dispatch(
            Request::SetScene {
                window_id: win,
                caller_pid: 55,
                is_admin: false,
                in_offset: 0,
                in_len: scene.len() as u64,
            },
            Some(&mut vmo),
        )
        .status,
        UI_STATUS_OK
    );

    // Type 'a', 'b', 'c' (EV_KEY 30, 48, 46).
    for key in [30u16, 48, 46] {
        svc.handle_raw_evdev(rustic_ui::EV_KEY, key, 1);
        svc.handle_raw_evdev(rustic_ui::EV_KEY, key, 0);
    }
    assert_eq!(
        svc.desktop()
            .window(win)
            .unwrap()
            .tree
            .get(10)
            .unwrap()
            .value,
        ""
    );

    // Re-pushing scene while `"text"` events are still queued preserves focus and does NOT wipe state.
    vmo[..scene.len()].copy_from_slice(&scene);
    assert_eq!(
        svc.dispatch(
            Request::SetScene {
                window_id: win,
                caller_pid: 55,
                is_admin: false,
                in_offset: 0,
                in_len: scene.len() as u64,
            },
            Some(&mut vmo),
        )
        .status,
        UI_STATUS_OK
    );
    assert_eq!(
        svc.desktop().window(win).unwrap().tree.focused_node(),
        Some(10)
    );

    let mut polled = Vec::new();
    loop {
        let r = svc.dispatch(
            Request::PollEvent {
                window_id: win,
                caller_pid: 55,
                is_admin: false,
                out_offset: 4096,
                out_cap: 2048,
            },
            Some(&mut vmo),
        );
        assert_eq!(r.status, UI_STATUS_OK);
        if r.w1 == 0 {
            break;
        }
        let (act, arg) = decode_action_payload(&vmo[4096..4096 + r.w3 as usize]).unwrap();
        polled.push((r.w2 as u32, act, arg));
    }
    let text_events: Vec<_> = polled
        .into_iter()
        .filter(|(_, act, _)| act == "text" || act == "set_value")
        .collect();
    assert_eq!(
        text_events,
        vec![
            (10, String::from("text"), String::from("a")),
            (10, String::from("text"), String::from("b")),
            (10, String::from("text"), String::from("c")),
        ]
    );
}
