// SPDX-License-Identifier: Apache-2.0
//! Phase F3b verification tests for the compositor-owned Trusted System Prompt (`PR 9`):
//! - Invisible in `desktop.list_windows()` and unreachable via `dispatch_action` / synthetic events
//! - 800 ms anti-clickjacking arming delay (rejects Allow/Enter at `t = 0..799 ms`, accepts at
//!   `t >= 800 ms` with `InputOrigin::Hardware`, strictly rejects `InputOrigin::Synthetic`)
//! - Immediate Deny (`t = 0 ms`) via Deny button click or `Escape` with `InputOrigin::Hardware`
//! - Modal interception blocking `Super`, `Alt+Tab`, Control Center, Quick Drawer, Mission Control,
//!   Snap Picker, and Clipboard History
//! - Capture blocking (`capture_authorized_region` -> `Err(UiError::Denied)`) while active, resuming
//!   cleanly after dismissal
//! - Full Aurora Forge v5 rendering across `1280x800` & `1024x768`, Dark & Light themes,
//!   and `CursorSaveUnder` fast-path preservation.

use rustic_ui::input::{KEY_ENTER, KEY_ESC, KEY_LEFTALT, KEY_Q, KEY_T, KEY_TAB, KEY_V, KEY_Z};
use rustic_ui::{
    Desktop, InputEvent, InputOrigin, KEY_LEFTMETA, MouseButton, Rect, Role, SemanticNode,
    SemanticTree, ShellOverlayKind, TRUSTED_PROMPT_ARMING_DELAY_MS, ThemeMode, TrustedPromptButton,
    TrustedPromptDecision, TrustedPromptKind, TrustedPromptRequest, TrustedPromptState, UiError,
};

fn sample_approval_prompt(id: u64, created_ms: u64) -> TrustedPromptRequest {
    TrustedPromptRequest {
        prompt_id: id,
        kind: TrustedPromptKind::Approval,
        title: String::from("Approve Destructive Write & Egress"),
        actor: String::from("agent:refactor#4"),
        action_summary: String::from("Overwrite /work/config.toml and POST summary"),
        detail_lines: vec![
            String::from("Target: /work/config.toml (overwrite existing file)"),
            String::from("Destination: https://api.partner.example:443/report"),
            String::from("WARNING: External network egress leaves local machine"),
        ],
        agent_reason: Some(String::from("Applying user-requested config migration")),
        digest_short: String::from("9f86d081884c"),
        allow_label: String::from("Allow"),
        deny_label: String::from("Deny"),
        created_ms,
    }
}

fn sample_pairing_prompt(id: u64, created_ms: u64) -> TrustedPromptRequest {
    TrustedPromptRequest {
        prompt_id: id,
        kind: TrustedPromptKind::Pairing,
        title: String::from("Confirm External Agent Pairing"),
        actor: String::from("mcp-host-bridge"),
        action_summary: String::from("Verify 6-digit pairing code before granting session"),
        detail_lines: vec![
            String::from("Pairing Code: 482-910"),
            String::from("Scope: /work/project (read-only)"),
        ],
        agent_reason: None,
        digest_short: String::from("c0ffee123456"),
        allow_label: String::from("Confirm Pair"),
        deny_label: String::from("Reject"),
        created_ms,
    }
}

fn move_hw(desktop: &mut Desktop, px: i32, py: i32) {
    let cur = desktop.pointer();
    let _ = desktop.handle_input_with_origin(
        InputEvent::PointerMoveRel {
            dx: px - cur.x,
            dy: py - cur.y,
        },
        InputOrigin::Hardware,
    );
}

fn click_rect_origin(desktop: &mut Desktop, r: Rect, origin: InputOrigin) {
    let cx = r.x + (r.w / 2) as i32;
    let cy = r.y + (r.h / 2) as i32;
    move_hw(desktop, cx, cy);
    let _ = desktop.handle_input_with_origin(
        InputEvent::PointerButton {
            button: MouseButton::Left,
            pressed: true,
        },
        origin,
    );
    let _ = desktop.handle_input_with_origin(
        InputEvent::PointerButton {
            button: MouseButton::Left,
            pressed: false,
        },
        origin,
    );
}

fn press_key_origin(desktop: &mut Desktop, code: u16, origin: InputOrigin) {
    let _ = desktop.handle_input_with_origin(
        InputEvent::Key {
            code,
            pressed: true,
        },
        origin,
    );
    let _ = desktop.handle_input_with_origin(
        InputEvent::Key {
            code,
            pressed: false,
        },
        origin,
    );
}

#[test]
fn trusted_prompt_is_invisible_in_windows_and_unreachable_via_actions() {
    let mut desktop = Desktop::new(1280, 800);
    let win_id = desktop
        .open_window(10, String::from("Client App"), Rect::new(80, 80, 420, 300))
        .unwrap();
    let mut tree = SemanticTree::for_window(String::from("Client App"), Rect::new(0, 0, 418, 264));
    let mut btn = SemanticNode::new(1, Role::Button, "Submit", Rect::new(12, 12, 90, 28));
    btn.actions = vec![String::from("click")];
    tree.nodes[0].children.push(1);
    tree.nodes.push(btn);
    desktop.set_window_tree(win_id, tree).unwrap();
    let _ = desktop.render();

    let windows_before = desktop.list_windows();
    assert_eq!(windows_before.len(), 1);

    let prompt_id = desktop.show_trusted_prompt(sample_approval_prompt(42, 1_000));
    assert_eq!(prompt_id, 42);
    assert!(desktop.has_trusted_prompt());

    // Must NEVER be inserted into Desktop::windows or appear in list_windows().
    let windows_during = desktop.list_windows();
    assert_eq!(windows_during.len(), 1);
    assert_eq!(windows_during[0].id, win_id);
    assert_eq!(windows_during[0].title, "Client App");
    assert!(desktop.window(42).is_none());
    assert_eq!(
        desktop.dispatch_action(42, 1, "click", ""),
        Err(UiError::WindowNotFound)
    );
    assert_eq!(desktop.close_window(42), Err(UiError::WindowNotFound));
    assert_eq!(desktop.move_window(42, 0, 0), Err(UiError::WindowNotFound));
    assert_eq!(
        desktop.resize_window(42, 300, 200),
        Err(UiError::WindowNotFound)
    );
}

#[test]
fn arming_delay_800ms_and_hardware_origin_enforcement() {
    assert_eq!(TrustedPromptState::ARMING_DELAY_MS, 800);
    assert_eq!(TRUSTED_PROMPT_ARMING_DELAY_MS, 800);

    let mut desktop = Desktop::new(1280, 800);
    desktop.set_trusted_prompt_clock_ms(1_000);
    let pid = desktop.show_trusted_prompt(sample_approval_prompt(101, 0));
    assert_eq!(pid, 101);
    assert_eq!(desktop.trusted_prompt_state().created_ms(), 1_000);
    assert!(!desktop.trusted_prompt_state().is_armed(1_000));
    assert!(desktop.has_active_animations());

    let allow_btn = desktop
        .trusted_prompt_button_rect(TrustedPromptButton::Allow)
        .expect("allow button rect");

    // Early Allow clicks and Enter at t = 0..799 ms MUST be strictly ignored.
    for elapsed in [0u64, 100, 500, 799] {
        desktop.set_trusted_prompt_clock_ms(1_000 + elapsed);
        assert!(!desktop.trusted_prompt_state().is_armed(1_000 + elapsed));
        click_rect_origin(&mut desktop, allow_btn, InputOrigin::Hardware);
        press_key_origin(&mut desktop, KEY_ENTER, InputOrigin::Hardware);
        assert!(
            desktop.has_trusted_prompt(),
            "prompt approved early at elapsed={elapsed}ms"
        );
        assert_eq!(desktop.poll_trusted_prompt_decision(), None);
    }

    // At t = 800 ms, arming transition triggers full dirty repaint!
    let _ = desktop.render();
    let changed = desktop.set_trusted_prompt_clock_ms(1_800);
    assert!(changed, "expected arming transition to dirty surface");
    assert!(desktop.trusted_prompt_state().is_armed(1_800));
    assert!(!desktop.has_active_animations());

    // Synthetic Allow click and synthetic Enter at t >= 800 ms MUST be strictly rejected!
    click_rect_origin(&mut desktop, allow_btn, InputOrigin::Synthetic);
    press_key_origin(&mut desktop, KEY_ENTER, InputOrigin::Synthetic);
    press_key_origin(&mut desktop, KEY_ESC, InputOrigin::Synthetic);
    assert!(
        desktop.has_trusted_prompt(),
        "synthetic input must never resolve trusted prompt"
    );
    assert_eq!(desktop.poll_trusted_prompt_decision(), None);

    // Hardware Allow click at t >= 800 ms succeeds and records Approved decision!
    click_rect_origin(&mut desktop, allow_btn, InputOrigin::Hardware);
    assert!(!desktop.has_trusted_prompt());
    assert_eq!(
        desktop.poll_trusted_prompt_decision(),
        Some((101, TrustedPromptDecision::Approved))
    );
    assert_eq!(desktop.poll_trusted_prompt_decision(), None);

    // Also verify Hardware Enter approves once armed via tick_animations.
    let pid2 = desktop.show_trusted_prompt(sample_pairing_prompt(102, 0));
    assert_eq!(pid2, 102);
    assert!(desktop.tick_animations(800));
    press_key_origin(&mut desktop, KEY_ENTER, InputOrigin::Hardware);
    assert!(!desktop.has_trusted_prompt());
    assert_eq!(
        desktop.poll_trusted_prompt_decision(),
        Some((102, TrustedPromptDecision::Approved))
    );
}

#[test]
fn deny_works_immediately_at_t0_with_hardware_only() {
    let mut desktop = Desktop::new(1280, 800);
    desktop.set_trusted_prompt_clock_ms(5_000);
    desktop.show_trusted_prompt(sample_approval_prompt(201, 0));
    assert!(!desktop.trusted_prompt_state().is_armed(5_000));

    let deny_btn = desktop
        .trusted_prompt_button_rect(TrustedPromptButton::Deny)
        .expect("deny button rect");

    // Synthetic Deny at t=0 is ignored.
    click_rect_origin(&mut desktop, deny_btn, InputOrigin::Synthetic);
    assert!(desktop.has_trusted_prompt());

    // Hardware Deny click at t=0 ms succeeds immediately!
    click_rect_origin(&mut desktop, deny_btn, InputOrigin::Hardware);
    assert!(!desktop.has_trusted_prompt());
    assert_eq!(
        desktop.poll_trusted_prompt_decision(),
        Some((201, TrustedPromptDecision::Denied))
    );

    // Hardware Escape at t=0 ms also denies immediately!
    desktop.show_trusted_prompt(sample_approval_prompt(202, 0));
    press_key_origin(&mut desktop, KEY_ESC, InputOrigin::Hardware);
    assert!(!desktop.has_trusted_prompt());
    assert_eq!(
        desktop.poll_trusted_prompt_decision(),
        Some((202, TrustedPromptDecision::Denied))
    );
}

#[test]
fn global_shortcuts_and_overlays_are_blocked_while_prompt_is_active() {
    let mut desktop = Desktop::new(1280, 800);
    let _ = desktop
        .open_window(1, String::from("Terminal"), Rect::new(60, 60, 420, 280))
        .unwrap();
    let _ = desktop
        .open_window(2, String::from("Files"), Rect::new(200, 120, 420, 280))
        .unwrap();
    let _ = desktop.render();

    desktop.show_trusted_prompt(sample_approval_prompt(301, 0));

    // Standalone Super tap must NOT open Mission Control.
    press_key_origin(&mut desktop, KEY_LEFTMETA, InputOrigin::Hardware);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);

    // Super+Q (Quick Drawer), Super+V (Clipboard), Super+Z (Snap Picker), Super+T (Tiling),
    // Super+Tab (Mission Control) must ALL be blocked.
    for code in [KEY_Q, KEY_V, KEY_Z, KEY_T, KEY_TAB] {
        let _ = desktop.handle_input(InputEvent::Key {
            code: KEY_LEFTMETA,
            pressed: true,
        });
        let _ = desktop.handle_input(InputEvent::Key {
            code,
            pressed: true,
        });
        let _ = desktop.handle_input(InputEvent::Key {
            code,
            pressed: false,
        });
        let _ = desktop.handle_input(InputEvent::Key {
            code: KEY_LEFTMETA,
            pressed: false,
        });
    }
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);
    assert!(!desktop.workspace_tiling_enabled());

    // Alt+Tab must NOT open the switcher HUD.
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTALT,
        pressed: true,
    });
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_TAB,
        pressed: true,
    });
    assert!(!desktop.alt_tab_active());
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTALT,
        pressed: false,
    });

    // Clicking the Control Center tray icon behind the backdrop must NOT open Control Center.
    if let Some(sliders) = desktop.tray_icon_rect(4) {
        click_rect_origin(&mut desktop, sliders, InputOrigin::Hardware);
    }
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);
    assert!(desktop.has_trusted_prompt());
}

#[test]
fn capture_authorized_region_is_blocked_while_active_and_resumes_after_dismiss() {
    let mut desktop = Desktop::new(1280, 800);
    let win_bounds = Rect::new(80, 80, 360, 240);
    let wid = desktop
        .open_window(10, String::from("Notes"), win_bounds)
        .unwrap();
    let req_rect = Rect::new(90, 120, 120, 80);

    // Works cleanly before prompt.
    assert!(
        desktop
            .capture_authorized_region(wid, win_bounds, req_rect)
            .is_ok()
    );

    // Strictly denied while trusted prompt is active.
    desktop.show_trusted_prompt(sample_pairing_prompt(401, 0));
    assert_eq!(
        desktop.capture_authorized_region(wid, win_bounds, req_rect),
        Err(UiError::Denied)
    );

    // Dismissing with mismatched prompt_id does not dismiss.
    assert!(!desktop.dismiss_trusted_prompt(Some(999)));
    assert_eq!(
        desktop.capture_authorized_region(wid, win_bounds, req_rect),
        Err(UiError::Denied)
    );

    // Dismissing active prompt resumes authorized capture cleanly.
    assert!(desktop.dismiss_trusted_prompt(Some(401)));
    assert_eq!(
        desktop.poll_trusted_prompt_decision(),
        Some((401, TrustedPromptDecision::Dismissed))
    );
    assert!(
        desktop
            .capture_authorized_region(wid, win_bounds, req_rect)
            .is_ok()
    );
}

#[test]
fn full_render_dark_light_resolutions_and_cursor_save_under() {
    for (w, h) in [(1280u32, 800u32), (1024, 768)] {
        for theme in [ThemeMode::Dark, ThemeMode::Light] {
            let mut desktop = Desktop::new(w, h);
            desktop.set_theme(theme);
            let _ = desktop
                .open_window(1, String::from("Workspace"), Rect::new(120, 90, 500, 340))
                .unwrap();
            let _ = desktop.render();
            let before_pixels = desktop.surface().pixels().to_vec();

            desktop.show_trusted_prompt(sample_approval_prompt(501, 0));
            let card = desktop.trusted_prompt_card_rect().expect("card rect");
            let allow = desktop
                .trusted_prompt_button_rect(TrustedPromptButton::Allow)
                .expect("allow rect");
            let deny = desktop
                .trusted_prompt_button_rect(TrustedPromptButton::Deny)
                .expect("deny rect");
            assert!(desktop.surface().bounds().contains_rect(card));
            assert!(card.contains_rect(allow));
            assert!(card.contains_rect(deny));
            assert!(allow.intersect(deny).is_none());

            // Unarmed render paints scrim + dialog card (pixels differ significantly from desktop).
            let (surf, dirty) = desktop.render();
            assert!(!dirty.is_empty());
            let changed_px = surf
                .pixels()
                .iter()
                .zip(before_pixels.iter())
                .filter(|&(a, b)| a != b)
                .count();
            assert!(
                changed_px > (w as usize * h as usize) / 2,
                "expected full-screen scrim + card on {w}x{h} {theme:?}, changed={changed_px}"
            );

            // Advance to armed state (800 ms) -> triggers full render with active Allow button.
            let (full_before_arm, _) = desktop.render_stats();
            assert!(desktop.set_trusted_prompt_clock_ms(800));
            let _ = desktop.render();
            let (full_after_arm, _) = desktop.render_stats();
            assert!(full_after_arm > full_before_arm);

            // Hovering Deny triggers hover transition full render (no stale pixels).
            let deny_cx = deny.x + (deny.w / 2) as i32;
            let deny_cy = deny.y + (deny.h / 2) as i32;
            move_hw(&mut desktop, deny_cx, deny_cy);
            assert_eq!(
                desktop.trusted_prompt_state().hovered_button(),
                Some(TrustedPromptButton::Deny)
            );
            let _ = desktop.render();
            let (full_after_hover, fast_before_move) = desktop.render_stats();
            assert!(full_after_hover > full_after_arm);

            // Small move strictly inside Deny (no hover state change) uses CursorSaveUnder fast path!
            move_hw(&mut desktop, deny_cx + 2, deny_cy + 1);
            let _ = desktop.render();
            let (full_after_small, fast_after_move) = desktop.render_stats();
            assert_eq!(full_after_small, full_after_hover);
            assert!(fast_after_move > fast_before_move);
            assert!(desktop.cursor_save().has_saved());

            // Moving off Deny into card body triggers hover-clear full render cleanly.
            move_hw(&mut desktop, card.x + 12, card.y + 12);
            assert_eq!(desktop.trusted_prompt_state().hovered_button(), None);
            let _ = desktop.render();

            // Dismissing restores underlying desktop pixels cleanly.
            assert!(desktop.dismiss_trusted_prompt(None));
            let _ = desktop.render();
        }
    }
}
