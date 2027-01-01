// SPDX-License-Identifier: Apache-2.0
//! Focused Bloque A Phase 2 regression tests: FloatingDock 1-click over overlays/menus,
//! widened HiDPI auto-dodge reveal band, ISO-ES dead-key/AltGr/Numpad handling, software
//! typematic key-repeat, CapsLock repeat guard, independent Left+Right modifiers, `Ctrl+B`/
//! `Alt+F` non-leak, `Esc` drag/resize cancel, and `Alt+Tab` overlay dismissal.

use rustic_ui::input::{
    ABS_MAX, DeadKey, KEY_1, KEY_2, KEY_3, KEY_4, KEY_102ND, KEY_A, KEY_APOSTROPHE, KEY_B,
    KEY_BACKSLASH, KEY_BACKSPACE, KEY_CAPSLOCK, KEY_E, KEY_ESC, KEY_F, KEY_KP0, KEY_KP5, KEY_KP9,
    KEY_KPASTERISK, KEY_KPDOT, KEY_KPENTER, KEY_KPMINUS, KEY_KPPLUS, KEY_KPSLASH, KEY_LEFTALT,
    KEY_LEFTCTRL, KEY_LEFTMETA, KEY_LEFTSHIFT, KEY_N, KEY_NUMLOCK, KEY_RIGHTALT, KEY_RIGHTCTRL,
    KEY_RIGHTMETA, KEY_RIGHTSHIFT, KEY_TAB, KeyKind, Keymap, Modifiers, translate_key_seq,
};
use rustic_ui::{
    Desktop, DesktopOutcome, InputEvent, KEY_REPEAT_DELAY_MS, KEY_REPEAT_INTERVAL_MS, MouseButton,
    Rect, Role, SemanticNode, SemanticTree, ShellOverlayKind, WindowChrome,
    dock_edge_reveal_band_px,
};

fn move_abs(desktop: &mut Desktop, px: i32, py: i32) -> Vec<DesktopOutcome> {
    let x_norm = ((px.clamp(0, desktop.width().saturating_sub(1) as i32) as u64
        * u64::from(ABS_MAX)
        + u64::from(desktop.width().saturating_sub(1).max(1)) / 2)
        / u64::from(desktop.width().saturating_sub(1).max(1))) as u16;
    let y_norm = ((py.clamp(0, desktop.height().saturating_sub(1) as i32) as u64
        * u64::from(ABS_MAX)
        + u64::from(desktop.height().saturating_sub(1).max(1)) / 2)
        / u64::from(desktop.height().saturating_sub(1).max(1))) as u16;
    desktop.handle_input(InputEvent::PointerMoveAbs { x_norm, y_norm })
}

fn click_at(desktop: &mut Desktop, px: i32, py: i32, button: MouseButton) -> Vec<DesktopOutcome> {
    let mut out = move_abs(desktop, px, py);
    out.extend(desktop.handle_input(InputEvent::PointerButton {
        button,
        pressed: true,
    }));
    out.extend(desktop.handle_input(InputEvent::PointerButton {
        button,
        pressed: false,
    }));
    out
}

fn key_tap(desktop: &mut Desktop, code: u16) -> Vec<DesktopOutcome> {
    let mut out = desktop.handle_input(InputEvent::Key {
        code,
        pressed: true,
    });
    out.extend(desktop.handle_input(InputEvent::Key {
        code,
        pressed: false,
    }));
    out
}

fn open_text_window(desktop: &mut Desktop, self_caret: bool) -> (u32, u32) {
    let wid = desktop
        .open_window(1, String::from("Editor"), Rect::new(40, 60, 420, 260))
        .expect("open window");
    let mut tree = SemanticTree::for_window("Editor", Rect::new(0, 0, 418, 224));
    let mut inp = SemanticNode::new(0, Role::TextInput, "Input", Rect::new(8, 8, 360, 28));
    inp.focused = true;
    inp.actions = if self_caret {
        vec![String::from("focus"), String::from("self_caret")]
    } else {
        vec![String::from("focus"), String::from("set_value")]
    };
    let nid = tree.add_node(0, inp);
    tree.set_focus(nid);
    desktop.set_window_tree(wid, tree).expect("set tree");
    (wid, nid)
}

#[test]
fn floating_dock_one_click_works_over_open_overlays_and_menus_and_hidpi_dodge_band() {
    let mut desktop = Desktop::new(1280, 800);
    let _ = desktop.render();
    let files_tile = desktop
        .dock_launcher_rect_by_id("files")
        .expect("files dock tile");
    let fx = files_tile.x + (files_tile.w / 2) as i32;
    let fy = files_tile.y + (files_tile.h / 2) as i32;

    // 1. Open Control Center overlay in FloatingDock mode; click #1 on Dock MUST dismiss overlay
    //    AND immediately launch "files" without needing a second click!
    desktop.set_shell_overlay(ShellOverlayKind::ControlCenter);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::ControlCenter);
    let out = click_at(&mut desktop, fx, fy, MouseButton::Left);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);
    assert!(
        out.contains(&DesktopOutcome::LaunchRequested(String::from("files"))),
        "click #1 over ControlCenter must launch pinned dock app: {out:?}"
    );

    // 2. Open Quick Access Drawer; click #1 on Dock launches immediately too.
    desktop.set_shell_overlay(ShellOverlayKind::QuickAccessDrawer);
    let out = click_at(&mut desktop, fx, fy, MouseButton::Left);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);
    assert!(out.contains(&DesktopOutcome::LaunchRequested(String::from("files"))));

    // 3. Open Dock right-click menu on another tile; click #1 on "files" tile dismisses menu
    //    and immediately triggers "files" via fall-through!
    let term_tile = desktop
        .dock_launcher_rect_by_id("terminal")
        .expect("terminal dock tile");
    let _ = click_at(
        &mut desktop,
        term_tile.x + (term_tile.w / 2) as i32,
        term_tile.y + (term_tile.h / 2) as i32,
        MouseButton::Right,
    );
    assert!(desktop.dock_menu_open());
    let out = click_at(&mut desktop, fx, fy, MouseButton::Left);
    assert!(!desktop.dock_menu_open());
    assert!(out.contains(&DesktopOutcome::LaunchRequested(String::from("files"))));

    // 4. Open Window right-click titlebar menu; click #1 on Dock falls through to launch!
    let wid = desktop
        .open_window(1, String::from("Notes"), Rect::new(80, 80, 360, 220))
        .expect("notes window");
    let tb = WindowChrome::v5_title_bar_rect(desktop.window(wid).unwrap().bounds, 100);
    let _ = click_at(&mut desktop, tb.x + 80, tb.y + 12, MouseButton::Right);
    assert!(desktop.window_menu_open());
    let out = click_at(&mut desktop, fx, fy, MouseButton::Left);
    assert!(!desktop.window_menu_open());
    assert!(out.contains(&DesktopOutcome::LaunchRequested(String::from("files"))));

    // 5. Auto-dodge reveal band is 12dp (12px at 1x, 24px at 2x HiDPI).
    assert_eq!(dock_edge_reveal_band_px(100), 12);
    assert_eq!(dock_edge_reveal_band_px(200), 24);
    let mut hidpi = Desktop::new_hidpi(2560, 1600, 2);
    let hw = hidpi
        .open_window(1, String::from("FullWork"), Rect::new(100, 100, 800, 600))
        .expect("hidpi win");
    let _ = hidpi.toggle_maximize_window(hw).expect("maximize");
    assert!(hidpi.dock_is_hidden());
    // Pointer 20px above bottom edge (inside 24px reveal band at 2x!) wakes the dock.
    let _ = move_abs(&mut hidpi, 1280, 1600 - 20);
    assert!(hidpi.dock_edge_revealed());
    assert!(!hidpi.dock_is_hidden());
}

#[test]
fn iso_es_dead_keys_altgr_fallback_and_numpad_work_end_to_end() {
    let mut dead: Option<DeadKey> = None;
    let plain = Modifiers::default();
    let ctrl_alt = Modifiers {
        ctrl: true,
        alt: true,
        ..Modifiers::default()
    };

    // Dead key + non-combinable char emits BOTH accent and char.
    assert_eq!(
        translate_key_seq(Keymap::Es, KEY_APOSTROPHE, plain, &mut dead),
        (None, None)
    );
    assert_eq!(
        translate_key_seq(Keymap::Es, KEY_N, plain, &mut dead),
        (Some(KeyKind::Char('´')), Some(KeyKind::Char('n')))
    );
    assert_eq!(dead, None);

    // Dead key + Backspace cancels pending dead key without emitting Backspace.
    assert_eq!(
        translate_key_seq(Keymap::Es, KEY_APOSTROPHE, plain, &mut dead),
        (None, None)
    );
    assert!(dead.is_some());
    assert_eq!(
        translate_key_seq(Keymap::Es, KEY_BACKSPACE, plain, &mut dead),
        (None, None)
    );
    assert_eq!(dead, None);

    // Ctrl+Alt acts as AltGr fallback on ISO-ES.
    assert_eq!(
        translate_key_seq(Keymap::Es, KEY_1, ctrl_alt, &mut dead),
        (Some(KeyKind::Char('|')), None)
    );
    assert_eq!(
        translate_key_seq(Keymap::Es, KEY_2, ctrl_alt, &mut dead),
        (Some(KeyKind::Char('@')), None)
    );
    assert_eq!(
        translate_key_seq(Keymap::Es, KEY_3, ctrl_alt, &mut dead),
        (Some(KeyKind::Char('#')), None)
    );
    assert_eq!(
        translate_key_seq(Keymap::Es, KEY_4, ctrl_alt, &mut dead),
        (Some(KeyKind::Char('~')), None)
    );
    assert_eq!(
        translate_key_seq(Keymap::Es, KEY_E, ctrl_alt, &mut dead),
        (Some(KeyKind::Char('€')), None)
    );
    assert_eq!(
        translate_key_seq(Keymap::Es, KEY_BACKSLASH, ctrl_alt, &mut dead),
        (Some(KeyKind::Char('}')), None)
    );
    assert_eq!(
        translate_key_seq(Keymap::Es, KEY_102ND, ctrl_alt, &mut dead),
        (Some(KeyKind::Char('|')), None)
    );

    // Numpad keys translate cleanly.
    for (code, expected) in [
        (KEY_KP0, Some(KeyKind::Char('0'))),
        (KEY_KP5, Some(KeyKind::Char('5'))),
        (KEY_KP9, Some(KeyKind::Char('9'))),
        (KEY_KPPLUS, Some(KeyKind::Char('+'))),
        (KEY_KPMINUS, Some(KeyKind::Char('-'))),
        (KEY_KPASTERISK, Some(KeyKind::Char('*'))),
        (KEY_KPSLASH, Some(KeyKind::Char('/'))),
        (KEY_KPDOT, Some(KeyKind::Char('.'))),
        (KEY_KPENTER, Some(KeyKind::Enter)),
        (KEY_NUMLOCK, None),
    ] {
        assert_eq!(
            translate_key_seq(Keymap::Es, code, plain, &mut dead),
            (expected, None),
            "numpad code {code}"
        );
    }

    // End-to-end Desktop TextInput: dead-key + 'n' -> "´n", dead-key + Backspace preserves text,
    // and Ctrl+Alt+2 types '@' without switching workspace!
    let mut desktop = Desktop::new(800, 600);
    desktop.set_keymap(Keymap::Es);
    let (wid, nid) = open_text_window(&mut desktop, false);

    let _ = key_tap(&mut desktop, KEY_APOSTROPHE);
    let _ = key_tap(&mut desktop, KEY_N);
    assert_eq!(
        desktop.window(wid).unwrap().tree.get(nid).unwrap().value,
        "´n"
    );

    // Pending dead key + Backspace cancels dead key without deleting 'n'.
    let _ = key_tap(&mut desktop, KEY_APOSTROPHE);
    let _ = key_tap(&mut desktop, KEY_BACKSPACE);
    assert_eq!(
        desktop.window(wid).unwrap().tree.get(nid).unwrap().value,
        "´n"
    );

    // Ctrl+Alt+2 types '@' on Keymap::Es (does NOT switch workspace!).
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTCTRL,
        pressed: true,
    });
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTALT,
        pressed: true,
    });
    let _ = key_tap(&mut desktop, KEY_2);
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTALT,
        pressed: false,
    });
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTCTRL,
        pressed: false,
    });
    assert_eq!(desktop.active_workspace(), 0);
    assert_eq!(
        desktop.window(wid).unwrap().tree.get(nid).unwrap().value,
        "´n@"
    );
}

#[test]
fn typematic_key_repeat_capslock_guard_lr_modifiers_and_ctrl_b_non_leak() {
    let mut desktop = Desktop::new(800, 600);
    desktop.sync_clock_ms(1_000);
    let (wid, nid) = open_text_window(&mut desktop, false);

    // 1. Software typematic key-repeat: 400ms delay, 33ms interval, stops on release.
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_A,
        pressed: true,
    });
    assert!(desktop.has_active_key_repeat());
    assert_eq!(
        desktop.window(wid).unwrap().tree.get(nid).unwrap().value,
        "a"
    );
    assert!(
        desktop
            .tick_key_repeat(1_000 + KEY_REPEAT_DELAY_MS - 1)
            .is_empty()
    );
    let r1 = desktop.tick_key_repeat(1_000 + KEY_REPEAT_DELAY_MS);
    assert!(!r1.is_empty());
    assert_eq!(
        desktop.window(wid).unwrap().tree.get(nid).unwrap().value,
        "aa"
    );
    assert!(
        desktop
            .tick_key_repeat(1_000 + KEY_REPEAT_DELAY_MS + KEY_REPEAT_INTERVAL_MS - 1)
            .is_empty()
    );
    let r2 = desktop.tick_key_repeat(1_000 + KEY_REPEAT_DELAY_MS + KEY_REPEAT_INTERVAL_MS);
    assert!(!r2.is_empty());
    assert_eq!(
        desktop.window(wid).unwrap().tree.get(nid).unwrap().value,
        "aaa"
    );
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_A,
        pressed: false,
    });
    assert!(!desktop.has_active_key_repeat());
    assert!(desktop.tick_key_repeat(2_000).is_empty());

    // 2. CapsLock repeat guard: repeated pressed:true without release toggles ONLY once.
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_CAPSLOCK,
        pressed: true,
    });
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_CAPSLOCK,
        pressed: true,
    });
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_CAPSLOCK,
        pressed: true,
    });
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_CAPSLOCK,
        pressed: false,
    });
    let _ = key_tap(&mut desktop, KEY_A);
    assert_eq!(
        desktop.window(wid).unwrap().tree.get(nid).unwrap().value,
        "aaaA",
        "CapsLock repeat must not toggle off while held"
    );
    // Toggle CapsLock back off.
    let _ = key_tap(&mut desktop, KEY_CAPSLOCK);

    // 3. Independent Left/Right modifier tracking: releasing LShift while RShift is held keeps Shift active!
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTSHIFT,
        pressed: true,
    });
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_RIGHTSHIFT,
        pressed: true,
    });
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTSHIFT,
        pressed: false,
    });
    let _ = key_tap(&mut desktop, KEY_A);
    assert_eq!(
        desktop.window(wid).unwrap().tree.get(nid).unwrap().value,
        "aaaAA"
    );
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_RIGHTSHIFT,
        pressed: false,
    });
    let _ = key_tap(&mut desktop, KEY_A);
    assert_eq!(
        desktop.window(wid).unwrap().tree.get(nid).unwrap().value,
        "aaaAAa"
    );

    // Same for Left+Right Ctrl and Left+Right Meta.
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTCTRL,
        pressed: true,
    });
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_RIGHTCTRL,
        pressed: true,
    });
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTCTRL,
        pressed: false,
    });
    // RCtrl is still held -> Ctrl+B MUST NOT leak 'b' into TextInput!
    let out_cb = key_tap(&mut desktop, KEY_B);
    assert!(out_cb.is_empty());
    assert_eq!(
        desktop.window(wid).unwrap().tree.get(nid).unwrap().value,
        "aaaAAa"
    );
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_RIGHTCTRL,
        pressed: false,
    });

    // Alt+F MUST NOT leak 'f' into TextInput!
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTALT,
        pressed: true,
    });
    let out_af = key_tap(&mut desktop, KEY_F);
    assert!(out_af.is_empty());
    assert_eq!(
        desktop.window(wid).unwrap().tree.get(nid).unwrap().value,
        "aaaAAa"
    );
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTALT,
        pressed: false,
    });

    // Left+Right Meta release: releasing LMeta while RMeta is held does NOT drop meta or trigger Mission Control.
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTMETA,
        pressed: true,
    });
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_RIGHTMETA,
        pressed: true,
    });
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTMETA,
        pressed: false,
    });
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_RIGHTMETA,
        pressed: false,
    });

    // Also verify Ctrl+B and Alt+F do NOT leak into self_caret (Terminal/Editor) windows!
    let mut term_desktop = Desktop::new(800, 600);
    let _ = open_text_window(&mut term_desktop, true);
    let _ = term_desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTCTRL,
        pressed: true,
    });
    assert!(key_tap(&mut term_desktop, KEY_B).is_empty());
    let _ = term_desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTCTRL,
        pressed: false,
    });
    let _ = term_desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTALT,
        pressed: true,
    });
    assert!(key_tap(&mut term_desktop, KEY_F).is_empty());
    let _ = term_desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTALT,
        pressed: false,
    });
    // RightAlt (AltGr) on ISO-ES remains distinct from LeftAlt.
    let _ = term_desktop.handle_input(InputEvent::Key {
        code: KEY_RIGHTALT,
        pressed: true,
    });
    let _ = term_desktop.handle_input(InputEvent::Key {
        code: KEY_RIGHTALT,
        pressed: false,
    });
}

#[test]
fn esc_cancels_active_move_and_resize_and_alt_tab_dismisses_overlays() {
    let mut desktop = Desktop::new(1024, 768);
    let orig = Rect::new(120, 100, 360, 240);
    let w1 = desktop
        .open_window(1, String::from("WinOne"), orig)
        .expect("w1");
    let w2 = desktop
        .open_window(2, String::from("WinTwo"), Rect::new(220, 160, 360, 240))
        .expect("w2");
    let _ = desktop.activate_window(w1);
    let _ = desktop.render();

    // 1. Start dragging w1 via title bar, move it far away, then press Esc -> restores exact orig!
    let tb = WindowChrome::v5_title_bar_rect(orig, 100);
    let _ = move_abs(&mut desktop, tb.x + 80, tb.y + 12);
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    let _ = move_abs(&mut desktop, tb.x + 280, tb.y + 140);
    assert_ne!(desktop.window(w1).unwrap().bounds, orig);
    let esc_move = key_tap(&mut desktop, KEY_ESC);
    assert!(
        esc_move.contains(&DesktopOutcome::WindowMoved {
            id: w1,
            x: orig.x,
            y: orig.y,
        }),
        "Esc during move must restore origin: {esc_move:?}"
    );
    assert_eq!(desktop.window(w1).unwrap().bounds, orig);
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: false,
    });

    // 2. Start resizing w1 from its bottom-right edge, grow it, then press Esc -> restores exact orig!
    let _ = move_abs(&mut desktop, orig.right() - 2, orig.bottom() - 2);
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    let _ = move_abs(&mut desktop, orig.right() + 120, orig.bottom() + 90);
    assert_ne!(desktop.window(w1).unwrap().bounds, orig);
    let esc_resize = key_tap(&mut desktop, KEY_ESC);
    assert!(
        esc_resize.contains(&DesktopOutcome::WindowResized {
            id: w1,
            w: orig.w,
            h: orig.h,
        }),
        "Esc during resize must restore start_bounds: {esc_resize:?}"
    );
    assert_eq!(desktop.window(w1).unwrap().bounds, orig);
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: false,
    });

    // 3. Alt+Tab dismisses open M92 overlays and menus before switching windows!
    desktop.set_shell_overlay(ShellOverlayKind::ControlCenter);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::ControlCenter);
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTALT,
        pressed: true,
    });
    let tab_out = key_tap(&mut desktop, KEY_TAB);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);
    assert_eq!(desktop.active_window_id(), Some(w2));
    assert!(tab_out.contains(&DesktopOutcome::WindowActivated(w2)));
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTALT,
        pressed: false,
    });

    // Also verify Alt+Tab dismisses open desktop context menu before switching back to w1.
    let _ = click_at(&mut desktop, 10, 400, MouseButton::Right);
    assert!(desktop.context_menu_open());
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTALT,
        pressed: true,
    });
    let tab_out2 = key_tap(&mut desktop, KEY_TAB);
    assert!(!desktop.context_menu_open());
    assert_eq!(desktop.active_window_id(), Some(w1));
    assert!(tab_out2.contains(&DesktopOutcome::WindowActivated(w1)));
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTALT,
        pressed: false,
    });
}
