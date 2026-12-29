// SPDX-License-Identifier: Apache-2.0
//! Keyboard activation of focused semantic controls.

use rustic_ui::hid_report::hid_usage_to_evdev;
use rustic_ui::input::{
    KEY_6, KEY_102ND, KEY_A, KEY_APOSTROPHE, KEY_BACKSLASH, KEY_CAPSLOCK, KEY_E, KEY_ENTER,
    KEY_EQUAL, KEY_LEFTBRACE, KEY_LEFTSHIFT, KEY_MINUS, KEY_O, KEY_RIGHTALT, KEY_SEMICOLON,
    KEY_SPACE, KEY_U, KeyKind, Keymap, Modifiers, translate_key,
};
use rustic_ui::{Desktop, DesktopOutcome, InputEvent, Rect, Role, SemanticNode, SemanticTree};

#[test]
fn enter_and_space_press_the_focused_control() {
    let mut desktop = Desktop::new(640, 480);
    let wid = desktop
        .open_window(1, "Form".into(), Rect::new(20, 20, 300, 200))
        .expect("window");
    let mut tree = SemanticTree::for_window("Form", Rect::new(0, 0, 296, 172));
    let mut add = |role, y| {
        let mut node = SemanticNode::new(0, role, "Control", Rect::new(10, y, 100, 24));
        node.actions = vec!["focus".into(), "click".into()];
        tree.add_node(0, node)
    };
    let button = add(Role::Button, 10);
    let link = add(Role::Link, 40);
    let input = add(Role::TextInput, 70);
    desktop.set_window_tree(wid, tree).expect("tree");

    let mut press = |node, code| {
        desktop
            .dispatch_action(wid, node, "focus", "")
            .expect("focus");
        let out = desktop.handle_input(InputEvent::Key {
            code,
            pressed: true,
        });
        out.into_iter()
            .filter_map(|o| match o {
                DesktopOutcome::Action(ev) if ev.node_id == node => Some(ev.action),
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    for (node, code) in [
        (button, KEY_ENTER),
        (button, KEY_SPACE),
        (link, KEY_ENTER),
        (link, KEY_SPACE),
    ] {
        assert_eq!(press(node, code), ["click"], "node {node} key {code}");
    }
    // Text fields keep Space as text and Enter as submit.
    assert!(!press(input, KEY_SPACE).contains(&"click".to_string()));
    assert_eq!(press(input, KEY_ENTER), ["submit"]);
}

#[test]
fn spanish_iso_es_layout_supports_enie_accents_102nd_capslock_and_altgr() {
    let mut dead = None;
    let plain = Modifiers::default();
    let shift = Modifiers {
        shift: true,
        ..Modifiers::default()
    };
    let caps = Modifiers {
        caps_lock: true,
        ..Modifiers::default()
    };
    let altgr = Modifiers {
        altgr: true,
        ..Modifiers::default()
    };

    // Core Spanish letters and punctuation: ñ/Ñ, ç/Ç, ¡/¿, '/?, </> (ISO 102nd key).
    assert_eq!(
        translate_key(Keymap::Es, KEY_SEMICOLON, plain, &mut dead),
        Some(KeyKind::Char('ñ'))
    );
    assert_eq!(
        translate_key(Keymap::Es, KEY_SEMICOLON, shift, &mut dead),
        Some(KeyKind::Char('Ñ'))
    );
    assert_eq!(
        translate_key(Keymap::Es, KEY_SEMICOLON, caps, &mut dead),
        Some(KeyKind::Char('Ñ'))
    );
    assert_eq!(
        translate_key(Keymap::Es, KEY_BACKSLASH, plain, &mut dead),
        Some(KeyKind::Char('ç'))
    );
    assert_eq!(
        translate_key(Keymap::Es, KEY_BACKSLASH, caps, &mut dead),
        Some(KeyKind::Char('Ç'))
    );
    assert_eq!(
        translate_key(Keymap::Es, KEY_EQUAL, plain, &mut dead),
        Some(KeyKind::Char('¡'))
    );
    assert_eq!(
        translate_key(Keymap::Es, KEY_EQUAL, shift, &mut dead),
        Some(KeyKind::Char('¿'))
    );
    assert_eq!(
        translate_key(Keymap::Es, KEY_MINUS, plain, &mut dead),
        Some(KeyKind::Char('\''))
    );
    assert_eq!(
        translate_key(Keymap::Es, KEY_MINUS, shift, &mut dead),
        Some(KeyKind::Char('?'))
    );
    assert_eq!(
        translate_key(Keymap::Es, KEY_102ND, plain, &mut dead),
        Some(KeyKind::Char('<'))
    );
    assert_eq!(
        translate_key(Keymap::Es, KEY_102ND, shift, &mut dead),
        Some(KeyKind::Char('>'))
    );
    assert_eq!(
        translate_key(Keymap::Es, KEY_102ND, altgr, &mut dead),
        Some(KeyKind::Char('|'))
    );
    assert_eq!(
        translate_key(Keymap::Es, KEY_6, altgr, &mut dead),
        Some(KeyKind::Char('¬'))
    );
    assert_eq!(
        translate_key(Keymap::Es, KEY_E, altgr, &mut dead),
        Some(KeyKind::Char('€'))
    );

    // CapsLock must NOT shift punctuation/numbers on ISO-ES.
    assert_eq!(
        translate_key(Keymap::Es, KEY_102ND, caps, &mut dead),
        Some(KeyKind::Char('<'))
    );
    assert_eq!(
        translate_key(Keymap::Es, KEY_EQUAL, caps, &mut dead),
        Some(KeyKind::Char('¡'))
    );

    // Dead keys: acute (á/Á), diaeresis (ü/Ü), grave uppercase (À), double-tap acute (´).
    assert_eq!(
        translate_key(Keymap::Es, KEY_APOSTROPHE, plain, &mut dead),
        None
    );
    assert_eq!(
        translate_key(Keymap::Es, KEY_A, plain, &mut dead),
        Some(KeyKind::Char('á'))
    );
    assert_eq!(
        translate_key(Keymap::Es, KEY_APOSTROPHE, plain, &mut dead),
        None
    );
    assert_eq!(
        translate_key(Keymap::Es, KEY_O, shift, &mut dead),
        Some(KeyKind::Char('Ó'))
    );
    assert_eq!(
        translate_key(Keymap::Es, KEY_APOSTROPHE, shift, &mut dead),
        None
    );
    assert_eq!(
        translate_key(Keymap::Es, KEY_U, plain, &mut dead),
        Some(KeyKind::Char('ü'))
    );
    assert_eq!(
        translate_key(Keymap::Es, KEY_LEFTBRACE, plain, &mut dead),
        None
    );
    assert_eq!(
        translate_key(Keymap::Es, KEY_A, caps, &mut dead),
        Some(KeyKind::Char('À'))
    );
    assert_eq!(
        translate_key(Keymap::Es, KEY_APOSTROPHE, plain, &mut dead),
        None
    );
    assert_eq!(
        translate_key(Keymap::Es, KEY_APOSTROPHE, plain, &mut dead),
        Some(KeyKind::Char('´'))
    );

    // USB HID Non-US ISO keys map to evdev KEY_BACKSLASH (43) and KEY_102ND (86).
    assert_eq!(hid_usage_to_evdev(0x32), Some(KEY_BACKSLASH));
    assert_eq!(hid_usage_to_evdev(0x64), Some(KEY_102ND));

    // End-to-end Desktop typing with ES keymap + CapsLock + dead accent + ñ.
    let mut desktop = Desktop::new(640, 480);
    desktop.set_keymap(Keymap::Es);
    let wid = desktop
        .open_window(1, "Editor".into(), Rect::new(20, 20, 300, 200))
        .expect("window");
    let mut tree = SemanticTree::for_window("Editor", Rect::new(0, 0, 296, 172));
    let mut inp = SemanticNode::new(0, Role::TextInput, "Text", Rect::new(10, 10, 200, 24));
    inp.actions = vec!["focus".into(), "set_value".into()];
    let inp_id = tree.add_node(0, inp);
    desktop.set_window_tree(wid, tree).expect("tree");
    desktop
        .dispatch_action(wid, inp_id, "focus", "")
        .expect("focus");

    // Type "España <" using ISO-ES scancodes + CapsLock toggle.
    let tap = |d: &mut Desktop, code: u16| {
        d.handle_input(InputEvent::Key {
            code,
            pressed: true,
        });
        d.handle_input(InputEvent::Key {
            code,
            pressed: false,
        });
    };
    desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTSHIFT,
        pressed: true,
    });
    tap(&mut desktop, KEY_E);
    desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTSHIFT,
        pressed: false,
    });
    tap(&mut desktop, KEY_SEMICOLON); // ñ
    tap(&mut desktop, KEY_APOSTROPHE); // dead ´
    tap(&mut desktop, KEY_A); // á
    tap(&mut desktop, KEY_CAPSLOCK); // CapsLock ON
    tap(&mut desktop, KEY_SEMICOLON); // Ñ
    tap(&mut desktop, KEY_CAPSLOCK); // CapsLock OFF
    tap(&mut desktop, KEY_102ND); // <
    let val = &desktop.window(wid).unwrap().tree.get(inp_id).unwrap().value;
    assert_eq!(val, "EñáÑ<");
    let _ = KEY_RIGHTALT;
}
