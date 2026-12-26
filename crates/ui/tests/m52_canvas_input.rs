// SPDX-License-Identifier: Apache-2.0
//! M52 compositor keyboard/pointer input tests for in-canvas editors (`Home`/`End`/`Delete`,
//! `Shift+Arrows`, `Ctrl+A`/`Ctrl+Y`, `Tab` passthrough on `Role::Document`, and canvas drag).

use rustic_ui::{
    Desktop, DesktopOutcome, InputEvent, KEY_DELETE, KEY_END, KEY_HOME, MouseButton, Rect, Role,
    SemanticNode, SemanticTree,
};

#[test]
fn canvas_document_receives_click_drag_coords_shift_arrows_and_shortcuts() {
    let mut desktop = Desktop::new(800, 600);
    let win_id = desktop
        .open_window(10, String::from("Editor"), Rect::new(40, 40, 500, 360))
        .expect("open window");

    let mut root = SemanticNode::new(0, Role::Window, "Editor", Rect::new(0, 0, 496, 332));
    root.children = vec![1];
    let mut canvas = SemanticNode::new(1, Role::Document, "CodeCanvas", Rect::new(8, 70, 480, 220));
    canvas.focused = true;
    canvas.actions = vec![
        String::from("focus"),
        String::from("click"),
        String::from("drag"),
        String::from("key"),
    ];
    desktop
        .set_window_tree(
            win_id,
            SemanticTree {
                root: 0,
                nodes: vec![root, canvas],
            },
        )
        .expect("set tree");

    // Click inside canvas at client (70, 90) relative to Aurora Forge v5 client_rect().
    let client = desktop.window(win_id).expect("win").client_rect();
    let _ = desktop.handle_input(InputEvent::PointerMoveRel {
        dx: client.x + 70,
        dy: client.y + 90,
    });
    let click_out = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    assert!(click_out.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev) if ev.node_id == 1 && ev.action == "click" && ev.arg == "70,90"
    )));

    // Drag right+down by (40, 20) -> emits "drag" with client coords "110,110".
    let drag_out = desktop.handle_input(InputEvent::PointerMoveRel { dx: 40, dy: 20 });
    assert!(drag_out.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev) if ev.node_id == 1 && ev.action == "drag" && ev.arg == "110,110"
    )));
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: false,
    });

    // Tab passes through as "key" "Tab" on focused Role::Document with "key" action.
    let tab_out = desktop.handle_input(InputEvent::Key {
        code: 15, // KEY_TAB
        pressed: true,
    });
    assert!(tab_out.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev) if ev.action == "key" && ev.arg == "Tab"
    )));

    // Home, End, Delete keys
    for (code, expected) in [(KEY_HOME, "Home"), (KEY_END, "End"), (KEY_DELETE, "Delete")] {
        let out = desktop.handle_input(InputEvent::Key {
            code,
            pressed: true,
        });
        assert!(out.iter().any(|o| matches!(
            o,
            DesktopOutcome::Action(ev) if ev.action == "key" && ev.arg == expected
        )));
    }

    // Shift + Right / Shift + End
    let _ = desktop.handle_input(InputEvent::Key {
        code: 42, // KEY_LEFTSHIFT
        pressed: true,
    });
    let sright = desktop.handle_input(InputEvent::Key {
        code: 106, // KEY_RIGHT
        pressed: true,
    });
    assert!(sright.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev) if ev.action == "key" && ev.arg == "Shift+Right"
    )));
    let send = desktop.handle_input(InputEvent::Key {
        code: KEY_END,
        pressed: true,
    });
    assert!(send.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev) if ev.action == "key" && ev.arg == "Shift+End"
    )));
    let _ = desktop.handle_input(InputEvent::Key {
        code: 42,
        pressed: false,
    });

    // Ctrl+A and Ctrl+Y shortcuts
    let _ = desktop.handle_input(InputEvent::Key {
        code: 29, // KEY_LEFTCTRL
        pressed: true,
    });
    let ctrla = desktop.handle_input(InputEvent::Key {
        code: 30, // KEY_A
        pressed: true,
    });
    assert!(ctrla.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev) if ev.action == "shortcut" && ev.arg == "ctrl+a"
    )));
    let ctrly = desktop.handle_input(InputEvent::Key {
        code: 21, // KEY_Y
        pressed: true,
    });
    assert!(ctrly.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev) if ev.action == "shortcut" && ev.arg == "ctrl+y"
    )));
}
