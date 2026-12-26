// SPDX-License-Identifier: Apache-2.0
//! M53 Window Manager v3 tests: edge-drag & Super+Arrow tiling/quadrants, 4 virtual desktops
//! (`Ctrl+Alt+1..4` + clickable `[1][2][3][4]` taskbar switcher), live visual `Alt+Tab` with
//! thumbnails & workspace badges, and cross-window file drag-and-drop (`drop_file`).

use rustic_ui::{
    Color, Desktop, DesktopOutcome, InputEvent, KEY_LEFTMETA, MouseButton, Rect, Role,
    SemanticNode, SemanticTree, Surface, WORKSPACE_COUNT, WindowSnap,
};

#[test]
fn edge_drag_snap_preview_and_super_quadrant_tiling() {
    let mut desktop = Desktop::new(1280, 800);
    let win = desktop
        .open_window(10, String::from("Terminal"), Rect::new(200, 120, 500, 360))
        .expect("open window");

    // Drag title bar to left edge (x=4, y=240) -> Left snap preview active, release snaps Left!
    let _ = desktop.handle_input(InputEvent::PointerMoveRel { dx: 260, dy: 132 });
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    let _ = desktop.handle_input(InputEvent::PointerMoveRel { dx: -256, dy: 100 });
    assert_eq!(desktop.snap_preview(), Some(WindowSnap::Left));
    let _ = desktop.render(); // renders snap preview overlay without panic

    let release = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: false,
    });
    assert_eq!(desktop.snap_preview(), None);
    let work = desktop.work_area();
    let b = desktop.window(win).unwrap().bounds;
    assert_eq!(b, Rect::new(work.x, work.y, work.w / 2, work.h));
    assert!(release.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev) if ev.window_id == win && ev.action == "resize"
    )));

    // Super+Right -> right half; Super+Shift+Left -> TopLeft quadrant; Super+Down -> restores original!
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTMETA,
        pressed: true,
    });
    let _ = desktop.handle_input(InputEvent::Key {
        code: 106, // KEY_RIGHT
        pressed: true,
    });
    assert_eq!(
        desktop.window(win).unwrap().bounds,
        Rect::new(work.x + (work.w / 2) as i32, work.y, work.w / 2, work.h)
    );

    let _ = desktop.handle_input(InputEvent::Key {
        code: 42, // KEY_LEFTSHIFT
        pressed: true,
    });
    let _ = desktop.handle_input(InputEvent::Key {
        code: 105, // KEY_LEFT
        pressed: true,
    });
    assert_eq!(
        desktop.window(win).unwrap().bounds,
        Rect::new(work.x, work.y, work.w / 2, work.h / 2)
    );
    let _ = desktop.handle_input(InputEvent::Key {
        code: 42,
        pressed: false,
    });
    let _ = desktop.handle_input(InputEvent::Key {
        code: 108, // KEY_DOWN -> Restore
        pressed: true,
    });
    assert_eq!(
        desktop.window(win).unwrap().bounds,
        Rect::new(200, 120, 500, 360)
    );
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTMETA,
        pressed: false,
    });
}

#[test]
fn virtual_desktops_keyboard_and_clickable_taskbar_pills_and_alt_tab() {
    let mut desktop = Desktop::new(1280, 800);
    assert_eq!(WORKSPACE_COUNT, 4);
    assert_eq!(desktop.active_workspace(), 0);

    let w1 = desktop
        .open_window(10, String::from("Files"), Rect::new(40, 40, 480, 360))
        .expect("w1");
    let mut surf = Surface::new(476, 332, Color::rgb(0x1E, 0x29, 0x3B));
    surf.fill_rect(Rect::new(10, 10, 120, 40), Color::rgb(0x38, 0xBD, 0xF8));
    desktop.set_window_surface(w1, surf).expect("surface");

    // Ctrl+Alt+2 switches to Workspace 2 (index 1); w1 stays on Workspace 1 and is hidden.
    let _ = desktop.handle_input(InputEvent::Key {
        code: 29,
        pressed: true,
    }); // Ctrl
    let _ = desktop.handle_input(InputEvent::Key {
        code: 56,
        pressed: true,
    }); // Alt
    let _ = desktop.handle_input(InputEvent::Key {
        code: 3,
        pressed: true,
    }); // KEY_2
    let _ = desktop.handle_input(InputEvent::Key {
        code: 56,
        pressed: false,
    });
    let _ = desktop.handle_input(InputEvent::Key {
        code: 29,
        pressed: false,
    });
    assert_eq!(desktop.active_workspace(), 1);
    assert_eq!(desktop.active_window_id(), None);
    assert!(desktop.taskbar_pill_rect(w1).is_none());

    // Open w2 on Workspace 2
    let w2 = desktop
        .open_window(20, String::from("Editor"), Rect::new(80, 60, 520, 380))
        .expect("w2");
    assert_eq!(desktop.window(w2).unwrap().workspace, 1);
    assert!(desktop.taskbar_pill_rect(w2).is_some());

    // Click workspace pill [1] in taskbar -> returns cleanly to Workspace 1 with w1 active!
    let ws1_rect = desktop.workspace_button_rect(0).expect("ws1 pill");
    let _ = desktop.handle_input(InputEvent::PointerMoveRel {
        dx: ws1_rect.x + 8,
        dy: ws1_rect.y + 8,
    });
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: false,
    });
    assert_eq!(desktop.active_workspace(), 0);
    assert_eq!(desktop.active_window_id(), Some(w1));

    // Visual Alt+Tab renders thumbnails + W1/W2 badges and switches across workspaces smoothly.
    let _ = desktop.handle_input(InputEvent::Key {
        code: 56,
        pressed: true,
    }); // Alt
    let _ = desktop.handle_input(InputEvent::Key {
        code: 15,
        pressed: true,
    }); // Tab
    assert!(desktop.alt_tab_active());
    let _ = desktop.render();
    let _ = desktop.handle_input(InputEvent::Key {
        code: 56,
        pressed: false,
    });
    assert!(!desktop.alt_tab_active());
}

#[test]
fn cross_window_file_drag_and_drop_emits_drop_file_to_target_window() {
    let mut desktop = Desktop::new(1280, 800);
    let files_win = desktop
        .open_window(10, String::from("Files"), Rect::new(20, 40, 420, 400))
        .expect("files");
    let editor_win = desktop
        .open_window(20, String::from("Editor"), Rect::new(500, 40, 520, 420))
        .expect("editor");

    let mut root = SemanticNode::new(0, Role::Window, "Files", Rect::new(0, 0, 416, 372));
    root.children = vec![10];
    let mut file_row = SemanticNode::new(10, Role::Button, "demo.rs", Rect::new(10, 64, 180, 20));
    file_row.href = String::from("/work/demo.rs");
    file_row.actions = vec![
        String::from("focus"),
        String::from("click"),
        String::from("drag_file"),
    ];
    desktop
        .set_window_tree(
            files_win,
            SemanticTree {
                root: 0,
                nodes: vec![root, file_row],
            },
        )
        .expect("set files tree");

    // Files client origin = (22, 66); file_row center = (100, 140)
    let _ = desktop.handle_input(InputEvent::PointerMoveRel { dx: 100, dy: 140 });
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    assert_eq!(desktop.file_drag_active(), None);

    // Drag onto Editor window at (700, 200) -> ghost badge becomes active
    let _ = desktop.handle_input(InputEvent::PointerMoveRel { dx: 600, dy: 60 });
    assert_eq!(desktop.file_drag_active(), Some("/work/demo.rs"));
    let _ = desktop.render(); // renders floating drag ghost + drop target highlight

    // Release -> activates Editor and emits "drop_file" with "/work/demo.rs"
    let drop_out = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: false,
    });
    assert_eq!(desktop.file_drag_active(), None);
    assert_eq!(desktop.active_window_id(), Some(editor_win));
    assert!(drop_out.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev)
            if ev.window_id == editor_win
                && ev.action == "drop_file"
                && ev.arg == "/work/demo.rs"
    )));
}
