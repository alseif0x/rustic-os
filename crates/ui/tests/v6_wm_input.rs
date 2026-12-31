// SPDX-License-Identifier: Apache-2.0
//! Phase 2A Desktop v6 integration tests for:
//! - Per-node & overlay scroll routing (`PointerScroll` / `PointerScrollH`)
//! - CSD unified headerbar (`WIN_FLAG_UNIFIED_HEADER`) drag, double-click, menu, and interactive controls
//! - Real Dock toggle (minimize/restore/cross-workspace) & right-click Dock context menu
//! - Global shortcuts (`Super+L/E/Enter/I/1..4/Shift+1..4`, `Ctrl+Alt+T`, preserved `Super+T`)
//! - Snap Layouts 350 ms hover-dwell on Maximize Forge Capsule.

use rustic_ui::input::{
    KEY_1, KEY_2, KEY_3, KEY_E, KEY_ENTER, KEY_I, KEY_L, KEY_LEFTALT, KEY_LEFTCTRL, KEY_LEFTMETA,
    KEY_LEFTSHIFT, KEY_T,
};
use rustic_ui::{
    Color, Desktop, DesktopOutcome, InputEvent, MouseButton, Rect, Role, SNAP_HOVER_DWELL_MS,
    SemanticNode, SemanticTree, ShellOverlayKind, Surface, WIN_FLAG_UNIFIED_HEADER, WindowChrome,
    WindowControlsSide, csd_button_rects,
};

fn move_abs(desktop: &mut Desktop, px: i32, py: i32) -> Vec<DesktopOutcome> {
    let cur = desktop.pointer();
    desktop.handle_input(InputEvent::PointerMoveRel {
        dx: px - cur.x,
        dy: py - cur.y,
    })
}

fn click_at(desktop: &mut Desktop, px: i32, py: i32) -> Vec<DesktopOutcome> {
    let _ = move_abs(desktop, px, py);
    let mut out = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    out.extend(desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: false,
    }));
    out
}

fn right_click_at(desktop: &mut Desktop, px: i32, py: i32) -> Vec<DesktopOutcome> {
    let _ = move_abs(desktop, px, py);
    let mut out = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Right,
        pressed: true,
    });
    out.extend(desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Right,
        pressed: false,
    }));
    out
}

fn click_center(desktop: &mut Desktop, r: Rect) -> Vec<DesktopOutcome> {
    click_at(desktop, r.x + (r.w / 2) as i32, r.y + (r.h / 2) as i32)
}

fn press_combo(desktop: &mut Desktop, mods: &[u16], key: u16) -> Vec<DesktopOutcome> {
    for &m in mods {
        let _ = desktop.handle_input(InputEvent::Key {
            code: m,
            pressed: true,
        });
    }
    let out = desktop.handle_input(InputEvent::Key {
        code: key,
        pressed: true,
    });
    let _ = desktop.handle_input(InputEvent::Key {
        code: key,
        pressed: false,
    });
    for &m in mods.iter().rev() {
        let _ = desktop.handle_input(InputEvent::Key {
            code: m,
            pressed: false,
        });
    }
    out
}

#[test]
fn scroll_routes_per_node_and_respects_active_overlays() {
    let mut desktop = Desktop::new(1280, 800);
    let wid = desktop
        .open_window(1, String::from("Files"), Rect::new(120, 80, 640, 460))
        .unwrap();
    let client = desktop.window_client_rect(desktop.window(wid).unwrap());

    let mut root = SemanticNode::new(
        0,
        Role::Window,
        "Files",
        Rect::new(0, 0, client.w, client.h),
    );
    root.children = vec![10, 20];
    let mut sidebar = SemanticNode::new(10, Role::List, "Sidebar", Rect::new(0, 0, 180, client.h));
    sidebar.actions = vec![String::from("scroll")];
    sidebar.children = vec![11];
    let sidebar_item = SemanticNode::new(11, Role::Label, "Home", Rect::new(8, 12, 160, 28));
    let mut content = SemanticNode::new(
        20,
        Role::Document,
        "Grid",
        Rect::new(180, 0, client.w - 180, client.h),
    );
    content.actions = vec![String::from("scroll"), String::from("scroll_h")];

    desktop
        .set_window_tree(
            wid,
            SemanticTree {
                root: 0,
                nodes: vec![root, sidebar, sidebar_item, content],
            },
        )
        .unwrap();
    let _ = desktop.render();

    // Vertical scroll over child label inside Sidebar targets scrollable container node 10!
    let _ = move_abs(&mut desktop, client.x + 40, client.y + 24);
    let out_v = desktop.handle_input(InputEvent::PointerScroll { delta: -3 });
    assert!(out_v.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev)
            if ev.window_id == wid && ev.node_id == 10 && ev.action == "scroll" && ev.arg == "-3"
    )));

    // Horizontal scroll over Content targets node 20 with action "scroll_h"!
    let _ = move_abs(&mut desktop, client.x + 260, client.y + 100);
    let out_h = desktop.handle_input(InputEvent::PointerScrollH { delta: 4 });
    assert!(out_h.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev)
            if ev.window_id == wid && ev.node_id == 20 && ev.action == "scroll_h" && ev.arg == "4"
    )));

    // When Control Center overlay is open and cursor is over it, scroll must NOT leak to background window!
    desktop.set_shell_overlay(ShellOverlayKind::ControlCenter);
    let cc = desktop.control_center_rect().expect("control center rect");
    let _ = move_abs(&mut desktop, cc.x + 40, cc.y + 40);
    let leaked = desktop.handle_input(InputEvent::PointerScroll { delta: -2 });
    assert!(
        leaked.is_empty(),
        "scroll over open Control Center must not leak to background window"
    );
}

#[test]
fn csd_unified_header_drag_double_click_menu_and_interactive_controls() {
    let mut desktop = Desktop::new(1280, 800);
    desktop.sync_clock_ms(1_000);
    let init = Rect::new(140, 90, 560, 400);
    let wid = desktop
        .open_window_with_flags(
            5,
            String::from("Settings"),
            init.x,
            init.y,
            init.w,
            init.h,
            WIN_FLAG_UNIFIED_HEADER,
        )
        .unwrap();
    let client = desktop.window_client_rect(desktop.window(wid).unwrap());
    assert_eq!(
        client,
        Rect::new(init.x + 1, init.y + 1, init.w - 2, init.h - 2)
    );

    let mut root = SemanticNode::new(
        0,
        Role::Window,
        "Settings",
        Rect::new(0, 0, client.w, client.h),
    );
    root.children = vec![1];
    let mut nav_btn = SemanticNode::new(1, Role::Button, "Back", Rect::new(12, 8, 40, 30));
    nav_btn.actions = vec![String::from("click")];
    desktop
        .set_window_tree(
            wid,
            SemanticTree {
                root: 0,
                nodes: vec![root, nav_btn],
            },
        )
        .unwrap();
    desktop
        .set_window_surface(
            wid,
            Surface::new(client.w, client.h, Color::rgb(0x1E, 0x24, 0x30)),
        )
        .unwrap();
    let _ = desktop.render();

    // 1. Clicking interactive client button inside top 46dp header triggers node click, NOT drag.
    let btn_out = click_at(&mut desktop, client.x + 24, client.y + 20);
    assert!(btn_out.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev) if ev.window_id == wid && ev.node_id == 1 && ev.action == "click"
    )));
    assert_eq!(desktop.window(wid).unwrap().bounds, init);

    // 2. Dragging empty space inside top 46dp header moves the CSD window.
    let drag_x = init.x + 240;
    let drag_y = init.y + 20;
    let _ = move_abs(&mut desktop, drag_x, drag_y);
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    let _ = move_abs(&mut desktop, drag_x + 40, drag_y + 25);
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: false,
    });
    let moved = desktop.window(wid).unwrap().bounds;
    assert_eq!((moved.x, moved.y), (init.x + 40, init.y + 25));

    // 3. Right-click empty top 46dp header opens Window Context Menu.
    let _ = right_click_at(&mut desktop, moved.x + 220, moved.y + 20);
    assert!(desktop.window_menu_open());
    let _ = click_at(&mut desktop, 10, 400); // dismiss
    assert!(!desktop.window_menu_open());

    // 4. Double-click empty top 46dp header maximizes the CSD window!
    desktop.sync_clock_ms(2_000);
    let _ = click_at(&mut desktop, moved.x + 220, moved.y + 20);
    desktop.sync_clock_ms(2_150);
    let _ = click_at(&mut desktop, moved.x + 220, moved.y + 20);
    let max_b = desktop.window(wid).unwrap().bounds;
    assert_eq!(max_b, desktop.work_area());

    // 5. Clicking CSD Close Forge Capsule closes the window.
    let close_r = csd_button_rects(max_b, WindowControlsSide::Right, 100)[2].1;
    let close_out = click_center(&mut desktop, close_r);
    assert!(close_out.contains(&DesktopOutcome::WindowClosed(wid)));
    assert!(desktop.window(wid).is_none());
}

#[test]
fn dock_toggle_cross_workspace_and_right_click_dock_context_menu() {
    let mut desktop = Desktop::new(1280, 800);
    let w_term = desktop
        .open_window(1, String::from("Terminal"), Rect::new(80, 80, 420, 300))
        .unwrap();
    let _ = desktop.render();

    let term_tile = desktop
        .launcher_button_rect("terminal")
        .expect("terminal dock tile");

    // 1. Clicking already-focused app minimizes it (toggle).
    let _ = click_center(&mut desktop, term_tile);
    assert!(!desktop.window(w_term).unwrap().visible);

    // 2. Clicking minimized app restores and focuses it.
    let restore_out = click_center(&mut desktop, term_tile);
    assert!(desktop.window(w_term).unwrap().visible);
    assert!(desktop.window(w_term).unwrap().active);
    assert!(restore_out.contains(&DesktopOutcome::WindowActivated(w_term)));

    // 3. Move Terminal to workspace 2, stay on workspace 0, click Dock tile -> switches workspace & focuses!
    desktop.move_window_to_workspace(w_term, 2).unwrap();
    assert_eq!(desktop.active_workspace(), 0);
    let ws_out = click_center(&mut desktop, term_tile);
    assert_eq!(desktop.active_workspace(), 2);
    assert!(desktop.window(w_term).unwrap().active);
    assert!(ws_out.contains(&DesktopOutcome::WindowActivated(w_term)));

    // 4. Right-click Dock tile for running Terminal -> opens Dock menu with Focus, New Window, Close.
    let _ = right_click_at(
        &mut desktop,
        term_tile.x + (term_tile.w / 2) as i32,
        term_tile.y + (term_tile.h / 2) as i32,
    );
    assert!(desktop.dock_menu_open());
    assert!(desktop.dock_menu_item_rect("focus").is_some());
    assert!(desktop.dock_menu_item_rect("new_window").is_some());
    let close_item = desktop
        .dock_menu_item_rect("close")
        .expect("close item for running app");
    let _ = desktop.render();

    // Clicking "New Window" on running Terminal emits LaunchRequested("new_terminal").
    let new_item = desktop.dock_menu_item_rect("new_window").unwrap();
    let new_out = click_center(&mut desktop, new_item);
    assert!(!desktop.dock_menu_open());
    assert!(
        new_out.contains(&DesktopOutcome::LaunchRequested(String::from(
            "new_terminal"
        )))
    );

    // Re-open Dock menu and click "Close" -> closes Terminal window!
    let _ = right_click_at(
        &mut desktop,
        term_tile.x + (term_tile.w / 2) as i32,
        term_tile.y + (term_tile.h / 2) as i32,
    );
    let close_out = click_center(&mut desktop, close_item);
    assert!(close_out.contains(&DesktopOutcome::WindowClosed(w_term)));
    assert!(desktop.window(w_term).is_none());

    // Right-click Dock tile for NOT-running app -> only "New Window" (no Close/Focus).
    let files_tile = desktop.launcher_button_rect("files").unwrap();
    let _ = right_click_at(
        &mut desktop,
        files_tile.x + (files_tile.w / 2) as i32,
        files_tile.y + (files_tile.h / 2) as i32,
    );
    assert!(desktop.dock_menu_open());
    assert_eq!(desktop.dock_menu_item_rect("close"), None);
    assert_eq!(desktop.dock_menu_item_rect("focus"), None);
    let launch_files = desktop.dock_menu_item_rect("new_window").unwrap();
    let files_out = click_center(&mut desktop, launch_files);
    assert!(files_out.contains(&DesktopOutcome::LaunchRequested(String::from("files"))));
}

#[test]
fn global_shortcuts_and_snap_layouts_350ms_hover_dwell() {
    let mut desktop = Desktop::new(1280, 800);
    let wid = desktop
        .open_window(1, String::from("Notes"), Rect::new(160, 100, 480, 320))
        .unwrap();
    desktop.sync_clock_ms(1_000);
    let _ = desktop.render();

    // Global launch shortcuts.
    assert!(
        press_combo(&mut desktop, &[KEY_LEFTMETA], KEY_L)
            .contains(&DesktopOutcome::LaunchRequested(String::from("lock")))
    );
    assert!(
        press_combo(&mut desktop, &[KEY_LEFTMETA], KEY_E)
            .contains(&DesktopOutcome::LaunchRequested(String::from("files")))
    );
    assert!(
        press_combo(&mut desktop, &[KEY_LEFTMETA], KEY_ENTER)
            .contains(&DesktopOutcome::LaunchRequested(String::from("terminal")))
    );
    assert!(
        press_combo(&mut desktop, &[KEY_LEFTCTRL, KEY_LEFTALT], KEY_T)
            .contains(&DesktopOutcome::LaunchRequested(String::from("terminal")))
    );
    assert!(
        press_combo(&mut desktop, &[KEY_LEFTMETA], KEY_I)
            .contains(&DesktopOutcome::LaunchRequested(String::from("settings")))
    );

    // Super+T MUST still toggle per-workspace Auto-Tiling (unchanged!).
    assert!(!desktop.workspace_tiling_enabled());
    let _ = press_combo(&mut desktop, &[KEY_LEFTMETA], KEY_T);
    assert!(desktop.workspace_tiling_enabled());
    let _ = press_combo(&mut desktop, &[KEY_LEFTMETA], KEY_T);
    assert!(!desktop.workspace_tiling_enabled());

    // Super+2 switches to workspace 1; Super+1 returns to workspace 0.
    let _ = press_combo(&mut desktop, &[KEY_LEFTMETA], KEY_2);
    assert_eq!(desktop.active_workspace(), 1);
    let _ = press_combo(&mut desktop, &[KEY_LEFTMETA], KEY_1);
    assert_eq!(desktop.active_workspace(), 0);

    // Super+Shift+3 moves active window to workspace 2 and switches there!
    let _ = press_combo(&mut desktop, &[KEY_LEFTMETA, KEY_LEFTSHIFT], KEY_3);
    assert_eq!(desktop.active_workspace(), 2);
    assert_eq!(desktop.window(wid).unwrap().workspace, 2);

    // Snap Layouts 350ms hover-dwell over Maximize Forge Capsule opens SnapLayoutsPicker anchored to it!
    let bounds = desktop.window(wid).unwrap().bounds;
    let max_btn = WindowChrome::v5_button_rects(bounds, WindowControlsSide::Right, 100)[1].1;
    let _ = move_abs(
        &mut desktop,
        max_btn.x + (max_btn.w / 2) as i32,
        max_btn.y + (max_btn.h / 2) as i32,
    );
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);
    assert!(desktop.has_active_animations());

    // 349ms -> NOT open yet.
    assert!(!desktop.sync_clock_ms(1_000 + SNAP_HOVER_DWELL_MS - 1));
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);

    // 350ms -> opens SnapLayoutsPicker!
    assert!(desktop.sync_clock_ms(1_000 + SNAP_HOVER_DWELL_MS));
    assert_eq!(
        desktop.active_overlay(),
        ShellOverlayKind::SnapLayoutsPicker
    );
    assert!(desktop.snap_picker_rect().is_some());
}
