// SPDX-License-Identifier: Apache-2.0
//! RusticOS Desktop v5.2 Wave 1 (WM Ergonomics & Fluidity) and Wave 2 (Compositor Shell Visuals,
//! 2D Smart Dock Dodge, Partial-Repaint Menus, Dock Tiles & Top Bar) verification tests.

use rustic_ui::input::{KEY_D, KEY_ESC, KEY_H, KEY_LEFTALT, KEY_M, KEY_SPACE};
use rustic_ui::{
    ChromeButton, Color, Desktop, DesktopOutcome, InputEvent, KEY_F4, KEY_F10, KEY_F11,
    KEY_LEFTMETA, MouseButton, PowerStatus, Rect, ShellOverlayKind, Surface, ThemeMode,
    WIN_FLAG_ALWAYS_ON_TOP, WIN_FLAG_FRAMELESS, WIN_FLAG_FULLSCREEN, WIN_FLAG_OVERLAY,
    WindowChrome, WindowControlsSide, WindowSnap, v5_client_rect,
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

fn click_center(desktop: &mut Desktop, rect: Rect) -> Vec<DesktopOutcome> {
    click_at(
        desktop,
        rect.x + (rect.w / 2) as i32,
        rect.y + (rect.h / 2) as i32,
    )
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

fn press_combo(desktop: &mut Desktop, modifier: u16, code: u16) -> Vec<DesktopOutcome> {
    let _ = desktop.handle_input(InputEvent::Key {
        code: modifier,
        pressed: true,
    });
    let out = desktop.handle_input(InputEvent::Key {
        code,
        pressed: true,
    });
    let _ = desktop.handle_input(InputEvent::Key {
        code,
        pressed: false,
    });
    let _ = desktop.handle_input(InputEvent::Key {
        code: modifier,
        pressed: false,
    });
    out
}

fn tap_key(desktop: &mut Desktop, code: u16) -> Vec<DesktopOutcome> {
    let out = desktop.handle_input(InputEvent::Key {
        code,
        pressed: true,
    });
    let _ = desktop.handle_input(InputEvent::Key {
        code,
        pressed: false,
    });
    out
}

#[test]
fn window_clamping_smart_cascade_and_titlebar_reachability() {
    let mut desktop = Desktop::new(1280, 800);
    let work = desktop.work_area();

    // 1. Oversized window is clamped to fit inside work_area; top-bar overlap & off-edge origin clamped.
    let w_big = desktop
        .open_window(1, String::from("Big"), Rect::new(1100, 10, 1600, 1200))
        .expect("open oversized");
    let big_b = desktop.window(w_big).unwrap().bounds;
    assert_eq!(big_b.w, work.w);
    assert_eq!(big_b.h, work.h);
    assert_eq!(big_b.x, work.x);
    assert_eq!(big_b.y, work.y);
    desktop.close_window(w_big).unwrap();

    // Off-right / off-bottom normal window is pulled inside work_area; negative origin clamps to work_area.
    let w_off = desktop
        .open_window(2, String::from("Off"), Rect::new(1200, 720, 400, 300))
        .expect("open off-edge");
    let off_b = desktop.window(w_off).unwrap().bounds;
    assert!(off_b.right() <= desktop.width() as i32);
    assert!(off_b.bottom() <= work.bottom());
    assert!(off_b.y >= work.y);
    desktop.close_window(w_off).unwrap();

    let w_neg = desktop
        .open_window(3, String::from("Neg"), Rect::new(-40, -16, 400, 300))
        .expect("open negative");
    let neg_b = desktop.window(w_neg).unwrap().bounds;
    assert_eq!(neg_b.x, work.x);
    assert_eq!(neg_b.y, work.y);
    desktop.close_window(w_neg).unwrap();

    // Explicit in-screen coordinates (e.g. D1 authorized capture at 20,20) remain exact.
    let w_api = desktop
        .open_window(4, String::from("Notes"), Rect::new(20, 20, 300, 200))
        .expect("open explicit api bounds");
    assert_eq!(
        desktop.window(w_api).unwrap().bounds,
        Rect::new(20, 20, 300, 200)
    );
    desktop.close_window(w_api).unwrap();

    // 2. Smart cascade: opening 3 windows at the same (x, y) cascades by (+28, +28).
    let w1 = desktop
        .open_window(10, String::from("Terminal"), Rect::new(120, 80, 400, 260))
        .unwrap();
    let w2 = desktop
        .open_window(11, String::from("Terminal"), Rect::new(120, 80, 400, 260))
        .unwrap();
    let w3 = desktop
        .open_window(12, String::from("Terminal"), Rect::new(120, 80, 400, 260))
        .unwrap();
    assert_eq!(desktop.window(w1).unwrap().bounds.x, 120);
    assert_eq!(desktop.window(w1).unwrap().bounds.y, 80);
    assert_eq!(desktop.window(w2).unwrap().bounds.x, 148);
    assert_eq!(desktop.window(w2).unwrap().bounds.y, 108);
    assert_eq!(desktop.window(w3).unwrap().bounds.x, 176);
    assert_eq!(desktop.window(w3).unwrap().bounds.y, 136);

    // 3. move_window keeps at least min(120, win.w) px of the titlebar reachable inside [0, width].
    desktop.move_window(w1, 1260, 100).unwrap();
    let moved = desktop.window(w1).unwrap().bounds;
    assert_eq!(moved.x, 1280 - 120);
    assert!(desktop.width() as i32 - moved.x >= 120);
}

#[test]
fn double_click_titlebar_toggles_maximize_restore_and_uses_scaled_client_rect() {
    let mut desktop = Desktop::new(1280, 800);
    desktop.set_scale_pct(150).unwrap();
    let orig = Rect::new(120, 80, 460, 320);
    let wid = desktop
        .open_window(10, String::from("Editor"), orig)
        .unwrap();
    let work = desktop.work_area();
    let bar = WindowChrome::v5_title_bar_rect(orig, 150);
    let cx = bar.x + 120;
    let cy = bar.y + (bar.h / 2) as i32;

    // Slow clicks (> 400ms apart) do NOT maximize.
    desktop.sync_clock_ms(1_000);
    let _ = click_at(&mut desktop, cx, cy);
    assert_eq!(desktop.window(wid).unwrap().bounds, orig);

    desktop.sync_clock_ms(1_500);
    let _ = click_at(&mut desktop, cx, cy);
    assert_eq!(desktop.window(wid).unwrap().bounds, orig);

    // Rapid second click (<= 400ms, within 6px) maximizes and emits scaled maximized client_rect!
    desktop.sync_clock_ms(1_720);
    let max_out = click_at(&mut desktop, cx + 2, cy - 1);
    assert_eq!(desktop.window(wid).unwrap().bounds, work);
    let expected_client = desktop.window_client_rect(desktop.window(wid).unwrap());
    assert_eq!(expected_client.w, work.w);
    assert_eq!(
        expected_client.h,
        work.h - WindowChrome::v5_title_bar_rect(work, 150).h
    );
    assert!(max_out.iter().any(|o| matches!(
        o,
        DesktopOutcome::WindowResized { id, w, h } if *id == wid && *w == work.w && *h == work.h
    )));
    assert!(max_out.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev)
            if ev.window_id == wid
                && ev.action == "resize"
                && ev.arg == format!("{}x{}", expected_client.w, expected_client.h)
    )));

    // Moving cursor after double-click must NOT drag the window (no DragMode::Move started).
    let after_move = move_abs(&mut desktop, cx + 80, cy + 80);
    assert!(
        !after_move
            .iter()
            .any(|o| matches!(o, DesktopOutcome::WindowMoved { .. })),
        "double-click maximize must not start a window drag"
    );

    // Double-clicking the maximized titlebar restores `orig`.
    let max_bar = WindowChrome::v5_title_bar_rect(work, 150);
    let mcx = max_bar.x + 200;
    let mcy = max_bar.y + (max_bar.h / 2) as i32;
    desktop.sync_clock_ms(2_200);
    let _ = click_at(&mut desktop, mcx, mcy);
    desktop.sync_clock_ms(2_400);
    let restore_out = click_at(&mut desktop, mcx, mcy);
    assert_eq!(desktop.window(wid).unwrap().bounds, orig);
    let orig_client = v5_client_rect(orig, 0, 150);
    assert!(restore_out.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev)
            if ev.window_id == wid
                && ev.action == "resize"
                && ev.arg == format!("{}x{}", orig_client.w, orig_client.h)
    )));
}

#[test]
fn titlebar_right_click_window_menu_actions_z_order_workspaces_and_dismiss() {
    let mut desktop = Desktop::new(1280, 800);
    let b1 = Rect::new(100, 80, 440, 300);
    let w1 = desktop.open_window(10, String::from("Files"), b1).unwrap();
    let w2 = desktop
        .open_window(11, String::from("Terminal"), Rect::new(580, 80, 440, 300))
        .unwrap();
    desktop.activate_window(w1).unwrap();
    let _ = desktop.render();

    // Right-clicking Maximize capsule still opens Snap Layouts Picker (NOT window menu).
    let max_btn = WindowChrome::v5_button_rects(b1, WindowControlsSide::Right, 100)
        .into_iter()
        .find(|&(b, _)| b == ChromeButton::Maximize)
        .unwrap()
        .1;
    let _ = right_click_at(
        &mut desktop,
        max_btn.x + (max_btn.w / 2) as i32,
        max_btn.y + (max_btn.h / 2) as i32,
    );
    assert_eq!(
        desktop.active_overlay(),
        ShellOverlayKind::SnapLayoutsPicker
    );
    assert!(!desktop.window_menu_open());
    let _ = tap_key(&mut desktop, KEY_ESC);

    // Right-clicking decorated titlebar opens frosted WindowContextMenu inside work_area.
    let bar1 = WindowChrome::v5_title_bar_rect(b1, 100);
    let _ = right_click_at(&mut desktop, bar1.x + 80, bar1.y + 12);
    assert!(desktop.window_menu_open());
    assert_eq!(desktop.window_menu_target_window(), Some(w1));
    let menu_r = desktop.window_menu_rect().expect("window menu rect");
    assert!(desktop.work_area().contains_rect(menu_r));
    let _ = desktop.render();

    // Esc dismisses cleanly.
    let _ = tap_key(&mut desktop, KEY_ESC);
    assert!(!desktop.window_menu_open());

    // Re-open -> Snap Left.
    let _ = right_click_at(&mut desktop, bar1.x + 80, bar1.y + 12);
    let snap_l = desktop.window_menu_item_rect("snap_left").unwrap();
    let out_l = click_center(&mut desktop, snap_l);
    assert!(!desktop.window_menu_open());
    assert_eq!(
        desktop.window(w1).unwrap().bounds,
        desktop.snap_bounds(WindowSnap::Left)
    );
    assert!(
        out_l
            .iter()
            .any(|o| matches!(o, DesktopOutcome::Action(ev) if ev.action == "resize"))
    );

    // Re-open -> Always on Top sets WIN_FLAG_ALWAYS_ON_TOP and keeps w1 above w2!
    let bar_after = WindowChrome::v5_title_bar_rect(desktop.window(w1).unwrap().bounds, 100);
    let _ = right_click_at(&mut desktop, bar_after.x + 80, bar_after.y + 12);
    let aot_r = desktop.window_menu_item_rect("always_on_top").unwrap();
    let _ = click_center(&mut desktop, aot_r);
    assert_ne!(
        desktop.window(w1).unwrap().flags & WIN_FLAG_ALWAYS_ON_TOP,
        0
    );
    desktop.activate_window(w2).unwrap();
    let list = desktop.list_windows();
    let z1 = list.iter().find(|w| w.id == w1).unwrap().z_order;
    let z2 = list.iter().find(|w| w.id == w2).unwrap().z_order;
    assert!(z1 > z2, "Always-on-top window must stay above standard w2");

    // Re-open -> Move to Workspace 2 (ws_2).
    let _ = right_click_at(&mut desktop, bar_after.x + 80, bar_after.y + 12);
    let ws2_r = desktop.window_menu_item_rect("ws_2").unwrap();
    let _ = click_center(&mut desktop, ws2_r);
    assert_eq!(desktop.window(w1).unwrap().workspace, 1);

    // Switch to Workspace 2, open menu -> Minimize, then restore -> Close.
    assert!(desktop.switch_workspace(1));
    let b1_ws2 = desktop.window(w1).unwrap().bounds;
    let _ = right_click_at(&mut desktop, b1_ws2.x + 80, b1_ws2.y + 12);
    let min_r = desktop.window_menu_item_rect("minimize").unwrap();
    let _ = click_center(&mut desktop, min_r);
    assert!(!desktop.window(w1).unwrap().visible);

    desktop.activate_window(w1).unwrap();
    let _ = right_click_at(&mut desktop, b1_ws2.x + 80, b1_ws2.y + 12);
    let close_r = desktop.window_menu_item_rect("close").unwrap();
    let close_out = click_center(&mut desktop, close_r);
    assert!(close_out.contains(&DesktopOutcome::WindowClosed(w1)));
    assert!(desktop.window(w1).is_none());
}

#[test]
fn standard_os_keyboard_shortcuts_alt_f4_super_d_m_h_space_alt_f10_and_f11() {
    let mut desktop = Desktop::new(1280, 800);
    let orig1 = Rect::new(100, 80, 420, 280);
    let w1 = desktop
        .open_window(1, String::from("Terminal"), orig1)
        .unwrap();
    let w2 = desktop
        .open_window(2, String::from("Files"), Rect::new(560, 80, 420, 280))
        .unwrap();
    let w_ov = desktop
        .open_window_with_flags(
            3,
            String::from("OverlayHud"),
            400,
            120,
            240,
            120,
            WIN_FLAG_FRAMELESS | WIN_FLAG_OVERLAY,
        )
        .unwrap();
    desktop.activate_window(w1).unwrap();

    // 1. Super+D minimizes all visible non-overlay windows (not Mission Control!), second Super+D restores them!
    let _ = press_combo(&mut desktop, KEY_LEFTMETA, KEY_D);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);
    assert!(!desktop.window(w1).unwrap().visible);
    assert!(!desktop.window(w2).unwrap().visible);
    assert!(desktop.window(w_ov).unwrap().visible);

    let rest_out = press_combo(&mut desktop, KEY_LEFTMETA, KEY_D);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);
    assert!(desktop.window(w1).unwrap().visible);
    assert!(desktop.window(w2).unwrap().visible);
    assert!(
        rest_out
            .iter()
            .any(|o| matches!(o, DesktopOutcome::WindowActivated(_)))
    );

    desktop.activate_window(w1).unwrap();

    // 2. Super+M and Alt+F10 toggle maximize/restore with resize outcomes.
    let m_out = press_combo(&mut desktop, KEY_LEFTMETA, KEY_M);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);
    assert_eq!(desktop.window(w1).unwrap().bounds, desktop.work_area());
    assert!(
        m_out
            .iter()
            .any(|o| matches!(o, DesktopOutcome::WindowResized { id, .. } if *id == w1))
    );

    let f10_out = press_combo(&mut desktop, KEY_LEFTALT, KEY_F10);
    assert_eq!(desktop.window(w1).unwrap().bounds, orig1);
    assert!(
        f10_out
            .iter()
            .any(|o| matches!(o, DesktopOutcome::Action(ev) if ev.action == "resize"))
    );

    // 3. F11 toggles WIN_FLAG_FULLSCREEN, hiding/restoring Top Bar & Dock and restoring bounds.
    let fs_on = tap_key(&mut desktop, KEY_F11);
    assert_ne!(desktop.window(w1).unwrap().flags & WIN_FLAG_FULLSCREEN, 0);
    assert_eq!(
        desktop.window(w1).unwrap().bounds,
        Rect::new(0, 0, 1280, 800)
    );
    assert!(desktop.top_bar_is_hidden());
    assert!(desktop.dock_is_hidden());
    assert!(fs_on.iter().any(
        |o| matches!(o, DesktopOutcome::Action(ev) if ev.action == "resize" && ev.arg == "1280x800")
    ));

    let fs_off = tap_key(&mut desktop, KEY_F11);
    assert_eq!(desktop.window(w1).unwrap().flags & WIN_FLAG_FULLSCREEN, 0);
    assert_eq!(desktop.window(w1).unwrap().bounds, orig1);
    assert!(!desktop.top_bar_is_hidden());
    assert!(
        fs_off
            .iter()
            .any(|o| matches!(o, DesktopOutcome::WindowResized { id, .. } if *id == w1))
    );

    // 4. Super+H minimizes active window cleanly (no Mission Control!).
    let _ = press_combo(&mut desktop, KEY_LEFTMETA, KEY_H);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);
    assert!(!desktop.window(w1).unwrap().visible);
    desktop.activate_window(w1).unwrap();

    // 5. Super+Space triggers All-Apps / Spotlight launcher without opening Mission Control.
    let sp_out = press_combo(&mut desktop, KEY_LEFTMETA, KEY_SPACE);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);
    assert!(sp_out.contains(&DesktopOutcome::LaunchRequested(String::from("launcher"))));

    // 6. Alt+F4 closes active window cleanly and emits Action("close") + WindowClosed.
    let close_out = press_combo(&mut desktop, KEY_LEFTALT, KEY_F4);
    assert!(close_out.contains(&DesktopOutcome::WindowClosed(w1)));
    assert!(close_out.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev) if ev.window_id == w1 && ev.action == "close"
    )));
    assert!(desktop.window(w1).is_none());

    // Standalone Super tap still opens Mission Control!
    let _ = tap_key(&mut desktop, KEY_LEFTMETA);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::MissionControl);
}

#[test]
fn live_throttled_resize_and_dimension_badge_pill() {
    let mut desktop = Desktop::new(1280, 800);
    let init = Rect::new(200, 120, 400, 280);
    let wid = desktop
        .open_window(10, String::from("Terminal"), init)
        .unwrap();
    desktop.sync_clock_ms(1_000);
    let _ = desktop.render();
    assert_eq!(desktop.resize_dimension_pill_rect(), None);

    // Grab SouthEast corner.
    let _ = move_abs(&mut desktop, init.right() - 2, init.bottom() - 2);
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    assert!(desktop.resize_dimension_pill_rect().is_some());

    // Drag within < 33ms -> throttled (no WindowResized, no duplicate Action("resize"))!
    desktop.sync_clock_ms(1_020);
    let small_out = move_abs(&mut desktop, init.right() - 2 + 24, init.bottom() - 2 + 20);
    assert!(
        !small_out
            .iter()
            .any(|o| matches!(o, DesktopOutcome::WindowResized { .. })),
        "rapid drag under 33ms must throttle WindowResized"
    );
    assert!(
        !small_out
            .iter()
            .any(|o| matches!(o, DesktopOutcome::Action(ev) if ev.action == "resize")),
        "live drag must never emit duplicate Action(\"resize\")"
    );

    // After >= 33ms (30 Hz) -> emits WindowResized (and zero duplicate Action("resize"))!
    desktop.sync_clock_ms(1_035);
    let hz30_out = move_abs(&mut desktop, init.right() - 2 + 28, init.bottom() - 2 + 24);
    assert!(
        hz30_out
            .iter()
            .any(|o| matches!(o, DesktopOutcome::WindowResized { id, .. } if *id == wid)),
        "dt >= 33ms must emit live 30 Hz WindowResized"
    );
    assert!(
        !hz30_out
            .iter()
            .any(|o| matches!(o, DesktopOutcome::Action(ev) if ev.action == "resize")),
        "live drag must not emit duplicate Action(\"resize\")"
    );

    // Another rapid move 15ms later is throttled; 35ms later emits again.
    desktop.sync_clock_ms(1_050);
    let fast_out = move_abs(&mut desktop, init.right() - 2 + 32, init.bottom() - 2 + 24);
    assert!(
        !fast_out
            .iter()
            .any(|o| matches!(o, DesktopOutcome::WindowResized { .. })),
        "dt < 33ms after last emit must throttle"
    );
    desktop.sync_clock_ms(1_070);
    let timed_out = move_abs(&mut desktop, init.right() - 2 + 36, init.bottom() - 2 + 28);
    assert!(
        timed_out
            .iter()
            .any(|o| matches!(o, DesktopOutcome::WindowResized { id, .. } if *id == wid)),
        "dt >= 33ms must emit next 30 Hz WindowResized"
    );

    // Dimension pill is centered inside resized window and renders cleanly.
    let pill = desktop
        .resize_dimension_pill_rect()
        .expect("dimension pill visible during drag");
    let win_b = desktop.window(wid).unwrap().bounds;
    assert!(win_b.contains_rect(pill));
    let _ = desktop.render();

    // Mouse-up clears dimension pill and emits immediate final WindowResized + Action("resize").
    let up_out = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: false,
    });
    assert_eq!(desktop.resize_dimension_pill_rect(), None);
    assert!(up_out.iter().any(|o| matches!(
        o,
        DesktopOutcome::WindowResized { id, w, h }
            if *id == wid && *w == win_b.w && *h == win_b.h
    )));
    let final_client = v5_client_rect(win_b, 0, 100);
    assert!(up_out.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev)
            if ev.window_id == wid
                && ev.action == "resize"
                && ev.arg == format!("{}x{}", final_client.w, final_client.h)
    )));
    let _ = desktop.render();
}

#[test]
fn smart_2d_dock_dodge_only_hides_on_true_2d_intersection_maximize_or_fullscreen() {
    let mut desktop = Desktop::new(1280, 800);
    let nominal_dock = desktop.dock_rect().expect("dock visible initially");

    // 1. Tall narrow window on far left below dock_y (NO horizontal overlap with centered dock) -> VISIBLE!
    let w_left = desktop
        .open_window(
            1,
            String::from("Terminal"),
            Rect::new(20, 60, (nominal_dock.x - 40) as u32, 720),
        )
        .unwrap();
    assert!(
        !desktop.dock_is_hidden(),
        "left-side tall window that does not intersect centered Dock in X must NOT hide Dock"
    );
    assert!(desktop.dock_rect().is_some());

    // 2. Tall narrow window on far right below dock_y -> VISIBLE!
    let right_x = nominal_dock.right() + 20;
    let w_right = desktop
        .open_window(
            2,
            String::from("Files"),
            Rect::new(right_x, 60, (1260 - right_x) as u32, 720),
        )
        .unwrap();
    assert!(
        !desktop.dock_is_hidden(),
        "right-side tall window that does not intersect centered Dock in X must NOT hide Dock"
    );

    // 3. Window intersecting the Dock in 2D (X and Y) -> HIDDEN!
    desktop
        .move_window(w_left, nominal_dock.x + 20, 60)
        .unwrap();
    assert!(
        desktop.dock_is_hidden(),
        "window overlapping Dock in both X and Y must hide Floating Dock"
    );
    assert_eq!(desktop.dock_rect(), None);

    // Moving back clear restores Dock immediately.
    desktop.move_window(w_left, 20, 60).unwrap();
    assert!(!desktop.dock_is_hidden());
    let _ = w_right;
}

#[test]
fn partial_repaint_with_open_menus_and_popups_is_fast_and_pixel_identical_to_full_render() {
    let mut partial = Desktop::new(1280, 800);
    let mut reference = Desktop::new(1280, 800);
    let win_b = Rect::new(140, 100, 460, 300);

    for d in [&mut partial, &mut reference] {
        let wid = d.open_window(10, String::from("Files"), win_b).unwrap();
        let c = d.window(wid).unwrap().client_rect();
        d.set_window_surface(wid, Surface::new(c.w, c.h, Color::rgb(0x14, 0x1A, 0x24)))
            .unwrap();
        let _ = d.render();
    }

    // Open titlebar WindowContextMenu on both desktops and establish baseline frame.
    for d in [&mut partial, &mut reference] {
        let _ = right_click_at(d, win_b.x + 90, win_b.y + 12);
        let _ = d.render();
    }
    assert!(partial.window_menu_open());

    // Hovering inside the SAME menu item (small 2px move) MUST take cursor-only fast path (0 full renders)!
    let min_r = partial.window_menu_item_rect("minimize").unwrap();
    let _ = move_abs(&mut partial, min_r.x + 12, min_r.y + 10);
    let _ = move_abs(&mut reference, min_r.x + 12, min_r.y + 10);
    let (_, d1) = partial.render();
    let d1_area: u64 = d1.iter().map(|r| u64::from(r.w) * u64::from(r.h)).sum();
    assert!(
        d1_area < (1280 * 800) / 4,
        "hover change on window menu must partial-repaint only menu area, got {d1_area}"
    );
    let full_before = partial.render_stats().0;
    let _ = move_abs(&mut partial, min_r.x + 14, min_r.y + 10);
    let _ = move_abs(&mut reference, min_r.x + 14, min_r.y + 10);
    let _ = partial.render();
    assert_eq!(
        partial.render_stats().0,
        full_before,
        "moving 2px inside same window menu item must use fast cursor save-under path"
    );

    // Move to Close item -> partial repaint matches forced full redraw bit-for-bit!
    let close_r = partial.window_menu_item_rect("close").unwrap();
    let _ = move_abs(&mut partial, close_r.x + 20, close_r.y + 12);
    let _ = move_abs(&mut reference, close_r.x + 20, close_r.y + 12);
    let (p_surf, dirty) = partial.render();
    let dirty_area: u64 = dirty.iter().map(|r| u64::from(r.w) * u64::from(r.h)).sum();
    assert!(
        dirty_area < (1280 * 800) / 4,
        "expected partial repaint for menu hover change, got {dirty_area}"
    );
    let p_pixels = p_surf.pixels().to_vec();
    reference.set_theme(reference.theme());
    let (r_surf, _) = reference.render();
    assert_eq!(
        p_pixels,
        r_surf.pixels(),
        "partial repaint with open WindowContextMenu diverged from full render"
    );

    // Dismiss WindowContextMenu, open DesktopContextMenu on empty wallpaper, verify partial repaint & pixel parity!
    for d in [&mut partial, &mut reference] {
        let _ = tap_key(d, KEY_ESC);
        let _ = right_click_at(d, 900, 300);
        let _ = d.render();
    }
    assert!(partial.context_menu_open());
    let ctx_r = partial.context_menu_rect().unwrap();
    let _ = move_abs(&mut partial, ctx_r.x + 20, ctx_r.y + 40);
    let _ = move_abs(&mut reference, ctx_r.x + 20, ctx_r.y + 40);
    let (p_ctx, d_ctx) = partial.render();
    let ctx_area: u64 = d_ctx.iter().map(|r| u64::from(r.w) * u64::from(r.h)).sum();
    assert!(ctx_area < (1280 * 800) / 4);
    let p_ctx_px = p_ctx.pixels().to_vec();
    reference.set_theme(reference.theme());
    let (r_ctx, _) = reference.render();
    assert_eq!(p_ctx_px, r_ctx.pixels());

    // Open Volume TrayPopup and verify hover partial repaint & pixel parity!
    let vol_icon = partial.tray_icon_rect(2).unwrap();
    for d in [&mut partial, &mut reference] {
        let _ = tap_key(d, KEY_ESC);
        let _ = click_center(d, vol_icon);
        let _ = d.render();
    }
    assert_eq!(partial.active_tray_popup(), Some("volume"));
    let vol_up = partial.volume_popup_button_rect("vol_up").unwrap();
    let _ = move_abs(&mut partial, vol_up.x + 10, vol_up.y + 10);
    let _ = move_abs(&mut reference, vol_up.x + 10, vol_up.y + 10);
    let (p_vol, d_vol) = partial.render();
    let vol_area: u64 = d_vol.iter().map(|r| u64::from(r.w) * u64::from(r.h)).sum();
    assert!(vol_area < (1280 * 800) / 4);
    let p_vol_px = p_vol.pixels().to_vec();
    reference.set_theme(reference.theme());
    let (r_vol, _) = reference.render();
    assert_eq!(p_vol_px, r_vol.pixels());
}

#[test]
fn dock_minimized_indicator_and_top_bar_battery_percentage_slot() {
    let mut desktop = Desktop::new(1280, 800);
    desktop.set_status_text("joe | V:OK | 14:30");

    // Battery slot widens to fit percentage text when battery_present == true.
    desktop.set_power_status(Some(PowerStatus {
        ac_online: true,
        battery_present: false,
        battery_pct: 100,
        temp_deci_c: 400,
    }));
    let narrow_bat = desktop.tray_icon_rect(3).expect("narrow battery slot");
    desktop.set_power_status(Some(PowerStatus {
        ac_online: false,
        battery_present: true,
        battery_pct: 88,
        temp_deci_c: 410,
    }));
    let wide_bat = desktop.tray_icon_rect(3).expect("wide battery slot");
    assert!(wide_bat.w > narrow_bat.w);
    assert_eq!(
        wide_bat.right(),
        narrow_bat.right(),
        "widening battery slot keeps right edge anchored"
    );

    // Minimized app renders distinct amber indicator below its Dock tile vs active pill.
    let wid = desktop
        .open_window(10, String::from("Terminal"), Rect::new(100, 80, 420, 260))
        .unwrap();
    let _ = desktop.render();
    desktop.minimize_window(wid).unwrap();
    let tile = desktop.dock_launcher_rect_by_id("terminal").unwrap();
    let dock = desktop.dock_rect().unwrap();
    let warn_c = desktop.shell_palette().warn;
    let (surf, _) = desktop.render();
    let mut found_amber = false;
    for y in tile.bottom()..dock.bottom() {
        for x in tile.x..tile.right() {
            if surf.get_pixel(x, y) == Some(warn_c) {
                found_amber = true;
            }
        }
    }
    assert!(
        found_amber,
        "minimized app must render distinct amber indicator under its Dock tile"
    );

    // Switch to Light theme and render to ensure zero panic or contrast regressions.
    desktop.set_theme(ThemeMode::Light);
    let _ = desktop.render();
}
