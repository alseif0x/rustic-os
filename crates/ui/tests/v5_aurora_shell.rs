// SPDX-License-Identifier: Apache-2.0
//! M91 Wave 2 verification tests for the live Aurora Forge v5 Desktop Shell:
//! - Adaptive Top Bar (floating 6dp -> docked 0dp -> fullscreen hidden) & explicit modes
//! - Floating Glass Dock + Intelligent Dodge + bottom-edge reveal + FullTaskbar 1-click switch
//! - Forge Capsules hover & click in Right (`[—][□][×]`) and Left (`[×][—][□]`) layouts
//! - Interactive 8-edge & 4-corner resize + dynamic CursorShape + downward drag un-maximize
//! - Zero-overlap layout & rendering across 1024x768, 1280x800, 1920x1080, and 3840x2160 (4K)
//!   in both Dark (`Obsidian Mist`) and Light (`Alabaster Mist`) modes.

use rustic_ui::{
    AccentPreset, ChromeButton, CursorShape, DOCK_HEIGHT_DP, DOCK_PINNED_APPS, Desktop,
    DesktopOutcome, FULL_TASKBAR_HEIGHT_DP, InputEvent, MIN_WINDOW_HEIGHT, MIN_WINDOW_WIDTH,
    MouseButton, Rect, ResizeEdge, ShellConfig, ShellLayoutMode, TOP_BAR_HEIGHT_DP, ThemeMode,
    TopBarMode, WIN_FLAG_FRAMELESS, WIN_FLAG_FULLSCREEN, WIN_FLAG_OVERLAY, WallpaperPreset,
    WindowChrome, WindowControlsSide, dp,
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
    let down = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: false,
    });
    down
}

fn assert_pairwise_disjoint(rects: &[(&str, Rect)], container: Rect, ctx: &str) {
    for (i, &(name_a, a)) in rects.iter().enumerate() {
        assert!(!a.is_empty(), "{ctx}: rect {name_a} is empty");
        assert!(
            container.contains_rect(a),
            "{ctx}: rect {name_a} {a:?} overflows container {container:?}"
        );
        for &(name_b, b) in &rects[i + 1..] {
            assert!(
                a.intersect(b).is_none(),
                "{ctx}: rect {name_a} {a:?} overlaps {name_b} {b:?}"
            );
        }
    }
}

#[test]
fn adaptive_top_bar_floating_docked_fullscreen_and_explicit_modes() {
    let mut desktop = Desktop::new(1280, 800);

    // 1. Empty desktop in Adaptive mode -> Top Bar floats with 6px margin.
    assert!(!desktop.top_bar_is_hidden());
    assert!(!desktop.top_bar_is_docked());
    assert_eq!(
        desktop.top_bar_rect(),
        Some(Rect::new(6, 6, 1268, TOP_BAR_HEIGHT_DP))
    );
    assert_eq!(desktop.work_area(), Rect::new(0, 32, 1280, 768));

    // Floating window well below top bar keeps Top Bar floating.
    let w1 = desktop
        .open_window(10, String::from("Terminal"), Rect::new(140, 96, 520, 340))
        .expect("open w1");
    assert!(!desktop.top_bar_is_docked());
    assert_eq!(desktop.top_bar_rect(), Some(Rect::new(6, 6, 1268, 32)));

    // 2. Overlay near top edge MUST NOT dock the Top Bar.
    let overlay = desktop
        .open_window_with_flags(
            11,
            String::from("Spotlight"),
            360,
            24,
            560,
            240,
            WIN_FLAG_FRAMELESS | WIN_FLAG_OVERLAY,
        )
        .expect("open overlay");
    assert!(!desktop.top_bar_is_docked());
    desktop.close_window(overlay).expect("close overlay");

    // 3. Maximizing w1 docks Top Bar flush at (0, 0, 1280, 32) with 0px gap above w1 (y=32).
    let max_b = desktop.toggle_maximize_window(w1).expect("maximize");
    assert_eq!(max_b, Rect::new(0, 32, 1280, 768));
    assert!(desktop.top_bar_is_docked());
    assert_eq!(desktop.top_bar_rect(), Some(Rect::new(0, 0, 1280, 32)));
    let _ = desktop.render();

    // Un-maximizing returns Top Bar to floating.
    let _ = desktop.toggle_maximize_window(w1).expect("restore");
    assert!(!desktop.top_bar_is_docked());

    // 4. Moving w1 flush against top bar (y = 34 <= 32 + 2) docks Top Bar; moving down un-docks it.
    desktop.move_window(w1, 140, 34).expect("move near top");
    assert!(desktop.top_bar_is_docked());
    desktop.move_window(w1, 140, 96).expect("move down");
    assert!(!desktop.top_bar_is_docked());

    // 5. TopBarMode::AlwaysDocked & AlwaysFloating override Adaptive behavior.
    desktop.set_shell_config(ShellConfig {
        top_bar_mode: TopBarMode::AlwaysDocked,
        ..ShellConfig::default()
    });
    assert!(desktop.top_bar_is_docked());
    assert_eq!(desktop.top_bar_rect(), Some(Rect::new(0, 0, 1280, 32)));

    desktop.set_shell_config(ShellConfig {
        top_bar_mode: TopBarMode::AlwaysFloating,
        ..ShellConfig::default()
    });
    let _ = desktop
        .toggle_maximize_window(w1)
        .expect("max under AlwaysFloating");
    assert!(!desktop.top_bar_is_docked());
    assert_eq!(desktop.top_bar_rect(), Some(Rect::new(6, 6, 1268, 32)));

    // 6. WIN_FLAG_FULLSCREEN hides both Top Bar and Dock completely.
    let fs = desktop
        .open_window_with_flags(
            99,
            String::from("Login"),
            0,
            0,
            1280,
            800,
            WIN_FLAG_FULLSCREEN,
        )
        .expect("open fullscreen");
    assert!(desktop.top_bar_is_hidden());
    assert_eq!(desktop.top_bar_rect(), None);
    assert!(desktop.dock_is_hidden());
    assert_eq!(desktop.dock_rect(), None);
    let _ = desktop.render();
    desktop.close_window(fs).expect("close fullscreen");
    assert!(!desktop.top_bar_is_hidden());
}

#[test]
fn floating_dock_intelligent_dodge_edge_reveal_and_full_taskbar_switch() {
    let mut desktop = Desktop::new(1280, 800);
    let w_files = desktop
        .open_window(10, String::from("Files"), Rect::new(100, 80, 480, 320))
        .expect("open files");
    let w_sysmon = desktop
        .open_window(11, String::from("SysMon"), Rect::new(620, 80, 420, 300))
        .expect("open sysmon");

    // Dock visible, centered, with 8 pinned tiles + unpinned SysMon tile.
    let dock = desktop.dock_rect().expect("dock visible");
    assert_eq!(dock.h, DOCK_HEIGHT_DP);
    assert!((dock.x - (1280 - dock.right())).abs() <= 1);
    assert!(!desktop.dock_is_hidden());
    assert!(desktop.taskbar_pill_rect(w_files) == desktop.dock_launcher_rect_by_id("files"));
    let sysmon_tile = desktop
        .taskbar_pill_rect(w_sysmon)
        .expect("unpinned sysmon tile");
    assert!(
        sysmon_tile.x
            > desktop
                .dock_launcher_rect(DOCK_PINNED_APPS.len() - 1)
                .unwrap()
                .right()
    );

    // Hovering a dock tile tracks hovered_dock_index and renders frosted tooltip cleanly.
    let term_tile = desktop.dock_launcher_rect(0).expect("terminal tile");
    let _ = move_abs(&mut desktop, term_tile.x + 12, term_tile.y + 12);
    assert_eq!(desktop.hovered_dock_index(), Some(0));
    let _ = desktop.render();

    // Minimizing Files and clicking its pinned Dock icon restores & focuses Files.
    desktop.minimize_window(w_files).expect("minimize files");
    assert!(!desktop.window(w_files).unwrap().visible);
    let files_tile = desktop
        .dock_launcher_rect_by_id("files")
        .expect("files tile");
    let restore_out = click_at(&mut desktop, files_tile.x + 12, files_tile.y + 12);
    assert!(restore_out.contains(&DesktopOutcome::WindowActivated(w_files)));
    assert!(desktop.window(w_files).unwrap().visible);

    // Clicking an unlaunched pinned app ("browser") emits LaunchRequested("browser").
    let br_tile = desktop
        .dock_launcher_rect_by_id("browser")
        .expect("browser tile");
    let launch_out = click_at(&mut desktop, br_tile.x + 12, br_tile.y + 12);
    assert!(launch_out.contains(&DesktopOutcome::LaunchRequested(String::from("browser"))));

    // Intelligent Dodge: maximizing w_files hides the Floating Dock immediately.
    let _ = desktop.toggle_maximize_window(w_files).expect("maximize");
    assert!(desktop.dock_is_hidden());
    assert_eq!(desktop.dock_rect(), None);

    // Bottom 4px edge hover reveals the dodged Dock and keeps it open while over the Dock.
    let _ = move_abs(&mut desktop, 640, 798);
    assert!(desktop.dock_edge_revealed());
    assert!(!desktop.dock_is_hidden());
    let revealed = desktop.dock_rect().expect("dock revealed on bottom edge");
    let _ = desktop.render();
    let _ = move_abs(&mut desktop, revealed.x + 24, revealed.y + 20);
    assert!(
        !desktop.dock_is_hidden(),
        "dock stays open while hovering revealed tiles"
    );

    // Moving pointer back up hides the dodged Dock again.
    let _ = move_abs(&mut desktop, 640, 300);
    assert!(!desktop.dock_edge_revealed());
    assert!(desktop.dock_is_hidden());

    // 1-click switch to FullTaskbar: Top Bar hides, edge-to-edge 44dp bottom bar stays visible!
    desktop.set_shell_config(ShellConfig {
        layout_mode: ShellLayoutMode::FullTaskbar,
        ..ShellConfig::default()
    });
    assert!(desktop.top_bar_is_hidden());
    assert_eq!(desktop.top_bar_rect(), None);
    assert!(!desktop.dock_is_hidden());
    assert_eq!(
        desktop.dock_rect(),
        Some(Rect::new(
            0,
            800 - FULL_TASKBAR_HEIGHT_DP as i32,
            1280,
            FULL_TASKBAR_HEIGHT_DP
        ))
    );
    assert_eq!(
        desktop.work_area(),
        Rect::new(0, 0, 1280, 800 - FULL_TASKBAR_HEIGHT_DP)
    );
    let _ = desktop.render();

    // Workspace dots, tray icons, clock, and pinned apps all work in FullTaskbar mode.
    let ws2 = desktop.workspace_dot_rect(1).expect("ws2 dot in taskbar");
    let _ = click_at(&mut desktop, ws2.x + 4, ws2.y + 6);
    assert_eq!(desktop.active_workspace(), 1);
    let vol = desktop.tray_icon_rect(2).expect("volume icon in taskbar");
    let _ = click_at(&mut desktop, vol.x + 8, vol.y + 8);
    assert_eq!(desktop.active_tray_popup(), Some("volume"));
    let vol_popup = desktop.volume_popup_rect().expect("vol popup");
    assert!(vol_popup.bottom() <= desktop.dock_rect().unwrap().y);
}

#[test]
fn forge_capsules_hover_and_click_in_right_and_left_layouts() {
    for side in WindowControlsSide::ALL {
        let mut desktop = Desktop::new(1280, 800);
        desktop.set_shell_config(ShellConfig {
            controls_side: side,
            ..ShellConfig::default()
        });
        let orig = Rect::new(180, 120, 560, 380);
        let wid = desktop
            .open_window(42, String::from("Editor"), orig)
            .expect("open editor");
        let _ = desktop.render();

        let btns = WindowChrome::v5_button_rects(orig, side, 100);
        let rect_of = |target: ChromeButton| btns.iter().find(|&&(b, _)| b == target).unwrap().1;

        // 1. Hover Close capsule -> updates hovered_chrome_button & renders crimson #E14949 pill!
        let close_r = rect_of(ChromeButton::Close);
        let _ = move_abs(&mut desktop, close_r.right() - 4, close_r.bottom() - 4);
        assert_eq!(
            desktop.hovered_chrome_button(),
            Some((wid, ChromeButton::Close))
        );
        let (surf, _) = desktop.render();
        assert_eq!(
            surf.get_pixel(close_r.x + 4, close_r.y + close_r.h as i32 / 2),
            Some(desktop.shell_palette().capsule_close_hover),
            "side={side:?}: hovered Close Forge Capsule must paint crimson"
        );

        // 2. Hover + click Minimize capsule -> hides window, then restore it.
        let min_r = rect_of(ChromeButton::Minimize);
        let _ = move_abs(&mut desktop, min_r.x + 6, min_r.y + 6);
        assert_eq!(
            desktop.hovered_chrome_button(),
            Some((wid, ChromeButton::Minimize))
        );
        let _ = click_at(&mut desktop, min_r.x + 6, min_r.y + 6);
        assert!(!desktop.window(wid).unwrap().visible);
        desktop.activate_window(wid).expect("restore");

        // 3. Click Maximize capsule -> expands to work_area, click again -> restores orig!
        let max_r = rect_of(ChromeButton::Maximize);
        let _ = click_at(&mut desktop, max_r.x + 6, max_r.y + 6);
        let work = desktop.work_area();
        assert_eq!(desktop.window(wid).unwrap().bounds, work);
        let max_btns = WindowChrome::v5_button_rects(work, side, 100);
        let max_r2 = max_btns
            .iter()
            .find(|&&(b, _)| b == ChromeButton::Maximize)
            .unwrap()
            .1;
        let _ = click_at(&mut desktop, max_r2.x + 6, max_r2.y + 6);
        assert_eq!(desktop.window(wid).unwrap().bounds, orig);

        // 4. Click Close capsule -> closes window & emits WindowClosed.
        let close_out = click_at(&mut desktop, close_r.x + 6, close_r.y + 6);
        assert!(close_out.contains(&DesktopOutcome::WindowClosed(wid)));
        assert!(desktop.window(wid).is_none());
    }
}

#[test]
fn interactive_eight_edge_resize_dynamic_cursors_and_downward_drag_unmaximize() {
    let mut desktop = Desktop::new(1280, 800);
    let init = Rect::new(300, 200, 400, 280);
    let wid = desktop
        .open_window(7, String::from("Browser"), init)
        .expect("open browser");
    let _ = desktop.render();

    // Test ALL 8 resize edges: cursor shape transitions + opposite edge stays anchored!
    let cases: &[(ResizeEdge, i32, i32, i32, i32, Rect)] = &[
        (
            ResizeEdge::North,
            500,
            201,
            0,
            -40,
            Rect::new(300, 160, 400, 320),
        ),
        (
            ResizeEdge::South,
            500,
            478,
            0,
            50,
            Rect::new(300, 200, 400, 330),
        ),
        (
            ResizeEdge::East,
            698,
            340,
            60,
            0,
            Rect::new(300, 200, 460, 280),
        ),
        (
            ResizeEdge::West,
            301,
            340,
            -50,
            0,
            Rect::new(250, 200, 450, 280),
        ),
        (
            ResizeEdge::NorthWest,
            301,
            201,
            -30,
            -25,
            Rect::new(270, 175, 430, 305),
        ),
        (
            ResizeEdge::NorthEast,
            698,
            201,
            40,
            -20,
            Rect::new(300, 180, 440, 300),
        ),
        (
            ResizeEdge::SouthWest,
            301,
            478,
            -40,
            30,
            Rect::new(260, 200, 440, 310),
        ),
        (
            ResizeEdge::SouthEast,
            698,
            478,
            55,
            45,
            Rect::new(300, 200, 455, 325),
        ),
    ];

    for &(edge, gx, gy, dx, dy, expected) in cases {
        // Reset window to `init` cleanly.
        desktop.move_window(wid, init.x, init.y).unwrap();
        desktop.resize_window(wid, init.w, init.h).unwrap();
        assert_eq!(desktop.window(wid).unwrap().bounds, init);

        // Hover edge -> dynamic directional CursorShape!
        let _ = move_abs(&mut desktop, gx, gy);
        assert_eq!(
            desktop.cursor_shape(),
            edge.cursor_shape(),
            "hovering {edge:?} must set cursor shape"
        );

        // Press, drag by (dx, dy), release -> exact anchored resize!
        let _ = desktop.handle_input(InputEvent::PointerButton {
            button: MouseButton::Left,
            pressed: true,
        });
        let drag_out = move_abs(&mut desktop, gx + dx, gy + dy);
        assert!(drag_out.iter().any(|o| matches!(
            o,
            DesktopOutcome::WindowResized { id, w, h } if *id == wid && *w == expected.w && *h == expected.h
        )));
        assert_eq!(
            desktop.window(wid).unwrap().bounds,
            expected,
            "resize from {edge:?} failed to anchor opposite edge"
        );
        let rel_out = desktop.handle_input(InputEvent::PointerButton {
            button: MouseButton::Left,
            pressed: false,
        });
        assert!(rel_out.iter().any(|o| matches!(
            o,
            DesktopOutcome::Action(ev) if ev.window_id == wid && ev.action == "resize"
        )));
    }

    // Clamp check on West resize below MIN_WINDOW_WIDTH keeps right edge fixed!
    desktop.move_window(wid, init.x, init.y).unwrap();
    desktop.resize_window(wid, init.w, init.h).unwrap();
    let _ = move_abs(&mut desktop, init.x + 1, 340);
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    let _ = move_abs(&mut desktop, init.right() + 100, 340);
    let clamped = desktop.window(wid).unwrap().bounds;
    assert_eq!(clamped.w, MIN_WINDOW_WIDTH);
    assert_eq!(clamped.right(), init.right());
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: false,
    });

    // Moving cursor into window interior resets CursorShape to Arrow.
    let _ = move_abs(&mut desktop, clamped.x + 60, clamped.y + 80);
    assert_eq!(desktop.cursor_shape(), CursorShape::Arrow);

    // Downward titlebar drag on a MAXIMIZED window smoothly un-maximizes under cursor!
    desktop.move_window(wid, init.x, init.y).unwrap();
    desktop.resize_window(wid, init.w, init.h).unwrap();
    let max_b = desktop.toggle_maximize_window(wid).unwrap();
    assert_eq!(max_b, desktop.work_area());

    let grab_x = 640;
    let grab_y = max_b.y + 14;
    let _ = move_abs(&mut desktop, grab_x, grab_y);
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    // Small drag (dy = 8 <= 12) stays maximized.
    let _ = move_abs(&mut desktop, grab_x, grab_y + 8);
    assert_eq!(desktop.window(wid).unwrap().bounds, max_b);

    // Pull downward (dy = 28 > 12) un-maximizes smoothly to restore size anchored under cursor!
    let unmax_out = move_abs(&mut desktop, grab_x + 20, grab_y + 28);
    let b = desktop.window(wid).unwrap().bounds;
    assert_eq!((b.w, b.h), (init.w, init.h));
    assert!(b.x <= grab_x + 20 && b.right() >= grab_x + 20);
    assert!(b.h >= MIN_WINDOW_HEIGHT);
    assert!(unmax_out.iter().any(|o| matches!(
        o,
        DesktopOutcome::WindowResized { id, w, h } if *id == wid && *w == init.w && *h == init.h
    )));
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: false,
    });
}

#[test]
fn theme_wallpaper_auto_pairing_and_packed_shell_config() {
    let mut desktop = Desktop::new(1024, 768);
    assert_eq!(
        desktop.shell_config().wallpaper,
        WallpaperPreset::NordicFjord
    );

    // Switching Dark -> Light auto-pairs NordicFjord -> AlabasterDawn; Dark switches back.
    desktop.set_theme(ThemeMode::Light);
    assert_eq!(
        desktop.shell_config().wallpaper,
        WallpaperPreset::AlabasterDawn
    );
    desktop.set_theme(ThemeMode::Dark);
    assert_eq!(
        desktop.shell_config().wallpaper,
        WallpaperPreset::NordicFjord
    );

    // Explicit wallpaper override is preserved across theme toggles.
    desktop.set_shell_config(ShellConfig {
        wallpaper: WallpaperPreset::MonolithCarbon,
        ..desktop.shell_config()
    });
    desktop.set_theme(ThemeMode::Light);
    assert_eq!(
        desktop.shell_config().wallpaper,
        WallpaperPreset::MonolithCarbon
    );

    // Packed wire patch honors partial mask bits 0..6.
    let patch: u64 = (AccentPreset::EmeraldMoss as u64)
        | ((ShellLayoutMode::FullTaskbar as u64) << 16)
        | ((WindowControlsSide::Left as u64) << 32)
        | (1u64 << 40) // Dark
        | ((0b11_0101u64) << 48); // accent + layout + controls + theme
    desktop.set_shell_config_packed(patch);
    assert_eq!(desktop.shell_config().accent, AccentPreset::EmeraldMoss);
    assert_eq!(
        desktop.shell_config().wallpaper,
        WallpaperPreset::MonolithCarbon
    );
    assert_eq!(
        desktop.shell_config().layout_mode,
        ShellLayoutMode::FullTaskbar
    );
    assert_eq!(
        desktop.shell_config().controls_side,
        WindowControlsSide::Left
    );
    assert_eq!(desktop.theme(), ThemeMode::Dark);
}

#[test]
fn zero_overlap_layout_and_rendering_across_resolutions_dark_and_light() {
    let cases: &[(u32, u32, u16)] = &[
        (1024, 768, 100),
        (1280, 800, 100),
        (1920, 1080, 100),
        (3840, 2160, 150),
    ];

    for &(w, h, scale) in cases {
        let mut desktop = Desktop::new(w, h);
        desktop.set_scale_pct(scale).expect("set scale");
        desktop.set_status_text("joe | V:OK | 14:30");
        desktop.set_power_status(Some(rustic_ui::PowerStatus {
            ac_online: true,
            battery_present: true,
            battery_pct: 85,
            temp_deci_c: 420,
        }));
        let win_y = dp(TOP_BAR_HEIGHT_DP + 24, u32::from(scale)) as i32;
        let _w1 = desktop
            .open_window(1, String::from("Terminal"), Rect::new(60, win_y, 440, 260))
            .expect("open terminal");
        let w2 = desktop
            .open_window(2, String::from("SysMon"), Rect::new(520, win_y, 420, 260))
            .expect("open sysmon");

        for theme in [ThemeMode::Dark, ThemeMode::Light] {
            desktop.set_theme(theme);

            // A. FloatingDock mode: Top Bar elements pairwise disjoint, Dock tiles pairwise disjoint.
            desktop.set_shell_config(ShellConfig {
                layout_mode: ShellLayoutMode::FloatingDock,
                ..desktop.shell_config()
            });
            let top_bar = desktop.top_bar_rect().expect("top bar");
            let dock = desktop.dock_rect().expect("floating dock");
            assert!(top_bar.intersect(dock).is_none());

            let mut top_items = vec![
                (
                    "overview",
                    desktop.top_bar_overview_rect().expect("overview"),
                ),
                ("clock", desktop.top_bar_clock_rect().expect("clock")),
            ];
            for ws in 0..4 {
                top_items.push(("ws_dot", desktop.workspace_dot_rect(ws).expect("ws dot")));
            }
            for idx in 0..6 {
                top_items.push(("tray", desktop.tray_icon_rect(idx).expect("tray icon")));
            }
            assert_pairwise_disjoint(&top_items, top_bar, "FloatingDock TopBar");

            let mut dock_items = Vec::new();
            for idx in 0..DOCK_PINNED_APPS.len() {
                dock_items.push(("pinned", desktop.dock_launcher_rect(idx).expect("pinned")));
            }
            dock_items.push(("unpinned", desktop.taskbar_pill_rect(w2).expect("unpinned")));
            assert_pairwise_disjoint(&dock_items, dock, "FloatingDock Dock");

            let (surf, _) = desktop.render();
            // Sample clean wallpaper pixel below top bar, right of windows to confirm Light vs Dark parity.
            let sample = surf
                .get_pixel((w - 20) as i32, (h / 2) as i32)
                .expect("sample");
            let luma =
                299 * u32::from(sample.r) + 587 * u32::from(sample.g) + 114 * u32::from(sample.b);
            if theme == ThemeMode::Light {
                assert!(
                    luma > 180_000,
                    "{w}x{h} Light wallpaper too dark: {sample:?}"
                );
            } else {
                assert!(
                    luma < 80_000,
                    "{w}x{h} Dark wallpaper too bright: {sample:?}"
                );
            }

            // B. FullTaskbar mode: Left/Center/Right elements pairwise disjoint inside 44dp bar.
            desktop.set_shell_config(ShellConfig {
                layout_mode: ShellLayoutMode::FullTaskbar,
                ..desktop.shell_config()
            });
            let bar = desktop.dock_rect().expect("full taskbar");
            let mut tb_items = vec![("clock", desktop.clock_rect().expect("tb clock"))];
            for ws in 0..4 {
                tb_items.push(("ws_dot", desktop.workspace_dot_rect(ws).expect("tb ws")));
            }
            for idx in 0..DOCK_PINNED_APPS.len() {
                tb_items.push((
                    "pinned",
                    desktop.dock_launcher_rect(idx).expect("tb pinned"),
                ));
            }
            tb_items.push((
                "unpinned",
                desktop.taskbar_pill_rect(w2).expect("tb unpinned"),
            ));
            for idx in 0..6 {
                tb_items.push(("tray", desktop.tray_icon_rect(idx).expect("tb tray")));
            }
            assert_pairwise_disjoint(&tb_items, bar, "FullTaskbar");
            let _ = desktop.render();
        }
    }
}
