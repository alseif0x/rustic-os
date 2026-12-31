// SPDX-License-Identifier: Apache-2.0
//! M90 Wave 2A verification tests: fast `CursorSaveUnder` pointer-only compositor render path,
//! `WindowFlags` + `Desktop::open_window_with_flags`, reusable `Desktop` v5 `IconAtlas` and
//! `ShadowCache`, and authorized capture isolation under fast pointer moves.

use rustic_ui::compositor::A11yConfig;
use rustic_ui::{
    Color, CursorShape, Desktop, DesktopOutcome, IconId, InputEvent, MouseButton, Rect, Role,
    SemanticNode, SemanticTree, ShadowElevation, Surface, UiError, WIN_FLAG_ALWAYS_ON_TOP,
    WIN_FLAG_CENTERED, WIN_FLAG_FRAMELESS, WIN_FLAG_FULLSCREEN, WIN_FLAG_OVERLAY, WindowChrome,
    WindowFlags, cursor_bounds, rect_intersects_damage,
};

fn paint_test_pattern(width: u32, height: u32) -> Surface {
    let mut surf = Surface::new(width, height, Color::BLACK);
    for y in 0..height as i32 {
        for x in 0..width as i32 {
            let r = ((x * 3 + y * 5 + 17) & 0xFF) as u8;
            let g = ((x * 7 + y * 2 + 61) & 0xFF) as u8;
            let b = (((x ^ y) * 11 + 109) & 0xFF) as u8;
            surf.set_pixel(x, y, Color::rgb(r, g, b));
        }
    }
    surf
}

#[test]
fn twenty_pointer_moves_use_fast_save_under_path_with_bit_exact_restoration() {
    let mut desktop = Desktop::new(1280, 800);
    let win_bounds = Rect::new(120, 80, 420, 300);
    let wid = desktop
        .open_window(10, String::from("AuroraCanvas"), win_bounds)
        .expect("open window");
    let client = desktop.window(wid).expect("window").client_rect();
    desktop
        .set_window_surface(wid, paint_test_pattern(client.w, client.h))
        .expect("set patterned client surface");

    // Initial full render with pointer still hidden produces the clean ground-truth desktop.
    let clean_snapshot: Vec<u32> = {
        let (surf, dirty) = desktop.render();
        assert!(!dirty.is_empty());
        surf.pixels().to_vec()
    };
    assert_eq!(desktop.render_stats(), (1, 0));
    assert!(!desktop.cursor_save().has_saved());

    // Execute 20 consecutive pointer moves sweeping across wallpaper, window chrome,
    // patterned client pixels, and status bar. Every single move must take the fast
    // CursorSaveUnder path with ZERO extra full renders and bit-exact pixel restoration!
    let mut visited_rects: Vec<Rect> = Vec::new();
    for step in 0..20i32 {
        let px = 80 + step * 28;
        let py = 60 + step * 18;
        let x_norm = ((px as u64) * u64::from(rustic_ui::ABS_MAX) / 1279) as u16;
        let y_norm = ((py as u64) * u64::from(rustic_ui::ABS_MAX) / 799) as u16;
        let outcomes = desktop.handle_input(InputEvent::PointerMoveAbs { x_norm, y_norm });
        assert!(outcomes.is_empty());

        {
            let (_, dirty) = desktop.render();
            assert!(
                !dirty.is_empty() && dirty.len() <= 2,
                "step {step}: expected 1-2 cursor dirty rects, got {dirty:?}"
            );
            let dirty_area: u64 = dirty.iter().map(|r| u64::from(r.w) * u64::from(r.h)).sum();
            assert!(
                dirty_area <= 2 * 24 * 24,
                "step {step}: dirty area {dirty_area} exceeded two cursor boxes"
            );
        }

        let cur_saved = desktop
            .cursor_save()
            .saved_rect()
            .expect("cursor save-under active");
        assert!(desktop.cursor_save().has_saved());
        let surf = desktop.surface();

        // Every pixel outside the active cursor rectangle must match clean_snapshot bit-for-bit.
        for y in 0..800i32 {
            let row_base = (y as usize) * 1280;
            for x in 0..1280i32 {
                if !cur_saved.contains_point(x, y) {
                    assert_eq!(
                        surf.pixels()[row_base + x as usize],
                        clean_snapshot[row_base + x as usize],
                        "step {step}: stale/corrupted pixel outside cursor at ({x}, {y})"
                    );
                }
            }
        }
        // Cursor pixels themselves must visibly alter the saved rect.
        let mut cursor_diff = 0usize;
        for y in cur_saved.y..cur_saved.bottom() {
            let row_base = (y as usize) * 1280;
            for x in cur_saved.x..cur_saved.right() {
                if surf.pixels()[row_base + x as usize] != clean_snapshot[row_base + x as usize] {
                    cursor_diff += 1;
                }
            }
        }
        assert!(
            cursor_diff > 20,
            "step {step}: expected painted cursor pixels"
        );

        // All previously visited cursor regions that do not overlap cur_saved are restored bit-for-bit.
        for &prev in &visited_rects {
            if prev.intersect(cur_saved).is_none() {
                for y in prev.y..prev.bottom() {
                    let row_base = (y as usize) * 1280;
                    for x in prev.x..prev.right() {
                        assert_eq!(
                            surf.pixels()[row_base + x as usize],
                            clean_snapshot[row_base + x as usize],
                            "step {step}: prior cursor pixel not restored at ({x}, {y})"
                        );
                    }
                }
            }
        }
        visited_rects.push(cur_saved);
    }

    assert_eq!(
        desktop.render_stats(),
        (1, 20),
        "expected exactly 1 initial full render and 20 fast cursor renders"
    );

    // Repeating render() with no further pointer move is a clean no-op.
    let (_, idle_dirty) = desktop.render();
    assert!(idle_dirty.is_empty());
    assert_eq!(desktop.render_stats(), (1, 20));
}

#[test]
fn cursor_shape_switch_uses_fast_path_and_capture_remains_isolated() {
    let mut desktop = Desktop::new(800, 600);
    let win_bounds = Rect::new(60, 60, 320, 220);
    let wid = desktop
        .open_window(7, String::from("Inspector"), win_bounds)
        .expect("open window");
    let client = desktop.window(wid).expect("win").client_rect();
    desktop
        .set_window_surface(wid, paint_test_pattern(client.w, client.h))
        .expect("set surface");

    // Move pointer into window before first full render -> cursor_save populated during full render.
    let _ = desktop.handle_input(InputEvent::PointerMoveRel { dx: 180, dy: 140 });
    let _ = desktop.render();
    assert_eq!(desktop.render_stats(), (1, 0));
    assert_eq!(desktop.cursor_shape(), CursorShape::Arrow);
    assert!(desktop.cursor_save().has_saved());

    let cap_region = Rect::new(100, 100, 160, 100);
    let cap_before = desktop
        .capture_authorized_region(wid, win_bounds, cap_region)
        .expect("capture under arrow");

    // Changing cursor shape triggers fast path only (0 extra full renders).
    desktop.set_cursor_shape(CursorShape::ResizeNWSE);
    assert_eq!(desktop.cursor_shape(), CursorShape::ResizeNWSE);
    let (_, shape_dirty) = desktop.render();
    assert!(!shape_dirty.is_empty());
    assert_eq!(desktop.render_stats(), (1, 1));

    // Setting the same cursor shape again is a no-op.
    desktop.set_cursor_shape(CursorShape::ResizeNWSE);
    let (_, noop_dirty) = desktop.render();
    assert!(noop_dirty.is_empty());
    assert_eq!(desktop.render_stats(), (1, 1));

    // Move cursor over the captured region and verify capture stays 100% isolated from cursor pixels.
    let _ = desktop.handle_input(InputEvent::PointerMoveRel { dx: -20, dy: -10 });
    let cap_during_fast = desktop
        .capture_authorized_region(wid, win_bounds, cap_region)
        .expect("capture during fast move");
    assert_eq!(desktop.render_stats(), (1, 2));
    assert_eq!(cap_before.fnv1a_hash, cap_during_fast.fnv1a_hash);
    assert_eq!(cap_before.rgb_bytes, cap_during_fast.rgb_bytes);
}

#[test]
fn full_render_fallback_on_drag_magnifier_hidpi_and_simultaneous_damage() {
    let mut desktop = Desktop::new(1024, 768);
    let wid = desktop
        .open_window(1, String::from("Editor"), Rect::new(100, 100, 320, 220))
        .expect("open window");
    let _ = desktop.render();
    assert_eq!(desktop.render_stats(), (1, 0));

    // 1. Move cursor over title bar -> fast render #1.
    let _ = desktop.handle_input(InputEvent::PointerMoveRel { dx: 150, dy: 112 });
    let _ = desktop.render();
    assert_eq!(desktop.render_stats(), (1, 1));

    // 2. Drag window -> MUST trigger full render (not cursor-only fast path).
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    let moved = desktop.handle_input(InputEvent::PointerMoveRel { dx: 40, dy: 25 });
    assert!(
        moved
            .iter()
            .any(|o| matches!(o, DesktopOutcome::WindowMoved { id, .. } if *id == wid))
    );
    let _ = desktop.render();
    assert_eq!(desktop.render_stats(), (2, 1));
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: false,
    });

    // 3. Enable 200% a11y magnifier -> pointer move MUST take full path.
    desktop.set_a11y_config(A11yConfig {
        magnifier_pct: 200,
        ..A11yConfig::default()
    });
    let _ = desktop.render();
    assert_eq!(desktop.render_stats(), (3, 1));
    let _ = desktop.handle_input(InputEvent::PointerMoveRel { dx: 30, dy: 20 });
    let _ = desktop.render();
    assert_eq!(desktop.render_stats(), (4, 1));

    // Disable magnifier -> fast path resumes cleanly.
    desktop.set_a11y_config(A11yConfig::default());
    let _ = desktop.render();
    assert_eq!(desktop.render_stats(), (5, 1));
    let _ = desktop.handle_input(InputEvent::PointerMoveRel { dx: 25, dy: 15 });
    let _ = desktop.render();
    assert_eq!(desktop.render_stats(), (5, 2));

    // 4. HiDPI scale change triggers full render, then fast path uses 150% cursor bounds.
    assert_eq!(desktop.set_scale_pct(150), Ok(150));
    let _ = desktop.render();
    assert_eq!(desktop.render_stats(), (6, 2));
    let _ = desktop.handle_input(InputEvent::PointerMoveRel { dx: 40, dy: 30 });
    let _ = desktop.render();
    assert_eq!(desktop.render_stats(), (6, 3));
    let expected_150 = cursor_bounds(
        desktop.pointer().x,
        desktop.pointer().y,
        desktop.cursor_shape(),
        150,
    );
    assert_eq!(desktop.cursor_save().saved_rect(), Some(expected_150));
    assert_eq!(expected_150.w, 36);

    // 5. Simultaneous pointer move + partial window open before render MUST include both old
    //    and new cursor rectangles in returned dirty rects so hardware framebuffers have zero ghosts.
    let old_cursor = desktop.cursor_save().saved_rect().expect("saved cursor");
    let _ = desktop.handle_input(InputEvent::PointerMoveRel { dx: 180, dy: 120 });
    let new_cursor = cursor_bounds(
        desktop.pointer().x,
        desktop.pointer().y,
        desktop.cursor_shape(),
        150,
    );
    let _w2 = desktop
        .open_window(2, String::from("Sidecar"), Rect::new(10, 10, 180, 120))
        .expect("open w2");
    {
        let (_, combined_dirty) = desktop.render();
        assert!(
            rect_intersects_damage(old_cursor, combined_dirty),
            "old cursor rect {old_cursor:?} missing from combined dirty {combined_dirty:?}"
        );
        assert!(
            rect_intersects_damage(new_cursor, combined_dirty),
            "new cursor rect {new_cursor:?} missing from combined dirty {combined_dirty:?}"
        );
    }
    assert_eq!(desktop.render_stats(), (7, 3));
}

#[test]
fn open_window_with_flags_centered_fullscreen_frameless_overlay_and_always_on_top() {
    assert_eq!(WIN_FLAG_FRAMELESS, 1 << 0);
    assert_eq!(WIN_FLAG_FULLSCREEN, 1 << 1);
    assert_eq!(WIN_FLAG_OVERLAY, 1 << 2);
    assert_eq!(WIN_FLAG_CENTERED, 1 << 3);
    assert_eq!(WIN_FLAG_ALWAYS_ON_TOP, 1 << 4);

    let combined = WindowFlags::from_bits(
        WIN_FLAG_FRAMELESS | WIN_FLAG_OVERLAY | WIN_FLAG_CENTERED | WIN_FLAG_ALWAYS_ON_TOP,
    );
    assert!(combined.is_frameless());
    assert!(!combined.is_fullscreen());
    assert!(combined.is_overlay());
    assert!(combined.is_centered());
    assert!(combined.is_always_on_top());
    assert!(combined.contains(WIN_FLAG_FRAMELESS | WIN_FLAG_OVERLAY));
    assert_eq!(u8::from(combined), combined.bits());
    assert_eq!(WindowFlags::from(0), WindowFlags::NONE);

    let mut desktop = Desktop::new(1280, 800);

    // 1. Default open_window remains 100% backwards-compatible (flags == 0).
    let w_std = desktop
        .open_window(1, String::from("Standard"), Rect::new(40, 50, 300, 200))
        .expect("open standard");
    let std_win = desktop.window(w_std).expect("std win");
    assert_eq!(std_win.flags, 0);
    assert_eq!(std_win.bounds, Rect::new(40, 50, 300, 200));
    assert_eq!(
        std_win.client_rect(),
        WindowChrome::client_rect(std_win.bounds)
    );
    assert!(desktop.taskbar_pill_rect(w_std).is_some());

    // 2. WIN_FLAG_CENTERED automatically centers (x, y) on desktop (ignoring caller x, y).
    let w_centered = desktop
        .open_window_with_flags(
            2,
            String::from("Dialog"),
            999,
            777,
            400,
            240,
            WIN_FLAG_CENTERED,
        )
        .expect("open centered");
    let cen_win = desktop.window(w_centered).expect("centered win");
    assert_eq!(cen_win.flags, WIN_FLAG_CENTERED);
    assert_eq!(
        cen_win.bounds,
        Rect::new((1280 - 400) / 2, (800 - 240) / 2, 400, 240)
    );
    assert!(cen_win.has_flag(WIN_FLAG_CENTERED));

    // 3. WIN_FLAG_FULLSCREEN sizes to (0, 0, desktop.width, desktop.height) and uses full client_rect.
    let w_full = desktop
        .open_window_with_flags(
            3,
            String::from("Login"),
            50,
            60,
            100,
            80,
            WIN_FLAG_FULLSCREEN,
        )
        .expect("open fullscreen");
    let full_win = desktop.window(w_full).expect("fullscreen win");
    assert_eq!(full_win.flags, WIN_FLAG_FULLSCREEN);
    assert_eq!(full_win.bounds, Rect::new(0, 0, 1280, 800));
    assert_eq!(full_win.client_rect(), Rect::new(0, 0, 1280, 800));

    // 4. WIN_FLAG_FRAMELESS exposes full bounds as client_rect, permits slim bars,
    //    and routes top-corner clicks directly to client nodes instead of closing/dragging chrome.
    let w_frameless = desktop
        .open_window_with_flags(
            4,
            String::from("TopBar"),
            100,
            20,
            320,
            28,
            WIN_FLAG_FRAMELESS,
        )
        .expect("open slim frameless");
    let fl_win = desktop.window(w_frameless).expect("frameless win");
    assert_eq!(fl_win.flags, WIN_FLAG_FRAMELESS);
    assert_eq!(fl_win.bounds, Rect::new(100, 20, 320, 28));
    assert_eq!(fl_win.client_rect(), Rect::new(100, 20, 320, 28));

    let mut fl_tree = SemanticTree::for_window("TopBar", fl_win.client_rect());
    let btn_id = fl_tree.add_node(
        0,
        SemanticNode {
            text: String::from("CloseAreaBtn"),
            actions: vec![String::from("focus"), String::from("click")],
            ..SemanticNode::new(0, Role::Button, "RightBtn", Rect::new(280, 2, 36, 24))
        },
    );
    desktop
        .set_window_tree(w_frameless, fl_tree)
        .expect("set frameless tree");
    let _ = desktop.handle_input(InputEvent::PointerMoveAbs {
        x_norm: ((395u64 * u64::from(rustic_ui::ABS_MAX)) / 1279) as u16,
        y_norm: ((30u64 * u64::from(rustic_ui::ABS_MAX)) / 799) as u16,
    });
    let mut click_out = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    assert!(
        desktop.window(w_frameless).is_some(),
        "clicking top-right of frameless window must not trigger chrome close"
    );
    click_out.extend(desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: false,
    }));
    assert!(click_out.iter().any(|o| matches!(
        o,
        DesktopOutcome::Action(ev) if ev.window_id == w_frameless && ev.node_id == btn_id && ev.action == "click"
    )));

    // 5. WIN_FLAG_OVERLAY + WIN_FLAG_CENTERED + WIN_FLAG_ALWAYS_ON_TOP (Spotlight pattern):
    //    omitted from taskbar pills and pinned above subsequently opened standard windows!
    let w_overlay = desktop
        .open_window_with_flags(
            5,
            String::from("Spotlight"),
            0,
            0,
            560,
            340,
            WIN_FLAG_FRAMELESS | WIN_FLAG_OVERLAY | WIN_FLAG_CENTERED | WIN_FLAG_ALWAYS_ON_TOP,
        )
        .expect("open overlay");
    let ov = desktop.window(w_overlay).expect("overlay win");
    assert_eq!(
        ov.bounds,
        Rect::new((1280 - 560) / 2, (800 - 340) / 2, 560, 340)
    );
    assert!(ov.window_flags().is_overlay());
    assert!(desktop.taskbar_pill_rect(w_overlay).is_none());

    // Opening another normal window leaves ALWAYS_ON_TOP overlay at the top z-order.
    let w_after = desktop
        .open_window(6, String::from("Notes"), Rect::new(80, 90, 300, 200))
        .expect("open after overlay");
    let list = desktop.list_windows();
    let z_overlay = list.iter().find(|w| w.id == w_overlay).unwrap().z_order;
    let z_after = list.iter().find(|w| w.id == w_after).unwrap().z_order;
    assert!(
        z_overlay > z_after,
        "ALWAYS_ON_TOP overlay (z={z_overlay}) must stay above standard window (z={z_after})"
    );

    // 6. Resizing desktop keeps WIN_FLAG_FULLSCREEN windows matched to the new desktop bounds.
    assert!(desktop.resize_desktop(1920, 1080));
    assert_eq!(
        desktop.window(w_full).unwrap().bounds,
        Rect::new(0, 0, 1920, 1080)
    );

    // 7. Degenerate geometry is rejected cleanly.
    assert_eq!(
        desktop.open_window_with_flags(7, String::from("Empty"), 0, 0, 0, 24, WIN_FLAG_FRAMELESS),
        Err(UiError::InvalidGeometry)
    );
    assert_eq!(
        desktop.open_window_with_flags(8, String::from("Tiny"), 0, 0, 10, 10, 0),
        Err(UiError::InvalidGeometry)
    );
}

#[test]
fn desktop_reusable_v5_icon_atlas_and_shadow_cache_work_in_place() {
    let mut desktop = Desktop::new(640, 480);
    let mut target = Surface::new(96, 96, Color::DESKTOP_BG);
    let full = target.bounds();

    // Reusable IconAtlas caches SDF icons across repeated draws.
    assert!(desktop.icon_atlas().is_empty());
    desktop
        .icon_atlas_mut()
        .draw_icon(&mut target, IconId::HexLogo, 8, 8, 24, Color::WHITE, full);
    assert_eq!(desktop.icon_atlas().misses(), 1);
    assert_eq!(desktop.icon_atlas().hits(), 0);
    desktop
        .icon_atlas_mut()
        .draw_icon(&mut target, IconId::HexLogo, 40, 8, 24, Color::WHITE, full);
    assert_eq!(desktop.icon_atlas().misses(), 1);
    assert_eq!(desktop.icon_atlas().hits(), 1);

    // Reusable ShadowCache starts pre-baked and updates cleanly on elevation/radius changes.
    assert_eq!(desktop.shadow_cache().elevation(), ShadowElevation::Window);
    assert_eq!(desktop.shadow_cache().corner_radius(), 12);
    let q_win = desktop
        .shadow_cache_for(12, ShadowElevation::Window)
        .quad_size();
    assert!(q_win > 0);
    let active_cache = desktop.shadow_cache_for(16, ShadowElevation::ActiveWindow);
    assert_eq!(active_cache.elevation(), ShadowElevation::ActiveWindow);
    assert_eq!(active_cache.corner_radius(), 16);
    active_cache.draw(&mut target, Rect::new(24, 24, 48, 40), full);
}

#[test]
fn moving_resizing_and_closing_window_at_2560x1600_leaves_zero_shadow_trails_on_gop() {
    let (w, h) = (2560u32, 1600u32);
    let mut desktop = Desktop::new(w, h);
    let mut gop_fb = vec![0u32; (w as usize) * (h as usize)];

    let blit_dirty = |desk: &mut Desktop, fb: &mut [u32]| {
        let (surf, dirty) = desk.render();
        let sw = surf.width() as usize;
        let px = surf.pixels();
        for &r in dirty {
            let Some(vis) = r.intersect(surf.bounds()) else {
                continue;
            };
            let x0 = vis.x as usize;
            let cols = vis.w as usize;
            for row in 0..(vis.h as usize) {
                let y = vis.y as usize + row;
                let off = y * sw + x0;
                fb[off..off + cols].copy_from_slice(&px[off..off + cols]);
            }
        }
    };

    let w1 = desktop
        .open_window(
            1,
            String::from("RusticOS Installer"),
            Rect::new(160, 220, 860, 560),
        )
        .expect("open w1");
    let w2 = desktop
        .open_window(
            2,
            String::from("RusticOS Settings"),
            Rect::new(1120, 240, 740, 540),
        )
        .expect("open w2");
    blit_dirty(&mut desktop, &mut gop_fb);
    assert_eq!(gop_fb.as_slice(), desktop.surface().pixels());

    // Simulate multi-step diagonal dragging of both windows (matching bare-metal UX3402Z).
    for step in 1..=6 {
        desktop
            .move_window(w2, 1120 + step * 28, 240 + step * 22)
            .expect("drag w2");
        blit_dirty(&mut desktop, &mut gop_fb);
        assert_eq!(
            gop_fb.as_slice(),
            desktop.surface().pixels(),
            "stale drop-shadow/chrome pixel left on GOP framebuffer after w2 drag step {step}"
        );
    }

    // Focus switch shrinks previous active shadow and expands newly active shadow.
    desktop.activate_window(w1).expect("focus w1");
    blit_dirty(&mut desktop, &mut gop_fb);
    assert_eq!(gop_fb.as_slice(), desktop.surface().pixels());

    desktop.move_window(w1, 120, 480).expect("move w1");
    blit_dirty(&mut desktop, &mut gop_fb);
    assert_eq!(gop_fb.as_slice(), desktop.surface().pixels());

    desktop.resize_window(w1, 920, 600).expect("resize w1");
    blit_dirty(&mut desktop, &mut gop_fb);
    assert_eq!(gop_fb.as_slice(), desktop.surface().pixels());

    // Minimize and close must erase full shadow halos too.
    desktop.minimize_window(w2).expect("minimize w2");
    blit_dirty(&mut desktop, &mut gop_fb);
    assert_eq!(gop_fb.as_slice(), desktop.surface().pixels());

    desktop.close_window(w1).expect("close w1");
    blit_dirty(&mut desktop, &mut gop_fb);
    assert_eq!(gop_fb.as_slice(), desktop.surface().pixels());
}
