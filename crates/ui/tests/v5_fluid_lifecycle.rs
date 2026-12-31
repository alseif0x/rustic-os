// SPDX-License-Identifier: Apache-2.0
//! Regression tests for fluid partial-repaint compositing, cached cursor sprites,
//! notification toast auto-dismiss / click-dismiss, and single-instance Dock/Tray/Spotlight
//! window lifecycle control.

use rustic_ui::{
    ChromeButton, Color, CursorShape, CursorSprite, Desktop, DesktopOutcome, InputEvent,
    MouseButton, NOTIFICATION_TOAST_LIFETIME_MS, Rect, Surface, WIN_FLAG_FRAMELESS,
    WIN_FLAG_OVERLAY, WindowChrome, draw_cursor_aa,
};

const EVDEV_KEY_LEFTALT: u16 = 56;
const EVDEV_KEY_SPACE: u16 = 57;

fn click_at(desktop: &mut Desktop, x: i32, y: i32) -> Vec<DesktopOutcome> {
    let cur = desktop.pointer();
    let _ = desktop.handle_input(InputEvent::PointerMoveRel {
        dx: x - cur.x,
        dy: y - cur.y,
    });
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

fn fill_client(desktop: &mut Desktop, wid: u32, bg: Color, accent: Color) {
    let client = desktop.window(wid).unwrap().client_rect();
    let mut surf = Surface::new(client.w, client.h, bg);
    surf.fill_rect(Rect::new(16, 16, client.w.saturating_sub(32), 28), accent);
    desktop.set_window_surface(wid, surf).unwrap();
}

#[test]
fn cursor_sprite_matches_analytic_draw_cursor_aa_bit_for_bit() {
    let shapes = [
        CursorShape::Arrow,
        CursorShape::ResizeEW,
        CursorShape::ResizeNS,
        CursorShape::ResizeNWSE,
        CursorShape::ResizeNESW,
    ];
    for &scale in &[100u32, 150u32] {
        for &shape in &shapes {
            let mut expected = Surface::new(96, 96, Color::from_argb_u32(0xFF1D_2430));
            let mut actual = expected.clone();
            draw_cursor_aa(&mut expected, 32, 32, shape, scale);
            let sprite = CursorSprite::bake(shape, scale);
            assert!(sprite.matches(shape, scale));
            sprite.blit_onto(&mut actual, 32, 32);
            assert_eq!(
                actual.pixels(),
                expected.pixels(),
                "CursorSprite mismatch for {shape:?} at {scale}%"
            );
        }
    }
}

#[test]
fn settings_drag_partial_repaint_stays_coalesced_and_pixel_identical_to_full_render() {
    let mut partial = Desktop::new(1280, 800);
    let mut reference = Desktop::new(1280, 800);

    for d in [&mut partial, &mut reference] {
        let term = d
            .open_window(
                10,
                String::from("RusticOS Terminal"),
                Rect::new(24, 48, 590, 350),
            )
            .unwrap();
        fill_client(
            d,
            term,
            Color::from_argb_u32(0xFF12_161C),
            Color::from_argb_u32(0xFF3B_7AD6),
        );
        let settings = d
            .open_window(
                11,
                String::from("RusticOS Settings"),
                Rect::new(220, 44, 600, 548),
            )
            .unwrap();
        fill_client(
            d,
            settings,
            Color::from_argb_u32(0xFF18_1C22),
            Color::from_argb_u32(0xFF22_C55E),
        );
        d.push_notification(
            String::from("RusticOS"),
            String::from("RusticOS listo en rustic-pc (GPT)"),
        );
        let _ = d.render();
    }

    // Grab Settings title bar and drag diagonally across top-bar & toast bands.
    let grab_x = 340;
    let grab_y = 58;
    for d in [&mut partial, &mut reference] {
        let _ = d.handle_input(InputEvent::PointerMoveRel {
            dx: grab_x,
            dy: grab_y,
        });
        let _ = d.handle_input(InputEvent::PointerButton {
            button: MouseButton::Left,
            pressed: true,
        });
        let _ = d.render();
    }

    let screen_area = 1280u64 * 800u64;
    for step in 0..8 {
        let dx = if step < 4 { 40 } else { 18 };
        let dy = if step < 4 { 4 } else { -2 };
        let _ = partial.handle_input(InputEvent::PointerMoveRel { dx, dy });
        let _ = reference.handle_input(InputEvent::PointerMoveRel { dx, dy });

        let (p_surf, dirty) = partial.render();
        assert_eq!(
            dirty.len(),
            1,
            "step {step}: drag damage must coalesce into 1 rect, got {dirty:?}"
        );
        let dirty_area = u64::from(dirty[0].w) * u64::from(dirty[0].h);
        assert!(
            dirty_area * 2 < screen_area,
            "step {step}: drag dirty area {dirty_area} must stay < 50% of screen"
        );
        let p_pixels = p_surf.pixels().to_vec();

        // Force reference desktop to perform a full unclipped redraw (via theme roundtrip/dirty).
        reference.set_theme(reference.theme());
        let (r_surf, _) = reference.render();
        assert_eq!(
            p_pixels,
            r_surf.pixels(),
            "step {step}: partial repaint pixels diverged from full render"
        );
    }
}

#[test]
fn notification_toast_auto_dismisses_on_clock_and_click_while_preserving_inbox() {
    let mut desktop = Desktop::new(1280, 800);
    let w = desktop
        .open_window(
            10,
            String::from("RusticOS Settings"),
            Rect::new(620, 44, 600, 548),
        )
        .unwrap();
    let _ = desktop.render();

    // Push toast before clock starts (boot notification pattern), then anchor on first clock tick.
    desktop.push_notification(
        String::from("RusticOS"),
        String::from("RusticOS listo en rustic-pc (GPT)"),
    );
    assert_eq!(desktop.notifications().len(), 1);
    assert_eq!(desktop.notification_inbox().len(), 1);

    assert!(!desktop.sync_clock_ms(1_000));
    assert_eq!(desktop.notifications().len(), 1);
    assert!(!desktop.sync_clock_ms(1_000 + NOTIFICATION_TOAST_LIFETIME_MS - 1));
    assert_eq!(desktop.notifications().len(), 1);

    // At deadline, floating toast expires cleanly while inbox keeps the entry.
    assert!(desktop.sync_clock_ms(1_000 + NOTIFICATION_TOAST_LIFETIME_MS));
    assert!(desktop.notifications().is_empty());
    assert_eq!(desktop.notification_inbox().len(), 1);
    let (_, dirty) = desktop.render();
    assert!(!dirty.is_empty());
    assert!(dirty.iter().all(|r| r.w < 1280));

    // Push a second toast and dismiss it by clicking directly on its top-right card.
    desktop.push_notification(
        String::from("Wi-Fi"),
        String::from("Connected to HEMMET_AJ"),
    );
    let _ = desktop.render();
    assert_eq!(desktop.notifications().len(), 1);
    let outcomes = click_at(&mut desktop, 1280 - 120, 32 + 32);
    assert!(
        outcomes.is_empty(),
        "toast click must not leak to window beneath"
    );
    assert!(desktop.notifications().is_empty());
    assert_eq!(desktop.notification_inbox().len(), 2);
    assert!(desktop.window(w).is_some());
}

#[test]
fn dock_tray_spotlight_and_maximize_control_open_apps_logically() {
    let mut desktop = Desktop::new(1280, 800);
    let _ = desktop.render();

    // 1. Clicking unlaunched Settings dock tile emits LaunchRequested("settings").
    let settings_tile = desktop.dock_launcher_rect_by_id("settings").unwrap();
    let out = click_at(
        &mut desktop,
        settings_tile.x + settings_tile.w as i32 / 2,
        settings_tile.y + settings_tile.h as i32 / 2,
    );
    assert!(
        out.iter()
            .any(|o| matches!(o, DesktopOutcome::LaunchRequested(id) if id == "settings"))
    );

    // 2. Open Settings and Terminal; Settings is now in background behind Terminal.
    let w_settings = desktop
        .open_window(
            20,
            String::from("RusticOS Settings"),
            Rect::new(120, 60, 520, 360),
        )
        .unwrap();
    let w_term1 = desktop
        .open_window(
            21,
            String::from("RusticOS Terminal"),
            Rect::new(160, 80, 520, 340),
        )
        .unwrap();
    let _ = desktop.render();
    assert_eq!(desktop.active_window_id(), Some(w_term1));

    // Clicking Settings dock tile MUST raise/focus existing Settings (NOT LaunchRequested).
    let st = desktop.dock_launcher_rect_by_id("settings").unwrap();
    let out = click_at(&mut desktop, st.x + st.w as i32 / 2, st.y + st.h as i32 / 2);
    assert!(out.contains(&DesktopOutcome::WindowActivated(w_settings)));
    assert!(
        !out.iter()
            .any(|o| matches!(o, DesktopOutcome::LaunchRequested(_))),
        "must not launch duplicate settings: {out:?}"
    );
    assert_eq!(desktop.active_window_id(), Some(w_settings));

    // 3. Clicking active single-window Settings dock tile toggle-minimizes it; clicking again restores it.
    let out_min = click_at(&mut desktop, st.x + st.w as i32 / 2, st.y + st.h as i32 / 2);
    assert!(!desktop.window(w_settings).unwrap().visible);
    assert!(
        !out_min
            .iter()
            .any(|o| matches!(o, DesktopOutcome::LaunchRequested(_)))
    );
    let out_rest = click_at(&mut desktop, st.x + st.w as i32 / 2, st.y + st.h as i32 / 2);
    assert!(out_rest.contains(&DesktopOutcome::WindowActivated(w_settings)));
    assert!(desktop.window(w_settings).unwrap().visible);
    assert_eq!(desktop.active_window_id(), Some(w_settings));

    // 4. App open on Workspace 1: switching to Workspace 0 and clicking its Dock tile switches back.
    desktop.move_window_to_workspace(w_settings, 1).unwrap();
    assert_eq!(desktop.active_workspace(), 0);
    let out_ws = click_at(&mut desktop, st.x + st.w as i32 / 2, st.y + st.h as i32 / 2);
    assert_eq!(desktop.active_workspace(), 1);
    assert_eq!(desktop.active_window_id(), Some(w_settings));
    assert!(out_ws.contains(&DesktopOutcome::WindowActivated(w_settings)));

    // 5. Switch back to Workspace 0 and open a second Terminal; clicking Terminal tile cycles instances.
    assert!(desktop.switch_workspace(0));
    let w_term2 = desktop
        .open_window(
            22,
            String::from("RusticOS Terminal"),
            Rect::new(220, 100, 500, 320),
        )
        .unwrap();
    assert_eq!(desktop.active_window_id(), Some(w_term2));
    let tt = desktop.dock_launcher_rect_by_id("terminal").unwrap();
    let out_cycle = click_at(&mut desktop, tt.x + tt.w as i32 / 2, tt.y + tt.h as i32 / 2);
    assert!(out_cycle.contains(&DesktopOutcome::WindowActivated(w_term1)));
    assert_eq!(desktop.active_window_id(), Some(w_term1));
    assert!(
        !out_cycle
            .iter()
            .any(|o| matches!(o, DesktopOutcome::LaunchRequested(_)))
    );

    // 6. Clicking Maximize on background window w_term2 raises AND maximizes it.
    // Move w_term2 to non-overlapping right side so its Maximize button is exposed while inactive.
    desktop.move_window(w_term2, 700, 100).unwrap();
    let w2_bounds = desktop.window(w_term2).unwrap().bounds;
    assert_ne!(w2_bounds.x, 220);
    assert_eq!(desktop.active_window_id(), Some(w_term1));
    let max_rect = WindowChrome::v5_button_rects(
        w2_bounds,
        desktop.shell_config().controls_side,
        u32::from(desktop.scale_pct()),
    )
    .into_iter()
    .find(|&(b, _)| b == ChromeButton::Maximize)
    .unwrap()
    .1;
    let out_max = click_at(
        &mut desktop,
        max_rect.x + max_rect.w as i32 / 2,
        max_rect.y + max_rect.h as i32 / 2,
    );
    assert!(out_max.contains(&DesktopOutcome::WindowActivated(w_term2)));
    assert_eq!(desktop.active_window_id(), Some(w_term2));
    assert!(desktop.window(w_term2).unwrap().restore_bounds.is_some());
    // Restore w_term2 so Dock stays visible for Spotlight & Tray tests.
    desktop.toggle_maximize_window(w_term2).unwrap();

    // 7. Spotlight open (WIN_FLAG_OVERLAY): Apps Dock tile and Alt+Space toggle it closed.
    let w_spot = desktop
        .open_window_with_flags(
            30,
            String::from("Spotlight"),
            290,
            90,
            700,
            400,
            WIN_FLAG_FRAMELESS | WIN_FLAG_OVERLAY,
        )
        .unwrap();
    let apps_tile = desktop.dock_launcher_rect_by_id("launcher").unwrap();
    let out_spot = click_at(
        &mut desktop,
        apps_tile.x + apps_tile.w as i32 / 2,
        apps_tile.y + apps_tile.h as i32 / 2,
    );
    assert!(out_spot.contains(&DesktopOutcome::WindowClosed(w_spot)));
    assert!(desktop.window(w_spot).is_none());

    // Reopen Spotlight and verify Alt+Space also toggles it closed cleanly.
    let w_spot2 = desktop
        .open_window_with_flags(
            31,
            String::from("Spotlight"),
            290,
            90,
            700,
            400,
            WIN_FLAG_FRAMELESS | WIN_FLAG_OVERLAY,
        )
        .unwrap();
    let _ = desktop.handle_input(InputEvent::Key {
        code: EVDEV_KEY_LEFTALT,
        pressed: true,
    });
    let out_alt = desktop.handle_input(InputEvent::Key {
        code: EVDEV_KEY_SPACE,
        pressed: true,
    });
    let _ = desktop.handle_input(InputEvent::Key {
        code: EVDEV_KEY_SPACE,
        pressed: false,
    });
    let _ = desktop.handle_input(InputEvent::Key {
        code: EVDEV_KEY_LEFTALT,
        pressed: false,
    });
    assert!(out_alt.contains(&DesktopOutcome::WindowClosed(w_spot2)));
    assert!(desktop.window(w_spot2).is_none());

    // 8. Top Bar Tray Wi-Fi icon focuses existing Settings (on Workspace 1) instead of duplicating.
    let wifi_tray = desktop.tray_icon_rect(1).unwrap();
    let out_tray = click_at(
        &mut desktop,
        wifi_tray.x + wifi_tray.w as i32 / 2,
        wifi_tray.y + wifi_tray.h as i32 / 2,
    );
    assert!(out_tray.contains(&DesktopOutcome::WindowActivated(w_settings)));
    assert!(
        !out_tray
            .iter()
            .any(|o| matches!(o, DesktopOutcome::LaunchRequested(_)))
    );
    assert_eq!(desktop.active_window_id(), Some(w_settings));
}
