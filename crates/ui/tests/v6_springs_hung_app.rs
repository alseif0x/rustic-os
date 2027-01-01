// SPDX-License-Identifier: Apache-2.0
//! Phase 4A Desktop v6 verification suite:
//! 1. 60 FPS dirty-rect-union `SpringRect` animations (`WindowOpen`, `WindowGeometry`,
//!    `WindowMinimize`/`WindowRestore`, Quick Settings & Notification Center popovers),
//!    `reduced_motion` instant settle, `MAX_SPRING_ANIMS` cap, zero `full_dirty` on ticks,
//!    and bounded dirty pixel count / bit-exact GOP parity at `2560x1600` (`display_scale = 2`).
//! 2. Hung-App "Force Close" modal dialog (`4,000 ms` grace timer, `Wait` / `Escape` re-arm,
//!    crimson `Force Close` / `Enter` emitting `force_kill:<owner_pid>`, dirty-rect invalidation,
//!    and preservation of immediate `[X]` / `Alt+F4` close behavior).

use std::time::Instant;

use rustic_ui::compositor::{
    HUNG_APP_TIMEOUT_MS, HungAppButton, MAX_SPRING_ANIMS, SPRING_OMEGA_GEOM_Q16,
    SPRING_OMEGA_OPEN_Q16, SpringRect, scale_rect_centered,
};
use rustic_ui::input::{KEY_ENTER, KEY_ESC, KEY_F4, KEY_LEFT, KEY_LEFTALT, KEY_RIGHT, KEY_TAB};
use rustic_ui::{
    Color, Desktop, DesktopOutcome, ExtendedSnapZone, InputEvent, MouseButton, Q16_ONE, Rect,
    ShellOverlayKind, Surface, ThemeMode, TrustedPromptKind, TrustedPromptRequest, WindowChrome,
    WindowControlsSide, WindowSnap,
};

fn move_abs(desktop: &mut Desktop, px: i32, py: i32) -> Vec<DesktopOutcome> {
    let cur = desktop.pointer();
    let ds = desktop.display_scale().max(1) as i32;
    desktop.handle_input(InputEvent::PointerMoveRel {
        dx: (px - cur.x) / ds,
        dy: (py - cur.y) / ds,
    })
}

fn click_center(desktop: &mut Desktop, r: Rect) -> Vec<DesktopOutcome> {
    let cx = r.x + (r.w / 2) as i32;
    let cy = r.y + (r.h / 2) as i32;
    let max_x = desktop.width().saturating_sub(1).max(1) as u64;
    let max_y = desktop.height().saturating_sub(1).max(1) as u64;
    let x_norm = ((cx.max(0) as u64 * u64::from(rustic_ui::ABS_MAX) + max_x / 2) / max_x)
        .min(u64::from(rustic_ui::ABS_MAX)) as u16;
    let y_norm = ((cy.max(0) as u64 * u64::from(rustic_ui::ABS_MAX) + max_y / 2) / max_y)
        .min(u64::from(rustic_ui::ABS_MAX)) as u16;
    let _ = desktop.handle_input(InputEvent::PointerMoveAbs { x_norm, y_norm });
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

fn tap_key(desktop: &mut Desktop, code: u16) -> Vec<DesktopOutcome> {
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

fn blit_dirty_into(desktop: &mut Desktop, fb: &mut [u32]) -> (usize, u64) {
    let (surf, dirty) = desktop.render();
    let sw = surf.width() as usize;
    let px = surf.pixels();
    let mut area = 0u64;
    for &r in dirty {
        let Some(vis) = r.intersect(surf.bounds()) else {
            continue;
        };
        area = area.saturating_add(u64::from(vis.w) * u64::from(vis.h));
        let x0 = vis.x as usize;
        let cols = vis.w as usize;
        for row in 0..(vis.h as usize) {
            let y = vis.y as usize + row;
            let off = y * sw + x0;
            fb[off..off + cols].copy_from_slice(&px[off..off + cols]);
        }
    }
    (dirty.len(), area)
}

#[test]
fn spring_rect_settles_within_240ms_zero_overshoot_and_honors_reduced_motion() {
    // 1. Window open 0.94 -> 1.0 + alpha Q16 spring settles smoothly <= 240 ms.
    let target = Rect::new(200, 140, 800, 600);
    let start = scale_rect_centered(target, 94, 100);
    assert!(start.w < target.w && start.h < target.h);
    let mut sr = SpringRect::with_alpha(
        start,
        target,
        (Q16_ONE * 3) / 4,
        Q16_ONE,
        SPRING_OMEGA_OPEN_Q16,
        false,
    );
    assert!(sr.is_active());
    assert_eq!(sr.current_rect(), start);
    assert!(sr.alpha_q16() < Q16_ONE);

    let mut elapsed_ms = 0u32;
    let mut prev_w = start.w;
    let mut prev_a = sr.alpha_q16();
    while sr.is_active() && elapsed_ms < 400 {
        let (prev, curr) = sr.step(16).expect("active spring must step");
        elapsed_ms += 16;
        assert!(
            curr.w >= prev_w && curr.w <= target.w,
            "zero width overshoot"
        );
        assert!(curr.w >= prev.w, "monotonic width growth");
        assert!(
            sr.alpha_q16() >= prev_a && sr.alpha_q16() <= Q16_ONE,
            "monotonic alpha without overshoot"
        );
        prev_w = curr.w;
        prev_a = sr.alpha_q16();
    }
    assert!(
        !sr.is_active(),
        "open spring did not settle within 400 ms (elapsed={elapsed_ms})"
    );
    assert!(
        elapsed_ms <= 240,
        "open spring must settle <= 240 ms, took {elapsed_ms} ms"
    );
    assert_eq!(sr.current_rect(), target);
    assert_eq!(sr.alpha_q16(), Q16_ONE);

    // 2. Large 2560x1600 HiDPI maximize geometry jump settles <= 240 ms with zero overshoot.
    let small = Rect::new(400, 300, 640, 480);
    let full = Rect::new(0, 64, 2560, 1460);
    let mut geom = SpringRect::new(small, full, SPRING_OMEGA_GEOM_Q16, false);
    let mut geom_ms = 0u32;
    while geom.is_active() && geom_ms < 400 {
        let (_, curr) = geom.step(16).unwrap();
        geom_ms += 16;
        assert!(curr.x >= full.x && curr.x <= small.x);
        assert!(curr.w >= small.w && curr.w <= full.w);
    }
    assert!(!geom.is_active());
    assert!(
        geom_ms <= 240,
        "2560px geometry spring must settle <= 240 ms, took {geom_ms} ms"
    );
    assert_eq!(geom.current_rect(), full);

    // 3. Reduced motion settles instantaneously with zero active ticks.
    let rm = SpringRect::with_alpha(
        start,
        target,
        Q16_ONE / 2,
        Q16_ONE,
        SPRING_OMEGA_OPEN_Q16,
        true,
    );
    assert!(!rm.is_active());
    assert_eq!(rm.current_rect(), target);
    assert_eq!(rm.alpha_q16(), Q16_ONE);
}

#[test]
fn desktop_window_and_popover_springs_preserve_logical_bounds_and_bound_slots() {
    let mut desktop = Desktop::new(1280, 800);
    desktop.set_status_text("14:30");
    let _ = desktop.render();
    assert!(!desktop.has_active_animations());

    // 1. Window open: logical bounds immediately exact, visual rect starts at ~94% and settles <= 240ms.
    let target = Rect::new(180, 120, 560, 380);
    let wid = desktop
        .open_window(10, String::from("Terminal"), target)
        .unwrap();
    assert_eq!(desktop.window(wid).unwrap().bounds, target);
    assert!(desktop.has_active_animations());
    let vis0 = desktop.window_visual_bounds(wid).unwrap();
    assert!(vis0.w < target.w && vis0.h < target.h);

    let mut ms = 0u32;
    while desktop.has_active_animations() && ms < 400 {
        assert!(desktop.tick_animations(16));
        let _ = desktop.render();
        ms += 16;
    }
    assert!(!desktop.has_active_animations());
    assert!(ms <= 240, "window open spring took {ms} ms (> 240 ms)");
    assert_eq!(desktop.window_visual_bounds(wid), Some(target));

    // 2. Maximize / Restore / Snap: logical bounds update immediately, spring animates smoothly.
    let max_b = desktop.toggle_maximize_window(wid).unwrap();
    assert_eq!(desktop.window(wid).unwrap().bounds, max_b);
    assert!(desktop.has_active_animations());
    let mut max_ms = 0u32;
    while desktop.has_active_animations() && max_ms < 400 {
        assert!(desktop.tick_animations(16));
        let _ = desktop.render();
        max_ms += 16;
    }
    assert!(!desktop.has_active_animations());
    assert!(max_ms <= 240, "maximize spring took {max_ms} ms");
    assert_eq!(desktop.window_visual_bounds(wid), Some(max_b));

    let snap_b = desktop.snap_window(wid, WindowSnap::Left).unwrap();
    assert_eq!(desktop.window(wid).unwrap().bounds, snap_b);
    assert!(desktop.has_active_animations());
    let _ = desktop.snap_window_extended(wid, ExtendedSnapZone::Right50, false);
    assert!(desktop.has_active_animations());
    while desktop.has_active_animations() {
        desktop.tick_animations(16);
    }

    // 3. Minimize & Restore toward/from dock rect.
    desktop.minimize_window(wid).unwrap();
    assert!(!desktop.window(wid).unwrap().visible);
    assert!(desktop.has_active_animations());
    let mut min_ms = 0u32;
    while desktop.has_active_animations() && min_ms < 400 {
        assert!(desktop.tick_animations(16));
        let _ = desktop.render();
        min_ms += 16;
    }
    assert!(!desktop.has_active_animations());
    assert!(min_ms <= 240, "minimize spring took {min_ms} ms");

    desktop.activate_window(wid).unwrap();
    assert!(desktop.window(wid).unwrap().visible);
    assert!(desktop.has_active_animations());
    let mut res_ms = 0u32;
    while desktop.has_active_animations() && res_ms < 400 {
        assert!(desktop.tick_animations(16));
        let _ = desktop.render();
        res_ms += 16;
    }
    assert!(!desktop.has_active_animations());
    assert!(res_ms <= 240, "restore spring took {res_ms} ms");

    // 4. Quick Settings & Notification Center popover 12dp -> 0dp vertical slide.
    desktop.set_shell_overlay(ShellOverlayKind::ControlCenter);
    assert!(desktop.control_center_rect().is_some());
    assert!(desktop.has_active_animations());
    let mut qs_ms = 0u32;
    while desktop.has_active_animations() && qs_ms < 400 {
        assert!(desktop.tick_animations(16));
        let (_, dirty) = desktop.render();
        let area: u64 = dirty.iter().map(|r| u64::from(r.w) * u64::from(r.h)).sum();
        assert!(
            area < (1280 * 800) / 2,
            "Quick Settings tick must stay dirty-rect bounded, got {area}"
        );
        qs_ms += 16;
    }
    assert!(!desktop.has_active_animations());
    assert!(qs_ms <= 240, "Quick Settings spring took {qs_ms} ms");
    desktop.set_shell_overlay(ShellOverlayKind::None);
    let _ = desktop.render();

    let clk = desktop.clock_rect().expect("clock rect");
    let _ = click_center(&mut desktop, clk);
    assert_eq!(desktop.active_tray_popup(), Some("calendar"));
    assert!(desktop.has_active_animations());
    let mut nc_ms = 0u32;
    while desktop.has_active_animations() && nc_ms < 400 {
        assert!(desktop.tick_animations(16));
        let (_, dirty) = desktop.render();
        let area: u64 = dirty.iter().map(|r| u64::from(r.w) * u64::from(r.h)).sum();
        assert!(
            area < (1280 * 800) / 2,
            "Notification Center tick must stay dirty-rect bounded, got {area}"
        );
        nc_ms += 16;
    }
    assert!(!desktop.has_active_animations());
    assert!(nc_ms <= 240, "Notification Center spring took {nc_ms} ms");

    // 5. Bounded MAX_SPRING_ANIMS = 8 cap + reduced_motion immediate settle.
    for i in 0..12u32 {
        let _ = desktop.open_window(
            100 + u64::from(i),
            format!("App {i}"),
            Rect::new(40 + (i as i32) * 20, 60 + (i as i32) * 14, 300, 220),
        );
        assert!(desktop.active_spring_count() <= MAX_SPRING_ANIMS);
    }
    assert_eq!(desktop.active_spring_count(), MAX_SPRING_ANIMS);

    desktop.set_reduced_motion(true);
    assert!(!desktop.has_active_animations());
    assert_eq!(desktop.active_spring_count(), 0);
    let w_rm = desktop
        .open_window(200, String::from("Instant"), Rect::new(200, 140, 420, 300))
        .unwrap();
    assert!(!desktop.has_active_animations());
    assert_eq!(
        desktop.window_visual_bounds(w_rm),
        Some(desktop.window(w_rm).unwrap().bounds)
    );
}

#[test]
fn hidpi_2560x1600_dirty_rect_union_spring_never_full_dirty_and_pixel_exact() {
    let (w, h) = (2560u32, 1600u32);
    let screen_area = u64::from(w) * u64::from(h);
    let mut desktop = Desktop::new_hidpi(w, h, 2);
    let mut gop_fb = vec![0u32; (w as usize) * (h as usize)];

    // Initial full baseline frame populates wallpaper cache and gop_fb.
    let _ = blit_dirty_into(&mut desktop, &mut gop_fb);
    assert_eq!(gop_fb.as_slice(), desktop.surface().pixels());

    // Open a 960x640 physical window (~15% of 2560x1600) with opaque client surface.
    let win_rect = Rect::new(760, 420, 960, 640);
    let wid = desktop
        .open_window(7, String::from("Editor"), win_rect)
        .unwrap();
    let client = desktop.window_client_rect(desktop.window(wid).unwrap());
    desktop
        .set_window_surface(
            wid,
            Surface::new(client.w, client.h, Color::rgb(0x1C, 0x22, 0x2C)),
        )
        .unwrap();
    let _ = blit_dirty_into(&mut desktop, &mut gop_fb);
    assert_eq!(gop_fb.as_slice(), desktop.surface().pixels());
    assert!(desktop.has_active_animations());

    // Step every 16ms frame: verify ZERO full_dirty triggers, tightly bounded dirty area
    // (<< 2560*1600), bit-exact GOP parity, and < 16ms render time in release builds!
    let mut frame_count = 0u32;
    let mut max_dirty_area = 0u64;
    let mut max_render_us = 0u128;
    while desktop.has_active_animations() && frame_count < 30 {
        assert!(desktop.tick_animations(16));
        let t0 = Instant::now();
        let (rect_count, dirty_area) = blit_dirty_into(&mut desktop, &mut gop_fb);
        let elapsed_us = t0.elapsed().as_micros();
        max_render_us = max_render_us.max(elapsed_us);
        max_dirty_area = max_dirty_area.max(dirty_area);
        assert!(rect_count >= 1);
        assert!(
            dirty_area * 3 < screen_area,
            "frame {frame_count}: dirty area {dirty_area} exceeded 1/3 of 2560x1600 ({screen_area}) — full_dirty must NEVER trigger!"
        );
        assert_eq!(
            gop_fb.as_slice(),
            desktop.surface().pixels(),
            "frame {frame_count}: GOP framebuffer diverged from compositor surface"
        );
        frame_count += 1;
    }
    assert!(!desktop.has_active_animations());
    assert!((4..=15).contains(&frame_count));
    assert!(max_dirty_area * 3 < screen_area);
    #[cfg(not(debug_assertions))]
    assert!(
        max_render_us < 16_000,
        "2560x1600 animated dirty-rect frame took {max_render_us} us (>= 16 ms budget)"
    );
    let _ = max_render_us;
}

#[test]
fn hung_app_dialog_grace_timer_wait_rearm_force_close_and_immediate_close_preserved() {
    let mut desktop = Desktop::new(1280, 800);
    let w_ok = desktop
        .open_window(10, String::from("Files"), Rect::new(80, 80, 420, 300))
        .unwrap();
    let w_hung = desktop
        .open_window(
            42,
            String::from("Frozen Studio"),
            Rect::new(260, 140, 520, 340),
        )
        .unwrap();
    let _ = desktop.render();

    // 1. Existing [X] and Alt+F4 immediate close behavior MUST remain preserved!
    let w_tmp = desktop
        .open_window(11, String::from("Scratch"), Rect::new(120, 120, 360, 240))
        .unwrap();
    let close_r = WindowChrome::v5_button_rects(
        desktop.window(w_tmp).unwrap().bounds,
        WindowControlsSide::Right,
        100,
    )[2]
    .1;
    let x_out = click_center(&mut desktop, close_r);
    assert!(x_out.contains(&DesktopOutcome::WindowClosed(w_tmp)));
    assert!(desktop.window(w_tmp).is_none());
    assert!(!desktop.has_hung_app_prompt());

    // Alt+F4 also closes active window immediately.
    let w_tmp2 = desktop
        .open_window(12, String::from("Scratch 2"), Rect::new(140, 140, 360, 240))
        .unwrap();
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTALT,
        pressed: true,
    });
    let f4_out = tap_key(&mut desktop, KEY_F4);
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTALT,
        pressed: false,
    });
    assert!(f4_out.contains(&DesktopOutcome::WindowClosed(w_tmp2)));
    assert!(desktop.window(w_tmp2).is_none());

    // Settle any open animations before measuring hung-app dirty rects.
    while desktop.has_active_animations() {
        desktop.tick_animations(16);
    }
    let _ = desktop.render();

    // 2. Graceful close that exits before 4,000 ms NEVER shows hung-app dialog.
    desktop.sync_clock_ms(1_000);
    desktop.request_graceful_close(w_ok).unwrap();
    assert_eq!(desktop.pending_close_count(), 1);
    assert!(!desktop.sync_clock_ms(4_500));
    desktop.close_window(w_ok).unwrap();
    assert_eq!(desktop.pending_close_count(), 0);
    assert!(!desktop.sync_clock_ms(6_000));
    assert!(!desktop.has_hung_app_prompt());
    let _ = desktop.render();

    // 3. Hung window still open at +4,000 ms opens the centered "App Not Responding" dialog!
    desktop.request_graceful_close(w_hung).unwrap();
    assert!(!desktop.sync_clock_ms(6_000 + HUNG_APP_TIMEOUT_MS - 1));
    assert!(!desktop.has_hung_app_prompt());
    assert!(desktop.sync_clock_ms(6_000 + HUNG_APP_TIMEOUT_MS));
    assert!(desktop.has_hung_app_prompt());
    let prompt = desktop.hung_app_prompt().unwrap();
    assert_eq!(prompt.window_id, w_hung);
    assert_eq!(prompt.owner_pid, 42);
    assert_eq!(prompt.title, "Frozen Studio");

    // Verify centered card geometry, disjoint Wait / Force Close buttons, dirty-rect partial repaint,
    // and crimson Force Close pixels!
    let card = desktop.hung_app_dialog_rect().expect("dialog rect");
    let wait_btn = desktop
        .hung_app_button_rect(HungAppButton::Wait)
        .expect("wait button");
    let force_btn = desktop
        .hung_app_button_rect(HungAppButton::ForceClose)
        .expect("force close button");
    assert!(card.contains_rect(wait_btn));
    assert!(card.contains_rect(force_btn));
    assert!(wait_btn.intersect(force_btn).is_none());

    let crimson = desktop.shell_palette().danger;
    {
        let (surf, dirty) = desktop.render();
        let dirty_area: u64 = dirty.iter().map(|r| u64::from(r.w) * u64::from(r.h)).sum();
        assert!(
            dirty_area < (1280 * 800) / 3,
            "hung-app dialog appearance must use dirty-rect invalidation, got area {dirty_area}"
        );
        let mut has_crimson = false;
        for y in force_btn.y..force_btn.bottom() {
            for x in force_btn.x..force_btn.right() {
                if surf.get_pixel(x, y) == Some(crimson) {
                    has_crimson = true;
                }
            }
        }
        assert!(has_crimson, "Force Close button must render crimson pixels");
    }

    // Hovering Force Close uses dirty-rect invalidation (NOT full screen!).
    let _ = move_abs(
        &mut desktop,
        force_btn.x + (force_btn.w / 2) as i32,
        force_btn.y + (force_btn.h / 2) as i32,
    );
    {
        let (_, hov_dirty) = desktop.render();
        let hov_area: u64 = hov_dirty
            .iter()
            .map(|r| u64::from(r.w) * u64::from(r.h))
            .sum();
        assert!(hov_area < (1280 * 800) / 3);
    }

    // 4. Clicking Wait dismisses prompt AND re-arms timer by another 4,000 ms!
    let wait_out = click_center(&mut desktop, wait_btn);
    assert!(wait_out.is_empty());
    assert!(!desktop.has_hung_app_prompt());
    assert!(desktop.window(w_hung).is_some());
    assert_eq!(desktop.pending_close_count(), 1);
    assert!(!desktop.sync_clock_ms(10_000 + HUNG_APP_TIMEOUT_MS - 1));
    assert!(desktop.sync_clock_ms(10_000 + HUNG_APP_TIMEOUT_MS));
    assert!(desktop.has_hung_app_prompt());

    // 5. Pressing Escape acts as Wait (dismisses & resets another 4,000 ms timer)!
    let esc_out = tap_key(&mut desktop, KEY_ESC);
    assert!(esc_out.is_empty());
    assert!(!desktop.has_hung_app_prompt());
    assert!(desktop.window(w_hung).is_some());
    assert!(desktop.sync_clock_ms(14_000 + HUNG_APP_TIMEOUT_MS));
    assert!(desktop.has_hung_app_prompt());

    // 6. Clicking Force Close closes window immediately AND emits LaunchRequested("force_kill:42")!
    let force_out = click_center(&mut desktop, force_btn);
    assert!(!desktop.has_hung_app_prompt());
    assert!(desktop.window(w_hung).is_none());
    assert!(force_out.contains(&DesktopOutcome::WindowClosed(w_hung)));
    assert!(
        force_out.contains(&DesktopOutcome::LaunchRequested(String::from(
            "force_kill:42"
        )))
    );

    // 7. Default keyboard focus on show_hung_app_dialog is safe `Wait`; pressing Tab/Right moves
    //    focus to `ForceClose`, and pressing Enter then force-closes and emits force_kill:<pid>!
    let w_hung2 = desktop
        .open_window(
            99,
            String::from("Stuck Compiler"),
            Rect::new(200, 120, 480, 320),
        )
        .unwrap();
    desktop.show_hung_app_dialog(w_hung2).unwrap();
    assert!(desktop.has_hung_app_prompt());
    assert_eq!(desktop.hung_app_focused_button(), Some(HungAppButton::Wait));
    desktop.set_theme(ThemeMode::Light);
    let _ = desktop.render();
    let safe_enter = tap_key(&mut desktop, KEY_ENTER);
    assert!(safe_enter.is_empty());
    assert!(!desktop.has_hung_app_prompt());
    assert!(desktop.window(w_hung2).is_some());

    desktop.show_hung_app_dialog(w_hung2).unwrap();
    assert_eq!(desktop.hung_app_focused_button(), Some(HungAppButton::Wait));
    let _ = tap_key(&mut desktop, KEY_TAB);
    assert_eq!(
        desktop.hung_app_focused_button(),
        Some(HungAppButton::ForceClose)
    );
    let _ = tap_key(&mut desktop, KEY_LEFT);
    assert_eq!(desktop.hung_app_focused_button(), Some(HungAppButton::Wait));
    let _ = tap_key(&mut desktop, KEY_RIGHT);
    assert_eq!(
        desktop.hung_app_focused_button(),
        Some(HungAppButton::ForceClose)
    );
    let _ = desktop.render();
    let enter_out = tap_key(&mut desktop, KEY_ENTER);
    assert!(!desktop.has_hung_app_prompt());
    assert!(desktop.window(w_hung2).is_none());
    assert!(enter_out.contains(&DesktopOutcome::WindowClosed(w_hung2)));
    assert!(
        enter_out.contains(&DesktopOutcome::LaunchRequested(String::from(
            "force_kill:99"
        )))
    );

    // 8. tick_animations alone (without sync_clock_ms) ALSO drives mark_close_pending timeout!
    let mut d_tick = Desktop::new(1024, 768);
    let w_t = d_tick
        .open_window(77, String::from("Slow App"), Rect::new(100, 100, 400, 260))
        .unwrap();
    let _ = d_tick.render();
    d_tick.mark_close_pending(w_t, 500).unwrap();
    assert!(!d_tick.tick_animations(499));
    assert!(!d_tick.has_hung_app_prompt());
    assert!(d_tick.tick_animations(1));
    assert!(d_tick.has_hung_app_prompt());

    // 9. Trusted System Prompt ALWAYS retains modal precedence over Hung-App Prompt!
    d_tick.show_trusted_prompt(TrustedPromptRequest {
        prompt_id: 500,
        kind: TrustedPromptKind::Approval,
        title: String::from("Confirm"),
        actor: String::from("agent"),
        action_summary: String::from("Run"),
        detail_lines: Vec::new(),
        agent_reason: None,
        digest_short: String::from("abcdef"),
        allow_label: String::from("Allow"),
        deny_label: String::from("Deny"),
        created_ms: 0,
    });
    let tp_out = tap_key(&mut d_tick, KEY_ENTER);
    assert!(tp_out.is_empty());
    assert!(d_tick.window(w_t).is_some());
}
