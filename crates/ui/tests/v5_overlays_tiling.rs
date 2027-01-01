// SPDX-License-Identifier: Apache-2.0
//! M92 verification tests for Aurora Forge v5 Overlays, Intelligent Snapping, Mission Control,
//! and Per-Workspace Auto-Tiling:
//! - Frosted 320dp Control Center (2x2 toggles, volume slider drag/mute, keymap, USB, footer)
//! - Floating Clipboard History (Super+V, 8-entry cap, dedup, click-to-select, Esc)
//! - Animated 340dp Quick Access Drawer (Super+Q / Top Bar ..., 4 tabs, reduced motion, DND,
//!   Corner Mini Performance HUD)
//! - Mission Control Overview (Super+Tab / standalone Super tap / HexLogo, 4 workspace cards,
//!   live scaled thumbnails, Forge Capsule close, drag-to-workspace)
//! - Extended Snap Zones, Top-Edge Snap Bar, Snap Layouts Picker (Super+Z / right-click Maximize),
//!   Snap Assist, Shared Divider Paired Resize, and Per-Workspace Master-Stack Auto-Tiling
//! - Multi-resolution (`1024x768`, `1280x800`, `1920x1080`, `3840x2160`) zero-overlap layout & render.

use rustic_ui::input::{KEY_ESC, KEY_Q, KEY_RIGHT, KEY_T, KEY_TAB, KEY_V, KEY_Z};
use rustic_ui::{
    CONTROL_CENTER_WIDTH_DP, ChromeButton, Color, Desktop, DesktopOutcome, ExtendedSnapZone,
    InputEvent, KEY_LEFTMETA, Keymap, MAX_CLIPBOARD_HISTORY, MIN_WINDOW_HEIGHT, MIN_WINDOW_WIDTH,
    MouseButton, PowerProfile, QUICK_DRAWER_WIDTH_DP, QuickDrawerTab, Rect, ShellOverlayKind,
    ShellTelemetry, Surface, ThemeMode, WindowChrome, WindowControlsSide, dp,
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

fn click_center(desktop: &mut Desktop, r: Rect) -> Vec<DesktopOutcome> {
    click_at(desktop, r.x + (r.w / 2) as i32, r.y + (r.h / 2) as i32)
}

fn right_click_center(desktop: &mut Desktop, r: Rect) -> Vec<DesktopOutcome> {
    let px = r.x + (r.w / 2) as i32;
    let py = r.y + (r.h / 2) as i32;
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

fn press_super_combo(desktop: &mut Desktop, code: u16) -> Vec<DesktopOutcome> {
    let _ = desktop.handle_input(InputEvent::Key {
        code: KEY_LEFTMETA,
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
        code: KEY_LEFTMETA,
        pressed: false,
    });
    out
}

fn press_key(desktop: &mut Desktop, code: u16) -> Vec<DesktopOutcome> {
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
fn control_center_toggles_volume_slider_keymap_usb_and_footer_actions() {
    let mut desktop = Desktop::new(1280, 800);
    let _ = desktop.render();
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);

    // Open Control Center via Top Bar tray[4] (Sliders).
    let sliders = desktop.tray_icon_rect(4).expect("sliders tray icon");
    let _ = click_center(&mut desktop, sliders);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::ControlCenter);
    let card = desktop.control_center_rect().expect("cc rect");
    assert_eq!(card.w, CONTROL_CENTER_WIDTH_DP);
    let _ = desktop.render();

    // 2x2 toggles: Network, Bluetooth, SSH, Theme (Wi-Fi/BT/Theme delegate state to Supervisor).
    assert!(desktop.shell_telemetry().net_online);
    let net_r = desktop.control_center_item_rect("network").unwrap();
    let out = click_center(&mut desktop, net_r);
    assert!(desktop.shell_telemetry().net_online);
    assert!(out.contains(&DesktopOutcome::LaunchRequested(String::from("toggle_net"))));
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);
    desktop.set_shell_overlay(ShellOverlayKind::ControlCenter);

    assert!(!desktop.shell_telemetry().bt_enabled);
    let bt_r = desktop.control_center_item_rect("bluetooth").unwrap();
    let out = click_center(&mut desktop, bt_r);
    assert!(!desktop.shell_telemetry().bt_enabled);
    assert!(out.contains(&DesktopOutcome::LaunchRequested(String::from("toggle_bt"))));
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);
    desktop.set_shell_overlay(ShellOverlayKind::ControlCenter);

    assert!(!desktop.shell_telemetry().ssh_active);
    let ssh_r = desktop.control_center_item_rect("ssh").unwrap();
    let out = click_center(&mut desktop, ssh_r);
    assert!(desktop.shell_telemetry().ssh_active);
    assert!(out.contains(&DesktopOutcome::LaunchRequested(String::from("toggle_ssh"))));

    assert_eq!(desktop.theme(), ThemeMode::Dark);
    let theme_r = desktop.control_center_item_rect("theme").unwrap();
    let out = click_center(&mut desktop, theme_r);
    assert_eq!(desktop.theme(), ThemeMode::Dark);
    assert!(out.contains(&DesktopOutcome::LaunchRequested(String::from(
        "toggle_theme"
    ))));
    let _ = desktop.render();

    // Volume slider click + drag computes 0..=100% and emits LaunchRequested("vol_set:<pct>").
    let slider = desktop.control_center_item_rect("vol_slider").unwrap();
    let mid_x = slider.x + (slider.w / 2) as i32;
    let mid_y = slider.y + (slider.h / 2) as i32;
    let _ = move_abs(&mut desktop, mid_x, mid_y);
    let down_out = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    assert!((48..=52).contains(&desktop.tray_volume_pct()));
    assert!(down_out.iter().any(|o| matches!(
        o,
        DesktopOutcome::LaunchRequested(s) if s.starts_with("vol_set:")
    )));
    let drag_x = slider.x + ((slider.w * 9) / 10) as i32;
    let drag_out = move_abs(&mut desktop, drag_x, mid_y);
    assert!((87..=93).contains(&desktop.tray_volume_pct()));
    assert!(drag_out.iter().any(|o| matches!(
        o,
        DesktopOutcome::LaunchRequested(s) if s.starts_with("vol_set:")
    )));
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: false,
    });

    // Mute toggle button.
    let mute_r = desktop.control_center_item_rect("vol_mute").unwrap();
    let mute_out = click_center(&mut desktop, mute_r);
    assert_eq!(desktop.tray_volume_pct(), 0);
    assert!(mute_out.contains(&DesktopOutcome::LaunchRequested(String::from("vol_mute"))));
    let _ = click_center(&mut desktop, mute_r);
    assert!(desktop.tray_volume_pct() >= 50);

    // Keymap & USB Eject row.
    assert_eq!(desktop.keymap(), Keymap::Us);
    let km_r = desktop.control_center_item_rect("keymap").unwrap();
    let km_out = click_center(&mut desktop, km_r);
    assert_eq!(desktop.keymap(), Keymap::Es);
    assert!(km_out.contains(&DesktopOutcome::LaunchRequested(String::from("keymap"))));

    let usb_r = desktop.control_center_item_rect("eject_usb").unwrap();
    let usb_out = click_center(&mut desktop, usb_r);
    assert!(usb_out.contains(&DesktopOutcome::LaunchRequested(String::from("eject_usb"))));

    // Footer actions: [Lock], [Reboot], [Power Off].
    for (id, expected) in [("lock", "lock"), ("reboot", "reboot"), ("power", "power")] {
        if desktop.active_overlay() != ShellOverlayKind::ControlCenter {
            let _ = click_center(&mut desktop, sliders);
        }
        let btn = desktop.control_center_item_rect(id).unwrap();
        let out = click_center(&mut desktop, btn);
        assert!(out.contains(&DesktopOutcome::LaunchRequested(String::from(expected))));
        assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);
    }

    // Outside click and Escape dismissal.
    let _ = click_center(&mut desktop, sliders);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::ControlCenter);
    let _ = click_at(&mut desktop, 40, 400);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);

    let _ = click_center(&mut desktop, sliders);
    let _ = press_key(&mut desktop, KEY_ESC);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);
}

#[test]
fn clipboard_history_super_v_dedup_cap_select_and_escape() {
    let mut desktop = Desktop::new(1280, 800);

    // Empty state renders cleanly.
    let _ = press_super_combo(&mut desktop, KEY_V);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::ClipboardHistory);
    let _ = desktop.render();
    let _ = press_key(&mut desktop, KEY_ESC);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);

    // Record 10 items + duplicate -> capped at MAX_CLIPBOARD_HISTORY (8), most recent first.
    for i in 1..=10 {
        desktop.set_clipboard(&format!("entry-{i}"));
    }
    desktop.set_clipboard("entry-5");
    assert_eq!(desktop.clipboard_history().len(), MAX_CLIPBOARD_HISTORY);
    assert_eq!(desktop.clipboard_history()[0], "entry-5");
    assert_eq!(desktop.clipboard_history()[1], "entry-10");

    // Open with Super+V, click entry 3 -> sets clipboard & closes overlay.
    let _ = press_super_combo(&mut desktop, KEY_V);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::ClipboardHistory);
    let _ = desktop.render();
    let expected = desktop.clipboard_history()[3].clone();
    let row3 = desktop.clipboard_entry_rect(3).expect("row 3 rect");
    let _ = click_center(&mut desktop, row3);
    assert_eq!(desktop.clipboard(), expected);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);
}

#[test]
fn quick_access_drawer_animation_reduced_motion_tabs_dnd_and_mini_perf_hud() {
    let mut desktop = Desktop::new(1280, 800);
    let _ = desktop.render();

    // Open with Super+Q -> animated horizontal slide from x=1280 to x=1280-340.
    let _ = press_super_combo(&mut desktop, KEY_Q);
    assert_eq!(
        desktop.active_overlay(),
        ShellOverlayKind::QuickAccessDrawer
    );
    assert!(desktop.has_active_animations());
    let start_x = desktop.quick_drawer_rect().expect("drawer at start").x;
    assert_eq!(start_x, 1280);

    assert!(desktop.tick_animations(60));
    let mid_x = desktop.quick_drawer_rect().expect("drawer mid-slide").x;
    assert!(mid_x < start_x && mid_x > (1280 - QUICK_DRAWER_WIDTH_DP as i32));
    let _ = desktop.render();

    assert!(desktop.tick_animations(200));
    assert!(!desktop.has_active_animations());
    let end_r = desktop.quick_drawer_rect().expect("settled drawer");
    assert_eq!(end_r.x, 1280 - QUICK_DRAWER_WIDTH_DP as i32);
    assert_eq!(end_r.w, QUICK_DRAWER_WIDTH_DP);

    // Close -> animates smoothly back out while still rendering until slide_q16 == 0!
    let _ = press_key(&mut desktop, KEY_ESC);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);
    assert!(desktop.has_active_animations());
    assert!(desktop.tick_animations(50));
    let closing_r = desktop
        .quick_drawer_rect()
        .expect("drawer still renders while closing");
    assert!(closing_r.x > end_r.x && closing_r.x < 1280);
    let _ = desktop.render();
    assert!(desktop.tick_animations(200));
    assert!(!desktop.has_active_animations());
    assert_eq!(desktop.quick_drawer_rect(), None);

    // Reduced motion snaps instantaneously on open and close.
    desktop.set_reduced_motion(true);
    let more_btn = desktop.tray_icon_rect(5).expect("more dots tray icon");
    let _ = click_center(&mut desktop, more_btn);
    assert_eq!(
        desktop.active_overlay(),
        ShellOverlayKind::QuickAccessDrawer
    );
    assert!(!desktop.has_active_animations());
    assert_eq!(
        desktop.quick_drawer_rect().unwrap().x,
        1280 - QUICK_DRAWER_WIDTH_DP as i32
    );

    // Tab 0 (Performance): telemetry, power profiles, Mini Perf HUD toggle.
    desktop.set_shell_telemetry(ShellTelemetry {
        cpu_pct: 68,
        ram_pct: 54,
        pending_approvals: 3,
        fps: 60,
        power_profile: PowerProfile::Balanced,
        ssh_active: true,
        cow_healthy: true,
        net_online: true,
        bt_enabled: false,
        wifi_connected: false,
        wifi_rssi: 0,
    });
    let _ = desktop.render();
    for (id, prof, action) in [
        (
            "power_powersave",
            PowerProfile::Powersave,
            "power_mode:powersave",
        ),
        (
            "power_performance",
            PowerProfile::Performance,
            "power_mode:performance",
        ),
        (
            "power_balanced",
            PowerProfile::Balanced,
            "power_mode:balanced",
        ),
    ] {
        let r = desktop.quick_drawer_item_rect(id).unwrap();
        let out = click_center(&mut desktop, r);
        assert_eq!(desktop.shell_telemetry().power_profile, prof);
        assert!(out.contains(&DesktopOutcome::LaunchRequested(String::from(action))));
    }
    assert!(!desktop.perf_hud_enabled());
    let hud_btn = desktop.quick_drawer_item_rect("perf_hud").unwrap();
    let _ = click_center(&mut desktop, hud_btn);
    assert!(desktop.perf_hud_enabled());
    let hud_open = desktop.mini_perf_hud_rect().expect("hud while open");
    assert!(hud_open.right() <= desktop.quick_drawer_rect().unwrap().x);
    let _ = desktop.render();

    // Tab 1 (AI & CoW): snapshot, approvals, copilot.
    let ai_tab = desktop
        .quick_drawer_tab_rect(QuickDrawerTab::AiCow)
        .unwrap();
    let _ = click_center(&mut desktop, ai_tab);
    assert_eq!(desktop.drawer_tab(), QuickDrawerTab::AiCow);
    let _ = desktop.render();

    let snap_r = desktop.quick_drawer_item_rect("cow_snapshot").unwrap();
    let snap_out = click_center(&mut desktop, snap_r);
    assert!(
        snap_out.contains(&DesktopOutcome::LaunchRequested(String::from(
            "cow_snapshot"
        )))
    );
    let appr_r = desktop.quick_drawer_item_rect("approvals").unwrap();
    let guard_out = click_center(&mut desktop, appr_r);
    assert!(guard_out.contains(&DesktopOutcome::LaunchRequested(String::from("guard"))));
    #[cfg(feature = "ai-ui")]
    {
        let cop_r = desktop.quick_drawer_item_rect("copilot").unwrap();
        let ai_out = click_center(&mut desktop, cop_r);
        assert!(ai_out.contains(&DesktopOutcome::LaunchRequested(String::from("ai"))));
    }
    #[cfg(not(feature = "ai-ui"))]
    assert_eq!(desktop.quick_drawer_item_rect("copilot"), None);

    // Tab 3 (Focus): DND suppresses floating toasts while recording to inbox.
    let focus_tab = desktop
        .quick_drawer_tab_rect(QuickDrawerTab::Focus)
        .unwrap();
    let _ = click_center(&mut desktop, focus_tab);
    assert_eq!(desktop.drawer_tab(), QuickDrawerTab::Focus);
    let _ = desktop.render();

    desktop.push_notification(String::from("Update"), String::from("Toast 1"));
    assert_eq!(desktop.notifications().len(), 1);
    assert_eq!(desktop.notification_inbox().len(), 1);

    let dnd_r = desktop.quick_drawer_item_rect("dnd").unwrap();
    let _ = click_center(&mut desktop, dnd_r);
    assert!(desktop.do_not_disturb());

    desktop.push_notification(String::from("Silent"), String::from("Suppressed toast"));
    assert_eq!(
        desktop.notifications().len(),
        1,
        "DND must suppress floating toasts"
    );
    assert_eq!(
        desktop.notification_inbox().len(),
        2,
        "DND must still record notifications to inbox"
    );

    // Focus Ring + Reduced Motion + Quick Audio controls.
    let ring_was = desktop.a11y_config().focus_ring;
    let ring_r = desktop.quick_drawer_item_rect("focus_ring").unwrap();
    let _ = click_center(&mut desktop, ring_r);
    assert_eq!(desktop.a11y_config().focus_ring, !ring_was);

    let vol_slider = desktop.quick_drawer_item_rect("vol_slider").unwrap();
    let vol_out = click_center(&mut desktop, vol_slider);
    assert!(vol_out.iter().any(|o| matches!(
        o,
        DesktopOutcome::LaunchRequested(s) if s.starts_with("vol_set:")
    )));
    let mute_r = desktop.quick_drawer_item_rect("vol_mute").unwrap();
    let mute_out = click_center(&mut desktop, mute_r);
    assert!(mute_out.contains(&DesktopOutcome::LaunchRequested(String::from("vol_mute"))));

    // Tab 2 (Notifications): list + Clear All + empty state.
    let notif_tab = desktop
        .quick_drawer_tab_rect(QuickDrawerTab::Notifications)
        .unwrap();
    let _ = click_center(&mut desktop, notif_tab);
    let _ = desktop.render();
    let clr_r = desktop.quick_drawer_item_rect("clear_all").unwrap();
    let _ = click_center(&mut desktop, clr_r);
    assert!(desktop.notification_inbox().is_empty());
    assert!(desktop.notifications().is_empty());
    let _ = desktop.render();

    // Closing drawer keeps Corner Mini Performance HUD visible!
    let _ = click_center(&mut desktop, more_btn);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);
    assert_eq!(desktop.quick_drawer_rect(), None);
    let hud_closed = desktop
        .mini_perf_hud_rect()
        .expect("mini perf HUD persists when drawer is closed");
    assert!(hud_closed.right() <= 1280);
    let _ = desktop.render();
}

#[test]
fn mission_control_triggers_live_thumbnails_close_and_drag_to_workspace() {
    let mut desktop = Desktop::new(1280, 800);
    let w1 = desktop
        .open_window(1, String::from("Terminal"), Rect::new(80, 80, 420, 300))
        .unwrap();
    let w2 = desktop
        .open_window(2, String::from("Browser"), Rect::new(540, 80, 460, 320))
        .unwrap();
    let w3 = desktop
        .open_window(3, String::from("Editor"), Rect::new(240, 260, 440, 300))
        .unwrap();
    let emerald = Color::rgb(0x10, 0xB9, 0x81);
    desktop
        .set_window_surface(w1, Surface::new(418, 265, emerald))
        .unwrap();

    // 1. Top Bar HexLogo toggles Mission Control.
    let hex = desktop.top_bar_overview_rect().expect("hex overview btn");
    let _ = click_center(&mut desktop, hex);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::MissionControl);
    let _ = click_center(&mut desktop, hex);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);

    // 2. Super+Tab toggles Mission Control; Super+Arrow does NOT trigger standalone Super tap.
    let _ = press_super_combo(&mut desktop, KEY_RIGHT);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);
    let _ = press_super_combo(&mut desktop, KEY_TAB);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::MissionControl);
    let _ = press_key(&mut desktop, KEY_ESC);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);

    // 3. Standalone Super tap opens Mission Control.
    let _ = press_key(&mut desktop, KEY_LEFTMETA);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::MissionControl);

    // Verify 4 workspace cards & 3 window cards render cleanly and sample live client pixels.
    let mut all_cards = Vec::new();
    for ws in 0..4 {
        all_cards.push((
            "ws",
            desktop.overview_workspace_rect(ws).expect("ws card rect"),
        ));
    }
    for wid in [w1, w2, w3] {
        all_cards.push((
            "win",
            desktop.overview_window_rect(wid).expect("win card rect"),
        ));
    }
    assert_pairwise_disjoint(&all_cards, desktop.work_area(), "MissionControl");
    let w1_card = desktop.overview_window_rect(w1).unwrap();
    let (surf, _) = desktop.render();
    assert_eq!(
        surf.get_pixel(
            w1_card.x + (w1_card.w / 2) as i32,
            w1_card.y + (w1_card.h / 2) as i32
        ),
        Some(emerald),
        "live scaled thumbnail must sample pixels from window's client_surface"
    );

    // 4. Hover & click Forge Capsule `x` close button on w3 -> closes w3 cleanly.
    let close_w3 = desktop.overview_window_close_rect(w3).unwrap();
    let _ = move_abs(&mut desktop, close_w3.x + 4, close_w3.y + 4);
    let _ = desktop.render();
    let close_out = click_center(&mut desktop, close_w3);
    assert!(close_out.contains(&DesktopOutcome::WindowClosed(w3)));
    assert!(desktop.window(w3).is_none());
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::MissionControl);

    // 5. Drag w2 preview card onto Workspace 2 card -> moves w2 to workspace 1!
    let w2_card = desktop.overview_window_rect(w2).unwrap();
    let ws2_card = desktop.overview_workspace_rect(1).unwrap();
    let _ = move_abs(
        &mut desktop,
        w2_card.x + (w2_card.w / 2) as i32,
        w2_card.y + (w2_card.h / 2) as i32,
    );
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    let _ = move_abs(
        &mut desktop,
        ws2_card.x + (ws2_card.w / 2) as i32,
        ws2_card.y + (ws2_card.h / 2) as i32,
    );
    let _ = desktop.render();
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: false,
    });
    assert_eq!(desktop.window(w2).unwrap().workspace, 1);

    // 6. Click Workspace 2 card -> switches active workspace to 1; click w2 -> activates & exits.
    let _ = click_center(&mut desktop, ws2_card);
    assert_eq!(desktop.active_workspace(), 1);
    let w2_on_ws2 = desktop.overview_window_rect(w2).expect("w2 visible on ws2");
    let act_out = click_center(&mut desktop, w2_on_ws2);
    assert!(act_out.contains(&DesktopOutcome::WindowActivated(w2)));
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);
    assert_eq!(desktop.active_window_id(), Some(w2));

    // 7. Re-open and click empty backdrop -> exits Mission Control cleanly.
    let _ = press_key(&mut desktop, KEY_LEFTMETA);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::MissionControl);
    let _ = click_at(&mut desktop, 10, 760);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);
}

#[test]
fn snap_layouts_top_bar_picker_assist_and_shared_divider_paired_resize() {
    let mut desktop = Desktop::new(1280, 800);
    let w1 = desktop
        .open_window(1, String::from("Terminal"), Rect::new(100, 120, 440, 320))
        .unwrap();
    let w2 = desktop
        .open_window(2, String::from("Files"), Rect::new(580, 120, 440, 320))
        .unwrap();
    desktop.activate_window(w1).unwrap();
    let work = desktop.work_area();

    // 1. Top-Edge Snap Bar during titlebar drag + Snap Assist in complementary zone!
    let tb1 = WindowChrome::v5_title_bar_rect(desktop.window(w1).unwrap().bounds, 100);
    let _ = move_abs(&mut desktop, tb1.x + 80, tb1.y + 12);
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    // Drag near top of work area -> Top-Edge Snap Bar appears.
    let _ = move_abs(&mut desktop, 640, work.y + 4);
    assert!(desktop.top_snap_bar_active());
    let left65_slot = desktop
        .top_snap_bar_zone_rect(ExtendedSnapZone::Left65)
        .expect("Left65 slot in top snap bar");
    let _ = move_abs(
        &mut desktop,
        left65_slot.x + (left65_slot.w / 2) as i32,
        left65_slot.y + (left65_slot.h / 2) as i32,
    );
    assert_eq!(desktop.top_snap_bar_hover(), Some(ExtendedSnapZone::Left65));
    let _ = desktop.render();

    // Release -> w1 snaps to Left65 AND Snap Assist opens in Right35 offering w2!
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: false,
    });
    assert!(!desktop.top_snap_bar_active());
    assert_eq!(desktop.window_snap_zone(w1), Some(ExtendedSnapZone::Left65));
    assert_eq!(
        desktop.window(w1).unwrap().bounds,
        desktop.extended_snap_bounds(ExtendedSnapZone::Left65)
    );
    let assist = desktop.snap_assist().expect("Snap Assist opened");
    assert_eq!(assist.target_zone, ExtendedSnapZone::Right35);
    assert!(assist.candidates.contains(&w2));
    let _ = desktop.render();

    // Click w2 candidate inside Snap Assist -> w2 snaps into Right35 with zero gap/overlap!
    let cand_r = desktop
        .snap_assist_candidate_rect(w2)
        .expect("w2 candidate card");
    let _ = click_center(&mut desktop, cand_r);
    assert!(desktop.snap_assist().is_none());
    let b1 = desktop.window(w1).unwrap().bounds;
    let b2 = desktop.window(w2).unwrap().bounds;
    assert_eq!(b2, desktop.extended_snap_bounds(ExtendedSnapZone::Right35));
    assert_eq!(b1.right(), b2.x);
    assert!(b1.intersect(b2).is_none());

    // 2. Right-clicking Maximize Forge Capsule opens anchored Snap Layouts Picker!
    let max_btn = WindowChrome::v5_button_rects(b1, WindowControlsSide::Right, 100)
        .into_iter()
        .find(|&(b, _)| b == ChromeButton::Maximize)
        .unwrap()
        .1;
    let _ = right_click_center(&mut desktop, max_btn);
    assert_eq!(
        desktop.active_overlay(),
        ShellOverlayKind::SnapLayoutsPicker
    );
    let _ = desktop.render();
    let third_l = desktop
        .snap_picker_zone_rect(ExtendedSnapZone::ThirdLeft)
        .expect("ThirdLeft slot");
    let _ = click_center(&mut desktop, third_l);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);
    assert_eq!(
        desktop.window(w1).unwrap().bounds,
        desktop.extended_snap_bounds(ExtendedSnapZone::ThirdLeft)
    );
    assert_eq!(
        desktop.snap_assist().map(|a| a.target_zone),
        Some(ExtendedSnapZone::ThirdCenter)
    );
    let _ = press_key(&mut desktop, KEY_ESC);
    assert!(desktop.snap_assist().is_none());

    // Super+Z opens centered Snap Layouts Picker; Esc dismisses.
    let _ = press_super_combo(&mut desktop, KEY_Z);
    assert_eq!(
        desktop.active_overlay(),
        ShellOverlayKind::SnapLayoutsPicker
    );
    let _ = press_key(&mut desktop, KEY_ESC);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);

    // 3. Shared Divider Paired Resize: horizontal (East & West) + min-width clamp!
    desktop
        .snap_window_extended(w1, ExtendedSnapZone::Left50, false)
        .unwrap();
    desktop
        .snap_window_extended(w2, ExtendedSnapZone::Right50, false)
        .unwrap();
    desktop.activate_window(w1).unwrap();
    let b1 = desktop.window(w1).unwrap().bounds;
    let b2 = desktop.window(w2).unwrap().bounds;
    assert_eq!(b1.right(), b2.x);

    // Grab w1's East edge, drag +120px right -> both resize along shared divider!
    let _ = move_abs(&mut desktop, b1.right() - 2, b1.y + 200);
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    let _ = move_abs(&mut desktop, b1.right() - 2 + 120, b1.y + 200);
    let n1 = desktop.window(w1).unwrap().bounds;
    let n2 = desktop.window(w2).unwrap().bounds;
    assert_eq!(n1.w, b1.w + 120);
    assert_eq!(n2.x, n1.right());
    assert_eq!(n2.w, b2.w - 120);
    assert!(n1.intersect(n2).is_none());

    // Drag past w2's MIN_WINDOW_WIDTH -> clamps both cleanly with zero gap/overlap!
    let _ = move_abs(&mut desktop, 1275, b1.y + 200);
    let c1 = desktop.window(w1).unwrap().bounds;
    let c2 = desktop.window(w2).unwrap().bounds;
    assert_eq!(c2.w, MIN_WINDOW_WIDTH);
    assert_eq!(c1.right(), c2.x);
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: false,
    });

    // Vertical paired resize: TopLeft + BottomLeft along shared horizontal seam!
    desktop
        .snap_window_extended(w1, ExtendedSnapZone::TopLeft, false)
        .unwrap();
    desktop
        .snap_window_extended(w2, ExtendedSnapZone::BottomLeft, false)
        .unwrap();
    desktop.activate_window(w1).unwrap();
    let t1 = desktop.window(w1).unwrap().bounds;
    let t2 = desktop.window(w2).unwrap().bounds;
    assert_eq!(t1.bottom(), t2.y);

    let _ = move_abs(&mut desktop, t1.x + 120, t1.bottom() - 2);
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    let _ = move_abs(&mut desktop, t1.x + 120, t1.bottom() - 2 + 60);
    let v1 = desktop.window(w1).unwrap().bounds;
    let v2 = desktop.window(w2).unwrap().bounds;
    assert_eq!(v1.h, t1.h + 60);
    assert_eq!(v2.y, v1.bottom());
    assert_eq!(v2.h, t2.h - 60);
    assert!(v2.h >= MIN_WINDOW_HEIGHT);
    assert!(v1.intersect(v2).is_none());
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: false,
    });
}

#[test]
fn per_workspace_auto_tiling_master_stack_gaps_and_top_bar_pill() {
    let mut desktop = Desktop::new(1280, 800);
    assert!(!desktop.workspace_tiling_enabled());
    assert_eq!(desktop.top_bar_tiling_pill_rect(), None);

    let work = desktop.work_area();
    let gap = dp(8, 100);
    let w1 = desktop
        .open_window(1, String::from("Terminal"), Rect::new(40, 80, 400, 300))
        .unwrap();

    // Super+T enables auto-tiling on Workspace 0 only!
    let _ = press_super_combo(&mut desktop, KEY_T);
    assert!(desktop.workspace_tiling_enabled());
    let pill = desktop
        .top_bar_tiling_pill_rect()
        .expect("copper [Tiling] pill visible in Top Bar");
    let _ = desktop.render();

    // 1 window: inset 8dp full work area.
    assert_eq!(
        desktop.window(w1).unwrap().bounds,
        Rect::new(
            work.x + gap as i32,
            work.y + gap as i32,
            work.w - gap * 2,
            work.h - gap * 2,
        )
    );

    // 2 windows: 55/45 split with exact 8dp gap.
    let w2 = desktop
        .open_window(2, String::from("Browser"), Rect::new(80, 100, 400, 300))
        .unwrap();
    let b1 = desktop.window(w1).unwrap().bounds;
    let b2 = desktop.window(w2).unwrap().bounds;
    assert_eq!(b2.x - b1.right(), gap as i32);
    assert!(b1.w > b2.w);
    assert_eq!(b1.h, b2.h);

    // 3+ windows: 55% left master + evenly stacked right column with 8dp gaps.
    let w3 = desktop
        .open_window(3, String::from("Files"), Rect::new(100, 120, 400, 300))
        .unwrap();
    let w4 = desktop
        .open_window(4, String::from("Editor"), Rect::new(120, 140, 400, 300))
        .unwrap();
    let m = desktop.window(w1).unwrap().bounds;
    let s1 = desktop.window(w2).unwrap().bounds;
    let s2 = desktop.window(w3).unwrap().bounds;
    let s3 = desktop.window(w4).unwrap().bounds;
    assert_eq!(s1.x - m.right(), gap as i32);
    assert_eq!(s2.y - s1.bottom(), gap as i32);
    assert_eq!(s3.y - s2.bottom(), gap as i32);
    assert_eq!(s3.bottom(), m.bottom());
    assert_pairwise_disjoint(
        &[("m", m), ("s1", s1), ("s2", s2), ("s3", s3)],
        work,
        "Tile4",
    );

    // Minimizing w3 & closing w4 re-tiles remaining windows cleanly.
    desktop.minimize_window(w3).unwrap();
    let s1_after = desktop.window(w2).unwrap().bounds;
    let s3_after = desktop.window(w4).unwrap().bounds;
    assert_eq!(s3_after.y - s1_after.bottom(), gap as i32);
    assert_eq!(s3_after.bottom(), m.bottom());

    desktop.close_window(w4).unwrap();
    assert_eq!(desktop.window(w2).unwrap().bounds.h, m.h);

    // Per-workspace isolation: WS 1 has tiling OFF, switching back restores WS 0 tiling ON.
    assert!(desktop.switch_workspace(1));
    assert!(!desktop.workspace_tiling_enabled());
    assert_eq!(desktop.top_bar_tiling_pill_rect(), None);
    assert!(desktop.switch_workspace(0));
    assert!(desktop.workspace_tiling_enabled());

    // Clicking the copper [Tiling] pill in Top Bar toggles tiling OFF!
    let _ = click_center(&mut desktop, pill);
    assert!(!desktop.workspace_tiling_enabled());
    assert_eq!(desktop.top_bar_tiling_pill_rect(), None);
}

#[test]
fn multi_resolution_bounds_and_rendering_parity_dark_and_light() {
    let cases: &[(u32, u32, u16)] = &[
        (1024, 768, 100),
        (1280, 800, 100),
        (1920, 1080, 100),
        (3840, 2160, 150),
    ];

    for &(w, h, scale) in cases {
        let mut desktop = Desktop::new(w, h);
        desktop.set_scale_pct(scale).unwrap();
        desktop.set_clipboard("alpha");
        desktop.set_clipboard("beta");
        desktop.push_notification(String::from("System"), String::from("Ready"));
        let w1 = desktop
            .open_window(1, String::from("Terminal"), Rect::new(60, 80, 400, 280))
            .unwrap();
        let _w2 = desktop
            .open_window(2, String::from("Files"), Rect::new(480, 80, 400, 280))
            .unwrap();

        let work = desktop.work_area();
        // Verify exact partition invariants for extended snap layouts at every resolution.
        let l50 = desktop.extended_snap_bounds(ExtendedSnapZone::Left50);
        let r50 = desktop.extended_snap_bounds(ExtendedSnapZone::Right50);
        assert_eq!(l50.right(), r50.x);
        assert_eq!(l50.w + r50.w, work.w);

        let l65 = desktop.extended_snap_bounds(ExtendedSnapZone::Left65);
        let r35 = desktop.extended_snap_bounds(ExtendedSnapZone::Right35);
        assert_eq!(l65.right(), r35.x);
        assert_eq!(l65.w + r35.w, work.w);

        let t1 = desktop.extended_snap_bounds(ExtendedSnapZone::ThirdLeft);
        let t2 = desktop.extended_snap_bounds(ExtendedSnapZone::ThirdCenter);
        let t3 = desktop.extended_snap_bounds(ExtendedSnapZone::ThirdRight);
        assert_eq!(t1.right(), t2.x);
        assert_eq!(t2.right(), t3.x);
        assert_eq!(t1.w + t2.w + t3.w, work.w);

        let q1 = desktop.extended_snap_bounds(ExtendedSnapZone::TopLeft);
        let q2 = desktop.extended_snap_bounds(ExtendedSnapZone::TopRight);
        let q3 = desktop.extended_snap_bounds(ExtendedSnapZone::BottomLeft);
        let q4 = desktop.extended_snap_bounds(ExtendedSnapZone::BottomRight);
        assert_pairwise_disjoint(
            &[("tl", q1), ("tr", q2), ("bl", q3), ("br", q4)],
            work,
            "Quadrants",
        );

        // Top Bar with [Tiling] pill enabled remains strictly pairwise disjoint.
        desktop.set_workspace_tiling(true);
        let top_bar = desktop.top_bar_rect().expect("top bar");
        let mut bar_items = vec![
            ("overview", desktop.top_bar_overview_rect().unwrap()),
            ("tiling", desktop.top_bar_tiling_pill_rect().unwrap()),
            ("clock", desktop.top_bar_clock_rect().unwrap()),
        ];
        for ws in 0..4 {
            bar_items.push(("ws", desktop.workspace_dot_rect(ws).unwrap()));
        }
        for idx in 0..6 {
            bar_items.push(("tray", desktop.tray_icon_rect(idx).unwrap()));
        }
        assert_pairwise_disjoint(&bar_items, top_bar, "TopBarWithTiling");
        desktop.set_workspace_tiling(false);

        desktop.set_reduced_motion(true);
        desktop.set_perf_hud_enabled(true);
        let full = Rect::new(0, 0, w, h);

        for theme in [ThemeMode::Dark, ThemeMode::Light] {
            desktop.set_theme(theme);

            // Control Center
            desktop.set_shell_overlay(ShellOverlayKind::ControlCenter);
            let cc = desktop.control_center_rect().unwrap();
            assert!(full.contains_rect(cc));
            let cc_items: Vec<(&str, Rect)> = [
                "network",
                "bluetooth",
                "ssh",
                "theme",
                "vol_mute",
                "vol_slider",
                "keymap",
                "eject_usb",
                "lock",
                "reboot",
                "power",
            ]
            .into_iter()
            .map(|id| (id, desktop.control_center_item_rect(id).unwrap()))
            .collect();
            assert_pairwise_disjoint(&cc_items, cc, "ControlCenter");
            let _ = desktop.render();

            // Quick Access Drawer + Mini Perf HUD
            desktop.set_shell_overlay(ShellOverlayKind::QuickAccessDrawer);
            let dr = desktop.quick_drawer_rect().unwrap();
            let hud = desktop.mini_perf_hud_rect().unwrap();
            assert!(full.contains_rect(dr));
            assert!(full.contains_rect(hud));
            assert!(dr.intersect(hud).is_none());
            for tab in [
                QuickDrawerTab::Performance,
                QuickDrawerTab::AiCow,
                QuickDrawerTab::Notifications,
                QuickDrawerTab::Focus,
            ] {
                desktop.set_drawer_tab(tab);
                let _ = desktop.render();
            }

            // Mission Control
            desktop.set_shell_overlay(ShellOverlayKind::MissionControl);
            let _ = desktop.render();

            // Snap Layouts Picker
            desktop.open_snap_picker(w1, None);
            let sp = desktop.snap_picker_rect().unwrap();
            assert!(work.contains_rect(sp));
            let _ = desktop.render();

            // Clipboard History
            desktop.set_shell_overlay(ShellOverlayKind::ClipboardHistory);
            let cb = desktop.clipboard_popup_rect().unwrap();
            assert!(work.contains_rect(cb));
            let _ = desktop.render();

            desktop.set_shell_overlay(ShellOverlayKind::None);
        }
    }
}

#[test]
fn wifi_tray_renders_three_distinct_states_and_clicks_settings_wifi() {
    let mut desktop = Desktop::new(1280, 800);
    let tray_rect = desktop.tray_icon_rect(1).expect("wifi tray rect");

    let snap = |d: &mut Desktop, net_online: bool, wifi_connected: bool| -> Vec<Color> {
        d.set_shell_telemetry(ShellTelemetry {
            net_online,
            wifi_connected,
            wifi_rssi: if wifi_connected { -50 } else { 0 },
            ..ShellTelemetry::default()
        });
        let _ = d.render();
        let mut pixels = Vec::new();
        for y in tray_rect.y..tray_rect.bottom() {
            for x in tray_rect.x..tray_rect.right() {
                if let Some(c) = d.surface().get_pixel(x, y) {
                    pixels.push(c);
                }
            }
        }
        pixels
    };

    let online_px = snap(&mut desktop, true, true);
    let linked_offline_px = snap(&mut desktop, false, true);
    let disconnected_px = snap(&mut desktop, false, false);
    assert_ne!(
        online_px, linked_offline_px,
        "online green dot must differ from amber linked-offline dot"
    );
    assert_ne!(
        linked_offline_px, disconnected_px,
        "amber linked-offline must differ from muted disconnected"
    );
    assert_ne!(
        online_px, disconnected_px,
        "online must differ from disconnected"
    );

    // Clicking Top Bar Wi-Fi tray icon launches/focuses "settings:wifi".
    let cx = tray_rect.x + tray_rect.w as i32 / 2;
    let cy = tray_rect.y + tray_rect.h as i32 / 2;
    let outcomes = click_at(&mut desktop, cx, cy);
    assert!(
        outcomes
            .iter()
            .any(|o| matches!(o, DesktopOutcome::LaunchRequested(app) if app == "settings:wifi")),
        "expected LaunchRequested(settings:wifi), got {outcomes:?}"
    );
}
