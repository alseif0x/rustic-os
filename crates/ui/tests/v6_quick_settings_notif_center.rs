// SPDX-License-Identifier: Apache-2.0
//! Phase 3A-1 Desktop v6 integration tests for GNOME 50-style Quick Settings (`356dp`,
//! brightness/volume sliders, 2×3 pill toggles, utility & footer actions) and Calendar +
//! Notification Center popover on Top Bar clock click.

use rustic_ui::compositor::ThemePack;
use rustic_ui::{
    Desktop, DesktopOutcome, InputEvent, MouseButton, PowerProfile, Rect, ShellConfig,
    ShellLayoutMode, ShellOverlayKind, ThemeMode,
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

#[test]
fn quick_settings_v6_brightness_volume_sliders_and_2x3_pill_toggles() {
    let mut desktop = Desktop::new(1280, 800);
    desktop.set_status_text("18:45");
    desktop.set_tray_telemetry(Some(75), Some((2026, 12, 31)));
    desktop.set_brightness_pct(90);
    desktop.set_wifi_ssid("HomeFiber-5G");
    desktop.set_shell_overlay(ShellOverlayKind::ControlCenter);
    let _ = desktop.render();

    assert_eq!(desktop.wifi_ssid(), "HomeFiber-5G");
    let card = desktop.control_center_rect().expect("quick settings card");
    assert_eq!(card.w, 356, "v6 Quick Settings width must be 356dp");

    // Verify all v6 interactive buttons & sliders exist, fit strictly inside card, and are pairwise disjoint.
    let ids = [
        "brightness_icon",
        "brightness_slider",
        "vol_mute",
        "vol_slider",
        "wifi",
        "bluetooth",
        "power_profile",
        "theme",
        "dnd",
        "screenshot",
        "ssh",
        "keymap",
        "eject_usb",
        "settings",
        "lock",
        "reboot",
        "power",
    ];
    let rects: Vec<(&str, Rect)> = ids
        .iter()
        .map(|&id| {
            let r = desktop
                .control_center_item_rect(id)
                .unwrap_or_else(|| panic!("missing Quick Settings rect for '{id}'"));
            assert!(
                r.x >= card.x
                    && r.y >= card.y
                    && r.right() <= card.right()
                    && r.bottom() <= card.bottom(),
                "item '{id}' ({r:?}) exceeds Quick Settings card ({card:?})"
            );
            (id, r)
        })
        .collect();
    for i in 0..rects.len() {
        for j in (i + 1)..rects.len() {
            let (ia, ra) = rects[i];
            let (ib, rb) = rects[j];
            assert!(
                ra.intersect(rb).is_none(),
                "Quick Settings items '{ia}' ({ra:?}) and '{ib}' ({rb:?}) overlap"
            );
        }
    }

    // 1. Brightness slider click + drag emits brightness_set:<pct> and clamps >= 15%.
    let br = desktop
        .control_center_item_rect("brightness_slider")
        .unwrap();
    let _ = move_abs(&mut desktop, br.x, br.y + (br.h / 2) as i32);
    let press_out = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    assert!(
        press_out.iter().any(|o| matches!(
            o,
            DesktopOutcome::LaunchRequested(s) if s.starts_with("brightness_set:")
        )),
        "brightness slider press must emit brightness_set:<pct>, got {press_out:?}"
    );
    assert_eq!(desktop.brightness_pct(), 15);
    let drag_out = move_abs(
        &mut desktop,
        br.x + ((br.w * 3) / 4) as i32,
        br.y + (br.h / 2) as i32,
    );
    assert!(
        drag_out.iter().any(|o| matches!(
            o,
            DesktopOutcome::LaunchRequested(s) if s.starts_with("brightness_set:")
        )),
        "brightness slider drag must emit brightness_set:<pct>, got {drag_out:?}"
    );
    let dragged_pct = desktop.brightness_pct();
    assert!(
        (65..=90).contains(&dragged_pct),
        "expected dragged brightness ~75%, got {dragged_pct}"
    );
    let _ = desktop.handle_input(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: false,
    });

    // 2. Volume slider & mute icon work cleanly.
    let vol_r = desktop.control_center_item_rect("vol_slider").unwrap();
    let vol_out = click_center(&mut desktop, vol_r);
    assert!(vol_out.iter().any(|o| matches!(
        o,
        DesktopOutcome::LaunchRequested(s) if s.starts_with("vol_set:")
    )));
    let mute_r = desktop.control_center_item_rect("vol_mute").unwrap();
    let mute_out = click_center(&mut desktop, mute_r);
    assert!(mute_out.iter().any(|o| matches!(
        o,
        DesktopOutcome::LaunchRequested(s) if s == "vol_mute"
    )));

    // 3. Power Profile pill cycles Balanced -> Performance -> Powersave -> Balanced.
    let mut tel = desktop.shell_telemetry();
    tel.power_profile = PowerProfile::Balanced;
    desktop.set_shell_telemetry(tel);
    let pwr_r = desktop.control_center_item_rect("power_profile").unwrap();
    let p1 = click_center(&mut desktop, pwr_r);
    assert_eq!(
        desktop.shell_telemetry().power_profile,
        PowerProfile::Performance
    );
    assert!(p1.iter().any(|o| matches!(
        o,
        DesktopOutcome::LaunchRequested(s) if s == "power_mode:performance"
    )));
    let p2 = click_center(&mut desktop, pwr_r);
    assert_eq!(
        desktop.shell_telemetry().power_profile,
        PowerProfile::Powersave
    );
    assert!(p2.iter().any(|o| matches!(
        o,
        DesktopOutcome::LaunchRequested(s) if s == "power_mode:powersave"
    )));
    let p3 = click_center(&mut desktop, pwr_r);
    assert_eq!(
        desktop.shell_telemetry().power_profile,
        PowerProfile::Balanced
    );
    assert!(p3.iter().any(|o| matches!(
        o,
        DesktopOutcome::LaunchRequested(s) if s == "power_mode:balanced"
    )));

    // 4. Wi-Fi, Bluetooth, Theme, DND pills.
    let wifi_r = desktop.control_center_item_rect("wifi").unwrap();
    let wifi_out = click_center(&mut desktop, wifi_r);
    assert!(wifi_out.iter().any(|o| matches!(
        o,
        DesktopOutcome::LaunchRequested(s) if s == "toggle_net"
    )));
    // Wi-Fi closes Quick Settings so Settings Wi-Fi isn't hidden behind the popover.
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);
    desktop.set_shell_overlay(ShellOverlayKind::ControlCenter);
    let bt_r = desktop.control_center_item_rect("bluetooth").unwrap();
    let bt_out = click_center(&mut desktop, bt_r);
    assert!(bt_out.iter().any(|o| matches!(
        o,
        DesktopOutcome::LaunchRequested(s) if s == "toggle_bt"
    )));
    // Bluetooth closes Quick Settings so Settings Bluetooth isn't hidden behind the popover.
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);
    desktop.set_shell_overlay(ShellOverlayKind::ControlCenter);
    let theme_r = desktop.control_center_item_rect("theme").unwrap();
    let theme_out = click_center(&mut desktop, theme_r);
    // Supervisor is the single source of truth for toggle_theme (prevents double-toggle
    // and preserves non-Obsidian dark packs like TokyoNight/Catppuccin/Nord).
    assert_eq!(desktop.theme(), ThemeMode::Dark);
    assert!(theme_out.iter().any(|o| matches!(
        o,
        DesktopOutcome::LaunchRequested(s) if s == "toggle_theme"
    )));
    let dnd_r = desktop.control_center_item_rect("dnd").unwrap();
    assert!(!desktop.do_not_disturb());
    let _ = click_center(&mut desktop, dnd_r);
    assert!(desktop.do_not_disturb());

    // 5. Screenshot closes Quick Settings and emits LaunchRequested("screenshot").
    let shot_r = desktop.control_center_item_rect("screenshot").unwrap();
    let shot_out = click_center(&mut desktop, shot_r);
    assert_eq!(desktop.active_overlay(), ShellOverlayKind::None);
    assert!(shot_out.iter().any(|o| matches!(
        o,
        DesktopOutcome::LaunchRequested(s) if s == "screenshot"
    )));

    // 6. Render Quick Settings cleanly across all 5 ThemePacks & 2x HiDPI without panics.
    for pack in [
        ThemePack::Obsidian,
        ThemePack::Alabaster,
        ThemePack::TokyoNight,
        ThemePack::CatppuccinMocha,
        ThemePack::Nord,
    ] {
        let mut hidpi = Desktop::new_hidpi(2560, 1600, 2);
        hidpi.set_shell_config(ShellConfig {
            theme_pack: pack,
            ..hidpi.shell_config()
        });
        hidpi.set_wifi_ssid("Studio-5G");
        hidpi.set_shell_overlay(ShellOverlayKind::ControlCenter);
        let _ = hidpi.render();
        assert!(hidpi.control_center_rect().is_some());
    }
}

#[test]
fn notification_center_opens_on_clock_click_toggles_dnd_and_clears_inbox() {
    let mut desktop = Desktop::new(1280, 800);
    desktop.set_status_text("23:55");
    desktop.set_tray_telemetry(Some(80), Some((2026, 12, 31)));
    desktop.push_notification(
        String::from("Wi-Fi"),
        String::from("Connected to HomeFiber-5G"),
    );
    desktop.push_notification(
        String::from("Updates"),
        String::from("Slot B verified healthy"),
    );
    assert_eq!(desktop.notification_inbox().len(), 2);
    let _ = desktop.render();

    // Clicking Top Bar clock opens Calendar + Notification Center popover.
    let clk = desktop.clock_rect().expect("top bar clock rect");
    let _ = click_center(&mut desktop, clk);
    let pop = desktop
        .calendar_popup_rect()
        .expect("notification center popover");
    let dnd = desktop
        .notification_center_item_rect("dnd")
        .expect("dnd button in notification center");
    let clear = desktop
        .notification_center_item_rect("clear_all")
        .expect("clear_all button in notification center");
    assert!(dnd.intersect(clear).is_none());
    assert!(dnd.x >= pop.x && clear.right() <= pop.right());
    let _ = desktop.render();

    // Clicking DND toggles Do Not Disturb without closing the popover.
    assert!(!desktop.do_not_disturb());
    let _ = click_center(&mut desktop, dnd);
    assert!(desktop.do_not_disturb());
    assert!(desktop.notification_center_item_rect("dnd").is_some());

    // Clicking Clear All empties the notification inbox cleanly.
    let _ = click_center(&mut desktop, clear);
    assert!(desktop.notification_inbox().is_empty());
    let _ = desktop.render();

    // Narrow fallback and FullTaskbar mode also render cleanly without overlap.
    for (w, h, layout) in [
        (480, 600, ShellLayoutMode::FloatingDock),
        (1280, 800, ShellLayoutMode::FullTaskbar),
    ] {
        let mut d = Desktop::new(w, h);
        d.set_shell_config(ShellConfig {
            layout_mode: layout,
            ..d.shell_config()
        });
        d.set_status_text("09:30");
        d.set_tray_telemetry(Some(60), Some((2027, 1, 1)));
        d.push_notification(String::from("Battery"), String::from("20% remaining"));
        let _ = d.render();
        let c = d.clock_rect().expect("clock rect");
        let _ = click_center(&mut d, c);
        let dnd_r = d.notification_center_item_rect("dnd").expect("dnd");
        let clr_r = d.notification_center_item_rect("clear_all").expect("clear");
        assert!(dnd_r.intersect(clr_r).is_none());
        let _ = d.render();
    }
}
