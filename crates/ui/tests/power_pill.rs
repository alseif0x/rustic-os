// SPDX-License-Identifier: Apache-2.0
//! Host tests for the M60 taskbar ACPI Power/Battery + Thermal pill indicator.

use rustic_ui::{Color, Desktop, PowerStatus};

#[test]
fn power_status_word_codec_round_trips_and_clamps() {
    assert_eq!(PowerStatus::unpack_u64(0), None);
    let ac = PowerStatus {
        ac_online: true,
        battery_present: false,
        battery_pct: 100,
        temp_deci_c: 380,
    };
    assert_eq!(PowerStatus::unpack_u64(ac.pack_u64()), Some(ac));

    let bat = PowerStatus {
        ac_online: false,
        battery_present: true,
        battery_pct: 42,
        temp_deci_c: 515,
    };
    assert_eq!(PowerStatus::unpack_u64(bat.pack_u64()), Some(bat));

    // Oversized percent/temperature values are clamped cleanly.
    let clamped = PowerStatus {
        ac_online: true,
        battery_present: true,
        battery_pct: 250,
        temp_deci_c: 9999,
    };
    let unpacked = PowerStatus::unpack_u64(clamped.pack_u64()).unwrap();
    assert_eq!(unpacked.battery_pct, 100);
    assert_eq!(unpacked.temp_deci_c, 2000);
}

#[test]
fn taskbar_renders_power_pill_with_distinct_colors_and_no_overlap() {
    let mut desktop = Desktop::new(1280, 800);
    assert_eq!(desktop.power_pill_rect(), None);

    let ac = PowerStatus {
        ac_online: true,
        battery_present: false,
        battery_pct: 100,
        temp_deci_c: 380,
    };
    desktop.set_status_text("rustic | US | V80 | V:LCK | 12:34");
    desktop.set_power_status(Some(ac));
    desktop.render();

    let pill = desktop
        .power_pill_rect()
        .expect("battery tray icon visible on 1280x800");
    assert_eq!(Some(pill), desktop.tray_icon_rect(3));
    let ws3 = desktop
        .workspace_dot_rect(3)
        .expect("workspace 3 dot visible");
    let clock = desktop.top_bar_clock_rect().expect("top bar clock visible");
    assert!(
        ws3.right() < clock.x && clock.right() < pill.x,
        "battery tray icon must sit cleanly right of workspace dots and center clock"
    );

    let emerald = Color::rgb(0x22, 0xC5, 0x5E);
    let crimson = Color::rgb(0xEF, 0x44, 0x44);

    let mut distinct = std::collections::BTreeSet::new();
    let mut has_emerald = false;
    for y in pill.y..pill.bottom() {
        for x in pill.x..pill.right() {
            if let Some(c) = desktop.surface().get_pixel(x, y) {
                distinct.insert(c.to_argb_u32());
                if c == emerald {
                    has_emerald = true;
                }
            }
        }
    }
    assert!(
        distinct.len() >= 3,
        "expected crisp vector battery icon + charge fill"
    );
    assert!(has_emerald, "expected emerald charge fill on AC 100%");

    // Low battery switches fill color to crimson red.
    desktop.set_power_status(Some(PowerStatus {
        ac_online: false,
        battery_present: true,
        battery_pct: 15,
        temp_deci_c: 490,
    }));
    desktop.render();
    let mut has_red = false;
    for y in pill.y..pill.bottom() {
        for x in pill.x..pill.right() {
            if desktop.surface().get_pixel(x, y) == Some(crimson) {
                has_red = true;
            }
        }
    }
    assert!(has_red, "expected crimson red fill on low battery (< 20%)");
}
