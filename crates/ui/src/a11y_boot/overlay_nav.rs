// SPDX-License-Identifier: Apache-2.0
//! Static keyboard-navigation focus orders, wrap-around cycling, and screen-reader metadata
//! for the Control Center and Quick Access Drawer shell overlays (`#284`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::compositor::{
    Desktop, DesktopOutcome, QuickDrawerTab, ShellOverlayKind, ShellTelemetry, ThemeMode,
};
use crate::input::{KeyKind, Keymap};

/// Ordered keyboard focus targets inside the v6 Control Center / Quick Settings popover (`#284`).
pub const CONTROL_CENTER_FOCUS_IDS: [&str; 17] = [
    "network",
    "bluetooth",
    "ssh",
    "theme",
    "vol_mute",
    "vol_slider",
    "brightness_icon",
    "brightness_slider",
    "power_profile",
    "dnd",
    "screenshot",
    "keymap",
    "eject_usb",
    "settings",
    "lock",
    "reboot",
    "power",
];

const QD_PERF_FOCUS: &[&str] = &[
    "tab_performance",
    "tab_ai_cow",
    "tab_notifications",
    "tab_focus",
    "power_powersave",
    "power_balanced",
    "power_performance",
    "perf_hud",
];

#[cfg(feature = "ai-ui")]
const QD_AICOW_FOCUS: &[&str] = &[
    "tab_performance",
    "tab_ai_cow",
    "tab_notifications",
    "tab_focus",
    "cow_snapshot",
    "approvals",
    "copilot",
];

#[cfg(not(feature = "ai-ui"))]
const QD_AICOW_FOCUS: &[&str] = &[
    "tab_performance",
    "tab_ai_cow",
    "tab_notifications",
    "tab_focus",
    "cow_snapshot",
    "approvals",
];

const QD_NOTE_FOCUS: &[&str] = &[
    "tab_performance",
    "tab_ai_cow",
    "tab_notifications",
    "tab_focus",
    "clear_all",
];

const QD_FOCUS_FOCUS: &[&str] = &[
    "tab_performance",
    "tab_ai_cow",
    "tab_notifications",
    "tab_focus",
    "dnd",
    "focus_ring",
    "reduced_motion",
    "vol_mute",
    "vol_slider",
];

/// Returns the ordered keyboard focus target IDs for a [`QuickDrawerTab`].
pub const fn quick_drawer_focus_ids_for_tab(tab: QuickDrawerTab) -> &'static [&'static str] {
    match tab {
        QuickDrawerTab::Performance => QD_PERF_FOCUS,
        QuickDrawerTab::AiCow => QD_AICOW_FOCUS,
        QuickDrawerTab::Notifications => QD_NOTE_FOCUS,
        QuickDrawerTab::Focus => QD_FOCUS_FOCUS,
    }
}

/// Computes the next or previous cyclic focus index in `0..len`.
pub const fn cycle_overlay_index(cur: Option<usize>, len: usize, reverse: bool) -> usize {
    if len == 0 {
        return 0;
    }
    match cur {
        Some(i) if i < len => {
            if reverse {
                (i + len - 1) % len
            } else {
                (i + 1) % len
            }
        }
        _ => {
            if reverse {
                len - 1
            } else {
                0
            }
        }
    }
}

/// Pure keyboard navigation transition planned for an active Control Center or Quick Drawer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OverlayKeyAction {
    Ignore,
    Close,
    Focus { idx: usize, id: &'static str },
    StepVolume { delta: i16 },
    StepBrightness { delta: i16 },
    Activate { idx: usize, id: &'static str },
}

/// Plans the keyboard action for `kind` inside a Control Center or Quick Access Drawer overlay.
pub fn plan_overlay_key_step(
    kind: KeyKind,
    shift: bool,
    cur: Option<usize>,
    items: &'static [&'static str],
) -> OverlayKeyAction {
    match kind {
        KeyKind::Escape => OverlayKeyAction::Close,
        KeyKind::Tab if !items.is_empty() => {
            let idx = cycle_overlay_index(cur, items.len(), shift);
            OverlayKeyAction::Focus {
                idx,
                id: items[idx],
            }
        }
        KeyKind::Left | KeyKind::Right
            if cur.and_then(|i| items.get(i).copied()) == Some("vol_slider") =>
        {
            OverlayKeyAction::StepVolume {
                delta: if kind == KeyKind::Right { 10 } else { -10 },
            }
        }
        KeyKind::Left | KeyKind::Right
            if cur.and_then(|i| items.get(i).copied()) == Some("brightness_slider") =>
        {
            OverlayKeyAction::StepBrightness {
                delta: if kind == KeyKind::Right { 10 } else { -10 },
            }
        }
        KeyKind::Enter | KeyKind::Char(' ') => {
            let Some(idx) = cur else {
                return OverlayKeyAction::Ignore;
            };
            let Some(&id) = items.get(idx) else {
                return OverlayKeyAction::Ignore;
            };
            if id == "vol_slider" {
                OverlayKeyAction::StepVolume { delta: 10 }
            } else if id == "brightness_slider" {
                OverlayKeyAction::StepBrightness { delta: 10 }
            } else {
                OverlayKeyAction::Activate { idx, id }
            }
        }
        _ => OverlayKeyAction::Ignore,
    }
}

/// Returns `(role, label, state_value)` for announcing a Control Center control via screen reader.
pub fn control_center_item_sr_meta(
    id: &str,
    t: ShellTelemetry,
    theme: ThemeMode,
    keymap: Keymap,
    volume_pct: u8,
) -> (&'static str, &'static str, String) {
    match id {
        "network" => (
            "button",
            "Control Center Network",
            String::from(if t.net_online { "Online" } else { "Offline" }),
        ),
        "bluetooth" => (
            "button",
            "Control Center Bluetooth",
            String::from(if t.bt_enabled { "On" } else { "Off" }),
        ),
        "ssh" => (
            "button",
            "Control Center SSH",
            String::from(if t.ssh_active { "Active" } else { "Off" }),
        ),
        "theme" => (
            "button",
            "Control Center Theme",
            String::from(theme.as_str()),
        ),
        "vol_mute" => (
            "button",
            "Control Center Mute",
            String::from(if volume_pct == 0 { "Muted" } else { "Unmuted" }),
        ),
        "vol_slider" => ("slider", "Control Center Volume", format!("{volume_pct}%")),
        "brightness_icon" => ("button", "Control Center Brightness Toggle", String::new()),
        "brightness_slider" => ("slider", "Control Center Brightness", String::new()),
        "power_profile" => (
            "button",
            "Control Center Power Profile",
            String::from(t.power_profile.as_str()),
        ),
        "dnd" => ("button", "Control Center Do Not Disturb", String::new()),
        "screenshot" => ("button", "Control Center Screenshot", String::new()),
        "settings" => ("button", "Control Center Settings", String::new()),
        "keymap" => (
            "button",
            "Control Center Keymap",
            String::from(keymap.as_str()),
        ),
        "eject_usb" => ("button", "Control Center Eject USB", String::new()),
        "lock" => ("button", "Control Center Lock", String::new()),
        "reboot" => ("button", "Control Center Reboot", String::new()),
        _ => ("button", "Control Center Power Off", String::new()),
    }
}

/// Returns `(role, human_label)` for announcing a Quick Access Drawer control via screen reader.
pub fn quick_drawer_item_sr_meta(id: &str) -> (&'static str, &'static str) {
    match id {
        "tab_performance" => ("tab", "Quick Drawer Performance Tab"),
        "tab_ai_cow" => ("tab", "Quick Drawer CoW & Guard Tab"),
        "tab_notifications" => ("tab", "Quick Drawer Notifications Tab"),
        "tab_focus" => ("tab", "Quick Drawer Focus & Audio Tab"),
        "power_powersave" => ("button", "Power Profile Powersave"),
        "power_balanced" => ("button", "Power Profile Balanced"),
        "power_performance" => ("button", "Power Profile Performance"),
        "perf_hud" => ("button", "Mini Performance HUD"),
        "cow_snapshot" => ("button", "CoW Snapshot Now"),
        "approvals" => ("button", "Pending Approvals"),
        "copilot" => ("button", "Open AI Copilot"),
        "clear_all" => ("button", "Clear All Notifications"),
        "dnd" => ("button", "Do Not Disturb"),
        "focus_ring" => ("button", "Focus Ring"),
        "reduced_motion" => ("button", "Reduced Motion"),
        "vol_mute" => ("button", "Quick Audio Mute"),
        "vol_slider" => ("slider", "Quick Audio Volume"),
        _ => ("button", "Quick Drawer Control"),
    }
}

fn announce_overlay_focus(desktop: &mut Desktop, is_drawer: bool, id: &str) {
    if !desktop.a11y_config().screen_reader {
        return;
    }
    let (role, lbl, val) = if is_drawer {
        let (r, l) = quick_drawer_item_sr_meta(id);
        (r, l, String::from(desktop.drawer_tab().as_str()))
    } else {
        control_center_item_sr_meta(
            id,
            desktop.shell_telemetry(),
            desktop.theme(),
            desktop.keymap(),
            desktop.tray_volume_pct(),
        )
    };
    let _ = desktop.push_screen_reader_entry(0, 0, role, lbl, "", &val, false);
}

/// Executes a keyboard navigation step (`Tab`, `Shift+Tab`, `Enter`, `Space`, `Left`/`Right`, `Esc`)
/// against an open Control Center or Quick Access Drawer overlay on `desktop`.
pub(crate) fn step_overlay_key(
    desktop: &mut Desktop,
    kind: KeyKind,
    is_drawer: bool,
    items: &'static [&'static str],
    out: &mut Vec<DesktopOutcome>,
) -> bool {
    match plan_overlay_key_step(
        kind,
        desktop.modifiers().shift,
        desktop.overlay_focus_idx(),
        items,
    ) {
        OverlayKeyAction::Ignore => return false,
        OverlayKeyAction::Close => {
            desktop.set_shell_overlay(ShellOverlayKind::None);
            let name = if is_drawer {
                "Quick Access Drawer"
            } else {
                "Control Center"
            };
            if desktop.a11y_config().screen_reader {
                let _ = desktop.push_screen_reader_entry(0, 0, "dialog", name, "", "closed", false);
            }
        }
        OverlayKeyAction::Focus { idx, id } => {
            desktop.set_overlay_focus_idx(Some(idx), true);
            announce_overlay_focus(desktop, is_drawer, id);
        }
        OverlayKeyAction::StepVolume { delta } => {
            desktop.step_volume_keyboard(delta, out);
            announce_overlay_focus(desktop, is_drawer, "vol_slider");
        }
        OverlayKeyAction::StepBrightness { delta } => {
            desktop.step_brightness_keyboard(delta, out);
            announce_overlay_focus(desktop, is_drawer, "brightness_slider");
        }
        OverlayKeyAction::Activate { idx, id } => {
            let rect = if is_drawer {
                desktop.quick_drawer_focus_rect(id)
            } else {
                desktop.control_center_item_rect(id)
            };
            if let Some(r) = rect {
                let (cx, cy) = (r.x + (r.w / 2) as i32, r.y + (r.h / 2) as i32);
                if is_drawer {
                    let _ = desktop.handle_quick_drawer_click(cx, cy, out);
                    if id.starts_with("tab_") {
                        desktop.set_overlay_focus_idx(Some(idx), true);
                    }
                } else {
                    let _ = desktop.handle_control_center_click(cx, cy, out);
                }
            }
            announce_overlay_focus(desktop, is_drawer, id);
        }
    }
    true
}
