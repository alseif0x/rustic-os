// SPDX-License-Identifier: Apache-2.0
//! Desktop v6 supervisor launch actions: hardware brightness controls (`brightness_up`,
//! `brightness_down`, `brightness_set:<0..100>`) and enhanced VFS PNG screenshot saving
//! (`/home/<user>/Pictures/Screenshots/screenshot-<ticks>.png`).
#![forbid(unsafe_code)]

use alloc::{format, string::String};

/// Minimum display backlight level accepted by `sys.backlight` and compositor dimming (`15%`).
pub(crate) const MIN_BRIGHTNESS_PCT: u64 = 15;
/// Maximum display backlight level (`100%`).
pub(crate) const MAX_BRIGHTNESS_PCT: u64 = 100;
/// Step increment/decrement for hardware `Fn` brightness keys (`10%`).
pub(crate) const BRIGHTNESS_STEP_PCT: u64 = 10;

/// Parsed desktop hardware/screenshot action handled by [`try_handle_desktop_action`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DesktopAction {
    BrightnessUp,
    BrightnessDown,
    BrightnessSet(u64),
    Screenshot,
}

/// Parses a supervisor launch token into a bounded [`DesktopAction`], returning `None` for
/// unrelated app launches.
pub(crate) fn parse_desktop_action(app: &str) -> Option<DesktopAction> {
    match app {
        "brightness_up" => Some(DesktopAction::BrightnessUp),
        "brightness_down" => Some(DesktopAction::BrightnessDown),
        "screenshot" => Some(DesktopAction::Screenshot),
        other => {
            let raw = other.strip_prefix("brightness_set:")?.trim();
            let parsed = raw.parse::<u64>().ok()?;
            Some(DesktopAction::BrightnessSet(
                parsed.clamp(MIN_BRIGHTNESS_PCT, MAX_BRIGHTNESS_PCT),
            ))
        }
    }
}

/// Computes the next clamped display brightness percentage (`15..=100`) from `current` and `action`.
pub(crate) const fn compute_next_brightness(current: u64, action: DesktopAction) -> Option<u64> {
    let raw = match action {
        DesktopAction::BrightnessUp => current.saturating_add(BRIGHTNESS_STEP_PCT),
        DesktopAction::BrightnessDown => current.saturating_sub(BRIGHTNESS_STEP_PCT),
        DesktopAction::BrightnessSet(lvl) => lvl,
        DesktopAction::Screenshot => return None,
    };
    let clamped = if raw < MIN_BRIGHTNESS_PCT {
        MIN_BRIGHTNESS_PCT
    } else if raw > MAX_BRIGHTNESS_PCT {
        MAX_BRIGHTNESS_PCT
    } else {
        raw
    };
    Some(clamped)
}

/// Formats `(pictures_dir, screenshots_dir, png_path)` inside the active user's home directory.
pub(crate) fn format_screenshot_paths(home: &str, ticks: u64) -> (String, String, String) {
    let trimmed = home.trim_end_matches('/');
    let base = if trimmed.is_empty() || !trimmed.starts_with('/') {
        "/home/user"
    } else {
        trimmed
    };
    let pictures_dir = format!("{base}/Pictures");
    let screenshots_dir = format!("{base}/Pictures/Screenshots");
    let png_path = format!("{screenshots_dir}/screenshot-{ticks}.png");
    (pictures_dir, screenshots_dir, png_path)
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use alloc::{string::String, vec, vec::Vec};

    use rustic_sdk::{
        abi::runtime as abi,
        rbus::{CallRequest, Value},
        runtime,
    };

    use super::{
        DesktopAction, compute_next_brightness, format_screenshot_paths, parse_desktop_action,
    };
    use crate::services::{
        DesktopSessionState, RBusStack, VfsStack,
        desktop::{notify_desktop_toast, query_active_session},
        telemetry::publish_power_telemetry,
    };

    fn apply_brightness(
        rbus: &mut RBusStack,
        desktop_session: &mut DesktopSessionState,
        action: DesktopAction,
    ) {
        let current = match action {
            DesktopAction::BrightnessSet(_) => 100,
            _ => rbus
                .client
                .call(&CallRequest {
                    service: String::from("sys"),
                    action: String::from("backlight"),
                    resource: String::from("service:sys"),
                    args: Vec::new(),
                    expected_version: None,
                    idempotency_key: None,
                    confirmed: false,
                })
                .ok()
                .filter(|r| r.status.is_ok())
                .and_then(|r| r.payload.get("backlight_pct").and_then(Value::as_u64))
                .unwrap_or(100),
        };
        let Some(next) = compute_next_brightness(current, action) else {
            return;
        };
        let _ = rbus.client.call(&CallRequest {
            service: String::from("sys"),
            action: String::from("backlight"),
            resource: String::from("service:sys"),
            args: vec![(String::from("level"), Value::U64(next))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        });
        let _ = runtime::control([abi::POWER_CONTROL, 3, next, 0, 0, 0, 0, 0]);
        publish_power_telemetry(rbus, desktop_session, true);
    }

    fn capture_screenshot_to_vfs(vfs: &mut VfsStack, rbus: &mut RBusStack) {
        let (_, home, _) = query_active_session(rbus);
        let (pictures_dir, screenshots_dir, dest_path) =
            format_screenshot_paths(&home, runtime::clock());
        let _ = vfs.client.mkdir(&pictures_dir);
        let _ = vfs.client.mkdir(&screenshots_dir);

        let shot_req = CallRequest {
            service: String::from("ui"),
            action: String::from("screenshot"),
            resource: String::from("service:ui"),
            args: vec![(String::from("path"), Value::Str(dest_path))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        match rbus.client.call(&shot_req) {
            Ok(resp) if resp.status.is_ok() => {}
            _ => notify_desktop_toast(
                rbus,
                "Screenshot Failed",
                "Could not capture desktop screenshot",
            ),
        }
    }

    /// Handles `"brightness_up"`, `"brightness_down"`, `"brightness_set:<0..100>"`, and enhanced
    /// `"screenshot"` launch actions, returning `true` if `app` was handled.
    pub(crate) fn try_handle_desktop_action(
        vfs: &mut VfsStack,
        rbus: &mut RBusStack,
        desktop_session: &mut DesktopSessionState,
        app: &str,
    ) -> bool {
        let Some(action) = parse_desktop_action(app) else {
            return false;
        };
        match action {
            DesktopAction::BrightnessUp
            | DesktopAction::BrightnessDown
            | DesktopAction::BrightnessSet(_) => {
                apply_brightness(rbus, desktop_session, action);
            }
            DesktopAction::Screenshot => {
                capture_screenshot_to_vfs(vfs, rbus);
            }
        }
        true
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub(crate) use guest::try_handle_desktop_action;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_clamps_brightness_and_screenshot_actions() {
        assert_eq!(
            parse_desktop_action("brightness_up"),
            Some(DesktopAction::BrightnessUp)
        );
        assert_eq!(
            parse_desktop_action("brightness_down"),
            Some(DesktopAction::BrightnessDown)
        );
        assert_eq!(
            parse_desktop_action("brightness_set:70"),
            Some(DesktopAction::BrightnessSet(70))
        );
        assert_eq!(
            parse_desktop_action("brightness_set:0"),
            Some(DesktopAction::BrightnessSet(15))
        );
        assert_eq!(
            parse_desktop_action("brightness_set:250"),
            Some(DesktopAction::BrightnessSet(100))
        );
        assert_eq!(parse_desktop_action("brightness_set:abc"), None);
        assert_eq!(
            parse_desktop_action("screenshot"),
            Some(DesktopAction::Screenshot)
        );
        assert_eq!(parse_desktop_action("terminal"), None);

        assert_eq!(
            compute_next_brightness(95, DesktopAction::BrightnessUp),
            Some(100)
        );
        assert_eq!(
            compute_next_brightness(20, DesktopAction::BrightnessDown),
            Some(15)
        );
        assert_eq!(
            compute_next_brightness(50, DesktopAction::BrightnessSet(65)),
            Some(65)
        );
        assert_eq!(compute_next_brightness(50, DesktopAction::Screenshot), None);
    }

    #[test]
    fn formats_user_screenshot_paths_cleanly() {
        let (pic, dir, png) = format_screenshot_paths("/home/alice/", 42_190);
        assert_eq!(pic, "/home/alice/Pictures");
        assert_eq!(dir, "/home/alice/Pictures/Screenshots");
        assert_eq!(png, "/home/alice/Pictures/Screenshots/screenshot-42190.png");

        let (pic2, dir2, png2) = format_screenshot_paths("", 7);
        assert_eq!(pic2, "/home/user/Pictures");
        assert_eq!(dir2, "/home/user/Pictures/Screenshots");
        assert_eq!(png2, "/home/user/Pictures/Screenshots/screenshot-7.png");
    }
}
