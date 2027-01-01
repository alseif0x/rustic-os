// SPDX-License-Identifier: Apache-2.0
//! Desktop v6 supervisor launch actions: hardware brightness controls (`brightness_up`,
//! `brightness_down`, `brightness_set:<0..100>`), enhanced VFS PNG screenshot saving
//! (`/home/<user>/Pictures/Screenshots/screenshot-<ticks>.png`), and hung-app
//! `force_kill:<pid>` termination with strict system-service protection.
#![forbid(unsafe_code)]

use alloc::{format, string::String};

/// Minimum display backlight level accepted by `sys.backlight` and compositor dimming (`15%`).
pub(crate) const MIN_BRIGHTNESS_PCT: u64 = 15;
/// Maximum display backlight level (`100%`).
pub(crate) const MAX_BRIGHTNESS_PCT: u64 = 100;
/// Step increment/decrement for hardware `Fn` brightness keys (`10%`).
pub(crate) const BRIGHTNESS_STEP_PCT: u64 = 10;

/// Critical infrastructure / `Role::System` service names that `force_kill:<pid>` MUST NEVER kill.
pub(crate) const PROTECTED_SYSTEM_JOBS: &[&str] = &[
    "supervisor",
    "init",
    "kernel",
    "shell",
    "nvme-drv",
    "ahci-drv",
    "virtio-blk-drv",
    "ramdisk-drv",
    "vfs-srv",
    "rbus-broker",
    "compositor",
    "virtio-gpu-drv",
    "virtio-input-drv",
    "ps2-input-drv",
    "i2c-hid-drv",
    "xhci-drv",
    "net-srv",
    "virtio-net-drv",
    "e1000-drv",
    "rtl8139-drv",
    "iwlwifi-drv",
    "virtio-rng-drv",
    "driver-vm-srv",
    "app-vm-srv",
    "virtio-vsock-drv",
    "mcp-adapter",
    "llm-bridge",
    "hda-drv",
    "virtio-snd-drv",
    "sshd",
    "login-gui",
];

/// Parsed desktop hardware/screenshot/hung-app action handled by [`try_handle_desktop_action`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DesktopAction {
    BrightnessUp,
    BrightnessDown,
    BrightnessSet(u64),
    Screenshot,
    ForceKill(u64),
}

/// Pure policy decision for a hung-app `force_kill:<pid>` request against tracked jobs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ForceKillDecision {
    /// Safe to terminate tracked user GUI job at index `idx` with display name `name`.
    Allow { idx: usize, name: String },
    /// Refused because `name` is a protected system/infrastructure job or non-auto-reap daemon.
    RefusedProtected { name: String },
    /// No tracked user job matched `pid` (already exited or belongs to a core service outside `jobs`).
    NotFound,
}

/// Parses a supervisor launch token into a bounded [`DesktopAction`], returning `None` for
/// unrelated app launches.
pub(crate) fn parse_desktop_action(app: &str) -> Option<DesktopAction> {
    match app {
        "brightness_up" => Some(DesktopAction::BrightnessUp),
        "brightness_down" => Some(DesktopAction::BrightnessDown),
        "screenshot" => Some(DesktopAction::Screenshot),
        other => {
            if let Some(raw) = other.strip_prefix("brightness_set:") {
                let parsed = raw.trim().parse::<u64>().ok()?;
                return Some(DesktopAction::BrightnessSet(
                    parsed.clamp(MIN_BRIGHTNESS_PCT, MAX_BRIGHTNESS_PCT),
                ));
            }
            if let Some(raw) = other.strip_prefix("force_kill:") {
                let parsed = raw.trim().parse::<u64>().ok()?;
                return (parsed > 0).then_some(DesktopAction::ForceKill(parsed));
            }
            None
        }
    }
}

/// Returns `true` when `name` refers to a protected core system service or driver daemon.
pub(crate) fn is_protected_system_job(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return true;
    }
    let clean = trimmed
        .strip_suffix(".elf")
        .or_else(|| trimmed.strip_suffix(".ELF"))
        .unwrap_or(trimmed);
    if PROTECTED_SYSTEM_JOBS
        .iter()
        .any(|p| clean.eq_ignore_ascii_case(p))
    {
        return true;
    }
    let bytes = clean.as_bytes();
    let ends_ci = |suffix: &[u8]| {
        bytes.len() >= suffix.len()
            && bytes[bytes.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
    };
    ends_ci(b"-drv") || ends_ci(b"-srv") || ends_ci(b"-broker")
}

/// Evaluates whether `force_kill:<pid>` may terminate a tracked job from `jobs` (`(pid, auto_reap, name)`).
pub(crate) fn decide_force_kill(pid: u64, jobs: &[(u64, bool, &str)]) -> ForceKillDecision {
    if pid == 0 {
        return ForceKillDecision::NotFound;
    }
    let Some((idx, &(_, auto_reap, name))) =
        jobs.iter().enumerate().find(|&(_, &(p, _, _))| p == pid)
    else {
        return ForceKillDecision::NotFound;
    };
    if !auto_reap || is_protected_system_job(name) {
        ForceKillDecision::RefusedProtected {
            name: String::from(name),
        }
    } else {
        ForceKillDecision::Allow {
            idx,
            name: String::from(name),
        }
    }
}

/// Computes the next clamped display brightness percentage (`15..=100`) from `current` and `action`.
pub(crate) const fn compute_next_brightness(current: u64, action: DesktopAction) -> Option<u64> {
    let raw = match action {
        DesktopAction::BrightnessUp => current.saturating_add(BRIGHTNESS_STEP_PCT),
        DesktopAction::BrightnessDown => current.saturating_sub(BRIGHTNESS_STEP_PCT),
        DesktopAction::BrightnessSet(lvl) => lvl,
        DesktopAction::Screenshot | DesktopAction::ForceKill(_) => return None,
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
    use alloc::{format, string::String, vec, vec::Vec};

    use rustic_sdk::{
        abi::runtime as abi,
        rbus::{
            ActionMask, CallRequest, ConfirmationPolicy, DEFAULT_BOOT_GEN, ResourceScope,
            SubjectId, Value,
        },
        runtime,
    };

    /// Builds scoped RBus capability grants for `/bin/settings.elf` including v6 System Updates
    /// (`service:pkg`) and Microphone Capture test (`service:audio_capture`).
    pub(crate) fn settings_grants(
        is_admin: bool,
    ) -> [(ResourceScope, ActionMask, ConfirmationPolicy); 10] {
        let session_mask = if is_admin {
            ActionMask::READ | ActionMask::WRITE | ActionMask::ADMIN
        } else {
            ActionMask::READ | ActionMask::WRITE
        };
        let rw_admin = if is_admin {
            ActionMask::READ | ActionMask::WRITE | ActionMask::ADMIN
        } else {
            ActionMask::READ
        };
        let ssh_mask = if is_admin {
            ActionMask::READ | ActionMask::WRITE
        } else {
            ActionMask::READ
        };
        let sys_mask = if is_admin {
            ActionMask::READ | ActionMask::ADMIN
        } else {
            ActionMask::READ
        };
        let ui_base =
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE;
        let ui_mask = if is_admin {
            ui_base | ActionMask::ADMIN
        } else {
            ui_base
        };
        [
            (
                ResourceScope::Service(String::from("ui")),
                ui_mask,
                ConfirmationPolicy::None,
            ),
            (
                ResourceScope::Service(String::from("audio")),
                ActionMask::READ | ActionMask::WRITE,
                ConfirmationPolicy::None,
            ),
            (
                ResourceScope::Service(String::from("audio_capture")),
                ActionMask::READ | ActionMask::WRITE,
                ConfirmationPolicy::None,
            ),
            (
                ResourceScope::Workspace(String::from("/vault")),
                ActionMask::READ | ActionMask::WRITE,
                ConfirmationPolicy::None,
            ),
            (
                ResourceScope::Service(String::from("session")),
                session_mask,
                ConfirmationPolicy::None,
            ),
            (
                ResourceScope::Service(String::from("sys")),
                sys_mask,
                ConfirmationPolicy::None,
            ),
            (
                ResourceScope::Service(String::from("net")),
                rw_admin,
                ConfirmationPolicy::None,
            ),
            (
                ResourceScope::Service(String::from("ssh")),
                ssh_mask,
                ConfirmationPolicy::None,
            ),
            (
                ResourceScope::Service(String::from("apps")),
                rw_admin,
                ConfirmationPolicy::None,
            ),
            (
                ResourceScope::Service(String::from("pkg")),
                rw_admin,
                ConfirmationPolicy::None,
            ),
        ]
    }

    use super::{
        DesktopAction, ForceKillDecision, compute_next_brightness, decide_force_kill,
        format_screenshot_paths, parse_desktop_action,
    };
    use crate::services::{
        DesktopSessionState, RBusStack, TrackedJob, VfsStack,
        app_lifecycle::clear_recent_for_job_name,
        desktop::{notify_desktop_toast, query_active_session},
        kill_and_reap,
        launchers::close_windows_for_pid,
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

    fn force_kill_user_job(
        rbus: &mut RBusStack,
        jobs: &mut Vec<TrackedJob>,
        desktop_session: &mut DesktopSessionState,
        pid: u64,
    ) {
        let decision = {
            let snapshot: Vec<(u64, bool, &str)> = jobs
                .iter()
                .map(|j| (j.pid, j.auto_reap, j.name.as_str()))
                .collect();
            decide_force_kill(pid, &snapshot)
        };
        match decision {
            ForceKillDecision::Allow { idx, name } => {
                close_windows_for_pid(rbus, pid);
                kill_and_reap(pid);
                close_windows_for_pid(rbus, pid);
                let _ = rbus
                    .client
                    .revoke_subject(SubjectId::new(DEFAULT_BOOT_GEN, pid));
                let removed = jobs.swap_remove(idx);
                if desktop_session.launcher_pid == Some(pid) {
                    desktop_session.launcher_pid = None;
                }
                if desktop_session.login_gui_pid == Some(pid) {
                    desktop_session.login_gui_pid = None;
                }
                clear_recent_for_job_name(&mut desktop_session.recent_launches, &removed.name);
                notify_desktop_toast(rbus, "Force Closed", &format!("Force closed {name}"));
            }
            ForceKillDecision::RefusedProtected { name } => {
                notify_desktop_toast(
                    rbus,
                    "Protected Service",
                    &format!("Cannot force close system service {name}"),
                );
            }
            ForceKillDecision::NotFound => {}
        }
    }

    /// Handles `"brightness_up"`, `"brightness_down"`, `"brightness_set:<0..100>"`, enhanced
    /// `"screenshot"`, and `"force_kill:<pid>"` launch actions, returning `true` if `app` was handled.
    pub(crate) fn try_handle_desktop_action(
        vfs: &mut VfsStack,
        rbus: &mut RBusStack,
        jobs: &mut Vec<TrackedJob>,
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
            DesktopAction::ForceKill(pid) => {
                force_kill_user_job(rbus, jobs, desktop_session, pid);
            }
        }
        true
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub(crate) use guest::{settings_grants, try_handle_desktop_action};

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

    #[test]
    fn parses_force_kill_and_refuses_all_protected_system_jobs() {
        assert_eq!(
            parse_desktop_action("force_kill:42"),
            Some(DesktopAction::ForceKill(42))
        );
        assert_eq!(parse_desktop_action("force_kill:0"), None);
        assert_eq!(parse_desktop_action("force_kill:-5"), None);
        assert_eq!(parse_desktop_action("force_kill:abc"), None);
        assert_eq!(
            compute_next_brightness(50, DesktopAction::ForceKill(42)),
            None
        );

        let protected_names = [
            "supervisor",
            "nvme-drv",
            "vfs-srv",
            "rbus-broker",
            "compositor",
            "net-srv",
            "driver-vm-srv",
            "sshd",
            "login-gui",
            "custom-drv.elf",
            "storage-srv",
            "",
        ];
        for name in protected_names {
            assert!(
                is_protected_system_job(name),
                "expected '{name}' to be protected from force_kill"
            );
        }
        for app in [
            "files",
            "editor-gui",
            "desktop-term",
            "store",
            "browser-tab",
        ] {
            assert!(
                !is_protected_system_job(app),
                "user GUI app '{app}' must be force-closable"
            );
        }

        let jobs = [
            (10u64, true, "files"),
            (11, true, "sshd"),
            (12, false, "editor-gui"),
            (13, true, "compositor"),
            (14, true, "nvme-drv"),
            (15, true, "vfs-srv"),
            (16, true, "rbus-broker"),
            (17, true, "net-srv"),
            (18, true, "driver-vm-srv"),
            (19, true, "supervisor"),
            (20, true, "desktop-term"),
        ];
        assert_eq!(
            decide_force_kill(10, &jobs),
            ForceKillDecision::Allow {
                idx: 0,
                name: String::from("files")
            }
        );
        assert_eq!(
            decide_force_kill(20, &jobs),
            ForceKillDecision::Allow {
                idx: 10,
                name: String::from("desktop-term")
            }
        );
        for (pid, expected_name) in [
            (11, "sshd"),
            (12, "editor-gui"),
            (13, "compositor"),
            (14, "nvme-drv"),
            (15, "vfs-srv"),
            (16, "rbus-broker"),
            (17, "net-srv"),
            (18, "driver-vm-srv"),
            (19, "supervisor"),
        ] {
            assert_eq!(
                decide_force_kill(pid, &jobs),
                ForceKillDecision::RefusedProtected {
                    name: String::from(expected_name)
                },
                "pid {pid} ({expected_name}) must be refused"
            );
        }
        assert_eq!(decide_force_kill(0, &jobs), ForceKillDecision::NotFound);
        assert_eq!(decide_force_kill(999, &jobs), ForceKillDecision::NotFound);
    }
}
