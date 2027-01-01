// SPDX-License-Identifier: Apache-2.0
//! Desktop v6 supervisor launch actions: hardware brightness controls (`brightness_up`,
//! `brightness_down`, `brightness_set:<0..100>`), enhanced VFS PNG screenshot saving
//! (`/home/<user>/Pictures/Screenshots/screenshot-<ticks>.png`), and hung-app
//! `force_kill:<pid>` termination with strict system-service protection.
#![forbid(unsafe_code)]

use alloc::{format, string::String, vec, vec::Vec};

use rustic_sdk::rbus::{ActionMask, ConfirmationPolicy, ResourceScope};

/// Minimum display backlight level accepted by `sys.backlight` and compositor dimming (`15%`).
pub(crate) const MIN_BRIGHTNESS_PCT: u64 = 15;
/// Maximum display backlight level (`100%`).
pub(crate) const MAX_BRIGHTNESS_PCT: u64 = 100;
/// Step increment/decrement for hardware `Fn` brightness keys (`10%`).
pub(crate) const BRIGHTNESS_STEP_PCT: u64 = 10;
/// Step increment/decrement for hardware `Fn` volume keys (`5%`, lockstep with compositor OSD).
pub(crate) const VOLUME_STEP_PCT: u64 = 5;
/// Base `service:sys` launch-surface mask (`WRITE | EXEC`).
const LAUNCH_SURFACE_SYS: ActionMask = ActionMask::WRITE.union(ActionMask::EXEC);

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

/// Computes the next volume level (`0..=100`) using `±5%` hardware steps to match compositor OSD.
pub(crate) fn compute_next_volume(cur: u64, app: &str, last_unmuted: &mut u64) -> u64 {
    let next = match app {
        "vol_up" => cur.saturating_add(VOLUME_STEP_PCT).min(100),
        "vol_down" => cur.saturating_sub(VOLUME_STEP_PCT),
        "vol_mute" => {
            if cur == 0 {
                if *last_unmuted > 0 { *last_unmuted } else { 80 }
            } else {
                *last_unmuted = cur;
                0
            }
        }
        _ => {
            if cur >= 75 {
                50
            } else if cur >= 25 {
                0
            } else {
                100
            }
        }
    };
    if next > 0 {
        *last_unmuted = next;
    }
    next
}

/// Normalizes a shell `theme_pack` identifier to its canonical RBus name.
fn canonical_theme_pack(raw: &str) -> &'static str {
    match raw.trim() {
        "alabaster" | "light" => "alabaster",
        "tokyo-night" | "tokyo_night" => "tokyo-night",
        "catppuccin" | "catppuccin-mocha" | "catppuccin_mocha" => "catppuccin",
        "nord" => "nord",
        _ => "obsidian",
    }
}

/// Toggles between Alabaster (Light) and Dark while remembering the last selected dark `ThemePack`
/// (e.g. `tokyo-night`, `catppuccin`, `nord`, `obsidian`).
pub(crate) fn compute_toggle_theme_pack(current_pack: &str, last_dark_pack: &mut String) -> String {
    let current = canonical_theme_pack(current_pack);
    if current == "alabaster" {
        let restored = if last_dark_pack.is_empty() {
            "obsidian"
        } else {
            let candidate = canonical_theme_pack(last_dark_pack);
            if candidate == "alabaster" {
                "obsidian"
            } else {
                candidate
            }
        };
        String::from(restored)
    } else {
        *last_dark_pack = String::from(current);
        String::from("alabaster")
    }
}

/// Clamps kernel `POWER_INFO` `backlight_pct` into `15..=100` (defaulting to `100` when absent).
pub(crate) const fn clamp_telemetry_brightness(has_backlight: bool, raw_pct: u64) -> u64 {
    if !has_backlight && raw_pct == 0 {
        return MAX_BRIGHTNESS_PCT;
    }
    if raw_pct < MIN_BRIGHTNESS_PCT {
        MIN_BRIGHTNESS_PCT
    } else if raw_pct > MAX_BRIGHTNESS_PCT {
        MAX_BRIGHTNESS_PCT
    } else {
        raw_pct
    }
}

/// Formats launch arguments for `/bin/files.elf`, forwarding a validated optional `path=...`.
pub(crate) fn format_files_launch_args(path: Option<&str>) -> String {
    let base = "win_x=120 win_y=64 win_w=620 win_h=440";
    let Some(raw) = path.map(str::trim).filter(|p| !p.is_empty()) else {
        return String::from(base);
    };
    if !raw.starts_with('/')
        || raw.contains("..")
        || raw.chars().any(|c| c.is_whitespace() || c == '"')
    {
        return String::from(base);
    }
    format!("{base} path={raw}")
}

/// Builds scoped RBus capability grants for `/bin/settings.elf`.
pub(crate) fn settings_grants(
    is_admin: bool,
) -> Vec<(ResourceScope, ActionMask, ConfirmationPolicy)> {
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
        ActionMask::READ | ActionMask::WRITE | ActionMask::ADMIN
    } else {
        ActionMask::READ | ActionMask::WRITE
    };
    let pkg_mask = if is_admin {
        ActionMask::READ | ActionMask::WRITE | ActionMask::ADMIN | ActionMask::ROLLBACK
    } else {
        ActionMask::READ
    };
    let ui_mask = ActionMask::READ
        | ActionMask::WRITE
        | ActionMask::CREATE
        | ActionMask::DELETE
        | ActionMask::ADMIN;
    let mut grants = vec![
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
            pkg_mask,
            ConfirmationPolicy::None,
        ),
    ];
    if is_admin {
        grants.push((
            ResourceScope::Workspace(String::from("/etc")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ));
    } else {
        grants.push((
            ResourceScope::Workspace(String::from("/etc/net")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ));
        grants.push((
            ResourceScope::Workspace(String::from("/etc/sys")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ));
    }
    grants
}

/// Builds scoped RBus capability grants for `/bin/browser-tab.elf`.
pub(crate) fn browser_tab_grants(
    user_home: String,
) -> Vec<(ResourceScope, ActionMask, ConfirmationPolicy)> {
    vec![
        (
            ResourceScope::Service(String::from("net")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("js")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("session")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("apps")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::EXEC,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("sys")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::EXEC,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(user_home),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE,
            ConfirmationPolicy::None,
        ),
    ]
}

/// Builds scoped RBus capability grants for `/bin/launcher.elf`.
pub(crate) fn launcher_grants(
    is_admin: bool,
    home: String,
) -> Vec<(ResourceScope, ActionMask, ConfirmationPolicy)> {
    let mut grants = vec![
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ
                | ActionMask::WRITE
                | ActionMask::CREATE
                | ActionMask::DELETE
                | ActionMask::ADMIN,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("session")),
            ActionMask::READ | ActionMask::ADMIN,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("sys")),
            LAUNCH_SURFACE_SYS | ActionMask::ADMIN,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("apps")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
    ];
    if is_admin {
        grants.push((
            ResourceScope::Workspace(String::from("/")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ));
    } else {
        grants.push((
            ResourceScope::Workspace(home),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ));
        grants.push((
            ResourceScope::Workspace(String::from("/apps")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ));
        grants.push((
            ResourceScope::Workspace(String::from("/opt")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ));
    }
    grants
}

/// Builds scoped RBus capability grants for `/bin/files.elf`.
pub(crate) fn files_grants(
    is_admin: bool,
    home: String,
) -> Vec<(ResourceScope, ActionMask, ConfirmationPolicy)> {
    let mut grants = vec![
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("sys")),
            LAUNCH_SURFACE_SYS | ActionMask::ADMIN,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("session")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
    ];
    if is_admin {
        grants.push((
            ResourceScope::Workspace(String::from("/")),
            ActionMask::READ
                | ActionMask::WRITE
                | ActionMask::CREATE
                | ActionMask::DELETE
                | ActionMask::SNAPSHOT
                | ActionMask::ROLLBACK,
            ConfirmationPolicy::None,
        ));
    } else {
        grants.push((
            ResourceScope::Workspace(String::from("/")),
            ActionMask::READ | ActionMask::SNAPSHOT | ActionMask::ROLLBACK,
            ConfirmationPolicy::None,
        ));
        grants.push((
            ResourceScope::Workspace(home),
            ActionMask::READ
                | ActionMask::WRITE
                | ActionMask::CREATE
                | ActionMask::DELETE
                | ActionMask::SNAPSHOT
                | ActionMask::ROLLBACK,
            ConfirmationPolicy::None,
        ));
        grants.push((
            ResourceScope::Workspace(String::from("/mnt/usb")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ));
    }
    grants
}

/// Builds scoped RBus capability grants for `/bin/desktop-term.elf`.
pub(crate) fn terminal_grants(
    is_admin: bool,
    home: String,
) -> Vec<(ResourceScope, ActionMask, ConfirmationPolicy)> {
    let edit_scope = if is_admin { String::from("/") } else { home };
    let net_mask = if is_admin {
        ActionMask::READ | ActionMask::WRITE | ActionMask::ADMIN
    } else {
        ActionMask::READ
    };
    let sys_mask = if is_admin {
        ActionMask::READ | ActionMask::WRITE | ActionMask::EXEC | ActionMask::ADMIN
    } else {
        ActionMask::READ | ActionMask::EXEC
    };
    let ssh_mask = if is_admin {
        ActionMask::READ | ActionMask::WRITE
    } else {
        ActionMask::READ
    };
    vec![
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("pty")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("session")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("net")),
            net_mask,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("sys")),
            sys_mask,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("pkg")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("apps")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("ssh")),
            ssh_mask,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("audio")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::EXEC,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(String::from("/")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Workspace(edit_scope),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
    ]
}

/// Builds scoped RBus capability grants for `/bin/login-gui.elf`.
pub(crate) fn login_gui_grants() -> Vec<(ResourceScope, ActionMask, ConfirmationPolicy)> {
    vec![
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ
                | ActionMask::WRITE
                | ActionMask::CREATE
                | ActionMask::DELETE
                | ActionMask::ADMIN,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("session")),
            ActionMask::READ | ActionMask::WRITE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("sys")),
            ActionMask::READ | ActionMask::ADMIN,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("net")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
    ]
}

/// Builds scoped RBus capability grants for `/bin/editor-gui.elf`.
pub(crate) fn editor_gui_grants(
    is_admin: bool,
    home: String,
) -> Vec<(ResourceScope, ActionMask, ConfirmationPolicy)> {
    let mut grants = vec![
        (
            ResourceScope::Service(String::from("ui")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ConfirmationPolicy::None,
        ),
        (
            ResourceScope::Service(String::from("session")),
            ActionMask::READ,
            ConfirmationPolicy::None,
        ),
    ];
    if is_admin {
        grants.push((
            ResourceScope::Workspace(String::from("/")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::SNAPSHOT,
            ConfirmationPolicy::None,
        ));
    } else {
        grants.push((
            ResourceScope::Workspace(String::from("/")),
            ActionMask::READ | ActionMask::SNAPSHOT,
            ConfirmationPolicy::None,
        ));
        grants.push((
            ResourceScope::Workspace(home),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::SNAPSHOT,
            ConfirmationPolicy::None,
        ));
        grants.push((
            ResourceScope::Workspace(String::from("/mnt/usb")),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE,
            ConfirmationPolicy::None,
        ));
    }
    grants
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use alloc::{format, string::String, vec, vec::Vec};

    use rustic_sdk::{
        abi::runtime as abi,
        rbus::{CallRequest, DEFAULT_BOOT_GEN, SubjectId, Value},
        runtime,
    };

    use super::{
        DesktopAction, ForceKillDecision, compute_next_brightness, compute_toggle_theme_pack,
        decide_force_kill, format_screenshot_paths, parse_desktop_action,
    };
    use crate::services::{
        DesktopSessionState, RBusStack, TrackedJob, VfsStack,
        app_lifecycle::clear_recent_for_job_name,
        desktop::{notify_desktop_toast, query_active_session},
        kill_and_reap,
        launchers::close_windows_for_pid,
        telemetry::{publish_power_telemetry, update_taskbar_status},
    };

    /// Toggles Dark <-> Alabaster via `ui.set_shell_config` while preserving the last dark `ThemePack`.
    pub(crate) fn toggle_theme_preserving_dark_pack(
        rbus: &mut RBusStack,
        desktop_session: &mut DesktopSessionState,
    ) {
        let cur_pack = rbus
            .client
            .call(&CallRequest {
                service: String::from("ui"),
                action: String::from("shell_config"),
                resource: String::from("service:ui"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            })
            .ok()
            .filter(|r| r.status.is_ok())
            .and_then(|r| {
                r.payload
                    .get("theme_pack")
                    .and_then(Value::as_str)
                    .map(String::from)
            })
            .unwrap_or_else(|| {
                rbus.client
                    .call(&CallRequest {
                        service: String::from("session"),
                        action: String::from("status"),
                        resource: String::from("service:session"),
                        args: Vec::new(),
                        expected_version: None,
                        idempotency_key: None,
                        confirmed: false,
                    })
                    .ok()
                    .and_then(|r| {
                        r.payload.get("theme").and_then(Value::as_str).map(|t| {
                            String::from(if t == "light" {
                                "alabaster"
                            } else {
                                "obsidian"
                            })
                        })
                    })
                    .unwrap_or_else(|| String::from("obsidian"))
            });
        let next_pack = compute_toggle_theme_pack(&cur_pack, &mut desktop_session.last_dark_pack);
        let next_mode = if next_pack == "alabaster" {
            "light"
        } else {
            "dark"
        };
        let resp = rbus.client.call(&CallRequest {
            service: String::from("ui"),
            action: String::from("set_shell_config"),
            resource: String::from("service:ui"),
            args: vec![(String::from("theme_pack"), Value::Str(next_pack.clone()))],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        });
        // Ensure theme mode stays synchronized even on brokers where Obsidian leaves light mode active.
        let needs_mode_sync = match resp {
            Ok(r) if r.status.is_ok() => {
                r.payload.get("theme").and_then(Value::as_str) != Some(next_mode)
            }
            _ => true,
        };
        if needs_mode_sync {
            let _ = rbus.client.call(&CallRequest {
                service: String::from("ui"),
                action: String::from("theme"),
                resource: String::from("service:ui"),
                args: vec![(String::from("mode"), Value::Str(String::from(next_mode)))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            });
        }
        update_taskbar_status(rbus, desktop_session, true);
    }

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
pub(crate) use guest::{toggle_theme_preserving_dark_pack, try_handle_desktop_action};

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

    fn find_service_mask(
        grants: &[(ResourceScope, ActionMask, ConfirmationPolicy)],
        svc: &str,
    ) -> ActionMask {
        grants
            .iter()
            .filter(|(s, _, _)| matches!(s, ResourceScope::Service(name) if name == svc))
            .fold(ActionMask::from_bits(0).unwrap(), |acc, (_, m, _)| acc | *m)
    }

    fn find_workspace_mask(
        grants: &[(ResourceScope, ActionMask, ConfirmationPolicy)],
        path: &str,
    ) -> ActionMask {
        grants
            .iter()
            .filter(|(s, _, _)| matches!(s, ResourceScope::Workspace(p) if p == path))
            .fold(ActionMask::from_bits(0).unwrap(), |acc, (_, m, _)| acc | *m)
    }

    #[test]
    fn rbus_grants_cover_all_required_app_capabilities() {
        // 1. browser-tab: Firefox handoff (service:apps READ|EXEC) & Open in Files (service:sys READ|WRITE|EXEC).
        let bt = browser_tab_grants(String::from("/home/alice"));
        assert!(find_service_mask(&bt, "apps").contains(ActionMask::READ | ActionMask::EXEC));
        assert!(
            find_service_mask(&bt, "sys")
                .contains(ActionMask::READ | ActionMask::WRITE | ActionMask::EXEC)
        );

        // 2. launcher: ui ADMIN (theme/screenshot), sys WRITE|EXEC|ADMIN (reboot/poweroff), session READ|ADMIN (lock).
        let ln = launcher_grants(false, String::from("/home/alice"));
        assert!(find_service_mask(&ln, "ui").contains(ActionMask::ADMIN));
        assert!(
            find_service_mask(&ln, "sys")
                .contains(ActionMask::WRITE | ActionMask::EXEC | ActionMask::ADMIN)
        );
        assert!(find_service_mask(&ln, "session").contains(ActionMask::READ | ActionMask::ADMIN));

        // 3. settings: sys WRITE, pkg ROLLBACK, /etc WRITE, non-admin ui ADMIN.
        let st_admin = settings_grants(true);
        assert!(
            find_service_mask(&st_admin, "sys")
                .contains(ActionMask::READ | ActionMask::WRITE | ActionMask::ADMIN)
        );
        assert!(find_service_mask(&st_admin, "pkg").contains(
            ActionMask::READ | ActionMask::WRITE | ActionMask::ADMIN | ActionMask::ROLLBACK
        ));
        assert!(
            find_workspace_mask(&st_admin, "/etc").contains(ActionMask::READ | ActionMask::WRITE)
        );
        let st_user = settings_grants(false);
        assert!(find_service_mask(&st_user, "ui").contains(ActionMask::ADMIN));
        assert!(find_service_mask(&st_user, "sys").contains(ActionMask::READ | ActionMask::WRITE));
        assert!(
            find_workspace_mask(&st_user, "/etc/net")
                .contains(ActionMask::READ | ActionMask::WRITE)
        );

        // 4. files: sys ADMIN (eject_usb) and non-admin "/" snapshot/rollback rights.
        let fl_user = files_grants(false, String::from("/home/alice"));
        assert!(
            find_service_mask(&fl_user, "sys")
                .contains(ActionMask::WRITE | ActionMask::EXEC | ActionMask::ADMIN)
        );
        assert!(
            find_workspace_mask(&fl_user, "/")
                .contains(ActionMask::READ | ActionMask::SNAPSHOT | ActionMask::ROLLBACK)
        );

        // 5. desktop-term: audio READ|WRITE|EXEC, sys EXEC|ADMIN, net ADMIN (for admin).
        let tm_admin = terminal_grants(true, String::from("/home/alice"));
        assert!(
            find_service_mask(&tm_admin, "audio")
                .contains(ActionMask::READ | ActionMask::WRITE | ActionMask::EXEC)
        );
        assert!(
            find_service_mask(&tm_admin, "sys").contains(
                ActionMask::READ | ActionMask::WRITE | ActionMask::EXEC | ActionMask::ADMIN
            )
        );
        assert!(find_service_mask(&tm_admin, "net").contains(ActionMask::ADMIN));

        // 6. login-gui: service:net READ for real Wi-Fi SSID status pill.
        let lg = login_gui_grants();
        assert!(find_service_mask(&lg, "net").contains(ActionMask::READ));

        // 7. editor-gui: non-admin "/" READ|SNAPSHOT for Snapshot toolbar button.
        let ed_user = editor_gui_grants(false, String::from("/home/alice"));
        assert!(
            find_workspace_mask(&ed_user, "/").contains(ActionMask::READ | ActionMask::SNAPSHOT)
        );
    }

    #[test]
    fn volume_steps_5pct_theme_toggle_preserves_dark_pack_and_files_path_forwards() {
        let mut last_unmuted = 80;
        assert_eq!(compute_next_volume(80, "vol_up", &mut last_unmuted), 85);
        assert_eq!(compute_next_volume(85, "vol_down", &mut last_unmuted), 80);
        assert_eq!(compute_next_volume(80, "vol_mute", &mut last_unmuted), 0);
        assert_eq!(compute_next_volume(0, "vol_mute", &mut last_unmuted), 80);

        let mut last_dark = String::new();
        assert_eq!(
            compute_toggle_theme_pack("tokyo-night", &mut last_dark),
            "alabaster"
        );
        assert_eq!(last_dark, "tokyo-night");
        assert_eq!(
            compute_toggle_theme_pack("alabaster", &mut last_dark),
            "tokyo-night"
        );
        assert_eq!(
            compute_toggle_theme_pack("nord", &mut last_dark),
            "alabaster"
        );
        assert_eq!(
            compute_toggle_theme_pack("alabaster", &mut last_dark),
            "nord"
        );

        assert_eq!(
            format_files_launch_args(Some("/home/user/Downloads")),
            "win_x=120 win_y=64 win_w=620 win_h=440 path=/home/user/Downloads"
        );
        assert_eq!(
            format_files_launch_args(Some("../escape")),
            "win_x=120 win_y=64 win_w=620 win_h=440"
        );
        assert_eq!(clamp_telemetry_brightness(false, 0), 100);
        assert_eq!(clamp_telemetry_brightness(true, 5), 15);
        assert_eq!(clamp_telemetry_brightness(true, 72), 72);
    }
}
