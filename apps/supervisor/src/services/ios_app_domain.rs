// SPDX-License-Identifier: Apache-2.0
//! Least-privilege Ring-3 iOS Compatibility (touchHLE + Darling simulator) App-Domain VM
//! (`/bin/app-vm-srv.elf`, `domain=ios`) lifecycle management and `.ipa` launch routing (`M111`).
#![forbid(unsafe_code)]

use alloc::{string::String, vec, vec::Vec};

use rustic_sdk::rbus::{ActionMask, CallRequest, ConfirmationPolicy, ResourceScope, Value};

use super::app_domain::{app_vm_srv_grants_for_bundle, is_safe_launch_path_arg};

/// Tracked job name recorded for the managed iOS Compatibility App-Domain VMM.
pub(crate) const IOS_APP_VM_JOB_NAME: &str = "ios-app-vm-srv";
/// Offline iOS Compatibility App-Domain guest kernel bundle path.
pub(crate) const IOS_APP_BUNDLE_BZIMAGE: &str = "/var/pkg/ios-domain/bzImage";
/// Read-only RBus workspace scope granting iOS `app-vm-srv` access to its bundle directory.
pub(crate) const IOS_APP_DOMAIN_BUNDLE_SCOPE: &str = "/var/pkg/ios-domain";
/// Maximum length of an isolated iOS compatibility prefix name (`[a-z0-9._-]{1,48}`).
pub(crate) const MAX_IOS_PREFIX_LEN: usize = 48;
/// Fallback prefix when an `.ipa` filename stem yields no valid prefix characters.
const DEFAULT_IOS_PREFIX: &str = "ios-app";

fn has_nonempty_stem_extension(path: &str, ext: &str) -> bool {
    let base = path.trim().rsplit(['/', '\\']).next().unwrap_or("");
    base.len() > ext.len()
        && base
            .get(base.len() - ext.len()..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(ext))
}

/// Returns `true` when `path` targets an iOS `.ipa` application archive
/// (case-insensitively) with a non-empty filename stem.
pub(crate) fn is_ios_package_path(path: &str) -> bool {
    has_nonempty_stem_extension(path, ".ipa")
}

fn extract_ios_stem(path: &str) -> &str {
    let base = path
        .trim()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(path)
        .trim();
    let ext = ".ipa";
    if base.len() > ext.len()
        && base
            .get(base.len() - ext.len()..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(ext))
    {
        return &base[..base.len() - ext.len()];
    }
    base
}

fn is_valid_ios_prefix(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_IOS_PREFIX_LEN
        && bytes[0] != b'.'
        && bytes[0] != b'-'
        && !raw.contains("..")
        && bytes.iter().all(|&b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// Derives a strictly sanitized isolated iOS prefix identifier (`[a-z0-9._-]{1,48}`,
/// no leading `.` or `-`, no `..`, fallback `"ios-app"`) from an `.ipa` path.
pub(crate) fn derive_ios_prefix_from_path(path: &str) -> String {
    let stem = extract_ios_stem(path);
    let mut out = String::new();
    let mut last_sep = false;
    for b in stem.bytes() {
        if out.len() >= MAX_IOS_PREFIX_LEN {
            break;
        }
        if b.is_ascii_alphanumeric() {
            out.push(b.to_ascii_lowercase() as char);
            last_sep = false;
        } else if b == b'_' {
            if !out.is_empty() {
                out.push('_');
                last_sep = false;
            }
        } else if b == b'.' {
            if !out.is_empty() && !out.ends_with('.') && !last_sep {
                out.push('.');
                last_sep = false;
            }
        } else if !out.is_empty() && !last_sep {
            out.push('-');
            last_sep = true;
        }
    }
    while out.ends_with(['-', '_', '.']) {
        out.pop();
    }
    if is_valid_ios_prefix(&out) {
        out
    } else {
        String::from(DEFAULT_IOS_PREFIX)
    }
}

/// Builds the explicit least-privilege `ADR-0002` RBus grants issued to the iOS Compatibility
/// `/bin/app-vm-srv.elf` instance (scoped to `/home/<user>` and `/var/pkg/ios-domain`,
/// NEVER granting `/vault`, `net`, `sys`, `keyring`, or `allow_device`).
pub(crate) fn ios_app_vm_srv_grants(
    user_home: &str,
) -> Vec<(ResourceScope, ActionMask, ConfirmationPolicy)> {
    app_vm_srv_grants_for_bundle(user_home, IOS_APP_DOMAIN_BUNDLE_SCOPE)
}

/// Builds an `apps.launch` RBus request targeting the iOS Compatibility App-Domain for an `.ipa`
/// archive inside its own isolated per-app iOS prefix, rejecting traversal, control characters,
/// and shell metacharacters.
pub(crate) fn build_ios_launch_request(path: &str) -> Option<CallRequest> {
    let trimmed = path.trim();
    if !is_ios_package_path(trimmed) || !is_safe_launch_path_arg(trimmed) {
        return None;
    }
    let prefix = derive_ios_prefix_from_path(trimmed);
    Some(CallRequest {
        service: String::from("apps"),
        action: String::from("launch"),
        resource: String::from("service:apps"),
        args: vec![
            (String::from("app_id"), Value::Str(prefix.clone())),
            (String::from("domain"), Value::Str(String::from("ios"))),
            (String::from("args"), Value::Str(String::from(trimmed))),
            (String::from("prefix"), Value::Str(prefix)),
        ],
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    })
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
mod guest {
    use alloc::format;

    use rustic_sdk::runtime;

    use super::super::{
        DesktopSessionState, MAX_JOBS, PendingRBusChild, RBusStack, TrackedJob, VfsStack,
        android_app_domain::{
            ANDROID_APP_VM_JOB_NAME, ensure_android_app_domain_running, has_android_app_bundle,
        },
        app_domain::{
            APP_VM_JOB_NAME, APP_VM_SRV_ELF_PATH, ensure_linux_app_domain_running,
            has_linux_app_bundle, is_named_job_live, query_apps_status, spawn_app_domain_vm,
        },
        desktop::notify_desktop_toast,
        mac_app_domain::{
            MAC_APP_VM_JOB_NAME, ensure_macos_app_domain_running, has_macos_app_bundle,
        },
    };
    use super::*;

    /// Minimum tick interval between background checks for queued `apps.launch` commands
    /// when an App-Domain bundle exists on disk but its VMM is not running yet.
    const APP_DOMAIN_PENDING_POLL_TICKS: u64 = 100;

    /// Returns `true` when `/bin/app-vm-srv.elf` and `/var/pkg/ios-domain/bzImage` exist.
    pub(in super::super) fn has_ios_app_bundle(vfs: &mut VfsStack) -> bool {
        vfs.client.stat(APP_VM_SRV_ELF_PATH).is_ok()
            && vfs.client.stat(IOS_APP_BUNDLE_BZIMAGE).is_ok()
    }

    /// Ensures the standalone Ring-3 `/bin/app-vm-srv.elf` iOS Compatibility App-Domain VMM is
    /// running under least-privilege `abi::VM_GRANT` (`23`, NEVER `allow_device`), scoped to
    /// `/home/<user>` and `/var/pkg/ios-domain`, and tracked as `"ios-app-vm-srv"`.
    pub(in super::super) fn ensure_ios_app_domain_running(
        me: u64,
        vfs: &mut VfsStack,
        rbus: &mut RBusStack,
        jobs: &mut Vec<TrackedJob>,
        pending_rbus: &[PendingRBusChild],
    ) -> bool {
        if is_named_job_live(jobs, rbus, IOS_APP_VM_JOB_NAME) {
            return true;
        }
        if !has_ios_app_bundle(vfs) || jobs.len() + pending_rbus.len() >= MAX_JOBS {
            return false;
        }
        let status = query_apps_status(rbus);
        spawn_app_domain_vm(
            me,
            vfs,
            rbus,
            jobs,
            "ios",
            IOS_APP_VM_JOB_NAME,
            status.ram_mib,
        )
    }

    /// Launches an iOS `.ipa` archive inside its own isolated iOS prefix in the iOS Compatibility
    /// App-Domain VM, or shows an actionable install toast when the offline bundle is absent.
    pub(in super::super) fn launch_ios_package(
        me: u64,
        vfs: &mut VfsStack,
        rbus: &mut RBusStack,
        jobs: &mut Vec<TrackedJob>,
        pending_rbus: &[PendingRBusChild],
        path: &str,
    ) {
        let Some(launch_req) = build_ios_launch_request(path) else {
            notify_desktop_toast(rbus, "iOS Compatibility", "Invalid iOS .ipa package path");
            return;
        };
        let status = query_apps_status(rbus);
        let vm_ready =
            status.ios_running || ensure_ios_app_domain_running(me, vfs, rbus, jobs, pending_rbus);
        if !vm_ready {
            notify_desktop_toast(
                rbus,
                "iOS Compatibility",
                "Install /var/pkg/ios-domain bundle via build_ios_app_domain.py (touchHLE armv7 / Darling x86-64 sim)",
            );
            return;
        }
        if rbus
            .client
            .call(&launch_req)
            .is_ok_and(|r| r.status.is_ok())
        {
            let prefix = derive_ios_prefix_from_path(path);
            notify_desktop_toast(
                rbus,
                "iOS Compatibility",
                &format!("Launching .ipa in isolated iOS prefix ({prefix})"),
            );
        } else {
            notify_desktop_toast(
                rbus,
                "iOS Compatibility",
                "Failed to queue iOS app launch in App-Domain",
            );
        }
    }

    /// Lazily starts Linux, macOS, Android, or iOS `/bin/app-vm-srv.elf` instances when another
    /// client (e.g., Launcher, Settings, or `shell`) queues a pending `apps.*` command while the
    /// corresponding offline bundle is present.
    ///
    /// Zero RBus calls or audit entries occur when all installed domain VMMs are already running
    /// or no offline bundles are present.
    pub(in super::super) fn poll_pending_domains(
        me: u64,
        vfs: &mut VfsStack,
        rbus: &mut RBusStack,
        jobs: &mut Vec<TrackedJob>,
        pending_rbus: &[PendingRBusChild],
        desktop_session: &mut DesktopSessionState,
    ) {
        if desktop_session.login_gate_active {
            return;
        }
        let linux_live = is_named_job_live(jobs, rbus, APP_VM_JOB_NAME);
        let mac_live = is_named_job_live(jobs, rbus, MAC_APP_VM_JOB_NAME);
        let android_live = is_named_job_live(jobs, rbus, ANDROID_APP_VM_JOB_NAME);
        let ios_live = is_named_job_live(jobs, rbus, IOS_APP_VM_JOB_NAME);
        if linux_live && mac_live && android_live && ios_live {
            return;
        }
        let now = runtime::clock();
        if desktop_session.last_app_domain_poll_tick != 0
            && now.saturating_sub(desktop_session.last_app_domain_poll_tick)
                < APP_DOMAIN_PENDING_POLL_TICKS
        {
            return;
        }
        desktop_session.last_app_domain_poll_tick = now;
        let has_linux = !linux_live && has_linux_app_bundle(vfs);
        let has_mac = !mac_live && has_macos_app_bundle(vfs);
        let has_android = !android_live && has_android_app_bundle(vfs);
        let has_ios = !ios_live && super::has_ios_app_bundle(vfs);
        if !has_linux && !has_mac && !has_android && !has_ios {
            return;
        }
        let status = query_apps_status(rbus);
        if status.pending_count > 0 {
            if has_linux && status.linux_enabled {
                let _ = ensure_linux_app_domain_running(me, vfs, rbus, jobs, pending_rbus);
            }
            if has_mac && (status.macos_enabled || !has_linux) {
                let _ = ensure_macos_app_domain_running(me, vfs, rbus, jobs, pending_rbus);
            }
            if has_android && (status.android_enabled || !has_linux) {
                let _ = ensure_android_app_domain_running(me, vfs, rbus, jobs, pending_rbus);
            }
            if has_ios && (status.ios_enabled || !has_linux) {
                let _ = super::ensure_ios_app_domain_running(me, vfs, rbus, jobs, pending_rbus);
            }
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub(super) use guest::{
    ensure_ios_app_domain_running, has_ios_app_bundle, launch_ios_package, poll_pending_domains,
};

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;
    use crate::app_domain::{AppsStatusSnapshot, VM_GRANT_ABI_OP, format_app_vm_args};

    #[test]
    fn ios_package_path_detection_handles_ipa_case_insensitively_and_rejects_others() {
        for valid_ipa in [
            "/home/alice/Downloads/Super Monkey Ball.ipa",
            "/work/GAME.IPA",
            "/home/alice/Downloads/RetroApp_v1.2.Ipa",
            "/mnt/usb/com.example.Demo.ipa",
            "  /work/Trimmed.IPA  ",
        ] {
            assert!(
                is_ios_package_path(valid_ipa),
                "expected iOS .ipa package path: {valid_ipa}"
            );
        }

        for rejected in [
            "",
            "/",
            "/work/readme.txt",
            "/work/notepad.exe",
            "/work/Demo.app",
            "/work/F-Droid.apk",
            "/work/Split.xapk",
            "/work/Release.aab",
            "/work/game.ipa.txt",
            "/work/app.ipa.bak",
            "/work/.ipa",
            "/work/.IPA",
            "/work/Game.ipa/",
            "/work/ipa",
        ] {
            assert!(
                !is_ios_package_path(rejected),
                "expected rejected path: {rejected}"
            );
        }
    }

    #[test]
    fn derive_ios_prefix_from_path_sanitizes_bounds_and_falls_back_to_ios_app() {
        for (path, expected) in [
            (
                "/home/alice/Downloads/Super Monkey Ball.ipa",
                "super-monkey-ball",
            ),
            ("/home/alice/Downloads/RetroGame_v1.2.IPA", "retrogame_v1.2"),
            (
                "/home/alice/Downloads/com.example.Demo.ipa",
                "com.example.demo",
            ),
            ("/home/alice/..hidden..App.v1.2.ipa", "hidden.app.v1.2"),
            ("/home/alice/---LeadingDash---.IPA", "leadingdash"),
            ("/home/alice/___Underscore___.ipa", "underscore"),
            ("/home/alice/....ipa", "ios-app"),
            ("/home/alice/---.ipa", "ios-app"),
            ("", "ios-app"),
        ] {
            let derived = derive_ios_prefix_from_path(path);
            assert_eq!(derived, expected, "path={path}");
            assert!(is_valid_ios_prefix(&derived), "invalid prefix: {derived}");
        }

        let long_path = format!("/home/alice/{}.ipa", "I".repeat(80));
        let long_prefix = derive_ios_prefix_from_path(&long_path);
        assert_eq!(long_prefix.len(), MAX_IOS_PREFIX_LEN);
        assert!(is_valid_ios_prefix(&long_prefix));
    }

    #[test]
    fn ios_app_vm_grants_args_and_status_snapshot_follow_least_privilege_contract() {
        assert_eq!(VM_GRANT_ABI_OP, 23);
        assert_eq!(IOS_APP_VM_JOB_NAME, "ios-app-vm-srv");
        assert_eq!(IOS_APP_BUNDLE_BZIMAGE, "/var/pkg/ios-domain/bzImage");
        assert_eq!(IOS_APP_DOMAIN_BUNDLE_SCOPE, "/var/pkg/ios-domain");

        assert_eq!(
            format_app_vm_args("/home/alice", "ios", 2048, 17),
            "home=/home/alice domain=ios ram_mib=2048 vfs_ep=17"
        );
        assert_eq!(
            format_app_vm_args("/vault", " ios ", 64, 5),
            "home=/home/rustic domain=ios ram_mib=256 vfs_ep=5"
        );

        let grants = ios_app_vm_srv_grants("/home/alice");
        assert_eq!(grants.len(), 6);
        assert_eq!(
            grants[0],
            (
                ResourceScope::Service(String::from("ui")),
                ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
                ConfirmationPolicy::None,
            )
        );
        assert_eq!(
            grants[1],
            (
                ResourceScope::Service(String::from("apps")),
                ActionMask::READ | ActionMask::WRITE | ActionMask::ADMIN,
                ConfirmationPolicy::None,
            )
        );
        assert_eq!(
            grants[4].0,
            ResourceScope::Workspace(String::from("/home/alice"))
        );
        assert_eq!(
            grants[5].0,
            ResourceScope::Workspace(String::from("/var/pkg/ios-domain"))
        );
        assert_eq!(grants[5].1, ActionMask::READ);

        // Must never grant vault, keyring, net, or sys authority.
        for (scope, _, _) in &grants {
            assert_ne!(scope, &ResourceScope::Workspace(String::from("/vault")));
            assert_ne!(scope, &ResourceScope::Service(String::from("net")));
            assert_ne!(scope, &ResourceScope::Service(String::from("sys")));
            assert_ne!(scope, &ResourceScope::Service(String::from("keyring")));
        }

        // Invalid user home falls back to confined /home/rustic.
        let fallback_grants = ios_app_vm_srv_grants("/etc/passwd");
        assert_eq!(
            fallback_grants[4].0,
            ResourceScope::Workspace(String::from("/home/rustic"))
        );

        let status_payload = Value::Map(vec![
            (String::from("ios_running"), Value::Bool(true)),
            (String::from("ios_enabled"), Value::Bool(true)),
            (String::from("ram_mib"), Value::U64(2048)),
            (String::from("pending_count"), Value::U64(3)),
        ]);
        let parsed = AppsStatusSnapshot::from_payload(&status_payload);
        assert!(parsed.ios_running);
        assert!(parsed.ios_enabled);
        assert_eq!(parsed.ram_mib, 2048);
        assert_eq!(parsed.pending_count, 3);

        let default_status = AppsStatusSnapshot::default();
        assert!(!default_status.ios_running);
        assert!(!default_status.ios_enabled);
    }

    #[test]
    fn build_ios_launch_request_validates_ipa_and_rejects_unsafe_inputs() {
        let ipa_req = build_ios_launch_request("  /home/alice/Downloads/Super Monkey Ball.ipa  ")
            .expect("valid .ipa launch");
        assert_eq!(
            (
                ipa_req.service.as_str(),
                ipa_req.action.as_str(),
                ipa_req.resource.as_str()
            ),
            ("apps", "launch", "service:apps")
        );
        assert_eq!(
            ipa_req.arg("app_id").and_then(Value::as_str),
            Some("super-monkey-ball")
        );
        assert_eq!(ipa_req.arg("domain").and_then(Value::as_str), Some("ios"));
        assert_eq!(
            ipa_req.arg("args").and_then(Value::as_str),
            Some("/home/alice/Downloads/Super Monkey Ball.ipa")
        );
        assert_eq!(
            ipa_req.arg("prefix").and_then(Value::as_str),
            Some("super-monkey-ball")
        );

        let mixed_req = build_ios_launch_request("/home/alice/Downloads/com.example.Demo.IPA")
            .expect("valid uppercase .IPA launch");
        assert_eq!(
            mixed_req.arg("app_id").and_then(Value::as_str),
            Some("com.example.demo")
        );
        assert_eq!(mixed_req.arg("domain").and_then(Value::as_str), Some("ios"));
        assert_eq!(
            mixed_req.arg("args").and_then(Value::as_str),
            Some("/home/alice/Downloads/com.example.Demo.IPA")
        );
        assert_eq!(
            mixed_req.arg("prefix").and_then(Value::as_str),
            Some("com.example.demo")
        );

        for bad in [
            "",
            "/home/alice/readme.txt",
            "/home/alice/notepad.exe",
            "/home/alice/Demo.app",
            "/home/alice/F-Droid.apk",
            "/home/alice/.ipa",
            "/home/alice/Game.ipa/",
            "/home/alice/../etc/evil.ipa",
            "/home/alice/evil;rm.ipa",
            "/home/alice/evil|cat.ipa",
            "/home/alice/evil&id.ipa",
            "/home/alice/bad$(id).ipa",
            "/home/alice/back`tick`.ipa",
            "/home/alice/line\nbreak.ipa",
            "/home/alice/null\0byte.ipa",
            &format!("/home/alice/{}.ipa", "x".repeat(600)),
        ] {
            assert_eq!(build_ios_launch_request(bad), None, "reject {bad}");
        }
    }
}
