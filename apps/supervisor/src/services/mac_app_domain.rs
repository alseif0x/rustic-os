// SPDX-License-Identifier: Apache-2.0
//! Least-privilege Ring-3 macOS/Darling App-Domain VM (`/bin/app-vm-srv.elf`,
//! `domain=macos`) lifecycle management and `.app`/`.dmg`/`.pkg` launch routing (`M107`).
#![forbid(unsafe_code)]

use alloc::{string::String, vec, vec::Vec};

use rustic_sdk::rbus::{ActionMask, CallRequest, ConfirmationPolicy, ResourceScope, Value};

use super::app_domain::{app_vm_srv_grants_for_bundle, is_safe_launch_path_arg};

/// Tracked job name recorded for the managed macOS/Darling App-Domain VMM.
pub(crate) const MAC_APP_VM_JOB_NAME: &str = "mac-app-vm-srv";
/// Offline macOS/Darling App-Domain guest kernel bundle path.
pub(crate) const MAC_APP_BUNDLE_BZIMAGE: &str = "/var/pkg/mac-domain/bzImage";
/// Read-only RBus workspace scope granting macOS `app-vm-srv` access to its bundle directory.
pub(crate) const MAC_APP_DOMAIN_BUNDLE_SCOPE: &str = "/var/pkg/mac-domain";
/// Maximum length of an isolated macOS/Darling prefix name (`[a-z0-9._-]{1,48}`).
pub(crate) const MAX_MAC_PREFIX_LEN: usize = 48;
/// Fallback prefix when a macOS bundle stem yields no valid prefix characters.
const DEFAULT_MAC_PREFIX: &str = "macos-app";

fn strip_trailing_slashes_if_app(path: &str) -> &str {
    let trimmed = path.trim();
    let without_slash = trimmed.trim_end_matches('/');
    if without_slash.len() < trimmed.len()
        && without_slash
            .len()
            .checked_sub(4)
            .and_then(|start| without_slash.get(start..))
            .is_some_and(|tail| tail.eq_ignore_ascii_case(".app"))
    {
        without_slash
    } else {
        trimmed
    }
}

fn has_nonempty_stem_extension(path: &str, ext: &str) -> bool {
    let base = path.trim().rsplit(['/', '\\']).next().unwrap_or("");
    base.len() > ext.len()
        && base
            .get(base.len() - ext.len()..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(ext))
}

/// Returns `true` when `path` targets a macOS `.app` bundle (with optional trailing `/`),
/// `.dmg` disk image, or `.pkg` installer package (case-insensitively) with a non-empty stem.
pub(crate) fn is_macos_bundle_path(path: &str) -> bool {
    let normalized = strip_trailing_slashes_if_app(path);
    has_nonempty_stem_extension(normalized, ".app")
        || has_nonempty_stem_extension(normalized, ".dmg")
        || has_nonempty_stem_extension(normalized, ".pkg")
}

fn extract_mac_stem(path: &str) -> &str {
    let normalized = strip_trailing_slashes_if_app(path);
    let base = normalized
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(normalized)
        .trim();
    for ext in [".app", ".dmg", ".pkg"] {
        if base.len() > ext.len()
            && base
                .get(base.len() - ext.len()..)
                .is_some_and(|tail| tail.eq_ignore_ascii_case(ext))
        {
            return &base[..base.len() - ext.len()];
        }
    }
    base
}

fn is_valid_mac_prefix(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_MAC_PREFIX_LEN
        && bytes[0] != b'.'
        && bytes[0] != b'-'
        && !raw.contains("..")
        && bytes.iter().all(|&b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// Derives a strictly sanitized isolated Darling prefix identifier (`[a-z0-9._-]{1,48}`,
/// no leading `.` or `-`, no `..`, fallback `"macos-app"`) from a `.app`/`.dmg`/`.pkg` path.
pub(crate) fn derive_mac_prefix_from_path(path: &str) -> String {
    let stem = extract_mac_stem(path);
    let mut out = String::new();
    let mut last_dash = false;
    for b in stem.bytes() {
        if out.len() >= MAX_MAC_PREFIX_LEN {
            break;
        }
        if b.is_ascii_alphanumeric() {
            out.push(b.to_ascii_lowercase() as char);
            last_dash = false;
        } else if b == b'_' {
            if !out.is_empty() {
                out.push('_');
                last_dash = false;
            }
        } else if !out.is_empty() && !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    while out.ends_with('-') || out.ends_with('_') {
        out.pop();
    }
    if is_valid_mac_prefix(&out) {
        out
    } else {
        String::from(DEFAULT_MAC_PREFIX)
    }
}

/// Builds the explicit least-privilege `ADR-0002` RBus grants issued to the macOS/Darling
/// `/bin/app-vm-srv.elf` instance (scoped to `/home/<user>` and `/var/pkg/mac-domain`,
/// NEVER granting `/vault`, `net`, `sys`, `keyring`, or `allow_device`).
pub(crate) fn mac_app_vm_srv_grants(
    user_home: &str,
) -> Vec<(ResourceScope, ActionMask, ConfirmationPolicy)> {
    app_vm_srv_grants_for_bundle(user_home, MAC_APP_DOMAIN_BUNDLE_SCOPE)
}

/// Builds an `apps.launch` RBus request targeting the macOS/Darling App-Domain for a `.app`,
/// `.dmg`, or `.pkg` path inside its own isolated per-app Darling prefix, rejecting traversal,
/// control characters, and shell metacharacters.
pub(crate) fn build_macos_launch_request(path: &str) -> Option<CallRequest> {
    let trimmed = strip_trailing_slashes_if_app(path);
    if !is_macos_bundle_path(trimmed) || !is_safe_launch_path_arg(trimmed) {
        return None;
    }
    let prefix = derive_mac_prefix_from_path(trimmed);
    Some(CallRequest {
        service: String::from("apps"),
        action: String::from("launch"),
        resource: String::from("service:apps"),
        args: vec![
            (String::from("app_id"), Value::Str(prefix.clone())),
            (String::from("domain"), Value::Str(String::from("macos"))),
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

    use super::super::{
        MAX_JOBS, PendingRBusChild, RBusStack, TrackedJob, VfsStack,
        app_domain::{
            APP_VM_SRV_ELF_PATH, is_named_job_live, query_apps_status, spawn_app_domain_vm,
        },
        desktop::notify_desktop_toast,
    };
    use super::*;

    /// Returns `true` when `/bin/app-vm-srv.elf` and `/var/pkg/mac-domain/bzImage` exist.
    pub(in super::super) fn has_macos_app_bundle(vfs: &mut VfsStack) -> bool {
        vfs.client.stat(APP_VM_SRV_ELF_PATH).is_ok()
            && vfs.client.stat(MAC_APP_BUNDLE_BZIMAGE).is_ok()
    }

    /// Ensures the standalone Ring-3 `/bin/app-vm-srv.elf` macOS/Darling App-Domain VMM is
    /// running under least-privilege `abi::VM_GRANT` (`23`, NEVER `allow_device`), scoped
    /// to `/home/<user>` and `/var/pkg/mac-domain`, and tracked as `"mac-app-vm-srv"`.
    pub(in super::super) fn ensure_macos_app_domain_running(
        me: u64,
        vfs: &mut VfsStack,
        rbus: &mut RBusStack,
        jobs: &mut Vec<TrackedJob>,
        pending_rbus: &[PendingRBusChild],
    ) -> bool {
        if is_named_job_live(jobs, rbus, MAC_APP_VM_JOB_NAME) {
            return true;
        }
        if !has_macos_app_bundle(vfs) || jobs.len() + pending_rbus.len() >= MAX_JOBS {
            return false;
        }
        let status = query_apps_status(rbus);
        spawn_app_domain_vm(
            me,
            vfs,
            rbus,
            jobs,
            "macos",
            MAC_APP_VM_JOB_NAME,
            status.ram_mib,
        )
    }

    /// Launches a macOS `.app`, `.dmg`, or `.pkg` inside its own isolated Darling prefix in the
    /// macOS App-Domain VM, or shows an actionable toast when the bundle is absent.
    pub(in super::super) fn launch_macos_bundle(
        me: u64,
        vfs: &mut VfsStack,
        rbus: &mut RBusStack,
        jobs: &mut Vec<TrackedJob>,
        pending_rbus: &[PendingRBusChild],
        path: &str,
    ) {
        let Some(launch_req) = build_macos_launch_request(path) else {
            notify_desktop_toast(
                rbus,
                "macOS Compatibility",
                "Invalid macOS .app/.dmg/.pkg path",
            );
            return;
        };
        let status = query_apps_status(rbus);
        let vm_ready = status.macos_running
            || ensure_macos_app_domain_running(me, vfs, rbus, jobs, pending_rbus);
        if !vm_ready {
            notify_desktop_toast(
                rbus,
                "macOS Compatibility",
                "Install /var/pkg/mac-domain bundle via build_mac_app_domain.py to run .app/.dmg/.pkg apps",
            );
            return;
        }
        if rbus
            .client
            .call(&launch_req)
            .is_ok_and(|r| r.status.is_ok())
        {
            let prefix = derive_mac_prefix_from_path(path);
            notify_desktop_toast(
                rbus,
                "macOS Compatibility",
                &format!("Launching in isolated Darling prefix ({prefix})"),
            );
        } else {
            notify_desktop_toast(
                rbus,
                "macOS Compatibility",
                "Failed to queue macOS app launch in App-Domain",
            );
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub(super) use guest::{
    ensure_macos_app_domain_running, has_macos_app_bundle, launch_macos_bundle,
};

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;
    use crate::app_domain::{AppsStatusSnapshot, VM_GRANT_ABI_OP, format_app_vm_args};

    #[test]
    fn macos_bundle_path_detection_handles_app_dmg_pkg_and_trailing_slashes() {
        for valid in [
            "/home/alice/Applications/Demo Tool.app",
            "/home/alice/Applications/Demo Tool.app/",
            "/work/DEMO.APP/",
            "/work/Calculator.App",
            "/home/alice/Downloads/MyApp_v2.dmg",
            "/mnt/usb/DISK.DMG",
            "/home/alice/Downloads/Homebrew Installer.pkg",
            "/work/Setup.Pkg",
        ] {
            assert!(is_macos_bundle_path(valid), "expected macOS path: {valid}");
        }

        for rejected in [
            "",
            "/",
            "/work/readme.txt",
            "/work/notepad.exe",
            "/work/firefox.desktop",
            "/work/foo.app.txt",
            "/work/disk.dmg.bak",
            "/work/setup.pkg.old",
            "/work/.app",
            "/work/.app/",
            "/work/.dmg",
            "/work/.pkg",
            "/work/Disk.dmg/",
            "/work/Setup.pkg/",
            "/work/Demo.app/Contents/Info.plist",
            "/work/app",
            "/work/dmg",
            "/work/pkg",
        ] {
            assert!(
                !is_macos_bundle_path(rejected),
                "expected rejected path: {rejected}"
            );
        }
    }

    #[test]
    fn derive_mac_prefix_from_path_sanitizes_bounds_and_falls_back_cleanly() {
        for (path, expected) in [
            ("/home/alice/Applications/Demo Tool.app/", "demo-tool"),
            ("/home/alice/Applications/Demo Tool.app", "demo-tool"),
            ("/home/alice/Downloads/MyApp_v2.DMG", "myapp_v2"),
            (
                "/home/alice/Downloads/Homebrew Installer.pkg",
                "homebrew-installer",
            ),
            ("/home/alice/..hidden..App.v1.2.app", "hidden-app-v1-2"),
            ("/home/alice/---LeadingDash---.dmg", "leadingdash"),
            ("/home/alice/....app", "macos-app"),
            ("/home/alice/---.pkg", "macos-app"),
            ("", "macos-app"),
        ] {
            let derived = derive_mac_prefix_from_path(path);
            assert_eq!(derived, expected, "path={path}");
            assert!(is_valid_mac_prefix(&derived), "invalid prefix: {derived}");
        }

        let long_path = format!("/home/alice/{}.app", "M".repeat(80));
        let long_pfx = derive_mac_prefix_from_path(&long_path);
        assert_eq!(long_pfx.len(), MAX_MAC_PREFIX_LEN);
        assert!(is_valid_mac_prefix(&long_pfx));
    }

    #[test]
    fn mac_app_vm_grants_args_and_status_snapshot_follow_least_privilege_contract() {
        assert_eq!(VM_GRANT_ABI_OP, 23);
        assert_eq!(MAC_APP_VM_JOB_NAME, "mac-app-vm-srv");
        assert_eq!(MAC_APP_BUNDLE_BZIMAGE, "/var/pkg/mac-domain/bzImage");
        assert_eq!(MAC_APP_DOMAIN_BUNDLE_SCOPE, "/var/pkg/mac-domain");

        assert_eq!(
            format_app_vm_args("/home/alice", "macos", 2048, 11),
            "home=/home/alice domain=macos ram_mib=2048 vfs_ep=11"
        );
        assert_eq!(
            format_app_vm_args("/vault", " macos ", 64, 5),
            "home=/home/rustic domain=macos ram_mib=256 vfs_ep=5"
        );

        let grants = mac_app_vm_srv_grants("/home/alice");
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
            ResourceScope::Workspace(String::from("/var/pkg/mac-domain"))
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
        let fallback_grants = mac_app_vm_srv_grants("/etc/passwd");
        assert_eq!(
            fallback_grants[4].0,
            ResourceScope::Workspace(String::from("/home/rustic"))
        );

        let status_payload = Value::Map(vec![
            (String::from("macos_running"), Value::Bool(true)),
            (String::from("macos_enabled"), Value::Bool(true)),
            (String::from("ram_mib"), Value::U64(2048)),
            (String::from("pending_count"), Value::U64(2)),
        ]);
        let parsed = AppsStatusSnapshot::from_payload(&status_payload);
        assert!(parsed.macos_running);
        assert!(parsed.macos_enabled);
        assert_eq!(parsed.ram_mib, 2048);
        assert_eq!(parsed.pending_count, 2);
    }

    #[test]
    fn build_macos_launch_request_validates_paths_and_rejects_unsafe_inputs() {
        let app_req = build_macos_launch_request("  /home/alice/Applications/Demo Tool.app/  ")
            .expect("valid .app launch");
        assert_eq!(
            (
                app_req.service.as_str(),
                app_req.action.as_str(),
                app_req.resource.as_str()
            ),
            ("apps", "launch", "service:apps")
        );
        assert_eq!(
            app_req.arg("app_id").and_then(Value::as_str),
            Some("demo-tool")
        );
        assert_eq!(app_req.arg("domain").and_then(Value::as_str), Some("macos"));
        assert_eq!(
            app_req.arg("args").and_then(Value::as_str),
            Some("/home/alice/Applications/Demo Tool.app")
        );
        assert_eq!(
            app_req.arg("prefix").and_then(Value::as_str),
            Some("demo-tool")
        );

        let dmg_req =
            build_macos_launch_request("/home/alice/Downloads/MyApp_v2.DMG").expect("valid .dmg");
        assert_eq!(
            dmg_req.arg("app_id").and_then(Value::as_str),
            Some("myapp_v2")
        );
        assert_eq!(dmg_req.arg("domain").and_then(Value::as_str), Some("macos"));
        assert_eq!(
            dmg_req.arg("args").and_then(Value::as_str),
            Some("/home/alice/Downloads/MyApp_v2.DMG")
        );
        assert_eq!(
            dmg_req.arg("prefix").and_then(Value::as_str),
            Some("myapp_v2")
        );

        let pkg_req = build_macos_launch_request("/home/alice/Downloads/Homebrew Installer.pkg")
            .expect("valid .pkg");
        assert_eq!(
            pkg_req.arg("prefix").and_then(Value::as_str),
            Some("homebrew-installer")
        );

        for bad in [
            "",
            "/home/alice/readme.txt",
            "/home/alice/notepad.exe",
            "/home/alice/.app",
            "/home/alice/../etc/evil.app",
            "/home/alice/evil;rm.app",
            "/home/alice/evil|cat.dmg",
            "/home/alice/bad$(id).pkg",
            "/home/alice/back`tick`.app",
            "/home/alice/line\nbreak.app",
            "/home/alice/null\0byte.dmg",
            &format!("/home/alice/{}.pkg", "x".repeat(600)),
        ] {
            assert_eq!(build_macos_launch_request(bad), None, "reject {bad}");
        }
    }
}
