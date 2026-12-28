// SPDX-License-Identifier: Apache-2.0
//! Least-privilege Ring-3 Android/Waydroid App-Domain VM (`/bin/app-vm-srv.elf`,
//! `domain=android`) lifecycle management and `.apk`/`.xapk`/`.aab` launch routing (`M109`).
#![forbid(unsafe_code)]

use alloc::{string::String, vec, vec::Vec};

use rustic_sdk::rbus::{ActionMask, CallRequest, ConfirmationPolicy, ResourceScope, Value};

use super::app_domain::{app_vm_srv_grants_for_bundle, is_safe_launch_path_arg};

/// Tracked job name recorded for the managed Android/Waydroid App-Domain VMM.
pub(crate) const ANDROID_APP_VM_JOB_NAME: &str = "android-app-vm-srv";
/// Offline Android/Waydroid App-Domain guest kernel bundle path.
pub(crate) const ANDROID_APP_BUNDLE_BZIMAGE: &str = "/var/pkg/android-domain/bzImage";
/// Read-only RBus workspace scope granting Android `app-vm-srv` access to its bundle directory.
pub(crate) const ANDROID_APP_DOMAIN_BUNDLE_SCOPE: &str = "/var/pkg/android-domain";
/// Maximum length of an isolated Android/Waydroid profile name (`[a-z0-9._-]{1,48}`).
pub(crate) const MAX_ANDROID_PROFILE_LEN: usize = 48;
/// Fallback profile when an Android package stem yields no valid profile characters.
const DEFAULT_ANDROID_PROFILE: &str = "default";

fn has_nonempty_stem_extension(path: &str, ext: &str) -> bool {
    let base = path.trim().rsplit(['/', '\\']).next().unwrap_or("");
    base.len() > ext.len()
        && base
            .get(base.len() - ext.len()..)
            .is_some_and(|tail| tail.eq_ignore_ascii_case(ext))
}

/// Returns `true` when `path` targets an Android App Bundle (`.aab`, case-insensitive)
/// with a non-empty filename stem.
pub(crate) fn is_android_aab_path(path: &str) -> bool {
    has_nonempty_stem_extension(path, ".aab")
}

/// Returns `true` when `path` targets an Android `.apk`, `.xapk`, or `.aab` package
/// (case-insensitively) with a non-empty filename stem.
pub(crate) fn is_android_package_path(path: &str) -> bool {
    has_nonempty_stem_extension(path, ".apk")
        || has_nonempty_stem_extension(path, ".xapk")
        || is_android_aab_path(path)
}

fn extract_android_stem(path: &str) -> &str {
    let base = path
        .trim()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(path)
        .trim();
    for ext in [".xapk", ".apk", ".aab"] {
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

fn is_valid_android_profile(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_ANDROID_PROFILE_LEN
        && bytes[0] != b'.'
        && bytes[0] != b'-'
        && !raw.contains("..")
        && bytes.iter().all(|&b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// Derives a strictly sanitized isolated Android/Waydroid profile identifier (`[a-z0-9._-]{1,48}`,
/// no leading `.` or `-`, no `..`, fallback `"default"`) from an `.apk`/`.xapk`/`.aab` path.
pub(crate) fn derive_android_profile_from_path(path: &str) -> String {
    let stem = extract_android_stem(path);
    let mut out = String::new();
    let mut last_sep = false;
    for b in stem.bytes() {
        if out.len() >= MAX_ANDROID_PROFILE_LEN {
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
    if is_valid_android_profile(&out) {
        out
    } else {
        String::from(DEFAULT_ANDROID_PROFILE)
    }
}

/// Builds the explicit least-privilege `ADR-0002` RBus grants issued to the Android/Waydroid
/// `/bin/app-vm-srv.elf` instance (scoped to `/home/<user>` and `/var/pkg/android-domain`,
/// NEVER granting `/vault`, `net`, `sys`, `keyring`, or `allow_device`).
pub(crate) fn android_app_vm_srv_grants(
    user_home: &str,
) -> Vec<(ResourceScope, ActionMask, ConfirmationPolicy)> {
    app_vm_srv_grants_for_bundle(user_home, ANDROID_APP_DOMAIN_BUNDLE_SCOPE)
}

/// Builds an `apps.launch` RBus request targeting the Android/Waydroid App-Domain for an `.apk`
/// or `.xapk` path inside its own isolated per-app Waydroid profile, rejecting `.aab` bundles,
/// traversal, control characters, and shell metacharacters.
pub(crate) fn build_android_launch_request(path: &str) -> Option<CallRequest> {
    let trimmed = path.trim();
    if is_android_aab_path(trimmed)
        || !is_android_package_path(trimmed)
        || !is_safe_launch_path_arg(trimmed)
    {
        return None;
    }
    let profile = derive_android_profile_from_path(trimmed);
    Some(CallRequest {
        service: String::from("apps"),
        action: String::from("launch"),
        resource: String::from("service:apps"),
        args: vec![
            (String::from("app_id"), Value::Str(profile.clone())),
            (String::from("domain"), Value::Str(String::from("android"))),
            (String::from("args"), Value::Str(String::from(trimmed))),
            (String::from("prefix"), Value::Str(profile)),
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

    /// Returns `true` when `/bin/app-vm-srv.elf` and `/var/pkg/android-domain/bzImage` exist.
    pub(in super::super) fn has_android_app_bundle(vfs: &mut VfsStack) -> bool {
        vfs.client.stat(APP_VM_SRV_ELF_PATH).is_ok()
            && vfs.client.stat(ANDROID_APP_BUNDLE_BZIMAGE).is_ok()
    }

    /// Ensures the standalone Ring-3 `/bin/app-vm-srv.elf` Android/Waydroid App-Domain VMM is
    /// running under least-privilege `abi::VM_GRANT` (`23`, NEVER `allow_device`), scoped to
    /// `/home/<user>` and `/var/pkg/android-domain`, and tracked as `"android-app-vm-srv"`.
    pub(in super::super) fn ensure_android_app_domain_running(
        me: u64,
        vfs: &mut VfsStack,
        rbus: &mut RBusStack,
        jobs: &mut Vec<TrackedJob>,
        pending_rbus: &[PendingRBusChild],
    ) -> bool {
        if is_named_job_live(jobs, rbus, ANDROID_APP_VM_JOB_NAME) {
            return true;
        }
        if !has_android_app_bundle(vfs) || jobs.len() + pending_rbus.len() >= MAX_JOBS {
            return false;
        }
        let status = query_apps_status(rbus);
        spawn_app_domain_vm(
            me,
            vfs,
            rbus,
            jobs,
            "android",
            ANDROID_APP_VM_JOB_NAME,
            status.ram_mib,
        )
    }

    /// Launches an Android `.apk` or `.xapk` package inside its own isolated Waydroid profile in
    /// the Android App-Domain VM, immediately rejects `.aab` bundles with a clear `bundletool`
    /// toast, or shows an actionable install toast when the offline bundle is absent.
    pub(in super::super) fn launch_android_package(
        me: u64,
        vfs: &mut VfsStack,
        rbus: &mut RBusStack,
        jobs: &mut Vec<TrackedJob>,
        pending_rbus: &[PendingRBusChild],
        path: &str,
    ) {
        if is_android_aab_path(path) {
            notify_desktop_toast(
                rbus,
                "Android Compatibility",
                "Android App Bundle (.aab) requires bundletool to generate split .apk files",
            );
            return;
        }
        let Some(launch_req) = build_android_launch_request(path) else {
            notify_desktop_toast(
                rbus,
                "Android Compatibility",
                "Invalid Android .apk/.xapk package path",
            );
            return;
        };
        let status = query_apps_status(rbus);
        let vm_ready = status.android_running
            || ensure_android_app_domain_running(me, vfs, rbus, jobs, pending_rbus);
        if !vm_ready {
            notify_desktop_toast(
                rbus,
                "Android Compatibility",
                "Install /var/pkg/android-domain bundle via build_android_app_domain.py to run .apk/.xapk apps",
            );
            return;
        }
        if rbus
            .client
            .call(&launch_req)
            .is_ok_and(|r| r.status.is_ok())
        {
            let profile = derive_android_profile_from_path(path);
            notify_desktop_toast(
                rbus,
                "Android Compatibility",
                &format!("Launching in isolated Waydroid profile ({profile})"),
            );
        } else {
            notify_desktop_toast(
                rbus,
                "Android Compatibility",
                "Failed to queue Android app launch in App-Domain",
            );
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "none"))]
pub(super) use guest::{
    ensure_android_app_domain_running, has_android_app_bundle, launch_android_package,
};

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;
    use crate::app_domain::{AppsStatusSnapshot, VM_GRANT_ABI_OP, format_app_vm_args};

    #[test]
    fn android_package_and_aab_path_detection_handles_extensions_case_insensitively() {
        for valid_pkg in [
            "/home/alice/Downloads/F-Droid Client.apk",
            "/work/APP.APK",
            "/home/alice/Downloads/SplitGame_v2.xapk",
            "/mnt/usb/BUNDLE.XAPK",
            "/home/alice/Downloads/Release.aab",
            "/work/APP.AAB",
        ] {
            assert!(
                is_android_package_path(valid_pkg),
                "expected Android package path: {valid_pkg}"
            );
        }

        for aab in ["/home/alice/Downloads/Release.aab", "/work/APP.AAB"] {
            assert!(is_android_aab_path(aab), "expected .aab path: {aab}");
        }
        for non_aab in [
            "/home/alice/Downloads/F-Droid.apk",
            "/work/Split.xapk",
            "/work/.aab",
            "/work/release.aab.old",
            "/work/aab",
        ] {
            assert!(
                !is_android_aab_path(non_aab),
                "unexpected .aab match: {non_aab}"
            );
        }

        for rejected in [
            "",
            "/",
            "/work/readme.txt",
            "/work/notepad.exe",
            "/work/Demo.app",
            "/work/app.apk.txt",
            "/work/split.xapk.bak",
            "/work/release.aab.old",
            "/work/.apk",
            "/work/.xapk",
            "/work/.aab",
            "/work/App.apk/",
            "/work/Split.xapk/",
            "/work/Release.aab/",
            "/work/apk",
            "/work/xapk",
            "/work/aab",
        ] {
            assert!(
                !is_android_package_path(rejected),
                "expected rejected path: {rejected}"
            );
        }
    }

    #[test]
    fn derive_android_profile_from_path_sanitizes_bounds_and_falls_back_to_default() {
        for (path, expected) in [
            ("/home/alice/Downloads/F-Droid Client.apk", "f-droid-client"),
            ("/home/alice/Downloads/My_Game_v1.2.XAPK", "my_game_v1.2"),
            (
                "/home/alice/Downloads/org.fdroid.fdroid.APK",
                "org.fdroid.fdroid",
            ),
            ("/home/alice/Downloads/Release App.aab", "release-app"),
            ("/home/alice/..hidden..App.v1.2.apk", "hidden.app.v1.2"),
            ("/home/alice/---LeadingDash---.xapk", "leadingdash"),
            ("/home/alice/....apk", "default"),
            ("/home/alice/---.xapk", "default"),
            ("", "default"),
        ] {
            let derived = derive_android_profile_from_path(path);
            assert_eq!(derived, expected, "path={path}");
            assert!(
                is_valid_android_profile(&derived),
                "invalid profile: {derived}"
            );
        }

        let long_path = format!("/home/alice/{}.apk", "A".repeat(80));
        let long_profile = derive_android_profile_from_path(&long_path);
        assert_eq!(long_profile.len(), MAX_ANDROID_PROFILE_LEN);
        assert!(is_valid_android_profile(&long_profile));
    }

    #[test]
    fn android_app_vm_grants_args_and_status_snapshot_follow_least_privilege_contract() {
        assert_eq!(VM_GRANT_ABI_OP, 23);
        assert_eq!(ANDROID_APP_VM_JOB_NAME, "android-app-vm-srv");
        assert_eq!(
            ANDROID_APP_BUNDLE_BZIMAGE,
            "/var/pkg/android-domain/bzImage"
        );
        assert_eq!(ANDROID_APP_DOMAIN_BUNDLE_SCOPE, "/var/pkg/android-domain");

        assert_eq!(
            format_app_vm_args("/home/alice", "android", 2048, 14),
            "home=/home/alice domain=android ram_mib=2048 vfs_ep=14"
        );
        assert_eq!(
            format_app_vm_args("/vault", " android ", 64, 5),
            "home=/home/rustic domain=android ram_mib=256 vfs_ep=5"
        );

        let grants = android_app_vm_srv_grants("/home/alice");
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
            ResourceScope::Workspace(String::from("/var/pkg/android-domain"))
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
        let fallback_grants = android_app_vm_srv_grants("/etc/passwd");
        assert_eq!(
            fallback_grants[4].0,
            ResourceScope::Workspace(String::from("/home/rustic"))
        );

        let status_payload = Value::Map(vec![
            (String::from("android_running"), Value::Bool(true)),
            (String::from("android_enabled"), Value::Bool(true)),
            (String::from("ram_mib"), Value::U64(2048)),
            (String::from("pending_count"), Value::U64(4)),
        ]);
        let parsed = AppsStatusSnapshot::from_payload(&status_payload);
        assert!(parsed.android_running);
        assert!(parsed.android_enabled);
        assert_eq!(parsed.ram_mib, 2048);
        assert_eq!(parsed.pending_count, 4);
    }

    #[test]
    fn build_android_launch_request_validates_apk_xapk_and_rejects_aab_and_unsafe_inputs() {
        let apk_req = build_android_launch_request("  /home/alice/Downloads/F-Droid Client.apk  ")
            .expect("valid .apk launch");
        assert_eq!(
            (
                apk_req.service.as_str(),
                apk_req.action.as_str(),
                apk_req.resource.as_str()
            ),
            ("apps", "launch", "service:apps")
        );
        assert_eq!(
            apk_req.arg("app_id").and_then(Value::as_str),
            Some("f-droid-client")
        );
        assert_eq!(
            apk_req.arg("domain").and_then(Value::as_str),
            Some("android")
        );
        assert_eq!(
            apk_req.arg("args").and_then(Value::as_str),
            Some("/home/alice/Downloads/F-Droid Client.apk")
        );
        assert_eq!(
            apk_req.arg("prefix").and_then(Value::as_str),
            Some("f-droid-client")
        );

        let xapk_req = build_android_launch_request("/home/alice/Downloads/My_Game_v1.2.XAPK")
            .expect("valid .xapk launch");
        assert_eq!(
            xapk_req.arg("app_id").and_then(Value::as_str),
            Some("my_game_v1.2")
        );
        assert_eq!(
            xapk_req.arg("domain").and_then(Value::as_str),
            Some("android")
        );
        assert_eq!(
            xapk_req.arg("args").and_then(Value::as_str),
            Some("/home/alice/Downloads/My_Game_v1.2.XAPK")
        );
        assert_eq!(
            xapk_req.arg("prefix").and_then(Value::as_str),
            Some("my_game_v1.2")
        );

        for bad in [
            "",
            "/home/alice/Downloads/Release.aab",
            "/home/alice/Downloads/APP.AAB",
            "/home/alice/readme.txt",
            "/home/alice/notepad.exe",
            "/home/alice/Demo.app",
            "/home/alice/.apk",
            "/home/alice/.xapk",
            "/home/alice/../etc/evil.apk",
            "/home/alice/evil;rm.apk",
            "/home/alice/evil|cat.xapk",
            "/home/alice/bad$(id).apk",
            "/home/alice/back`tick`.xapk",
            "/home/alice/line\nbreak.apk",
            "/home/alice/null\0byte.xapk",
            &format!("/home/alice/{}.apk", "x".repeat(600)),
        ] {
            assert_eq!(build_android_launch_request(bad), None, "reject {bad}");
        }
    }
}
