// SPDX-License-Identifier: Apache-2.0
//! Android/Waydroid App-Domain bundle routing, per-app isolated profile naming,
//! `APP-CTRL v1` Android profile state/reset handling, and `apps.set_state` telemetry (`M108`).
#![forbid(unsafe_code)]

use alloc::{string::String, vec, vec::Vec};

use rustic_driver_vm_srv::{
    app_ctrl::{
        AndroidProfileEntry, AppCtrlMsg, MAX_ANDROID_PROFILE_NAME_LEN, ReadyInfo,
        encode_android_profile_list, encode_frame as encode_app_ctrl,
        is_valid_android_profile_name,
    },
    virtio_fs::VirtioFsBackend,
};
use rustic_sdk::rbus::{CallRequest, Value};

use crate::{
    mac_domain,
    vm_runner::{
        AppDomainKind, AppDomainVm, HostAppCommand, LINUX_BZIMAGE_PATH, LINUX_INITRD_PATH,
        WINDOWS_BZIMAGE_PATH, WINDOWS_INITRD_PATH, apps_state_call, kb, ks, ku,
    },
    wine_domain,
};

/// Canonical offline Android/Waydroid App-Domain kernel bundle path on `RusticFS`.
pub const ANDROID_BZIMAGE_PATH: &str = "/var/pkg/android-domain/bzImage";
/// Canonical offline Android/Waydroid App-Domain initramfs bundle path on `RusticFS`.
pub const ANDROID_INITRD_PATH: &str = "/var/pkg/android-domain/initramfs-android.cpio.gz";

/// Tracked Android/Waydroid profile state held by [`crate::vm_runner::AppDomainVm`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AndroidVmState {
    pub profiles: Vec<AndroidProfileEntry>,
}

/// Parses a strict `domain=<kind>` CLI token into [`AppDomainKind`].
pub(crate) fn parse_domain_kind(raw: &str) -> Option<AppDomainKind> {
    match raw {
        "linux" => Some(AppDomainKind::Linux),
        "windows" => Some(AppDomainKind::Windows),
        "macos" => Some(AppDomainKind::MacOs),
        "android" => Some(AppDomainKind::Android),
        "ios" => Some(AppDomainKind::Ios),
        _ => None,
    }
}

/// Returns `(bzImage, initramfs)` bundle paths for any [`AppDomainKind`].
pub const fn bundle_paths_for_kind(kind: AppDomainKind) -> (&'static str, &'static str) {
    match kind {
        AppDomainKind::Linux => (LINUX_BZIMAGE_PATH, LINUX_INITRD_PATH),
        AppDomainKind::Windows => (WINDOWS_BZIMAGE_PATH, WINDOWS_INITRD_PATH),
        AppDomainKind::MacOs => (mac_domain::MAC_BZIMAGE_PATH, mac_domain::MAC_INITRD_PATH),
        AppDomainKind::Android => (ANDROID_BZIMAGE_PATH, ANDROID_INITRD_PATH),
        AppDomainKind::Ios => (
            crate::ios_domain::IOS_BZIMAGE_PATH,
            crate::ios_domain::IOS_INITRD_PATH,
        ),
    }
}

/// Returns `(bzImage, initramfs)` bundle paths for `"ios"`, `"android"`, `"macos"`, `"windows"`, or `"linux"`.
pub fn bundle_paths_for_domain(domain: &str) -> (&'static str, &'static str) {
    match domain {
        "ios" => (
            crate::ios_domain::IOS_BZIMAGE_PATH,
            crate::ios_domain::IOS_INITRD_PATH,
        ),
        "android" => (ANDROID_BZIMAGE_PATH, ANDROID_INITRD_PATH),
        "macos" => (mac_domain::MAC_BZIMAGE_PATH, mac_domain::MAC_INITRD_PATH),
        "windows" => (WINDOWS_BZIMAGE_PATH, WINDOWS_INITRD_PATH),
        _ => (LINUX_BZIMAGE_PATH, LINUX_INITRD_PATH),
    }
}

fn is_generic_android_app_id(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "" | "waydroid"
            | "android"
            | "android-app"
            | "apk"
            | "xapk"
            | "aab"
            | "installer"
            | "package"
    )
}

fn extract_android_stem(path: &str) -> &str {
    let trimmed = path.trim().trim_end_matches(['/', '\\']);
    let base = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed).trim();
    let lower = base.to_ascii_lowercase();
    for ext in [".xapk", ".apk"] {
        if lower.ends_with(ext) && base.len() > ext.len() {
            return &base[..base.len() - ext.len()];
        }
    }
    base
}

fn sanitize_profile_stem(raw: &str) -> String {
    let mut out = String::new();
    let mut last_sep = false;
    for b in raw.bytes() {
        if out.len() >= MAX_ANDROID_PROFILE_NAME_LEN {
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
    out
}

/// Derives a strictly validated, isolated per-app Android/Waydroid profile name from `app_id`
/// and `target_path`, stripping `.apk`/`.xapk` suffixes and enforcing `[a-z0-9._-]{1,48}`.
///
/// Falls back cleanly to `"default"` when neither input produces a valid name.
pub fn derive_android_profile_name(app_id: &str, target_path: &str) -> String {
    let target_trimmed = target_path.trim();
    let app_trimmed = app_id.trim();

    let primary = if !target_trimmed.is_empty() && is_generic_android_app_id(app_trimmed) {
        sanitize_profile_stem(extract_android_stem(target_trimmed))
    } else if !app_trimmed.is_empty() {
        sanitize_profile_stem(extract_android_stem(app_trimmed))
    } else {
        sanitize_profile_stem(extract_android_stem(target_trimmed))
    };
    if is_valid_android_profile_name(&primary) {
        return primary;
    }

    if !target_trimmed.is_empty() {
        let fallback = sanitize_profile_stem(extract_android_stem(target_trimmed));
        if is_valid_android_profile_name(&fallback) {
            return fallback;
        }
    }
    String::from("default")
}

/// Parses a `reset_android_profile|<id>|<profile>` pending command line into `(request_id, profile)`.
pub fn parse_reset_android_profile_command(line: &str) -> Option<(u64, String)> {
    let mut parts = line.trim().split('|');
    let verb = parts.next()?;
    let id_str = parts.next()?;
    let profile = parts.next()?;
    if verb != "reset_android_profile" || parts.next().is_some() {
        return None;
    }
    let request_id = id_str.parse::<u64>().ok()?;
    if !is_valid_android_profile_name(profile) {
        return None;
    }
    Some((request_id, String::from(profile)))
}

/// Parses a `reset_android_profile|<id>|<profile>` line and encodes an
/// `APP_OP_ANDROID_PROFILE_RESET_REQ` frame.
pub fn encode_reset_android_profile_ctrl_frame(seq: u32, line: &str) -> Option<(u64, Vec<u8>)> {
    let (request_id, profile) = parse_reset_android_profile_command(line)?;
    Some((
        request_id,
        encode_app_ctrl(seq, &AppCtrlMsg::AndroidProfileResetReq(profile)),
    ))
}

/// Parses pending Android, macOS, or Wine prefix/profile reset command items.
pub(crate) fn parse_pending_reset_item(item: &Value) -> Option<HostAppCommand> {
    match item {
        Value::Str(line) => {
            if let Some((request_id, profile)) = parse_reset_android_profile_command(line) {
                return Some(HostAppCommand::ResetAndroidProfile {
                    request_id,
                    profile,
                });
            }
            mac_domain::parse_pending_reset_item(item)
        }
        Value::Map(_) => {
            if let Some(Value::Str(kind)) = item.get("kind")
                && kind == "reset_android_profile"
            {
                if let Some(Value::Str(line)) = item.get("command")
                    && let Some((request_id, profile)) = parse_reset_android_profile_command(line)
                {
                    return Some(HostAppCommand::ResetAndroidProfile {
                        request_id,
                        profile,
                    });
                }
                let request_id = item.get("request_id").and_then(Value::as_u64).unwrap_or(0);
                let profile = item
                    .get("profile")
                    .or_else(|| item.get("prefix"))
                    .and_then(Value::as_str)?;
                if !is_valid_android_profile_name(profile) {
                    return None;
                }
                return Some(HostAppCommand::ResetAndroidProfile {
                    request_id,
                    profile: String::from(profile),
                });
            }
            mac_domain::parse_pending_reset_item(item)
        }
        _ => None,
    }
}

fn has_android_pkg_ext(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    lower.ends_with(".apk") || lower.ends_with(".xapk")
}

/// Resolves the `prefix` field for an outbound `APP_OP_LAUNCH_REQ` across all four domains.
pub(crate) fn resolve_launch_prefix(
    req_domain: &str,
    vm_domain: AppDomainKind,
    app_id: &str,
    url: &str,
    args: &str,
    prefix: &str,
) -> String {
    let effective = if req_domain.is_empty() {
        vm_domain.as_str()
    } else {
        req_domain
    };
    if effective == "android" {
        if is_valid_android_profile_name(prefix) {
            return String::from(prefix);
        }
        let target = if has_android_pkg_ext(args) && !has_android_pkg_ext(url) {
            args
        } else if !url.trim().is_empty() {
            url
        } else {
            args
        };
        return derive_android_profile_name(app_id, target);
    }
    mac_domain::resolve_launch_prefix(req_domain, vm_domain, app_id, url, args, prefix)
}

/// Builds domain-specific inventory list requests to queue immediately after guest `Ready`.
pub(crate) fn post_ready_list_reqs(ready: &ReadyInfo, domain: AppDomainKind) -> Vec<AppCtrlMsg> {
    let mut out = Vec::new();
    if ready.wine || domain == AppDomainKind::Windows {
        out.push(AppCtrlMsg::WinePrefixListReq);
    }
    if ready.mac || domain == AppDomainKind::MacOs {
        out.push(AppCtrlMsg::MacPrefixListReq);
    }
    if ready.android || domain == AppDomainKind::Android {
        out.push(AppCtrlMsg::AndroidProfileListReq);
    }
    out
}

/// Handles Android, macOS, and Wine inbound `APP-CTRL v1` responses and returns an optional follow-up.
pub(crate) fn handle_ctrl_msg(
    wine: &mut wine_domain::WineVmState,
    mac: &mut mac_domain::MacVmState,
    android: &mut AndroidVmState,
    msg: AppCtrlMsg,
    state_dirty: &mut bool,
) -> Option<AppCtrlMsg> {
    match msg {
        AppCtrlMsg::AndroidProfileListResp(profiles) => {
            android.profiles = profiles;
            *state_dirty = true;
            None
        }
        AppCtrlMsg::AndroidProfileResetResp(_) => {
            *state_dirty = true;
            Some(AppCtrlMsg::AndroidProfileListReq)
        }
        other => mac_domain::handle_ctrl_msg(wine, mac, other, state_dirty),
    }
}

/// Appends Android/Waydroid bundle presence and telemetry arguments to an `apps.set_state` call.
pub(crate) fn append_android_state_args(
    args: &mut Vec<(String, Value)>,
    domain: AppDomainKind,
    running: bool,
    bundle_present: bool,
    ready: &ReadyInfo,
    android: &AndroidVmState,
) {
    args.push(kb(
        "android_running",
        running && domain == AppDomainKind::Android,
    ));
    if domain == AppDomainKind::Android {
        args.retain(|(k, _)| k != "bundle_present");
        args.push(kb("android_bundle_present", bundle_present));
    }
    if domain == AppDomainKind::Android
        || ready.android
        || !ready.android_runtime.is_empty()
        || !ready.android_abi.is_empty()
        || ready.android_binder
        || !android.profiles.is_empty()
    {
        args.push(ks("android_runtime", &ready.android_runtime));
        args.push(ks("android_abi", &ready.android_abi));
        args.push(kb("android_binder_ready", running && ready.android_binder));
        args.push(ks(
            "android_profiles_tsv",
            &encode_android_profile_list(&android.profiles),
        ));
    }
}

/// Builds an `apps.set_state` telemetry call for a live quad-domain [`AppDomainVm`].
pub(crate) fn build_set_state_request<B: VirtioFsBackend>(
    vm: &mut AppDomainVm<B>,
    vm_pid: u64,
    running: bool,
    bundle_present: bool,
) -> CallRequest {
    let mut req = mac_domain::build_set_state_request(vm, vm_pid, running, bundle_present);
    append_android_state_args(
        &mut req.args,
        vm.domain,
        running,
        bundle_present,
        &vm.ready_info,
        &vm.android,
    );
    req
}

/// Builds a standby `apps.set_state` request for Linux, Windows, macOS, or Android App-Domains.
pub(crate) fn build_standby_state_request(
    vm_pid: u64,
    bundle_present: bool,
    domain: AppDomainKind,
) -> CallRequest {
    if domain == AppDomainKind::Android {
        return apps_state_call(vec![
            kb("linux_running", false),
            kb("windows_running", false),
            kb("macos_running", false),
            kb("android_running", false),
            ku("vm_pid", vm_pid),
            ks("distro", "android-standby"),
            ks("kernel_ver", ""),
            kb("wayland_ready", false),
            kb("firefox_available", false),
            kb("wine_available", false),
            kb("home_mounted", false),
            kb("android_bundle_present", bundle_present),
            ks("android_runtime", ""),
            ks("android_abi", ""),
            kb("android_binder_ready", false),
            ks("android_profiles_tsv", ""),
        ]);
    }
    mac_domain::build_standby_state_request(vm_pid, bundle_present, domain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm_runner::{AppDomainVm, AppVmArgs, parse_pending_commands};
    use rustic_driver_vm_srv::{
        app_ctrl::{
            APP_OP_ANDROID_PROFILE_RESET_REQ, AndroidProfileResetResult, AppCtrlStream,
            decode_frame as decode_app_ctrl, decode_raw_frame,
        },
        virtio_fs::MockVirtioFsBackend,
    };
    use rustic_sdk::vm::VmVcpuState;

    #[test]
    fn bundle_paths_and_args_support_quad_domains() {
        assert_eq!(
            bundle_paths_for_domain("android"),
            (
                "/var/pkg/android-domain/bzImage",
                "/var/pkg/android-domain/initramfs-android.cpio.gz"
            )
        );
        assert_eq!(
            mac_domain::bundle_paths_for_domain("android"),
            (ANDROID_BZIMAGE_PATH, ANDROID_INITRD_PATH)
        );
        assert_eq!(
            bundle_paths_for_domain("macos"),
            (mac_domain::MAC_BZIMAGE_PATH, mac_domain::MAC_INITRD_PATH)
        );
        assert_eq!(
            bundle_paths_for_domain("windows"),
            (WINDOWS_BZIMAGE_PATH, WINDOWS_INITRD_PATH)
        );
        assert_eq!(
            bundle_paths_for_domain("linux"),
            (LINUX_BZIMAGE_PATH, LINUX_INITRD_PATH)
        );

        let parsed =
            AppVmArgs::parse_strict("home=/home/alice domain=android ram_mib=2048 vfs_ep=12")
                .unwrap();
        assert_eq!(parsed.home, "/home/alice");
        assert_eq!(parsed.domain, AppDomainKind::Android);
        assert_eq!(parsed.domain.as_str(), "android");
        assert_eq!(
            parsed.domain.bundle_paths(),
            (ANDROID_BZIMAGE_PATH, ANDROID_INITRD_PATH)
        );
    }

    #[test]
    fn derive_android_profile_name_strips_apk_xapk_and_sanitizes() {
        assert_eq!(
            derive_android_profile_name("", "/home/alice/Downloads/F-Droid Client.apk"),
            "f-droid-client"
        );
        assert_eq!(
            derive_android_profile_name("waydroid", "/home/alice/Downloads/My_Game_v1.2.XAPK"),
            "my_game_v1.2"
        );
        assert_eq!(
            derive_android_profile_name("android", "/home/alice/Downloads/org.fdroid.fdroid.APK"),
            "org.fdroid.fdroid"
        );
        assert_eq!(
            derive_android_profile_name("org.mozilla.fennec_fdroid", ""),
            "org.mozilla.fennec_fdroid"
        );
        assert_eq!(derive_android_profile_name("...a..b...", ""), "a.b");
        assert_eq!(derive_android_profile_name("...", ""), "default");
        let long = derive_android_profile_name(&"a".repeat(80), "");
        assert_eq!(long.len(), MAX_ANDROID_PROFILE_NAME_LEN);
        assert!(is_valid_android_profile_name(&long));
    }

    #[test]
    fn parse_reset_android_profile_command_validates_and_encodes_app_ctrl_frame() {
        assert_eq!(
            parse_reset_android_profile_command("reset_android_profile|42|org.fdroid.fdroid"),
            Some((42, String::from("org.fdroid.fdroid")))
        );
        for bad in [
            "",
            "reset_mac_prefix|42|default",
            "reset_android_profile|notnum|default",
            "reset_android_profile|42|../home",
            "reset_android_profile|42|.hidden",
            "reset_android_profile|42|foo/bar",
            "reset_android_profile|42|default|extra",
        ] {
            assert_eq!(
                parse_reset_android_profile_command(bad),
                None,
                "expected reject `{bad}`"
            );
            assert!(encode_reset_android_profile_ctrl_frame(7, bad).is_none());
        }

        let (req_id, wire) =
            encode_reset_android_profile_ctrl_frame(14, "reset_android_profile|21|default")
                .expect("valid reset frame");
        assert_eq!(req_id, 21);
        assert_eq!(
            decode_raw_frame(&wire).unwrap().opcode,
            APP_OP_ANDROID_PROFILE_RESET_REQ
        );
        let decoded = decode_app_ctrl(&wire).unwrap();
        assert_eq!(decoded.seq, 14);
        assert_eq!(
            decoded.msg,
            AppCtrlMsg::AndroidProfileResetReq(String::from("default"))
        );
    }

    #[test]
    fn android_app_domain_vm_ready_state_and_commands_roundtrip() {
        let mut vm = AppDomainVm::new(
            VmVcpuState::new_protected_mode(0x1000, 0x3000),
            MockVirtioFsBackend::new("/home/alice"),
            "/home/alice",
            AppDomainKind::Android,
        );
        vm.ready_info = ReadyInfo {
            kernel: String::from("6.12.24-android"),
            distro: String::from("debian-12"),
            wayland: true,
            firefox: false,
            wine: false,
            home_mounted: true,
            app_count: 3,
            android: true,
            android_runtime: String::from("waydroid"),
            android_abi: String::from("x86_64+arm64"),
            android_binder: true,
            android_profiles: 1,
            ..ReadyInfo::default()
        };

        assert_eq!(
            post_ready_list_reqs(&vm.ready_info, vm.domain),
            vec![AppCtrlMsg::AndroidProfileListReq]
        );

        let follow = handle_ctrl_msg(
            &mut vm.wine,
            &mut vm.mac,
            &mut vm.android,
            AppCtrlMsg::AndroidProfileListResp(vec![AndroidProfileEntry {
                profile: String::from("default"),
                runtime: String::from("waydroid"),
                abi: String::from("x86_64+arm64"),
                app_count: 3,
                status: String::from("ready"),
            }]),
            &mut vm.state_dirty,
        );
        assert!(follow.is_none());
        assert!(vm.state_dirty);

        let set_state = vm.build_set_state_request(108, true, true);
        assert_eq!(set_state.arg("android_running"), Some(&Value::Bool(true)));
        assert_eq!(set_state.arg("linux_running"), Some(&Value::Bool(false)));
        assert_eq!(set_state.arg("windows_running"), Some(&Value::Bool(false)));
        assert_eq!(set_state.arg("macos_running"), Some(&Value::Bool(false)));
        assert_eq!(
            set_state.arg("android_bundle_present"),
            Some(&Value::Bool(true))
        );
        assert_eq!(set_state.arg("bundle_present"), None);
        assert_eq!(set_state.arg("win_bundle_present"), None);
        assert_eq!(set_state.arg("mac_bundle_present"), None);
        assert_eq!(
            set_state.arg("android_runtime"),
            Some(&Value::Str(String::from("waydroid")))
        );
        assert_eq!(
            set_state.arg("android_abi"),
            Some(&Value::Str(String::from("x86_64+arm64")))
        );
        assert_eq!(
            set_state.arg("android_binder_ready"),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            set_state.arg("android_profiles_tsv"),
            Some(&Value::Str(String::from(
                "default\twaydroid\tx86_64+arm64\t3\tready\n"
            )))
        );

        let standby = build_standby_state_request(108, false, AppDomainKind::Android);
        assert_eq!(standby.arg("android_running"), Some(&Value::Bool(false)));
        assert_eq!(
            standby.arg("android_bundle_present"),
            Some(&Value::Bool(false))
        );
        assert_eq!(standby.arg("bundle_present"), None);
        assert_eq!(standby.arg("win_bundle_present"), None);
        assert_eq!(standby.arg("mac_bundle_present"), None);
        assert_eq!(
            standby.arg("distro"),
            Some(&Value::Str(String::from("android-standby")))
        );

        let resp = Value::Map(vec![(
            String::from("pending_commands"),
            Value::List(vec![
                Value::Str(String::from("reset_android_profile|7|default")),
                Value::Map(vec![
                    ks("kind", "reset_android_profile"),
                    ku("request_id", 8),
                    ks("profile", "work-apk"),
                    ks("prefix", "work-apk"),
                    ks("command", "reset_android_profile|8|work-apk"),
                ]),
                Value::Map(vec![
                    ks("kind", "launch"),
                    ks("app_id", "waydroid"),
                    ks("url", ""),
                    ks("args", "/home/alice/Downloads/F-Droid.apk"),
                    ks("domain", "android"),
                    ks("prefix", ""),
                ]),
                Value::Map(vec![
                    ks("kind", "launch"),
                    ks("app_id", "org.fdroid.fdroid"),
                    ks("url", ""),
                    ks("args", "/home/alice/Downloads/Split.xapk"),
                    ks("domain", "android"),
                    ks("prefix", "custom-android"),
                ]),
            ]),
        )]);
        let cmds = parse_pending_commands(&resp);
        assert_eq!(cmds.len(), 4);
        vm.apply_pending_commands(&cmds);

        let mut st = AppCtrlStream::new();
        st.push_bytes(&vm.app_ctrl_tx.drain(..).collect::<Vec<u8>>());
        assert_eq!(
            st.pop_frame().unwrap().msg,
            AppCtrlMsg::AndroidProfileResetReq(String::from("default"))
        );
        assert_eq!(
            st.pop_frame().unwrap().msg,
            AppCtrlMsg::AndroidProfileResetReq(String::from("work-apk"))
        );
        assert!(matches!(
            st.pop_frame().unwrap().msg,
            AppCtrlMsg::LaunchReq(r) if r.domain == "android" && r.prefix == "f-droid"
        ));
        assert!(matches!(
            st.pop_frame().unwrap().msg,
            AppCtrlMsg::LaunchReq(r) if r.domain == "android" && r.prefix == "custom-android"
        ));

        let requery = handle_ctrl_msg(
            &mut vm.wine,
            &mut vm.mac,
            &mut vm.android,
            AppCtrlMsg::AndroidProfileResetResp(AndroidProfileResetResult {
                ok: true,
                profile: String::from("default"),
                error: String::new(),
            }),
            &mut vm.state_dirty,
        );
        assert_eq!(requery, Some(AppCtrlMsg::AndroidProfileListReq));
    }
}
