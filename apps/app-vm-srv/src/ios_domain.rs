// SPDX-License-Identifier: Apache-2.0
//! iOS compatibility (touchHLE + Darling simulator) App-Domain bundle routing,
//! per-app isolated prefix naming, `APP-CTRL v1` iOS prefix state/reset handling,
//! and `apps.set_state` telemetry (`M110`).
#![forbid(unsafe_code)]

use alloc::{string::String, vec, vec::Vec};

use rustic_driver_vm_srv::{
    app_ctrl::{
        AppCtrlMsg, ClipboardSync, IosPrefixEntry, KillRequest, LaunchRequest,
        MAX_IOS_PREFIX_NAME_LEN, ReadyInfo, encode_frame as encode_app_ctrl,
        encode_ios_prefix_list, is_valid_ios_prefix_name,
    },
    virtio_fs::VirtioFsBackend,
};
use rustic_sdk::rbus::{CallRequest, Value};

use crate::{
    android_domain, mac_domain,
    vm_runner::{
        AppDomainKind, AppDomainVm, HostAppCommand, LINUX_BZIMAGE_PATH, LINUX_INITRD_PATH,
        WINDOWS_BZIMAGE_PATH, WINDOWS_INITRD_PATH, apps_state_call, kb, ks, ku,
    },
    wine_domain,
};

/// Canonical offline iOS compatibility App-Domain kernel bundle path on `RusticFS`.
pub const IOS_BZIMAGE_PATH: &str = "/var/pkg/ios-domain/bzImage";
/// Canonical offline iOS compatibility App-Domain initramfs bundle path on `RusticFS`.
pub const IOS_INITRD_PATH: &str = "/var/pkg/ios-domain/initramfs-ios.cpio.gz";

/// Tracked iOS compatibility prefix state held by [`crate::vm_runner::AppDomainVm`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IosVmState {
    pub prefixes: Vec<IosPrefixEntry>,
}

/// Parses a strict `domain=<kind>` CLI token across all five domains.
pub(crate) fn parse_domain_kind(raw: &str) -> Option<AppDomainKind> {
    if raw == "ios" {
        return Some(AppDomainKind::Ios);
    }
    android_domain::parse_domain_kind(raw)
}

/// Returns `(bzImage, initramfs)` bundle paths for any [`AppDomainKind`].
pub const fn bundle_paths_for_kind(kind: AppDomainKind) -> (&'static str, &'static str) {
    android_domain::bundle_paths_for_kind(kind)
}

/// Returns `(bzImage, initramfs)` bundle paths for `"ios"`, `"android"`, `"macos"`,
/// `"windows"`, or `"linux"`.
pub fn bundle_paths_for_domain(domain: &str) -> (&'static str, &'static str) {
    match domain {
        "ios" => (IOS_BZIMAGE_PATH, IOS_INITRD_PATH),
        "android" => (
            android_domain::ANDROID_BZIMAGE_PATH,
            android_domain::ANDROID_INITRD_PATH,
        ),
        "macos" => (mac_domain::MAC_BZIMAGE_PATH, mac_domain::MAC_INITRD_PATH),
        "windows" => (WINDOWS_BZIMAGE_PATH, WINDOWS_INITRD_PATH),
        _ => (LINUX_BZIMAGE_PATH, LINUX_INITRD_PATH),
    }
}

fn is_generic_ios_app_id(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "" | "ios"
            | "ios-app"
            | "touchhle"
            | "darling"
            | "darling-ios"
            | "ipa"
            | "app"
            | "simulator"
            | "installer"
    )
}

fn extract_ios_stem(path: &str) -> &str {
    let trimmed = path.trim().trim_end_matches(['/', '\\']);
    let base = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed).trim();
    let lower = base.to_ascii_lowercase();
    for ext in [".ipa", ".app"] {
        if lower.ends_with(ext) && base.len() > ext.len() {
            return &base[..base.len() - ext.len()];
        }
    }
    base
}

fn sanitize_prefix_stem(raw: &str) -> String {
    let mut out = String::new();
    let mut last_sep = false;
    for b in raw.bytes() {
        if out.len() >= MAX_IOS_PREFIX_NAME_LEN {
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

/// Derives a strictly validated, isolated per-app iOS prefix name from `app_id`
/// and `target_path`, stripping `.ipa`/`.app` suffixes and enforcing `[a-z0-9._-]{1,48}`.
///
/// Falls back cleanly to `"ios-app"` when neither input produces a valid name.
pub fn derive_ios_prefix_name(app_id: &str, target_path: &str) -> String {
    let target_trimmed = target_path.trim();
    let app_trimmed = app_id.trim();

    let primary = if !target_trimmed.is_empty() && is_generic_ios_app_id(app_trimmed) {
        sanitize_prefix_stem(extract_ios_stem(target_trimmed))
    } else if !app_trimmed.is_empty() {
        sanitize_prefix_stem(extract_ios_stem(app_trimmed))
    } else {
        sanitize_prefix_stem(extract_ios_stem(target_trimmed))
    };
    if is_valid_ios_prefix_name(&primary) {
        return primary;
    }

    if !target_trimmed.is_empty() {
        let fallback = sanitize_prefix_stem(extract_ios_stem(target_trimmed));
        if is_valid_ios_prefix_name(&fallback) {
            return fallback;
        }
    }
    String::from("ios-app")
}

/// Parses a `reset_ios_prefix|<id>|<prefix>` pending command line into `(request_id, prefix)`.
pub fn parse_reset_ios_prefix_command(line: &str) -> Option<(u64, String)> {
    let mut parts = line.trim().split('|');
    let verb = parts.next()?;
    let id_str = parts.next()?;
    let prefix = parts.next()?;
    if verb != "reset_ios_prefix" || parts.next().is_some() {
        return None;
    }
    let request_id = id_str.parse::<u64>().ok()?;
    if !is_valid_ios_prefix_name(prefix) {
        return None;
    }
    Some((request_id, String::from(prefix)))
}

/// Parses a `reset_ios_prefix|<id>|<prefix>` line and encodes an
/// `APP_OP_IOS_PREFIX_RESET_REQ` frame.
pub fn encode_reset_ios_prefix_ctrl_frame(seq: u32, line: &str) -> Option<(u64, Vec<u8>)> {
    let (request_id, prefix) = parse_reset_ios_prefix_command(line)?;
    Some((
        request_id,
        encode_app_ctrl(seq, &AppCtrlMsg::IosPrefixResetReq(prefix)),
    ))
}

/// Parses pending iOS, Android, macOS, or Wine prefix/profile reset command items.
pub(crate) fn parse_pending_reset_item(item: &Value) -> Option<HostAppCommand> {
    match item {
        Value::Str(line) => {
            if let Some((request_id, prefix)) = parse_reset_ios_prefix_command(line) {
                return Some(HostAppCommand::ResetIosPrefix { request_id, prefix });
            }
            android_domain::parse_pending_reset_item(item)
        }
        Value::Map(_) => {
            if let Some(Value::Str(kind)) = item.get("kind")
                && kind == "reset_ios_prefix"
            {
                if let Some(Value::Str(line)) = item.get("command")
                    && let Some((request_id, prefix)) = parse_reset_ios_prefix_command(line)
                {
                    return Some(HostAppCommand::ResetIosPrefix { request_id, prefix });
                }
                let request_id = item.get("request_id").and_then(Value::as_u64).unwrap_or(0);
                let prefix = item.get("prefix").and_then(Value::as_str)?;
                if !is_valid_ios_prefix_name(prefix) {
                    return None;
                }
                return Some(HostAppCommand::ResetIosPrefix {
                    request_id,
                    prefix: String::from(prefix),
                });
            }
            android_domain::parse_pending_reset_item(item)
        }
        _ => None,
    }
}

fn has_ios_bundle_ext(raw: &str) -> bool {
    let lower = raw
        .trim()
        .trim_end_matches(['/', '\\'])
        .to_ascii_lowercase();
    lower.ends_with(".ipa") || lower.ends_with(".app")
}

/// Resolves the `prefix` field for an outbound `APP_OP_LAUNCH_REQ` across all five domains.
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
    if effective == "ios" {
        if is_valid_ios_prefix_name(prefix) {
            return String::from(prefix);
        }
        let target = if has_ios_bundle_ext(args) && !has_ios_bundle_ext(url) {
            args
        } else if !url.trim().is_empty() {
            url
        } else {
            args
        };
        return derive_ios_prefix_name(app_id, target);
    }
    android_domain::resolve_launch_prefix(req_domain, vm_domain, app_id, url, args, prefix)
}

/// Translates a queued [`HostAppCommand`] into an outbound `APP-CTRL v1` message.
pub(crate) fn host_cmd_to_ctrl_msg(
    vm_domain: AppDomainKind,
    cmd: &HostAppCommand,
) -> Option<AppCtrlMsg> {
    match cmd {
        HostAppCommand::Launch {
            app_id,
            url,
            args,
            domain,
            prefix,
        } => Some(AppCtrlMsg::LaunchReq(LaunchRequest {
            app_id: app_id.clone(),
            exec: String::new(),
            arg: args.clone(),
            url: url.clone(),
            domain: if domain.is_empty() {
                String::from(vm_domain.as_str())
            } else {
                domain.clone()
            },
            prefix: resolve_launch_prefix(domain, vm_domain, app_id, url, args, prefix),
        })),
        HostAppCommand::ResetPrefix { prefix, .. } => {
            Some(AppCtrlMsg::WinePrefixResetReq(prefix.clone()))
        }
        HostAppCommand::ResetMacPrefix { prefix, .. } => {
            Some(AppCtrlMsg::MacPrefixResetReq(prefix.clone()))
        }
        HostAppCommand::ResetAndroidProfile { profile, .. } => {
            Some(AppCtrlMsg::AndroidProfileResetReq(profile.clone()))
        }
        HostAppCommand::ResetIosPrefix { prefix, .. } => {
            Some(AppCtrlMsg::IosPrefixResetReq(prefix.clone()))
        }
        HostAppCommand::Stop { pid, force } => Some(AppCtrlMsg::KillReq(KillRequest {
            pid: *pid,
            signal: if *force { 9 } else { 15 },
        })),
        HostAppCommand::Clipboard { direction, text } if direction == "host_to_guest" => Some(
            AppCtrlMsg::ClipboardSync(ClipboardSync::host_to_guest(text.clone())),
        ),
        HostAppCommand::Clipboard { .. } => None,
    }
}

/// Builds domain-specific inventory list requests to queue immediately after guest `Ready`.
pub(crate) fn post_ready_list_reqs(ready: &ReadyInfo, domain: AppDomainKind) -> Vec<AppCtrlMsg> {
    let mut out = android_domain::post_ready_list_reqs(ready, domain);
    if ready.ios || domain == AppDomainKind::Ios {
        out.push(AppCtrlMsg::IosPrefixListReq);
    }
    out
}

/// Handles iOS, Android, macOS, and Wine inbound `APP-CTRL v1` responses and returns
/// an optional follow-up request.
pub(crate) fn handle_ctrl_msg(
    wine: &mut wine_domain::WineVmState,
    mac: &mut mac_domain::MacVmState,
    android: &mut android_domain::AndroidVmState,
    ios: &mut IosVmState,
    msg: AppCtrlMsg,
    state_dirty: &mut bool,
) -> Option<AppCtrlMsg> {
    match msg {
        AppCtrlMsg::IosPrefixListResp(prefixes) => {
            ios.prefixes = prefixes;
            *state_dirty = true;
            None
        }
        AppCtrlMsg::IosPrefixResetResp(_) => {
            *state_dirty = true;
            Some(AppCtrlMsg::IosPrefixListReq)
        }
        other => android_domain::handle_ctrl_msg(wine, mac, android, other, state_dirty),
    }
}

/// Appends iOS compatibility bundle presence and telemetry arguments to an `apps.set_state` call.
pub(crate) fn append_ios_state_args(
    args: &mut Vec<(String, Value)>,
    domain: AppDomainKind,
    running: bool,
    bundle_present: bool,
    ready: &ReadyInfo,
    ios: &IosVmState,
) {
    args.push(kb("ios_running", running && domain == AppDomainKind::Ios));
    if domain == AppDomainKind::Ios {
        args.retain(|(k, _)| k != "bundle_present");
        args.push(kb("ios_bundle_present", bundle_present));
    }
    if domain == AppDomainKind::Ios
        || ready.ios
        || !ready.ios_runtime.is_empty()
        || ready.ios_touchhle
        || ready.ios_sim_darling
        || !ios.prefixes.is_empty()
    {
        args.push(ks("ios_runtime", &ready.ios_runtime));
        args.push(kb("ios_touchhle_ready", running && ready.ios_touchhle));
        args.push(kb(
            "ios_sim_darling_ready",
            running && ready.ios_sim_darling,
        ));
        args.push(ks(
            "ios_prefixes_tsv",
            &encode_ios_prefix_list(&ios.prefixes),
        ));
    }
}

/// Builds an `apps.set_state` telemetry call for a live quint-domain [`AppDomainVm`].
pub(crate) fn build_set_state_request<B: VirtioFsBackend>(
    vm: &mut AppDomainVm<B>,
    vm_pid: u64,
    running: bool,
    bundle_present: bool,
) -> CallRequest {
    let mut req = android_domain::build_set_state_request(vm, vm_pid, running, bundle_present);
    append_ios_state_args(
        &mut req.args,
        vm.domain,
        running,
        bundle_present,
        &vm.ready_info,
        &vm.ios,
    );
    req
}

/// Builds a standby `apps.set_state` request for Linux, Windows, macOS, Android, or iOS App-Domains.
pub(crate) fn build_standby_state_request(
    vm_pid: u64,
    bundle_present: bool,
    domain: AppDomainKind,
) -> CallRequest {
    if domain == AppDomainKind::Ios {
        return apps_state_call(vec![
            kb("linux_running", false),
            kb("windows_running", false),
            kb("macos_running", false),
            kb("android_running", false),
            kb("ios_running", false),
            ku("vm_pid", vm_pid),
            ks("distro", "ios-standby"),
            ks("kernel_ver", ""),
            kb("wayland_ready", false),
            kb("firefox_available", false),
            kb("wine_available", false),
            kb("home_mounted", false),
            kb("ios_bundle_present", bundle_present),
            ks("ios_runtime", ""),
            kb("ios_touchhle_ready", false),
            kb("ios_sim_darling_ready", false),
            ks("ios_prefixes_tsv", ""),
        ]);
    }
    android_domain::build_standby_state_request(vm_pid, bundle_present, domain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm_runner::{AppDomainVm, AppVmArgs, parse_pending_commands};
    use rustic_driver_vm_srv::{
        app_ctrl::{
            APP_OP_IOS_PREFIX_RESET_REQ, AppCtrlStream, IosPrefixResetResult,
            decode_frame as decode_app_ctrl, decode_raw_frame,
        },
        virtio_fs::MockVirtioFsBackend,
    };
    use rustic_sdk::vm::VmVcpuState;

    #[test]
    fn bundle_paths_and_args_support_quint_domains() {
        assert_eq!(
            bundle_paths_for_domain("ios"),
            (
                "/var/pkg/ios-domain/bzImage",
                "/var/pkg/ios-domain/initramfs-ios.cpio.gz"
            )
        );
        assert_eq!(
            android_domain::bundle_paths_for_domain("ios"),
            (IOS_BZIMAGE_PATH, IOS_INITRD_PATH)
        );
        assert_eq!(
            mac_domain::bundle_paths_for_domain("ios"),
            (IOS_BZIMAGE_PATH, IOS_INITRD_PATH)
        );
        assert_eq!(
            bundle_paths_for_domain("android"),
            (
                android_domain::ANDROID_BZIMAGE_PATH,
                android_domain::ANDROID_INITRD_PATH
            )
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
            AppVmArgs::parse_strict("home=/home/alice domain=ios ram_mib=2048 vfs_ep=15").unwrap();
        assert_eq!(parsed.home, "/home/alice");
        assert_eq!(parsed.domain, AppDomainKind::Ios);
        assert_eq!(parsed.domain.as_str(), "ios");
        assert_eq!(
            parsed.domain.bundle_paths(),
            (IOS_BZIMAGE_PATH, IOS_INITRD_PATH)
        );
    }

    #[test]
    fn derive_ios_prefix_name_strips_ipa_app_sanitizes_and_falls_back_to_ios_app() {
        assert_eq!(
            derive_ios_prefix_name("", "/home/alice/Downloads/Super Monkey Ball.ipa"),
            "super-monkey-ball"
        );
        assert_eq!(
            derive_ios_prefix_name("touchhle", "/home/alice/Applications/RetroGame_v1.2.APP/"),
            "retrogame_v1.2"
        );
        assert_eq!(
            derive_ios_prefix_name("ios", "/home/alice/Downloads/com.example.Demo.IPA"),
            "com.example.demo"
        );
        assert_eq!(
            derive_ios_prefix_name("com.example.sim_demo", ""),
            "com.example.sim_demo"
        );
        assert_eq!(derive_ios_prefix_name("...a..b...", ""), "a.b");
        assert_eq!(derive_ios_prefix_name("...", ""), "ios-app");
        assert_eq!(derive_ios_prefix_name("", ""), "ios-app");
        let long = derive_ios_prefix_name(&"i".repeat(80), "");
        assert_eq!(long.len(), MAX_IOS_PREFIX_NAME_LEN);
        assert!(is_valid_ios_prefix_name(&long));
    }

    #[test]
    fn parse_reset_ios_prefix_command_validates_and_encodes_app_ctrl_frame() {
        assert_eq!(
            parse_reset_ios_prefix_command("reset_ios_prefix|42|com.example.demo"),
            Some((42, String::from("com.example.demo")))
        );
        for bad in [
            "",
            "reset_mac_prefix|42|ios-app",
            "reset_android_profile|42|ios-app",
            "reset_ios_prefix|notnum|ios-app",
            "reset_ios_prefix|42|../home",
            "reset_ios_prefix|42|.hidden",
            "reset_ios_prefix|42|foo/bar",
            "reset_ios_prefix|42|ios-app|extra",
        ] {
            assert_eq!(
                parse_reset_ios_prefix_command(bad),
                None,
                "expected reject `{bad}`"
            );
            assert!(encode_reset_ios_prefix_ctrl_frame(7, bad).is_none());
        }

        let (req_id, wire) =
            encode_reset_ios_prefix_ctrl_frame(16, "reset_ios_prefix|29|monkeyball")
                .expect("valid reset frame");
        assert_eq!(req_id, 29);
        assert_eq!(
            decode_raw_frame(&wire).unwrap().opcode,
            APP_OP_IOS_PREFIX_RESET_REQ
        );
        let decoded = decode_app_ctrl(&wire).unwrap();
        assert_eq!(decoded.seq, 16);
        assert_eq!(
            decoded.msg,
            AppCtrlMsg::IosPrefixResetReq(String::from("monkeyball"))
        );
    }

    #[test]
    fn ios_app_domain_vm_ready_state_and_commands_roundtrip() {
        let mut vm = AppDomainVm::new(
            VmVcpuState::new_protected_mode(0x1000, 0x3000),
            MockVirtioFsBackend::new("/home/alice"),
            "/home/alice",
            AppDomainKind::Ios,
        );
        vm.ready_info = ReadyInfo {
            kernel: String::from("6.12.24-ios"),
            distro: String::from("debian-12"),
            wayland: true,
            firefox: false,
            wine: false,
            home_mounted: true,
            app_count: 2,
            ios: true,
            ios_runtime: String::from("touchhle+darling"),
            ios_touchhle: true,
            ios_sim_darling: true,
            ios_prefixes: 1,
            ..ReadyInfo::default()
        };

        assert_eq!(
            post_ready_list_reqs(&vm.ready_info, vm.domain),
            vec![AppCtrlMsg::IosPrefixListReq]
        );

        let follow = handle_ctrl_msg(
            &mut vm.wine,
            &mut vm.mac,
            &mut vm.android,
            &mut vm.ios,
            AppCtrlMsg::IosPrefixListResp(vec![IosPrefixEntry {
                prefix: String::from("monkeyball"),
                runtime: String::from("touchhle"),
                arch: String::from("armv7"),
                app_count: 2,
                status: String::from("ready"),
            }]),
            &mut vm.state_dirty,
        );
        assert!(follow.is_none());
        assert!(vm.state_dirty);

        let set_state = vm.build_set_state_request(110, true, true);
        assert_eq!(set_state.arg("ios_running"), Some(&Value::Bool(true)));
        assert_eq!(set_state.arg("linux_running"), Some(&Value::Bool(false)));
        assert_eq!(set_state.arg("windows_running"), Some(&Value::Bool(false)));
        assert_eq!(set_state.arg("macos_running"), Some(&Value::Bool(false)));
        assert_eq!(set_state.arg("android_running"), Some(&Value::Bool(false)));
        assert_eq!(
            set_state.arg("ios_bundle_present"),
            Some(&Value::Bool(true))
        );
        assert_eq!(set_state.arg("bundle_present"), None);
        assert_eq!(set_state.arg("win_bundle_present"), None);
        assert_eq!(set_state.arg("mac_bundle_present"), None);
        assert_eq!(set_state.arg("android_bundle_present"), None);
        assert_eq!(
            set_state.arg("ios_runtime"),
            Some(&Value::Str(String::from("touchhle+darling")))
        );
        assert_eq!(
            set_state.arg("ios_touchhle_ready"),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            set_state.arg("ios_sim_darling_ready"),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            set_state.arg("ios_prefixes_tsv"),
            Some(&Value::Str(String::from(
                "monkeyball\ttouchhle\tarmv7\t2\tready\n"
            )))
        );

        let standby = build_standby_state_request(110, false, AppDomainKind::Ios);
        assert_eq!(standby.arg("ios_running"), Some(&Value::Bool(false)));
        assert_eq!(standby.arg("ios_bundle_present"), Some(&Value::Bool(false)));
        assert_eq!(standby.arg("bundle_present"), None);
        assert_eq!(standby.arg("win_bundle_present"), None);
        assert_eq!(standby.arg("mac_bundle_present"), None);
        assert_eq!(standby.arg("android_bundle_present"), None);
        assert_eq!(
            standby.arg("distro"),
            Some(&Value::Str(String::from("ios-standby")))
        );

        let resp = Value::Map(vec![(
            String::from("pending_commands"),
            Value::List(vec![
                Value::Str(String::from("reset_ios_prefix|7|monkeyball")),
                Value::Map(vec![
                    ks("kind", "reset_ios_prefix"),
                    ku("request_id", 8),
                    ks("prefix", "sim-demo"),
                    ks("command", "reset_ios_prefix|8|sim-demo"),
                ]),
                Value::Map(vec![
                    ks("kind", "launch"),
                    ks("app_id", "touchhle"),
                    ks("url", ""),
                    ks("args", "/home/alice/Downloads/Crash Kart.ipa"),
                    ks("domain", "ios"),
                    ks("prefix", ""),
                ]),
                Value::Map(vec![
                    ks("kind", "launch"),
                    ks("app_id", "darling"),
                    ks("url", ""),
                    ks("args", "/home/alice/Applications/SimApp.app/"),
                    ks("domain", "ios"),
                    ks("prefix", "custom-ios"),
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
            AppCtrlMsg::IosPrefixResetReq(String::from("monkeyball"))
        );
        assert_eq!(
            st.pop_frame().unwrap().msg,
            AppCtrlMsg::IosPrefixResetReq(String::from("sim-demo"))
        );
        assert!(matches!(
            st.pop_frame().unwrap().msg,
            AppCtrlMsg::LaunchReq(r) if r.domain == "ios" && r.prefix == "crash-kart"
        ));
        assert!(matches!(
            st.pop_frame().unwrap().msg,
            AppCtrlMsg::LaunchReq(r) if r.domain == "ios" && r.prefix == "custom-ios"
        ));

        let requery = handle_ctrl_msg(
            &mut vm.wine,
            &mut vm.mac,
            &mut vm.android,
            &mut vm.ios,
            AppCtrlMsg::IosPrefixResetResp(IosPrefixResetResult {
                ok: true,
                prefix: String::from("monkeyball"),
                error: String::new(),
            }),
            &mut vm.state_dirty,
        );
        assert_eq!(requery, Some(AppCtrlMsg::IosPrefixListReq));
    }
}
