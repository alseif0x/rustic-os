// SPDX-License-Identifier: Apache-2.0
//! macOS/Darling App-Domain bundle routing, per-app isolated prefix naming,
//! `APP-CTRL v1` macOS prefix state/reset handling, and `apps.set_state` telemetry (`M106`).
#![forbid(unsafe_code)]

use alloc::{string::String, vec, vec::Vec};

use rustic_driver_vm_srv::{
    app_ctrl::{
        AppCtrlMsg, MAX_MAC_PREFIX_NAME_LEN, MacPrefixEntry, ReadyInfo,
        encode_frame as encode_app_ctrl, encode_mac_prefix_list, is_valid_mac_prefix_name,
    },
    virtio_fs::VirtioFsBackend,
};
use rustic_sdk::rbus::{CallRequest, Value};

use crate::{
    vm_runner::{
        AppDomainKind, AppDomainVm, HostAppCommand, LINUX_BZIMAGE_PATH, LINUX_INITRD_PATH,
        WINDOWS_BZIMAGE_PATH, WINDOWS_INITRD_PATH, apps_state_call, kb, ks, ku,
    },
    wine_domain,
};

/// Canonical offline macOS/Darling App-Domain kernel bundle path on `RusticFS`.
pub const MAC_BZIMAGE_PATH: &str = "/var/pkg/mac-domain/bzImage";
/// Canonical offline macOS/Darling App-Domain initramfs bundle path on `RusticFS`.
pub const MAC_INITRD_PATH: &str = "/var/pkg/mac-domain/initramfs-mac.cpio.gz";

/// Tracked macOS/Darling prefix state held by [`crate::vm_runner::AppDomainVm`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MacVmState {
    pub prefixes: Vec<MacPrefixEntry>,
}

/// Returns `(bzImage, initramfs)` bundle paths for `"ios"`, `"android"`, `"macos"`, `"windows"`, or `"linux"`.
pub fn bundle_paths_for_domain(domain: &str) -> (&'static str, &'static str) {
    match domain {
        "ios" => (
            crate::ios_domain::IOS_BZIMAGE_PATH,
            crate::ios_domain::IOS_INITRD_PATH,
        ),
        "android" => (
            crate::android_domain::ANDROID_BZIMAGE_PATH,
            crate::android_domain::ANDROID_INITRD_PATH,
        ),
        "macos" => (MAC_BZIMAGE_PATH, MAC_INITRD_PATH),
        "windows" => (WINDOWS_BZIMAGE_PATH, WINDOWS_INITRD_PATH),
        _ => (LINUX_BZIMAGE_PATH, LINUX_INITRD_PATH),
    }
}

fn is_generic_mac_app_id(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "" | "darling"
            | "macos"
            | "mac"
            | "mac-app"
            | "darwin"
            | "app"
            | "dmg"
            | "pkg"
            | "installer"
            | "hdiutil"
    )
}

fn extract_mac_stem(path: &str) -> &str {
    let trimmed = path.trim().trim_end_matches(['/', '\\']);
    let base = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed).trim();
    let lower = base.to_ascii_lowercase();
    for ext in [".app", ".dmg", ".pkg"] {
        if lower.ends_with(ext) && base.len() > ext.len() {
            return &base[..base.len() - ext.len()];
        }
    }
    base
}

fn sanitize_prefix_stem(raw: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for b in raw.bytes() {
        if out.len() >= MAX_MAC_PREFIX_NAME_LEN {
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
    out
}

/// Derives a strictly validated, isolated per-app macOS/Darling prefix name from `app_id` and
/// `target_path`, stripping `.app`, `.dmg`, and `.pkg` suffixes cleanly.
///
/// For example, `derive_mac_prefix_name("", "/home/alice/Applications/Demo Tool.app/")`
/// returns `"demo-tool"`.
pub fn derive_mac_prefix_name(app_id: &str, target_path: &str) -> String {
    let target_trimmed = target_path.trim();
    let app_trimmed = app_id.trim();

    let primary = if !target_trimmed.is_empty() && is_generic_mac_app_id(app_trimmed) {
        sanitize_prefix_stem(extract_mac_stem(target_trimmed))
    } else if !app_trimmed.is_empty() {
        sanitize_prefix_stem(extract_mac_stem(app_trimmed))
    } else {
        sanitize_prefix_stem(extract_mac_stem(target_trimmed))
    };
    if is_valid_mac_prefix_name(&primary) {
        return primary;
    }

    if !target_trimmed.is_empty() {
        let fallback = sanitize_prefix_stem(extract_mac_stem(target_trimmed));
        if is_valid_mac_prefix_name(&fallback) {
            return fallback;
        }
    }
    String::from("default")
}

/// Parses a `reset_mac_prefix|<id>|<prefix>` pending command line into `(request_id, prefix)`.
pub fn parse_reset_mac_prefix_command(line: &str) -> Option<(u64, String)> {
    let mut parts = line.trim().split('|');
    let verb = parts.next()?;
    let id_str = parts.next()?;
    let prefix = parts.next()?;
    if verb != "reset_mac_prefix" || parts.next().is_some() {
        return None;
    }
    let request_id = id_str.parse::<u64>().ok()?;
    if !is_valid_mac_prefix_name(prefix) {
        return None;
    }
    Some((request_id, String::from(prefix)))
}

/// Parses a `reset_mac_prefix|<id>|<prefix>` line and encodes an `APP_OP_MAC_PREFIX_RESET_REQ` frame.
pub fn encode_reset_mac_prefix_ctrl_frame(seq: u32, line: &str) -> Option<(u64, Vec<u8>)> {
    let (request_id, prefix) = parse_reset_mac_prefix_command(line)?;
    Some((
        request_id,
        encode_app_ctrl(seq, &AppCtrlMsg::MacPrefixResetReq(prefix)),
    ))
}

/// Parses pending macOS or Wine prefix reset command items (`Value::Str` or `Value::Map`).
pub(crate) fn parse_pending_reset_item(item: &Value) -> Option<HostAppCommand> {
    match item {
        Value::Str(line) => {
            if let Some((request_id, prefix)) = parse_reset_mac_prefix_command(line) {
                return Some(HostAppCommand::ResetMacPrefix { request_id, prefix });
            }
            wine_domain::parse_pending_reset_item(item)
        }
        Value::Map(_) => {
            if let Some(Value::Str(kind)) = item.get("kind")
                && kind == "reset_mac_prefix"
            {
                if let Some(Value::Str(line)) = item.get("command")
                    && let Some((request_id, prefix)) = parse_reset_mac_prefix_command(line)
                {
                    return Some(HostAppCommand::ResetMacPrefix { request_id, prefix });
                }
                let request_id = item.get("request_id").and_then(Value::as_u64).unwrap_or(0);
                let prefix = item.get("prefix").and_then(Value::as_str)?;
                if !is_valid_mac_prefix_name(prefix) {
                    return None;
                }
                return Some(HostAppCommand::ResetMacPrefix {
                    request_id,
                    prefix: String::from(prefix),
                });
            }
            wine_domain::parse_pending_reset_item(item)
        }
        _ => None,
    }
}

/// Resolves the `prefix` field for an outbound `APP_OP_LAUNCH_REQ` across Linux/Windows/macOS.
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
    if effective == "macos" {
        if is_valid_mac_prefix_name(prefix) {
            return String::from(prefix);
        }
        let target = if !url.trim().is_empty() { url } else { args };
        return derive_mac_prefix_name(app_id, target);
    }
    wine_domain::resolve_launch_prefix(req_domain, vm_domain, app_id, url, prefix)
}

/// Handles macOS and Wine inbound `APP-CTRL v1` responses and returns an optional follow-up request.
pub(crate) fn handle_ctrl_msg(
    wine: &mut wine_domain::WineVmState,
    mac: &mut MacVmState,
    msg: AppCtrlMsg,
    state_dirty: &mut bool,
) -> Option<AppCtrlMsg> {
    match msg {
        AppCtrlMsg::MacPrefixListResp(prefixes) => {
            mac.prefixes = prefixes;
            *state_dirty = true;
            None
        }
        AppCtrlMsg::MacPrefixResetResp(_) => {
            *state_dirty = true;
            Some(AppCtrlMsg::MacPrefixListReq)
        }
        other => wine_domain::handle_ctrl_msg(wine, other, state_dirty),
    }
}

/// Appends macOS/Darling bundle presence and telemetry arguments to an `apps.set_state` call.
pub(crate) fn append_mac_state_args(
    args: &mut Vec<(String, Value)>,
    domain: AppDomainKind,
    running: bool,
    bundle_present: bool,
    ready: &ReadyInfo,
    mac: &MacVmState,
) {
    args.push(kb(
        "macos_running",
        running && domain == AppDomainKind::MacOs,
    ));
    if domain == AppDomainKind::MacOs {
        args.retain(|(k, _)| k != "bundle_present");
        args.push(kb("mac_bundle_present", bundle_present));
    }
    if domain == AppDomainKind::MacOs
        || ready.mac
        || !ready.mac_runtime.is_empty()
        || !mac.prefixes.is_empty()
    {
        args.push(ks("mac_runtime", &ready.mac_runtime));
        args.push(kb("mac_gui_ready", running && ready.mac_gui));
        args.push(ks("mac_prefixes", &encode_mac_prefix_list(&mac.prefixes)));
    }
}

/// Builds an `apps.set_state` telemetry call for a live [`AppDomainVm`] (Linux, Windows, or macOS).
pub(crate) fn build_set_state_request<B: VirtioFsBackend>(
    vm: &mut AppDomainVm<B>,
    vm_pid: u64,
    running: bool,
    bundle_present: bool,
) -> CallRequest {
    let mut req = wine_domain::build_set_state_request(vm, vm_pid, running, bundle_present);
    append_mac_state_args(
        &mut req.args,
        vm.domain,
        running,
        bundle_present,
        &vm.ready_info,
        &vm.mac,
    );
    req
}

/// Builds a standby `apps.set_state` request for Linux, Windows, or macOS App-Domains.
pub(crate) fn build_standby_state_request(
    vm_pid: u64,
    bundle_present: bool,
    domain: AppDomainKind,
) -> CallRequest {
    if domain == AppDomainKind::MacOs {
        return apps_state_call(vec![
            kb("linux_running", false),
            kb("windows_running", false),
            kb("macos_running", false),
            ku("vm_pid", vm_pid),
            ks("distro", "macos-standby"),
            ks("kernel_ver", ""),
            kb("wayland_ready", false),
            kb("firefox_available", false),
            kb("wine_available", false),
            kb("home_mounted", false),
            kb("mac_bundle_present", bundle_present),
            ks("mac_runtime", ""),
            kb("mac_gui_ready", false),
            ks("mac_prefixes", ""),
        ]);
    }
    wine_domain::build_standby_state_request(vm_pid, bundle_present, domain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm_runner::{AppDomainVm, AppVmArgs, parse_pending_commands};
    use rustic_driver_vm_srv::{
        app_ctrl::{
            APP_OP_MAC_PREFIX_RESET_REQ, AppCtrlStream, MacPrefixResetResult,
            decode_frame as decode_app_ctrl, decode_raw_frame,
        },
        virtio_fs::MockVirtioFsBackend,
    };
    use rustic_sdk::vm::VmVcpuState;

    #[test]
    fn bundle_paths_and_args_support_triple_domains() {
        assert_eq!(
            bundle_paths_for_domain("macos"),
            (
                "/var/pkg/mac-domain/bzImage",
                "/var/pkg/mac-domain/initramfs-mac.cpio.gz"
            )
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
            AppVmArgs::parse_strict("home=/home/alice domain=macos ram_mib=2048 vfs_ep=9").unwrap();
        assert_eq!(parsed.home, "/home/alice");
        assert_eq!(parsed.domain, AppDomainKind::MacOs);
        assert_eq!(parsed.domain.as_str(), "macos");
        assert_eq!(
            parsed.domain.bundle_paths(),
            (MAC_BZIMAGE_PATH, MAC_INITRD_PATH)
        );
    }

    #[test]
    fn derive_mac_prefix_name_strips_bundle_suffixes_and_sanitizes() {
        assert_eq!(
            derive_mac_prefix_name("", "/home/alice/Applications/Demo Tool.app/"),
            "demo-tool"
        );
        assert_eq!(
            derive_mac_prefix_name("darling", "/home/alice/Downloads/MyApp_v2.DMG"),
            "myapp_v2"
        );
        assert_eq!(
            derive_mac_prefix_name("macos", "/home/alice/Downloads/Homebrew Installer.pkg"),
            "homebrew-installer"
        );
        assert_eq!(derive_mac_prefix_name("DemoTool.app", ""), "demotool");
        assert_eq!(derive_mac_prefix_name("homebrew", ""), "homebrew");
        assert_eq!(derive_mac_prefix_name("...", ""), "default");
        let long = derive_mac_prefix_name(&"m".repeat(80), "");
        assert_eq!(long.len(), MAX_MAC_PREFIX_NAME_LEN);
        assert!(is_valid_mac_prefix_name(&long));
    }

    #[test]
    fn parse_reset_mac_prefix_command_validates_and_encodes_app_ctrl_frame() {
        assert_eq!(
            parse_reset_mac_prefix_command("reset_mac_prefix|42|homebrew"),
            Some((42, String::from("homebrew")))
        );
        for bad in [
            "",
            "reset_prefix|42|homebrew",
            "reset_mac_prefix|notnum|homebrew",
            "reset_mac_prefix|42|../home",
            "reset_mac_prefix|42|.hidden",
            "reset_mac_prefix|42|foo/bar",
            "reset_mac_prefix|42|homebrew|extra",
        ] {
            assert_eq!(
                parse_reset_mac_prefix_command(bad),
                None,
                "expected reject `{bad}`"
            );
            assert!(encode_reset_mac_prefix_ctrl_frame(7, bad).is_none());
        }

        let (req_id, wire) = encode_reset_mac_prefix_ctrl_frame(11, "reset_mac_prefix|19|homebrew")
            .expect("valid reset frame");
        assert_eq!(req_id, 19);
        assert_eq!(
            decode_raw_frame(&wire).unwrap().opcode,
            APP_OP_MAC_PREFIX_RESET_REQ
        );
        let decoded = decode_app_ctrl(&wire).unwrap();
        assert_eq!(decoded.seq, 11);
        assert_eq!(
            decoded.msg,
            AppCtrlMsg::MacPrefixResetReq(String::from("homebrew"))
        );
    }

    #[test]
    fn macos_app_domain_vm_state_and_commands_roundtrip() {
        let mut vm = AppDomainVm::new(
            VmVcpuState::new_protected_mode(0x1000, 0x3000),
            MockVirtioFsBackend::new("/home/alice"),
            "/home/alice",
            AppDomainKind::MacOs,
        );
        vm.ready_info = ReadyInfo {
            kernel: String::from("6.12.24-mac"),
            distro: String::from("debian-12"),
            wayland: true,
            firefox: false,
            wine: false,
            home_mounted: true,
            app_count: 2,
            mac: true,
            mac_runtime: String::from("darling"),
            mac_gui: true,
            mac_prefixes: 1,
            ..ReadyInfo::default()
        };
        let follow = handle_ctrl_msg(
            &mut vm.wine,
            &mut vm.mac,
            AppCtrlMsg::MacPrefixListResp(vec![MacPrefixEntry {
                prefix: String::from("homebrew"),
                runtime: String::from("darling"),
                gui: true,
                app_count: 2,
                status: String::from("ready"),
            }]),
            &mut vm.state_dirty,
        );
        assert!(follow.is_none());
        assert!(vm.state_dirty);

        let set_state = vm.build_set_state_request(99, true, true);
        assert_eq!(set_state.arg("macos_running"), Some(&Value::Bool(true)));
        assert_eq!(set_state.arg("linux_running"), Some(&Value::Bool(false)));
        assert_eq!(set_state.arg("windows_running"), Some(&Value::Bool(false)));
        assert_eq!(
            set_state.arg("mac_bundle_present"),
            Some(&Value::Bool(true))
        );
        assert_eq!(set_state.arg("bundle_present"), None);
        assert_eq!(set_state.arg("win_bundle_present"), None);
        assert_eq!(
            set_state.arg("mac_runtime"),
            Some(&Value::Str(String::from("darling")))
        );
        assert_eq!(set_state.arg("mac_gui_ready"), Some(&Value::Bool(true)));
        assert_eq!(
            set_state.arg("mac_prefixes"),
            Some(&Value::Str(String::from(
                "homebrew\tdarling\t1\t2\tready\n"
            )))
        );

        let standby = build_standby_state_request(99, false, AppDomainKind::MacOs);
        assert_eq!(standby.arg("macos_running"), Some(&Value::Bool(false)));
        assert_eq!(standby.arg("mac_bundle_present"), Some(&Value::Bool(false)));
        assert_eq!(standby.arg("bundle_present"), None);
        assert_eq!(standby.arg("win_bundle_present"), None);
        assert_eq!(
            standby.arg("distro"),
            Some(&Value::Str(String::from("macos-standby")))
        );

        let resp = Value::Map(vec![(
            String::from("pending_commands"),
            Value::List(vec![
                Value::Str(String::from("reset_mac_prefix|7|homebrew")),
                Value::Map(vec![
                    ks("kind", "reset_mac_prefix"),
                    ku("request_id", 8),
                    ks("prefix", "demotool"),
                    ks("command", "reset_mac_prefix|8|demotool"),
                ]),
                Value::Map(vec![
                    ks("kind", "launch"),
                    ks("app_id", "darling"),
                    ks("url", "/home/alice/Applications/Demo Tool.app"),
                    ks("args", ""),
                    ks("domain", "macos"),
                    ks("prefix", ""),
                ]),
                Value::Map(vec![
                    ks("kind", "launch"),
                    ks("app_id", "demotool"),
                    ks("url", ""),
                    ks("args", "/home/alice/Downloads/Setup.pkg"),
                    ks("domain", "macos"),
                    ks("prefix", "custom-mac"),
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
            AppCtrlMsg::MacPrefixResetReq(String::from("homebrew"))
        );
        assert_eq!(
            st.pop_frame().unwrap().msg,
            AppCtrlMsg::MacPrefixResetReq(String::from("demotool"))
        );
        assert!(matches!(
            st.pop_frame().unwrap().msg,
            AppCtrlMsg::LaunchReq(r) if r.domain == "macos" && r.prefix == "demo-tool"
        ));
        assert!(matches!(
            st.pop_frame().unwrap().msg,
            AppCtrlMsg::LaunchReq(r) if r.domain == "macos" && r.prefix == "custom-mac"
        ));

        let requery = handle_ctrl_msg(
            &mut vm.wine,
            &mut vm.mac,
            AppCtrlMsg::MacPrefixResetResp(MacPrefixResetResult {
                ok: true,
                prefix: String::from("homebrew"),
                error: String::new(),
            }),
            &mut vm.state_dirty,
        );
        assert_eq!(requery, Some(AppCtrlMsg::MacPrefixListReq));
    }
}
