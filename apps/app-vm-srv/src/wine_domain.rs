// SPDX-License-Identifier: Apache-2.0
//! Windows/Wine App-Domain bundle routing, per-app isolated prefix naming,
//! `APP-CTRL v1` Wine prefix state/reset handling, and `apps.set_state` telemetry (`M104`).
#![forbid(unsafe_code)]

use alloc::{string::String, vec, vec::Vec};

use rustic_driver_vm_srv::{
    app_ctrl::{
        AppCtrlMsg, MAX_WINE_PREFIX_NAME_LEN, ReadyInfo, WinePrefixEntry,
        encode_frame as encode_app_ctrl, encode_wine_prefix_list, format_desktop_apps,
        format_proc_list, is_valid_wine_prefix_name,
    },
    virtio_fs::VirtioFsBackend,
};
use rustic_sdk::rbus::{CallRequest, Value};

use crate::vm_runner::{
    AppDomainKind, AppDomainVm, HostAppCommand, LINUX_BZIMAGE_PATH, LINUX_INITRD_PATH,
    WINDOWS_BZIMAGE_PATH, WINDOWS_INITRD_PATH, apps_state_call, kb, ks, ku,
};

/// Tracked Windows/Wine prefix state held by [`crate::vm_runner::AppDomainVm`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WineVmState {
    pub prefixes: Vec<WinePrefixEntry>,
}

/// Returns `(bzImage, initramfs)` bundle paths for `"windows"` or `"linux"` App-Domains.
pub fn bundle_paths_for_domain(domain: &str) -> (&'static str, &'static str) {
    match domain {
        "windows" => (WINDOWS_BZIMAGE_PATH, WINDOWS_INITRD_PATH),
        _ => (LINUX_BZIMAGE_PATH, LINUX_INITRD_PATH),
    }
}

fn is_generic_wine_app_id(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "" | "wine" | "wine64" | "msiexec" | "windows" | "win" | "win-app" | "exe" | "msi"
    )
}

fn extract_exe_stem(path: &str) -> &str {
    let base = path.rsplit(['/', '\\']).next().unwrap_or(path).trim();
    let lower = base.to_ascii_lowercase();
    for ext in [".exe", ".msi", ".bat", ".cmd"] {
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
        if out.len() >= MAX_WINE_PREFIX_NAME_LEN {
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

/// Derives a strictly validated, isolated per-app Wine prefix name from `app_id` and `exe_path`.
///
/// For example, `derive_wine_prefix_name("", "/home/alice/Downloads/Notepad++ Setup.exe")`
/// returns `"notepad-setup"`.
pub fn derive_wine_prefix_name(app_id: &str, exe_path: &str) -> String {
    let exe_trimmed = exe_path.trim();
    let app_trimmed = app_id.trim();

    let primary = if !exe_trimmed.is_empty() && is_generic_wine_app_id(app_trimmed) {
        sanitize_prefix_stem(extract_exe_stem(exe_trimmed))
    } else if !app_trimmed.is_empty() {
        sanitize_prefix_stem(extract_exe_stem(app_trimmed))
    } else {
        sanitize_prefix_stem(extract_exe_stem(exe_trimmed))
    };
    if is_valid_wine_prefix_name(&primary) {
        return primary;
    }

    if !exe_trimmed.is_empty() {
        let fallback = sanitize_prefix_stem(extract_exe_stem(exe_trimmed));
        if is_valid_wine_prefix_name(&fallback) {
            return fallback;
        }
    }
    String::from("default")
}

/// Parses a `reset_prefix|<id>|<prefix>` pending command line into `(request_id, prefix)`.
pub fn parse_reset_prefix_command(line: &str) -> Option<(u64, String)> {
    let mut parts = line.trim().split('|');
    let verb = parts.next()?;
    let id_str = parts.next()?;
    let prefix = parts.next()?;
    if verb != "reset_prefix" || parts.next().is_some() {
        return None;
    }
    let request_id = id_str.parse::<u64>().ok()?;
    if !is_valid_wine_prefix_name(prefix) {
        return None;
    }
    Some((request_id, String::from(prefix)))
}

/// Parses a `reset_prefix|<id>|<prefix>` line and encodes an `APP_OP_WINE_PREFIX_RESET_REQ` frame.
pub fn encode_reset_prefix_ctrl_frame(seq: u32, line: &str) -> Option<(u64, Vec<u8>)> {
    let (request_id, prefix) = parse_reset_prefix_command(line)?;
    Some((
        request_id,
        encode_app_ctrl(seq, &AppCtrlMsg::WinePrefixResetReq(prefix)),
    ))
}

/// Parses either a `Value::Str("reset_prefix|<id>|<prefix>")` or `Value::Map` reset command item.
pub(crate) fn parse_pending_reset_item(item: &Value) -> Option<HostAppCommand> {
    match item {
        Value::Str(line) => {
            let (request_id, prefix) = parse_reset_prefix_command(line)?;
            Some(HostAppCommand::ResetPrefix { request_id, prefix })
        }
        Value::Map(_) => {
            let Value::Str(kind) = item.get("kind")? else {
                return None;
            };
            if kind != "reset_prefix" {
                return None;
            }
            if let Some(Value::Str(line)) = item.get("command")
                && let Some((request_id, prefix)) = parse_reset_prefix_command(line)
            {
                return Some(HostAppCommand::ResetPrefix { request_id, prefix });
            }
            let request_id = item.get("request_id").and_then(Value::as_u64).unwrap_or(0);
            let prefix = item.get("prefix").and_then(Value::as_str)?;
            if !is_valid_wine_prefix_name(prefix) {
                return None;
            }
            Some(HostAppCommand::ResetPrefix {
                request_id,
                prefix: String::from(prefix),
            })
        }
        _ => None,
    }
}

/// Resolves the `prefix` field for an outbound `APP_OP_LAUNCH_REQ`.
pub(crate) fn resolve_launch_prefix(
    req_domain: &str,
    vm_domain: AppDomainKind,
    app_id: &str,
    url: &str,
    prefix: &str,
) -> String {
    let effective = if req_domain.is_empty() {
        vm_domain.as_str()
    } else {
        req_domain
    };
    if effective != "windows" {
        return String::new();
    }
    if is_valid_wine_prefix_name(prefix) {
        String::from(prefix)
    } else {
        derive_wine_prefix_name(app_id, url)
    }
}

/// Handles Wine-specific inbound `APP-CTRL v1` responses and returns an optional follow-up request.
pub(crate) fn handle_ctrl_msg(
    wine: &mut WineVmState,
    msg: AppCtrlMsg,
    state_dirty: &mut bool,
) -> Option<AppCtrlMsg> {
    match msg {
        AppCtrlMsg::WinePrefixListResp(prefixes) => {
            wine.prefixes = prefixes;
            *state_dirty = true;
            None
        }
        AppCtrlMsg::WinePrefixResetResp(_) => {
            *state_dirty = true;
            Some(AppCtrlMsg::WinePrefixListReq)
        }
        _ => None,
    }
}

/// Builds an `apps.set_state` telemetry call for a live [`AppDomainVm`] (Linux or Windows).
pub(crate) fn build_set_state_request<B: VirtioFsBackend>(
    vm: &mut AppDomainVm<B>,
    vm_pid: u64,
    running: bool,
    bundle_present: bool,
) -> CallRequest {
    let distro = if vm.ready_info.distro.is_empty() {
        vm.domain.as_str()
    } else {
        vm.ready_info.distro.as_str()
    };
    let mut args = vec![
        kb(
            "linux_running",
            running && vm.domain == AppDomainKind::Linux,
        ),
        kb(
            "windows_running",
            running && vm.domain == AppDomainKind::Windows,
        ),
        ku("vm_pid", vm_pid),
        ks("distro", distro),
        ks("kernel_ver", &vm.ready_info.kernel),
        kb(
            "wayland_ready",
            running && (vm.ready_info.wayland || vm.wl_state.wayland_ready),
        ),
        kb("firefox_available", running && vm.ready_info.firefox),
        kb("wine_available", running && vm.ready_info.wine),
        kb(
            "home_mounted",
            running && (vm.ready_info.home_mounted || vm.fs.stats().fuse_initialized),
        ),
        ks("apps_tsv", &format_desktop_apps(&vm.apps)),
        ks("procs_tsv", &format_proc_list(&vm.procs)),
    ];
    append_state_args(
        &mut args,
        vm.domain,
        running,
        bundle_present,
        &vm.ready_info,
        &vm.wine,
    );
    if let Some(clip) = vm.pending_guest_clipboard.take() {
        args.push((String::from("clipboard_text"), Value::Str(clip)));
    }
    vm.state_dirty = false;
    apps_state_call(args)
}

/// Appends Linux/Windows bundle presence and Wine telemetry arguments to an `apps.set_state` call.
pub(crate) fn append_state_args(
    args: &mut Vec<(String, Value)>,
    domain: AppDomainKind,
    running: bool,
    bundle_present: bool,
    ready: &ReadyInfo,
    wine: &WineVmState,
) {
    if domain == AppDomainKind::Windows {
        args.push((
            String::from("win_bundle_present"),
            Value::Bool(bundle_present),
        ));
    } else {
        args.push((String::from("bundle_present"), Value::Bool(bundle_present)));
    }
    if domain == AppDomainKind::Windows
        || ready.wine
        || !ready.wine_runtime.is_empty()
        || !wine.prefixes.is_empty()
    {
        args.push((
            String::from("wine_runtime"),
            Value::Str(ready.wine_runtime.clone()),
        ));
        args.push((
            String::from("dxvk_enabled"),
            Value::Bool(running && ready.dxvk),
        ));
        args.push((
            String::from("wine_prefixes"),
            Value::Str(encode_wine_prefix_list(&wine.prefixes)),
        ));
    }
}

/// Builds a standby `apps.set_state` request for either Linux or Windows App-Domain.
pub(crate) fn build_standby_state_request(
    vm_pid: u64,
    bundle_present: bool,
    domain: AppDomainKind,
) -> CallRequest {
    let distro = if domain == AppDomainKind::Windows {
        "windows-standby"
    } else {
        "standby"
    };
    let mut args = vec![
        kb("linux_running", false),
        kb("windows_running", false),
        ku("vm_pid", vm_pid),
        ks("distro", distro),
        ks("kernel_ver", ""),
        kb("wayland_ready", false),
        kb("firefox_available", false),
        kb("wine_available", false),
        kb("home_mounted", false),
    ];
    if domain == AppDomainKind::Windows {
        args.push(kb("win_bundle_present", bundle_present));
        args.push(ks("wine_runtime", ""));
        args.push(kb("dxvk_enabled", false));
        args.push(ks("wine_prefixes", ""));
    } else {
        args.push(kb("bundle_present", bundle_present));
    }
    apps_state_call(args)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm_runner::{AppDomainVm, parse_pending_commands};
    use rustic_driver_vm_srv::{
        app_ctrl::{
            APP_OP_WINE_PREFIX_RESET_REQ, AppCtrlStream, WinePrefixResetResult,
            decode_frame as decode_app_ctrl, decode_raw_frame,
        },
        virtio_fs::MockVirtioFsBackend,
    };
    use rustic_sdk::vm::VmVcpuState;

    #[test]
    fn bundle_paths_select_windows_and_linux_domains() {
        assert_eq!(
            bundle_paths_for_domain("windows"),
            (
                "/var/pkg/win-domain/bzImage",
                "/var/pkg/win-domain/initramfs-win.cpio.gz"
            )
        );
        assert_eq!(
            bundle_paths_for_domain("linux"),
            (
                "/var/pkg/app-domain/bzImage",
                "/var/pkg/app-domain/initramfs-app.cpio.gz"
            )
        );
    }

    #[test]
    fn derive_wine_prefix_name_sanitizes_exe_paths_and_app_ids() {
        assert_eq!(
            derive_wine_prefix_name("", "/home/alice/Downloads/Notepad++ Setup.exe"),
            "notepad-setup"
        );
        assert_eq!(
            derive_wine_prefix_name("wine", "/home/alice/Downloads/Notepad++ Setup.exe"),
            "notepad-setup"
        );
        assert_eq!(
            derive_wine_prefix_name("msiexec", "/home/alice/Installer_v2.MSI"),
            "installer_v2"
        );
        assert_eq!(
            derive_wine_prefix_name("", "C:\\Program Files\\7-Zip\\7zFM.exe"),
            "7zfm"
        );
        assert_eq!(derive_wine_prefix_name("notepadpp", ""), "notepadpp");
        assert_eq!(derive_wine_prefix_name("...", ""), "default");
        let long = derive_wine_prefix_name(&"a".repeat(80), "");
        assert_eq!(long.len(), MAX_WINE_PREFIX_NAME_LEN);
        assert!(is_valid_wine_prefix_name(&long));
    }

    #[test]
    fn parse_reset_prefix_command_validates_and_encodes_app_ctrl_frame() {
        assert_eq!(
            parse_reset_prefix_command("reset_prefix|42|notepadpp"),
            Some((42, String::from("notepadpp")))
        );
        for bad in [
            "",
            "launch|42|notepadpp",
            "reset_prefix|notnum|notepadpp",
            "reset_prefix|42|../home",
            "reset_prefix|42|.hidden",
            "reset_prefix|42|foo/bar",
            "reset_prefix|42|notepadpp|extra",
        ] {
            assert_eq!(
                parse_reset_prefix_command(bad),
                None,
                "expected reject `{bad}`"
            );
            assert!(encode_reset_prefix_ctrl_frame(7, bad).is_none());
        }

        let (req_id, wire) = encode_reset_prefix_ctrl_frame(9, "reset_prefix|15|notepadpp")
            .expect("valid reset frame");
        assert_eq!(req_id, 15);
        assert_eq!(
            decode_raw_frame(&wire).unwrap().opcode,
            APP_OP_WINE_PREFIX_RESET_REQ
        );
        let decoded = decode_app_ctrl(&wire).unwrap();
        assert_eq!(decoded.seq, 9);
        assert_eq!(
            decoded.msg,
            AppCtrlMsg::WinePrefixResetReq(String::from("notepadpp"))
        );
    }

    #[test]
    fn windows_app_domain_vm_state_and_commands_roundtrip() {
        let mut vm = AppDomainVm::new(
            VmVcpuState::new_protected_mode(0x1000, 0x3000),
            MockVirtioFsBackend::new("/home/alice"),
            "/home/alice",
            AppDomainKind::Windows,
        );
        vm.ready_info = ReadyInfo {
            kernel: String::from("6.12.24-win"),
            distro: String::from("debian-12"),
            wayland: true,
            firefox: false,
            wine: true,
            home_mounted: true,
            app_count: 1,
            wine_runtime: String::from("wine-wow64"),
            dxvk: true,
            wine_prefixes: 1,
            ..ReadyInfo::default()
        };
        let follow = handle_ctrl_msg(
            &mut vm.wine,
            AppCtrlMsg::WinePrefixListResp(vec![WinePrefixEntry {
                prefix: String::from("notepadpp"),
                runtime: String::from("wine-wow64"),
                dxvk: true,
                exe_count: 2,
                status: String::from("ready"),
            }]),
            &mut vm.state_dirty,
        );
        assert!(follow.is_none());
        assert!(vm.state_dirty);

        let set_state = vm.build_set_state_request(88, true, true);
        assert_eq!(set_state.arg("windows_running"), Some(&Value::Bool(true)));
        assert_eq!(set_state.arg("linux_running"), Some(&Value::Bool(false)));
        assert_eq!(
            set_state.arg("win_bundle_present"),
            Some(&Value::Bool(true))
        );
        assert_eq!(set_state.arg("bundle_present"), None);
        assert_eq!(
            set_state.arg("wine_runtime"),
            Some(&Value::Str(String::from("wine-wow64")))
        );
        assert_eq!(set_state.arg("dxvk_enabled"), Some(&Value::Bool(true)));
        assert_eq!(
            set_state.arg("wine_prefixes"),
            Some(&Value::Str(String::from(
                "notepadpp\twine-wow64\t1\t2\tready\n"
            )))
        );

        // Standby Windows state publishes win_bundle_present cleanly.
        let standby = build_standby_state_request(88, false, AppDomainKind::Windows);
        assert_eq!(standby.arg("win_bundle_present"), Some(&Value::Bool(false)));
        assert_eq!(standby.arg("bundle_present"), None);

        // Pending commands accept string & map reset_prefix plus Windows launch prefix.
        let resp = Value::Map(vec![(
            String::from("pending_commands"),
            Value::List(vec![
                Value::Str(String::from("reset_prefix|7|notepadpp")),
                Value::Map(vec![
                    (
                        String::from("kind"),
                        Value::Str(String::from("reset_prefix")),
                    ),
                    (String::from("request_id"), Value::U64(8)),
                    (
                        String::from("prefix"),
                        Value::Str(String::from("installer-app")),
                    ),
                    (
                        String::from("command"),
                        Value::Str(String::from("reset_prefix|8|installer-app")),
                    ),
                ]),
                Value::Map(vec![
                    (String::from("kind"), Value::Str(String::from("launch"))),
                    (String::from("app_id"), Value::Str(String::from("wine"))),
                    (
                        String::from("url"),
                        Value::Str(String::from("/home/alice/Downloads/Notepad++ Setup.exe")),
                    ),
                    (String::from("args"), Value::Str(String::new())),
                    (String::from("domain"), Value::Str(String::from("windows"))),
                    (String::from("prefix"), Value::Str(String::new())),
                ]),
                Value::Map(vec![
                    (String::from("kind"), Value::Str(String::from("launch"))),
                    (String::from("app_id"), Value::Str(String::from("notepad"))),
                    (String::from("url"), Value::Str(String::new())),
                    (String::from("args"), Value::Str(String::new())),
                    (String::from("domain"), Value::Str(String::from("windows"))),
                    (
                        String::from("prefix"),
                        Value::Str(String::from("custom-pfx")),
                    ),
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
            AppCtrlMsg::WinePrefixResetReq(String::from("notepadpp"))
        );
        assert_eq!(
            st.pop_frame().unwrap().msg,
            AppCtrlMsg::WinePrefixResetReq(String::from("installer-app"))
        );
        assert!(matches!(
            st.pop_frame().unwrap().msg,
            AppCtrlMsg::LaunchReq(r) if r.domain == "windows" && r.prefix == "notepad-setup"
        ));
        assert!(matches!(
            st.pop_frame().unwrap().msg,
            AppCtrlMsg::LaunchReq(r) if r.domain == "windows" && r.prefix == "custom-pfx"
        ));

        let requery = handle_ctrl_msg(
            &mut vm.wine,
            AppCtrlMsg::WinePrefixResetResp(WinePrefixResetResult {
                ok: true,
                prefix: String::from("notepadpp"),
                error: String::new(),
            }),
            &mut vm.state_dirty,
        );
        assert_eq!(requery, Some(AppCtrlMsg::WinePrefixListReq));
    }
}
