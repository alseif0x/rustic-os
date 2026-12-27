// SPDX-License-Identifier: Apache-2.0
//! M58/M60 shell commands: HTTP/2 & TLS pool statistics (`net stats`),
//! RFC 8484 DoH (`net doh`), live ACPI power/thermal telemetry (`power`),
//! Hardware Diagnostics launcher (`hwdiag`), and shell help text.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{ActionMask, CallRequest, ResourceScope, Value};

use crate::{
    commands::SupervisorClient,
    fs_cmds::{ShellVfs, resolve_path},
    jobs::JobTable,
    m4_cmds::call_error_detail,
    m5_cmds::{launch_scoped_gui_app, ui_error_detail},
    rbus_cmds::ShellRBus,
};

pub(crate) fn cmd_net_stats(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !rest.is_empty() {
        return Err(String::from("usage: net stats"));
    }
    let req = CallRequest {
        service: String::from("net"),
        action: String::from("stats"),
        resource: String::from("service:net"),
        args: Vec::new(),
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = rbus.call(&req).map_err(|e| format!("net stats: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("net stats: {}", call_error_detail(&resp, err)));
    }
    let u = |k: &str| resp.payload.get(k).and_then(Value::as_u64).unwrap_or(0);
    let doh_on = u8::from(
        resp.payload
            .get("doh_enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    );
    let doh_srv = resp
        .payload
        .get("doh_server")
        .and_then(Value::as_str)
        .unwrap_or("");
    let line = format!(
        "h2={} h1={} pool_hits={} pool_misses={} pool_active={} dns_cache={} dns_hits={} doh={} doh_queries={} doh_server={}\n",
        u("h2_requests"),
        u("h1_requests"),
        u("pool_hits"),
        u("pool_misses"),
        u("pool_active"),
        u("dns_cache_entries"),
        u("dns_cache_hits"),
        doh_on,
        u("doh_queries"),
        if doh_srv.is_empty() { "none" } else { doh_srv },
    );
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

pub(crate) fn cmd_net_doh(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let usage = "usage: net doh <off | set <host> <port> <path> [ip]>";
    let Some(sub) = rest.first().map(String::as_str) else {
        return Err(String::from(usage));
    };
    let args = match sub {
        "off" => {
            if rest.len() != 1 {
                return Err(String::from(usage));
            }
            vec![(String::from("enabled"), Value::Bool(false))]
        }
        "set" => {
            if rest.len() != 4 && rest.len() != 5 {
                return Err(String::from(usage));
            }
            let port = rest[2]
                .parse::<u16>()
                .ok()
                .filter(|&p| p > 0)
                .ok_or_else(|| format!("net doh: invalid port '{}'", rest[2]))?;
            let mut a = vec![
                (String::from("enabled"), Value::Bool(true)),
                (String::from("host"), Value::Str(rest[1].clone())),
                (String::from("port"), Value::U64(u64::from(port))),
                (String::from("path"), Value::Str(rest[3].clone())),
            ];
            if let Some(ip) = rest.get(4) {
                a.push((String::from("ip"), Value::Str(ip.clone())));
            }
            a
        }
        _ => return Err(String::from(usage)),
    };
    let req = CallRequest {
        service: String::from("net"),
        action: String::from("set_doh"),
        resource: String::from("service:net"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = rbus.call(&req).map_err(|e| format!("net doh: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("net doh: {}", call_error_detail(&resp, err)));
    }
    let enabled = resp
        .payload
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let srv = resp
        .payload
        .get("server")
        .and_then(Value::as_str)
        .unwrap_or("");
    let line = if enabled {
        format!("doh enabled server={srv}\n")
    } else {
        String::from("doh disabled\n")
    };
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

/// Prints live ACPI AC/battery/thermal/EC telemetry (`power [status]`), queries or sets
/// CPU HWP power scaling (`power mode [powersave|balanced|performance]`), or runs an honest
/// S3 sleep readiness probe (`power sleep`).
pub(crate) fn cmd_power(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let usage = "usage: power [status|mode [powersave|balanced|performance]|sleep]";
    let sub = rest.first().map(String::as_str).unwrap_or("status");
    match sub {
        "status" => {
            if rest.len() > 1 {
                return Err(String::from(usage));
            }
            let req = CallRequest {
                service: String::from("sys"),
                action: String::from("power_info"),
                resource: String::from("service:sys"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("power: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("power: {}", call_error_detail(&resp, err)));
            }
            let b = |k: &str| {
                u8::from(
                    resp.payload
                        .get(k)
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                )
            };
            let u = |k: &str| resp.payload.get(k).and_then(Value::as_u64).unwrap_or(0);
            let temp = u("temp_deci_c");
            let temp_source = resp
                .payload
                .get("temp_source")
                .and_then(Value::as_str)
                .unwrap_or("acpi-nominal");
            let pm_profile = resp
                .payload
                .get("pm_profile")
                .and_then(Value::as_str)
                .unwrap_or("Unspecified");
            let nic_driver = resp
                .payload
                .get("nic_driver")
                .and_then(Value::as_str)
                .unwrap_or("none");
            let power_mode = resp
                .payload
                .get("power_mode")
                .and_then(Value::as_str)
                .unwrap_or("balanced");
            let line = format!(
                "ac={} battery={} pct={} temp={}.{}C source={} profile={} s5={} reset={} ec={} tz={} pm1a=0x{:x} nic={} s3={} hwp={} aml={} mode={}\n",
                b("ac_online"),
                b("battery_present"),
                u("battery_pct"),
                temp / 10,
                temp % 10,
                temp_source,
                pm_profile,
                b("has_s5"),
                b("has_reset"),
                b("has_ec"),
                u("thermal_zones"),
                u("pm1a_port"),
                nic_driver,
                b("has_s3"),
                b("hwp_supported"),
                u("aml_objects"),
                power_mode,
            );
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "mode" => {
            if rest.len() > 2 {
                return Err(String::from(usage));
            }
            let args = if let Some(m) = rest.get(1) {
                if !matches!(m.as_str(), "powersave" | "balanced" | "performance") {
                    return Err(String::from(usage));
                }
                vec![(String::from("mode"), Value::Str(m.clone()))]
            } else {
                Vec::new()
            };
            let req = CallRequest {
                service: String::from("sys"),
                action: String::from("power_mode"),
                resource: String::from("service:sys"),
                args,
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("power mode: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("power mode: {}", call_error_detail(&resp, err)));
            }
            let mode = resp
                .payload
                .get("mode")
                .and_then(Value::as_str)
                .unwrap_or("balanced");
            let hwp = u8::from(
                resp.payload
                    .get("hwp_supported")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            );
            let line = format!("power mode={mode} hwp={hwp}\n");
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "sleep" => {
            if rest.len() != 1 {
                return Err(String::from(usage));
            }
            let req = CallRequest {
                service: String::from("sys"),
                action: String::from("power_sleep"),
                resource: String::from("service:sys"),
                args: vec![
                    (String::from("mode"), Value::Str(String::from("s3"))),
                    (String::from("dry_run"), Value::Bool(true)),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("power sleep: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("power sleep: {}", call_error_detail(&resp, err)));
            }
            let s3 = u8::from(
                resp.payload
                    .get("has_s3")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            );
            let pm1a = resp
                .payload
                .get("pm1a_port")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let slp_typa = resp
                .payload
                .get("s3_slp_typa")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let status = resp
                .payload
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("unsupported_no_s3");
            let line = format!(
                "power sleep s3={s3} pm1a=0x{pm1a:x} slp_typa={slp_typa} status={status}\n"
            );
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        _ => Err(String::from(usage)),
    }
}

/// Manages VT-d Driver Domain Wi-Fi / Bluetooth status, scanning, and association (`wifi`).
pub(crate) fn cmd_wifi(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let usage = "usage: wifi <status|scan|connect <ssid> [passphrase]|disconnect>";
    let sub = args.first().map(String::as_str).unwrap_or("status");
    match sub {
        "status" => {
            if args.len() > 1 {
                return Err(String::from(usage));
            }
            let req = CallRequest {
                service: String::from("net"),
                action: String::from("wifi_status"),
                resource: String::from("service:net"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("wifi status: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("wifi status: {}", call_error_detail(&resp, err)));
            }
            let b = |k: &str| {
                u8::from(
                    resp.payload
                        .get(k)
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                )
            };
            let u = |k: &str| resp.payload.get(k).and_then(Value::as_u64).unwrap_or(0);
            let s = |k: &str, d: &'static str| {
                resp.payload
                    .get(k)
                    .and_then(Value::as_str)
                    .filter(|v| !v.is_empty())
                    .unwrap_or(d)
            };
            let line = format!(
                "vtx={} ept={} vtd={} vm={} pkg={} bt={} exits={} backend={} pci={} guest_log={} connected={} ssid={} sec={} rssi={} networks={} kind={} mmio={} tx={} rx={} vmresume={} mac={}\n",
                b("vtx_supported"),
                b("ept_supported"),
                b("vtd_enabled"),
                b("vm_running"),
                b("driver_domain_pkg"),
                b("bt_enabled"),
                u("guest_exits"),
                s("backend", "standby"),
                s("pci_device", "none"),
                s("guest_log", "none"),
                b("connected"),
                s("ssid", "none"),
                s("security", "none"),
                s("rssi_dbm", "0"),
                u("networks_count"),
                s("guest_kind", "none"),
                u("virtio_mmio_exits"),
                u("tx_frames"),
                u("rx_frames"),
                u("vmresume_count"),
                s("virtio_mac", "none"),
            );
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "scan" => {
            if args.len() != 1 {
                return Err(String::from(usage));
            }
            let req = CallRequest {
                service: String::from("net"),
                action: String::from("wifi_scan"),
                resource: String::from("service:net"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("wifi scan: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("wifi scan: {}", call_error_detail(&resp, err)));
            }
            let count = resp
                .payload
                .get("count")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let backend = resp
                .payload
                .get("backend")
                .and_then(Value::as_str)
                .unwrap_or("standby");
            out.extend_from_slice(
                format!("wifi scan count={count} backend={backend}\n").as_bytes(),
            );
            if let Some(Value::List(items)) = resp.payload.get("networks") {
                for item in items {
                    let ssid = item.get("ssid").and_then(Value::as_str).unwrap_or("");
                    let bssid = item.get("bssid").and_then(Value::as_str).unwrap_or("");
                    let ch = item.get("channel").and_then(Value::as_u64).unwrap_or(0);
                    let rssi = item.get("rssi_dbm").and_then(Value::as_str).unwrap_or("0");
                    let sec = item.get("security").and_then(Value::as_str).unwrap_or("");
                    out.extend_from_slice(
                        format!("  {ssid} bssid={bssid} ch={ch} rssi={rssi}dBm sec={sec}\n")
                            .as_bytes(),
                    );
                }
            }
            Ok(())
        }
        "connect" => {
            if args.len() != 2 && args.len() != 3 {
                return Err(String::from(usage));
            }
            let mut call_args = vec![(String::from("ssid"), Value::Str(args[1].clone()))];
            if let Some(pass) = args.get(2) {
                call_args.push((String::from("passphrase"), Value::Str(pass.clone())));
            }
            let req = CallRequest {
                service: String::from("net"),
                action: String::from("wifi_connect"),
                resource: String::from("service:net"),
                args: call_args,
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus.call(&req).map_err(|e| format!("wifi connect: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!("wifi connect: {}", call_error_detail(&resp, err)));
            }
            let ssid = resp
                .payload
                .get("ssid")
                .and_then(Value::as_str)
                .unwrap_or("");
            let sec = resp
                .payload
                .get("security")
                .and_then(Value::as_str)
                .unwrap_or("");
            let ch = resp
                .payload
                .get("channel")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let rssi = resp
                .payload
                .get("rssi_dbm")
                .and_then(Value::as_str)
                .unwrap_or("0");
            out.extend_from_slice(
                format!("wifi connected ssid={ssid} sec={sec} ch={ch} rssi={rssi}dBm\n").as_bytes(),
            );
            Ok(())
        }
        "disconnect" => {
            if args.len() != 1 {
                return Err(String::from(usage));
            }
            let req = CallRequest {
                service: String::from("net"),
                action: String::from("wifi_disconnect"),
                resource: String::from("service:net"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            };
            let resp = rbus
                .call(&req)
                .map_err(|e| format!("wifi disconnect: {e}"))?;
            if let Err(err) = resp.status {
                return Err(format!(
                    "wifi disconnect: {}",
                    call_error_detail(&resp, err)
                ));
            }
            out.extend_from_slice(b"wifi disconnected\n");
            Ok(())
        }
        _ => Err(String::from(usage)),
    }
}

/// Compiles a C source file into a strict W^X ELF64 executable using native Ring-3 `/bin/rcc.elf`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn cmd_cc(
    cwd: &str,
    args: &[String],
    jobs: &mut JobTable,
    sup: &mut impl SupervisorClient,
    vfs: &mut impl ShellVfs,
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let usage = "usage: cc <source.c> [-o <output.elf>]";
    let mut raw_src: Option<&str> = None;
    let mut raw_out: Option<&str> = None;
    let mut idx = 0usize;
    while idx < args.len() {
        let tok = args[idx].as_str();
        if tok == "-o" {
            idx += 1;
            let Some(next) = args.get(idx) else {
                return Err(String::from(usage));
            };
            raw_out = Some(next.as_str());
        } else if let Some(v) = tok.strip_prefix("src=") {
            raw_src = Some(v);
        } else if let Some(v) = tok.strip_prefix("out=") {
            raw_out = Some(v);
        } else if raw_src.is_none() {
            raw_src = Some(tok);
        } else {
            return Err(String::from(usage));
        }
        idx += 1;
    }
    let Some(src_arg) = raw_src else {
        return Err(String::from(usage));
    };
    let src_path = resolve_path(cwd, src_arg).map_err(|e| format!("cc: {src_arg}: {e}"))?;
    let out_path = match raw_out {
        Some(o) => resolve_path(cwd, o).map_err(|e| format!("cc: {o}: {e}"))?,
        None => {
            let stem = src_path.strip_suffix(".c").unwrap_or(&src_path);
            format!("{stem}.elf")
        }
    };

    fn parent_dir(path: &str) -> &str {
        match path.rfind('/') {
            Some(0) | None => "/",
            Some(pos) => &path[..pos],
        }
    }
    let src_scope = ResourceScope::workspace(parent_dir(&src_path))
        .map_err(|_| format!("cc: invalid source scope for {src_path}"))?;
    let out_scope = ResourceScope::workspace(parent_dir(&out_path))
        .map_err(|_| format!("cc: invalid output scope for {out_path}"))?;

    let mut grants = vec![(
        out_scope.clone(),
        ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE,
    )];
    if src_scope != out_scope {
        grants.push((src_scope, ActionMask::READ));
    }

    let rcc_args = vec![format!("src={src_path}"), format!("out={out_path}")];
    launch_scoped_gui_app(
        "cc",
        "/bin/rcc.elf",
        cwd,
        &rcc_args,
        &grants,
        jobs,
        sup,
        vfs,
        rbus,
        out,
    )
}

/// Launches the standalone Ring-3 Hardware Diagnostics app (`/bin/hwdiag.elf`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn cmd_hwdiag(
    cwd: &str,
    args: &[String],
    jobs: &mut JobTable,
    sup: &mut impl SupervisorClient,
    vfs: &mut impl ShellVfs,
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    launch_scoped_gui_app(
        "hwdiag",
        "/bin/hwdiag.elf",
        cwd,
        args,
        &[
            (
                ResourceScope::service("ui").expect("ui"),
                ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
            ),
            (
                ResourceScope::service("net").expect("net"),
                ActionMask::READ,
            ),
            (
                ResourceScope::service("sys").expect("sys"),
                ActionMask::READ,
            ),
            (
                ResourceScope::service("audio").expect("audio"),
                ActionMask::READ | ActionMask::WRITE,
            ),
            (
                ResourceScope::workspace("/vault").expect("vault"),
                ActionMask::READ,
            ),
            (
                ResourceScope::workspace("/mnt/usb").expect("usb"),
                ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE,
            ),
            (
                ResourceScope::workspace("/tmp").expect("tmp"),
                ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE,
            ),
        ],
        jobs,
        sup,
        vfs,
        rbus,
        out,
    )
}

/// Launches the standalone Ring-3 3D Demo app (`/bin/demo3d.elf`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn cmd_demo3d(
    cwd: &str,
    args: &[String],
    jobs: &mut JobTable,
    sup: &mut impl SupervisorClient,
    vfs: &mut impl ShellVfs,
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    launch_scoped_gui_app(
        "demo3d",
        "/bin/demo3d.elf",
        cwd,
        args,
        &[(
            ResourceScope::service("ui").expect("ui"),
            ActionMask::READ | ActionMask::WRITE | ActionMask::CREATE | ActionMask::DELETE,
        )],
        jobs,
        sup,
        vfs,
        rbus,
        out,
    )
}

const UI_SHELL_USAGE: &str = "usage: ui shell [accent=ember|azure|emerald|amethyst|graphite] [wallpaper=ember|fjord|alabaster|carbon] [layout=dock|taskbar] [topbar=adaptive|docked|floating] [controls=right|left] [theme=dark|light]";

fn normalize_shell_opt(key: &str, raw: &str) -> Result<&'static str, String> {
    let valid: &[&'static str] = match key {
        "accent" => &["ember", "azure", "emerald", "amethyst", "graphite"],
        "wallpaper" => &["ember", "fjord", "alabaster", "carbon"],
        "layout" => &["dock", "taskbar"],
        "topbar" => &["adaptive", "docked", "floating"],
        "controls" => &["right", "left"],
        "theme" => &["dark", "light"],
        _ => return Err(format!("ui shell: unknown option '{key}'")),
    };
    valid
        .iter()
        .copied()
        .find(|cand| raw.eq_ignore_ascii_case(cand))
        .ok_or_else(|| format!("ui shell: invalid {key} '{raw}'"))
}

/// Queries or updates Aurora Forge v5 shell configuration (`ui shell [key=val ...]`) over `RBus`.
pub(crate) fn cmd_ui_shell(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let (action, call_args) = if rest.is_empty() {
        ("shell_config", Vec::new())
    } else {
        let mut args = Vec::with_capacity(rest.len());
        for tok in rest {
            let Some((k, v)) = tok.split_once('=') else {
                return Err(String::from(UI_SHELL_USAGE));
            };
            let canon = normalize_shell_opt(k, v)?;
            args.push((String::from(k), Value::Str(String::from(canon))));
        }
        ("set_shell_config", args)
    };
    let req = CallRequest {
        service: String::from("ui"),
        action: String::from(action),
        resource: String::from("service:ui"),
        args: call_args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = rbus.call(&req).map_err(|e| format!("ui shell: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("ui shell: {}", ui_error_detail(&resp, err)));
    }
    let s = |k: &str, d: &'static str| {
        resp.payload
            .get(k)
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
            .unwrap_or(d)
    };
    let line = format!(
        "shell accent={} wallpaper={} layout={} topbar={} controls={}\n",
        s("accent", "ember"),
        s("wallpaper", "ember"),
        s("layout", "dock"),
        s("topbar", "adaptive"),
        s("controls", "right"),
    );
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

const UI_OVERLAY_USAGE: &str = "usage: ui overlay [none|control_center|drawer|overview|snap_picker|clipboard] [tab=perf|ai|inbox|focus] [perf_hud=0|1] [dnd=0|1] [reduced_motion=0|1]";
const UI_TILING_USAGE: &str = "usage: ui tiling [on|off|toggle]";
const UI_TELEMETRY_USAGE: &str = "usage: ui telemetry cpu=<0..100> ram=<0..100> [fps=<0..240>] [ssh=0|1] [profile=powersave|balanced|performance]";

fn parse_m92_bool(raw: &str, label: &str) -> Result<bool, String> {
    if raw == "1" || raw.eq_ignore_ascii_case("true") || raw.eq_ignore_ascii_case("on") {
        Ok(true)
    } else if raw == "0" || raw.eq_ignore_ascii_case("false") || raw.eq_ignore_ascii_case("off") {
        Ok(false)
    } else {
        Err(format!("{label}: invalid boolean '{raw}'"))
    }
}

fn find_ci(raw: &str, list: &[&'static str]) -> Option<&'static str> {
    list.iter()
        .copied()
        .find(|cand| raw.eq_ignore_ascii_case(cand))
}

fn normalize_drawer_tab(raw: &str) -> Option<&'static str> {
    if raw.eq_ignore_ascii_case("perf") || raw.eq_ignore_ascii_case("performance") {
        Some("performance")
    } else if raw.eq_ignore_ascii_case("ai") || raw.eq_ignore_ascii_case("ai_cow") {
        Some("ai_cow")
    } else if raw.eq_ignore_ascii_case("inbox") || raw.eq_ignore_ascii_case("notifications") {
        Some("notifications")
    } else if raw.eq_ignore_ascii_case("focus") {
        Some("focus")
    } else {
        None
    }
}

fn call_ui_action(
    rbus: &mut impl ShellRBus,
    action: &str,
    label: &str,
    args: Vec<(String, Value)>,
) -> Result<Value, String> {
    let req = CallRequest {
        service: String::from("ui"),
        action: String::from(action),
        resource: String::from("service:ui"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = rbus.call(&req).map_err(|e| format!("{label}: {e}"))?;
    match resp.status {
        Ok(()) => Ok(resp.payload),
        Err(err) => Err(format!("{label}: {}", ui_error_detail(&resp, err))),
    }
}

/// Dispatches M92 `ui <overlay|tiling|telemetry> ...` subcommands over `RBus`.
pub(crate) fn cmd_ui_m92(
    sub: &str,
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let line = match sub {
        "overlay" => cmd_ui_overlay(rest, rbus)?,
        "tiling" => cmd_ui_tiling(rest, rbus)?,
        "telemetry" => cmd_ui_telemetry(rest, rbus)?,
        "prompt" => cmd_ui_prompt(rest, rbus)?,
        _ => return Err(format!("ui: unknown subcommand '{sub}'")),
    };
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

fn cmd_ui_overlay(rest: &[String], rbus: &mut impl ShellRBus) -> Result<String, String> {
    const OVERLAYS: &[&str] = &[
        "none",
        "control_center",
        "drawer",
        "overview",
        "snap_picker",
        "clipboard",
    ];
    let (mut args, mut saw_overlay) = (Vec::with_capacity(rest.len()), false);
    for tok in rest {
        if let Some((k, v)) = tok.split_once('=') {
            match k {
                "overlay" => {
                    let ov = find_ci(v, OVERLAYS)
                        .ok_or_else(|| format!("ui overlay: invalid overlay '{v}'"))?;
                    saw_overlay = true;
                    args.push((String::from("overlay"), Value::Str(String::from(ov))));
                }
                "tab" => {
                    let tab = normalize_drawer_tab(v)
                        .ok_or_else(|| format!("ui overlay: invalid tab '{v}'"))?;
                    args.push((String::from("tab"), Value::Str(String::from(tab))));
                }
                "perf_hud" | "dnd" | "reduced_motion" => {
                    args.push((
                        String::from(k),
                        Value::Bool(parse_m92_bool(v, "ui overlay")?),
                    ));
                }
                _ => return Err(format!("ui overlay: unknown option '{k}'")),
            }
        } else if saw_overlay {
            return Err(String::from(UI_OVERLAY_USAGE));
        } else {
            let ov = find_ci(tok, OVERLAYS)
                .ok_or_else(|| format!("ui overlay: invalid overlay '{tok}'"))?;
            saw_overlay = true;
            args.push((String::from("overlay"), Value::Str(String::from(ov))));
        }
    }
    let p = call_ui_action(rbus, "shell_overlay", "ui overlay", args)?;
    let overlay = p.get("overlay").and_then(Value::as_str).unwrap_or("none");
    let tab = p
        .get("tab")
        .and_then(Value::as_str)
        .unwrap_or("performance");
    let flag = |k: &str| u8::from(p.get(k).and_then(Value::as_bool).unwrap_or(false));
    Ok(format!(
        "overlay={overlay} tab={tab} tiling={} perf_hud={} dnd={} reduced_motion={}\n",
        flag("tiling"),
        flag("perf_hud"),
        flag("dnd"),
        flag("reduced_motion"),
    ))
}

fn cmd_ui_tiling(rest: &[String], rbus: &mut impl ShellRBus) -> Result<String, String> {
    let args = match rest {
        [] => Vec::new(),
        [mode] => {
            let canon = find_ci(mode, &["on", "off", "toggle"])
                .ok_or_else(|| String::from(UI_TILING_USAGE))?;
            vec![(String::from("mode"), Value::Str(String::from(canon)))]
        }
        _ => return Err(String::from(UI_TILING_USAGE)),
    };
    let p = call_ui_action(rbus, "tiling", "ui tiling", args)?;
    let on = p.get("tiling").and_then(Value::as_bool).unwrap_or(false);
    Ok(format!("tiling={}\n", if on { "on" } else { "off" }))
}

fn parse_u64_max(raw: &str, max: u64, key: &str) -> Result<u64, String> {
    raw.parse::<u64>()
        .ok()
        .filter(|&n| n <= max)
        .ok_or_else(|| format!("ui telemetry: invalid {key} '{raw}'"))
}

fn cmd_ui_telemetry(rest: &[String], rbus: &mut impl ShellRBus) -> Result<String, String> {
    if rest.is_empty() {
        return Err(String::from(UI_TELEMETRY_USAGE));
    }
    let (mut args, mut has_cpu, mut has_ram) = (Vec::with_capacity(rest.len()), false, false);
    for tok in rest {
        let Some((k, v)) = tok.split_once('=') else {
            return Err(String::from(UI_TELEMETRY_USAGE));
        };
        match k {
            "cpu" => {
                has_cpu = true;
                args.push((
                    String::from("cpu"),
                    Value::U64(parse_u64_max(v, 100, "cpu")?),
                ));
            }
            "ram" => {
                has_ram = true;
                args.push((
                    String::from("ram"),
                    Value::U64(parse_u64_max(v, 100, "ram")?),
                ));
            }
            "fps" => args.push((
                String::from("fps"),
                Value::U64(parse_u64_max(v, 240, "fps")?),
            )),
            "ssh" => args.push((
                String::from("ssh_active"),
                Value::Bool(parse_m92_bool(v, "ui telemetry")?),
            )),
            "profile" => {
                let prof = find_ci(v, &["powersave", "balanced", "performance"])
                    .ok_or_else(|| format!("ui telemetry: invalid profile '{v}'"))?;
                args.push((
                    String::from("power_profile"),
                    Value::Str(String::from(prof)),
                ));
            }
            _ => return Err(format!("ui telemetry: unknown option '{k}'")),
        }
    }
    if !has_cpu || !has_ram {
        return Err(String::from(UI_TELEMETRY_USAGE));
    }
    let p = call_ui_action(rbus, "set_telemetry", "ui telemetry", args)?;
    let (cpu, ram, fps) = (
        p.get("cpu").and_then(Value::as_u64).unwrap_or(0),
        p.get("ram").and_then(Value::as_u64).unwrap_or(0),
        p.get("fps").and_then(Value::as_u64).unwrap_or(60),
    );
    let ssh = u8::from(
        p.get("ssh_active")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    );
    let prof = p
        .get("power_profile")
        .and_then(Value::as_str)
        .unwrap_or("balanced");
    Ok(format!(
        "telemetry cpu={cpu} ram={ram} fps={fps} ssh={ssh} profile={prof}\n"
    ))
}

const UI_PROMPT_USAGE: &str = "usage: ui prompt <show [kind=approval|pairing|permission] [id=<n>] [title=...] [actor=...] [summary=...] [detail=...] [reason=...] [digest=...] [allow=...] [deny=...] | poll | dismiss [id]>";

fn cmd_ui_prompt(rest: &[String], rbus: &mut impl ShellRBus) -> Result<String, String> {
    let Some((sub, tail)) = rest.split_first() else {
        return Err(String::from(UI_PROMPT_USAGE));
    };
    match sub.as_str() {
        "show" => {
            let (mut kind, mut title, mut actor, mut summary) = (
                "approval",
                String::from("Approve Agent Action"),
                String::from("agent:session"),
                String::from("Confirm privileged action"),
            );
            let mut extra: Vec<(String, Value)> = Vec::new();
            let mut details: Vec<Value> = Vec::new();
            for tok in tail {
                let Some((k, v)) = tok.split_once('=') else {
                    return Err(String::from(UI_PROMPT_USAGE));
                };
                match k {
                    "kind" => {
                        kind = find_ci(v, &["approval", "pairing", "permission"])
                            .ok_or_else(|| format!("ui prompt: invalid kind '{v}'"))?;
                    }
                    "id" | "prompt_id" => {
                        let id = v
                            .parse::<u64>()
                            .map_err(|_| format!("ui prompt: invalid id '{v}'"))?;
                        if id != 0 {
                            extra.push((String::from("prompt_id"), Value::U64(id)));
                        }
                    }
                    "title" => title = String::from(v),
                    "actor" => actor = String::from(v),
                    "summary" | "action_summary" => summary = String::from(v),
                    "detail" => details.push(Value::Str(String::from(v))),
                    "reason" | "agent_reason" => {
                        extra.push((String::from("agent_reason"), Value::Str(String::from(v))));
                    }
                    "digest" | "digest_short" => {
                        extra.push((String::from("digest_short"), Value::Str(String::from(v))));
                    }
                    "allow" | "allow_label" => {
                        extra.push((String::from("allow_label"), Value::Str(String::from(v))));
                    }
                    "deny" | "deny_label" => {
                        extra.push((String::from("deny_label"), Value::Str(String::from(v))));
                    }
                    _ => return Err(format!("ui prompt: unknown option '{k}'")),
                }
            }
            let mut args = vec![
                (String::from("kind"), Value::Str(String::from(kind))),
                (String::from("title"), Value::Str(title)),
                (String::from("actor"), Value::Str(actor)),
                (String::from("action_summary"), Value::Str(summary)),
            ];
            if !details.is_empty() {
                args.push((String::from("detail_lines"), Value::List(details)));
            }
            args.extend(extra);
            let p = call_ui_action(rbus, "trusted_prompt_show", "ui prompt", args)?;
            let u = |k: &str| p.get(k).and_then(Value::as_u64).unwrap_or(0);
            Ok(format!(
                "prompt shown id={} created_ms={} arming_ms={} blits={}\n",
                u("prompt_id"),
                u("created_ms"),
                u("arming_delay_ms"),
                u("blits"),
            ))
        }
        "poll" if tail.is_empty() => {
            let p = call_ui_action(rbus, "trusted_prompt_poll", "ui prompt", Vec::new())?;
            let b = |k: &str| u8::from(p.get(k).and_then(Value::as_bool).unwrap_or(false));
            let u = |k: &str| p.get(k).and_then(Value::as_u64).unwrap_or(0);
            let dec = p.get("decision").and_then(Value::as_str).unwrap_or("none");
            Ok(format!(
                "prompt active={} id={} armed={} remaining_ms={} has_decision={} decision_id={} decision={dec}\n",
                b("active"),
                u("active_prompt_id"),
                b("armed"),
                u("remaining_arming_ms"),
                b("has_decision"),
                u("decision_prompt_id"),
            ))
        }
        "dismiss" if tail.len() <= 1 => {
            let args = match tail.first() {
                None => Vec::new(),
                Some(raw) => {
                    let pid = raw
                        .strip_prefix("id=")
                        .unwrap_or(raw.as_str())
                        .parse::<u64>()
                        .map_err(|_| format!("ui prompt: invalid id '{raw}'"))?;
                    vec![(String::from("prompt_id"), Value::U64(pid))]
                }
            };
            let p = call_ui_action(rbus, "trusted_prompt_dismiss", "ui prompt", args)?;
            let dis = u8::from(p.get("dismissed").and_then(Value::as_bool).unwrap_or(false));
            let u = |k: &str| p.get(k).and_then(Value::as_u64).unwrap_or(0);
            Ok(format!(
                "prompt dismissed={dis} id={} blits={}\n",
                u("prompt_id"),
                u("blits"),
            ))
        }
        _ => Err(String::from(UI_PROMPT_USAGE)),
    }
}

pub(crate) fn write_help(out: &mut Vec<u8>) {
    let text = concat!(
        "Commands:\n",
        "  help                         Show available commands\n",
        "  echo [text...]               Echo text (supports quotes, pipes, >, >>)\n",
        "  ps                           List active processes\n",
        "  mem                          Show free physical frames and heap pages\n",
        "  uptime                       Show kernel ticks since boot\n",
        "  history                      Show command history\n",
        "  pwd / cd [path]              Print or change working directory\n",
        "  ls [path] / cat [path...]    List directory entries or print file contents\n",
        "  mkdir / rm / rmdir / mv      Create, remove, or rename files and directories\n",
        "  ln [-s] <target> <link>      Create hard link or symbolic link (-s)\n",
        "  readlink <path> / fstrim     Inspect symlink target or TRIM free RusticFS blocks\n",
        "  stat <path> / df / sync      Inspect metadata, usage, or flush RusticFS\n",
        "  snap <create|list|rollback|delete|diff>  Manage CoW snapshots\n",
        "  grep / wc / head / sort      Text pipeline filters\n",
        "  exec <elf> [arg] [&]         Execute disk-resident ELF64 binary\n",
        "  cc <src.c> [-o <out.elf>]    Compile C to W^X ELF64 natively in Ring 3 (rcc)\n",
        "  linux-run <elf> [--scope /work]  Run static-PIE Linux binary in Ring-3 sandbox\n",
        "  edit <path>                  Open RusticEdit TUI text editor\n",
        "  jobs / kill <pid> / wait <pid> List, terminate, or wait on background jobs\n",
        "  rbus <list|describe|read|write>  Interact with typed RBus services\n",
        "  grant / grants / revoke      Manage scoped ADR-0002 capability grants\n",
        "  approvals / approval show <id> / approve / deny  Exact-content confirmation review\n",
        "  mission <create|list|step|diff|merge|rollback>  CoW mission sandboxes & budgets\n",
        "  workflow <define|defs|run|runs|add-rule|list|events>  Deterministic offline workflows\n",
        "  inspector                    Launch Live RBus Inspector GUI app\n",
        "  audit [limit]                Inspect append-only RBus audit log\n",
        "  net <info|load-trust|allow|clear|dns|get|post>  Capability-scoped TLS/DNS networking\n",
        "  sshd <status|start [port]|stop|add-key <key>|keys|rm-key <idx>>  SSHv2 server control\n",
        "  wifi <status|scan|connect|disconnect>  VT-d Driver Domain VM Wi-Fi/BT bridge\n",
        "  bt <status|scan|pair|disconnect>  Bluetooth LE / Audio HCI control plane\n",
        "  pkg <install|rollback|list|slots|check-update|sys-upgrade>  Signed packages & A/B OTA\n",
        "  agent <elf> [args...]        Run scoped Ring-3 guest agent over RBus\n",
        "  ui <info|cursor|windows|open|activate|resize|close|demo|tree|action|capture>  Semantic GUI compositor\n",
        "  browse <elf> [bg=1] <args>   Launch isolated Ring-3 browser tab over RBus\n",
        "  term <elf> [bg=1] [args]     Launch interactive graphical terminal over RBus\n",
        "  files <elf> [bg=1] [args]    Launch graphical file & CoW snapshot manager over RBus\n",
        "  audio <info|mixer|volume|mute|chvol|tone|play|mix>  4-channel PCM mixer & WAV playback\n",
        "  vault <status|unlock|lock>   Manage ChaCha20-Poly1305 encrypted /vault container\n",
        "  sysmon [elf] [bg=1]          Launch native Ring-3 System Monitor GUI app\n",
        "  settings [elf] [bg=1]        Launch native Ring-3 RusticOS Settings GUI app\n",
        "  store [elf] [bg=1]           Launch native Ring-3 Graphical App Store & A/B Updater\n",
        "  editor [elf] [bg=1] [path=]  Launch native Ring-3 Graphical Text Editor\n",
        "  hwdiag [elf] [bg=1]          Launch native Ring-3 Hardware Diagnostics GUI app\n",
        "  demo3d [elf] [bg=1]          Launch native Ring-3 VirGL / SW-3D Cube Demo app\n",
        "  ai <info|infer|plan> [...]   Run offline quantized Q8 on-device AI inference\n",
        "  date                         Show UTC date/time from hardware CMOS RTC\n",
        "  whoami / passwd              Show active user or update KDF password in /etc/shadow.cfg\n",
        "  useradd / userdel / sudo     Manage admin/standard users and elevated commands\n",
        "  eject [/mnt/usb]             Flush and safely unmount removable USB drive\n",
        "  session <status|login|logout|lock|unlock|users>  Manage desktop session auth\n",
        "  install-os <password>        Install RusticOS (UEFI GPT + FAT32 + RusticFS) with password\n",
        "  power [status|mode <...>|sleep]  ACPI power/AML telemetry, HWP mode, S3 probe\n",
        "  poweroff / reboot            Clean ACPI S5 power off or hardware reboot\n",
        "  tpm [status|seal-check]      TPM 2.0 CRB/TIS status and PCR0 vault seal check\n",
        "  dmesg [lines]                Display Ring-0 kernel diagnostic log tail\n",
        "  lspci                        List kernel-discovered PCIe bus devices\n",
    );
    out.extend_from_slice(text.as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustic_sdk::rbus::{
        AuditEntry, CallResponse, GrantId, GrantIssuePayload, GrantRecord, RBusError, ServiceDesc,
        SubjectId,
    };

    struct MockPowerBus {
        mode: String,
        wifi_m79: bool,
        shell_accent: String,
        shell_wallpaper: String,
        shell_layout: String,
        shell_topbar: String,
        shell_controls: String,
        shell_theme: String,
    }

    impl MockPowerBus {
        fn new() -> Self {
            Self {
                mode: String::from("balanced"),
                wifi_m79: true,
                shell_accent: String::from("ember"),
                shell_wallpaper: String::from("ember"),
                shell_layout: String::from("dock"),
                shell_topbar: String::from("adaptive"),
                shell_controls: String::from("right"),
                shell_theme: String::from("dark"),
            }
        }
    }

    impl ShellRBus for MockPowerBus {
        fn available(&self) -> bool {
            true
        }
        fn mcp_pid(&self) -> u64 {
            1
        }
        fn clock_ticks(&self) -> u64 {
            100
        }
        fn list(&mut self) -> Result<Vec<String>, RBusError> {
            Ok(Vec::new())
        }
        fn describe(&mut self, _service: &str) -> Result<ServiceDesc, RBusError> {
            Err(RBusError::NotFound)
        }
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            let payload = match (req.service.as_str(), req.action.as_str()) {
                ("sys", "power_info") => Value::Map(vec![
                    (String::from("ac_online"), Value::Bool(true)),
                    (String::from("battery_present"), Value::Bool(false)),
                    (String::from("battery_pct"), Value::U64(100)),
                    (String::from("temp_deci_c"), Value::U64(415)),
                    (
                        String::from("temp_source"),
                        Value::Str(String::from("cpu-dts")),
                    ),
                    (
                        String::from("pm_profile"),
                        Value::Str(String::from("Desktop")),
                    ),
                    (String::from("has_s5"), Value::Bool(true)),
                    (String::from("has_reset"), Value::Bool(true)),
                    (String::from("has_ec"), Value::Bool(false)),
                    (String::from("thermal_zones"), Value::U64(1)),
                    (String::from("pm1a_port"), Value::U64(0x604)),
                    (
                        String::from("nic_driver"),
                        Value::Str(String::from("virtio-net")),
                    ),
                    (String::from("has_s3"), Value::Bool(true)),
                    (String::from("hwp_supported"), Value::Bool(true)),
                    (String::from("aml_objects"), Value::U64(29)),
                    (String::from("power_mode"), Value::Str(self.mode.clone())),
                ]),
                ("sys", "power_mode") => {
                    if let Some(m) = req.arg("mode").and_then(Value::as_str) {
                        self.mode = String::from(m);
                    }
                    Value::Map(vec![
                        (String::from("mode"), Value::Str(self.mode.clone())),
                        (String::from("hwp_supported"), Value::Bool(true)),
                    ])
                }
                ("sys", "power_sleep") => Value::Map(vec![
                    (String::from("has_s3"), Value::Bool(true)),
                    (String::from("pm1a_port"), Value::U64(0x604)),
                    (String::from("s3_slp_typa"), Value::U64(1)),
                    (
                        String::from("status"),
                        Value::Str(String::from("ready_dry_run")),
                    ),
                ]),
                ("net", "wifi_status") => {
                    let mut fields = vec![
                        (String::from("vtx_supported"), Value::Bool(true)),
                        (String::from("ept_supported"), Value::Bool(true)),
                        (String::from("vtd_enabled"), Value::Bool(true)),
                        (String::from("vm_running"), Value::Bool(true)),
                        (String::from("driver_domain_pkg"), Value::Bool(true)),
                        (String::from("bt_enabled"), Value::Bool(false)),
                        (String::from("guest_exits"), Value::U64(19)),
                        (
                            String::from("backend"),
                            Value::Str(String::from("vtx-driver-vm")),
                        ),
                        (
                            String::from("pci_device"),
                            Value::Str(String::from("virtio-mmio-net")),
                        ),
                        (
                            String::from("guest_log"),
                            Value::Str(String::from("DRVVM:OK")),
                        ),
                        (String::from("connected"), Value::Bool(false)),
                        (String::from("ssid"), Value::Str(String::new())),
                        (String::from("security"), Value::Str(String::from("none"))),
                        (String::from("rssi_dbm"), Value::Str(String::from("0"))),
                        (String::from("networks_count"), Value::U64(2)),
                    ];
                    if self.wifi_m79 {
                        fields.extend([
                            (
                                String::from("guest_kind"),
                                Value::Str(String::from("linux-bzimage")),
                            ),
                            (String::from("virtio_mmio_exits"), Value::U64(42)),
                            (String::from("tx_frames"), Value::U64(3)),
                            (String::from("rx_frames"), Value::U64(5)),
                            (String::from("vmresume_count"), Value::U64(18)),
                            (
                                String::from("virtio_mac"),
                                Value::Str(String::from("52:54:00:79:01:02")),
                            ),
                        ]);
                    }
                    Value::Map(fields)
                }
                ("ui", "shell_config") => Value::Map(vec![
                    (
                        String::from("accent"),
                        Value::Str(self.shell_accent.clone()),
                    ),
                    (
                        String::from("wallpaper"),
                        Value::Str(self.shell_wallpaper.clone()),
                    ),
                    (
                        String::from("layout"),
                        Value::Str(self.shell_layout.clone()),
                    ),
                    (
                        String::from("topbar"),
                        Value::Str(self.shell_topbar.clone()),
                    ),
                    (
                        String::from("controls"),
                        Value::Str(self.shell_controls.clone()),
                    ),
                ]),
                ("ui", "set_shell_config") => {
                    if let Some(v) = req.arg("accent").and_then(Value::as_str) {
                        self.shell_accent = String::from(v);
                    }
                    if let Some(v) = req.arg("wallpaper").and_then(Value::as_str) {
                        self.shell_wallpaper = String::from(v);
                    }
                    if let Some(v) = req.arg("layout").and_then(Value::as_str) {
                        self.shell_layout = String::from(v);
                    }
                    if let Some(v) = req.arg("topbar").and_then(Value::as_str) {
                        self.shell_topbar = String::from(v);
                    }
                    if let Some(v) = req.arg("controls").and_then(Value::as_str) {
                        self.shell_controls = String::from(v);
                    }
                    if let Some(v) = req.arg("theme").and_then(Value::as_str) {
                        self.shell_theme = String::from(v);
                    }
                    Value::Map(vec![
                        (
                            String::from("accent"),
                            Value::Str(self.shell_accent.clone()),
                        ),
                        (
                            String::from("wallpaper"),
                            Value::Str(self.shell_wallpaper.clone()),
                        ),
                        (
                            String::from("layout"),
                            Value::Str(self.shell_layout.clone()),
                        ),
                        (
                            String::from("topbar"),
                            Value::Str(self.shell_topbar.clone()),
                        ),
                        (
                            String::from("controls"),
                            Value::Str(self.shell_controls.clone()),
                        ),
                    ])
                }
                _ => return Err(RBusError::NotFound),
            };
            Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload,
                audit_seq: 1,
            })
        }
        fn grant_issue(&mut self, _payload: &GrantIssuePayload) -> Result<GrantId, RBusError> {
            Err(RBusError::Unsupported)
        }
        fn grant_revoke(&mut self, _id: GrantId) -> Result<(), RBusError> {
            Err(RBusError::Unsupported)
        }
        fn revoke_subject(&mut self, _subject: SubjectId) -> Result<u64, RBusError> {
            Err(RBusError::Unsupported)
        }
        fn grant_list(&mut self) -> Result<Vec<GrantRecord>, RBusError> {
            Ok(Vec::new())
        }
        fn audit_tail(&mut self, _max_entries: usize) -> Result<Vec<AuditEntry>, RBusError> {
            Ok(Vec::new())
        }
    }

    #[test]
    fn power_subcommands_format_status_mode_sleep_and_help() {
        let mut bus = MockPowerBus::new();
        let mut out = Vec::new();
        cmd_power(&[], &mut bus, &mut out).unwrap();
        let s = core::str::from_utf8(&out).unwrap();
        assert!(s.contains("s3=1 hwp=1 aml=29 mode=balanced\n"), "got: {s}");

        out.clear();
        cmd_power(&[String::from("status")], &mut bus, &mut out).unwrap();
        assert!(core::str::from_utf8(&out).unwrap().contains("pm1a=0x604"));

        out.clear();
        cmd_power(
            &[String::from("mode"), String::from("performance")],
            &mut bus,
            &mut out,
        )
        .unwrap();
        assert_eq!(
            core::str::from_utf8(&out).unwrap(),
            "power mode=performance hwp=1\n"
        );

        out.clear();
        cmd_power(&[String::from("mode")], &mut bus, &mut out).unwrap();
        assert_eq!(
            core::str::from_utf8(&out).unwrap(),
            "power mode=performance hwp=1\n"
        );

        assert!(
            cmd_power(
                &[String::from("mode"), String::from("invalid")],
                &mut bus,
                &mut out
            )
            .is_err()
        );

        out.clear();
        cmd_power(&[String::from("sleep")], &mut bus, &mut out).unwrap();
        assert_eq!(
            core::str::from_utf8(&out).unwrap(),
            "power sleep s3=1 pm1a=0x604 slp_typa=1 status=ready_dry_run\n"
        );

        out.clear();
        write_help(&mut out);
        let help = core::str::from_utf8(&out).unwrap();
        assert!(help.contains("power [status|mode <...>|sleep]"));
        assert!(help.contains("tpm [status|seal-check]"));
        assert!(help.contains("dmesg [lines]"));
        assert!(help.contains("lspci"));
        assert!(help.contains("bt <status|scan|pair|disconnect>"));
        assert!(help.contains("check-update"));
        assert!(help.contains("sys-upgrade"));
    }

    #[test]
    fn wifi_status_formats_m79_virtio_mmio_and_guest_kind_fields() {
        let mut bus = MockPowerBus::new();
        let mut out = Vec::new();
        cmd_wifi(&[String::from("status")], &mut bus, &mut out).unwrap();
        let s = core::str::from_utf8(&out).unwrap();
        assert_eq!(
            s,
            "vtx=1 ept=1 vtd=1 vm=1 pkg=1 bt=0 exits=19 backend=vtx-driver-vm pci=virtio-mmio-net guest_log=DRVVM:OK connected=0 ssid=none sec=none rssi=0 networks=2 kind=linux-bzimage mmio=42 tx=3 rx=5 vmresume=18 mac=52:54:00:79:01:02\n"
        );

        // Safe defaults when older payloads omit the M79 keys.
        bus.wifi_m79 = false;
        out.clear();
        cmd_wifi(&[], &mut bus, &mut out).unwrap();
        let fallback = core::str::from_utf8(&out).unwrap();
        assert!(
            fallback.ends_with("networks=2 kind=none mmio=0 tx=0 rx=0 vmresume=0 mac=none\n"),
            "got: {fallback}"
        );
    }

    #[test]
    fn ui_shell_command_queries_updates_partially_and_rejects_invalid_enums() {
        let mut bus = MockPowerBus::new();
        let mut out = Vec::new();
        let av = |args: &[&str]| args.iter().map(|s| String::from(*s)).collect::<Vec<_>>();

        crate::m5_cmds::cmd_ui(&av(&["shell"]), &mut bus, &mut out).unwrap();
        assert_eq!(
            core::str::from_utf8(&out).unwrap(),
            "shell accent=ember wallpaper=ember layout=dock topbar=adaptive controls=right\n"
        );

        out.clear();
        crate::m5_cmds::cmd_ui(
            &av(&["shell", "accent=azure", "controls=left", "theme=light"]),
            &mut bus,
            &mut out,
        )
        .unwrap();
        assert_eq!(
            core::str::from_utf8(&out).unwrap(),
            "shell accent=azure wallpaper=ember layout=dock topbar=adaptive controls=left\n"
        );
        assert_eq!(bus.shell_theme, "light");

        out.clear();
        crate::m5_cmds::cmd_ui(
            &av(&[
                "shell",
                "wallpaper=carbon",
                "layout=taskbar",
                "topbar=floating",
            ]),
            &mut bus,
            &mut out,
        )
        .unwrap();
        assert_eq!(
            core::str::from_utf8(&out).unwrap(),
            "shell accent=azure wallpaper=carbon layout=taskbar topbar=floating controls=left\n"
        );

        for bad in [
            &["shell", "accent=neon"][..],
            &["shell", "wallpaper=lava"][..],
            &["shell", "layout=grid"][..],
            &["shell", "topbar=none"][..],
            &["shell", "controls=top"][..],
            &["shell", "theme=retro"][..],
            &["shell", "unknown=1"][..],
            &["shell", "missing_equals"][..],
        ] {
            assert!(
                crate::m5_cmds::cmd_ui(&av(bad), &mut bus, &mut out).is_err(),
                "expected error for {bad:?}"
            );
        }
    }
}

#[cfg(test)]
#[path = "m92_ui_tests.rs"]
mod m92_ui_tests;
