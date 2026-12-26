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
    m5_cmds::launch_scoped_gui_app,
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

/// Prints live ACPI AC/battery/thermal/EC telemetry and active NIC driver (`power`).
pub(crate) fn cmd_power(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !rest.is_empty() {
        return Err(String::from("usage: power"));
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
    let line = format!(
        "ac={} battery={} pct={} temp={}.{}C source={} profile={} s5={} reset={} ec={} tz={} pm1a=0x{:x} nic={}\n",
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
    );
    out.extend_from_slice(line.as_bytes());
    Ok(())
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
                "vtx={} ept={} vtd={} vm={} pkg={} bt={} exits={} backend={} pci={} guest_log={} connected={} ssid={} sec={} rssi={} networks={}\n",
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
        "  edit <path>                  Open RusticEdit TUI text editor\n",
        "  jobs / kill <pid> / wait <pid> List, terminate, or wait on background jobs\n",
        "  rbus <list|describe|read|write>  Interact with typed RBus services\n",
        "  grant / grants / revoke      Manage scoped ADR-0002 capability grants\n",
        "  approvals / approve / deny   Review and decide ConfirmationPolicy::Required tickets\n",
        "  mission <create|list|step|diff|merge|rollback>  CoW mission sandboxes & budgets\n",
        "  workflow <define|defs|run|runs|add-rule|list|events>  Deterministic offline workflows\n",
        "  inspector                    Launch Live RBus Inspector GUI app\n",
        "  audit [limit]                Inspect append-only RBus audit log\n",
        "  net <info|load-trust|allow|clear|dns|get|post>  Capability-scoped TLS/DNS networking\n",
        "  wifi <status|scan|connect|disconnect>  VT-d Driver Domain VM Wi-Fi/BT bridge\n",
        "  pkg <install|rollback|list>  Manage Ed25519-signed atomic packages\n",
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
        "  date                         Show UTC date/time from hardware CMOS RTC\n",
        "  whoami / passwd              Show active user or update KDF password in /etc/shadow.cfg\n",
        "  useradd / userdel / sudo     Manage admin/standard users and elevated commands\n",
        "  eject [/mnt/usb]             Flush and safely unmount removable USB drive\n",
        "  session <status|login|logout|lock|unlock|users>  Manage desktop session auth\n",
        "  install-os                   Install RusticOS (UEFI GPT + FAT32 + RusticFS) to blank disk\n",
        "  power / poweroff / reboot    Show ACPI power/thermal telemetry or power off / reboot\n",
    );
    out.extend_from_slice(text.as_bytes());
}
