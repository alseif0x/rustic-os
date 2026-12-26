// SPDX-License-Identifier: Apache-2.0
//! M58/M60 shell commands: HTTP/2 & TLS pool statistics (`net stats`),
//! RFC 8484 DoH (`net doh`), live ACPI power/thermal telemetry (`power`),
//! Hardware Diagnostics launcher (`hwdiag`), and shell help text.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{ActionMask, CallRequest, ResourceScope, Value};

use crate::{
    commands::SupervisorClient, fs_cmds::ShellVfs, jobs::JobTable, m4_cmds::call_error_detail,
    m5_cmds::launch_scoped_gui_app, rbus_cmds::ShellRBus,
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
        "  stat <path> / df / sync      Inspect metadata, usage, or flush RusticFS\n",
        "  snap <create|list|rollback|delete|diff>  Manage CoW snapshots\n",
        "  grep / wc / head / sort      Text pipeline filters\n",
        "  exec <elf> [arg] [&]         Execute disk-resident ELF64 binary\n",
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
