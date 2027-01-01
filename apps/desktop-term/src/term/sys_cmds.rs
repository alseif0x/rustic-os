// SPDX-License-Identifier: Apache-2.0
//! System, hardware, diagnostic, package, UI, and shell utility commands for `/bin/desktop-term.elf`.

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, Value};

use super::commands::BUILTIN_COMMAND_NAMES;
use super::{TermBus, TermState, call_error_detail, fs_cmds, ui_request};

fn svc_req(service: &str, action: &str, args: Vec<(String, Value)>) -> CallRequest {
    CallRequest {
        service: String::from(service),
        action: String::from(action),
        resource: format!("service:{service}"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

pub(super) fn exec_help(state: &mut TermState, args: &[String]) {
    let topic = args.first().map(String::as_str).unwrap_or("");
    match topic {
        "net" | "network" => {
            state.push_ansi_line(String::from("\x1b[1;36mNetwork commands:\x1b[0m"));
            state.push_line("  ping [-c N] <ip|host>    ICMPv4/v6 echo + DNS lookup");
            state.push_line("  ping6 <ipv6>             ICMPv6 echo request");
            state.push_line("  ip / ifconfig / net      Show IPv4/IPv6, MAC, gateway, DNS & stats");
            state.push_line("  nslookup / dig <host>    Resolve DNS A & AAAA records");
            state.push_line("  curl / https <url>       HTTPS GET over TLS 1.3");
            state.push_line("  wifi [status|scan|connect <ssid> [pass]|disconnect]");
            state.push_line("  bt [status|scan|pair <addr> [name]|disconnect]");
            state.push_line("  dhcp / ntp               Renew DHCP lease or query NTP time");
        }
        "fs" | "files" => {
            state.push_ansi_line(String::from("\x1b[1;36mFile & text commands:\x1b[0m"));
            state.push_line(
                "  pwd, cd [dir], ls [-la] [path], stat <path>, df [path], find [path] [pat]",
            );
            state.push_line("  cat <path>, head [-n N] <path>, tail [-n N] <path>");
            state.push_line("  grep [-i|-v|-n|-c] <pat> <path>, sort [-r|-u], uniq, wc <path>");
            state.push_line("  mkdir, touch, write <path> <text>, cp, mv, rm, rmdir, edit");
            state.push_line("  Pipes & redir: cmd | grep/head/tail/sort/uniq/wc, cmd >|>> file, ;");
        }
        "sys" | "system" => {
            state.push_ansi_line(String::from("\x1b[1;36mSystem & diagnostics:\x1b[0m"));
            state.push_line("  uname [-a], whoami, id, hostname, uptime, date, env, history");
            state.push_line("  ps / top, free, df, dmesg [N], lspci, drivers, power, audio, eject");
            state.push_line("  pkg [list|slots], ota [status|check], apps, sshd, open <app|file>");
            state.push_line("  ui, windows, cursor, ansi, which <cmd>, clear, exit");
        }
        _ => {
            state.push_ansi_line(String::from(
                "\x1b[1;36mCommands:\x1b[0m help, echo, ls, cat, pwd, cd, ping, ip, curl, wifi, ps, free, clear, exit",
            ));
            state.push_line(
                "  Network : ping, ping6, ip, nslookup, curl, https, wifi, bt, dhcp, ntp",
            );
            state.push_line("  Files   : pwd, cd, ls, cat, head, tail, grep, sort, uniq, wc, stat, df, find, mkdir, touch, rm, cp, mv, edit");
            state.push_line("  System  : uname, whoami, hostname, uptime, date, ps, free, dmesg, lspci, drivers, audio, power, ota, pkg, eject, sshd");
            state.push_line(
                "  Shell   : history, Ctrl+R search, Ctrl+Shift+T/W tabs, Tab-complete, | > >> ;",
            );
            state.push_line(
                "  Tip     : type 'help net', 'help fs', or 'help sys' for detailed usage",
            );
        }
    }
}

pub(super) fn exec_uname(state: &mut TermState, args: &[String], bus: &mut impl TermBus) {
    let all = args.iter().any(|a| a == "-a" || a == "--all");
    if !all {
        state.push_line("RusticOS");
        return;
    }
    let mut profile = String::from("standard");
    if let Ok(resp) = bus.call(&svc_req("sys", "hw_info", Vec::new()))
        && resp.status.is_ok()
        && let Some(ed) = resp.payload.get("edition_profile").and_then(Value::as_str)
    {
        profile = String::from(ed);
    }
    state.push_line(&format!(
        "RusticOS rustic-os 6.0.0 ({profile}) x86_64 UEFI-64 Ring-3 Microkernel"
    ));
}

pub(super) fn exec_whoami(state: &mut TermState, bus: &mut impl TermBus) {
    if let Ok(resp) = bus.call(&svc_req("session", "status", Vec::new()))
        && resp.status.is_ok()
        && let Some(user) = resp.payload.get("user").and_then(Value::as_str)
        && !user.is_empty()
    {
        state.user_name = String::from(user);
    }
    let user = state.user_name.clone();
    state.push_line(&user);
}

pub(super) fn exec_id(state: &mut TermState, bus: &mut impl TermBus) {
    if let Ok(resp) = bus.call(&svc_req("session", "status", Vec::new()))
        && resp.status.is_ok()
    {
        let user = resp
            .payload
            .get("user")
            .and_then(Value::as_str)
            .unwrap_or(&state.user_name);
        let role = resp
            .payload
            .get("role")
            .and_then(Value::as_str)
            .unwrap_or("user");
        let home = resp
            .payload
            .get("home")
            .and_then(Value::as_str)
            .unwrap_or(&state.user_home);
        state.push_line(&format!("user={user} role={role} home={home}"));
        return;
    }
    let line = format!("user={} home={}", state.user_name, state.user_home);
    state.push_line(&line);
}

pub(super) fn exec_uptime(state: &mut TermState, bus: &mut impl TermBus) {
    let ticks = bus.clock_ticks();
    let secs = ticks / 100;
    let mins = secs / 60;
    let rem_s = secs % 60;
    state.push_line(&format!(
        "up {mins}m {rem_s}s ({ticks} ticks) · {} commands run",
        state.commands_run
    ));
}

pub(super) fn exec_date(state: &mut TermState, bus: &mut impl TermBus) {
    if let Ok(resp) = bus.call(&svc_req("net", "info", Vec::new()))
        && resp.status.is_ok()
        && let Some(unix) = resp.payload.get("ntp_unix_secs").and_then(Value::as_u64)
        && unix > 0
    {
        let iso = rustic_sdk::time::format_utc_iso8601(unix);
        state.push_line(&format!("{iso} (NTP synced, epoch={unix})"));
        return;
    }
    let secs = bus.clock_ticks() / 100;
    state.push_line(&format!(
        "uptime +{secs}s (run 'ntp' to sync UTC clock via network)"
    ));
}

pub(super) fn exec_ps(state: &mut TermState, bus: &mut impl TermBus) {
    match bus.call(&svc_req("sys", "telemetry", Vec::new())) {
        Ok(resp) if resp.status.is_ok() => {
            let cpu = resp
                .payload
                .get("cpu_usage_pct")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let cores = resp
                .payload
                .get("cpu_cores")
                .and_then(Value::as_u64)
                .unwrap_or(1);
            state.push_ansi_line(format!(
                "\x1b[1;36mPID    CPU%  ROLE        NAME\x1b[0m  (total CPU {cpu}% across {cores} cores)"
            ));
            let procs = resp
                .payload
                .get("procs")
                .and_then(Value::as_list)
                .unwrap_or(&[]);
            if procs.is_empty() {
                state.push_line("(no process telemetry yet)");
                return;
            }
            for p in procs.iter().take(32) {
                let pid = p.get("pid").and_then(Value::as_u64).unwrap_or(0);
                let pcpu = p.get("cpu_pct").and_then(Value::as_u64).unwrap_or(0);
                let role = p.get("role").and_then(Value::as_str).unwrap_or("app");
                let name = p.get("name").and_then(Value::as_str).unwrap_or("?");
                state.push_line(&format!("{pid:<6} {pcpu:>3}%  {role:<10}  {name}"));
            }
        }
        Ok(resp) => {
            let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
            state.push_line(&format!("ps: {}", call_error_detail(&resp, err)));
        }
        Err(err) => state.push_line(&format!("ps: {err}")),
    }
}

pub(super) fn exec_free(state: &mut TermState, bus: &mut impl TermBus) {
    match bus.call(&svc_req("sys", "telemetry", Vec::new())) {
        Ok(resp) if resp.status.is_ok() => {
            let total_f = resp
                .payload
                .get("total_frames")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let free_f = resp
                .payload
                .get("free_frames")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let used_f = total_f.saturating_sub(free_f);
            let total_mb = (total_f * 4) / 1024;
            let used_mb = (used_f * 4) / 1024;
            let free_mb = (free_f * 4) / 1024;
            let heap_kb = resp
                .payload
                .get("heap_pages")
                .and_then(Value::as_u64)
                .unwrap_or(0)
                * 4;
            state.push_ansi_line(String::from(
                "\x1b[1;36m              total       used       free\x1b[0m",
            ));
            state.push_line(&format!(
                "Mem (MiB): {:>8}   {:>8}   {:>8}",
                total_mb, used_mb, free_mb
            ));
            state.push_line(&format!(
                "Frames   : {:>8}   {:>8}   {:>8}  (kernel heap {heap_kb} KiB)",
                total_f, used_f, free_f
            ));
        }
        Ok(resp) => {
            let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
            state.push_line(&format!("free: {}", call_error_detail(&resp, err)));
        }
        Err(err) => state.push_line(&format!("free: {err}")),
    }
}

pub(super) fn exec_dmesg(state: &mut TermState, args: &[String], bus: &mut impl TermBus) {
    let lines = args
        .first()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(24)
        .clamp(1, 80);
    let req = svc_req(
        "sys",
        "dmesg",
        vec![(String::from("lines"), Value::U64(lines))],
    );
    match bus.call(&req) {
        Ok(resp) if resp.status.is_ok() => {
            let text = resp
                .payload
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or("");
            if text.trim().is_empty() {
                state.push_line("(dmesg buffer empty)");
                return;
            }
            for line in text.lines() {
                state.push_line(line);
            }
        }
        Ok(resp) => {
            let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
            state.push_line(&format!("dmesg: {}", call_error_detail(&resp, err)));
        }
        Err(err) => state.push_line(&format!("dmesg: {err}")),
    }
}

pub(super) fn exec_lspci(state: &mut TermState, bus: &mut impl TermBus) {
    match bus.call(&svc_req("sys", "lspci", Vec::new())) {
        Ok(resp) if resp.status.is_ok() => {
            let text = resp
                .payload
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or("");
            if text.trim().is_empty() {
                state.push_line("(no PCI devices reported)");
                return;
            }
            for line in text.lines().take(48) {
                state.push_line(line);
            }
        }
        Ok(resp) => {
            let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
            state.push_line(&format!("lspci: {}", call_error_detail(&resp, err)));
        }
        Err(err) => state.push_line(&format!("lspci: {err}")),
    }
}

pub(super) fn exec_drivers(state: &mut TermState, bus: &mut impl TermBus) {
    match bus.call(&svc_req("sys", "driver_domains", Vec::new())) {
        Ok(resp) if resp.status.is_ok() => {
            let p = &resp.payload;
            let mode = p.get("mode").and_then(Value::as_str).unwrap_or("hybrid");
            let vm = p
                .get("vm_running")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let agent = p
                .get("dd_agent_ready")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let kver = p
                .get("dd_kernel_ver")
                .and_then(Value::as_str)
                .unwrap_or("none");
            state.push_ansi_line(format!(
                "\x1b[1;36mDriver Domains\x1b[0m: mode={mode} vm={} agent={} kernel={kver}",
                if vm { "running" } else { "stopped" },
                if agent { "ready" } else { "offline" }
            ));
            if let Some(Value::List(devs)) = p.get("devices") {
                for dev in devs.iter().take(20) {
                    let bdf = dev.get("bdf").and_then(Value::as_str).unwrap_or("?");
                    let cls = dev.get("class").and_then(Value::as_str).unwrap_or("?");
                    let owner = dev.get("owner").and_then(Value::as_str).unwrap_or("native");
                    let drv = dev.get("driver").and_then(Value::as_str).unwrap_or("-");
                    state.push_line(&format!(
                        "  {bdf}  {cls:<10} owner={owner:<12} driver={drv}"
                    ));
                }
            }
        }
        Ok(resp) => {
            let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
            state.push_line(&format!("drivers: {}", call_error_detail(&resp, err)));
        }
        Err(err) => state.push_line(&format!("drivers: {err}")),
    }
}

pub(super) fn exec_power(state: &mut TermState, bus: &mut impl TermBus) {
    match bus.call(&svc_req("sys", "power_info", Vec::new())) {
        Ok(resp) if resp.status.is_ok() => {
            let p = &resp.payload;
            let ac = p.get("ac_online").and_then(Value::as_bool).unwrap_or(true);
            let bat = p
                .get("battery_present")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let pct = p.get("battery_pct").and_then(Value::as_u64).unwrap_or(0);
            let temp = p.get("temp_deci_c").and_then(Value::as_u64).unwrap_or(0);
            let prof = p
                .get("pm_profile")
                .and_then(Value::as_str)
                .unwrap_or("balanced");
            let bat_s = if bat {
                format!("{pct}%")
            } else {
                String::from("none")
            };
            state.push_line(&format!(
                "power: ac={} battery={bat_s} temp={}.{}C profile={prof}",
                if ac { "online" } else { "offline" },
                temp / 10,
                temp % 10
            ));
        }
        Ok(resp) => {
            let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
            state.push_line(&format!("power: {}", call_error_detail(&resp, err)));
        }
        Err(err) => state.push_line(&format!("power: {err}")),
    }
}

pub(super) fn exec_pkg(state: &mut TermState, args: &[String], bus: &mut impl TermBus) {
    let sub = args.first().map(String::as_str).unwrap_or("list");
    match sub {
        "slots" => match bus.call(&svc_req("pkg", "slots", Vec::new())) {
            Ok(resp) if resp.status.is_ok() => {
                let active = resp
                    .payload
                    .get("active_slot")
                    .and_then(Value::as_str)
                    .unwrap_or("A");
                let ver_a = resp
                    .payload
                    .get("slot_a_version")
                    .and_then(Value::as_str)
                    .unwrap_or("-");
                let ver_b = resp
                    .payload
                    .get("slot_b_version")
                    .and_then(Value::as_str)
                    .unwrap_or("-");
                state.push_line(&format!(
                    "A/B slots: active={active}  Slot A={ver_a}  Slot B={ver_b}"
                ));
            }
            Ok(resp) => {
                let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
                state.push_line(&format!("pkg slots: {}", call_error_detail(&resp, err)));
            }
            Err(err) => state.push_line(&format!("pkg slots: {err}")),
        },
        _ => match bus.call(&svc_req("pkg", "list", Vec::new())) {
            Ok(resp) if resp.status.is_ok() => {
                let pkgs = resp
                    .payload
                    .get("packages")
                    .and_then(Value::as_list)
                    .unwrap_or(&[]);
                if pkgs.is_empty() {
                    state.push_line("pkg: no user packages installed");
                    return;
                }
                for item in pkgs.iter().take(32) {
                    let name = item.get("name").and_then(Value::as_str).unwrap_or("?");
                    let ver = item.get("version").and_then(Value::as_str).unwrap_or("?");
                    state.push_line(&format!("  {name} {ver}"));
                }
            }
            Ok(resp) => {
                let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
                state.push_line(&format!("pkg list: {}", call_error_detail(&resp, err)));
            }
            Err(err) => state.push_line(&format!("pkg list: {err}")),
        },
    }
}

pub(super) fn exec_apps(state: &mut TermState, args: &[String], bus: &mut impl TermBus) {
    let sub = args.first().map(String::as_str).unwrap_or("status");
    if sub == "list" {
        let req = svc_req(
            "apps",
            "list",
            vec![(String::from("domain"), Value::Str(String::from("all")))],
        );
        match bus.call(&req) {
            Ok(resp) if resp.status.is_ok() => {
                let raw = resp
                    .payload
                    .get("apps")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if raw.trim().is_empty() {
                    state.push_line("apps: no external App-Domain apps discovered");
                    return;
                }
                for line in raw.lines().take(24) {
                    state.push_line(line);
                }
            }
            Ok(resp) => {
                let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
                state.push_line(&format!("apps list: {}", call_error_detail(&resp, err)));
            }
            Err(err) => state.push_line(&format!("apps list: {err}")),
        }
        return;
    }
    match bus.call(&svc_req("apps", "status", Vec::new())) {
        Ok(resp) if resp.status.is_ok() => {
            let p = &resp.payload;
            let linux = p
                .get("linux_running")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let bundle = p
                .get("bundle_present")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let ff = p
                .get("firefox_available")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let def = p
                .get("default_browser")
                .and_then(Value::as_str)
                .unwrap_or("auto");
            state.push_line(&format!(
                "apps: linux_vm={} bundle={} firefox={} default_browser={def}",
                if linux { "running" } else { "stopped" },
                if bundle { "present" } else { "absent" },
                if ff { "yes" } else { "no" }
            ));
        }
        Ok(resp) => {
            let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
            state.push_line(&format!("apps: {}", call_error_detail(&resp, err)));
        }
        Err(err) => state.push_line(&format!("apps: {err}")),
    }
}

pub(super) fn exec_sshd(state: &mut TermState, args: &[String], bus: &mut impl TermBus) {
    const USAGE: &str =
        "usage: sshd [status|start [port]|stop|keys|add-key <ssh-ed25519 ...>|rm-key <idx>]";
    let sub = args.first().map(String::as_str).unwrap_or("status");
    match sub {
        "status" if args.len() <= 1 => match bus.call(&svc_req("ssh", "status", Vec::new())) {
            Ok(resp) if resp.status.is_ok() => {
                let p = &resp.payload;
                let enabled = p.get("enabled").and_then(Value::as_bool).unwrap_or(false);
                let running = p.get("running").and_then(Value::as_bool).unwrap_or(false);
                let port = p.get("port").and_then(Value::as_u64).unwrap_or(22);
                let keys = p
                    .get("authorized_keys_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let sessions = p
                    .get("active_sessions")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let fp = p
                    .get("host_fingerprint")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("none");
                state.push_line(&format!(
                    "sshd: enabled={enabled} running={running} port={port} keys={keys} sessions={sessions} fp={fp}"
                ));
            }
            Ok(resp) => {
                let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
                state.push_line(&format!("sshd: {}", call_error_detail(&resp, err)));
            }
            Err(err) => state.push_line(&format!("sshd: {err}")),
        },
        "start" if args.len() <= 2 => {
            let (call_args, req_port) = if let Some(raw_port) = args.get(1) {
                let Some(port) = raw_port.parse::<u16>().ok().filter(|&p| p > 0) else {
                    state.push_line(&format!("sshd start: invalid port '{raw_port}'"));
                    return;
                };
                (
                    vec![(String::from("port"), Value::U64(u64::from(port)))],
                    u64::from(port),
                )
            } else {
                (Vec::new(), 22)
            };
            match bus.call(&svc_req("ssh", "enable", call_args)) {
                Ok(resp) if resp.status.is_ok() => {
                    let port = resp
                        .payload
                        .get("port")
                        .and_then(Value::as_u64)
                        .unwrap_or(req_port);
                    state.push_line(&format!("sshd: enabled (port {port})"));
                }
                Ok(resp) => {
                    let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
                    state.push_line(&format!("sshd start: {}", call_error_detail(&resp, err)));
                }
                Err(err) => state.push_line(&format!("sshd start: {err}")),
            }
        }
        "stop" if args.len() == 1 => match bus.call(&svc_req("ssh", "disable", Vec::new())) {
            Ok(resp) if resp.status.is_ok() => state.push_line("sshd: disabled"),
            Ok(resp) => {
                let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
                state.push_line(&format!("sshd stop: {}", call_error_detail(&resp, err)));
            }
            Err(err) => state.push_line(&format!("sshd stop: {err}")),
        },
        "keys" if args.len() == 1 => match bus.call(&svc_req("ssh", "list_keys", Vec::new())) {
            Ok(resp) if resp.status.is_ok() => {
                let items = match resp.payload.get("keys") {
                    Some(Value::List(list)) => list.as_slice(),
                    _ => &[],
                };
                if items.is_empty() {
                    state.push_line("sshd: no authorized keys");
                } else {
                    for (idx, item) in items.iter().enumerate() {
                        if let Some(key) = item.as_str() {
                            state.push_line(&format!("{idx}: {key}"));
                        }
                    }
                }
            }
            Ok(resp) => {
                let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
                state.push_line(&format!("sshd keys: {}", call_error_detail(&resp, err)));
            }
            Err(err) => state.push_line(&format!("sshd keys: {err}")),
        },
        "add-key" if args.len() >= 2 => {
            let key = args[1..].join(" ");
            if key.trim().is_empty() {
                state.push_line(USAGE);
                return;
            }
            match bus.call(&svc_req(
                "ssh",
                "add_key",
                vec![(String::from("key"), Value::Str(key))],
            )) {
                Ok(resp) if resp.status.is_ok() => {
                    let count = resp
                        .payload
                        .get("count")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    state.push_line(&format!("sshd: key added (count={count})"));
                }
                Ok(resp) => {
                    let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
                    state.push_line(&format!("sshd add-key: {}", call_error_detail(&resp, err)));
                }
                Err(err) => state.push_line(&format!("sshd add-key: {err}")),
            }
        }
        "rm-key" if args.len() == 2 => {
            let Ok(idx) = args[1].parse::<u64>() else {
                state.push_line(&format!("sshd rm-key: invalid index '{}'", args[1]));
                return;
            };
            match bus.call(&svc_req(
                "ssh",
                "remove_key",
                vec![(String::from("index"), Value::U64(idx))],
            )) {
                Ok(resp) if resp.status.is_ok() => {
                    let count = resp
                        .payload
                        .get("count")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    state.push_line(&format!("sshd: key removed (count={count})"));
                }
                Ok(resp) => {
                    let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
                    state.push_line(&format!("sshd rm-key: {}", call_error_detail(&resp, err)));
                }
                Err(err) => state.push_line(&format!("sshd rm-key: {err}")),
            }
        }
        _ => state.push_line(USAGE),
    }
}

pub(super) fn exec_open(state: &mut TermState, args: &[String], bus: &mut impl TermBus) {
    let Some(target) = args.first() else {
        state.push_line("usage: open <app-id | /path/to/file>");
        return;
    };
    let req = if target.starts_with('/') || target.starts_with('.') || target.starts_with('~') {
        let path = fs_cmds::resolve_path(&state.cwd, target, &state.user_home);
        svc_req(
            "sys",
            "open_file",
            vec![(String::from("path"), Value::Str(path))],
        )
    } else {
        svc_req(
            "sys",
            "launch_app",
            vec![(String::from("app"), Value::Str(target.clone()))],
        )
    };
    match bus.call(&req) {
        Ok(resp) if resp.status.is_ok() => state.push_line(&format!("launched {target}")),
        Ok(resp) => {
            let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
            state.push_line(&format!(
                "open: {target}: {}",
                call_error_detail(&resp, err)
            ));
        }
        Err(err) => state.push_line(&format!("open: {target}: {err}")),
    }
}

pub(super) fn exec_env(state: &mut TermState) {
    let lines = [
        format!("USER={}", state.user_name),
        format!("HOME={}", state.user_home),
        format!("PWD={}", state.cwd),
        String::from("TERM=xterm-256color"),
        String::from("SHELL=/bin/desktop-term.elf"),
        String::from("OS=RusticOS 6.0"),
    ];
    for line in &lines {
        state.push_line(line);
    }
}

pub(super) fn exec_history(state: &mut TermState) {
    let hist = state.cmd_history.clone();
    for (idx, item) in hist.iter().enumerate() {
        state.push_line(&format!("{:>3}  {item}", idx + 1));
    }
}

pub(super) fn exec_which(state: &mut TermState, args: &[String]) {
    let Some(cmd) = args.first() else {
        state.push_line("usage: which <command>");
        return;
    };
    if BUILTIN_COMMAND_NAMES.contains(&cmd.as_str()) {
        state.push_line(&format!("{cmd}: desktop-term built-in command"));
    } else {
        state.push_line(&format!("{cmd}: not found"));
    }
}

pub(super) fn exec_ansi_demo(state: &mut TermState) {
    state.push_ansi_line(String::from(
        "\x1b[1;37m=== RusticOS VT100 / xterm-256 / 24-bit TrueColor Demo ===\x1b[0m",
    ));
    state.push_ansi_line(String::from(
        "16-Color: \x1b[31mRED \x1b[32mGRN \x1b[33mYEL \x1b[34mBLU \x1b[35mMAG \x1b[36mCYN \x1b[97;44m REV-BG \x1b[0m \x1b[4mUNDERLINE\x1b[0m",
    ));
    let mut cube = String::from("256-Cube: ");
    for idx in [196u8, 202, 208, 214, 226, 118, 46, 51, 39, 27, 129, 201] {
        cube.push_str(&format!("\x1b[48;5;{idx}m   "));
    }
    cube.push_str("\x1b[0m");
    state.push_ansi_line(cube);
    let mut rgb = String::from("TrueRGB : ");
    for step in 0..12u8 {
        let r = 255u8.saturating_sub(step * 20);
        let g = if step < 6 {
            step * 42
        } else {
            (11 - step) * 42
        };
        let b = step * 22;
        rgb.push_str(&format!("\x1b[48;2;{r};{g};{b}m   "));
    }
    rgb.push_str("\x1b[0m");
    state.push_ansi_line(rgb);
    state.push_ansi_line(String::from(
        "\x1b[38;2;56;189;248mVT100 Grid:\x1b[0m alt-screen(?1049h) + DECSTBM scroll + Ring-3 PTY ready",
    ));
}

pub(super) fn exec_ui_info(state: &mut TermState, bus: &mut impl TermBus) {
    let resp = match bus.call(&ui_request("info", Vec::new())) {
        Ok(resp) => resp,
        Err(err) => {
            state.push_line(&format!("ui: {err}"));
            return;
        }
    };
    if let Err(err) = resp.status {
        state.push_line(&format!("ui: {}", call_error_detail(&resp, err)));
        return;
    }
    let w = resp
        .payload
        .get("width")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let h = resp
        .payload
        .get("height")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let bpp = resp.payload.get("bpp").and_then(Value::as_u64).unwrap_or(0);
    let gop = u8::from(
        resp.payload
            .get("gop")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    );
    let windows = resp
        .payload
        .get("windows")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let blits = resp
        .payload
        .get("blits")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    state.push_line(&format!(
        "fb={w}x{h}@{bpp} gop={gop} windows={windows} blits={blits}"
    ));
}

pub(super) fn exec_ui_windows(state: &mut TermState, bus: &mut impl TermBus) {
    let resp = match bus.call(&ui_request("windows", Vec::new())) {
        Ok(resp) => resp,
        Err(err) => {
            state.push_line(&format!("windows: {err}"));
            return;
        }
    };
    if let Err(err) = resp.status {
        state.push_line(&format!("windows: {}", call_error_detail(&resp, err)));
        return;
    }
    let windows = match resp.payload.get("windows") {
        Some(Value::List(items)) => items.as_slice(),
        _ => &[],
    };
    if windows.is_empty() {
        state.push_line("(no windows)");
        return;
    }
    for item in windows {
        let id = item.get("id").and_then(Value::as_u64).unwrap_or(0);
        let pid = item.get("owner_pid").and_then(Value::as_u64).unwrap_or(0);
        let active = u8::from(item.get("active").and_then(Value::as_bool).unwrap_or(false));
        let x = item.get("x").and_then(Value::as_u64).unwrap_or(0);
        let y = item.get("y").and_then(Value::as_u64).unwrap_or(0);
        let w = item.get("w").and_then(Value::as_u64).unwrap_or(0);
        let h = item.get("h").and_then(Value::as_u64).unwrap_or(0);
        let title = item.get("title").and_then(Value::as_str).unwrap_or("");
        state.push_line(&format!(
            "win={id} pid={pid} active={active} ({x},{y} {w}x{h}) {title}"
        ));
    }
}

pub(super) fn exec_ui_cursor(state: &mut TermState, bus: &mut impl TermBus) {
    let resp = match bus.call(&ui_request("cursor", Vec::new())) {
        Ok(resp) => resp,
        Err(err) => {
            state.push_line(&format!("cursor: {err}"));
            return;
        }
    };
    if let Err(err) = resp.status {
        state.push_line(&format!("cursor: {}", call_error_detail(&resp, err)));
        return;
    }
    let x = resp.payload.get("x").and_then(Value::as_u64).unwrap_or(0);
    let y = resp.payload.get("y").and_then(Value::as_u64).unwrap_or(0);
    let down = u8::from(
        resp.payload
            .get("left_down")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    );
    let visible = u8::from(
        resp.payload
            .get("visible")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    );
    let devices = resp
        .payload
        .get("input_devices")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let events = resp
        .payload
        .get("events_received")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    state.push_line(&format!(
        "cursor x={x} y={y} down={down} visible={visible} devices={devices} events={events}"
    ));
}
