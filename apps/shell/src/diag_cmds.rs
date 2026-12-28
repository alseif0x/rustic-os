// SPDX-License-Identifier: Apache-2.0
//! M87/M100 bare-metal diagnostic & driver-domain shell commands:
//! `dmesg [lines]` (`sys.dmesg`), `lspci` (`sys.lspci`), and `drivers`
//! (`sys.driver_domains`, `sys.set_driver_domain_policy`, `net.wifi_restart`)
//! over `RBus`.
#![forbid(unsafe_code)]

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{CallRequest, Value};

use crate::{m4_cmds::call_error_detail, rbus_cmds::ShellRBus};

const DMESG_USAGE: &str = "usage: dmesg [lines]";
const LSPCI_USAGE: &str = "usage: lspci";
const DRIVERS_USAGE: &str = "usage: drivers [status | mode <consolidated|strict> | fallback <net|storage|audio|input> <auto|always|off> | override <BB:DD.F> <native|domain|auto> | override clear | restart]";
const FIREFOX_USAGE: &str = "usage: firefox [url]";
const APPS_USAGE: &str = "usage: apps [status | list [linux|windows|all] | launch <app_id> [url] | stop <pid> [--force] | browser <auto|firefox|browser-tab>]";

/// Appends the `drivers` command summary to shell `help` output.
pub(crate) fn write_drivers_help_line(out: &mut Vec<u8>) {
    out.extend_from_slice(
        b"  drivers [status|mode|fallback|override|restart]  Manage driver domains & PCI policy\n",
    );
}

/// Appends the `firefox` and `apps` command summaries to shell `help` output.
pub(crate) fn write_apps_help_lines(out: &mut Vec<u8>) {
    out.extend_from_slice(
        b"  firefox [url]                                    Launch Firefox in Linux App-Domain\n\
          \x20 apps [status|list|launch|stop|browser]           Manage Linux/Windows App-Domain apps\n",
    );
}

fn call_sys(
    rbus: &mut impl ShellRBus,
    action: &str,
    args: Vec<(String, Value)>,
    label: &str,
) -> Result<Value, String> {
    let req = CallRequest {
        service: String::from("sys"),
        action: String::from(action),
        resource: String::from("service:sys"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = rbus.call(&req).map_err(|e| format!("{label}: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("{label}: {}", call_error_detail(&resp, err)));
    }
    Ok(resp.payload)
}

/// Executes `dmesg [lines]` (also accepting `dmesg -n <lines>`) via `sys.dmesg`.
pub(crate) fn cmd_dmesg(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !rbus.available() {
        return Err(String::from("error: rbus service unavailable"));
    }
    let call_args = match args {
        [] => Vec::new(),
        [raw] => {
            let n = raw
                .parse::<u64>()
                .ok()
                .filter(|&v| v > 0)
                .ok_or_else(|| String::from(DMESG_USAGE))?;
            vec![(String::from("lines"), Value::U64(n))]
        }
        [flag, raw] if flag == "-n" => {
            let n = raw
                .parse::<u64>()
                .ok()
                .filter(|&v| v > 0)
                .ok_or_else(|| String::from(DMESG_USAGE))?;
            vec![(String::from("lines"), Value::U64(n))]
        }
        _ => return Err(String::from(DMESG_USAGE)),
    };
    let payload = call_sys(rbus, "dmesg", call_args, "dmesg")?;
    let text = payload.get("text").and_then(Value::as_str).unwrap_or("");
    if text.is_empty() {
        out.extend_from_slice(b"(kernel log empty)\n");
    } else {
        out.extend_from_slice(text.as_bytes());
        if !text.ends_with('\n') {
            out.push(b'\n');
        }
    }
    Ok(())
}

/// Executes `lspci` via `sys.lspci`.
pub(crate) fn cmd_lspci(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !rbus.available() {
        return Err(String::from("error: rbus service unavailable"));
    }
    if !args.is_empty() {
        return Err(String::from(LSPCI_USAGE));
    }
    let payload = call_sys(rbus, "lspci", Vec::new(), "lspci")?;
    let count = payload.get("count").and_then(Value::as_u64).unwrap_or(0);
    let text = payload.get("text").and_then(Value::as_str).unwrap_or("");
    if text.is_empty() {
        out.extend_from_slice(format!("pci_devices={count} (none)\n").as_bytes());
    } else {
        out.extend_from_slice(text.as_bytes());
        if !text.ends_with('\n') {
            out.push(b'\n');
        }
    }
    Ok(())
}

fn call_service(
    rbus: &mut impl ShellRBus,
    service: &str,
    action: &str,
    resource: &str,
    args: Vec<(String, Value)>,
    label: &str,
) -> Result<Value, String> {
    let req = CallRequest {
        service: String::from(service),
        action: String::from(action),
        resource: String::from(resource),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = rbus.call(&req).map_err(|e| format!("{label}: {e}"))?;
    if let Err(err) = resp.status {
        return Err(format!("{label}: {}", call_error_detail(&resp, err)));
    }
    Ok(resp.payload)
}

fn payload_str<'a>(payload: &'a Value, key: &str, default: &'a str) -> &'a str {
    payload
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(default)
}

fn payload_bool(payload: &Value, key: &str) -> bool {
    payload.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn payload_u64(payload: &Value, key: &str) -> u64 {
    payload.get(key).and_then(Value::as_u64).unwrap_or(0)
}

fn is_valid_pci_bdf(bdf: &str) -> bool {
    let bytes = bdf.as_bytes();
    if bytes.len() != 7 || bytes[2] != b':' || bytes[5] != b'.' {
        return false;
    }
    let bus_ok = u8::from_str_radix(&bdf[0..2], 16).is_ok();
    let dev_ok = u8::from_str_radix(&bdf[3..5], 16).is_ok_and(|d| d <= 0x1f);
    let func_ok = matches!(bytes[6], b'0'..=b'7');
    bus_ok && dev_ok && func_ok
}

fn format_driver_domains_status(payload: &Value, out: &mut Vec<u8>) {
    let cfg = payload_str(payload, "config_path", "/etc/sys/driver-domains.cfg");
    let mode = payload_str(payload, "mode", "consolidated");
    let eff = payload_str(payload, "effective_mode", mode);
    let strict_ok = payload_bool(payload, "strict_mode_eligible");
    let ram_mib = payload_u64(payload, "total_ram_mib");
    let vtx = payload_bool(payload, "vtx_supported");
    let ept = payload_bool(payload, "ept_supported");
    let vtd = payload_bool(payload, "vtd_enabled");
    let vm = payload_bool(payload, "vm_running");
    let agent = payload_bool(payload, "dd_agent_ready");
    let kver = payload_str(payload, "dd_kernel_ver", "none");
    let backend = payload_str(payload, "backend", "standby");
    let pkg = payload_bool(payload, "driver_domain_pkg");
    let restarts = payload_u64(payload, "restart_count");

    out.extend_from_slice(
        format!(
            "drivers mode={mode} effective={eff} strict_eligible={} ram_mib={ram_mib} config={cfg}\n",
            u8::from(strict_ok),
        )
        .as_bytes(),
    );
    out.extend_from_slice(
        format!(
            "  engine: vm={} backend={backend} agent={} kernel={kver} vtx={} ept={} vtd={} pkg={} restarts={restarts}\n",
            if vm { "running" } else { "standby" },
            if agent { "ready" } else { "standby" },
            u8::from(vtx),
            u8::from(ept),
            u8::from(vtd),
            u8::from(pkg),
        )
        .as_bytes(),
    );

    let bios = payload
        .get("bios_guidance")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if !bios.is_empty() {
        out.extend_from_slice(format!("  bios_guidance: {bios}\n").as_bytes());
    } else if !vtx || !ept {
        out.extend_from_slice(
            b"  bios_guidance: enable Intel VT-x/EPT in UEFI/BIOS for driver-domain isolation\n",
        );
    }

    let net_fb = payload_str(payload, "net_fallback", "auto");
    let net_pci = payload_str(payload, "net_pci", "none");
    let net_kind = payload_str(payload, "net_kind", "none");
    let st_fb = payload_str(payload, "storage_fallback", "auto");
    let st_pci = payload_str(payload, "storage_pci", "none");
    let st_sectors = payload_u64(payload, "storage_sectors");
    let st_model = payload_str(payload, "storage_model", "none");
    let au_fb = payload_str(payload, "audio_fallback", "auto");
    let au_pci = payload_str(payload, "audio_pci", "none");
    let au_streams = payload_u64(payload, "audio_streams");
    let in_fb = payload_str(payload, "input_fallback", "auto");
    let in_pci = payload_str(payload, "input_pci", "none");
    let in_devs = payload_u64(payload, "input_devices");

    out.extend_from_slice(
        format!(
            "  subsystems:\n\
             \x20   net:     fallback={net_fb} pci={net_pci} kind={net_kind}\n\
             \x20   storage: fallback={st_fb} pci={st_pci} sectors={st_sectors} model={st_model}\n\
             \x20   audio:   fallback={au_fb} pci={au_pci} streams={au_streams}\n\
             \x20   input:   fallback={in_fb} pci={in_pci} devices={in_devs}\n"
        )
        .as_bytes(),
    );

    let overrides = payload
        .get("overrides")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if !overrides.is_empty() {
        out.extend_from_slice(format!("  overrides: {overrides}\n").as_bytes());
    }

    let raw_devices = payload.get("devices").and_then(Value::as_str).unwrap_or("");
    let rows: Vec<&str> = raw_devices
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let count = payload_u64(payload, "device_count").max(rows.len() as u64);
    out.extend_from_slice(format!("  devices ({count}):\n").as_bytes());
    if rows.is_empty() {
        out.extend_from_slice(b"    (none)\n");
    } else {
        for row in rows {
            let mut parts = row.splitn(5, '|');
            let bdf = parts.next().unwrap_or("").trim();
            let vid = parts.next().unwrap_or("").trim();
            let cls = parts.next().unwrap_or("").trim();
            let owner = parts.next().unwrap_or("unclaimed").trim();
            let detail = parts.next().unwrap_or("").trim();
            out.extend_from_slice(
                format!("    {bdf} {vid} [{owner}] {cls} | {detail}\n").as_bytes(),
            );
        }
    }
}

/// Executes `drivers [status | mode | fallback | override | restart]` via
/// `sys.driver_domains`, `sys.set_driver_domain_policy`, and `net.wifi_restart`.
pub(crate) fn cmd_drivers(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !rbus.available() {
        return Err(String::from("error: rbus service unavailable"));
    }
    let sub = args.first().map(String::as_str).unwrap_or("status");
    match sub {
        "status" => {
            if args.len() > 1 {
                return Err(String::from(DRIVERS_USAGE));
            }
            let payload = call_sys(rbus, "driver_domains", Vec::new(), "drivers")?;
            format_driver_domains_status(&payload, out);
            Ok(())
        }
        "mode" => {
            if args.len() != 2 {
                return Err(String::from(DRIVERS_USAGE));
            }
            let mode = args[1].as_str();
            if !matches!(mode, "consolidated" | "strict") {
                return Err(String::from(DRIVERS_USAGE));
            }
            let payload = call_sys(
                rbus,
                "set_driver_domain_policy",
                vec![(String::from("mode"), Value::Str(String::from(mode)))],
                "drivers mode",
            )?;
            let actual = payload_str(&payload, "mode", mode);
            let eff = payload_str(&payload, "effective_mode", actual);
            let strict_ok = payload_bool(&payload, "strict_mode_eligible");
            let reboot = payload_bool(&payload, "reboot_required");
            let cfg = payload_str(&payload, "config_path", "/etc/sys/driver-domains.cfg");
            out.extend_from_slice(
                format!(
                    "drivers mode={actual} effective={eff} strict_eligible={} reboot_required={} saved={cfg}\n",
                    u8::from(strict_ok),
                    u8::from(reboot),
                )
                .as_bytes(),
            );
            if reboot {
                out.extend_from_slice(
                    b"note: reboot required for driver-domain mode change to take effect\n",
                );
            }
            Ok(())
        }
        "fallback" => {
            if args.len() != 3 {
                return Err(String::from(DRIVERS_USAGE));
            }
            let subsys = args[1].as_str();
            let policy = args[2].as_str();
            let arg_key = match subsys {
                "net" => "net_fallback",
                "storage" => "storage_fallback",
                "audio" => "audio_fallback",
                "input" => "input_fallback",
                _ => return Err(String::from(DRIVERS_USAGE)),
            };
            if !matches!(policy, "auto" | "always" | "off") {
                return Err(String::from(DRIVERS_USAGE));
            }
            let payload = call_sys(
                rbus,
                "set_driver_domain_policy",
                vec![(String::from(arg_key), Value::Str(String::from(policy)))],
                "drivers fallback",
            )?;
            let actual = payload_str(&payload, arg_key, policy);
            let reboot = payload_bool(&payload, "reboot_required");
            let cfg = payload_str(&payload, "config_path", "/etc/sys/driver-domains.cfg");
            out.extend_from_slice(
                format!(
                    "drivers fallback {subsys}={actual} reboot_required={} saved={cfg}\n",
                    u8::from(reboot),
                )
                .as_bytes(),
            );
            if reboot {
                out.extend_from_slice(
                    b"note: reboot required for subsystem fallback change to take effect\n",
                );
            }
            Ok(())
        }
        "override" => {
            if args.len() == 2 && args[1] == "clear" {
                let payload = call_sys(
                    rbus,
                    "set_driver_domain_policy",
                    vec![(String::from("clear_overrides"), Value::Bool(true))],
                    "drivers override clear",
                )?;
                let reboot = payload_bool(&payload, "reboot_required");
                let cfg = payload_str(&payload, "config_path", "/etc/sys/driver-domains.cfg");
                out.extend_from_slice(
                    format!(
                        "drivers overrides cleared reboot_required={} saved={cfg}\n",
                        u8::from(reboot),
                    )
                    .as_bytes(),
                );
                if reboot {
                    out.extend_from_slice(
                        b"note: reboot required for override changes to take effect\n",
                    );
                }
                return Ok(());
            }
            if args.len() != 3 {
                return Err(String::from(DRIVERS_USAGE));
            }
            let bdf = args[1].as_str();
            let owner = args[2].as_str();
            if !is_valid_pci_bdf(bdf) || !matches!(owner, "native" | "domain" | "auto") {
                return Err(String::from(DRIVERS_USAGE));
            }
            let bdf_norm = bdf.to_ascii_lowercase();
            let payload = call_sys(
                rbus,
                "set_driver_domain_policy",
                vec![
                    (String::from("override_bdf"), Value::Str(bdf_norm.clone())),
                    (
                        String::from("override_owner"),
                        Value::Str(String::from(owner)),
                    ),
                ],
                "drivers override",
            )?;
            let overrides = payload_str(&payload, "overrides", "(none)");
            let reboot = payload_bool(&payload, "reboot_required");
            let cfg = payload_str(&payload, "config_path", "/etc/sys/driver-domains.cfg");
            out.extend_from_slice(
                format!(
                    "drivers override {bdf_norm}={owner} overrides={overrides} reboot_required={} saved={cfg}\n",
                    u8::from(reboot),
                )
                .as_bytes(),
            );
            if reboot {
                out.extend_from_slice(
                    b"note: reboot required for PCI override change to take effect\n",
                );
            }
            Ok(())
        }
        "restart" => {
            if args.len() != 1 {
                return Err(String::from(DRIVERS_USAGE));
            }
            let payload = call_service(
                rbus,
                "net",
                "wifi_restart",
                "service:net",
                Vec::new(),
                "drivers restart",
            )?;
            let flr = payload_bool(&payload, "flr_performed");
            let restarts = payload_u64(&payload, "restart_count");
            out.extend_from_slice(
                format!(
                    "drivers restart flr={} restarts={restarts}\n",
                    if flr { "ok" } else { "skipped" },
                )
                .as_bytes(),
            );
            Ok(())
        }
        _ => Err(String::from(DRIVERS_USAGE)),
    }
}

fn call_apps_launch(
    rbus: &mut impl ShellRBus,
    app_id: &str,
    url: Option<&str>,
    label: &str,
) -> Result<(u64, String), String> {
    let mut call_args = vec![
        (String::from("app_id"), Value::Str(String::from(app_id))),
        (String::from("domain"), Value::Str(String::from("linux"))),
    ];
    if let Some(u) = url {
        call_args.push((String::from("url"), Value::Str(String::from(u))));
    }
    let resp = call_service(rbus, "apps", "launch", "service:apps", call_args, label)?;
    let req_id = payload_u64(&resp, "request_id");
    let dom = String::from(payload_str(&resp, "domain", "linux"));
    Ok((req_id, dom))
}

/// Executes `firefox [url]` via `apps.status` / `apps.launch`, falling back to `sys.launch_app("browser")`.
pub(crate) fn cmd_firefox(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !rbus.available() {
        return Err(String::from("error: rbus service unavailable"));
    }
    let url = match args {
        [] => None,
        [u] => Some(u.as_str()),
        _ => return Err(String::from(FIREFOX_USAGE)),
    };
    let st = call_service(
        rbus,
        "apps",
        "status",
        "service:apps",
        Vec::new(),
        "firefox",
    )?;
    let ready = payload_bool(&st, "firefox_available")
        || payload_bool(&st, "linux_running")
        || payload_bool(&st, "bundle_present");
    if ready {
        let (req_id, dom) = call_apps_launch(rbus, "firefox", url, "firefox")?;
        let line = match url {
            Some(u) => format!("firefox: queued launch request_id={req_id} domain={dom} url={u}\n"),
            None => format!("firefox: queued launch request_id={req_id} domain={dom}\n"),
        };
        out.extend_from_slice(line.as_bytes());
        return Ok(());
    }
    out.extend_from_slice(
        b"firefox: Linux App-Domain bundle is not loaded (firefox_available=0 linux_running=0 bundle_present=0)\n",
    );
    let fb_args = vec![(String::from("app"), Value::Str(String::from("browser")))];
    if call_sys(rbus, "launch_app", fb_args, "firefox fallback").is_ok() {
        out.extend_from_slice(
            b"firefox: launched offline Lite Browser fallback via sys.launch_app(\"browser\")\n",
        );
    } else {
        out.extend_from_slice(
            b"firefox: offline fallback available via 'browse' or sys.launch_app(\"browser\")\n",
        );
    }
    Ok(())
}

/// Executes `apps [status | list | launch | stop | browser]` via `service:apps`.
pub(crate) fn cmd_apps(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !rbus.available() {
        return Err(String::from("error: rbus service unavailable"));
    }
    let sub = args.first().map(String::as_str).unwrap_or("status");
    match sub {
        "status" => {
            if args.len() > 1 {
                return Err(String::from(APPS_USAGE));
            }
            let p = call_service(rbus, "apps", "status", "service:apps", Vec::new(), "apps")?;
            let state = |k| {
                if payload_bool(&p, k) {
                    "running"
                } else {
                    "stopped"
                }
            };
            out.extend_from_slice(
                format!(
                    "apps linux={} windows={} distro={} bundle={}\n\
                     \x20 bridge: wayland={} firefox={} wine={} home_mounted={}\n\
                     \x20 browser: default={} effective={} installed={} running={}\n",
                    state("linux_running"),
                    state("windows_running"),
                    payload_str(&p, "distro", "none"),
                    u8::from(payload_bool(&p, "bundle_present")),
                    u8::from(payload_bool(&p, "wayland_ready")),
                    u8::from(payload_bool(&p, "firefox_available")),
                    u8::from(payload_bool(&p, "wine_available")),
                    u8::from(payload_bool(&p, "home_mounted")),
                    payload_str(&p, "default_browser", "auto"),
                    payload_str(&p, "effective_browser", "browser-tab"),
                    payload_u64(&p, "installed_count"),
                    payload_u64(&p, "running_count"),
                )
                .as_bytes(),
            );
            Ok(())
        }
        "list" => {
            if args.len() > 2 {
                return Err(String::from(APPS_USAGE));
            }
            let domain = args.get(1).map(String::as_str).unwrap_or("all");
            if !matches!(domain, "all" | "linux" | "windows") {
                return Err(String::from(APPS_USAGE));
            }
            let p = call_service(
                rbus,
                "apps",
                "list",
                "service:apps",
                vec![(String::from("domain"), Value::Str(String::from(domain)))],
                "apps list",
            )?;
            let apps_tsv = p.get("apps").and_then(Value::as_str).unwrap_or("");
            let app_rows: Vec<&str> = apps_tsv.lines().filter(|l| !l.trim().is_empty()).collect();
            let count = payload_u64(&p, "count").max(app_rows.len() as u64);
            out.extend_from_slice(format!("apps ({count}, domain={domain}):\n").as_bytes());
            if app_rows.is_empty() {
                out.extend_from_slice(b"  (none)\n");
            }
            for row in app_rows {
                let c: Vec<&str> = row.split('\t').collect();
                let (id, name, exec, dom) = (
                    c.first().copied().unwrap_or(""),
                    c.get(1).copied().unwrap_or(""),
                    c.get(2).copied().unwrap_or(""),
                    c.get(3).copied().unwrap_or("linux"),
                );
                out.extend_from_slice(format!("  {id} [{dom}] {name} ({exec})\n").as_bytes());
            }
            let procs_tsv = p.get("procs").and_then(Value::as_str).unwrap_or("");
            let proc_rows: Vec<&str> = procs_tsv.lines().filter(|l| !l.trim().is_empty()).collect();
            out.extend_from_slice(format!("procs ({}):\n", proc_rows.len()).as_bytes());
            if proc_rows.is_empty() {
                out.extend_from_slice(b"  (none)\n");
            }
            for row in proc_rows {
                let c: Vec<&str> = row.split('\t').collect();
                let (pid, app_id, dom, st) = (
                    c.first().copied().unwrap_or("0"),
                    c.get(1).copied().unwrap_or(""),
                    c.get(2).copied().unwrap_or("linux"),
                    c.get(3).copied().unwrap_or("running"),
                );
                out.extend_from_slice(format!("  pid={pid} {app_id} [{dom}] {st}\n").as_bytes());
            }
            Ok(())
        }
        "launch" => {
            if args.len() < 2 || args.len() > 3 {
                return Err(String::from(APPS_USAGE));
            }
            let app_id = args[1].as_str();
            let url = args.get(2).map(String::as_str);
            let (req_id, dom) = call_apps_launch(rbus, app_id, url, "apps launch")?;
            let line = match url {
                Some(u) => format!(
                    "apps launch queued request_id={req_id} app_id={app_id} domain={dom} url={u}\n"
                ),
                None => {
                    format!("apps launch queued request_id={req_id} app_id={app_id} domain={dom}\n")
                }
            };
            out.extend_from_slice(line.as_bytes());
            Ok(())
        }
        "stop" => {
            if args.len() < 2 || args.len() > 3 {
                return Err(String::from(APPS_USAGE));
            }
            let pid = args[1]
                .parse::<u64>()
                .ok()
                .filter(|&v| v >= 2)
                .ok_or_else(|| String::from(APPS_USAGE))?;
            let force = match args.get(2).map(String::as_str) {
                None => false,
                Some("--force") => true,
                Some(_) => return Err(String::from(APPS_USAGE)),
            };
            let p = call_service(
                rbus,
                "apps",
                "stop",
                "service:apps",
                vec![
                    (String::from("pid"), Value::U64(pid)),
                    (String::from("force"), Value::Bool(force)),
                ],
                "apps stop",
            )?;
            let req_id = payload_u64(&p, "request_id");
            out.extend_from_slice(
                format!(
                    "apps stop queued request_id={req_id} pid={pid} force={}\n",
                    u8::from(force)
                )
                .as_bytes(),
            );
            Ok(())
        }
        "browser" => {
            if args.len() != 2 || !matches!(args[1].as_str(), "auto" | "firefox" | "browser-tab") {
                return Err(String::from(APPS_USAGE));
            }
            let mode = args[1].as_str();
            let p = call_service(
                rbus,
                "apps",
                "set_config",
                "service:apps",
                vec![(
                    String::from("default_browser"),
                    Value::Str(String::from(mode)),
                )],
                "apps browser",
            )?;
            let actual = payload_str(&p, "default_browser", mode);
            let cfg = payload_str(&p, "config_path", "/etc/sys/app-domains.cfg");
            out.extend_from_slice(
                format!("apps browser default={actual} saved={cfg}\n").as_bytes(),
            );
            Ok(())
        }
        _ => Err(String::from(APPS_USAGE)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustic_sdk::rbus::{
        AuditEntry, CallResponse, GrantId, GrantIssuePayload, GrantRecord, RBusError, ServiceDesc,
        SubjectId,
    };

    struct MockDiagBus {
        available: bool,
        dmesg: String,
        pci_text: String,
        pci_count: u64,
        last_lines_arg: Option<u64>,
        force_denied: bool,
    }

    impl MockDiagBus {
        fn new() -> Self {
            Self {
                available: true,
                dmesg: String::from(
                    "[boot] SMP online\n[pcie] ECAM ready\n[fs] RusticFS mounted\n",
                ),
                pci_text: String::from(
                    "00:00.0 8086:29c0 class=06:00:00 [Host Bridge] bar0=none@0x0(0) free\n\
                     00:04.0 8086:100e class=02:00:00 [Ethernet Controller] bar0=mem32@0xfebc0000(128K) claimed\n",
                ),
                pci_count: 2,
                last_lines_arg: None,
                force_denied: false,
            }
        }
    }

    macro_rules! stub_rbus_methods {
        () => {
            fn available(&self) -> bool {
                self.available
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
            fn describe(&mut self, _: &str) -> Result<ServiceDesc, RBusError> {
                Err(RBusError::NotFound)
            }
            fn grant_issue(&mut self, _: &GrantIssuePayload) -> Result<GrantId, RBusError> {
                Err(RBusError::Unsupported)
            }
            fn grant_revoke(&mut self, _: GrantId) -> Result<(), RBusError> {
                Err(RBusError::Unsupported)
            }
            fn revoke_subject(&mut self, _: SubjectId) -> Result<u64, RBusError> {
                Err(RBusError::Unsupported)
            }
            fn grant_list(&mut self) -> Result<Vec<GrantRecord>, RBusError> {
                Ok(Vec::new())
            }
            fn audit_tail(&mut self, _: usize) -> Result<Vec<AuditEntry>, RBusError> {
                Ok(Vec::new())
            }
        };
    }

    impl ShellRBus for MockDiagBus {
        stub_rbus_methods!();
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            assert_eq!(req.service, "sys");
            assert_eq!(req.resource, "service:sys");
            if self.force_denied {
                return Ok(CallResponse {
                    status: Err(RBusError::Denied),
                    new_version: None,
                    payload: Value::Null,
                    audit_seq: 1,
                });
            }
            let payload = match req.action.as_str() {
                "dmesg" => {
                    self.last_lines_arg = req.arg("lines").and_then(Value::as_u64);
                    let text = match self.last_lines_arg {
                        Some(n) if n > 0 => {
                            let all: Vec<&str> = self.dmesg.lines().collect();
                            let start = all.len().saturating_sub(n as usize);
                            let mut joined = all[start..].join("\n");
                            if !joined.is_empty() {
                                joined.push('\n');
                            }
                            joined
                        }
                        _ => self.dmesg.clone(),
                    };
                    let bytes = text.len() as u64;
                    let lines = text.lines().count() as u64;
                    Value::Map(vec![
                        (String::from("text"), Value::Str(text)),
                        (String::from("bytes"), Value::U64(bytes)),
                        (String::from("lines"), Value::U64(lines)),
                    ])
                }
                "lspci" => Value::Map(vec![
                    (String::from("count"), Value::U64(self.pci_count)),
                    (String::from("text"), Value::Str(self.pci_text.clone())),
                ]),
                _ => return Err(RBusError::NotFound),
            };
            Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload,
                audit_seq: 1,
            })
        }
    }

    #[test]
    fn dmesg_prints_full_tail_empty_and_rejects_bad_args() {
        let mut bus = MockDiagBus::new();
        let mut out = Vec::new();
        cmd_dmesg(&[], &mut bus, &mut out).unwrap();
        assert_eq!(bus.last_lines_arg, None);
        assert_eq!(
            String::from_utf8_lossy(&out),
            "[boot] SMP online\n[pcie] ECAM ready\n[fs] RusticFS mounted\n"
        );

        out.clear();
        cmd_dmesg(&[String::from("2")], &mut bus, &mut out).unwrap();
        assert_eq!(bus.last_lines_arg, Some(2));
        assert_eq!(
            String::from_utf8_lossy(&out),
            "[pcie] ECAM ready\n[fs] RusticFS mounted\n"
        );

        out.clear();
        cmd_dmesg(&[String::from("-n"), String::from("1")], &mut bus, &mut out).unwrap();
        assert_eq!(bus.last_lines_arg, Some(1));
        assert_eq!(String::from_utf8_lossy(&out), "[fs] RusticFS mounted\n");

        assert_eq!(
            cmd_dmesg(&[String::from("0")], &mut bus, &mut out),
            Err(String::from(DMESG_USAGE))
        );
        assert_eq!(
            cmd_dmesg(&[String::from("abc")], &mut bus, &mut out),
            Err(String::from(DMESG_USAGE))
        );

        bus.dmesg.clear();
        out.clear();
        cmd_dmesg(&[], &mut bus, &mut out).unwrap();
        assert_eq!(String::from_utf8_lossy(&out), "(kernel log empty)\n");

        bus.force_denied = true;
        assert!(cmd_dmesg(&[], &mut bus, &mut out).is_err());

        bus.available = false;
        assert_eq!(
            cmd_dmesg(&[], &mut bus, &mut out),
            Err(String::from("error: rbus service unavailable"))
        );
    }

    #[test]
    fn lspci_prints_inventory_handles_empty_and_rejects_args() {
        let mut bus = MockDiagBus::new();
        let mut out = Vec::new();
        cmd_lspci(&[], &mut bus, &mut out).unwrap();
        let s = String::from_utf8_lossy(&out);
        assert!(s.contains("00:00.0 8086:29c0"));
        assert!(s.contains("8086:100e"));

        assert_eq!(
            cmd_lspci(&[String::from("-v")], &mut bus, &mut out),
            Err(String::from(LSPCI_USAGE))
        );

        bus.pci_text.clear();
        bus.pci_count = 0;
        out.clear();
        cmd_lspci(&[], &mut bus, &mut out).unwrap();
        assert_eq!(String::from_utf8_lossy(&out), "pci_devices=0 (none)\n");

        bus.available = false;
        assert_eq!(
            cmd_lspci(&[], &mut bus, &mut out),
            Err(String::from("error: rbus service unavailable"))
        );
    }

    struct MockDriversBus {
        available: bool,
        force_denied: bool,
        mode: String,
        effective_mode: String,
        strict_eligible: bool,
        total_ram_mib: u64,
        net_fallback: String,
        storage_fallback: String,
        audio_fallback: String,
        input_fallback: String,
        overrides: String,
        vtx_supported: bool,
        ept_supported: bool,
        vtd_enabled: bool,
        vm_running: bool,
        dd_agent_ready: bool,
        bios_guidance: String,
        restart_count: u64,
        restart_calls: u64,
        devices: String,
    }

    impl MockDriversBus {
        fn new() -> Self {
            Self {
                available: true,
                force_denied: false,
                mode: String::from("consolidated"),
                effective_mode: String::from("consolidated"),
                strict_eligible: true,
                total_ram_mib: 16384,
                net_fallback: String::from("auto"),
                storage_fallback: String::from("auto"),
                audio_fallback: String::from("auto"),
                input_fallback: String::from("auto"),
                overrides: String::new(),
                vtx_supported: true,
                ept_supported: true,
                vtd_enabled: true,
                vm_running: true,
                dd_agent_ready: true,
                bios_guidance: String::new(),
                restart_count: 1,
                restart_calls: 0,
                devices: String::from(
                    "00:00.0|8086:a700|Host Bridge|bridge|Intel Host\n\
                     00:14.3|8086:51f1|Wi-Fi|driver-domain|Intel AX211\n\
                     02:00.0|144d:a80a|NVMe|native|Samsung 980 PRO",
                ),
            }
        }

        fn snapshot(&self, include_meta: bool) -> Value {
            let mut m = vec![
                (
                    String::from("config_path"),
                    Value::Str(String::from("/etc/sys/driver-domains.cfg")),
                ),
                (String::from("mode"), Value::Str(self.mode.clone())),
                (
                    String::from("effective_mode"),
                    Value::Str(self.effective_mode.clone()),
                ),
                (
                    String::from("strict_mode_eligible"),
                    Value::Bool(self.strict_eligible),
                ),
                (
                    String::from("total_ram_mib"),
                    Value::U64(self.total_ram_mib),
                ),
                (
                    String::from("net_fallback"),
                    Value::Str(self.net_fallback.clone()),
                ),
                (
                    String::from("storage_fallback"),
                    Value::Str(self.storage_fallback.clone()),
                ),
                (
                    String::from("audio_fallback"),
                    Value::Str(self.audio_fallback.clone()),
                ),
                (
                    String::from("input_fallback"),
                    Value::Str(self.input_fallback.clone()),
                ),
                (
                    String::from("overrides"),
                    Value::Str(self.overrides.clone()),
                ),
                (String::from("vm_running"), Value::Bool(self.vm_running)),
                (
                    String::from("dd_agent_ready"),
                    Value::Bool(self.dd_agent_ready),
                ),
                (
                    String::from("dd_kernel_ver"),
                    Value::Str(String::from("6.12.24-rusticos")),
                ),
                (
                    String::from("backend"),
                    Value::Str(String::from("vtx-driver-vm")),
                ),
                (
                    String::from("vtx_supported"),
                    Value::Bool(self.vtx_supported),
                ),
                (
                    String::from("ept_supported"),
                    Value::Bool(self.ept_supported),
                ),
                (String::from("vtd_enabled"), Value::Bool(self.vtd_enabled)),
                (String::from("driver_domain_pkg"), Value::Bool(true)),
                (
                    String::from("restart_count"),
                    Value::U64(self.restart_count),
                ),
                (
                    String::from("bios_guidance"),
                    Value::Str(self.bios_guidance.clone()),
                ),
                (String::from("net_pci"), Value::Str(String::from("00:14.3"))),
                (String::from("net_kind"), Value::Str(String::from("wifi"))),
                (
                    String::from("storage_pci"),
                    Value::Str(String::from("00:0e.0")),
                ),
                (String::from("storage_sectors"), Value::U64(2_097_152)),
                (
                    String::from("storage_model"),
                    Value::Str(String::from("VMD-NVMe")),
                ),
                (
                    String::from("audio_pci"),
                    Value::Str(String::from("00:1f.3")),
                ),
                (String::from("audio_streams"), Value::U64(2)),
                (
                    String::from("input_pci"),
                    Value::Str(String::from("00:15.0")),
                ),
                (String::from("input_devices"), Value::U64(1)),
                (String::from("device_count"), Value::U64(3)),
                (String::from("devices"), Value::Str(self.devices.clone())),
            ];
            if include_meta {
                m.push((String::from("ok"), Value::Bool(true)));
                m.push((String::from("reboot_required"), Value::Bool(true)));
            }
            Value::Map(m)
        }
    }

    impl ShellRBus for MockDriversBus {
        stub_rbus_methods!();
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            if self.force_denied {
                return Ok(CallResponse {
                    status: Err(RBusError::Denied),
                    new_version: None,
                    payload: Value::Null,
                    audit_seq: 1,
                });
            }
            let payload = match (req.service.as_str(), req.action.as_str()) {
                ("sys", "driver_domains") => {
                    assert_eq!(req.resource, "service:sys");
                    self.snapshot(false)
                }
                ("sys", "set_driver_domain_policy") => {
                    assert_eq!(req.resource, "service:sys");
                    if let Some(m) = req.arg("mode").and_then(Value::as_str) {
                        self.mode = String::from(m);
                        self.effective_mode = if m == "strict" && self.strict_eligible {
                            String::from("strict")
                        } else {
                            String::from("consolidated")
                        };
                    }
                    if let Some(v) = req.arg("net_fallback").and_then(Value::as_str) {
                        self.net_fallback = String::from(v);
                    }
                    if let Some(v) = req.arg("storage_fallback").and_then(Value::as_str) {
                        self.storage_fallback = String::from(v);
                    }
                    if let Some(v) = req.arg("audio_fallback").and_then(Value::as_str) {
                        self.audio_fallback = String::from(v);
                    }
                    if let Some(v) = req.arg("input_fallback").and_then(Value::as_str) {
                        self.input_fallback = String::from(v);
                    }
                    if req
                        .arg("clear_overrides")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                    {
                        self.overrides.clear();
                    } else if let (Some(bdf), Some(owner)) = (
                        req.arg("override_bdf").and_then(Value::as_str),
                        req.arg("override_owner").and_then(Value::as_str),
                    ) {
                        self.overrides = format!("{bdf}={owner}");
                    }
                    self.snapshot(true)
                }
                ("net", "wifi_restart") => {
                    assert_eq!(req.resource, "service:net");
                    self.restart_calls += 1;
                    self.restart_count += 1;
                    Value::Map(vec![
                        (String::from("flr_performed"), Value::Bool(true)),
                        (
                            String::from("restart_count"),
                            Value::U64(self.restart_count),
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
    }

    fn s(v: &str) -> String {
        String::from(v)
    }

    #[test]
    fn drivers_status_mode_fallback_override_and_restart_work() {
        let mut bus = MockDriversBus::new();
        let mut out = Vec::new();

        // 1. Default `drivers` and `drivers status`.
        cmd_drivers(&[], &mut bus, &mut out).unwrap();
        let status_text = String::from_utf8_lossy(&out);
        assert!(status_text.contains("mode=consolidated effective=consolidated"));
        assert!(status_text.contains("ram_mib=16384"));
        assert!(status_text.contains("vtx=1 ept=1 vtd=1 pkg=1 restarts=1"));
        assert!(status_text.contains("6.12.24-rusticos"));
        assert!(status_text.contains("net:     fallback=auto pci=00:14.3 kind=wifi"));
        assert!(
            status_text
                .contains("storage: fallback=auto pci=00:0e.0 sectors=2097152 model=VMD-NVMe")
        );
        assert!(status_text.contains("audio:   fallback=auto pci=00:1f.3 streams=2"));
        assert!(status_text.contains("input:   fallback=auto pci=00:15.0 devices=1"));
        assert!(status_text.contains("00:14.3 8086:51f1 [driver-domain] Wi-Fi | Intel AX211"));
        assert!(status_text.contains("02:00.0 144d:a80a [native] NVMe | Samsung 980 PRO"));
        assert!(!status_text.contains("bios_guidance:"));

        out.clear();
        bus.vtx_supported = false;
        bus.bios_guidance = s("Enable VT-x in BIOS Setup");
        cmd_drivers(&[s("status")], &mut bus, &mut out).unwrap();
        assert!(String::from_utf8_lossy(&out).contains("bios_guidance: Enable VT-x in BIOS Setup"));

        // 2. `drivers mode strict`.
        out.clear();
        cmd_drivers(&[s("mode"), s("strict")], &mut bus, &mut out).unwrap();
        let mode_out = String::from_utf8_lossy(&out);
        assert!(mode_out.contains("mode=strict effective=strict"));
        assert!(mode_out.contains("reboot_required=1"));
        assert!(mode_out.contains("reboot required"));

        // 3. `drivers fallback <subsys> <policy>`.
        out.clear();
        cmd_drivers(
            &[s("fallback"), s("storage"), s("always")],
            &mut bus,
            &mut out,
        )
        .unwrap();
        assert_eq!(bus.storage_fallback, "always");
        assert!(String::from_utf8_lossy(&out).contains("drivers fallback storage=always"));
        out.clear();
        cmd_drivers(&[s("fallback"), s("audio"), s("off")], &mut bus, &mut out).unwrap();
        assert_eq!(bus.audio_fallback, "off");
        out.clear();
        cmd_drivers(&[s("fallback"), s("input"), s("auto")], &mut bus, &mut out).unwrap();
        assert_eq!(bus.input_fallback, "auto");

        // 4. `drivers override <BB:DD.F> <owner>` & `drivers override clear`.
        out.clear();
        cmd_drivers(
            &[s("override"), s("00:14.3"), s("domain")],
            &mut bus,
            &mut out,
        )
        .unwrap();
        assert_eq!(bus.overrides, "00:14.3=domain");
        assert!(String::from_utf8_lossy(&out).contains("drivers override 00:14.3=domain"));
        out.clear();
        cmd_drivers(&[s("override"), s("clear")], &mut bus, &mut out).unwrap();
        assert!(bus.overrides.is_empty());
        assert!(String::from_utf8_lossy(&out).contains("drivers overrides cleared"));

        // 5. `drivers restart`.
        out.clear();
        cmd_drivers(&[s("restart")], &mut bus, &mut out).unwrap();
        assert_eq!(bus.restart_calls, 1);
        assert_eq!(
            String::from_utf8_lossy(&out),
            "drivers restart flr=ok restarts=2\n"
        );

        // 6. Help line mentions `drivers`.
        out.clear();
        write_drivers_help_line(&mut out);
        assert!(
            String::from_utf8_lossy(&out)
                .contains("drivers [status|mode|fallback|override|restart]")
        );
    }

    #[test]
    fn drivers_rejects_invalid_args_denied_and_unavailable_bus() {
        let mut bus = MockDriversBus::new();
        let mut out = Vec::new();
        let bad_cases: &[&[&str]] = &[
            &["bogus"],
            &["status", "extra"],
            &["mode"],
            &["mode", "turbo"],
            &["mode", "strict", "extra"],
            &["fallback", "net"],
            &["fallback", "gpu", "auto"],
            &["fallback", "net", "sometimes"],
            &["override"],
            &["override", "bad-bdf", "native"],
            &["override", "00:20.0", "native"],
            &["override", "00:14.8", "native"],
            &["override", "00:14.3", "kernel"],
            &["restart", "now"],
        ];
        for case in bad_cases {
            let argv: Vec<String> = case.iter().map(|v| s(v)).collect();
            assert_eq!(
                cmd_drivers(&argv, &mut bus, &mut out),
                Err(String::from(DRIVERS_USAGE)),
                "expected usage error for {case:?}"
            );
        }

        bus.force_denied = true;
        assert!(cmd_drivers(&[], &mut bus, &mut out).is_err());

        bus.available = false;
        assert_eq!(
            cmd_drivers(&[], &mut bus, &mut out),
            Err(String::from("error: rbus service unavailable"))
        );
    }

    struct MockAppsBus {
        available: bool,
        linux_running: bool,
        firefox_available: bool,
        bundle_present: bool,
        default_browser: String,
        launched: Vec<(String, String, String)>,
        stopped: Vec<(u64, bool)>,
        fallback_apps: Vec<String>,
        next_req: u64,
    }

    impl MockAppsBus {
        fn ready() -> Self {
            Self {
                available: true,
                linux_running: true,
                firefox_available: true,
                bundle_present: true,
                default_browser: String::from("auto"),
                launched: Vec::new(),
                stopped: Vec::new(),
                fallback_apps: Vec::new(),
                next_req: 1,
            }
        }
    }

    impl ShellRBus for MockAppsBus {
        stub_rbus_methods!();
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            let payload = match (req.service.as_str(), req.action.as_str()) {
                ("apps", "status") => {
                    assert_eq!(req.resource, "service:apps");
                    let eff = if self.default_browser != "browser-tab"
                        && self.linux_running
                        && self.firefox_available
                    {
                        "firefox"
                    } else {
                        "browser-tab"
                    };
                    Value::Map(vec![
                        (s("linux_running"), Value::Bool(self.linux_running)),
                        (s("windows_running"), Value::Bool(false)),
                        (s("distro"), Value::Str(s("alpine-3.21"))),
                        (s("wayland_ready"), Value::Bool(self.linux_running)),
                        (s("firefox_available"), Value::Bool(self.firefox_available)),
                        (s("wine_available"), Value::Bool(false)),
                        (s("home_mounted"), Value::Bool(self.linux_running)),
                        (s("bundle_present"), Value::Bool(self.bundle_present)),
                        (
                            s("default_browser"),
                            Value::Str(self.default_browser.clone()),
                        ),
                        (s("effective_browser"), Value::Str(s(eff))),
                        (s("installed_count"), Value::U64(2)),
                        (s("running_count"), Value::U64(1)),
                    ])
                }
                ("apps", "list") => Value::Map(vec![
                    (s("count"), Value::U64(2)),
                    (
                        s("apps"),
                        Value::Str(s(
                            "firefox\tFirefox\t/usr/bin/firefox\tlinux\tfirefox\tNetwork\n\
                             gimp\tGIMP\t/usr/bin/gimp\tlinux\tgimp\tGraphics\n",
                        )),
                    ),
                    (s("procs"), Value::Str(s("42\tfirefox\tlinux\trunning\n"))),
                ]),
                ("apps", "launch") => {
                    let id = self.next_req;
                    self.next_req += 1;
                    let app_id = s(req.arg("app_id").and_then(Value::as_str).unwrap_or(""));
                    let url = s(req.arg("url").and_then(Value::as_str).unwrap_or(""));
                    let dom = s(req.arg("domain").and_then(Value::as_str).unwrap_or("linux"));
                    self.launched.push((app_id.clone(), url, dom.clone()));
                    Value::Map(vec![
                        (s("ok"), Value::Bool(true)),
                        (s("queued"), Value::Bool(true)),
                        (s("request_id"), Value::U64(id)),
                        (s("app_id"), Value::Str(app_id)),
                        (s("domain"), Value::Str(dom)),
                    ])
                }
                ("apps", "stop") => {
                    let id = self.next_req;
                    self.next_req += 1;
                    let pid = req.arg("pid").and_then(Value::as_u64).unwrap_or(0);
                    let force = req.arg("force").and_then(Value::as_bool).unwrap_or(false);
                    self.stopped.push((pid, force));
                    Value::Map(vec![
                        (s("ok"), Value::Bool(true)),
                        (s("queued"), Value::Bool(true)),
                        (s("request_id"), Value::U64(id)),
                    ])
                }
                ("apps", "set_config") => {
                    if let Some(db) = req.arg("default_browser").and_then(Value::as_str) {
                        self.default_browser = s(db);
                    }
                    Value::Map(vec![
                        (s("ok"), Value::Bool(true)),
                        (s("config_path"), Value::Str(s("/etc/sys/app-domains.cfg"))),
                        (
                            s("default_browser"),
                            Value::Str(self.default_browser.clone()),
                        ),
                    ])
                }
                ("sys", "launch_app") => {
                    let app = s(req.arg("app").and_then(Value::as_str).unwrap_or(""));
                    self.fallback_apps.push(app);
                    Value::Map(vec![(s("queued"), Value::Bool(true))])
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
    }

    #[test]
    fn firefox_and_apps_shell_commands_cover_full_contract() {
        let mut bus = MockAppsBus::ready();
        let mut out = Vec::new();

        // 1. `firefox` and `firefox <url>`.
        cmd_firefox(&[], &mut bus, &mut out).unwrap();
        assert!(String::from_utf8_lossy(&out).contains("firefox: queued launch request_id=1"));
        out.clear();
        cmd_firefox(&[s("https://example.com")], &mut bus, &mut out).unwrap();
        assert!(String::from_utf8_lossy(&out).contains("url=https://example.com"));
        assert_eq!(
            bus.launched,
            vec![
                (s("firefox"), String::new(), s("linux")),
                (s("firefox"), s("https://example.com"), s("linux")),
            ]
        );

        // Offline fallback when Linux bundle is not loaded.
        bus.linux_running = false;
        bus.firefox_available = false;
        bus.bundle_present = false;
        out.clear();
        cmd_firefox(&[], &mut bus, &mut out).unwrap();
        let fb_text = String::from_utf8_lossy(&out);
        assert!(fb_text.contains("bundle is not loaded"));
        assert!(fb_text.contains("sys.launch_app(\"browser\")"));
        assert_eq!(bus.fallback_apps, vec![s("browser")]);

        // 2. `apps` / `apps status`.
        bus.linux_running = true;
        bus.firefox_available = true;
        bus.bundle_present = true;
        out.clear();
        cmd_apps(&[], &mut bus, &mut out).unwrap();
        let st = String::from_utf8_lossy(&out);
        assert!(st.contains("linux=running windows=stopped distro=alpine-3.21 bundle=1"));
        assert!(st.contains("wayland=1 firefox=1 wine=0 home_mounted=1"));
        assert!(st.contains("default=auto effective=firefox installed=2 running=1"));

        // 3. `apps list`, `apps launch`, `apps stop`, `apps browser`.
        out.clear();
        cmd_apps(&[s("list"), s("linux")], &mut bus, &mut out).unwrap();
        let ls = String::from_utf8_lossy(&out);
        assert!(ls.contains("gimp [linux] GIMP (/usr/bin/gimp)"));
        assert!(ls.contains("pid=42 firefox [linux] running"));

        out.clear();
        cmd_apps(
            &[s("launch"), s("gimp"), s("https://rust-lang.org")],
            &mut bus,
            &mut out,
        )
        .unwrap();
        assert!(
            String::from_utf8_lossy(&out)
                .contains("app_id=gimp domain=linux url=https://rust-lang.org")
        );

        out.clear();
        cmd_apps(&[s("stop"), s("42"), s("--force")], &mut bus, &mut out).unwrap();
        assert_eq!(bus.stopped, vec![(42, true)]);
        assert!(String::from_utf8_lossy(&out).contains("pid=42 force=1"));

        out.clear();
        cmd_apps(&[s("browser"), s("browser-tab")], &mut bus, &mut out).unwrap();
        assert_eq!(bus.default_browser, "browser-tab");
        assert!(String::from_utf8_lossy(&out).contains("apps browser default=browser-tab"));

        // Usage errors and help output.
        assert_eq!(
            cmd_firefox(&[s("a"), s("b")], &mut bus, &mut out),
            Err(s(FIREFOX_USAGE))
        );
        assert_eq!(
            cmd_apps(&[s("browser"), s("safari")], &mut bus, &mut out),
            Err(s(APPS_USAGE))
        );
        assert_eq!(
            cmd_apps(&[s("stop"), s("1")], &mut bus, &mut out),
            Err(s(APPS_USAGE))
        );
        out.clear();
        write_apps_help_lines(&mut out);
        let help = String::from_utf8_lossy(&out);
        assert!(
            help.contains("firefox [url]")
                && help.contains("apps [status|list|launch|stop|browser]")
        );
    }
}
