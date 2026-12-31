// SPDX-License-Identifier: Apache-2.0
//! Remote SSH command execution engine (`exec` and interactive `shell`) over `RBus`.
//!
//! All filesystem and telemetry calls remain strictly bounded by `sshd`'s `ADR-0002`
//! least-privilege capability grants.
#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value, normalize_workspace_path};

use crate::daemon::SshBus;
use crate::exec_net::{cmd_audio, cmd_bt, cmd_https, cmd_net, cmd_ping, cmd_ps, cmd_wifi};
use crate::exec_ota::{cmd_ota, cmd_poweroff, cmd_reboot};

/// Per-channel execution context for remote SSH sessions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecContext {
    pub user: String,
    pub cwd: String,
}

impl ExecContext {
    /// Creates a new execution context rooted at `/`.
    pub fn new(user: impl Into<String>) -> Self {
        Self {
            user: user.into(),
            cwd: String::from("/"),
        }
    }
}

/// Output and status produced by executing an SSH command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecOutput {
    pub stdout: String,
    pub exit_code: u32,
    pub should_exit: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChainOp {
    Always,
    And,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Token {
    Word(String),
    RedirectOut,
    RedirectAppend,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum RedirKind {
    Truncate,
    Append,
}

/// Splits a command line into `;` and `&&` chained segments while honoring quotes.
fn split_chain(input: &str) -> Vec<(ChainOp, String)> {
    let mut segments = Vec::new();
    let mut current = String::new();
    let mut next_op = ChainOp::Always;
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            current.push(ch);
            continue;
        }
        if in_double {
            if ch == '\\'
                && let Some(escaped) = chars.next()
            {
                current.push(ch);
                current.push(escaped);
                continue;
            }
            if ch == '"' {
                in_double = false;
            }
            current.push(ch);
            continue;
        }

        match ch {
            '\'' => {
                in_single = true;
                current.push(ch);
            }
            '"' => {
                in_double = true;
                current.push(ch);
            }
            '\\' => {
                current.push(ch);
                if let Some(escaped) = chars.next() {
                    current.push(escaped);
                }
            }
            ';' => {
                let trimmed = current.trim();
                if !trimmed.is_empty() {
                    segments.push((next_op, String::from(trimmed)));
                }
                current.clear();
                next_op = ChainOp::Always;
            }
            '&' if chars.peek() == Some(&'&') => {
                let _ = chars.next();
                let trimmed = current.trim();
                if !trimmed.is_empty() {
                    segments.push((next_op, String::from(trimmed)));
                }
                current.clear();
                next_op = ChainOp::And;
            }
            other => current.push(other),
        }
    }

    let trimmed = current.trim();
    if !trimmed.is_empty() {
        segments.push((next_op, String::from(trimmed)));
    }
    segments
}

/// Tokenizes one command segment into words and unquoted `>` / `>>` redirection operators.
fn tokenize_segment(segment: &str) -> Result<Vec<Token>, String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut has_word = false;
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = segment.chars().peekable();

    let flush = |tokens: &mut Vec<Token>, cur: &mut String, has: &mut bool| {
        if *has {
            tokens.push(Token::Word(core::mem::take(cur)));
            *has = false;
        }
    };

    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
            } else if ch == '\\' {
                match chars.next() {
                    Some('n') => current.push('\n'),
                    Some('t') => current.push('\t'),
                    Some(other) => current.push(other),
                    None => return Err(String::from("sshd: unterminated escape\n")),
                }
            } else {
                current.push(ch);
            }
            continue;
        }

        match ch {
            '\'' => {
                in_single = true;
                has_word = true;
            }
            '"' => {
                in_double = true;
                has_word = true;
            }
            '\\' => match chars.next() {
                Some(other) => {
                    current.push(other);
                    has_word = true;
                }
                None => return Err(String::from("sshd: unterminated escape\n")),
            },
            '>' => {
                flush(&mut tokens, &mut current, &mut has_word);
                if chars.peek() == Some(&'>') {
                    let _ = chars.next();
                    tokens.push(Token::RedirectAppend);
                } else {
                    tokens.push(Token::RedirectOut);
                }
            }
            c if c.is_ascii_whitespace() => {
                flush(&mut tokens, &mut current, &mut has_word);
            }
            other => {
                current.push(other);
                has_word = true;
            }
        }
    }

    if in_single || in_double {
        return Err(String::from("sshd: unterminated quote\n"));
    }
    flush(&mut tokens, &mut current, &mut has_word);
    Ok(tokens)
}

/// Resolves a relative or absolute path against `cwd` and normalizes `.` and `..`.
pub fn resolve_path(cwd: &str, raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(String::from("invalid path"));
    }
    let combined = if trimmed.starts_with('/') {
        String::from(trimmed)
    } else if cwd == "/" {
        format!("/{trimmed}")
    } else {
        format!("{cwd}/{trimmed}")
    };

    let mut parts: Vec<&str> = Vec::new();
    for seg in combined.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                let _ = parts.pop();
            }
            other => parts.push(other),
        }
    }
    let normalized_raw = if parts.is_empty() {
        String::from("/")
    } else {
        let mut out = String::new();
        for part in parts {
            out.push('/');
            out.push_str(part);
        }
        out
    };
    normalize_workspace_path(&normalized_raw).map_err(|_| String::from("invalid path"))
}

pub(crate) fn rbus_call_typed(
    bus: &mut impl SshBus,
    service: &str,
    action: &str,
    resource: &str,
    args: Vec<(String, Value)>,
) -> Result<Value, (RBusError, String)> {
    let req = CallRequest {
        service: String::from(service),
        action: String::from(action),
        resource: String::from(resource),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = bus.call(&req).map_err(|e| (e, format!("{e}")))?;
    unwrap_call_response(resp)
}

pub(crate) fn rbus_call(
    bus: &mut impl SshBus,
    service: &str,
    action: &str,
    resource: &str,
    args: Vec<(String, Value)>,
) -> Result<Value, String> {
    rbus_call_typed(bus, service, action, resource, args).map_err(|(_, msg)| msg)
}

fn unwrap_call_response(resp: CallResponse) -> Result<Value, (RBusError, String)> {
    match resp.status {
        Ok(()) => Ok(resp.payload),
        Err(err) => {
            if let Some(detail) = resp.payload.get("error").and_then(Value::as_str)
                && !detail.is_empty()
            {
                Err((err, format!("{} ({detail})", rbus_err_name(err))))
            } else {
                Err((err, String::from(rbus_err_name(err))))
            }
        }
    }
}

const fn rbus_err_name(err: RBusError) -> &'static str {
    err.as_str()
}

pub(crate) fn kv(k: &str, v: Value) -> (String, Value) {
    (String::from(k), v)
}

pub(crate) fn s_or<'a>(v: &'a Value, key: &str, fallback: &'a str) -> &'a str {
    v.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback)
}

pub(crate) fn b_flag(v: &Value, key: &str) -> u8 {
    u8::from(v.get(key).and_then(Value::as_bool).unwrap_or(false))
}

pub(crate) fn u_or(v: &Value, key: &str) -> u64 {
    v.get(key).and_then(Value::as_u64).unwrap_or(0)
}

/// Executes a single or `&&`/`;`-chained SSH command line over `bus`.
pub fn execute_command_line(
    command_line: &str,
    ctx: &mut ExecContext,
    bus: &mut impl SshBus,
) -> ExecOutput {
    let trimmed = command_line.trim();
    if trimmed.is_empty() {
        return ExecOutput {
            stdout: String::new(),
            exit_code: 0,
            should_exit: false,
        };
    }

    let segments = split_chain(trimmed);
    let mut combined_out = String::new();
    let mut last_code = 0u32;

    for (op, seg) in segments {
        if op == ChainOp::And && last_code != 0 {
            continue;
        }
        let step = execute_single_segment(&seg, ctx, bus);
        combined_out.push_str(&step.stdout);
        last_code = step.exit_code;
        if step.should_exit {
            return ExecOutput {
                stdout: combined_out,
                exit_code: last_code,
                should_exit: true,
            };
        }
    }

    ExecOutput {
        stdout: combined_out,
        exit_code: last_code,
        should_exit: false,
    }
}

fn execute_single_segment(
    segment: &str,
    ctx: &mut ExecContext,
    bus: &mut impl SshBus,
) -> ExecOutput {
    let tokens = match tokenize_segment(segment) {
        Ok(t) => t,
        Err(msg) => {
            return ExecOutput {
                stdout: msg,
                exit_code: 2,
                should_exit: false,
            };
        }
    };

    let mut words: Vec<String> = Vec::new();
    let mut redirect: Option<(RedirKind, String)> = None;
    let mut idx = 0usize;
    while idx < tokens.len() {
        match &tokens[idx] {
            Token::Word(w) => words.push(w.clone()),
            Token::RedirectOut | Token::RedirectAppend => {
                let kind = if matches!(tokens[idx], Token::RedirectAppend) {
                    RedirKind::Append
                } else {
                    RedirKind::Truncate
                };
                idx += 1;
                match tokens.get(idx) {
                    Some(Token::Word(target)) => redirect = Some((kind, target.clone())),
                    _ => {
                        return ExecOutput {
                            stdout: String::from("sshd: missing redirect target path\n"),
                            exit_code: 2,
                            should_exit: false,
                        };
                    }
                }
            }
        }
        idx += 1;
    }

    let Some((cmd, args)) = words.split_first() else {
        return ExecOutput {
            stdout: String::new(),
            exit_code: 0,
            should_exit: false,
        };
    };

    let mut res = dispatch_command(cmd, args, ctx, bus);

    if let Some((kind, raw_target)) = redirect
        && res.exit_code == 0
        && !res.should_exit
    {
        match resolve_path(&ctx.cwd, &raw_target) {
            Ok(path) => {
                let append = matches!(kind, RedirKind::Append);
                let write_args = vec![
                    kv("path", Value::Str(path.clone())),
                    kv("content", Value::Str(res.stdout)),
                    kv("append", Value::Bool(append)),
                ];
                match rbus_call(bus, "vfs", "write", &path, write_args) {
                    Ok(_) => {
                        res.stdout = String::new();
                    }
                    Err(err) => {
                        res.stdout = format!("{cmd}: write {path}: {err}\n");
                        res.exit_code = 1;
                    }
                }
            }
            Err(err) => {
                res.stdout = format!("{cmd}: {err}\n");
                res.exit_code = 1;
            }
        }
    }

    res
}

pub(crate) fn ok_out(stdout: String) -> ExecOutput {
    ExecOutput {
        stdout,
        exit_code: 0,
        should_exit: false,
    }
}

pub(crate) fn err_out(stdout: String, exit_code: u32) -> ExecOutput {
    ExecOutput {
        stdout,
        exit_code,
        should_exit: false,
    }
}

fn dispatch_command(
    cmd: &str,
    args: &[String],
    ctx: &mut ExecContext,
    bus: &mut impl SshBus,
) -> ExecOutput {
    match cmd {
        "uname" => cmd_uname(args),
        "whoami" => ok_out(format!("{}\n", ctx.user)),
        "id" => ok_out(format!(
            "uid=0({}) gid=0(admin) groups=0(admin)\n",
            ctx.user
        )),
        "pwd" => ok_out(format!("{}\n", ctx.cwd)),
        "cd" => cmd_cd(args, ctx, bus),
        "uptime" => ok_out(format!("uptime ticks={}\n", bus.clock_ticks())),
        "help" => cmd_help(),
        "echo" => ok_out(format!("{}\n", args.join(" "))),
        "dmesg" => cmd_dmesg(args, bus),
        "lspci" => cmd_lspci(args, bus),
        "ps" => cmd_ps(args, bus),
        "power" => cmd_power(bus),
        "tpm" => cmd_tpm(bus),
        "net" => cmd_net(args, bus),
        "wifi" => cmd_wifi(args, bus),
        "bt" => cmd_bt(args, bus),
        "audio" => cmd_audio(args, bus),
        "ui" => cmd_ui(args, bus),
        "ping" => cmd_ping(args, bus),
        "https" => cmd_https(args, bus),
        "pkg" => cmd_pkg(args, bus),
        "ota" => cmd_ota(args, ctx, bus),
        "reboot" => cmd_reboot(args, bus),
        "poweroff" => cmd_poweroff(args, bus),
        "ai" => cmd_ai(args, bus),
        "audit" => cmd_audit(args, bus),
        "ls" => cmd_ls(args, ctx, bus),
        "cat" => cmd_cat(args, ctx, bus),
        "stat" => cmd_stat(args, ctx, bus),
        "mkdir" => cmd_mkdir(args, ctx, bus),
        "rm" => cmd_rm(args, ctx, bus),
        "exit" | "logout" => {
            let code = args
                .first()
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0);
            ExecOutput {
                stdout: String::new(),
                exit_code: code,
                should_exit: true,
            }
        }
        other => err_out(
            format!("sshd: unknown command '{other}' (try 'help')\n"),
            127,
        ),
    }
}

fn cmd_uname(args: &[String]) -> ExecOutput {
    match args.first().map(String::as_str) {
        None | Some("-a") => ok_out(String::from("RusticOS 5.3 x86_64 UEFI\n")),
        Some("-s") => ok_out(String::from("RusticOS\n")),
        Some("-r") => ok_out(String::from("5.3\n")),
        Some("-m") => ok_out(String::from("x86_64\n")),
        Some("-o") => ok_out(String::from("RusticOS UEFI\n")),
        Some(flag) => err_out(format!("uname: unsupported option '{flag}'\n"), 2),
    }
}

fn cmd_help() -> ExecOutput {
    ok_out(String::from(
        "RusticOS 5.3 SSH commands:\n\
         \x20 uname [-a]           Kernel and platform identification\n\
         \x20 whoami | id | pwd    Session user and working directory\n\
         \x20 cd [path]            Change working directory\n\
         \x20 uptime               Kernel monotonic tick uptime\n\
         \x20 ps                   Live CPU, RAM, and process telemetry\n\
         \x20 dmesg [N]            Kernel diagnostic log tail\n\
         \x20 lspci                PCIe bus device inventory\n\
         \x20 power | tpm          ACPI power and TPM 2.0 telemetry\n\
         \x20 net [info|rules|ntp] IPv4/IPv6 config, egress rules, and NTP sync\n\
         \x20 wifi [status|scan|log [N]] Wi-Fi Driver Domain status, APs, and guest log\n\
         \x20 bt [status|scan]     Bluetooth HCI status and device scan\n\
         \x20 audio [info|vol|mute|beep] Audio output status, volume, mute, and tone\n\
         \x20 ui [info|windows]    Compositor display info and open windows\n\
         \x20 ping <host|ip> [N]   ICMP Echo probe (default 4, max 8)\n\
         \x20 https <url>          TLS 1.3 HTTPS GET status and preview\n\
         \x20 pkg [list|slots]     Installed packages and A/B update slots\n\
         \x20 ota [status|check|upgrade|progress|cancel|confirm|rollback] Signed A/B OTA updates\n\
         \x20 reboot | poweroff    Clean ACPI system reboot or poweroff\n\
         \x20 ai [info|infer ...]  On-device quantized Q8 local AI\n\
         \x20 audit [N]            Recent RBus audit log entries\n\
         \x20 ls|cat|stat|mkdir|rm Scoped RusticFS file operations\n\
         \x20 echo <text> [>|>> f] Print or write text to a file\n\
         \x20 exit [code] | logout Close SSH session\n",
    ))
}

fn cmd_cd(args: &[String], ctx: &mut ExecContext, bus: &mut impl SshBus) -> ExecOutput {
    let target = args.first().map(String::as_str).unwrap_or("/");
    let path = match resolve_path(&ctx.cwd, target) {
        Ok(p) => p,
        Err(e) => return err_out(format!("cd: {e}\n"), 1),
    };
    match rbus_call(
        bus,
        "vfs",
        "stat",
        &path,
        vec![kv("path", Value::Str(path.clone()))],
    ) {
        Ok(payload) => {
            if s_or(&payload, "kind", "") == "dir" {
                ctx.cwd = path;
                ok_out(String::new())
            } else {
                err_out(format!("cd: {path}: not a directory\n"), 1)
            }
        }
        Err(err) => err_out(format!("cd: {path}: {err}\n"), 1),
    }
}

fn cmd_dmesg(args: &[String], bus: &mut impl SshBus) -> ExecOutput {
    let call_args = match args {
        [] => Vec::new(),
        [raw] => match raw.parse::<u64>().ok().filter(|&n| n > 0) {
            Some(n) => vec![kv("lines", Value::U64(n))],
            None => return err_out(String::from("usage: dmesg [lines]\n"), 2),
        },
        [flag, raw] if flag == "-n" => match raw.parse::<u64>().ok().filter(|&n| n > 0) {
            Some(n) => vec![kv("lines", Value::U64(n))],
            None => return err_out(String::from("usage: dmesg [lines]\n"), 2),
        },
        _ => return err_out(String::from("usage: dmesg [lines]\n"), 2),
    };
    match rbus_call(bus, "sys", "dmesg", "service:sys", call_args) {
        Ok(payload) => {
            let text = payload.get("text").and_then(Value::as_str).unwrap_or("");
            if text.is_empty() {
                ok_out(String::from("(kernel log empty)\n"))
            } else if text.ends_with('\n') {
                ok_out(String::from(text))
            } else {
                ok_out(format!("{text}\n"))
            }
        }
        Err(err) => err_out(format!("dmesg: {err}\n"), 1),
    }
}

fn cmd_lspci(args: &[String], bus: &mut impl SshBus) -> ExecOutput {
    if !args.is_empty() {
        return err_out(String::from("usage: lspci\n"), 2);
    }
    match rbus_call(bus, "sys", "lspci", "service:sys", Vec::new()) {
        Ok(payload) => {
            let count = u_or(&payload, "count");
            let text = payload.get("text").and_then(Value::as_str).unwrap_or("");
            if text.is_empty() {
                ok_out(format!("pci_devices={count} (none)\n"))
            } else if text.ends_with('\n') {
                ok_out(String::from(text))
            } else {
                ok_out(format!("{text}\n"))
            }
        }
        Err(err) => err_out(format!("lspci: {err}\n"), 1),
    }
}

fn cmd_power(bus: &mut impl SshBus) -> ExecOutput {
    match rbus_call(bus, "sys", "power_info", "service:sys", Vec::new()) {
        Ok(p) => {
            let deci = u_or(&p, "temp_deci_c");
            ok_out(format!(
                "power mode={} ac={} battery={} pct={}% temp={}.{}C profile={} nic={}\n",
                s_or(&p, "power_mode", "balanced"),
                b_flag(&p, "ac_online"),
                b_flag(&p, "battery_present"),
                u_or(&p, "battery_pct"),
                deci / 10,
                deci % 10,
                s_or(&p, "pm_profile", "Unspecified"),
                s_or(&p, "nic_driver", "none"),
            ))
        }
        Err(err) => err_out(format!("power: {err}\n"), 1),
    }
}

fn cmd_tpm(bus: &mut impl SshBus) -> ExecOutput {
    match rbus_call(bus, "sys", "tpm_info", "service:sys", Vec::new()) {
        Ok(p) => ok_out(format!(
            "tpm present={} acpi={} iface={} startup={} pcr0_hw={} vendor=0x{:04x} device=0x{:04x} pcr0={}\n",
            b_flag(&p, "hw_present"),
            b_flag(&p, "acpi_present"),
            s_or(&p, "interface", "none"),
            b_flag(&p, "startup_ok"),
            b_flag(&p, "pcr0_hw"),
            u_or(&p, "vendor_id"),
            u_or(&p, "device_id"),
            s_or(&p, "pcr0_hex", ""),
        )),
        Err(err) => err_out(format!("tpm: {err}\n"), 1),
    }
}

fn cmd_ui(args: &[String], bus: &mut impl SshBus) -> ExecOutput {
    let sub = args.first().map(String::as_str).unwrap_or("info");
    match sub {
        "info" if args.len() <= 1 => match rbus_call(bus, "ui", "info", "service:ui", Vec::new()) {
            Ok(p) => {
                let scale_pct = p
                    .get("scale_pct")
                    .and_then(Value::as_u64)
                    .or_else(|| {
                        rbus_call(bus, "ui", "a11y_status", "service:ui", Vec::new())
                            .ok()
                            .and_then(|a| a.get("scale_pct").and_then(Value::as_u64))
                    })
                    .unwrap_or(100);
                let theme = {
                    let direct = s_or(&p, "theme", "");
                    if !direct.is_empty() {
                        String::from(direct)
                    } else {
                        rbus_call(bus, "ui", "shell_config", "service:ui", Vec::new())
                            .ok()
                            .and_then(|c| c.get("theme").and_then(Value::as_str).map(String::from))
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| String::from("dark"))
                    }
                };
                let fps = p
                    .get("fps")
                    .and_then(Value::as_u64)
                    .or_else(|| p.get("vsync_hz").and_then(Value::as_u64))
                    .unwrap_or(0);
                ok_out(format!(
                    "ui width={} height={} scale_pct={scale_pct} theme={theme} fps={fps} windows={}\n",
                    u_or(&p, "width"),
                    u_or(&p, "height"),
                    u_or(&p, "windows"),
                ))
            }
            Err(err) => err_out(format!("ui info: {err}\n"), 1),
        },
        "windows" if args.len() == 1 => {
            match rbus_call(bus, "ui", "windows", "service:ui", Vec::new()) {
                Ok(p) => {
                    let Some(Value::List(items)) = p.get("windows") else {
                        return ok_out(String::from("(no windows)\n"));
                    };
                    if items.is_empty() {
                        return ok_out(String::from("(no windows)\n"));
                    }
                    let mut out = String::new();
                    for w in items {
                        let focused = u8::from(
                            w.get("focused")
                                .and_then(Value::as_bool)
                                .or_else(|| w.get("active").and_then(Value::as_bool))
                                .unwrap_or(false),
                        );
                        let minimized = u8::from(
                            w.get("minimized")
                                .and_then(Value::as_bool)
                                .or_else(|| w.get("visible").and_then(Value::as_bool).map(|v| !v))
                                .unwrap_or(false),
                        );
                        out.push_str(&format!(
                            "win={} rect={},{},{},{} focused={focused} minimized={minimized} maximized={} title={}\n",
                            u_or(w, "id"),
                            u_or(w, "x"),
                            u_or(w, "y"),
                            u_or(w, "w"),
                            u_or(w, "h"),
                            b_flag(w, "maximized"),
                            s_or(w, "title", "(untitled)"),
                        ));
                    }
                    ok_out(out)
                }
                Err(err) => err_out(format!("ui windows: {err}\n"), 1),
            }
        }
        _ => err_out(String::from("usage: ui [info|windows]\n"), 2),
    }
}

fn cmd_pkg(args: &[String], bus: &mut impl SshBus) -> ExecOutput {
    let sub = args.first().map(String::as_str).unwrap_or("list");
    match sub {
        "list" if args.len() <= 1 => {
            match rbus_call(bus, "pkg", "list", "service:pkg", Vec::new()) {
                Ok(p) => {
                    let Some(Value::List(items)) = p.get("packages") else {
                        return ok_out(String::from("(no packages installed)\n"));
                    };
                    if items.is_empty() {
                        return ok_out(String::from("(no packages installed)\n"));
                    }
                    let mut out = String::new();
                    for item in items {
                        out.push_str(&format!(
                            "{} {} files={} snapshot={}\n",
                            s_or(item, "name", "?"),
                            s_or(item, "version", "?"),
                            u_or(item, "files_installed"),
                            s_or(item, "snapshot", "-"),
                        ));
                    }
                    ok_out(out)
                }
                Err(err) => err_out(format!("pkg list: {err}\n"), 1),
            }
        }
        "slots" if args.len() == 1 => {
            match rbus_call(bus, "pkg", "slots", "service:pkg", Vec::new()) {
                Ok(p) => ok_out(format!(
                    "slots active={} version={} pending={} healthy={} seq={} rollback={}\n",
                    s_or(&p, "active_slot", "A"),
                    s_or(&p, "active_version", "0.0.0"),
                    s_or(&p, "pending_slot", "-"),
                    b_flag(&p, "health_confirmed"),
                    u_or(&p, "upgrade_seq"),
                    s_or(&p, "rollback_snapshot", "-"),
                )),
                Err(err) => err_out(format!("pkg slots: {err}\n"), 1),
            }
        }
        _ => err_out(String::from("usage: pkg [list|slots]\n"), 2),
    }
}

fn cmd_ai(args: &[String], bus: &mut impl SshBus) -> ExecOutput {
    let sub = args.first().map(String::as_str).unwrap_or("info");
    match sub {
        "info" if args.len() <= 1 => match rbus_call(bus, "ai", "info", "service:ai", Vec::new()) {
            Ok(p) => ok_out(format!(
                "ai engine={} quant={} offline={} params={} runs={} tokens={} macs={}\n",
                s_or(&p, "engine", "rustic-ai-local-q8"),
                s_or(&p, "quant_format", "Q8_0"),
                b_flag(&p, "offline"),
                u_or(&p, "params"),
                u_or(&p, "inferences_run"),
                u_or(&p, "total_tokens"),
                u_or(&p, "total_macs"),
            )),
            Err(err) => err_out(format!("ai info: {err}\n"), 1),
        },
        "infer" if args.len() >= 2 => {
            let prompt = args[1..].join(" ");
            match rbus_call(
                bus,
                "ai",
                "infer",
                "service:ai",
                vec![kv("prompt", Value::Str(prompt))],
            ) {
                Ok(p) => ok_out(format!(
                    "[{} {}%] {}\n",
                    s_or(&p, "intent", "general"),
                    u_or(&p, "confidence_pct"),
                    s_or(&p, "reply", ""),
                )),
                Err(err) => err_out(format!("ai infer: {err}\n"), 1),
            }
        }
        _ => err_out(String::from("usage: ai [info|infer <prompt>]\n"), 2),
    }
}

fn cmd_audit(args: &[String], bus: &mut impl SshBus) -> ExecOutput {
    let call_args = match args {
        [] => Vec::new(),
        [raw] => match raw.parse::<u64>().ok().filter(|&n| n > 0) {
            Some(n) => vec![kv("limit", Value::U64(n))],
            None => return err_out(String::from("usage: audit [limit]\n"), 2),
        },
        _ => return err_out(String::from("usage: audit [limit]\n"), 2),
    };
    match rbus_call(bus, "audit", "tail", "service:audit", call_args) {
        Ok(p) => {
            let Some(Value::List(entries)) = p.get("entries") else {
                return ok_out(String::from("(audit log empty)\n"));
            };
            if entries.is_empty() {
                return ok_out(String::from("(audit log empty)\n"));
            }
            let mut out = String::new();
            for e in entries {
                out.push_str(&format!(
                    "#{} tick={} pid={} {}.{} {} {} {}\n",
                    u_or(e, "seq"),
                    u_or(e, "tick"),
                    u_or(e, "pid"),
                    s_or(e, "service", "?"),
                    s_or(e, "action", "?"),
                    s_or(e, "resource", "-"),
                    s_or(e, "outcome", "?"),
                    s_or(e, "detail", ""),
                ));
            }
            ok_out(out)
        }
        Err(err) => err_out(format!("audit: {err}\n"), 1),
    }
}

fn cmd_ls(args: &[String], ctx: &ExecContext, bus: &mut impl SshBus) -> ExecOutput {
    let mut long_fmt = false;
    let mut raw_target: Option<&str> = None;
    for arg in args {
        if arg.starts_with('-') && arg.len() > 1 {
            if arg.contains('l') {
                long_fmt = true;
            }
        } else if raw_target.is_none() {
            raw_target = Some(arg.as_str());
        } else {
            return err_out(String::from("usage: ls [-l] [path]\n"), 2);
        }
    }
    let path = match resolve_path(&ctx.cwd, raw_target.unwrap_or(&ctx.cwd)) {
        Ok(p) => p,
        Err(e) => return err_out(format!("ls: {e}\n"), 1),
    };
    match rbus_call(
        bus,
        "vfs",
        "list",
        &path,
        vec![kv("path", Value::Str(path.clone()))],
    ) {
        Ok(p) => {
            let Some(Value::List(entries)) = p.get("entries") else {
                return ok_out(String::new());
            };
            let mut rows: Vec<(String, String, u64)> = entries
                .iter()
                .map(|e| {
                    (
                        String::from(s_or(e, "name", "")),
                        String::from(s_or(e, "kind", "file")),
                        u_or(e, "size"),
                    )
                })
                .collect();
            rows.sort_by(|a, b| a.0.cmp(&b.0));
            let mut out = String::new();
            for (name, kind, size) in rows {
                if long_fmt {
                    let tag = if kind == "dir" { "d" } else { "-" };
                    out.push_str(&format!("{tag} {size:>8} {name}\n"));
                } else if kind == "dir" {
                    out.push_str(&format!("{name}/\n"));
                } else {
                    out.push_str(&format!("{name}\n"));
                }
            }
            ok_out(out)
        }
        Err(err) => err_out(format!("ls: {path}: {err}\n"), 1),
    }
}

fn cmd_cat(args: &[String], ctx: &ExecContext, bus: &mut impl SshBus) -> ExecOutput {
    if args.is_empty() {
        return err_out(String::from("usage: cat <path>\n"), 2);
    }
    let mut out = String::new();
    for raw in args {
        let path = match resolve_path(&ctx.cwd, raw) {
            Ok(p) => p,
            Err(e) => return err_out(format!("cat: {e}\n"), 1),
        };
        match rbus_call(
            bus,
            "vfs",
            "read",
            &path,
            vec![kv("path", Value::Str(path.clone()))],
        ) {
            Ok(p) => match p.get("content") {
                Some(Value::Str(s)) => out.push_str(s),
                Some(Value::Bytes(b)) => out.push_str(&String::from_utf8_lossy(b)),
                _ => {}
            },
            Err(err) => return err_out(format!("cat: {path}: {err}\n"), 1),
        }
    }
    ok_out(out)
}

fn cmd_stat(args: &[String], ctx: &ExecContext, bus: &mut impl SshBus) -> ExecOutput {
    let [raw] = args else {
        return err_out(String::from("usage: stat <path>\n"), 2);
    };
    let path = match resolve_path(&ctx.cwd, raw) {
        Ok(p) => p,
        Err(e) => return err_out(format!("stat: {e}\n"), 1),
    };
    match rbus_call(
        bus,
        "vfs",
        "stat",
        &path,
        vec![kv("path", Value::Str(path.clone()))],
    ) {
        Ok(p) => ok_out(format!(
            "path={} kind={} size={} ino={} blocks={} links={}\n",
            s_or(&p, "path", &path),
            s_or(&p, "kind", "unknown"),
            u_or(&p, "size"),
            u_or(&p, "ino"),
            u_or(&p, "blocks"),
            u_or(&p, "links"),
        )),
        Err(err) => err_out(format!("stat: {path}: {err}\n"), 1),
    }
}

fn cmd_mkdir(args: &[String], ctx: &ExecContext, bus: &mut impl SshBus) -> ExecOutput {
    let [raw] = args else {
        return err_out(String::from("usage: mkdir <path>\n"), 2);
    };
    let path = match resolve_path(&ctx.cwd, raw) {
        Ok(p) => p,
        Err(e) => return err_out(format!("mkdir: {e}\n"), 1),
    };
    match rbus_call(
        bus,
        "vfs",
        "mkdir",
        &path,
        vec![kv("path", Value::Str(path.clone()))],
    ) {
        Ok(_) => ok_out(String::new()),
        Err(err) => err_out(format!("mkdir: {path}: {err}\n"), 1),
    }
}

fn cmd_rm(args: &[String], ctx: &ExecContext, bus: &mut impl SshBus) -> ExecOutput {
    let (is_dir, raw) = match args {
        [flag, path] if flag == "-d" || flag == "-r" => (true, path.as_str()),
        [path] => (false, path.as_str()),
        _ => return err_out(String::from("usage: rm [-d] <path>\n"), 2),
    };
    let path = match resolve_path(&ctx.cwd, raw) {
        Ok(p) => p,
        Err(e) => return err_out(format!("rm: {e}\n"), 1),
    };
    let action = if is_dir { "rmdir" } else { "unlink" };
    match rbus_call(
        bus,
        "vfs",
        action,
        &path,
        vec![kv("path", Value::Str(path.clone()))],
    ) {
        Ok(_) => ok_out(String::new()),
        Err(err) => err_out(format!("rm: {path}: {err}\n"), 1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeMap;

    struct MockExecBus {
        clock: u64,
        files: BTreeMap<String, String>,
        dirs: BTreeMap<String, Vec<(String, String, u64)>>,
        calls: Vec<(String, String, String)>,
    }

    impl MockExecBus {
        fn new() -> Self {
            let mut files = BTreeMap::new();
            files.insert(
                String::from("/work/hello.txt"),
                String::from("hello rustic\n"),
            );
            let mut dirs = BTreeMap::new();
            dirs.insert(
                String::from("/work"),
                vec![(String::from("hello.txt"), String::from("file"), 13)],
            );
            Self {
                clock: 4200,
                files,
                dirs,
                calls: Vec::new(),
            }
        }
    }

    impl SshBus for MockExecBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            self.calls.push((
                req.service.clone(),
                req.action.clone(),
                req.resource.clone(),
            ));
            let ok = |payload| {
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload,
                    audit_seq: 1,
                })
            };
            let err = |e: RBusError, msg: &str| {
                Ok(CallResponse {
                    status: Err(e),
                    new_version: None,
                    payload: Value::Map(vec![kv("error", Value::Str(String::from(msg)))]),
                    audit_seq: 1,
                })
            };

            match (req.service.as_str(), req.action.as_str()) {
                ("sys", "dmesg") => {
                    let lines = req.arg("lines").and_then(Value::as_u64).unwrap_or(0);
                    let text = if lines == 1 {
                        "boot ok\n"
                    } else {
                        "klog line 1\nboot ok\n"
                    };
                    ok(Value::Map(vec![
                        kv("text", Value::Str(String::from(text))),
                        kv("lines", Value::U64(if lines == 1 { 1 } else { 2 })),
                    ]))
                }
                ("sys", "lspci") => ok(Value::Map(vec![
                    kv("count", Value::U64(1)),
                    kv(
                        "text",
                        Value::Str(String::from("00:04.0 8086:100e [Ethernet Controller]\n")),
                    ),
                ])),
                ("sys", "power_info") => ok(Value::Map(vec![
                    kv("power_mode", Value::Str(String::from("balanced"))),
                    kv("ac_online", Value::Bool(true)),
                    kv("battery_present", Value::Bool(false)),
                    kv("battery_pct", Value::U64(100)),
                    kv("temp_deci_c", Value::U64(425)),
                    kv("pm_profile", Value::Str(String::from("Desktop"))),
                    kv("nic_driver", Value::Str(String::from("virtio-net-drv"))),
                ])),
                ("sys", "tpm_info") => ok(Value::Map(vec![
                    kv("hw_present", Value::Bool(true)),
                    kv("acpi_present", Value::Bool(true)),
                    kv("interface", Value::Str(String::from("crb"))),
                    kv("startup_ok", Value::Bool(true)),
                    kv("pcr0_hw", Value::Bool(true)),
                    kv("vendor_id", Value::U64(0x1014)),
                    kv("device_id", Value::U64(0x0001)),
                    kv("pcr0_hex", Value::Str(String::from("abcd"))),
                ])),
                ("net", "info") => ok(Value::Map(vec![
                    kv("ip", Value::Str(String::from("10.0.2.15"))),
                    kv("netmask", Value::Str(String::from("255.255.255.0"))),
                    kv("gateway", Value::Str(String::from("10.0.2.2"))),
                    kv("dns", Value::Str(String::from("10.0.2.3"))),
                    kv("mac", Value::Str(String::from("52:54:00:12:34:56"))),
                    kv("dhcp", Value::Bool(true)),
                    kv("profile", Value::Str(String::from("strict"))),
                    kv("rules", Value::U64(2)),
                    kv("anchors", Value::U64(1)),
                ])),
                ("net", "wifi_status") => ok(Value::Map(vec![
                    kv("vm_running", Value::Bool(true)),
                    kv("backend", Value::Str(String::from("vtd-vm"))),
                    kv("connected", Value::Bool(true)),
                    kv("ssid", Value::Str(String::from("RusticLab"))),
                    kv("security", Value::Str(String::from("WPA3-SAE"))),
                    kv("pci_device", Value::Str(String::from("AX210"))),
                    kv("networks_count", Value::U64(2)),
                ])),
                ("net", "bt_status") => ok(Value::Map(vec![
                    kv("enabled", Value::Bool(true)),
                    kv("backend", Value::Str(String::from("hci-virtio-bt"))),
                    kv(
                        "controller_addr",
                        Value::Str(String::from("10:20:30:40:50:60")),
                    ),
                    kv("audio_profile", Value::Str(String::from("A2DP/HFP"))),
                    kv("devices_count", Value::U64(1)),
                ])),
                ("ui", "info") => ok(Value::Map(vec![
                    kv("width", Value::U64(1920)),
                    kv("height", Value::U64(1080)),
                    kv("scale_pct", Value::U64(125)),
                    kv("theme", Value::Str(String::from("light"))),
                    kv("fps", Value::U64(60)),
                    kv("windows", Value::U64(2)),
                ])),
                ("ui", "windows") => ok(Value::Map(vec![kv(
                    "windows",
                    Value::List(vec![
                        Value::Map(vec![
                            kv("id", Value::U64(1)),
                            kv("title", Value::Str(String::from("Terminal"))),
                            kv("x", Value::U64(40)),
                            kv("y", Value::U64(48)),
                            kv("w", Value::U64(800)),
                            kv("h", Value::U64(500)),
                            kv("focused", Value::Bool(true)),
                            kv("minimized", Value::Bool(false)),
                            kv("maximized", Value::Bool(true)),
                        ]),
                        Value::Map(vec![
                            kv("id", Value::U64(2)),
                            kv("title", Value::Str(String::from("Settings"))),
                            kv("x", Value::U64(120)),
                            kv("y", Value::U64(90)),
                            kv("w", Value::U64(640)),
                            kv("h", Value::U64(420)),
                            kv("active", Value::Bool(false)),
                            kv("visible", Value::Bool(false)),
                        ]),
                    ]),
                )])),
                ("pkg", "list") => ok(Value::Map(vec![kv(
                    "packages",
                    Value::List(vec![Value::Map(vec![
                        kv("name", Value::Str(String::from("hello"))),
                        kv("version", Value::Str(String::from("1.0.0"))),
                        kv("files_installed", Value::U64(3)),
                        kv("snapshot", Value::Str(String::from("pre-hello"))),
                    ])]),
                )])),
                ("pkg", "slots") => ok(Value::Map(vec![
                    kv("active_slot", Value::Str(String::from("A"))),
                    kv("active_version", Value::Str(String::from("4.1.0"))),
                    kv("pending_slot", Value::Str(String::from("-"))),
                    kv("health_confirmed", Value::Bool(true)),
                    kv("upgrade_seq", Value::U64(1)),
                    kv("rollback_snapshot", Value::Str(String::from("-"))),
                ])),
                ("ai", "info") => ok(Value::Map(vec![
                    kv("engine", Value::Str(String::from("rustic-ai-local-q8"))),
                    kv("quant_format", Value::Str(String::from("Q8_0"))),
                    kv("offline", Value::Bool(true)),
                    kv("params", Value::U64(2344)),
                    kv("inferences_run", Value::U64(1)),
                    kv("total_tokens", Value::U64(12)),
                    kv("total_macs", Value::U64(2304)),
                ])),
                ("ai", "infer") => ok(Value::Map(vec![
                    kv("intent", Value::Str(String::from("system_diag"))),
                    kv("confidence_pct", Value::U64(94)),
                    kv("reply", Value::Str(String::from("System healthy."))),
                ])),
                ("audit", "tail") => ok(Value::Map(vec![kv(
                    "entries",
                    Value::List(vec![Value::Map(vec![
                        kv("seq", Value::U64(7)),
                        kv("tick", Value::U64(100)),
                        kv("pid", Value::U64(4)),
                        kv("service", Value::Str(String::from("ssh"))),
                        kv("action", Value::Str(String::from("status"))),
                        kv("resource", Value::Str(String::from("service:ssh"))),
                        kv("outcome", Value::Str(String::from("allowed"))),
                        kv("detail", Value::Str(String::from("ok"))),
                    ])]),
                )])),
                ("vfs", "list") => {
                    let path = req.arg("path").and_then(Value::as_str).unwrap_or("/");
                    let Some(entries) = self.dirs.get(path) else {
                        return err(RBusError::NotFound, "not_found");
                    };
                    let list = entries
                        .iter()
                        .map(|(n, k, sz)| {
                            Value::Map(vec![
                                kv("name", Value::Str(n.clone())),
                                kv("kind", Value::Str(k.clone())),
                                kv("size", Value::U64(*sz)),
                            ])
                        })
                        .collect();
                    ok(Value::Map(vec![
                        kv("path", Value::Str(String::from(path))),
                        kv("entries", Value::List(list)),
                    ]))
                }
                ("vfs", "read") => {
                    let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                    match self.files.get(path) {
                        Some(body) => ok(Value::Map(vec![
                            kv("path", Value::Str(String::from(path))),
                            kv("content", Value::Str(body.clone())),
                        ])),
                        None => err(RBusError::NotFound, "not_found"),
                    }
                }
                ("vfs", "write") => {
                    let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                    let content = req.arg("content").and_then(Value::as_str).unwrap_or("");
                    let append = req.arg("append").and_then(Value::as_bool).unwrap_or(false);
                    if !path.starts_with("/work/") && !path.starts_with("/tmp/") {
                        return err(RBusError::Denied, "denied");
                    }
                    let entry = self.files.entry(String::from(path)).or_default();
                    if append {
                        entry.push_str(content);
                    } else {
                        *entry = String::from(content);
                    }
                    ok(Value::Map(vec![kv("path", Value::Str(String::from(path)))]))
                }
                ("vfs", "stat") => {
                    let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                    if self.dirs.contains_key(path) {
                        ok(Value::Map(vec![
                            kv("path", Value::Str(String::from(path))),
                            kv("kind", Value::Str(String::from("dir"))),
                            kv("size", Value::U64(0)),
                            kv("ino", Value::U64(2)),
                            kv("blocks", Value::U64(1)),
                            kv("links", Value::U64(2)),
                        ]))
                    } else if let Some(body) = self.files.get(path) {
                        ok(Value::Map(vec![
                            kv("path", Value::Str(String::from(path))),
                            kv("kind", Value::Str(String::from("file"))),
                            kv("size", Value::U64(body.len() as u64)),
                            kv("ino", Value::U64(3)),
                            kv("blocks", Value::U64(1)),
                            kv("links", Value::U64(1)),
                        ]))
                    } else {
                        err(RBusError::NotFound, "not_found")
                    }
                }
                ("vfs", "mkdir") => {
                    let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                    self.dirs.insert(String::from(path), Vec::new());
                    ok(Value::Map(vec![kv("path", Value::Str(String::from(path)))]))
                }
                ("vfs", "unlink") => {
                    let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                    if self.files.remove(path).is_some() {
                        ok(Value::Map(vec![kv("unlinked", Value::Bool(true))]))
                    } else {
                        err(RBusError::NotFound, "not_found")
                    }
                }
                _ => err(RBusError::NotFound, "unknown"),
            }
        }

        fn clock_ticks(&self) -> u64 {
            self.clock
        }

        fn my_pid(&self) -> u64 {
            99
        }

        fn sleep_tick(&mut self) {
            self.clock += 1;
        }
    }

    #[test]
    fn executes_system_and_diagnostics_commands_over_rbus() {
        let mut bus = MockExecBus::new();
        let mut ctx = ExecContext::new("joe");

        let u = execute_command_line("uname -a", &mut ctx, &mut bus);
        assert_eq!(u.exit_code, 0);
        assert_eq!(u.stdout, "RusticOS 5.3 x86_64 UEFI\n");

        let ur = execute_command_line("uname -r", &mut ctx, &mut bus);
        assert_eq!(ur.exit_code, 0);
        assert_eq!(ur.stdout, "5.3\n");

        let help = execute_command_line("help", &mut ctx, &mut bus);
        assert_eq!(help.exit_code, 0);
        assert!(help.stdout.starts_with("RusticOS 5.3 SSH commands:\n"));

        let dm = execute_command_line("dmesg 1", &mut ctx, &mut bus);
        assert_eq!(dm.exit_code, 0);
        assert_eq!(dm.stdout, "boot ok\n");

        let pci = execute_command_line("lspci", &mut ctx, &mut bus);
        assert_eq!(pci.exit_code, 0);
        assert!(pci.stdout.contains("8086:100e"));

        let pwr = execute_command_line("power", &mut ctx, &mut bus);
        assert_eq!(pwr.exit_code, 0);
        assert!(pwr.stdout.contains("temp=42.5C"));

        let tpm = execute_command_line("tpm", &mut ctx, &mut bus);
        assert_eq!(tpm.exit_code, 0);
        assert!(tpm.stdout.contains("iface=crb"));

        let net = execute_command_line("net info", &mut ctx, &mut bus);
        assert_eq!(net.exit_code, 0);
        assert!(net.stdout.contains("ip=10.0.2.15"));

        let wifi = execute_command_line("wifi status", &mut ctx, &mut bus);
        assert_eq!(wifi.exit_code, 0);
        assert!(wifi.stdout.contains("ssid=RusticLab"));

        let bt = execute_command_line("bt status", &mut ctx, &mut bus);
        assert_eq!(bt.exit_code, 0);
        assert!(bt.stdout.contains("audio=A2DP/HFP"));

        let pkg = execute_command_line("pkg list && pkg slots", &mut ctx, &mut bus);
        assert_eq!(pkg.exit_code, 0);
        assert!(pkg.stdout.contains("hello 1.0.0"));
        assert!(pkg.stdout.contains("slots active=A"));

        let ai = execute_command_line("ai info && ai infer check health", &mut ctx, &mut bus);
        assert_eq!(ai.exit_code, 0);
        assert!(ai.stdout.contains("rustic-ai-local-q8"));
        assert!(ai.stdout.contains("[system_diag 94%] System healthy."));

        let aud = execute_command_line("audit 5", &mut ctx, &mut bus);
        assert_eq!(aud.exit_code, 0);
        assert!(aud.stdout.contains("#7 tick=100 pid=4 ssh.status"));

        let ui_def = execute_command_line("ui", &mut ctx, &mut bus);
        assert_eq!(ui_def.exit_code, 0);
        assert_eq!(
            ui_def.stdout,
            "ui width=1920 height=1080 scale_pct=125 theme=light fps=60 windows=2\n"
        );
        assert_eq!(
            execute_command_line("ui info", &mut ctx, &mut bus).stdout,
            ui_def.stdout
        );

        let ui_wins = execute_command_line("ui windows", &mut ctx, &mut bus);
        assert_eq!(ui_wins.exit_code, 0);
        assert!(ui_wins.stdout.contains(
            "win=1 rect=40,48,800,500 focused=1 minimized=0 maximized=1 title=Terminal\n"
        ));
        assert!(ui_wins.stdout.contains(
            "win=2 rect=120,90,640,420 focused=0 minimized=1 maximized=0 title=Settings\n"
        ));
        assert_eq!(
            execute_command_line("ui invalid", &mut ctx, &mut bus).exit_code,
            2
        );
    }

    #[test]
    fn executes_vfs_redirections_chaining_and_exit_cleanly() {
        let mut bus = MockExecBus::new();
        let mut ctx = ExecContext::new("joe");

        let ls = execute_command_line("ls /work", &mut ctx, &mut bus);
        assert_eq!(ls.exit_code, 0);
        assert_eq!(ls.stdout, "hello.txt\n");

        let write_chain = execute_command_line(
            "echo alpha > /work/note.txt && echo beta >> /work/note.txt && cat /work/note.txt",
            &mut ctx,
            &mut bus,
        );
        assert_eq!(write_chain.exit_code, 0);
        assert_eq!(write_chain.stdout, "alpha\nbeta\n");

        // Writing outside authorized prefixes fails and short-circuits `&&`, while `;` continues.
        let denied = execute_command_line(
            "echo bad > /etc/forbidden && echo skipped; whoami",
            &mut ctx,
            &mut bus,
        );
        assert_eq!(denied.exit_code, 0);
        assert!(denied.stdout.contains("denied"));
        assert!(!denied.stdout.contains("skipped"));
        assert!(denied.stdout.ends_with("joe\n"));

        // mkdir, stat, rm, and exit code propagation.
        let ops = execute_command_line(
            "mkdir /work/sub && stat /work/note.txt && rm /work/note.txt && exit 7",
            &mut ctx,
            &mut bus,
        );
        assert!(ops.should_exit);
        assert_eq!(ops.exit_code, 7);
        assert!(ops.stdout.contains("kind=file size=11"));
        assert!(!bus.files.contains_key("/work/note.txt"));
    }
}
