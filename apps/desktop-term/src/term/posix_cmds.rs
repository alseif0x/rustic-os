// SPDX-License-Identifier: Apache-2.0
//! Expanded POSIX, hardware, audio, Bluetooth, OTA, and pipeline filter commands
//! (`df`, `https`, `bt`, `audio`, `ota`, `eject`, `sort`, `uniq`, enhanced `grep`)
//! for `/bin/desktop-term.elf`.

#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::{CallRequest, Value};

use super::{TermBus, TermState, call_error_detail, fs_cmds, net_cmds};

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

/// Executes `df [path]` displaying RusticFS / VFS disk usage summary.
pub(super) fn exec_df(state: &mut TermState, args: &[String], bus: &mut impl TermBus) {
    let raw = args.first().map(String::as_str).unwrap_or("/");
    let path = fs_cmds::resolve_path(&state.cwd, raw, &state.user_home);
    let statfs_req = fs_cmds::vfs_req(
        "statfs",
        &path,
        vec![(String::from("path"), Value::Str(path.clone()))],
    );
    if let Ok(resp) = bus.call(&statfs_req)
        && resp.status.is_ok()
    {
        let total = resp
            .payload
            .get("total_blocks")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let free = resp
            .payload
            .get("free_blocks")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        let bsize = resp
            .payload
            .get("block_size")
            .and_then(Value::as_u64)
            .unwrap_or(4096)
            .max(1);
        let used = total.saturating_sub(free);
        let pct = used.saturating_mul(100).checked_div(total).unwrap_or(0);
        let total_kib = (total.saturating_mul(bsize)) / 1024;
        let used_kib = (used.saturating_mul(bsize)) / 1024;
        let free_kib = (free.saturating_mul(bsize)) / 1024;
        state.push_ansi_line(String::from(
            "\x1b[1;36mFilesystem        Size(KiB)   Used(KiB)  Avail(KiB) Use% Mounted on\x1b[0m",
        ));
        state.push_line(&format!(
            "rusticfs          {:>9}   {:>9}   {:>9} {:>3}% {path}",
            total_kib, used_kib, free_kib, pct
        ));
        return;
    }

    // Graceful fallback using VFS listing of target directory when broker does not expose `statfs`.
    let list_req = fs_cmds::vfs_req(
        "list",
        &path,
        vec![(String::from("path"), Value::Str(path.clone()))],
    );
    match bus.call(&list_req) {
        Ok(resp) if resp.status.is_ok() => {
            let entries = resp
                .payload
                .get("entries")
                .and_then(Value::as_list)
                .unwrap_or(&[]);
            let bytes: u64 = entries
                .iter()
                .map(|e| e.get("size").and_then(Value::as_u64).unwrap_or(0))
                .sum();
            state.push_ansi_line(String::from(
                "\x1b[1;36mFilesystem      Entries       Bytes  Mounted on\x1b[0m",
            ));
            state.push_line(&format!(
                "rusticfs        {:>7}  {:>10}  {path}",
                entries.len(),
                bytes
            ));
        }
        Ok(resp) => {
            let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
            state.push_line(&format!("df: {path}: {}", call_error_detail(&resp, err)));
        }
        Err(err) => state.push_line(&format!("df: {path}: {err}")),
    }
}

/// Executes `https <url | host [path]>` as a concise TLS 1.3 GET client.
pub(super) fn exec_https(state: &mut TermState, args: &[String], bus: &mut impl TermBus) {
    if args.is_empty() {
        state.push_line("usage: https <https://host[:port]/path | host [/path]>");
        return;
    }
    if args.len() >= 2 && !args[0].starts_with('-') && !args[1].starts_with('-') {
        let host = args[0]
            .strip_prefix("https://")
            .or_else(|| args[0].strip_prefix("http://"))
            .unwrap_or(&args[0]);
        let path = if args[1].starts_with('/') {
            args[1].clone()
        } else {
            format!("/{}", args[1])
        };
        let combined = vec![format!("https://{host}{path}")];
        net_cmds::exec_curl(state, &combined, bus);
    } else {
        net_cmds::exec_curl(state, args, bus);
    }
}

/// Executes `bt [status|scan|pair <addr> [name]|disconnect]` via `service:net`.
pub(super) fn exec_bt(state: &mut TermState, args: &[String], bus: &mut impl TermBus) {
    let sub = args.first().map(String::as_str).unwrap_or("status");
    match sub {
        "status" => match bus.call(&svc_req("net", "bt_status", Vec::new())) {
            Ok(resp) if resp.status.is_ok() => {
                let p = &resp.payload;
                let en = p.get("enabled").and_then(Value::as_bool).unwrap_or(false);
                let backend = p
                    .get("backend")
                    .and_then(Value::as_str)
                    .unwrap_or("hci-standby");
                let addr = p
                    .get("controller_addr")
                    .and_then(Value::as_str)
                    .unwrap_or("00:00:00:00:00:00");
                let audio = p
                    .get("audio_profile")
                    .and_then(Value::as_str)
                    .unwrap_or("standby");
                let paired = p
                    .get("paired_addr")
                    .and_then(Value::as_str)
                    .unwrap_or("none");
                let name = p
                    .get("paired_name")
                    .and_then(Value::as_str)
                    .unwrap_or("none");
                state.push_ansi_line(format!(
                    "\x1b[1;36mBluetooth\x1b[0m: enabled={} backend={backend} addr={addr} audio={audio}",
                    u8::from(en)
                ));
                state.push_line(&format!("  paired={paired} name={name}"));
            }
            Ok(resp) => {
                let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
                state.push_line(&format!("bt: {}", call_error_detail(&resp, err)));
            }
            Err(err) => state.push_line(&format!("bt: {err}")),
        },
        "scan" => match bus.call(&svc_req("net", "bt_scan", Vec::new())) {
            Ok(resp) if resp.status.is_ok() => {
                let count = resp
                    .payload
                    .get("count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                state.push_ansi_line(format!(
                    "\x1b[1;36mBluetooth scan\x1b[0m: {count} device(s)"
                ));
                if let Some(Value::List(devs)) = resp.payload.get("devices") {
                    for d in devs.iter().take(20) {
                        let addr = d.get("addr").and_then(Value::as_str).unwrap_or("?");
                        let name = d.get("name").and_then(Value::as_str).unwrap_or("unknown");
                        let rssi = d.get("rssi_dbm").and_then(Value::as_str).unwrap_or("0");
                        let cls = d.get("class").and_then(Value::as_str).unwrap_or("unknown");
                        state.push_line(&format!("  {addr}  {name:<18} {rssi:>4} dBm  {cls}"));
                    }
                }
            }
            Ok(resp) => {
                let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
                state.push_line(&format!("bt scan: {}", call_error_detail(&resp, err)));
            }
            Err(err) => state.push_line(&format!("bt scan: {err}")),
        },
        "pair" => {
            let Some(addr) = args.get(1) else {
                state.push_line("usage: bt pair <AA:BB:CC:DD:EE:FF> [name]");
                return;
            };
            let mut call_args = vec![(String::from("addr"), Value::Str(addr.clone()))];
            if let Some(name) = args.get(2) {
                call_args.push((String::from("name"), Value::Str(name.clone())));
            }
            match bus.call(&svc_req("net", "bt_pair", call_args)) {
                Ok(resp) if resp.status.is_ok() => {
                    let paired = resp
                        .payload
                        .get("paired_addr")
                        .and_then(Value::as_str)
                        .unwrap_or(addr.as_str());
                    let profile = resp
                        .payload
                        .get("audio_profile")
                        .and_then(Value::as_str)
                        .unwrap_or("standby");
                    state.push_ansi_line(format!(
                        "\x1b[92mbt paired\x1b[0m addr={paired} audio={profile}"
                    ));
                }
                Ok(resp) => {
                    let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
                    state.push_line(&format!("bt pair: {}", call_error_detail(&resp, err)));
                }
                Err(err) => state.push_line(&format!("bt pair: {err}")),
            }
        }
        "disconnect" => match bus.call(&svc_req("net", "bt_disconnect", Vec::new())) {
            Ok(resp) if resp.status.is_ok() => state.push_line("bt disconnected"),
            Ok(resp) => {
                let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
                state.push_line(&format!("bt disconnect: {}", call_error_detail(&resp, err)));
            }
            Err(err) => state.push_line(&format!("bt disconnect: {err}")),
        },
        _ => state.push_line("usage: bt <status|scan|pair <addr> [name]|disconnect>"),
    }
}

/// Executes `audio [info|volume <0..100>|mute <on|off>|tone [hz] [ms]]` via `service:audio`.
pub(super) fn exec_audio(state: &mut TermState, args: &[String], bus: &mut impl TermBus) {
    let sub = args.first().map(String::as_str).unwrap_or("info");
    match sub {
        "info" | "status" => match bus.call(&svc_req("audio", "info", Vec::new())) {
            Ok(resp) if resp.status.is_ok() => {
                let p = &resp.payload;
                let vol = p.get("volume").and_then(Value::as_u64).unwrap_or(0);
                let muted = p.get("muted").and_then(Value::as_bool).unwrap_or(false);
                let rate = p
                    .get("sample_rate")
                    .and_then(Value::as_u64)
                    .unwrap_or(48_000);
                let ch = p.get("channels").and_then(Value::as_u64).unwrap_or(2);
                let streams = p.get("streams").and_then(Value::as_u64).unwrap_or(0);
                state.push_line(&format!(
                    "audio: volume={vol}% muted={} rate={rate}Hz ch={ch} streams={streams}",
                    if muted { "yes" } else { "no" }
                ));
            }
            Ok(resp) => {
                let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
                state.push_line(&format!("audio: {}", call_error_detail(&resp, err)));
            }
            Err(err) => state.push_line(&format!("audio: {err}")),
        },
        "volume" | "vol" => {
            let call_args = if let Some(raw) = args.get(1) {
                let Ok(pct) = raw.parse::<u64>() else {
                    state.push_line("usage: audio volume [0..100]");
                    return;
                };
                vec![(String::from("percent"), Value::U64(pct.min(100)))]
            } else {
                Vec::new()
            };
            match bus.call(&svc_req("audio", "volume", call_args)) {
                Ok(resp) if resp.status.is_ok() => {
                    let vol = resp
                        .payload
                        .get("volume")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    state.push_line(&format!("audio volume={vol}%"));
                }
                Ok(resp) => {
                    let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
                    state.push_line(&format!("audio volume: {}", call_error_detail(&resp, err)));
                }
                Err(err) => state.push_line(&format!("audio volume: {err}")),
            }
        }
        "mute" => {
            let muted = match args.get(1).map(String::as_str) {
                Some("on" | "1" | "true") => true,
                Some("off" | "0" | "false") => false,
                _ => {
                    state.push_line("usage: audio mute <on|off>");
                    return;
                }
            };
            match bus.call(&svc_req(
                "audio",
                "mute",
                vec![(String::from("muted"), Value::Bool(muted))],
            )) {
                Ok(resp) if resp.status.is_ok() => {
                    state.push_line(&format!("audio muted={}", if muted { "on" } else { "off" }));
                }
                Ok(resp) => {
                    let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
                    state.push_line(&format!("audio mute: {}", call_error_detail(&resp, err)));
                }
                Err(err) => state.push_line(&format!("audio mute: {err}")),
            }
        }
        "tone" => {
            let hz = args
                .get(1)
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(440);
            let ms = args
                .get(2)
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(200);
            match bus.call(&svc_req(
                "audio",
                "tone",
                vec![
                    (String::from("freq_hz"), Value::U64(hz)),
                    (String::from("duration_ms"), Value::U64(ms)),
                ],
            )) {
                Ok(resp) if resp.status.is_ok() => {
                    state.push_line(&format!("audio tone {hz}Hz {ms}ms played"));
                }
                Ok(resp) => {
                    let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
                    state.push_line(&format!("audio tone: {}", call_error_detail(&resp, err)));
                }
                Err(err) => state.push_line(&format!("audio tone: {err}")),
            }
        }
        _ => state.push_line("usage: audio <info|volume [0..100]|mute <on|off>|tone [hz] [ms]>"),
    }
}

/// Executes `ota [status|check <url>]` via `service:pkg`.
pub(super) fn exec_ota(state: &mut TermState, args: &[String], bus: &mut impl TermBus) {
    let sub = args.first().map(String::as_str).unwrap_or("status");
    match sub {
        "status" | "slots" => match bus.call(&svc_req("pkg", "slots", Vec::new())) {
            Ok(resp) if resp.status.is_ok() => {
                let active = resp
                    .payload
                    .get("active_slot")
                    .and_then(Value::as_str)
                    .unwrap_or("A");
                let a = resp
                    .payload
                    .get("slot_a_version")
                    .and_then(Value::as_str)
                    .unwrap_or("-");
                let b = resp
                    .payload
                    .get("slot_b_version")
                    .and_then(Value::as_str)
                    .unwrap_or("-");
                state.push_ansi_line(format!(
                    "\x1b[1;36mOTA A/B\x1b[0m: active={active}  slot_a={a}  slot_b={b}"
                ));
            }
            Ok(resp) => {
                let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
                state.push_line(&format!("ota status: {}", call_error_detail(&resp, err)));
            }
            Err(err) => state.push_line(&format!("ota status: {err}")),
        },
        "check" => {
            let Some(raw_url) = args.get(1) else {
                state.push_line("usage: ota check <https://host[:port]/index.sig>");
                return;
            };
            let stripped = raw_url
                .strip_prefix("https://")
                .or_else(|| raw_url.strip_prefix("http://"))
                .unwrap_or(raw_url);
            let (host_port, path) = stripped.find('/').map_or((stripped, "/index.sig"), |i| {
                (&stripped[..i], &stripped[i..])
            });
            let (host, port) = host_port
                .rsplit_once(':')
                .and_then(|(h, p)| p.parse::<u64>().ok().map(|pn| (h, pn)))
                .unwrap_or((host_port, 443));
            let req = svc_req(
                "pkg",
                "check_update",
                vec![
                    (String::from("host"), Value::Str(String::from(host))),
                    (String::from("port"), Value::U64(port)),
                    (String::from("index_path"), Value::Str(String::from(path))),
                ],
            );
            match bus.call(&req) {
                Ok(resp) if resp.status.is_ok() => {
                    let avail = resp
                        .payload
                        .get("update_available")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let cur = resp
                        .payload
                        .get("current_version")
                        .and_then(Value::as_str)
                        .unwrap_or("-");
                    let next = resp
                        .payload
                        .get("available_version")
                        .and_then(Value::as_str)
                        .unwrap_or("-");
                    state.push_line(&format!(
                        "ota check: update_available={} current={cur} available={next}",
                        u8::from(avail)
                    ));
                }
                Ok(resp) => {
                    let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
                    state.push_line(&format!("ota check: {}", call_error_detail(&resp, err)));
                }
                Err(err) => state.push_line(&format!("ota check: {err}")),
            }
        }
        _ => state.push_line("usage: ota <status|check <https://host/index.sig>>"),
    }
}

/// Executes `eject [/mnt/usb]` to safely flush and unmount removable USB storage.
pub(super) fn exec_eject(state: &mut TermState, bus: &mut impl TermBus) {
    match bus.call(&svc_req("sys", "eject_usb", Vec::new())) {
        Ok(resp) if resp.status.is_ok() => state.push_line("USB drive safely ejected"),
        Ok(resp) => {
            let err = resp.status.err().unwrap_or(rustic_sdk::rbus::RBusError::Io);
            state.push_line(&format!("eject: {}", call_error_detail(&resp, err)));
        }
        Err(err) => state.push_line(&format!("eject: {err}")),
    }
}

/// Computes the longest common prefix across a non-empty slice of candidate strings.
pub(super) fn longest_common_prefix<'a>(items: &[&'a str]) -> &'a str {
    let Some(&first) = items.first() else {
        return "";
    };
    let mut end = first.len();
    for item in &items[1..] {
        let mut common = 0usize;
        for (a, b) in first.chars().zip(item.chars()) {
            if a != b {
                break;
            }
            common += a.len_utf8();
        }
        end = end.min(common);
    }
    &first[..end]
}

/// Handles additional pipeline filters (`sort`, `uniq`) and enhanced `grep` flags (`-i`, `-v`, `-n`, `-c`).
pub(super) fn apply_extra_pipe_filter(
    cmd: &str,
    args: &[String],
    mut lines: Vec<String>,
) -> Option<Vec<String>> {
    match cmd {
        "grep" => {
            let mut ci = false;
            let mut invert = false;
            let mut show_num = false;
            let mut count_only = false;
            let mut pat: Option<&str> = None;
            for a in args {
                if let Some(flags) = a.strip_prefix('-') {
                    if flags.contains('i') {
                        ci = true;
                    }
                    if flags.contains('v') {
                        invert = true;
                    }
                    if flags.contains('n') {
                        show_num = true;
                    }
                    if flags.contains('c') {
                        count_only = true;
                    }
                } else if pat.is_none() {
                    pat = Some(a.as_str());
                }
            }
            let Some(pat) = pat else {
                return Some(lines);
            };
            let mut out = Vec::new();
            for (idx, line) in lines.into_iter().enumerate() {
                let raw_match = if ci {
                    fs_cmds::contains_ascii_ci(&line, pat)
                } else {
                    line.contains(pat)
                };
                if raw_match != invert {
                    if show_num && !count_only {
                        out.push(format!("{}:{line}", idx + 1));
                    } else {
                        out.push(line);
                    }
                }
            }
            if count_only {
                return Some(vec![format!("{}", out.len())]);
            }
            Some(out)
        }
        "sort" => {
            let reverse = args.iter().any(|a| a.starts_with('-') && a.contains('r'));
            let unique = args.iter().any(|a| a.starts_with('-') && a.contains('u'));
            lines.sort();
            if reverse {
                lines.reverse();
            }
            if unique {
                lines.dedup();
            }
            Some(lines)
        }
        "uniq" => {
            lines.dedup();
            Some(lines)
        }
        _ => None,
    }
}

/// Strips ANSI CSI/OSC escape sequences to yield plain UTF-8 text for semantic nodes.
pub fn strip_ansi(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}

/// Encodes a compositor `"key"` string into raw VT100/ANSI input bytes for a Ring-3 PTY slave.
pub fn encode_key_for_pty(arg: &str) -> Option<Vec<u8>> {
    match arg {
        "Enter" => Some(vec![b'\r']),
        "Backspace" => Some(vec![0x7F]),
        "Tab" => Some(vec![b'\t']),
        "Escape" => Some(vec![0x1B]),
        "Up" => Some(b"\x1b[A".to_vec()),
        "Down" => Some(b"\x1b[B".to_vec()),
        "Right" => Some(b"\x1b[C".to_vec()),
        "Left" => Some(b"\x1b[D".to_vec()),
        "Home" => Some(b"\x1b[H".to_vec()),
        "End" => Some(b"\x1b[F".to_vec()),
        "Delete" => Some(b"\x1b[3~".to_vec()),
        other => {
            let mut chars = other.chars();
            if let (Some(ch), None) = (chars.next(), chars.next())
                && !ch.is_control()
            {
                let mut buf = [0u8; 4];
                return Some(ch.encode_utf8(&mut buf).as_bytes().to_vec());
            }
            None
        }
    }
}

/// Encodes a compositor `"shortcut"` string (`"ctrl+s"`, `"ctrl+q"`, ...) into its ASCII control byte.
pub fn encode_shortcut_for_pty(arg: &str) -> Option<u8> {
    match arg {
        "ctrl+a" => Some(0x01),
        "ctrl+d" => Some(0x04),
        "ctrl+e" => Some(0x05),
        "ctrl+f" => Some(0x06),
        "ctrl+g" => Some(0x07),
        "ctrl+l" => Some(0x0C),
        "ctrl+n" => Some(0x0E),
        "ctrl+q" => Some(0x11),
        "ctrl+r" => Some(0x12),
        "ctrl+s" => Some(0x13),
        "ctrl+t" => Some(0x14),
        "ctrl+u" => Some(0x15),
        "ctrl+w" => Some(0x17),
        "ctrl+z" => Some(0x1A),
        _ => None,
    }
}

pub(super) fn tokenize_kv_args(raw: &str) -> Result<Vec<String>, &'static str> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut started = false;
    for ch in raw.chars() {
        if in_quotes {
            if ch == '"' {
                in_quotes = false;
            } else {
                current.push(ch);
            }
        } else if ch == '"' {
            in_quotes = true;
            started = true;
        } else if ch.is_ascii_whitespace() {
            if started {
                tokens.push(core::mem::take(&mut current));
                started = false;
            }
        } else {
            current.push(ch);
            started = true;
        }
    }
    if in_quotes {
        return Err("unterminated_quote");
    }
    if started {
        tokens.push(current);
    }
    Ok(tokens)
}

pub(super) fn parse_size_arg(arg: &str) -> Option<(u32, u32)> {
    let (w_str, h_str) = arg.trim().split_once('x')?;
    let w = w_str.parse::<u32>().ok()?;
    let h = h_str.parse::<u32>().ok()?;
    if w < 32 || h < 32 {
        return None;
    }
    Some((w, h))
}
