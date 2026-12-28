// SPDX-License-Identifier: Apache-2.0
//! M105/M107 shell compatibility commands over `RBus` (`service:apps`):
//! - `wine [status|prefixes|list|reset <prefix>|[run] <path.exe|path.msi> [--prefix <name>]]`
//! - `macos|darling [status|prefixes|list|reset <prefix>|[run] <path.app|path.dmg|path.pkg|mach-o> [--prefix <name>]]`

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{CallRequest, Value};

use crate::{m4_cmds::call_error_detail, rbus_cmds::ShellRBus};

const MAX_WINE_PREFIX_LEN: usize = 48;
const MAX_EXEC_PATH_BYTES: usize = 512;

const WINE_USAGE: &str = "usage: wine [status | prefixes | list | reset <prefix> | [run] <path.exe|path.msi> [--prefix <name>]]";
const MACOS_USAGE: &str = "usage: macos [status | prefixes | list | reset <prefix> | [run] <path.app|path.dmg|path.pkg|mach-o> [--prefix <name>]]";

/// Appends the `wine` command summary to shell `help` output.
pub(crate) fn write_wine_help_line(out: &mut Vec<u8>) {
    out.extend_from_slice(
        b"  wine [status|prefixes|reset <pfx>|run <exe>]     Manage Windows/Wine App-Domain & prefixes\n",
    );
}

/// Appends the `macos` / `darling` command summary to shell `help` output.
pub(crate) fn write_macos_help_line(out: &mut Vec<u8>) {
    out.extend_from_slice(
        b"  macos [status|prefixes|list|reset <pfx>|run]     Manage macOS/Darling App-Domain (alias: darling)\n",
    );
}

fn call_apps(
    rbus: &mut impl ShellRBus,
    action: &str,
    args: Vec<(String, Value)>,
    label: &str,
) -> Result<Value, String> {
    let req = CallRequest {
        service: String::from("apps"),
        action: String::from(action),
        resource: String::from("service:apps"),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    };
    let resp = rbus.call(&req).map_err(|e| format!("{label}: {e}"))?;
    match resp.status {
        Ok(()) => Ok(resp.payload),
        Err(err) => Err(format!("{label}: {}", call_error_detail(&resp, err))),
    }
}

fn p_bool(p: &Value, key: &str) -> bool {
    p.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn p_u64(p: &Value, key: &str) -> u64 {
    p.get(key).and_then(Value::as_u64).unwrap_or(0)
}

fn p_str<'a>(p: &'a Value, key: &str, fallback: &'a str) -> &'a str {
    p.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback)
}

/// Validates an isolated Wine prefix name (`[a-zA-Z0-9._-]{1,48}`, no leading `.`, `..`, or `/`).
pub(crate) fn validate_wine_prefix(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_WINE_PREFIX_LEN
        && bytes[0] != b'.'
        && !raw.contains("..")
        && !raw.contains('/')
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validates a Windows executable/installer path (`.exe` or `.msi`, safe CLI chars, no `..`).
pub(crate) fn validate_win_exec_path(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > MAX_EXEC_PATH_BYTES || raw.contains("..") {
        return false;
    }
    if raw.bytes().any(|b| {
        b < 0x20
            || b == 0x7f
            || matches!(
                b,
                b';' | b'|' | b'&' | b'`' | b'$' | b'<' | b'>' | b'(' | b')'
            )
    }) {
        return false;
    }
    let fname = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    if fname.len() <= 4 {
        return false;
    }
    let ext = &fname[fname.len() - 4..];
    ext.eq_ignore_ascii_case(".exe") || ext.eq_ignore_ascii_case(".msi")
}

/// Derives a clean isolated Wine prefix identifier from a `.exe`/`.msi` path.
pub(crate) fn derive_prefix_from_path(path: &str) -> Option<String> {
    let fname = path.rsplit(['/', '\\']).next().unwrap_or(path);
    if fname.len() <= 4 {
        return None;
    }
    let stem = &fname[..fname.len() - 4];
    let mut out = String::new();
    for ch in stem.chars() {
        if out.len() >= MAX_WINE_PREFIX_LEN {
            break;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let cleaned = out
        .trim_start_matches(['.', '-'])
        .trim_end_matches('-')
        .replace("..", "-");
    if validate_wine_prefix(&cleaned) {
        Some(cleaned)
    } else {
        None
    }
}

fn format_prefix_rows(prefixes_tsv: &str, out: &mut Vec<u8>) {
    let rows: Vec<&str> = prefixes_tsv
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if rows.is_empty() {
        out.extend_from_slice(b"  (none)\n");
        return;
    }
    for row in rows {
        let cols: Vec<&str> = row.split('\t').collect();
        let prefix = cols.first().copied().unwrap_or("").trim();
        if prefix.is_empty() {
            continue;
        }
        let runtime = cols
            .get(1)
            .copied()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("wine");
        let dxvk = cols
            .get(2)
            .copied()
            .is_some_and(|v| matches!(v.trim(), "1" | "true"));
        let exes = cols.get(3).copied().map(str::trim).unwrap_or("0");
        let status = cols
            .get(4)
            .copied()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("ready");
        let line = format!(
            "  /var/apps/wine/{prefix} runtime={runtime} dxvk={} exes={exes} status={status}\n",
            u8::from(dxvk),
        );
        out.extend_from_slice(line.as_bytes());
    }
}

fn parse_run_args<'a>(
    rest: &'a [String],
    usage: &str,
) -> Result<(&'a str, Option<&'a str>), String> {
    let mut path: Option<&str> = None;
    let mut prefix: Option<&str> = None;
    let mut idx = 0usize;
    while idx < rest.len() {
        let tok = rest[idx].as_str();
        if tok == "--prefix" {
            idx += 1;
            let Some(val) = rest.get(idx).map(String::as_str) else {
                return Err(String::from(usage));
            };
            if prefix.is_some() {
                return Err(String::from(usage));
            }
            prefix = Some(val);
        } else if path.is_none() {
            path = Some(tok);
        } else {
            return Err(String::from(usage));
        }
        idx += 1;
    }
    let Some(exec_path) = path else {
        return Err(String::from(usage));
    };
    Ok((exec_path, prefix))
}

fn run_wine_exec(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let (exec_path, opt_prefix) = parse_run_args(rest, WINE_USAGE)?;
    if !validate_win_exec_path(exec_path) {
        return Err(format!(
            "wine: invalid executable path '{exec_path}' (expected safe .exe or .msi path)"
        ));
    }
    let prefix = match opt_prefix {
        Some(pfx) => {
            if !validate_wine_prefix(pfx) {
                return Err(format!(
                    "wine: invalid prefix '{pfx}' (allowed: [a-zA-Z0-9._-]{{1,48}}, no leading '.' or '..')"
                ));
            }
            String::from(pfx)
        }
        None => derive_prefix_from_path(exec_path).ok_or_else(|| {
            format!("wine: could not derive a valid Wine prefix from '{exec_path}'")
        })?,
    };

    // Best-effort status check so we can emit an actionable offline-bundle hint if missing.
    let bundle_missing = call_apps(rbus, "status", Vec::new(), "wine status")
        .ok()
        .is_some_and(|st| !p_bool(&st, "win_bundle_present"));

    let resp = call_apps(
        rbus,
        "launch",
        vec![
            (String::from("app_id"), Value::Str(prefix.clone())),
            (String::from("domain"), Value::Str(String::from("windows"))),
            (String::from("args"), Value::Str(String::from(exec_path))),
            (String::from("prefix"), Value::Str(prefix.clone())),
        ],
        "wine run",
    )?;
    let req_id = p_u64(&resp, "request_id");
    let dom = p_str(&resp, "domain", "windows");
    let actual_pfx = p_str(&resp, "prefix", &prefix);
    out.extend_from_slice(
        format!(
            "wine launch queued request_id={req_id} app_id={prefix} domain={dom} prefix={actual_pfx} path={exec_path}\n"
        )
        .as_bytes(),
    );
    if bundle_missing {
        out.extend_from_slice(
            b"hint: Windows App-Domain bundle is not present (win_bundle_present=0); install the Wine/Windows bundle to execute .exe/.msi apps.\n",
        );
    }
    Ok(())
}

/// Executes `wine [status | prefixes | list | reset <prefix> | [run] <path.exe|path.msi> [--prefix <name>]]`.
pub(crate) fn cmd_wine(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !rbus.available() {
        return Err(String::from("error: rbus service unavailable"));
    }
    let first = args.first().map(String::as_str);
    match first {
        None | Some("status") => {
            if args.len() > 1 {
                return Err(String::from(WINE_USAGE));
            }
            let st = call_apps(rbus, "status", Vec::new(), "wine status")?;
            let pf = call_apps(rbus, "wine_prefixes", Vec::new(), "wine prefixes")?;
            let win_running = p_bool(&st, "windows_running") || p_bool(&pf, "windows_running");
            let win_bundle = p_bool(&st, "win_bundle_present") || p_bool(&pf, "win_bundle_present");
            let dxvk = p_bool(&st, "dxvk_enabled") || p_bool(&pf, "dxvk_enabled");
            let runtime = p_str(&st, "wine_runtime", p_str(&pf, "wine_runtime", "none"));
            let prefixes_tsv = pf.get("prefixes").and_then(Value::as_str).unwrap_or("");
            let pfx_count = p_u64(&st, "wine_prefix_count").max(p_u64(&pf, "count"));
            out.extend_from_slice(
                format!(
                    "wine windows={} enabled={} bundle={} wine_avail={} runtime={} dxvk={} prefixes={}\n",
                    if win_running { "running" } else { "stopped" },
                    u8::from(p_bool(&st, "windows_enabled")),
                    u8::from(win_bundle),
                    u8::from(p_bool(&st, "wine_available")),
                    runtime,
                    u8::from(dxvk),
                    pfx_count,
                )
                .as_bytes(),
            );
            format_prefix_rows(prefixes_tsv, out);
            if !win_bundle {
                out.extend_from_slice(
                    b"hint: Windows App-Domain bundle is not present (win_bundle_present=0); install the Wine/Windows bundle to run .exe/.msi apps.\n",
                );
            }
            Ok(())
        }
        Some("prefixes" | "list") => {
            if args.len() > 1 {
                return Err(String::from(WINE_USAGE));
            }
            let pf = call_apps(rbus, "wine_prefixes", Vec::new(), "wine prefixes")?;
            let prefixes_tsv = pf.get("prefixes").and_then(Value::as_str).unwrap_or("");
            let rows_len = prefixes_tsv
                .lines()
                .filter(|l| !l.trim().is_empty())
                .count() as u64;
            let count = p_u64(&pf, "count").max(rows_len);
            let runtime = p_str(&pf, "wine_runtime", "none");
            out.extend_from_slice(
                format!(
                    "wine prefixes ({count}, runtime={runtime}, dxvk={}, running={}):\n",
                    u8::from(p_bool(&pf, "dxvk_enabled")),
                    u8::from(p_bool(&pf, "windows_running")),
                )
                .as_bytes(),
            );
            format_prefix_rows(prefixes_tsv, out);
            Ok(())
        }
        Some("reset") => {
            if args.len() != 2 {
                return Err(String::from(WINE_USAGE));
            }
            let prefix = args[1].as_str();
            if !validate_wine_prefix(prefix) {
                return Err(format!(
                    "wine reset: invalid prefix '{prefix}' (allowed: [a-zA-Z0-9._-]{{1,48}}, no leading '.' or '..')"
                ));
            }
            let resp = call_apps(
                rbus,
                "wine_reset_prefix",
                vec![(String::from("prefix"), Value::Str(String::from(prefix)))],
                "wine reset",
            )?;
            let req_id = p_u64(&resp, "request_id");
            let actual = p_str(&resp, "prefix", prefix);
            out.extend_from_slice(
                format!(
                    "wine reset queued request_id={req_id} prefix={actual} path=/var/apps/wine/{actual}\n"
                )
                .as_bytes(),
            );
            Ok(())
        }
        Some("run") => run_wine_exec(&args[1..], rbus, out),
        Some(tok)
            if tok.contains('/')
                || tok.contains('\\')
                || tok.contains('.')
                || tok == "--prefix" =>
        {
            run_wine_exec(args, rbus, out)
        }
        Some(_) => Err(String::from(WINE_USAGE)),
    }
}

/// Validates an isolated macOS/Darling prefix name (`[a-zA-Z0-9._-]{1,48}`, no leading `.`, `..`, `/`).
pub(crate) fn validate_mac_prefix(raw: &str) -> bool {
    validate_wine_prefix(raw)
}

fn has_unsafe_cli_byte(raw: &str) -> bool {
    raw.bytes().any(|b| {
        b < 0x20
            || b == 0x7f
            || matches!(
                b,
                b';' | b'|' | b'&' | b'`' | b'$' | b'<' | b'>' | b'(' | b')'
            )
    })
}

fn strip_app_trailing_slash(raw: &str) -> &str {
    raw.strip_suffix('/')
        .filter(|s| s.len() > 4 && s[s.len() - 4..].eq_ignore_ascii_case(".app"))
        .unwrap_or(raw)
}

/// Validates a macOS executable/bundle/installer path (`.app`, `.dmg`, `.pkg`, or absolute
/// `/home/...` / `/work/...` Mach-O binary; no control chars, shell metachars, `..`, or `> 512` B).
pub(crate) fn validate_mac_exec_path(raw: &str) -> bool {
    if raw.is_empty()
        || raw.len() > MAX_EXEC_PATH_BYTES
        || raw.contains("..")
        || raw.contains('\\')
        || has_unsafe_cli_byte(raw)
    {
        return false;
    }
    let trimmed = strip_app_trailing_slash(raw);
    let fname = trimmed.rsplit('/').next().unwrap_or(trimmed);
    if fname.is_empty() || fname.starts_with('.') {
        return false;
    }
    let is_mac_artifact = fname.len() > 4 && {
        let ext = &fname[fname.len() - 4..];
        ext.eq_ignore_ascii_case(".app")
            || ext.eq_ignore_ascii_case(".dmg")
            || ext.eq_ignore_ascii_case(".pkg")
    };
    if is_mac_artifact {
        return true;
    }
    (trimmed.starts_with("/home/") || trimmed.starts_with("/work/")) && !fname.ends_with('.')
}

/// Derives a clean isolated macOS/Darling prefix name from a `.app`/`.dmg`/`.pkg`/Mach-O path.
pub(crate) fn derive_mac_prefix_from_path(path: &str) -> Option<String> {
    let trimmed = strip_app_trailing_slash(path);
    let fname = trimmed.rsplit('/').next().unwrap_or(trimmed);
    if fname.is_empty() {
        return None;
    }
    let stem = if fname.len() > 4 && {
        let ext = &fname[fname.len() - 4..];
        ext.eq_ignore_ascii_case(".app")
            || ext.eq_ignore_ascii_case(".dmg")
            || ext.eq_ignore_ascii_case(".pkg")
    } {
        &fname[..fname.len() - 4]
    } else {
        fname
    };
    let mut out = String::new();
    for ch in stem.chars() {
        if out.len() >= MAX_WINE_PREFIX_LEN {
            break;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let cleaned = out
        .trim_start_matches(['.', '-'])
        .trim_end_matches('-')
        .replace("..", "-");
    if validate_mac_prefix(&cleaned) {
        Some(cleaned)
    } else {
        None
    }
}

fn format_mac_prefix_rows(prefixes_tsv: &str, out: &mut Vec<u8>) {
    let rows: Vec<&str> = prefixes_tsv
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if rows.is_empty() {
        out.extend_from_slice(b"  (none)\n");
        return;
    }
    for row in rows {
        let cols: Vec<&str> = row.split('\t').collect();
        let prefix = cols.first().copied().unwrap_or("").trim();
        if prefix.is_empty() {
            continue;
        }
        let runtime = cols
            .get(1)
            .copied()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("darling");
        let gui = cols
            .get(2)
            .copied()
            .is_some_and(|v| matches!(v.trim(), "1" | "true"));
        let apps = cols.get(3).copied().map(str::trim).unwrap_or("0");
        let status = cols
            .get(4)
            .copied()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("ready");
        let line = format!(
            "  /var/apps/mac/{prefix} runtime={runtime} gui={} apps={apps} status={status}\n",
            u8::from(gui),
        );
        out.extend_from_slice(line.as_bytes());
    }
}

fn format_mac_app_rows(apps_tsv: &str, out: &mut Vec<u8>) {
    let rows: Vec<&str> = apps_tsv
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if rows.is_empty() {
        out.extend_from_slice(b"  (none)\n");
        return;
    }
    for row in rows {
        let c: Vec<&str> = row.split('\t').collect();
        let (id, name, exec, dom) = (
            c.first().copied().unwrap_or("").trim(),
            c.get(1).copied().unwrap_or("").trim(),
            c.get(2).copied().unwrap_or("").trim(),
            c.get(3).copied().unwrap_or("macos").trim(),
        );
        if id.is_empty() {
            continue;
        }
        out.extend_from_slice(format!("  {id} [{dom}] {name} ({exec})\n").as_bytes());
    }
}

fn run_macos_exec(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let (exec_path, opt_prefix) = parse_run_args(rest, MACOS_USAGE)?;
    if !validate_mac_exec_path(exec_path) {
        return Err(format!(
            "macos: invalid path '{exec_path}' (expected safe .app/.dmg/.pkg or /home|/work Mach-O binary)"
        ));
    }
    let prefix = match opt_prefix {
        Some(pfx) => {
            if !validate_mac_prefix(pfx) {
                return Err(format!(
                    "macos: invalid prefix '{pfx}' (allowed: [a-zA-Z0-9._-]{{1,48}}, no leading '.' or '..')"
                ));
            }
            String::from(pfx)
        }
        None => derive_mac_prefix_from_path(exec_path).ok_or_else(|| {
            format!("macos: could not derive a valid Darling prefix from '{exec_path}'")
        })?,
    };

    let bundle_missing = call_apps(rbus, "status", Vec::new(), "macos status")
        .ok()
        .is_some_and(|st| !p_bool(&st, "mac_bundle_present"));

    let resp = call_apps(
        rbus,
        "launch",
        vec![
            (String::from("app_id"), Value::Str(prefix.clone())),
            (String::from("domain"), Value::Str(String::from("macos"))),
            (String::from("args"), Value::Str(String::from(exec_path))),
            (String::from("prefix"), Value::Str(prefix.clone())),
        ],
        "macos run",
    )?;
    let req_id = p_u64(&resp, "request_id");
    let dom = p_str(&resp, "domain", "macos");
    let actual_pfx = p_str(&resp, "prefix", &prefix);
    out.extend_from_slice(
        format!(
            "macos launch queued request_id={req_id} app_id={prefix} domain={dom} prefix={actual_pfx} path={exec_path}\n"
        )
        .as_bytes(),
    );
    if bundle_missing {
        out.extend_from_slice(
            b"hint: macOS App-Domain bundle is not present (mac_bundle_present=0); install the Darling/macOS bundle to run x86-64 Mach-O/.app/.dmg/.pkg apps.\n",
        );
    }
    Ok(())
}

/// Executes `macos|darling [status | prefixes | list | reset <prefix> | [run] <path.app|path.dmg|path.pkg|mach-o> [--prefix <name>]]`.
pub(crate) fn cmd_macos(
    args: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !rbus.available() {
        return Err(String::from("error: rbus service unavailable"));
    }
    let first = args.first().map(String::as_str);
    match first {
        None | Some("status") => {
            if args.len() > 1 {
                return Err(String::from(MACOS_USAGE));
            }
            let st = call_apps(rbus, "status", Vec::new(), "macos status")?;
            let running = p_bool(&st, "macos_running");
            let enabled = p_bool(&st, "macos_enabled");
            let bundle = p_bool(&st, "mac_bundle_present");
            let runtime = p_str(&st, "mac_runtime", "none");
            let gui_ready = p_bool(&st, "mac_gui_ready");
            let pfx_count = p_u64(&st, "mac_prefix_count");
            out.extend_from_slice(
                format!(
                    "macos macos_running={} macos_enabled={} mac_bundle_present={} mac_runtime={} mac_gui_ready={} mac_prefix_count={}\n\
                     scope: arch=x86_64-macho (arm64/Metal unsupported)\n",
                    u8::from(running),
                    u8::from(enabled),
                    u8::from(bundle),
                    runtime,
                    u8::from(gui_ready),
                    pfx_count,
                )
                .as_bytes(),
            );
            if !bundle {
                out.extend_from_slice(
                    b"hint: macOS App-Domain bundle is not present (mac_bundle_present=0); install the Darling/macOS bundle to run x86-64 Mach-O/.app/.dmg/.pkg apps.\n",
                );
            }
            Ok(())
        }
        Some("prefixes") => {
            if args.len() > 1 {
                return Err(String::from(MACOS_USAGE));
            }
            let pf = call_apps(rbus, "mac_prefixes", Vec::new(), "macos prefixes")?;
            let prefixes_tsv = pf.get("prefixes").and_then(Value::as_str).unwrap_or("");
            let rows_len = prefixes_tsv
                .lines()
                .filter(|l| !l.trim().is_empty())
                .count() as u64;
            let count = p_u64(&pf, "count").max(rows_len);
            let runtime = p_str(&pf, "mac_runtime", "none");
            out.extend_from_slice(
                format!(
                    "macos prefixes ({count}, runtime={runtime}, gui={}, running={}):\n",
                    u8::from(p_bool(&pf, "mac_gui_ready")),
                    u8::from(p_bool(&pf, "macos_running")),
                )
                .as_bytes(),
            );
            format_mac_prefix_rows(prefixes_tsv, out);
            Ok(())
        }
        Some("list") => {
            if args.len() > 1 {
                return Err(String::from(MACOS_USAGE));
            }
            let resp = call_apps(
                rbus,
                "list",
                vec![(String::from("domain"), Value::Str(String::from("macos")))],
                "macos list",
            )?;
            let apps_tsv = resp.get("apps").and_then(Value::as_str).unwrap_or("");
            let rows_len = apps_tsv.lines().filter(|l| !l.trim().is_empty()).count() as u64;
            let count = p_u64(&resp, "count").max(rows_len);
            out.extend_from_slice(format!("macos apps ({count}):\n").as_bytes());
            format_mac_app_rows(apps_tsv, out);
            Ok(())
        }
        Some("reset") => {
            if args.len() != 2 {
                return Err(String::from(MACOS_USAGE));
            }
            let prefix = args[1].as_str();
            if !validate_mac_prefix(prefix) {
                return Err(format!(
                    "macos reset: invalid prefix '{prefix}' (allowed: [a-zA-Z0-9._-]{{1,48}}, no leading '.' or '..')"
                ));
            }
            let resp = call_apps(
                rbus,
                "mac_reset_prefix",
                vec![(String::from("prefix"), Value::Str(String::from(prefix)))],
                "macos reset",
            )?;
            let req_id = p_u64(&resp, "request_id");
            let actual = p_str(&resp, "prefix", prefix);
            out.extend_from_slice(
                format!(
                    "macos reset queued request_id={req_id} prefix={actual} path=/var/apps/mac/{actual}\n"
                )
                .as_bytes(),
            );
            Ok(())
        }
        Some("run") => run_macos_exec(&args[1..], rbus, out),
        Some(tok) if tok.contains('/') || tok.contains('.') || tok == "--prefix" => {
            run_macos_exec(args, rbus, out)
        }
        Some(_) => Err(String::from(MACOS_USAGE)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use rustic_sdk::rbus::{
        AuditEntry, CallResponse, GrantId, GrantIssuePayload, GrantRecord, RBusError, ServiceDesc,
        SubjectId,
    };

    struct MockWineBus {
        available: bool,
        windows_running: bool,
        windows_enabled: bool,
        win_bundle_present: bool,
        wine_available: bool,
        wine_runtime: String,
        dxvk_enabled: bool,
        prefixes_tsv: String,
        reset_calls: Vec<String>,
        launch_calls: Vec<(String, String, String, String)>,
    }

    impl Default for MockWineBus {
        fn default() -> Self {
            Self {
                available: true,
                windows_running: true,
                windows_enabled: true,
                win_bundle_present: true,
                wine_available: true,
                wine_runtime: String::from("wine-wow64"),
                dxvk_enabled: true,
                prefixes_tsv: String::from(
                    "notepadpp\twine-wow64\t1\t2\tready\n\
                     installer\tproton-ge\t0\t1\tready\n",
                ),
                reset_calls: Vec::new(),
                launch_calls: Vec::new(),
            }
        }
    }

    impl ShellRBus for MockWineBus {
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
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            assert_eq!(req.service, "apps");
            let payload = match req.action.as_str() {
                "status" => Value::Map(vec![
                    (
                        String::from("windows_running"),
                        Value::Bool(self.windows_running),
                    ),
                    (
                        String::from("windows_enabled"),
                        Value::Bool(self.windows_enabled),
                    ),
                    (
                        String::from("win_bundle_present"),
                        Value::Bool(self.win_bundle_present),
                    ),
                    (
                        String::from("wine_available"),
                        Value::Bool(self.wine_available),
                    ),
                    (
                        String::from("wine_runtime"),
                        Value::Str(self.wine_runtime.clone()),
                    ),
                    (String::from("dxvk_enabled"), Value::Bool(self.dxvk_enabled)),
                    (String::from("wine_prefix_count"), Value::U64(2)),
                ]),
                "wine_prefixes" => Value::Map(vec![
                    (String::from("count"), Value::U64(2)),
                    (
                        String::from("prefixes"),
                        Value::Str(self.prefixes_tsv.clone()),
                    ),
                    (
                        String::from("wine_runtime"),
                        Value::Str(self.wine_runtime.clone()),
                    ),
                    (String::from("dxvk_enabled"), Value::Bool(self.dxvk_enabled)),
                    (
                        String::from("win_bundle_present"),
                        Value::Bool(self.win_bundle_present),
                    ),
                    (
                        String::from("windows_running"),
                        Value::Bool(self.windows_running),
                    ),
                ]),
                "wine_reset_prefix" => {
                    let pfx = req.arg("prefix").and_then(Value::as_str).unwrap_or("");
                    self.reset_calls.push(String::from(pfx));
                    Value::Map(vec![
                        (String::from("ok"), Value::Bool(true)),
                        (String::from("queued"), Value::Bool(true)),
                        (
                            String::from("request_id"),
                            Value::U64(self.reset_calls.len() as u64),
                        ),
                        (String::from("prefix"), Value::Str(String::from(pfx))),
                    ])
                }
                "launch" => {
                    let app_id = req.arg("app_id").and_then(Value::as_str).unwrap_or("");
                    let domain = req.arg("domain").and_then(Value::as_str).unwrap_or("");
                    let args = req.arg("args").and_then(Value::as_str).unwrap_or("");
                    let prefix = req.arg("prefix").and_then(Value::as_str).unwrap_or("");
                    self.launch_calls.push((
                        String::from(app_id),
                        String::from(domain),
                        String::from(args),
                        String::from(prefix),
                    ));
                    Value::Map(vec![
                        (String::from("ok"), Value::Bool(true)),
                        (String::from("queued"), Value::Bool(true)),
                        (
                            String::from("request_id"),
                            Value::U64(self.launch_calls.len() as u64),
                        ),
                        (String::from("app_id"), Value::Str(String::from(app_id))),
                        (String::from("domain"), Value::Str(String::from(domain))),
                        (String::from("prefix"), Value::Str(String::from(prefix))),
                    ])
                }
                _ => Value::Null,
            };
            Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload,
                audit_seq: 1,
            })
        }
    }

    fn run_cmd(bus: &mut MockWineBus, line: &str) -> Result<String, String> {
        let args: Vec<String> = line.split_whitespace().map(String::from).collect();
        let mut out = Vec::new();
        cmd_wine(&args, bus, &mut out)?;
        Ok(String::from_utf8(out).unwrap())
    }

    #[test]
    fn wine_status_and_prefixes_report_runtime_and_isolated_paths() {
        let mut bus = MockWineBus::default();
        let st = run_cmd(&mut bus, "").unwrap();
        assert!(st.contains(
            "wine windows=running enabled=1 bundle=1 wine_avail=1 runtime=wine-wow64 dxvk=1 prefixes=2"
        ));
        assert!(
            st.contains("/var/apps/wine/notepadpp runtime=wine-wow64 dxvk=1 exes=2 status=ready")
        );
        assert!(
            st.contains("/var/apps/wine/installer runtime=proton-ge dxvk=0 exes=1 status=ready")
        );
        assert_eq!(run_cmd(&mut bus, "status").unwrap(), st);

        let pf = run_cmd(&mut bus, "prefixes").unwrap();
        assert!(pf.contains("wine prefixes (2, runtime=wine-wow64, dxvk=1, running=1):"));
        assert!(pf.contains("/var/apps/wine/notepadpp"));
        assert_eq!(run_cmd(&mut bus, "list").unwrap(), pf);

        let mut help = Vec::new();
        write_wine_help_line(&mut help);
        assert!(
            String::from_utf8(help)
                .unwrap()
                .contains("wine [status|prefixes|reset")
        );
    }

    #[test]
    fn wine_reset_run_shorthand_and_missing_bundle_hint() {
        let mut bus = MockWineBus::default();
        let rst = run_cmd(&mut bus, "reset notepadpp").unwrap();
        assert!(rst.contains(
            "wine reset queued request_id=1 prefix=notepadpp path=/var/apps/wine/notepadpp"
        ));
        assert_eq!(bus.reset_calls, vec![String::from("notepadpp")]);

        // Explicit `wine run <path.exe> --prefix custom`.
        let r1 = run_cmd(&mut bus, "run /home/user/app.exe --prefix custom").unwrap();
        assert!(r1.contains(
            "wine launch queued request_id=1 app_id=custom domain=windows prefix=custom path=/home/user/app.exe"
        ));
        assert!(!r1.contains("hint:"));
        assert_eq!(
            bus.launch_calls[0],
            (
                String::from("custom"),
                String::from("windows"),
                String::from("/home/user/app.exe"),
                String::from("custom"),
            )
        );

        // Shorthand `wine /home/user/setup.msi` derives prefix "setup" and prints hint when bundle missing.
        bus.win_bundle_present = false;
        let r2 = run_cmd(&mut bus, "/home/user/setup.msi").unwrap();
        assert!(r2.contains(
            "wine launch queued request_id=2 app_id=setup domain=windows prefix=setup path=/home/user/setup.msi"
        ));
        assert!(r2.contains("win_bundle_present=0"));
        assert_eq!(
            bus.launch_calls[1],
            (
                String::from("setup"),
                String::from("windows"),
                String::from("/home/user/setup.msi"),
                String::from("setup"),
            )
        );
    }

    #[test]
    fn wine_rejects_invalid_paths_prefixes_and_usage() {
        let mut bus = MockWineBus::default();
        for bad in [
            "run /home/user/readme.txt",
            "run /home/../escape.exe",
            "run /home/user/evil.exe;rm",
            "run .exe",
            "/home/user/script.sh",
            "run /home/user/app.exe --prefix ../escape",
            "run /home/user/app.exe --prefix .hidden",
            "run /home/user/app.exe --prefix a/b",
            "reset ../escape",
            "reset .hidden",
            "reset foo/bar",
            "reset",
            "run",
            "run /home/user/app.exe --prefix",
            "unknownsub",
        ] {
            assert!(
                run_cmd(&mut bus, bad).is_err(),
                "expected error for `{bad}`"
            );
        }
        assert!(bus.reset_calls.is_empty());
        assert!(bus.launch_calls.is_empty());

        bus.available = false;
        assert!(run_cmd(&mut bus, "status").unwrap_err().contains("rbus"));
    }

    struct MockMacBus {
        available: bool,
        macos_running: bool,
        macos_enabled: bool,
        mac_bundle_present: bool,
        mac_runtime: String,
        mac_gui_ready: bool,
        prefixes_tsv: String,
        apps_tsv: String,
        list_domains: Vec<String>,
        reset_calls: Vec<String>,
        launch_calls: Vec<(String, String, String, String)>,
    }

    impl Default for MockMacBus {
        fn default() -> Self {
            Self {
                available: true,
                macos_running: true,
                macos_enabled: true,
                mac_bundle_present: true,
                mac_runtime: String::from("darling"),
                mac_gui_ready: true,
                prefixes_tsv: String::from(
                    "homebrew\tdarling\t1\t2\tready\n\
                     cli-tools\tdarling\t0\t1\tready\n",
                ),
                apps_tsv: String::from(
                    "demotool\tDemo Tool\t/var/apps/mac/demotool/Applications/DemoTool.app\tmacos\tdemotool\tUtility\n",
                ),
                list_domains: Vec::new(),
                reset_calls: Vec::new(),
                launch_calls: Vec::new(),
            }
        }
    }

    impl ShellRBus for MockMacBus {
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
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            assert_eq!(req.service, "apps");
            let cnt = |s: &str| s.lines().filter(|l| !l.trim().is_empty()).count() as u64;
            let payload = match req.action.as_str() {
                "status" => Value::Map(vec![
                    (
                        String::from("macos_running"),
                        Value::Bool(self.macos_running),
                    ),
                    (
                        String::from("macos_enabled"),
                        Value::Bool(self.macos_enabled),
                    ),
                    (
                        String::from("mac_bundle_present"),
                        Value::Bool(self.mac_bundle_present),
                    ),
                    (
                        String::from("mac_runtime"),
                        Value::Str(self.mac_runtime.clone()),
                    ),
                    (
                        String::from("mac_gui_ready"),
                        Value::Bool(self.mac_gui_ready),
                    ),
                    (
                        String::from("mac_prefix_count"),
                        Value::U64(cnt(&self.prefixes_tsv)),
                    ),
                ]),
                "mac_prefixes" => Value::Map(vec![
                    (String::from("count"), Value::U64(cnt(&self.prefixes_tsv))),
                    (
                        String::from("prefixes"),
                        Value::Str(self.prefixes_tsv.clone()),
                    ),
                    (
                        String::from("mac_runtime"),
                        Value::Str(self.mac_runtime.clone()),
                    ),
                    (
                        String::from("mac_gui_ready"),
                        Value::Bool(self.mac_gui_ready),
                    ),
                    (
                        String::from("mac_bundle_present"),
                        Value::Bool(self.mac_bundle_present),
                    ),
                    (
                        String::from("macos_running"),
                        Value::Bool(self.macos_running),
                    ),
                ]),
                "list" => {
                    let dom = req.arg("domain").and_then(Value::as_str).unwrap_or("all");
                    self.list_domains.push(String::from(dom));
                    Value::Map(vec![
                        (String::from("domain"), Value::Str(String::from(dom))),
                        (String::from("count"), Value::U64(cnt(&self.apps_tsv))),
                        (String::from("apps"), Value::Str(self.apps_tsv.clone())),
                        (String::from("procs"), Value::Str(String::new())),
                    ])
                }
                "mac_reset_prefix" => {
                    let pfx = req.arg("prefix").and_then(Value::as_str).unwrap_or("");
                    self.reset_calls.push(String::from(pfx));
                    Value::Map(vec![
                        (String::from("ok"), Value::Bool(true)),
                        (String::from("queued"), Value::Bool(true)),
                        (
                            String::from("request_id"),
                            Value::U64(self.reset_calls.len() as u64),
                        ),
                        (String::from("prefix"), Value::Str(String::from(pfx))),
                    ])
                }
                "launch" => {
                    let app_id = req.arg("app_id").and_then(Value::as_str).unwrap_or("");
                    let domain = req.arg("domain").and_then(Value::as_str).unwrap_or("");
                    let args = req.arg("args").and_then(Value::as_str).unwrap_or("");
                    let prefix = req.arg("prefix").and_then(Value::as_str).unwrap_or("");
                    self.launch_calls.push((
                        String::from(app_id),
                        String::from(domain),
                        String::from(args),
                        String::from(prefix),
                    ));
                    Value::Map(vec![
                        (String::from("ok"), Value::Bool(true)),
                        (String::from("queued"), Value::Bool(true)),
                        (
                            String::from("request_id"),
                            Value::U64(self.launch_calls.len() as u64),
                        ),
                        (String::from("app_id"), Value::Str(String::from(app_id))),
                        (String::from("domain"), Value::Str(String::from(domain))),
                        (String::from("prefix"), Value::Str(String::from(prefix))),
                    ])
                }
                _ => Value::Null,
            };
            Ok(CallResponse {
                status: Ok(()),
                new_version: None,
                payload,
                audit_seq: 1,
            })
        }
    }

    fn run_mac_cmd(bus: &mut MockMacBus, line: &str) -> Result<String, String> {
        let args: Vec<String> = line.split_whitespace().map(String::from).collect();
        let mut out = Vec::new();
        cmd_macos(&args, bus, &mut out)?;
        Ok(String::from_utf8(out).unwrap())
    }

    #[test]
    fn macos_status_prefixes_list_and_help_report_darling_contract() {
        let mut bus = MockMacBus::default();
        let st = run_mac_cmd(&mut bus, "").unwrap();
        assert!(st.contains(
            "macos macos_running=1 macos_enabled=1 mac_bundle_present=1 mac_runtime=darling mac_gui_ready=1 mac_prefix_count=2"
        ));
        assert!(st.contains("arch=x86_64-macho (arm64/Metal unsupported)"));
        assert!(!st.contains("hint:"));
        assert_eq!(run_mac_cmd(&mut bus, "status").unwrap(), st);

        let pf = run_mac_cmd(&mut bus, "prefixes").unwrap();
        assert!(pf.contains("macos prefixes (2, runtime=darling, gui=1, running=1):"));
        assert!(pf.contains("/var/apps/mac/homebrew runtime=darling gui=1 apps=2 status=ready"));
        assert!(pf.contains("/var/apps/mac/cli-tools runtime=darling gui=0 apps=1 status=ready"));

        let ls = run_mac_cmd(&mut bus, "list").unwrap();
        assert_eq!(bus.list_domains, vec![String::from("macos")]);
        assert!(ls.contains("macos apps (1):"));
        assert!(ls.contains("demotool [macos] Demo Tool"));

        // Empty prefixes/apps render (none) and missing bundle prints hint on status.
        bus.prefixes_tsv.clear();
        bus.apps_tsv.clear();
        bus.mac_bundle_present = false;
        assert!(
            run_mac_cmd(&mut bus, "prefixes")
                .unwrap()
                .contains("(none)")
        );
        assert!(run_mac_cmd(&mut bus, "list").unwrap().contains("(none)"));
        assert!(
            run_mac_cmd(&mut bus, "status")
                .unwrap()
                .contains("mac_bundle_present=0")
        );

        let mut help = Vec::new();
        write_macos_help_line(&mut help);
        let help_txt = String::from_utf8(help).unwrap();
        assert!(help_txt.contains("macos [status|prefixes|list|reset"));
        assert!(help_txt.contains("darling"));
    }

    #[test]
    fn macos_reset_and_run_support_app_dmg_pkg_macho_and_custom_prefix() {
        let mut bus = MockMacBus::default();
        let rst = run_mac_cmd(&mut bus, "reset homebrew").unwrap();
        assert!(rst.contains(
            "macos reset queued request_id=1 prefix=homebrew path=/var/apps/mac/homebrew"
        ));
        assert_eq!(bus.reset_calls, vec![String::from("homebrew")]);

        // 1. `.app` with explicit `--prefix`.
        let r1 = run_mac_cmd(&mut bus, "run /home/alice/DemoTool.app --prefix custom-mac").unwrap();
        assert!(r1.contains(
            "macos launch queued request_id=1 app_id=custom-mac domain=macos prefix=custom-mac path=/home/alice/DemoTool.app"
        ));
        assert!(!r1.contains("hint:"));
        assert_eq!(
            bus.launch_calls[0],
            (
                String::from("custom-mac"),
                String::from("macos"),
                String::from("/home/alice/DemoTool.app"),
                String::from("custom-mac"),
            )
        );

        // 2. `.dmg` shorthand derives prefix "installer".
        let r2 = run_mac_cmd(&mut bus, "/home/alice/Installer.dmg").unwrap();
        assert!(r2.contains("prefix=installer path=/home/alice/Installer.dmg"));

        // 3. `.pkg` derives prefix and emits hint when bundle is missing.
        bus.mac_bundle_present = false;
        let r3 = run_mac_cmd(&mut bus, "run /work/ToolKit.pkg").unwrap();
        assert!(r3.contains("prefix=toolkit path=/work/ToolKit.pkg"));
        assert!(r3.contains("mac_bundle_present=0"));

        // 4. Absolute `/home/...` and `/work/...` Mach-O binaries.
        let r4 = run_mac_cmd(&mut bus, "/home/alice/hello_macho").unwrap();
        assert!(r4.contains("prefix=hello_macho path=/home/alice/hello_macho"));
        let r5 = run_mac_cmd(&mut bus, "run /work/bin/x64-tool").unwrap();
        assert!(r5.contains("prefix=x64-tool path=/work/bin/x64-tool"));
        assert_eq!(bus.launch_calls.len(), 5);
        assert!(bus.launch_calls.iter().all(|c| c.1 == "macos"));
    }

    #[test]
    fn macos_rejects_traversal_shell_injection_bad_paths_and_usage() {
        let mut bus = MockMacBus::default();
        let too_long = format!("run /home/alice/{}.app", "a".repeat(MAX_EXEC_PATH_BYTES));
        for bad in [
            "run /etc/passwd",
            "run /bin/sh",
            "run readme.txt",
            "run .app",
            "run /home/alice/.hidden",
            "run /home/alice/",
            "run /home/../escape.app",
            "run /home/alice/Demo.app;rm",
            "run /home/alice/Demo.app|cat",
            "run /home/alice/Demo.app&id",
            "run /home/alice/`id`.app",
            "run /home/alice/$HOME.app",
            "run /home/alice/a>b.app",
            "run /home/alice/a<b.app",
            "run /home/alice/(x).app",
            "run /home/alice/bad\\slash.app",
            "run /home/alice/Demo.app --prefix ../escape",
            "run /home/alice/Demo.app --prefix .hidden",
            "run /home/alice/Demo.app --prefix a/b",
            "reset ../escape",
            "reset .hidden",
            "reset foo/bar",
            "reset",
            "run",
            "run /home/alice/Demo.app --prefix",
            "status extra",
            "prefixes extra",
            "list extra",
            "unknownsub",
            too_long.as_str(),
        ] {
            assert!(
                run_mac_cmd(&mut bus, bad).is_err(),
                "expected error for `{bad}`"
            );
        }
        // Control character rejected directly.
        assert!(!validate_mac_exec_path("/home/alice/Demo\x07.app"));
        assert!(!validate_mac_exec_path("/home/alice/Demo\n.app"));
        assert!(bus.reset_calls.is_empty());
        assert!(bus.launch_calls.is_empty());

        bus.available = false;
        assert!(
            run_mac_cmd(&mut bus, "status")
                .unwrap_err()
                .contains("rbus")
        );
    }

    #[test]
    fn darling_alias_dispatches_through_shell_commands_and_help() {
        use crate::commands::{
            ChildStatus, ClientError, ExecOutcome, ServiceInfo, ShellState, SupervisorClient,
            execute_line,
        };
        use crate::fs_cmds::{ExecVmoBundle, ShellVfs};
        use rustic_sdk::vfs::{DiffEntry, DirEntry, FsStats, SnapshotInfo, Stat, VfsError};

        struct DummySup;
        impl SupervisorClient for DummySup {
            fn info(&mut self) -> Result<[u64; 8], ClientError> {
                Err(ClientError)
            }
            fn process(&mut self, _: u64) -> Result<[u64; 8], ClientError> {
                Err(ClientError)
            }
            fn request_exit(&mut self) -> Result<(), ClientError> {
                Ok(())
            }
            fn exec_vmo(&mut self, _: ExecVmoBundle, _: u64) -> Result<ExecOutcome, ClientError> {
                Err(ClientError)
            }
            fn spawn_rbus(&mut self, _: ExecVmoBundle) -> Result<u64, ClientError> {
                Err(ClientError)
            }
            fn start_wait(&mut self, _: u64, _: u64) -> Result<ExecOutcome, ClientError> {
                Err(ClientError)
            }
            fn kill_child(&mut self, _: u64) -> Result<(), ClientError> {
                Err(ClientError)
            }
            fn poll_child(&mut self, _: u64) -> Result<ChildStatus, ClientError> {
                Err(ClientError)
            }
            fn wait_child(&mut self, _: u64) -> Result<(u64, u64), ClientError> {
                Err(ClientError)
            }
            fn services(&mut self) -> Result<ServiceInfo, ClientError> {
                Ok(ServiceInfo::default())
            }
        }

        struct DummyVfs;
        impl ShellVfs for DummyVfs {
            fn available(&self) -> bool {
                false
            }
            fn read_to_vec(&mut self, _: &str) -> Result<Vec<u8>, VfsError> {
                Err(VfsError::NotFound)
            }
            fn write_all(&mut self, _: &str, _: &[u8], _: bool) -> Result<(), VfsError> {
                Err(VfsError::Unsupported)
            }
            fn stat(&mut self, _: &str) -> Result<Stat, VfsError> {
                Err(VfsError::NotFound)
            }
            fn readdir(&mut self, _: &str) -> Result<Vec<DirEntry>, VfsError> {
                Err(VfsError::NotFound)
            }
            fn mkdir(&mut self, _: &str) -> Result<u64, VfsError> {
                Err(VfsError::Unsupported)
            }
            fn unlink(&mut self, _: &str) -> Result<(), VfsError> {
                Err(VfsError::Unsupported)
            }
            fn rmdir(&mut self, _: &str) -> Result<(), VfsError> {
                Err(VfsError::Unsupported)
            }
            fn rename(&mut self, _: &str, _: &str) -> Result<(), VfsError> {
                Err(VfsError::Unsupported)
            }
            fn sync_path(&mut self, _: &str) -> Result<(), VfsError> {
                Err(VfsError::Unsupported)
            }
            fn statfs(&mut self, _: &str) -> Result<FsStats, VfsError> {
                Err(VfsError::Unsupported)
            }
            fn snap_create(&mut self, _: &str, _: &str) -> Result<(u64, u64), VfsError> {
                Err(VfsError::Unsupported)
            }
            fn snap_list(&mut self, _: &str) -> Result<Vec<SnapshotInfo>, VfsError> {
                Err(VfsError::Unsupported)
            }
            fn snap_rollback(&mut self, _: &str, _: &str) -> Result<(), VfsError> {
                Err(VfsError::Unsupported)
            }
            fn snap_delete(&mut self, _: &str, _: &str) -> Result<(), VfsError> {
                Err(VfsError::Unsupported)
            }
            fn snap_diff(
                &mut self,
                _: &str,
                _: Option<&str>,
                _: Option<&str>,
            ) -> Result<Vec<DiffEntry>, VfsError> {
                Err(VfsError::Unsupported)
            }
            fn prepare_exec_vmos(
                &mut self,
                _: &str,
                _: Option<&[u8]>,
            ) -> Result<ExecVmoBundle, VfsError> {
                Err(VfsError::Unsupported)
            }
        }

        let mut state = ShellState::new();
        let mut sup = DummySup;
        let mut vfs = DummyVfs;
        let mut rbus = MockMacBus::default();

        let st = execute_line(
            "darling status",
            &mut state,
            &[],
            &mut sup,
            &mut vfs,
            &mut rbus,
        );
        assert!(
            String::from_utf8(st.output)
                .unwrap()
                .contains("mac_runtime=darling")
        );
        let run = execute_line(
            "darling /home/alice/DemoTool.app",
            &mut state,
            &[],
            &mut sup,
            &mut vfs,
            &mut rbus,
        );
        assert!(
            String::from_utf8(run.output)
                .unwrap()
                .contains("domain=macos prefix=demotool")
        );
        let help = execute_line("help", &mut state, &[], &mut sup, &mut vfs, &mut rbus);
        let help_str = String::from_utf8(help.output).unwrap();
        assert!(help_str.contains("macos [status|prefixes|list|reset"));
        assert!(help_str.contains("alias: darling"));
    }
}
