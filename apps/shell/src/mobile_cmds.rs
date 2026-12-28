// SPDX-License-Identifier: Apache-2.0
//! M109 shell Android/Waydroid compatibility command over `RBus` (`service:apps`):
//! - `android|waydroid [status|profiles|prefixes|list|reset <profile>|[run|install] <path.apk|path.xapk|pkg.id> [--profile <name>|--prefix <name>]]`
#![forbid(unsafe_code)]

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{CallRequest, Value};

use crate::{m4_cmds::call_error_detail, rbus_cmds::ShellRBus};

const MAX_ANDROID_PROFILE_LEN: usize = 48;
const MAX_PACKAGE_ID_LEN: usize = 64;
const MAX_TARGET_PATH_BYTES: usize = 512;

const ANDROID_USAGE: &str = "usage: android [status | profiles | list | reset <profile> | [run|install] <path.apk|path.xapk|pkg.id> [--profile <name>]]";

const DISALLOWED_PKG_EXTS: &[&str] = &[
    "aab", "exe", "msi", "dmg", "pkg", "app", "sh", "txt", "zip", "tar", "gz", "pdf", "png", "jpg",
    "jpeg", "elf", "wasm", "ipa", "deb", "rpm",
];

const REVERSE_DNS_TWO_SEG_TLDS: &[&str] = &[
    "com", "org", "net", "io", "app", "dev", "me", "edu", "gov", "de", "eu", "uk", "jp", "fr",
    "es", "ch", "nl", "ca", "au", "im", "co", "tv", "gg", "xyz", "info", "foss",
];

/// Appends the `android` / `waydroid` command summary to shell `help` output.
pub(crate) fn write_android_help_line(out: &mut Vec<u8>) {
    out.extend_from_slice(
        b"  android [status|profiles|list|reset <p>|run]     Manage Android/Waydroid App-Domain (alias: waydroid)\n",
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

/// Validates an isolated Android/Waydroid profile name
/// (`[a-zA-Z0-9._-]{1,48}`, no leading `.`, `..`, or `/`).
pub(crate) fn validate_android_profile(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_ANDROID_PROFILE_LEN
        && bytes[0] != b'.'
        && !raw.contains("..")
        && !raw.contains('/')
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Returns `true` when `raw` names an Android App Bundle (`.aab`) artifact.
pub(crate) fn is_aab_artifact(raw: &str) -> bool {
    let fname = raw.rsplit('/').next().unwrap_or(raw);
    fname.len() > 4 && fname[fname.len() - 4..].eq_ignore_ascii_case(".aab")
}

/// Validates an Android `.apk` or `.xapk` package path (safe CLI chars, no `..` or `\`, `<= 512` B).
pub(crate) fn validate_android_apk_path(raw: &str) -> bool {
    if raw.is_empty()
        || raw.len() > MAX_TARGET_PATH_BYTES
        || raw.contains("..")
        || raw.contains('\\')
        || has_unsafe_cli_byte(raw)
    {
        return false;
    }
    let fname = raw.rsplit('/').next().unwrap_or(raw);
    if fname.is_empty() || fname.starts_with('.') {
        return false;
    }
    let is_apk = fname.len() > 4 && fname[fname.len() - 4..].eq_ignore_ascii_case(".apk");
    let is_xapk = fname.len() > 5 && fname[fname.len() - 5..].eq_ignore_ascii_case(".xapk");
    is_apk || is_xapk
}

/// Validates a reverse-DNS Android package identifier (e.g. `org.mozilla.fennec_fdroid`).
pub(crate) fn validate_android_package_id(raw: &str) -> bool {
    if raw.is_empty()
        || raw.len() > MAX_PACKAGE_ID_LEN
        || raw.contains('/')
        || raw.contains('\\')
        || raw.contains("..")
        || has_unsafe_cli_byte(raw)
    {
        return false;
    }
    let segs: Vec<&str> = raw.split('.').collect();
    if segs.len() < 2 {
        return false;
    }
    for seg in &segs {
        let b = seg.as_bytes();
        if b.is_empty()
            || !b[0].is_ascii_alphabetic()
            || !b.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_')
        {
            return false;
        }
    }
    let last = *segs.last().unwrap_or(&"");
    if DISALLOWED_PKG_EXTS
        .iter()
        .any(|ext| last.eq_ignore_ascii_case(ext))
    {
        return false;
    }
    segs.len() >= 3
        || REVERSE_DNS_TWO_SEG_TLDS
            .iter()
            .any(|tld| segs[0].eq_ignore_ascii_case(tld))
}

/// Derives a clean isolated Android profile identifier from an `.apk`/`.xapk` path or package ID,
/// falling back to `"default"` if no valid stem can be formed.
pub(crate) fn derive_android_profile(target: &str) -> String {
    let fname = target.rsplit('/').next().unwrap_or(target);
    let stem = if fname.len() > 5 && fname[fname.len() - 5..].eq_ignore_ascii_case(".xapk") {
        &fname[..fname.len() - 5]
    } else if fname.len() > 4 && fname[fname.len() - 4..].eq_ignore_ascii_case(".apk") {
        &fname[..fname.len() - 4]
    } else {
        fname
    };
    let mut out = String::new();
    for ch in stem.chars() {
        if out.len() >= MAX_ANDROID_PROFILE_LEN {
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
        .trim_end_matches(['.', '-'])
        .replace("..", "-");
    if validate_android_profile(&cleaned) {
        cleaned
    } else {
        String::from("default")
    }
}

fn format_android_profile_rows(profiles_tsv: &str, out: &mut Vec<u8>) {
    let rows: Vec<&str> = profiles_tsv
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
        let profile = cols.first().copied().unwrap_or("").trim();
        if profile.is_empty() {
            continue;
        }
        let runtime = cols
            .get(1)
            .copied()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("waydroid");
        let abi = cols
            .get(2)
            .copied()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("none");
        let apps = cols.get(3).copied().map(str::trim).unwrap_or("0");
        let status = cols
            .get(4)
            .copied()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("ready");
        let line = format!(
            "  /var/apps/android/{profile} runtime={runtime} abi={abi} apps={apps} status={status}\n"
        );
        out.extend_from_slice(line.as_bytes());
    }
}

fn format_android_app_rows(apps_tsv: &str, out: &mut Vec<u8>) {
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
            c.get(3).copied().unwrap_or("android").trim(),
        );
        if id.is_empty() {
            continue;
        }
        out.extend_from_slice(format!("  {id} [{dom}] {name} ({exec})\n").as_bytes());
    }
}

fn parse_android_run_args(rest: &[String]) -> Result<(&str, Option<&str>), String> {
    let mut target: Option<&str> = None;
    let mut profile: Option<&str> = None;
    let mut idx = 0usize;
    while idx < rest.len() {
        let tok = rest[idx].as_str();
        if tok == "--profile" || tok == "--prefix" {
            idx += 1;
            let Some(val) = rest.get(idx).map(String::as_str) else {
                return Err(String::from(ANDROID_USAGE));
            };
            if profile.is_some() {
                return Err(String::from(ANDROID_USAGE));
            }
            profile = Some(val);
        } else if tok.starts_with("--") {
            return Err(String::from(ANDROID_USAGE));
        } else if target.is_none() {
            target = Some(tok);
        } else {
            return Err(String::from(ANDROID_USAGE));
        }
        idx += 1;
    }
    let Some(tgt) = target else {
        return Err(String::from(ANDROID_USAGE));
    };
    Ok((tgt, profile))
}

fn run_android_target(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let (target, opt_profile) = parse_android_run_args(rest)?;
    if target.is_empty()
        || target.len() > MAX_TARGET_PATH_BYTES
        || target.contains("..")
        || target.contains('\\')
        || has_unsafe_cli_byte(target)
    {
        return Err(format!(
            "android: invalid target '{target}' (unsafe characters or path traversal rejected)"
        ));
    }
    if is_aab_artifact(target) {
        return Err(format!(
            "android: Android App Bundle (.aab) '{target}' is not directly installable; convert to .apk/.xapk with bundletool first"
        ));
    }

    let is_pkg_file = validate_android_apk_path(target);
    let is_pkg_id = !is_pkg_file && validate_android_package_id(target);
    if !is_pkg_file && !is_pkg_id {
        return Err(format!(
            "android: invalid target '{target}' (expected safe .apk/.xapk path or reverse-DNS package ID)"
        ));
    }

    let profile = match opt_profile {
        Some(pfx) => {
            if !validate_android_profile(pfx) {
                return Err(format!(
                    "android: invalid profile '{pfx}' (allowed: [a-zA-Z0-9._-]{{1,48}}, no leading '.' or '..')"
                ));
            }
            String::from(pfx)
        }
        None => derive_android_profile(target),
    };
    let app_id = if is_pkg_id {
        String::from(target)
    } else {
        profile.clone()
    };

    let bundle_missing = call_apps(rbus, "status", Vec::new(), "android status")
        .ok()
        .is_some_and(|st| !p_bool(&st, "android_bundle_present"));

    let resp = call_apps(
        rbus,
        "launch",
        vec![
            (String::from("app_id"), Value::Str(app_id.clone())),
            (String::from("domain"), Value::Str(String::from("android"))),
            (String::from("args"), Value::Str(String::from(target))),
            (String::from("prefix"), Value::Str(profile.clone())),
        ],
        "android run",
    )?;
    let req_id = p_u64(&resp, "request_id");
    let dom = p_str(&resp, "domain", "android");
    let actual_pfx = p_str(&resp, "prefix", &profile);
    out.extend_from_slice(
        format!(
            "android launch queued request_id={req_id} app_id={app_id} domain={dom} profile={actual_pfx} target={target}\n"
        )
        .as_bytes(),
    );
    if bundle_missing {
        out.extend_from_slice(
            b"hint: Android App-Domain bundle is not present (android_bundle_present=0); install the Waydroid/Android bundle to run .apk/.xapk apps.\n",
        );
    }
    Ok(())
}

/// Executes `android|waydroid [status | profiles | list | reset <profile> | [run|install] <path.apk|path.xapk|pkg.id> [--profile <name>|--prefix <name>]]`.
pub(crate) fn cmd_android(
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
                return Err(String::from(ANDROID_USAGE));
            }
            let st = call_apps(rbus, "status", Vec::new(), "android status")?;
            let running = p_bool(&st, "android_running");
            let enabled = p_bool(&st, "android_enabled");
            let bundle = p_bool(&st, "android_bundle_present");
            let runtime = p_str(&st, "android_runtime", "none");
            let abi = p_str(&st, "android_abi", "none");
            let binder = p_bool(&st, "android_binder_ready");
            let pfx_count = p_u64(&st, "android_profile_count");
            out.extend_from_slice(
                format!(
                    "android android_running={} android_enabled={} android_bundle_present={} android_runtime={} android_abi={} android_binder_ready={} android_profile_count={}\n\
                     scope: waydroid/binderfs .apk/.xapk (FOSS/F-Droid; no Google GMS/Widevine L1)\n",
                    u8::from(running),
                    u8::from(enabled),
                    u8::from(bundle),
                    runtime,
                    abi,
                    u8::from(binder),
                    pfx_count,
                )
                .as_bytes(),
            );
            if !bundle {
                out.extend_from_slice(
                    b"hint: Android App-Domain bundle is not present (android_bundle_present=0); install the Waydroid/Android bundle to run .apk/.xapk apps.\n",
                );
            }
            Ok(())
        }
        Some("profiles" | "prefixes") => {
            if args.len() > 1 {
                return Err(String::from(ANDROID_USAGE));
            }
            let pf = call_apps(rbus, "android_profiles", Vec::new(), "android profiles")?;
            let profiles_tsv = pf.get("profiles").and_then(Value::as_str).unwrap_or("");
            let rows_len = profiles_tsv
                .lines()
                .filter(|l| !l.trim().is_empty())
                .count() as u64;
            let count = p_u64(&pf, "count").max(rows_len);
            let runtime = p_str(&pf, "android_runtime", "none");
            let abi = p_str(&pf, "android_abi", "none");
            out.extend_from_slice(
                format!(
                    "android profiles ({count}, runtime={runtime}, abi={abi}, binder={}, running={}):\n",
                    u8::from(p_bool(&pf, "android_binder_ready")),
                    u8::from(p_bool(&pf, "android_running")),
                )
                .as_bytes(),
            );
            format_android_profile_rows(profiles_tsv, out);
            Ok(())
        }
        Some("list") => {
            if args.len() > 1 {
                return Err(String::from(ANDROID_USAGE));
            }
            let resp = call_apps(
                rbus,
                "list",
                vec![(String::from("domain"), Value::Str(String::from("android")))],
                "android list",
            )?;
            let apps_tsv = resp.get("apps").and_then(Value::as_str).unwrap_or("");
            let rows_len = apps_tsv.lines().filter(|l| !l.trim().is_empty()).count() as u64;
            let count = p_u64(&resp, "count").max(rows_len);
            out.extend_from_slice(format!("android apps ({count}):\n").as_bytes());
            format_android_app_rows(apps_tsv, out);
            Ok(())
        }
        Some("reset") => {
            if args.len() != 2 {
                return Err(String::from(ANDROID_USAGE));
            }
            let profile = args[1].as_str();
            if !validate_android_profile(profile) {
                return Err(format!(
                    "android reset: invalid profile '{profile}' (allowed: [a-zA-Z0-9._-]{{1,48}}, no leading '.' or '..')"
                ));
            }
            let resp = call_apps(
                rbus,
                "android_reset_prefix",
                vec![(String::from("prefix"), Value::Str(String::from(profile)))],
                "android reset",
            )?;
            let req_id = p_u64(&resp, "request_id");
            let actual = p_str(&resp, "prefix", profile);
            out.extend_from_slice(
                format!(
                    "android reset queued request_id={req_id} profile={actual} path=/var/apps/android/{actual}\n"
                )
                .as_bytes(),
            );
            Ok(())
        }
        Some("run" | "install") => run_android_target(&args[1..], rbus, out),
        Some(tok)
            if tok.contains('/')
                || tok.contains('\\')
                || tok.contains('.')
                || tok == "--profile"
                || tok == "--prefix" =>
        {
            run_android_target(args, rbus, out)
        }
        Some(_) => Err(String::from(ANDROID_USAGE)),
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

    struct MockAndroidBus {
        available: bool,
        android_running: bool,
        android_enabled: bool,
        android_bundle_present: bool,
        android_runtime: String,
        android_abi: String,
        android_binder_ready: bool,
        profiles_tsv: String,
        apps_tsv: String,
        list_domains: Vec<String>,
        reset_calls: Vec<String>,
        launch_calls: Vec<(String, String, String, String)>,
    }

    impl Default for MockAndroidBus {
        fn default() -> Self {
            Self {
                available: true,
                android_running: true,
                android_enabled: true,
                android_bundle_present: true,
                android_runtime: String::from("waydroid"),
                android_abi: String::from("x86_64+arm64"),
                android_binder_ready: true,
                profiles_tsv: String::from(
                    "default\twaydroid\tx86_64\t2\tready\n\
                     org.fdroid.fdroid\twaydroid\tx86_64+arm64\t3\tready\n",
                ),
                apps_tsv: String::from(
                    "org.fdroid.fdroid\tF-Droid\t/usr/bin/waydroid\tandroid\tfdroid\tStore\n",
                ),
                list_domains: Vec::new(),
                reset_calls: Vec::new(),
                launch_calls: Vec::new(),
            }
        }
    }

    impl ShellRBus for MockAndroidBus {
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
                        String::from("android_running"),
                        Value::Bool(self.android_running),
                    ),
                    (
                        String::from("android_enabled"),
                        Value::Bool(self.android_enabled),
                    ),
                    (
                        String::from("android_bundle_present"),
                        Value::Bool(self.android_bundle_present),
                    ),
                    (
                        String::from("android_runtime"),
                        Value::Str(self.android_runtime.clone()),
                    ),
                    (
                        String::from("android_abi"),
                        Value::Str(self.android_abi.clone()),
                    ),
                    (
                        String::from("android_binder_ready"),
                        Value::Bool(self.android_binder_ready),
                    ),
                    (
                        String::from("android_profile_count"),
                        Value::U64(cnt(&self.profiles_tsv)),
                    ),
                ]),
                "android_profiles" => Value::Map(vec![
                    (String::from("count"), Value::U64(cnt(&self.profiles_tsv))),
                    (
                        String::from("profiles"),
                        Value::Str(self.profiles_tsv.clone()),
                    ),
                    (
                        String::from("android_runtime"),
                        Value::Str(self.android_runtime.clone()),
                    ),
                    (
                        String::from("android_abi"),
                        Value::Str(self.android_abi.clone()),
                    ),
                    (
                        String::from("android_binder_ready"),
                        Value::Bool(self.android_binder_ready),
                    ),
                    (
                        String::from("android_bundle_present"),
                        Value::Bool(self.android_bundle_present),
                    ),
                    (
                        String::from("android_running"),
                        Value::Bool(self.android_running),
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
                "android_reset_prefix" => {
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

    fn run_android(bus: &mut MockAndroidBus, line: &str) -> Result<String, String> {
        let args: Vec<String> = line.split_whitespace().map(String::from).collect();
        let mut out = Vec::new();
        cmd_android(&args, bus, &mut out)?;
        Ok(String::from_utf8(out).unwrap())
    }

    #[test]
    fn android_status_profiles_list_and_help_report_waydroid_contract() {
        let mut bus = MockAndroidBus::default();
        let st = run_android(&mut bus, "").unwrap();
        assert!(st.contains(
            "android android_running=1 android_enabled=1 android_bundle_present=1 android_runtime=waydroid android_abi=x86_64+arm64 android_binder_ready=1 android_profile_count=2"
        ));
        assert!(st.contains(
            "scope: waydroid/binderfs .apk/.xapk (FOSS/F-Droid; no Google GMS/Widevine L1)"
        ));
        assert!(!st.contains("hint:"));
        assert_eq!(run_android(&mut bus, "status").unwrap(), st);

        let pf = run_android(&mut bus, "profiles").unwrap();
        assert!(pf.contains(
            "android profiles (2, runtime=waydroid, abi=x86_64+arm64, binder=1, running=1):"
        ));
        assert!(
            pf.contains(
                "/var/apps/android/default runtime=waydroid abi=x86_64 apps=2 status=ready"
            )
        );
        assert!(pf.contains(
            "/var/apps/android/org.fdroid.fdroid runtime=waydroid abi=x86_64+arm64 apps=3 status=ready"
        ));
        assert_eq!(run_android(&mut bus, "prefixes").unwrap(), pf);

        let ls = run_android(&mut bus, "list").unwrap();
        assert_eq!(bus.list_domains, vec![String::from("android")]);
        assert!(ls.contains("android apps (1):"));
        assert!(ls.contains("org.fdroid.fdroid [android] F-Droid"));

        // Empty profiles/apps print (none) and missing bundle emits hint.
        bus.profiles_tsv.clear();
        bus.apps_tsv.clear();
        bus.android_bundle_present = false;
        assert!(
            run_android(&mut bus, "profiles")
                .unwrap()
                .contains("(none)")
        );
        assert!(run_android(&mut bus, "list").unwrap().contains("(none)"));
        let st_missing = run_android(&mut bus, "status").unwrap();
        assert!(st_missing.contains("android_bundle_present=0"));
        assert!(st_missing.contains("hint:"));

        let mut help = Vec::new();
        write_android_help_line(&mut help);
        let help_txt = String::from_utf8(help).unwrap();
        assert!(help_txt.contains("android [status|profiles|list|reset"));
        assert!(help_txt.contains("waydroid"));
    }

    #[test]
    fn android_reset_run_install_support_apk_xapk_pkg_id_profiles_and_hint() {
        let mut bus = MockAndroidBus::default();
        let rst = run_android(&mut bus, "reset default").unwrap();
        assert!(rst.contains(
            "android reset queued request_id=1 profile=default path=/var/apps/android/default"
        ));
        assert_eq!(bus.reset_calls, vec![String::from("default")]);

        // 1. `android install <path.apk> --profile work`.
        let r1 = run_android(
            &mut bus,
            "install /home/alice/Downloads/F-Droid.apk --profile work",
        )
        .unwrap();
        assert!(r1.contains(
            "android launch queued request_id=1 app_id=work domain=android profile=work target=/home/alice/Downloads/F-Droid.apk"
        ));
        assert!(!r1.contains("hint:"));
        assert_eq!(
            bus.launch_calls[0],
            (
                String::from("work"),
                String::from("android"),
                String::from("/home/alice/Downloads/F-Droid.apk"),
                String::from("work"),
            )
        );

        // 2. Shorthand `.xapk` derives profile "osmand" and accepts `--prefix` alias.
        let r2 = run_android(&mut bus, "/home/alice/OsmAnd.xapk").unwrap();
        assert!(r2.contains("app_id=osmand domain=android profile=osmand"));
        let r3 = run_android(
            &mut bus,
            "run /home/alice/OsmAnd.xapk --prefix maps-sandbox",
        )
        .unwrap();
        assert!(r3.contains("profile=maps-sandbox"));

        // 3. Reverse-DNS package ID keeps package ID as app_id & emits missing-bundle hint.
        bus.android_bundle_present = false;
        let r4 = run_android(&mut bus, "org.mozilla.fennec_fdroid").unwrap();
        assert!(r4.contains(
            "app_id=org.mozilla.fennec_fdroid domain=android profile=org.mozilla.fennec_fdroid"
        ));
        assert!(r4.contains("android_bundle_present=0"));
        assert_eq!(
            bus.launch_calls[3],
            (
                String::from("org.mozilla.fennec_fdroid"),
                String::from("android"),
                String::from("org.mozilla.fennec_fdroid"),
                String::from("org.mozilla.fennec_fdroid"),
            )
        );

        // 4. Reverse-DNS package ID with explicit `--profile` preserves app_id separately.
        let r5 = run_android(&mut bus, "run org.mozilla.fennec_fdroid --profile browsing").unwrap();
        assert!(r5.contains("app_id=org.mozilla.fennec_fdroid domain=android profile=browsing"));
        assert_eq!(
            bus.launch_calls[4],
            (
                String::from("org.mozilla.fennec_fdroid"),
                String::from("android"),
                String::from("org.mozilla.fennec_fdroid"),
                String::from("browsing"),
            )
        );

        // 5. Path whose stem sanitizes to empty falls back cleanly to "default".
        assert_eq!(derive_android_profile("/home/alice/---.apk"), "default");
    }

    #[test]
    fn android_rejects_aab_traversal_shell_injection_bad_targets_and_profiles() {
        let mut bus = MockAndroidBus::default();

        // Explicit `.aab` bundletool guidance.
        for aab in [
            "run /home/alice/release.aab",
            "install /work/Demo.AAB",
            "app.aab",
        ] {
            let err = run_android(&mut bus, aab).unwrap_err();
            assert!(
                err.contains("bundletool") && err.contains(".aab"),
                "expected explicit bundletool error for `{aab}`, got `{err}`"
            );
        }

        let too_long_profile = format!("reset {}", "a".repeat(MAX_ANDROID_PROFILE_LEN + 1));
        let too_long_path = format!("run /home/alice/{}.apk", "a".repeat(MAX_TARGET_PATH_BYTES));
        for bad in [
            "run /etc/passwd",
            "run readme.txt",
            "run app.exe",
            "run archive.tar.gz",
            "run .apk",
            "run .xapk",
            "run /home/alice/.hidden.apk",
            "run /home/../escape.apk",
            "run /home/alice/app.apk;rm",
            "run /home/alice/app.apk|cat",
            "run /home/alice/app.apk&id",
            "run /home/alice/`id`.apk",
            "run /home/alice/$HOME.apk",
            "run /home/alice/a>b.apk",
            "run /home/alice/a<b.apk",
            "run /home/alice/(x).apk",
            "run /home/alice/bad\\slash.apk",
            "run org.mozilla.fennec_fdroid;rm",
            "run 123.bad.pkg",
            "run org..fdroid",
            "run /home/alice/app.apk --profile ../escape",
            "run /home/alice/app.apk --profile .hidden",
            "run /home/alice/app.apk --prefix a/b",
            "run /home/alice/app.apk --profile a --prefix b",
            "run /home/alice/app.apk --unknown x",
            "reset ../escape",
            "reset .hidden",
            "reset foo/bar",
            "reset",
            "run",
            "install",
            "run /home/alice/app.apk --profile",
            "status extra",
            "profiles extra",
            "prefixes extra",
            "list extra",
            "unknownsub",
            too_long_profile.as_str(),
            too_long_path.as_str(),
        ] {
            assert!(
                run_android(&mut bus, bad).is_err(),
                "expected error for `{bad}`"
            );
        }
        assert!(!validate_android_apk_path("/home/alice/app\x07.apk"));
        assert!(!validate_android_apk_path("/home/alice/app\n.apk"));
        assert!(!validate_android_package_id("org.fdroid.\x07fdroid"));
        assert!(bus.reset_calls.is_empty());
        assert!(bus.launch_calls.is_empty());

        bus.available = false;
        assert!(
            run_android(&mut bus, "status")
                .unwrap_err()
                .contains("rbus")
        );
    }

    #[test]
    fn waydroid_alias_dispatches_through_shell_commands_and_help() {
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
        let mut rbus = MockAndroidBus::default();

        let st = execute_line(
            "waydroid status",
            &mut state,
            &[],
            &mut sup,
            &mut vfs,
            &mut rbus,
        );
        assert!(
            String::from_utf8(st.output)
                .unwrap()
                .contains("android_runtime=waydroid")
        );
        let run = execute_line(
            "waydroid /home/alice/F-Droid.apk",
            &mut state,
            &[],
            &mut sup,
            &mut vfs,
            &mut rbus,
        );
        assert!(
            String::from_utf8(run.output)
                .unwrap()
                .contains("domain=android profile=f-droid")
        );
        let pkg = execute_line(
            "android org.mozilla.fennec_fdroid",
            &mut state,
            &[],
            &mut sup,
            &mut vfs,
            &mut rbus,
        );
        assert!(
            String::from_utf8(pkg.output)
                .unwrap()
                .contains("app_id=org.mozilla.fennec_fdroid domain=android")
        );
        let help = execute_line("help", &mut state, &[], &mut sup, &mut vfs, &mut rbus);
        let help_str = String::from_utf8(help.output).unwrap();
        assert!(help_str.contains("android [status|profiles|list|reset"));
        assert!(help_str.contains("alias: waydroid"));
    }
}
