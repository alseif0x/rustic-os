// SPDX-License-Identifier: Apache-2.0
//! M111 shell experimental iOS (`touchHLE` + Darling simulator) compatibility command
//! over `RBus` (`service:apps`):
//! - `ios|touchhle [status|prefixes|list|reset <prefix>|[run] <path.ipa> [--prefix <name>]]`
#![forbid(unsafe_code)]

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{CallRequest, Value};

use crate::{m4_cmds::call_error_detail, rbus_cmds::ShellRBus};

const MAX_IOS_PREFIX_LEN: usize = 48;
const MAX_TARGET_PATH_BYTES: usize = 512;

const IOS_USAGE: &str =
    "usage: ios [status | prefixes | list | reset <prefix> | [run] <path.ipa> [--prefix <name>]]";

const IOS_SCOPE_LINE: &str = "scope: experimental armv7 .ipa (touchHLE) + x86_64 sim (Darling); FairPlay DRM & ARM64 UIKit/Metal unsupported";

/// Appends the `ios` / `touchhle` command summary to shell `help` output.
pub(crate) fn write_ios_help_line(out: &mut Vec<u8>) {
    out.extend_from_slice(
        b"  ios [status|prefixes|list|reset <p>|run]         Manage iOS/touchHLE App-Domain (alias: touchhle)\n",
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

/// Validates an isolated iOS prefix name
/// (`[a-zA-Z0-9._-]{1,48}`, no leading `.`, `..`, or `/`).
pub(crate) fn validate_ios_prefix(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_IOS_PREFIX_LEN
        && bytes[0] != b'.'
        && !raw.contains("..")
        && !raw.contains('/')
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validates an iOS `.ipa` package path (safe CLI chars, no `..` or `\`, `<= 512` B).
pub(crate) fn validate_ios_ipa_path(raw: &str) -> bool {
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
    fname.len() > 4 && fname[fname.len() - 4..].eq_ignore_ascii_case(".ipa")
}

/// Derives a clean isolated iOS prefix identifier from an `.ipa` path,
/// falling back to `"default"` if no valid stem can be formed.
pub(crate) fn derive_ios_prefix(target: &str) -> String {
    let fname = target.rsplit('/').next().unwrap_or(target);
    let stem = if fname.len() > 4 && fname[fname.len() - 4..].eq_ignore_ascii_case(".ipa") {
        &fname[..fname.len() - 4]
    } else {
        fname
    };
    let mut out = String::new();
    for ch in stem.chars() {
        if out.len() >= MAX_IOS_PREFIX_LEN {
            break;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let mut cleaned = String::from(
        out.trim_start_matches(['.', '-'])
            .trim_end_matches(['.', '-']),
    );
    while cleaned.contains("..") {
        cleaned = cleaned.replace("..", ".");
    }
    let cleaned = String::from(
        cleaned
            .trim_start_matches(['.', '-'])
            .trim_end_matches(['.', '-']),
    );
    if validate_ios_prefix(&cleaned) {
        cleaned
    } else {
        String::from("default")
    }
}

fn format_ios_prefix_rows(prefixes_tsv: &str, out: &mut Vec<u8>) {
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
            .unwrap_or("touchhle");
        let arch = cols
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
            "  /var/apps/ios/{prefix} runtime={runtime} arch={arch} apps={apps} status={status}\n"
        );
        out.extend_from_slice(line.as_bytes());
    }
}

fn format_ios_app_rows(apps_tsv: &str, out: &mut Vec<u8>) {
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
            c.get(3).copied().unwrap_or("ios").trim(),
        );
        if id.is_empty() {
            continue;
        }
        out.extend_from_slice(format!("  {id} [{dom}] {name} ({exec})\n").as_bytes());
    }
}

fn parse_ios_run_args(rest: &[String]) -> Result<(&str, Option<&str>), String> {
    let mut target: Option<&str> = None;
    let mut prefix: Option<&str> = None;
    let mut idx = 0usize;
    while idx < rest.len() {
        let tok = rest[idx].as_str();
        if tok == "--prefix" {
            idx += 1;
            let Some(val) = rest.get(idx).map(String::as_str) else {
                return Err(String::from(IOS_USAGE));
            };
            if prefix.is_some() {
                return Err(String::from(IOS_USAGE));
            }
            prefix = Some(val);
        } else if tok.starts_with("--") {
            return Err(String::from(IOS_USAGE));
        } else if target.is_none() {
            target = Some(tok);
        } else {
            return Err(String::from(IOS_USAGE));
        }
        idx += 1;
    }
    let Some(tgt) = target else {
        return Err(String::from(IOS_USAGE));
    };
    Ok((tgt, prefix))
}

fn run_ios_target(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let (target, opt_prefix) = parse_ios_run_args(rest)?;
    if target.is_empty()
        || target.len() > MAX_TARGET_PATH_BYTES
        || target.contains("..")
        || target.contains('\\')
        || has_unsafe_cli_byte(target)
    {
        return Err(format!(
            "ios: invalid target '{target}' (unsafe characters, path traversal, or length > {MAX_TARGET_PATH_BYTES} rejected)"
        ));
    }
    if !validate_ios_ipa_path(target) {
        return Err(format!(
            "ios: invalid target '{target}' (expected safe .ipa file path)"
        ));
    }

    let prefix = match opt_prefix {
        Some(pfx) => {
            if !validate_ios_prefix(pfx) {
                return Err(format!(
                    "ios: invalid prefix '{pfx}' (allowed: [a-zA-Z0-9._-]{{1,48}}, no leading '.' or '..')"
                ));
            }
            String::from(pfx)
        }
        None => derive_ios_prefix(target),
    };

    let bundle_missing = call_apps(rbus, "status", Vec::new(), "ios status")
        .ok()
        .is_some_and(|st| !p_bool(&st, "ios_bundle_present"));

    let resp = call_apps(
        rbus,
        "launch",
        vec![
            (String::from("app_id"), Value::Str(prefix.clone())),
            (String::from("domain"), Value::Str(String::from("ios"))),
            (String::from("args"), Value::Str(String::from(target))),
            (String::from("prefix"), Value::Str(prefix.clone())),
        ],
        "ios run",
    )?;
    let req_id = p_u64(&resp, "request_id");
    let dom = p_str(&resp, "domain", "ios");
    let actual_pfx = p_str(&resp, "prefix", &prefix);
    out.extend_from_slice(
        format!(
            "ios launch queued request_id={req_id} app_id={prefix} domain={dom} prefix={actual_pfx} target={target}\n"
        )
        .as_bytes(),
    );
    if bundle_missing {
        out.extend_from_slice(
            b"hint: iOS App-Domain bundle is not present (ios_bundle_present=0); install the touchHLE/Darling iOS bundle to run .ipa apps.\n",
        );
    }
    Ok(())
}

/// Executes `ios|touchhle [status | prefixes | list | reset <prefix> | [run] <path.ipa> [--prefix <name>]]`.
pub(crate) fn cmd_ios(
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
                return Err(String::from(IOS_USAGE));
            }
            let st = call_apps(rbus, "status", Vec::new(), "ios status")?;
            let running = p_bool(&st, "ios_running");
            let enabled = p_bool(&st, "ios_enabled");
            let bundle = p_bool(&st, "ios_bundle_present");
            let runtime = p_str(&st, "ios_runtime", "none");
            let touchhle = p_bool(&st, "ios_touchhle_ready");
            let sim_darling = p_bool(&st, "ios_sim_darling_ready");
            let pfx_count = p_u64(&st, "ios_prefix_count");
            out.extend_from_slice(
                format!(
                    "ios ios_running={} ios_enabled={} ios_bundle_present={} ios_runtime={} ios_touchhle_ready={} ios_sim_darling_ready={} ios_prefix_count={}\n\
                     {IOS_SCOPE_LINE}\n",
                    u8::from(running),
                    u8::from(enabled),
                    u8::from(bundle),
                    runtime,
                    u8::from(touchhle),
                    u8::from(sim_darling),
                    pfx_count,
                )
                .as_bytes(),
            );
            if !bundle {
                out.extend_from_slice(
                    b"hint: iOS App-Domain bundle is not present (ios_bundle_present=0); install the touchHLE/Darling iOS bundle to run .ipa apps.\n",
                );
            }
            Ok(())
        }
        Some("prefixes") => {
            if args.len() > 1 {
                return Err(String::from(IOS_USAGE));
            }
            let pf = call_apps(rbus, "ios_prefixes", Vec::new(), "ios prefixes")?;
            let prefixes_tsv = pf.get("prefixes").and_then(Value::as_str).unwrap_or("");
            let rows_len = prefixes_tsv
                .lines()
                .filter(|l| !l.trim().is_empty())
                .count() as u64;
            let count = p_u64(&pf, "count").max(rows_len);
            let runtime = p_str(&pf, "ios_runtime", "none");
            out.extend_from_slice(
                format!(
                    "ios prefixes ({count}, runtime={runtime}, touchhle={}, sim_darling={}, running={}):\n",
                    u8::from(p_bool(&pf, "ios_touchhle_ready")),
                    u8::from(p_bool(&pf, "ios_sim_darling_ready")),
                    u8::from(p_bool(&pf, "ios_running")),
                )
                .as_bytes(),
            );
            format_ios_prefix_rows(prefixes_tsv, out);
            Ok(())
        }
        Some("list") => {
            if args.len() > 1 {
                return Err(String::from(IOS_USAGE));
            }
            let resp = call_apps(
                rbus,
                "list",
                vec![(String::from("domain"), Value::Str(String::from("ios")))],
                "ios list",
            )?;
            let apps_tsv = resp.get("apps").and_then(Value::as_str).unwrap_or("");
            let rows_len = apps_tsv.lines().filter(|l| !l.trim().is_empty()).count() as u64;
            let count = p_u64(&resp, "count").max(rows_len);
            out.extend_from_slice(format!("ios apps ({count}):\n").as_bytes());
            format_ios_app_rows(apps_tsv, out);
            Ok(())
        }
        Some("reset") => {
            if args.len() != 2 {
                return Err(String::from(IOS_USAGE));
            }
            let prefix = args[1].as_str();
            if !validate_ios_prefix(prefix) {
                return Err(format!(
                    "ios reset: invalid prefix '{prefix}' (allowed: [a-zA-Z0-9._-]{{1,48}}, no leading '.' or '..')"
                ));
            }
            let resp = call_apps(
                rbus,
                "ios_reset_prefix",
                vec![(String::from("prefix"), Value::Str(String::from(prefix)))],
                "ios reset",
            )?;
            let req_id = p_u64(&resp, "request_id");
            let actual = p_str(&resp, "prefix", prefix);
            out.extend_from_slice(
                format!(
                    "ios reset queued request_id={req_id} prefix={actual} path=/var/apps/ios/{actual}\n"
                )
                .as_bytes(),
            );
            Ok(())
        }
        Some("run") => run_ios_target(&args[1..], rbus, out),
        Some(tok)
            if tok.contains('/')
                || tok.contains('\\')
                || tok.contains('.')
                || tok == "--prefix" =>
        {
            run_ios_target(args, rbus, out)
        }
        Some(_) => Err(String::from(IOS_USAGE)),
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

    struct MockIosBus {
        available: bool,
        ios_running: bool,
        ios_enabled: bool,
        ios_bundle_present: bool,
        ios_runtime: String,
        ios_touchhle_ready: bool,
        ios_sim_darling_ready: bool,
        prefixes_tsv: String,
        apps_tsv: String,
        list_domains: Vec<String>,
        reset_calls: Vec<String>,
        launch_calls: Vec<(String, String, String, String)>,
    }

    impl Default for MockIosBus {
        fn default() -> Self {
            Self {
                available: true,
                ios_running: true,
                ios_enabled: true,
                ios_bundle_present: true,
                ios_runtime: String::from("touchhle+darling"),
                ios_touchhle_ready: true,
                ios_sim_darling_ready: true,
                prefixes_tsv: String::from(
                    "monkeyball\ttouchhle\tarmv7\t1\tready\n\
                     com.example.sim\tdarling\tx86_64-sim\t2\tready\n",
                ),
                apps_tsv: String::from(
                    "monkeyball\tSuper Monkey Ball\t/usr/bin/touchhle\tios\tmonkeyball\tGame\n",
                ),
                list_domains: Vec::new(),
                reset_calls: Vec::new(),
                launch_calls: Vec::new(),
            }
        }
    }

    impl ShellRBus for MockIosBus {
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
                    (String::from("ios_running"), Value::Bool(self.ios_running)),
                    (String::from("ios_enabled"), Value::Bool(self.ios_enabled)),
                    (
                        String::from("ios_bundle_present"),
                        Value::Bool(self.ios_bundle_present),
                    ),
                    (
                        String::from("ios_runtime"),
                        Value::Str(self.ios_runtime.clone()),
                    ),
                    (
                        String::from("ios_touchhle_ready"),
                        Value::Bool(self.ios_touchhle_ready),
                    ),
                    (
                        String::from("ios_sim_darling_ready"),
                        Value::Bool(self.ios_sim_darling_ready),
                    ),
                    (
                        String::from("ios_prefix_count"),
                        Value::U64(cnt(&self.prefixes_tsv)),
                    ),
                ]),
                "ios_prefixes" => Value::Map(vec![
                    (String::from("count"), Value::U64(cnt(&self.prefixes_tsv))),
                    (
                        String::from("prefixes"),
                        Value::Str(self.prefixes_tsv.clone()),
                    ),
                    (
                        String::from("ios_runtime"),
                        Value::Str(self.ios_runtime.clone()),
                    ),
                    (
                        String::from("ios_touchhle_ready"),
                        Value::Bool(self.ios_touchhle_ready),
                    ),
                    (
                        String::from("ios_sim_darling_ready"),
                        Value::Bool(self.ios_sim_darling_ready),
                    ),
                    (
                        String::from("ios_bundle_present"),
                        Value::Bool(self.ios_bundle_present),
                    ),
                    (String::from("ios_running"), Value::Bool(self.ios_running)),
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
                "ios_reset_prefix" => {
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

    fn run_ios(bus: &mut MockIosBus, line: &str) -> Result<String, String> {
        let args: Vec<String> = line.split_whitespace().map(String::from).collect();
        let mut out = Vec::new();
        cmd_ios(&args, bus, &mut out)?;
        Ok(String::from_utf8(out).unwrap())
    }

    #[test]
    fn ios_status_prefixes_list_and_help_report_experimental_contract() {
        let mut bus = MockIosBus::default();
        let st = run_ios(&mut bus, "").unwrap();
        assert!(st.contains(
            "ios ios_running=1 ios_enabled=1 ios_bundle_present=1 ios_runtime=touchhle+darling ios_touchhle_ready=1 ios_sim_darling_ready=1 ios_prefix_count=2"
        ));
        assert!(st.contains(IOS_SCOPE_LINE));
        assert!(!st.contains("hint:"));
        assert_eq!(run_ios(&mut bus, "status").unwrap(), st);

        let pf = run_ios(&mut bus, "prefixes").unwrap();
        assert!(pf.contains(
            "ios prefixes (2, runtime=touchhle+darling, touchhle=1, sim_darling=1, running=1):"
        ));
        assert!(
            pf.contains("/var/apps/ios/monkeyball runtime=touchhle arch=armv7 apps=1 status=ready")
        );
        assert!(pf.contains(
            "/var/apps/ios/com.example.sim runtime=darling arch=x86_64-sim apps=2 status=ready"
        ));

        let ls = run_ios(&mut bus, "list").unwrap();
        assert_eq!(bus.list_domains, vec![String::from("ios")]);
        assert!(ls.contains("ios apps (1):"));
        assert!(ls.contains("monkeyball [ios] Super Monkey Ball"));

        // Empty prefixes/apps print (none) and missing bundle emits hint.
        bus.prefixes_tsv.clear();
        bus.apps_tsv.clear();
        bus.ios_bundle_present = false;
        assert!(run_ios(&mut bus, "prefixes").unwrap().contains("(none)"));
        assert!(run_ios(&mut bus, "list").unwrap().contains("(none)"));
        let st_missing = run_ios(&mut bus, "status").unwrap();
        assert!(st_missing.contains("ios_bundle_present=0"));
        assert!(st_missing.contains("hint:"));

        let mut help = Vec::new();
        write_ios_help_line(&mut help);
        let help_txt = String::from_utf8(help).unwrap();
        assert!(help_txt.contains("ios [status|prefixes|list|reset"));
        assert!(help_txt.contains("touchhle"));
    }

    #[test]
    fn ios_reset_and_run_support_ipa_prefixes_and_missing_bundle_hint() {
        let mut bus = MockIosBus::default();
        let rst = run_ios(&mut bus, "reset monkeyball").unwrap();
        assert!(rst.contains(
            "ios reset queued request_id=1 prefix=monkeyball path=/var/apps/ios/monkeyball"
        ));
        assert_eq!(bus.reset_calls, vec![String::from("monkeyball")]);

        // 1. `ios run <path.ipa> --prefix arcade`.
        let r1 = run_ios(
            &mut bus,
            "run /home/alice/Downloads/MonkeyBall.ipa --prefix arcade",
        )
        .unwrap();
        assert!(r1.contains(
            "ios launch queued request_id=1 app_id=arcade domain=ios prefix=arcade target=/home/alice/Downloads/MonkeyBall.ipa"
        ));
        assert!(!r1.contains("hint:"));
        assert_eq!(
            bus.launch_calls[0],
            (
                String::from("arcade"),
                String::from("ios"),
                String::from("/home/alice/Downloads/MonkeyBall.ipa"),
                String::from("arcade"),
            )
        );

        // 2. Shorthand `.ipa` derives clean prefix automatically and handles uppercase `.IPA`.
        let r2 = run_ios(&mut bus, "/home/alice/CrashBandicoot.IPA").unwrap();
        assert!(r2.contains("app_id=crashbandicoot domain=ios prefix=crashbandicoot"));
        assert_eq!(
            bus.launch_calls[1],
            (
                String::from("crashbandicoot"),
                String::from("ios"),
                String::from("/home/alice/CrashBandicoot.IPA"),
                String::from("crashbandicoot"),
            )
        );

        // 3. Missing bundle emits hint while still queueing launch.
        bus.ios_bundle_present = false;
        let r3 = run_ios(&mut bus, "run /home/alice/Demo.ipa").unwrap();
        assert!(r3.contains("app_id=demo domain=ios prefix=demo"));
        assert!(r3.contains("ios_bundle_present=0"));
        assert!(r3.contains("hint:"));

        // 4. Stem that sanitizes to empty falls back cleanly to "default"; dots collapse cleanly.
        assert_eq!(derive_ios_prefix("/home/alice/---.ipa"), "default");
        assert_eq!(derive_ios_prefix("/home/alice/a...b.ipa"), "a.b");
    }

    #[test]
    fn ios_rejects_traversal_shell_injection_bad_paths_and_prefixes() {
        let mut bus = MockIosBus::default();
        let too_long_prefix = format!("reset {}", "i".repeat(MAX_IOS_PREFIX_LEN + 1));
        let too_long_path = format!("run /home/alice/{}.ipa", "a".repeat(MAX_TARGET_PATH_BYTES));
        for bad in [
            "run /etc/passwd",
            "run readme.txt",
            "run app.apk",
            "run app.exe",
            "run .ipa",
            "run /home/alice/.hidden.ipa",
            "run /home/../escape.ipa",
            "run /home/alice/app.ipa;rm",
            "run /home/alice/app.ipa|cat",
            "run /home/alice/app.ipa&id",
            "run /home/alice/`id`.ipa",
            "run /home/alice/$HOME.ipa",
            "run /home/alice/a>b.ipa",
            "run /home/alice/a<b.ipa",
            "run /home/alice/(x).ipa",
            "run /home/alice/bad\\slash.ipa",
            "run /home/alice/app.ipa --prefix ../escape",
            "run /home/alice/app.ipa --prefix .hidden",
            "run /home/alice/app.ipa --prefix a/b",
            "run /home/alice/app.ipa --prefix a..b",
            "run /home/alice/app.ipa --prefix a --prefix b",
            "run /home/alice/app.ipa --unknown x",
            "run /home/alice/a.ipa /home/alice/b.ipa",
            "reset ../escape",
            "reset .hidden",
            "reset foo/bar",
            "reset a..b",
            "reset",
            "run",
            "run /home/alice/app.ipa --prefix",
            "status extra",
            "prefixes extra",
            "list extra",
            "unknownsub",
            too_long_prefix.as_str(),
            too_long_path.as_str(),
        ] {
            assert!(
                run_ios(&mut bus, bad).is_err(),
                "expected error for `{bad}`"
            );
        }
        assert!(!validate_ios_ipa_path("/home/alice/app\x07.ipa"));
        assert!(!validate_ios_ipa_path("/home/alice/app\n.ipa"));
        assert!(!validate_ios_ipa_path("/home/alice/app\x7f.ipa"));
        assert!(bus.reset_calls.is_empty());
        assert!(bus.launch_calls.is_empty());

        bus.available = false;
        assert!(run_ios(&mut bus, "status").unwrap_err().contains("rbus"));
    }

    #[test]
    fn touchhle_alias_dispatches_through_shell_commands_and_help() {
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
        let mut rbus = MockIosBus::default();

        let st = execute_line(
            "touchhle status",
            &mut state,
            &[],
            &mut sup,
            &mut vfs,
            &mut rbus,
        );
        assert!(
            String::from_utf8(st.output)
                .unwrap()
                .contains("ios_runtime=touchhle+darling")
        );
        let run = execute_line(
            "touchhle /home/alice/MonkeyBall.ipa",
            &mut state,
            &[],
            &mut sup,
            &mut vfs,
            &mut rbus,
        );
        assert!(
            String::from_utf8(run.output)
                .unwrap()
                .contains("domain=ios prefix=monkeyball")
        );
        let list = execute_line("ios list", &mut state, &[], &mut sup, &mut vfs, &mut rbus);
        assert!(
            String::from_utf8(list.output)
                .unwrap()
                .contains("monkeyball [ios] Super Monkey Ball")
        );
        let help = execute_line("help", &mut state, &[], &mut sup, &mut vfs, &mut rbus);
        let help_str = String::from_utf8(help.output).unwrap();
        assert!(help_str.contains("ios [status|prefixes|list|reset"));
        assert!(help_str.contains("alias: touchhle"));
    }
}
