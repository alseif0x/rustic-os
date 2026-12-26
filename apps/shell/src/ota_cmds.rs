// SPDX-License-Identifier: Apache-2.0
//! M89 user-facing OTA shell commands: `pkg check-update`, `pkg sys-upgrade`,
//! and enriched `pkg slots` formatting over `RBus` (`service:pkg`).
#![forbid(unsafe_code)]

use alloc::{format, string::String, vec, vec::Vec};
use core::fmt::Write;
use rustic_sdk::rbus::{CallRequest, Value};

use crate::{fs_cmds::resolve_path, m4_cmds::call_error_detail, rbus_cmds::ShellRBus};

pub const DEFAULT_OTA_PORT: u16 = 443;
pub const DEFAULT_OTA_INDEX_PATH: &str = "/repo/index.sig";

const CHECK_UPDATE_USAGE: &str =
    "usage: pkg check-update <https://host[:port][/path]> [ip=<ip>] [pubkey=<path>] [pkg=<name>]";
const SYS_UPGRADE_USAGE: &str = "usage: pkg sys-upgrade <https://... | /local/path.rpkg> [ip=<ip>] [pubkey=<path>] [pkg=<name>]";

/// Parsed components of an HTTPS OTA repository index URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OtaUrl {
    pub host: String,
    pub port: u16,
    pub path: String,
}

#[derive(Default, Debug, PartialEq, Eq)]
struct OtaOptions {
    ip: Option<String>,
    pubkey_path: Option<String>,
    pkg_name: Option<String>,
}

/// Parses `https://host[:port][/path]` or `https://[ipv6][:port][/path]`.
///
/// Defaults port to `443` and path to `/repo/index.sig`. Cleartext `http://`
/// and malformed authorities are rejected.
pub fn parse_ota_url(raw: &str) -> Result<OtaUrl, String> {
    let trimmed = raw.trim();
    if trimmed.starts_with("http://") {
        return Err(String::from(
            "invalid OTA URL: cleartext http:// is not allowed (use https://)",
        ));
    }
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err(format!(
            "invalid OTA URL '{trimmed}': expected https://host[:port][/path]"
        ));
    };
    if rest.is_empty() || rest.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(format!("invalid OTA URL '{trimmed}'"));
    }

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, DEFAULT_OTA_INDEX_PATH),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(format!("invalid OTA URL '{trimmed}': missing host"));
    }

    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((v6, tail)) = after_open.split_once(']') else {
            return Err(format!("invalid OTA URL '{trimmed}': unclosed IPv6 host"));
        };
        if v6.is_empty() || !v6.contains(':') {
            return Err(format!("invalid OTA URL '{trimmed}': invalid IPv6 host"));
        }
        let port = if tail.is_empty() {
            DEFAULT_OTA_PORT
        } else {
            let Some(port_raw) = tail.strip_prefix(':') else {
                return Err(format!("invalid OTA URL '{trimmed}': invalid port syntax"));
            };
            parse_ota_port(port_raw, trimmed)?
        };
        (v6, port)
    } else {
        if authority.contains('[') || authority.contains(']') {
            return Err(format!("invalid OTA URL '{trimmed}': malformed brackets"));
        }
        match authority.split_once(':') {
            Some((h, port_raw)) => (h, parse_ota_port(port_raw, trimmed)?),
            None => (authority, DEFAULT_OTA_PORT),
        }
    };

    if host.is_empty()
        || host.contains('?')
        || host.contains('#')
        || (!authority.starts_with('[') && host.contains(':'))
    {
        return Err(format!("invalid OTA URL '{trimmed}': invalid host"));
    }
    if !path.starts_with('/') {
        return Err(format!(
            "invalid OTA URL '{trimmed}': path must start with '/'"
        ));
    }

    Ok(OtaUrl {
        host: String::from(host),
        port,
        path: String::from(path),
    })
}

fn parse_ota_port(raw: &str, url: &str) -> Result<u16, String> {
    raw.parse::<u16>()
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| format!("invalid OTA URL '{url}': invalid port '{raw}'"))
}

fn parse_ota_options(
    cwd: &str,
    tokens: &[String],
    label: &str,
    usage: &str,
) -> Result<OtaOptions, String> {
    let mut opts = OtaOptions::default();
    for tok in tokens {
        if let Some(ip) = tok.strip_prefix("ip=") {
            if ip.is_empty() {
                return Err(format!("{label}: empty ip= value ({usage})"));
            }
            opts.ip = Some(String::from(ip));
        } else if let Some(pubkey) = tok.strip_prefix("pubkey=") {
            if pubkey.is_empty() {
                return Err(format!("{label}: empty pubkey= value ({usage})"));
            }
            let resolved =
                resolve_path(cwd, pubkey).map_err(|e| format!("{label}: {pubkey}: {e}"))?;
            opts.pubkey_path = Some(resolved);
        } else if let Some(pkg) = tok.strip_prefix("pkg=") {
            if pkg.is_empty() {
                return Err(format!("{label}: empty pkg= value ({usage})"));
            }
            opts.pkg_name = Some(String::from(pkg));
        } else {
            return Err(format!("{label}: unexpected argument '{tok}' ({usage})"));
        }
    }
    Ok(opts)
}

/// Returns a short (up to 16-char) printable prefix of a SHA-256 hex digest, or `"-"`.
pub fn short_sha(sha: &str) -> &str {
    let trimmed = sha.trim();
    if trimmed.is_empty() || trimmed == "-" {
        "-"
    } else if trimmed.is_ascii() && trimmed.len() > 16 {
        &trimmed[..16]
    } else {
        trimmed
    }
}

fn call_pkg(
    rbus: &mut impl ShellRBus,
    action: &str,
    args: Vec<(String, Value)>,
    label: &str,
) -> Result<Value, String> {
    let req = CallRequest {
        service: String::from("pkg"),
        action: String::from(action),
        resource: String::from("service:pkg"),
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

/// Executes `pkg check-update <https://host[:port][/path]> [ip=<ip>] [pubkey=<path>] [pkg=<name>]`.
pub fn cmd_pkg_check_update(
    cwd: &str,
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let Some(raw_url) = rest.first().map(String::as_str) else {
        return Err(String::from(CHECK_UPDATE_USAGE));
    };
    let url = parse_ota_url(raw_url).map_err(|e| format!("pkg check-update: {e}"))?;
    let opts = parse_ota_options(cwd, &rest[1..], "pkg check-update", CHECK_UPDATE_USAGE)?;

    let mut args = vec![
        (String::from("host"), Value::Str(url.host)),
        (String::from("port"), Value::U64(u64::from(url.port))),
        (String::from("index_path"), Value::Str(url.path)),
    ];
    if let Some(ip) = opts.ip {
        args.push((String::from("ip"), Value::Str(ip)));
    }
    if let Some(pubkey_path) = opts.pubkey_path {
        args.push((String::from("pubkey_path"), Value::Str(pubkey_path)));
    }
    if let Some(pkg_name) = opts.pkg_name {
        args.push((String::from("pkg_name"), Value::Str(pkg_name)));
    }

    let payload = call_pkg(rbus, "check_update", args, "pkg check-update")?;
    let update_available = u8::from(
        payload
            .get("update_available")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    );
    let current = payload
        .get("current_version")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("-");
    let available = payload
        .get("available_version")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("-");
    let pkg_name = payload
        .get("pkg_name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("-");
    let size_bytes = payload
        .get("size_bytes")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let sha256 = payload
        .get("sha256")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("-");

    let line = format!(
        "ota update_available={update_available} current={current} available={available} pkg={pkg_name} bytes={size_bytes} sha256={sha256}\n"
    );
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

/// Executes `pkg sys-upgrade <https://... | /local/path.rpkg> [ip=<ip>] [pubkey=<path>] [pkg=<name>]`.
pub fn cmd_pkg_sys_upgrade(
    cwd: &str,
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    let Some(target) = rest.first().map(String::as_str) else {
        return Err(String::from(SYS_UPGRADE_USAGE));
    };
    if target.starts_with("http://") {
        return Err(String::from(
            "pkg sys-upgrade: cleartext http:// is not allowed (use https://)",
        ));
    }

    let opts = parse_ota_options(cwd, &rest[1..], "pkg sys-upgrade", SYS_UPGRADE_USAGE)?;
    let mut args = Vec::new();
    if target.starts_with("https://") {
        let url = parse_ota_url(target).map_err(|e| format!("pkg sys-upgrade: {e}"))?;
        args.push((String::from("host"), Value::Str(url.host)));
        args.push((String::from("port"), Value::U64(u64::from(url.port))));
        args.push((String::from("index_path"), Value::Str(url.path)));
        if let Some(ip) = opts.ip {
            args.push((String::from("ip"), Value::Str(ip)));
        }
        if let Some(pubkey_path) = opts.pubkey_path {
            args.push((String::from("pubkey_path"), Value::Str(pubkey_path)));
        }
        if let Some(pkg_name) = opts.pkg_name {
            args.push((String::from("pkg_name"), Value::Str(pkg_name)));
        }
    } else {
        if opts.ip.is_some() || opts.pkg_name.is_some() {
            return Err(String::from(
                "pkg sys-upgrade: ip= and pkg= options only apply to https:// OTA URLs",
            ));
        }
        let local_path =
            resolve_path(cwd, target).map_err(|e| format!("pkg sys-upgrade: {target}: {e}"))?;
        args.push((String::from("path"), Value::Str(local_path)));
        if let Some(pubkey_path) = opts.pubkey_path {
            args.push((String::from("pubkey_path"), Value::Str(pubkey_path)));
        }
    }

    let payload = call_pkg(rbus, "sys_upgrade", args, "pkg sys-upgrade")?;
    let active_slot = payload
        .get("active_slot")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("?");
    let active_version = payload
        .get("active_version")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("?");
    let esp_flashed = u8::from(
        payload
            .get("esp_flashed")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    );
    let boot_slot = payload
        .get("boot_active_slot")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("-");
    let reboot_required = u8::from(
        payload
            .get("reboot_required")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    );
    let kernel_sha = short_sha(
        payload
            .get("kernel_sha256")
            .and_then(Value::as_str)
            .unwrap_or("-"),
    );

    let line = format!(
        "sys-upgrade ok slot={active_slot} version={active_version} esp_flashed={esp_flashed} boot_slot={boot_slot} reboot_required={reboot_required} kernel_sha={kernel_sha}\n"
    );
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

/// Formats `pkg.slots` payload, preserving existing `active=` / `version=` / `health=`
/// fields and cleanly appending M89 ESP boot metadata when present.
pub fn format_slots_line(payload: &Value) -> String {
    let active = payload
        .get("active_slot")
        .and_then(Value::as_str)
        .unwrap_or("?");
    let version = payload
        .get("active_version")
        .and_then(Value::as_str)
        .unwrap_or("?");
    let pending = payload
        .get("pending_slot")
        .and_then(Value::as_str)
        .unwrap_or("-");
    let snap = payload
        .get("rollback_snapshot")
        .and_then(Value::as_str)
        .unwrap_or("-");
    let healthy = payload
        .get("health_confirmed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let health = if healthy { "confirmed" } else { "pending" };

    let mut line = format!(
        "slots active={active} version={version} health={health} pending={pending} rollback={snap}"
    );
    if let Some(esp_mounted) = payload.get("esp_mounted").and_then(Value::as_bool) {
        let _ = write!(line, " esp_mounted={}", u8::from(esp_mounted));
    }
    if let Some(boot_slot) = payload
        .get("boot_active_slot")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        let _ = write!(line, " boot_slot={boot_slot}");
    }
    if let Some(boot_healthy) = payload
        .get("boot_healthy_slot")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        let _ = write!(line, " boot_healthy={boot_healthy}");
    }
    if let Some(os_version) = payload
        .get("os_version")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        let _ = write!(line, " os_version={os_version}");
    }
    line.push('\n');
    line
}

/// Executes `pkg slots` via `pkg.slots` on `service:pkg`.
pub fn cmd_pkg_slots(
    rest: &[String],
    rbus: &mut impl ShellRBus,
    out: &mut Vec<u8>,
) -> Result<(), String> {
    if !rest.is_empty() {
        return Err(String::from("usage: pkg slots"));
    }
    let payload = call_pkg(rbus, "slots", Vec::new(), "pkg slots")?;
    let line = format_slots_line(&payload);
    out.extend_from_slice(line.as_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use rustic_sdk::rbus::{
        AuditEntry, CallResponse, GrantId, GrantIssuePayload, GrantRecord, RBusError, ServiceDesc,
        SubjectId,
    };

    struct MockOtaBus {
        calls: Vec<CallRequest>,
        fail_with: Option<(RBusError, &'static str)>,
        enriched_slots: bool,
    }

    impl MockOtaBus {
        fn new() -> Self {
            Self {
                calls: Vec::new(),
                fail_with: None,
                enriched_slots: true,
            }
        }
    }

    impl ShellRBus for MockOtaBus {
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
            Ok(vec![String::from("pkg")])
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
            assert_eq!(req.service, "pkg");
            assert_eq!(req.resource, "service:pkg");
            self.calls.push(req.clone());
            if let Some((err, detail)) = self.fail_with {
                return Ok(CallResponse {
                    status: Err(err),
                    new_version: None,
                    payload: Value::Map(vec![(
                        String::from("error"),
                        Value::Str(String::from(detail)),
                    )]),
                    audit_seq: 1,
                });
            }
            let payload = match req.action.as_str() {
                "check_update" => Value::Map(vec![
                    (String::from("update_available"), Value::Bool(true)),
                    (
                        String::from("current_version"),
                        Value::Str(String::from("4.1.0")),
                    ),
                    (
                        String::from("available_version"),
                        Value::Str(String::from("4.1.1")),
                    ),
                    (
                        String::from("pkg_name"),
                        Value::Str(
                            req.arg("pkg_name")
                                .and_then(Value::as_str)
                                .unwrap_or("sys-update")
                                .to_string(),
                        ),
                    ),
                    (
                        String::from("path"),
                        Value::Str(String::from("/repo/sys-update.rpkg")),
                    ),
                    (String::from("size_bytes"), Value::U64(420_000)),
                    (
                        String::from("sha256"),
                        Value::Str(String::from(
                            "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
                        )),
                    ),
                ]),
                "sys_upgrade" => Value::Map(vec![
                    (String::from("active_slot"), Value::Str(String::from("B"))),
                    (
                        String::from("active_version"),
                        Value::Str(String::from("4.1.1")),
                    ),
                    (String::from("pending_slot"), Value::Str(String::from("B"))),
                    (
                        String::from("rollback_snapshot"),
                        Value::Str(String::from("sys-pre-upgrade-1")),
                    ),
                    (String::from("health_confirmed"), Value::Bool(false)),
                    (String::from("upgrade_seq"), Value::U64(1)),
                    (String::from("esp_mounted"), Value::Bool(true)),
                    (
                        String::from("boot_active_slot"),
                        Value::Str(String::from("B")),
                    ),
                    (
                        String::from("boot_healthy_slot"),
                        Value::Str(String::from("A")),
                    ),
                    (
                        String::from("boot_pending_slot"),
                        Value::Str(String::from("B")),
                    ),
                    (String::from("boot_attempts"), Value::U64(0)),
                    (String::from("boot_rollbacks"), Value::U64(0)),
                    (
                        String::from("os_version"),
                        Value::Str(String::from("4.1.1")),
                    ),
                    (String::from("esp_flashed"), Value::Bool(true)),
                    (
                        String::from("kernel_sha256"),
                        Value::Str(String::from(
                            "0123456789abcdef99999999999999990123456789abcdef9999999999999999",
                        )),
                    ),
                    (String::from("reboot_required"), Value::Bool(true)),
                ]),
                "slots" => {
                    let mut fields = vec![
                        (String::from("active_slot"), Value::Str(String::from("A"))),
                        (
                            String::from("active_version"),
                            Value::Str(String::from("4.1.0")),
                        ),
                        (String::from("pending_slot"), Value::Str(String::from("-"))),
                        (
                            String::from("rollback_snapshot"),
                            Value::Str(String::from("sys-pre-1")),
                        ),
                        (String::from("health_confirmed"), Value::Bool(true)),
                        (String::from("upgrade_seq"), Value::U64(2)),
                    ];
                    if self.enriched_slots {
                        fields.extend([
                            (String::from("esp_mounted"), Value::Bool(true)),
                            (
                                String::from("boot_active_slot"),
                                Value::Str(String::from("A")),
                            ),
                            (
                                String::from("boot_healthy_slot"),
                                Value::Str(String::from("A")),
                            ),
                            (
                                String::from("os_version"),
                                Value::Str(String::from("4.1.0")),
                            ),
                        ]);
                    }
                    Value::Map(fields)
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
    fn parse_ota_url_handles_defaults_ports_ipv6_and_rejects_cleartext() {
        assert_eq!(
            parse_ota_url("https://ota.rustic.local").unwrap(),
            OtaUrl {
                host: s("ota.rustic.local"),
                port: 443,
                path: s("/repo/index.sig"),
            }
        );
        assert_eq!(
            parse_ota_url("https://ota.rustic.local:8443/custom/index.sig").unwrap(),
            OtaUrl {
                host: s("ota.rustic.local"),
                port: 8443,
                path: s("/custom/index.sig"),
            }
        );
        assert_eq!(
            parse_ota_url("https://[fec0::2]:9443").unwrap(),
            OtaUrl {
                host: s("fec0::2"),
                port: 9443,
                path: s("/repo/index.sig"),
            }
        );
        assert_eq!(
            parse_ota_url("https://[2001:db8::1]/ota/index.sig").unwrap(),
            OtaUrl {
                host: s("2001:db8::1"),
                port: 443,
                path: s("/ota/index.sig"),
            }
        );

        assert!(parse_ota_url("http://ota.rustic.local/repo/index.sig").is_err());
        assert!(parse_ota_url("ota.rustic.local/repo/index.sig").is_err());
        assert!(parse_ota_url("https://ota.rustic.local:0/repo/index.sig").is_err());
        assert!(parse_ota_url("https://ota.rustic.local:70000/repo/index.sig").is_err());
        assert!(parse_ota_url("https:///repo/index.sig").is_err());
        assert!(parse_ota_url("https://ota.rustic.local/has space").is_err());
    }

    #[test]
    fn pkg_check_update_dispatches_args_and_formats_output() {
        let mut bus = MockOtaBus::new();
        let mut out = Vec::new();
        cmd_pkg_check_update(
            "/etc/pkg",
            &[
                s("https://ota.rustic.local:8443"),
                s("ip=10.0.2.2"),
                s("pubkey=ota.pub"),
                s("pkg=sys-update"),
            ],
            &mut bus,
            &mut out,
        )
        .unwrap();

        assert_eq!(bus.calls.len(), 1);
        let req = &bus.calls[0];
        assert_eq!(req.action, "check_update");
        assert_eq!(
            req.arg("host").and_then(Value::as_str),
            Some("ota.rustic.local")
        );
        assert_eq!(req.arg("port").and_then(Value::as_u64), Some(8443));
        assert_eq!(
            req.arg("index_path").and_then(Value::as_str),
            Some("/repo/index.sig")
        );
        assert_eq!(req.arg("ip").and_then(Value::as_str), Some("10.0.2.2"));
        assert_eq!(
            req.arg("pubkey_path").and_then(Value::as_str),
            Some("/etc/pkg/ota.pub")
        );
        assert_eq!(
            req.arg("pkg_name").and_then(Value::as_str),
            Some("sys-update")
        );
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "ota update_available=1 current=4.1.0 available=4.1.1 pkg=sys-update bytes=420000 sha256=abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\n"
        );

        bus.fail_with = Some((RBusError::Denied, "untrusted_ca"));
        let err = cmd_pkg_check_update(
            "/",
            &[s("https://ota.rustic.local:8443/repo/index.sig")],
            &mut bus,
            &mut Vec::new(),
        )
        .unwrap_err();
        assert!(err.contains("untrusted_ca"), "unexpected error: {err}");
    }

    #[test]
    fn pkg_sys_upgrade_supports_https_and_local_rpkg_targets() {
        let mut bus = MockOtaBus::new();

        let mut out = Vec::new();
        cmd_pkg_sys_upgrade(
            "/",
            &[
                s("https://ota.rustic.local:8443/repo/index.sig"),
                s("ip=192.168.1.50"),
                s("pubkey=/etc/pkg/ota-trusted.pub"),
                s("pkg=sys-update"),
            ],
            &mut bus,
            &mut out,
        )
        .unwrap();
        let req = &bus.calls[0];
        assert_eq!(req.action, "sys_upgrade");
        assert_eq!(
            req.arg("host").and_then(Value::as_str),
            Some("ota.rustic.local")
        );
        assert_eq!(req.arg("port").and_then(Value::as_u64), Some(8443));
        assert_eq!(
            req.arg("index_path").and_then(Value::as_str),
            Some("/repo/index.sig")
        );
        assert_eq!(req.arg("ip").and_then(Value::as_str), Some("192.168.1.50"));
        assert_eq!(
            req.arg("pubkey_path").and_then(Value::as_str),
            Some("/etc/pkg/ota-trusted.pub")
        );
        assert_eq!(
            req.arg("pkg_name").and_then(Value::as_str),
            Some("sys-update")
        );
        assert!(req.arg("path").is_none());
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "sys-upgrade ok slot=B version=4.1.1 esp_flashed=1 boot_slot=B reboot_required=1 kernel_sha=0123456789abcdef\n"
        );

        let mut out2 = Vec::new();
        cmd_pkg_sys_upgrade(
            "/packages",
            &[s("sys-update.rpkg"), s("pubkey=/etc/pkg/trusted.pub")],
            &mut bus,
            &mut out2,
        )
        .unwrap();
        let req2 = &bus.calls[1];
        assert_eq!(req2.action, "sys_upgrade");
        assert_eq!(
            req2.arg("path").and_then(Value::as_str),
            Some("/packages/sys-update.rpkg")
        );
        assert_eq!(
            req2.arg("pubkey_path").and_then(Value::as_str),
            Some("/etc/pkg/trusted.pub")
        );
        assert!(req2.arg("host").is_none());
        assert!(
            String::from_utf8(out2)
                .unwrap()
                .starts_with("sys-upgrade ok slot=B version=4.1.1 esp_flashed=1")
        );

        assert!(
            cmd_pkg_sys_upgrade(
                "/",
                &[s("http://ota.rustic.local/repo/index.sig")],
                &mut bus,
                &mut Vec::new(),
            )
            .is_err()
        );
        assert!(
            cmd_pkg_sys_upgrade(
                "/",
                &[s("/packages/sys-update.rpkg"), s("ip=10.0.2.2")],
                &mut bus,
                &mut Vec::new(),
            )
            .is_err()
        );
    }

    #[test]
    fn pkg_slots_preserves_legacy_output_and_appends_esp_metadata() {
        let mut bus = MockOtaBus::new();

        bus.enriched_slots = false;
        let mut legacy_out = Vec::new();
        cmd_pkg_slots(&[], &mut bus, &mut legacy_out).unwrap();
        assert_eq!(
            String::from_utf8(legacy_out).unwrap(),
            "slots active=A version=4.1.0 health=confirmed pending=- rollback=sys-pre-1\n"
        );

        bus.enriched_slots = true;
        let mut enriched_out = Vec::new();
        cmd_pkg_slots(&[], &mut bus, &mut enriched_out).unwrap();
        assert_eq!(
            String::from_utf8(enriched_out).unwrap(),
            "slots active=A version=4.1.0 health=confirmed pending=- rollback=sys-pre-1 esp_mounted=1 boot_slot=A boot_healthy=A os_version=4.1.0\n"
        );
    }
}
