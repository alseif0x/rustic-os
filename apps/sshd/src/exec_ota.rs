// SPDX-License-Identifier: Apache-2.0
//! Remote SSH OTA management (`ota status|check|upgrade|confirm|rollback`) and
//! authorized ACPI power control (`reboot`, `poweroff`) over `RBus`.
//!
//! All OS mutations pass strictly through Ed25519-verified `pkg.sys_upgrade`
//! (`service:pkg`) while `/` stays read-only for `sshd`.
#![forbid(unsafe_code)]

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_sdk::rbus::Value;

use crate::daemon::SshBus;
use crate::exec::{
    ExecContext, ExecOutput, b_flag, err_out, kv, ok_out, rbus_call, resolve_path, s_or, u_or,
};

pub(crate) const OTA_CONF_PATH: &str = "/etc/pkg/ota.conf";
pub(crate) const TRUSTED_PUB_PATH: &str = "/etc/pkg/trusted.pub";
pub(crate) const DEFAULT_PUBLIC_REPO_URL: &str =
    "https://github.com/alseif0x/rustic-os/releases/latest/download/index.sig";
pub(crate) const DEFAULT_LAN_REPO_URL: &str = "https://ota.rustic.local:8443/repo/index.sig";
const DEFAULT_OTA_PORT: u16 = 443;
const DEFAULT_OTA_INDEX_PATH: &str = "/repo/index.sig";

const OTA_USAGE: &str = "\
usage: ota <status|check|upgrade|confirm|rollback> [args]
  ota status
  ota check [public|lan|<https://url>] [ip=<ip>] [pkg=<name>] [pubkey=<path>]
  ota upgrade [public|lan|<https://url>|</local/path.rpkg>] [ip=<ip>] [pkg=<name>] [pubkey=<path>]
  ota confirm
  ota rollback
";

/// Parsed `/etc/pkg/ota.conf` channel and automation settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OtaConfig {
    pub channel: String,
    pub repo_url: String,
    pub lan_url: String,
    pub lan_ip: Option<String>,
    pub auto_check: bool,
    pub auto_confirm: bool,
}

impl Default for OtaConfig {
    fn default() -> Self {
        Self {
            channel: String::from("public"),
            repo_url: String::from(DEFAULT_PUBLIC_REPO_URL),
            lan_url: String::from(DEFAULT_LAN_REPO_URL),
            lan_ip: None,
            auto_check: true,
            auto_confirm: true,
        }
    }
}

/// Parses `key=value` lines from `/etc/pkg/ota.conf`, applying safe defaults for omitted fields.
pub fn parse_ota_conf(raw: &str) -> OtaConfig {
    let mut cfg = OtaConfig::default();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        let Some((raw_k, raw_v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = raw_k.trim();
        let val = strip_optional_quotes(raw_v.trim());
        match key {
            "channel" => {
                if val.eq_ignore_ascii_case("lan") {
                    cfg.channel = String::from("lan");
                } else if val.eq_ignore_ascii_case("public") {
                    cfg.channel = String::from("public");
                }
            }
            "repo_url" if !val.is_empty() => cfg.repo_url = String::from(val),
            "lan_url" if !val.is_empty() => cfg.lan_url = String::from(val),
            "lan_ip" => {
                cfg.lan_ip = if val.is_empty() {
                    None
                } else {
                    Some(String::from(val))
                };
            }
            "auto_check" => {
                if let Some(b) = parse_bool_flag(val) {
                    cfg.auto_check = b;
                }
            }
            "auto_confirm" => {
                if let Some(b) = parse_bool_flag(val) {
                    cfg.auto_confirm = b;
                }
            }
            _ => {}
        }
    }
    cfg
}

fn strip_optional_quotes(s: &str) -> &str {
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

fn parse_bool_flag(val: &str) -> Option<bool> {
    if val.eq_ignore_ascii_case("1")
        || val.eq_ignore_ascii_case("true")
        || val.eq_ignore_ascii_case("yes")
        || val.eq_ignore_ascii_case("on")
    {
        Some(true)
    } else if val.eq_ignore_ascii_case("0")
        || val.eq_ignore_ascii_case("false")
        || val.eq_ignore_ascii_case("no")
        || val.eq_ignore_ascii_case("off")
    {
        Some(false)
    } else {
        None
    }
}

/// Parsed HTTPS OTA endpoint tuple.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OtaHttpsUrl {
    pub host: String,
    pub port: u16,
    pub path: String,
}

/// Strictly parses `https://host[:port][/path]` or `https://[ipv6][:port][/path]`.
pub(crate) fn parse_ota_url(raw: &str) -> Result<OtaHttpsUrl, &'static str> {
    let trimmed = raw.trim();
    if trimmed.starts_with("http://") {
        return Err("cleartext http:// is not allowed (use https://)");
    }
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err("expected https://host[:port][/path]");
    };
    if rest.is_empty() || rest.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("invalid OTA URL");
    }

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, DEFAULT_OTA_INDEX_PATH),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("missing host");
    }

    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((v6, tail)) = after_open.split_once(']') else {
            return Err("invalid IPv6 host");
        };
        if v6.is_empty() || !v6.contains(':') {
            return Err("invalid IPv6 host");
        }
        let port = if tail.is_empty() {
            DEFAULT_OTA_PORT
        } else if let Some(p_raw) = tail.strip_prefix(':') {
            p_raw
                .parse::<u16>()
                .ok()
                .filter(|&p| p != 0)
                .ok_or("invalid port")?
        } else {
            return Err("invalid host authority");
        };
        (v6, port)
    } else {
        if authority.contains('[') || authority.contains(']') {
            return Err("invalid host authority");
        }
        match authority.split_once(':') {
            Some((h, p_raw)) => {
                let port = p_raw
                    .parse::<u16>()
                    .ok()
                    .filter(|&p| p != 0)
                    .ok_or("invalid port")?;
                (h, port)
            }
            None => (authority, DEFAULT_OTA_PORT),
        }
    };

    if host.is_empty()
        || host.len() > 253
        || host.contains('?')
        || host.contains('#')
        || (!authority.starts_with('[') && host.contains(':'))
    {
        return Err("invalid host");
    }
    Ok(OtaHttpsUrl {
        host: String::from(host),
        port,
        path: String::from(path),
    })
}

#[derive(Default, Debug, PartialEq, Eq)]
struct OtaCallOptions {
    ip: Option<String>,
    pkg_name: Option<String>,
    pubkey_path: Option<String>,
}

fn is_ota_option(tok: &str) -> bool {
    tok.starts_with("ip=") || tok.starts_with("pkg=") || tok.starts_with("pubkey=")
}

fn parse_ota_options(cwd: &str, tokens: &[String], label: &str) -> Result<OtaCallOptions, String> {
    let mut opts = OtaCallOptions::default();
    for tok in tokens {
        if let Some(ip) = tok.strip_prefix("ip=") {
            let v = ip.trim();
            if v.is_empty() {
                return Err(format!("{label}: empty ip= value"));
            }
            opts.ip = Some(String::from(v));
        } else if let Some(pkg) = tok.strip_prefix("pkg=") {
            let v = pkg.trim();
            if v.is_empty() {
                return Err(format!("{label}: empty pkg= value"));
            }
            opts.pkg_name = Some(String::from(v));
        } else if let Some(pubkey) = tok.strip_prefix("pubkey=") {
            let v = pubkey.trim();
            if v.is_empty() {
                return Err(format!("{label}: empty pubkey= value"));
            }
            let resolved = resolve_path(cwd, v).map_err(|e| format!("{label}: {v}: {e}"))?;
            opts.pubkey_path = Some(resolved);
        } else {
            return Err(format!("{label}: unexpected argument '{tok}'"));
        }
    }
    Ok(opts)
}

fn load_ota_config(bus: &mut impl SshBus) -> (OtaConfig, bool) {
    match rbus_call(
        bus,
        "vfs",
        "read",
        OTA_CONF_PATH,
        vec![kv("path", Value::Str(String::from(OTA_CONF_PATH)))],
    ) {
        Ok(p) => match p.get("content") {
            Some(Value::Str(s)) => (parse_ota_conf(s), true),
            Some(Value::Bytes(b)) => {
                let text = String::from_utf8_lossy(b);
                (parse_ota_conf(&text), true)
            }
            _ => (OtaConfig::default(), false),
        },
        Err(_) => (OtaConfig::default(), false),
    }
}

fn short_hex_prefix(bytes: &[u8], max_bytes: usize) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let n = bytes.len().min(max_bytes);
    let mut out = String::with_capacity(n * 2);
    for &b in &bytes[..n] {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0f)]));
    }
    out
}

fn read_trusted_pub_status(bus: &mut impl SshBus) -> String {
    match rbus_call(
        bus,
        "vfs",
        "read",
        TRUSTED_PUB_PATH,
        vec![kv("path", Value::Str(String::from(TRUSTED_PUB_PATH)))],
    ) {
        Ok(p) => {
            let raw: &[u8] = match p.get("content") {
                Some(Value::Bytes(b)) => b.as_slice(),
                Some(Value::Str(s)) => s.as_bytes(),
                _ => b"",
            };
            if raw.is_empty() || !raw.len().is_multiple_of(32) {
                format!("invalid({}B)", raw.len())
            } else {
                let digest = rustic_crypto::sha256(raw);
                let fp = short_hex_prefix(&digest, 8);
                format!("present keys={} fp={fp}", raw.len() / 32)
            }
        }
        Err(_) => String::from("missing"),
    }
}

fn is_ipv4_literal(s: &str) -> bool {
    let mut count = 0usize;
    for part in s.split('.') {
        if part.is_empty() || part.len() > 3 || (part.len() > 1 && part.starts_with('0')) {
            return false;
        }
        if !part.bytes().all(|b| b.is_ascii_digit()) || part.parse::<u8>().is_err() {
            return false;
        }
        count += 1;
    }
    count == 4
}

fn ensure_ota_egress(bus: &mut impl SshBus, url: &OtaHttpsUrl, ip: Option<&str>) -> Option<String> {
    if url.port == DEFAULT_OTA_PORT && ip.is_none() {
        return None;
    }
    let mut args = vec![
        kv("host", Value::Str(url.host.clone())),
        kv("protocol", Value::Str(String::from("https"))),
        kv("port", Value::U64(u64::from(url.port))),
    ];
    if let Some(ip_str) = ip
        && is_ipv4_literal(ip_str)
    {
        args.push(kv("ip", Value::Str(String::from(ip_str))));
    }
    rbus_call(bus, "net", "allow_egress", "service:net", args).err()
}

fn resolve_https_target(
    target: Option<&str>,
    cfg: &OtaConfig,
    opts: &OtaCallOptions,
) -> Result<(OtaHttpsUrl, Option<String>), String> {
    let effective_target = target.unwrap_or(cfg.channel.as_str());
    let (raw_url, default_ip) = if effective_target.eq_ignore_ascii_case("public") {
        (cfg.repo_url.as_str(), None)
    } else if effective_target.eq_ignore_ascii_case("lan") {
        (cfg.lan_url.as_str(), cfg.lan_ip.clone())
    } else {
        (effective_target, None)
    };
    let parsed = parse_ota_url(raw_url).map_err(String::from)?;
    let effective_ip = opts.ip.clone().or(default_ip);
    Ok((parsed, effective_ip))
}

fn build_https_pkg_args(
    url: &OtaHttpsUrl,
    ip: Option<&str>,
    opts: &OtaCallOptions,
) -> Vec<(String, Value)> {
    let mut args = vec![
        kv("host", Value::Str(url.host.clone())),
        kv("port", Value::U64(u64::from(url.port))),
        kv("index_path", Value::Str(url.path.clone())),
    ];
    if let Some(ip_str) = ip {
        args.push(kv("ip", Value::Str(String::from(ip_str))));
    }
    if let Some(pkg) = opts.pkg_name.as_ref() {
        args.push(kv("pkg_name", Value::Str(pkg.clone())));
    }
    if let Some(pk) = opts.pubkey_path.as_ref() {
        args.push(kv("pubkey_path", Value::Str(pk.clone())));
    }
    args
}

/// Executes `ota [status|check|upgrade|confirm|rollback]` over `RBus`.
pub(crate) fn cmd_ota(args: &[String], ctx: &ExecContext, bus: &mut impl SshBus) -> ExecOutput {
    let sub = args.first().map(String::as_str).unwrap_or("status");
    let rest = if args.is_empty() { &[] } else { &args[1..] };
    match sub {
        "status" => cmd_ota_status(rest, bus),
        "check" => cmd_ota_check(rest, ctx, bus),
        "upgrade" => cmd_ota_upgrade(rest, ctx, bus),
        "confirm" => cmd_ota_confirm(rest, bus),
        "rollback" => cmd_ota_rollback(rest, bus),
        _ => err_out(String::from(OTA_USAGE), 2),
    }
}

fn cmd_ota_status(rest: &[String], bus: &mut impl SshBus) -> ExecOutput {
    if !rest.is_empty() {
        return err_out(String::from("usage: ota status\n"), 2);
    }
    let slots = match rbus_call(bus, "pkg", "slots", "service:pkg", Vec::new()) {
        Ok(p) => p,
        Err(err) => return err_out(format!("ota status: {err}\n"), 1),
    };
    let (cfg, conf_present) = load_ota_config(bus);
    let pub_status = read_trusted_pub_status(bus);

    let out = format!(
        "ota active_slot={} boot_active_slot={} boot_pending_slot={} health_confirmed={} os_version={} esp_mounted={}\n\
         ota channel={} conf={} auto_check={} auto_confirm={} trusted_pub={pub_status}\n\
         ota public={}\n\
         ota lan={} lan_ip={}\n",
        s_or(&slots, "active_slot", "A"),
        s_or(&slots, "boot_active_slot", s_or(&slots, "active_slot", "A")),
        s_or(
            &slots,
            "boot_pending_slot",
            s_or(&slots, "pending_slot", "-")
        ),
        b_flag(&slots, "health_confirmed"),
        s_or(
            &slots,
            "os_version",
            s_or(&slots, "active_version", "0.0.0")
        ),
        b_flag(&slots, "esp_mounted"),
        cfg.channel,
        if conf_present { "present" } else { "default" },
        u8::from(cfg.auto_check),
        u8::from(cfg.auto_confirm),
        cfg.repo_url,
        cfg.lan_url,
        cfg.lan_ip.as_deref().unwrap_or("-"),
    );
    ok_out(out)
}

fn cmd_ota_check(rest: &[String], ctx: &ExecContext, bus: &mut impl SshBus) -> ExecOutput {
    let (target, opt_tokens) = match rest.first() {
        Some(first) if !is_ota_option(first) => (Some(first.as_str()), &rest[1..]),
        _ => (None, rest),
    };
    let opts = match parse_ota_options(&ctx.cwd, opt_tokens, "ota check") {
        Ok(o) => o,
        Err(e) => return err_out(format!("{e}\n"), 2),
    };
    let (cfg, _) = load_ota_config(bus);
    let (url, ip) = match resolve_https_target(target, &cfg, &opts) {
        Ok(v) => v,
        Err(e) => return err_out(format!("ota check: {e}\n"), 2),
    };

    let egress_err = ensure_ota_egress(bus, &url, ip.as_deref());
    let req_args = build_https_pkg_args(&url, ip.as_deref(), &opts);
    match rbus_call(bus, "pkg", "check_update", "service:pkg", req_args) {
        Ok(p) => ok_out(format!(
            "ota update_available={} current={} available={} pkg={} bytes={} sha256={}\n",
            b_flag(&p, "update_available"),
            s_or(&p, "current_version", "-"),
            s_or(&p, "available_version", "-"),
            s_or(&p, "pkg_name", "-"),
            u_or(&p, "size_bytes"),
            s_or(&p, "sha256", "-"),
        )),
        Err(err) => {
            if let Some(eg) = egress_err {
                err_out(format!("ota check: {err} (allow_egress: {eg})\n"), 1)
            } else {
                err_out(format!("ota check: {err}\n"), 1)
            }
        }
    }
}

fn cmd_ota_upgrade(rest: &[String], ctx: &ExecContext, bus: &mut impl SshBus) -> ExecOutput {
    let (target, opt_tokens) = match rest.first() {
        Some(first) if !is_ota_option(first) => (Some(first.as_str()), &rest[1..]),
        _ => (None, rest),
    };
    let opts = match parse_ota_options(&ctx.cwd, opt_tokens, "ota upgrade") {
        Ok(o) => o,
        Err(e) => return err_out(format!("{e}\n"), 2),
    };

    let is_local_path = target.is_some_and(|t| {
        !t.eq_ignore_ascii_case("public") && !t.eq_ignore_ascii_case("lan") && !t.contains("://")
    });

    let (req_args, egress_err) = if is_local_path {
        if opts.ip.is_some() || opts.pkg_name.is_some() {
            return err_out(
                String::from("ota upgrade: ip= and pkg= options only apply to HTTPS OTA targets\n"),
                2,
            );
        }
        let raw_path = target.unwrap_or_default();
        let path = match resolve_path(&ctx.cwd, raw_path) {
            Ok(p) => p,
            Err(e) => return err_out(format!("ota upgrade: {raw_path}: {e}\n"), 2),
        };
        let mut args = vec![kv("path", Value::Str(path))];
        if let Some(pk) = opts.pubkey_path {
            args.push(kv("pubkey_path", Value::Str(pk)));
        }
        (args, None)
    } else {
        let (cfg, _) = load_ota_config(bus);
        let (url, ip) = match resolve_https_target(target, &cfg, &opts) {
            Ok(v) => v,
            Err(e) => return err_out(format!("ota upgrade: {e}\n"), 2),
        };
        let eg = ensure_ota_egress(bus, &url, ip.as_deref());
        (build_https_pkg_args(&url, ip.as_deref(), &opts), eg)
    };

    match rbus_call(bus, "pkg", "sys_upgrade", "service:pkg", req_args) {
        Ok(p) => ok_out(format!(
            "ota upgrade ok active_slot={} boot_active_slot={} boot_pending_slot={} esp_flashed={} reboot_required={} os_version={} kernel_sha256={}\n",
            s_or(&p, "active_slot", "?"),
            s_or(&p, "boot_active_slot", s_or(&p, "active_slot", "?")),
            s_or(&p, "boot_pending_slot", s_or(&p, "pending_slot", "-")),
            b_flag(&p, "esp_flashed"),
            b_flag(&p, "reboot_required"),
            s_or(&p, "os_version", s_or(&p, "active_version", "?")),
            s_or(&p, "kernel_sha256", "-"),
        )),
        Err(err) => {
            if let Some(eg) = egress_err {
                err_out(format!("ota upgrade: {err} (allow_egress: {eg})\n"), 1)
            } else {
                err_out(format!("ota upgrade: {err}\n"), 1)
            }
        }
    }
}

fn cmd_ota_confirm(rest: &[String], bus: &mut impl SshBus) -> ExecOutput {
    if !rest.is_empty() {
        return err_out(String::from("usage: ota confirm\n"), 2);
    }
    match rbus_call(bus, "pkg", "health_confirm", "service:pkg", Vec::new()) {
        Ok(p) => ok_out(format!(
            "ota confirm ok active_slot={} boot_active_slot={} boot_healthy_slot={} boot_pending_slot={} health_confirmed={} os_version={}\n",
            s_or(&p, "active_slot", "?"),
            s_or(&p, "boot_active_slot", s_or(&p, "active_slot", "?")),
            s_or(&p, "boot_healthy_slot", s_or(&p, "active_slot", "?")),
            s_or(&p, "boot_pending_slot", s_or(&p, "pending_slot", "-")),
            b_flag(&p, "health_confirmed"),
            s_or(&p, "os_version", s_or(&p, "active_version", "?")),
        )),
        Err(err) => err_out(format!("ota confirm: {err}\n"), 1),
    }
}

fn cmd_ota_rollback(rest: &[String], bus: &mut impl SshBus) -> ExecOutput {
    if !rest.is_empty() {
        return err_out(String::from("usage: ota rollback\n"), 2);
    }
    match rbus_call(bus, "pkg", "slot_rollback", "service:pkg", Vec::new()) {
        Ok(p) => ok_out(format!(
            "ota rollback ok active_slot={} boot_active_slot={} boot_healthy_slot={} boot_pending_slot={} health_confirmed={} os_version={} snapshot={}\n",
            s_or(&p, "active_slot", "?"),
            s_or(&p, "boot_active_slot", s_or(&p, "active_slot", "?")),
            s_or(&p, "boot_healthy_slot", s_or(&p, "active_slot", "?")),
            s_or(&p, "boot_pending_slot", s_or(&p, "pending_slot", "-")),
            b_flag(&p, "health_confirmed"),
            s_or(&p, "os_version", s_or(&p, "active_version", "?")),
            s_or(&p, "rolled_snapshot", s_or(&p, "rollback_snapshot", "-")),
        )),
        Err(err) => err_out(format!("ota rollback: {err}\n"), 1),
    }
}

/// Requests an authorized clean ACPI reboot via `sys.power(action="reboot")`.
pub(crate) fn cmd_reboot(args: &[String], bus: &mut impl SshBus) -> ExecOutput {
    if !args.is_empty() {
        return err_out(String::from("usage: reboot\n"), 2);
    }
    match rbus_call(
        bus,
        "sys",
        "power",
        "service:sys",
        vec![kv("action", Value::Str(String::from("reboot")))],
    ) {
        Ok(_) => ok_out(String::from("reboot scheduled\n")),
        Err(err) => err_out(format!("reboot: {err}\n"), 1),
    }
}

/// Requests an authorized clean ACPI poweroff via `sys.power(action="poweroff")`.
pub(crate) fn cmd_poweroff(args: &[String], bus: &mut impl SshBus) -> ExecOutput {
    if !args.is_empty() {
        return err_out(String::from("usage: poweroff\n"), 2);
    }
    match rbus_call(
        bus,
        "sys",
        "power",
        "service:sys",
        vec![kv("action", Value::Str(String::from("poweroff")))],
    ) {
        Ok(_) => ok_out(String::from("poweroff scheduled\n")),
        Err(err) => err_out(format!("poweroff: {err}\n"), 1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exec::execute_command_line;
    use alloc::collections::BTreeMap;
    use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError};

    struct MockOtaBus {
        files: BTreeMap<String, Value>,
        allow_egress_calls: Vec<(String, String, u64, Option<String>)>,
        pkg_calls: Vec<(String, Vec<(String, Value)>)>,
        power_actions: Vec<String>,
        fail_pkg_action: Option<(&'static str, RBusError, &'static str)>,
        fail_power: bool,
    }

    impl MockOtaBus {
        fn new() -> Self {
            let mut files = BTreeMap::new();
            files.insert(
                String::from(OTA_CONF_PATH),
                Value::Str(String::from(
                    "# RusticOS OTA config\n\
                     channel=public\n\
                     repo_url=https://github.com/alseif0x/rustic-os/releases/latest/download/index.sig\n\
                     lan_url=https://ota.rustic.local:8443/repo/index.sig\n\
                     lan_ip=192.168.1.50\n\
                     auto_check=1\n\
                     auto_confirm=1\n",
                )),
            );
            files.insert(
                String::from(TRUSTED_PUB_PATH),
                Value::Bytes(vec![0xABu8; 32]),
            );
            Self {
                files,
                allow_egress_calls: Vec::new(),
                pkg_calls: Vec::new(),
                power_actions: Vec::new(),
                fail_pkg_action: None,
                fail_power: false,
            }
        }
    }

    impl SshBus for MockOtaBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            let ok = |payload| {
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload,
                    audit_seq: 1,
                })
            };
            let err = |e: RBusError, detail: &str| {
                Ok(CallResponse {
                    status: Err(e),
                    new_version: None,
                    payload: Value::Map(vec![kv("error", Value::Str(String::from(detail)))]),
                    audit_seq: 1,
                })
            };

            if req.service == "pkg"
                && let Some((act, code, detail)) = self.fail_pkg_action
                && req.action == act
            {
                return err(code, detail);
            }

            match (req.service.as_str(), req.action.as_str()) {
                ("vfs", "read") => {
                    let path = req.arg("path").and_then(Value::as_str).unwrap_or("");
                    match self.files.get(path) {
                        Some(v) => ok(Value::Map(vec![kv("content", v.clone())])),
                        None => err(RBusError::NotFound, "not_found"),
                    }
                }
                ("net", "allow_egress") => {
                    let host = String::from(req.arg("host").and_then(Value::as_str).unwrap_or(""));
                    let proto =
                        String::from(req.arg("protocol").and_then(Value::as_str).unwrap_or(""));
                    let port = req.arg("port").and_then(Value::as_u64).unwrap_or(0);
                    let ip = req.arg("ip").and_then(Value::as_str).map(String::from);
                    self.allow_egress_calls.push((host, proto, port, ip));
                    ok(Value::Map(vec![
                        kv("allowed", Value::Bool(true)),
                        kv("rules", Value::U64(4)),
                    ]))
                }
                ("pkg", "slots") => {
                    self.pkg_calls.push((req.action.clone(), req.args.clone()));
                    ok(Value::Map(vec![
                        kv("active_slot", Value::Str(String::from("A"))),
                        kv("boot_active_slot", Value::Str(String::from("A"))),
                        kv("boot_pending_slot", Value::Str(String::from("-"))),
                        kv("health_confirmed", Value::Bool(true)),
                        kv("os_version", Value::Str(String::from("4.1.0"))),
                        kv("esp_mounted", Value::Bool(true)),
                    ]))
                }
                ("pkg", "check_update") => {
                    self.pkg_calls.push((req.action.clone(), req.args.clone()));
                    ok(Value::Map(vec![
                        kv("update_available", Value::Bool(true)),
                        kv("current_version", Value::Str(String::from("4.1.0"))),
                        kv("available_version", Value::Str(String::from("4.2.0"))),
                        kv("pkg_name", Value::Str(String::from("sys-update"))),
                        kv("size_bytes", Value::U64(14_500_000)),
                        kv(
                            "sha256",
                            Value::Str(String::from("0123456789abcdef0123456789abcdef")),
                        ),
                    ]))
                }
                ("pkg", "sys_upgrade") => {
                    self.pkg_calls.push((req.action.clone(), req.args.clone()));
                    ok(Value::Map(vec![
                        kv("active_slot", Value::Str(String::from("B"))),
                        kv("boot_active_slot", Value::Str(String::from("B"))),
                        kv("boot_pending_slot", Value::Str(String::from("B"))),
                        kv("esp_flashed", Value::Bool(true)),
                        kv("reboot_required", Value::Bool(true)),
                        kv("os_version", Value::Str(String::from("4.2.0"))),
                        kv(
                            "kernel_sha256",
                            Value::Str(String::from("deadbeefcafe1234")),
                        ),
                    ]))
                }
                ("pkg", "health_confirm") => {
                    self.pkg_calls.push((req.action.clone(), req.args.clone()));
                    ok(Value::Map(vec![
                        kv("active_slot", Value::Str(String::from("B"))),
                        kv("boot_active_slot", Value::Str(String::from("B"))),
                        kv("boot_healthy_slot", Value::Str(String::from("B"))),
                        kv("boot_pending_slot", Value::Str(String::from("-"))),
                        kv("health_confirmed", Value::Bool(true)),
                        kv("os_version", Value::Str(String::from("4.2.0"))),
                    ]))
                }
                ("pkg", "slot_rollback") => {
                    self.pkg_calls.push((req.action.clone(), req.args.clone()));
                    ok(Value::Map(vec![
                        kv("active_slot", Value::Str(String::from("A"))),
                        kv("boot_active_slot", Value::Str(String::from("A"))),
                        kv("boot_healthy_slot", Value::Str(String::from("A"))),
                        kv("boot_pending_slot", Value::Str(String::from("-"))),
                        kv("health_confirmed", Value::Bool(true)),
                        kv("os_version", Value::Str(String::from("4.1.0"))),
                        kv("rolled_snapshot", Value::Str(String::from("slot-pre-b"))),
                    ]))
                }
                ("sys", "power") => {
                    if self.fail_power {
                        return err(RBusError::Denied, "denied");
                    }
                    let act = String::from(req.arg("action").and_then(Value::as_str).unwrap_or(""));
                    self.power_actions.push(act.clone());
                    ok(Value::Map(vec![
                        kv("accepted", Value::Bool(true)),
                        kv("action", Value::Str(act)),
                    ]))
                }
                _ => err(RBusError::NotFound, "unknown"),
            }
        }

        fn clock_ticks(&self) -> u64 {
            1000
        }
        fn my_pid(&self) -> u64 {
            42
        }
        fn sleep_tick(&mut self) {}
    }

    #[test]
    fn parses_ota_conf_with_defaults_comments_and_quotes() {
        let def = parse_ota_conf("");
        assert_eq!(def.channel, "public");
        assert_eq!(def.repo_url, DEFAULT_PUBLIC_REPO_URL);
        assert_eq!(def.lan_url, DEFAULT_LAN_REPO_URL);
        assert_eq!(def.lan_ip, None);
        assert!(def.auto_check);
        assert!(def.auto_confirm);

        let parsed = parse_ota_conf(
            "\
            # comment line\n\
            channel = lan\n\
            repo_url = \"https://mirror.example.org/ota/index.sig\"\n\
            lan_url = 'https://devbox.local:9443/repo/index.sig'\n\
            lan_ip = 192.168.1.99\n\
            auto_check = 0\n\
            auto_confirm = false\n\
            ",
        );
        assert_eq!(parsed.channel, "lan");
        assert_eq!(parsed.repo_url, "https://mirror.example.org/ota/index.sig");
        assert_eq!(parsed.lan_url, "https://devbox.local:9443/repo/index.sig");
        assert_eq!(parsed.lan_ip.as_deref(), Some("192.168.1.99"));
        assert!(!parsed.auto_check);
        assert!(!parsed.auto_confirm);
    }

    #[test]
    fn executes_ota_status_check_upgrade_confirm_rollback_and_power_commands() {
        let mut bus = MockOtaBus::new();
        let mut ctx = ExecContext::new("joe");

        // 1. Bare `ota` and `ota status` report slots, channels, and trusted.pub fingerprint.
        let st = execute_command_line("ota", &mut ctx, &mut bus);
        assert_eq!(st.exit_code, 0);
        assert!(
            st.stdout
                .contains("active_slot=A boot_active_slot=A boot_pending_slot=-")
        );
        assert!(
            st.stdout
                .contains("health_confirmed=1 os_version=4.1.0 esp_mounted=1")
        );
        assert!(st.stdout.contains("channel=public conf=present"));
        assert!(st.stdout.contains("trusted_pub=present keys=1 fp="));
        assert!(st.stdout.contains("lan_ip=192.168.1.50"));

        // Missing trusted.pub is honestly reported.
        bus.files.remove(TRUSTED_PUB_PATH);
        let st_no_pub = execute_command_line("ota status", &mut ctx, &mut bus);
        assert_eq!(st_no_pub.exit_code, 0);
        assert!(st_no_pub.stdout.contains("trusted_pub=missing"));

        // 2. `ota check lan` installs exact HTTPS egress rule with protocol="https" and calls check_update.
        let chk_lan = execute_command_line("ota check lan pkg=driver-domain", &mut ctx, &mut bus);
        assert_eq!(chk_lan.exit_code, 0);
        assert_eq!(
            bus.allow_egress_calls.last(),
            Some(&(
                String::from("ota.rustic.local"),
                String::from("https"),
                8443,
                Some(String::from("192.168.1.50")),
            ))
        );
        let (last_act, last_args) = bus.pkg_calls.last().unwrap();
        assert_eq!(last_act, "check_update");
        assert!(last_args.contains(&kv("host", Value::Str(String::from("ota.rustic.local")))));
        assert!(last_args.contains(&kv("port", Value::U64(8443))));
        assert!(last_args.contains(&kv("ip", Value::Str(String::from("192.168.1.50")))));
        assert!(last_args.contains(&kv("pkg_name", Value::Str(String::from("driver-domain")))));
        assert!(chk_lan.stdout.contains(
            "ota update_available=1 current=4.1.0 available=4.2.0 pkg=sys-update bytes=14500000"
        ));

        // 3. `ota upgrade lan` calls net.allow_egress + pkg.sys_upgrade and prints structured result.
        let up_lan = execute_command_line("ota upgrade lan", &mut ctx, &mut bus);
        assert_eq!(up_lan.exit_code, 0);
        assert!(
            up_lan
                .stdout
                .contains("active_slot=B boot_active_slot=B boot_pending_slot=B")
        );
        assert!(
            up_lan
                .stdout
                .contains("esp_flashed=1 reboot_required=1 os_version=4.2.0")
        );
        assert!(up_lan.stdout.contains("kernel_sha256=deadbeefcafe1234"));

        // 4. `ota upgrade /packages/foo.rpkg` passes local path without calling allow_egress.
        let prev_egress_len = bus.allow_egress_calls.len();
        let up_local = execute_command_line(
            "ota upgrade /packages/foo.rpkg pubkey=/etc/pkg/trusted.pub",
            &mut ctx,
            &mut bus,
        );
        assert_eq!(up_local.exit_code, 0);
        assert_eq!(bus.allow_egress_calls.len(), prev_egress_len);
        let (local_act, local_args) = bus.pkg_calls.last().unwrap();
        assert_eq!(local_act, "sys_upgrade");
        assert!(local_args.contains(&kv("path", Value::Str(String::from("/packages/foo.rpkg")))));
        assert!(local_args.contains(&kv(
            "pubkey_path",
            Value::Str(String::from("/etc/pkg/trusted.pub"))
        )));

        // Reject ip= on local .rpkg upgrade.
        let bad_local = execute_command_line(
            "ota upgrade /packages/foo.rpkg ip=10.0.2.2",
            &mut ctx,
            &mut bus,
        );
        assert_eq!(bad_local.exit_code, 2);

        // Reject cleartext http:// URL.
        let bad_http = execute_command_line(
            "ota check http://insecure.test/index.sig",
            &mut ctx,
            &mut bus,
        );
        assert_eq!(bad_http.exit_code, 2);
        assert!(bad_http.stdout.contains("cleartext http://"));

        // 5. `ota confirm` and `ota rollback`.
        let conf = execute_command_line("ota confirm", &mut ctx, &mut bus);
        assert_eq!(conf.exit_code, 0);
        assert!(conf.stdout.contains("ota confirm ok active_slot=B"));
        assert!(conf.stdout.contains("health_confirmed=1"));

        let rb = execute_command_line("ota rollback", &mut ctx, &mut bus);
        assert_eq!(rb.exit_code, 0);
        assert!(rb.stdout.contains("ota rollback ok active_slot=A"));
        assert!(rb.stdout.contains("snapshot=slot-pre-b"));

        // 6. `reboot` and `poweroff`.
        let rbt = execute_command_line("reboot", &mut ctx, &mut bus);
        assert_eq!(rbt.exit_code, 0);
        assert_eq!(rbt.stdout, "reboot scheduled\n");
        let pwr = execute_command_line("poweroff", &mut ctx, &mut bus);
        assert_eq!(pwr.exit_code, 0);
        assert_eq!(pwr.stdout, "poweroff scheduled\n");
        assert_eq!(
            bus.power_actions,
            vec![String::from("reboot"), String::from("poweroff")]
        );

        // 7. Error propagation from broker.
        bus.fail_pkg_action = Some(("sys_upgrade", RBusError::Denied, "untrusted_signer"));
        let err_up = execute_command_line("ota upgrade public", &mut ctx, &mut bus);
        assert_eq!(err_up.exit_code, 1);
        assert!(err_up.stdout.contains("untrusted_signer"));

        bus.fail_power = true;
        let err_rbt = execute_command_line("reboot", &mut ctx, &mut bus);
        assert_eq!(err_rbt.exit_code, 1);
        assert!(err_rbt.stdout.contains("denied"));

        // 8. `help` documents `ota` and `reboot`.
        let help = execute_command_line("help", &mut ctx, &mut bus);
        assert_eq!(help.exit_code, 0);
        assert!(help.stdout.contains("ota "));
        assert!(help.stdout.contains("reboot"));
    }
}
