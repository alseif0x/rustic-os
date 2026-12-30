// SPDX-License-Identifier: Apache-2.0
//! OTA channel configuration (`/etc/pkg/ota.conf`) and custom-port egress helpers for `/bin/store.elf`.

use alloc::{string::String, vec};
use rustic_sdk::rbus::Value;

use super::{StoreBus, parse_https_url, rbus_req};

pub const DEFAULT_PUBLIC_REPO_URL: &str =
    "https://github.com/alseif0x/rustic-os/releases/latest/download/index.sig";
pub const DEFAULT_LAN_REPO_URL: &str = "https://ota.rustic.local:8443/repo/index.sig";
pub const OTA_CONF_PATH: &str = "/etc/pkg/ota.conf";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OtaConfig {
    pub channel: String,
    pub public_repo_url: String,
    pub lan_repo_url: String,
    pub lan_repo_ip: String,
    pub auto_check: bool,
    pub auto_confirm: bool,
}

impl Default for OtaConfig {
    fn default() -> Self {
        Self {
            channel: String::from("public"),
            public_repo_url: String::from(DEFAULT_PUBLIC_REPO_URL),
            lan_repo_url: String::from(DEFAULT_LAN_REPO_URL),
            lan_repo_ip: String::new(),
            auto_check: false,
            auto_confirm: false,
        }
    }
}

fn parse_flag(raw: &str) -> bool {
    let v = raw.trim();
    v == "1" || v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("yes")
}

/// Parses `/etc/pkg/ota.conf` key=value lines into an [`OtaConfig`].
pub fn parse_ota_conf(raw: &str) -> OtaConfig {
    let mut cfg = OtaConfig::default();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "channel" => {
                cfg.channel = if val.eq_ignore_ascii_case("lan") {
                    String::from("lan")
                } else {
                    String::from("public")
                };
            }
            "repo_url" if !val.is_empty() => cfg.public_repo_url = String::from(val),
            "lan_url" if !val.is_empty() => cfg.lan_repo_url = String::from(val),
            "lan_ip" => cfg.lan_repo_ip = String::from(val),
            "auto_check" => cfg.auto_check = parse_flag(val),
            "auto_confirm" => cfg.auto_confirm = parse_flag(val),
            _ => {}
        }
    }
    cfg
}

/// Reads and parses `/etc/pkg/ota.conf` via `vfs.read` (read-only grant on `/etc/pkg`).
pub fn load_ota_conf(bus: &mut impl StoreBus) -> Option<OtaConfig> {
    let resp = bus
        .call(&rbus_req(
            "vfs",
            "read",
            OTA_CONF_PATH,
            vec![(
                String::from("path"),
                Value::Str(String::from(OTA_CONF_PATH)),
            )],
        ))
        .ok()?;
    if resp.status.is_err() {
        return None;
    }
    let content = resp.payload.get("content").and_then(Value::as_str)?;
    Some(parse_ota_conf(content))
}

/// Infers `"lan"` vs `"public"` when a caller passes an explicit `repo=` / `ip=` override.
pub fn infer_channel_for_explicit_repo(repo_url: &str, repo_ip: &str) -> &'static str {
    if !repo_ip.is_empty() {
        return "lan";
    }
    if let Some((host, port, _)) = parse_https_url(repo_url)
        && (port != 443
            || host.ends_with(".local")
            || host.eq_ignore_ascii_case("localhost")
            || host == "127.0.0.1")
    {
        return "lan";
    }
    "public"
}

/// Issues a best-effort `net.allow_egress` rule before contacting a non-443 or IP-pinned OTA server.
pub fn ensure_custom_ota_egress(bus: &mut impl StoreBus, repo_url: &str, repo_ip: &str) {
    let Some((host, port, _)) = parse_https_url(repo_url) else {
        return;
    };
    if port == 443 && repo_ip.is_empty() {
        return;
    }
    let mut args = vec![
        (String::from("protocol"), Value::Str(String::from("https"))),
        (String::from("host"), Value::Str(host)),
        (String::from("port"), Value::U64(port)),
    ];
    if !repo_ip.is_empty() {
        args.push((String::from("ip"), Value::Str(String::from(repo_ip))));
    }
    let _ = bus.call(&rbus_req("net", "allow_egress", "service:net", args));
}
