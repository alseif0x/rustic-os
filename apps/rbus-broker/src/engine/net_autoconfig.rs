// SPDX-License-Identifier: Apache-2.0
//! Post-connect Wi-Fi & network autoconfiguration helpers (`Phase 2`):
//! - DHCP lease persistence (`mode=dhcp` ONLY on acquired lease)
//! - Firewall upgrade (`offline -> public_web`), stale `10.0.2.x` DNS rule pruning,
//!   and per-rule egress removal
//! - Automatic `/etc/ssl/ca-bundle.pem` RTC trust loading for `public_web`
//! - Persistent `/etc/net/wifi.cfg` known-profile reader/writer + encrypted `/vault`
//!   keyring passphrase storage (`wifi/<ssid>`, never plaintext on disk)

use alloc::{format, string::String, vec, vec::Vec};

use rustic_net::Protocol;
use rustic_rbus::{ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, Value};

use crate::credential_inject::KeyringEntry;
use crate::keyring::{MAX_KEYRING_SECRETS, valid_ident, valid_secret_value};

use super::net_ops::{format_ipv4, parse_ipv4_literal};
use super::{BrokerEngine, BrokerFs, DEFAULT_DNS_SERVER_IP, ExecFailure, ExecSuccess};

/// Default public web PEM root CA bundle path provisioned on Live USB and installed systems.
pub const DEFAULT_PUBLIC_CA_BUNDLE_PATH: &str = "/etc/ssl/ca-bundle.pem";
/// Persistent non-secret Wi-Fi profile metadata file on `RusticFS`.
pub const WIFI_CFG_PATH: &str = "/etc/net/wifi.cfg";
/// Maximum saved Wi-Fi profiles tracked in `/etc/net/wifi.cfg`.
pub const MAX_SAVED_WIFI_PROFILES: usize = 32;
/// QEMU user-mode SLIRP default guest IPv4 address.
pub const QEMU_SLIRP_IP: [u8; 4] = [10, 0, 2, 15];
/// QEMU user-mode SLIRP default DNS server IPv4 address.
pub const QEMU_SLIRP_DNS: [u8; 4] = [10, 0, 2, 3];

/// Non-secret saved Wi-Fi network metadata persisted in `/etc/net/wifi.cfg`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SavedWifiProfile {
    pub ssid: String,
    pub security: String,
    pub channel: u64,
    pub auto_connect: bool,
}

/// Maps an arbitrary Wi-Fi SSID to a valid keyring key identifier (`valid_ident`)
/// under app namespace `"wifi"`. Plain identifier SSIDs map 1:1 (`wifi/<ssid>`).
pub fn wifi_keyring_key(ssid: &str) -> String {
    if valid_ident(ssid) {
        return String::from(ssid);
    }
    let mut hex = String::from("h_");
    for &b in ssid.as_bytes().iter().take(31) {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

/// Parses `/etc/net/wifi.cfg` into `(last_profile, known_profiles)`.
pub(crate) fn parse_wifi_cfg(raw: &str) -> (Option<SavedWifiProfile>, Vec<SavedWifiProfile>) {
    let mut last_ssid = String::new();
    let mut last_sec = String::from("WPA3-SAE");
    let mut last_ch = 36u64;
    let mut last_auto = true;
    let mut known: Vec<SavedWifiProfile> = Vec::new();

    for line in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if let Some(v) = line.strip_prefix("ssid=") {
            last_ssid = String::from(v.trim());
        } else if let Some(v) = line.strip_prefix("security=") {
            let s = v.trim();
            if !s.is_empty() {
                last_sec = String::from(s);
            }
        } else if let Some(v) = line.strip_prefix("channel=") {
            if let Ok(ch) = v.trim().parse::<u64>() {
                last_ch = ch;
            }
        } else if let Some(v) = line.strip_prefix("auto_connect=") {
            last_auto = !matches!(v.trim(), "0" | "false" | "no");
        } else if let Some(v) = line.strip_prefix("profile=") {
            let mut parts = v.split('|');
            if let (Some(ssid), Some(sec), Some(ch_s), auto_opt) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            {
                let ssid = ssid.trim();
                let sec = sec.trim();
                if !ssid.is_empty()
                    && ssid.len() <= 32
                    && !known.iter().any(|p| p.ssid == ssid)
                    && known.len() < MAX_SAVED_WIFI_PROFILES
                {
                    let channel = ch_s.trim().parse::<u64>().unwrap_or(1);
                    let auto_connect =
                        auto_opt.is_none_or(|a| !matches!(a.trim(), "0" | "false" | "no"));
                    known.push(SavedWifiProfile {
                        ssid: String::from(ssid),
                        security: if sec.is_empty() {
                            String::from("WPA3-SAE")
                        } else {
                            String::from(sec)
                        },
                        channel,
                        auto_connect,
                    });
                }
            }
        }
    }

    let last = if !last_ssid.is_empty() && last_ssid.len() <= 32 {
        let prof = SavedWifiProfile {
            ssid: last_ssid,
            security: last_sec,
            channel: last_ch,
            auto_connect: last_auto,
        };
        if !known.iter().any(|p| p.ssid == prof.ssid) && known.len() < MAX_SAVED_WIFI_PROFILES {
            known.insert(0, prof.clone());
        }
        Some(prof)
    } else {
        known.first().cloned()
    };
    (last, known)
}

/// Encodes non-secret Wi-Fi profiles to `/etc/net/wifi.cfg` (backward-compatible with `ssid=`).
pub(crate) fn encode_wifi_cfg(last: &SavedWifiProfile, known: &[SavedWifiProfile]) -> String {
    let mut out = format!(
        "ssid={}\nsecurity={}\nchannel={}\nauto_connect={}\n",
        last.ssid, last.security, last.channel, last.auto_connect
    );
    for prof in known.iter().take(MAX_SAVED_WIFI_PROFILES) {
        out.push_str(&format!(
            "profile={}|{}|{}|{}\n",
            prof.ssid, prof.security, prof.channel, prof.auto_connect
        ));
    }
    out
}

/// Selects the effective DNS resolver IPv4 for a DHCP/static configuration,
/// falling back to `gateway` when DNS is `0.0.0.0` or a stale QEMU `10.0.2.3` on a non-SLIRP LAN.
pub const fn effective_dns_for_lease(dns: [u8; 4], gateway: [u8; 4], ip: [u8; 4]) -> [u8; 4] {
    let is_slirp = ip[0] == QEMU_SLIRP_IP[0]
        && ip[1] == QEMU_SLIRP_IP[1]
        && ip[2] == QEMU_SLIRP_IP[2]
        && ip[3] == QEMU_SLIRP_IP[3];
    let dns_is_zero = dns[0] == 0 && dns[1] == 0 && dns[2] == 0 && dns[3] == 0;
    let dns_is_slirp_stale = !is_slirp
        && dns[0] == QEMU_SLIRP_DNS[0]
        && dns[1] == QEMU_SLIRP_DNS[1]
        && dns[2] == QEMU_SLIRP_DNS[2]
        && dns[3] == QEMU_SLIRP_DNS[3];
    let gw_nonzero = gateway[0] != 0 || gateway[1] != 0 || gateway[2] != 0 || gateway[3] != 0;
    if (dns_is_zero || dns_is_slirp_stale) && gw_nonzero {
        gateway
    } else {
        dns
    }
}

/// Returns `true` if `rule_line` is a stale QEMU SLIRP DNS rule (`udp:53 10.0.2.2` or `10.0.2.3`)
/// that does NOT match the active leased DNS server or SLIRP subnet.
pub fn is_stale_slirp_dns_rule(rule_line: &str, active_dns: [u8; 4], active_ip: [u8; 4]) -> bool {
    if active_ip == QEMU_SLIRP_IP {
        return false;
    }
    let Some((host, proto, port, ip)) = parse_egress_rule_line(rule_line) else {
        return false;
    };
    if host.is_some() || proto != Protocol::Udp || port != 53 {
        return false;
    }
    match ip {
        Some(addr) if addr == DEFAULT_DNS_SERVER_IP || addr == QEMU_SLIRP_DNS => addr != active_dns,
        _ => false,
    }
}

/// Parsed egress rule tuple: `(host, protocol, port, ipv4)`.
pub type ParsedEgressRule = (Option<String>, Protocol, u16, Option<[u8; 4]>);

/// Parses one formatted rule line produced by `net-srv`'s `OP_LIST_EGRESS`
/// (`"<proto>:<port> <host[@ip]|ip>"`, e.g. `"udp:53 192.168.1.1"`, `"https:443 *"`).
pub fn parse_egress_rule_line(line: &str) -> Option<ParsedEgressRule> {
    let trimmed = line.trim();
    let (proto_port, target) = trimmed.split_once(' ')?;
    let (proto_s, port_s) = proto_port.split_once(':')?;
    let protocol = match proto_s.trim() {
        "udp" => Protocol::Udp,
        "tcp" => Protocol::Tcp,
        "https" => Protocol::Https,
        _ => return None,
    };
    let port = port_s.trim().parse::<u16>().ok().filter(|&p| p != 0)?;
    let target = target.trim();
    if target.is_empty() {
        return None;
    }
    if let Some((h, ip_s)) = target.split_once('@') {
        let ip = parse_ipv4_literal(ip_s.trim())?;
        return Some((Some(String::from(h.trim())), protocol, port, Some(ip)));
    }
    if let Some(ip) = parse_ipv4_literal(target) {
        return Some((None, protocol, port, Some(ip)));
    }
    Some((Some(String::from(target)), protocol, port, None))
}

/// Schema descriptor for `net.remove_egress` (per-rule deletion in Settings / CLI).
pub(super) fn remove_egress_action_desc() -> ActionDesc {
    ActionDesc {
        name: String::from("remove_egress"),
        description: String::from(
            "Admin: remove one egress firewall rule by formatted string or index",
        ),
        required_action: ActionMask::ADMIN,
        params: vec![
            ParamDesc {
                name: String::from("rule"),
                kind: ParamType::Str,
                required: false,
                description: String::from("Exact rule line from net.list_egress to remove"),
            },
            ParamDesc {
                name: String::from("index"),
                kind: ParamType::U64,
                required: false,
                description: String::from("Zero-based index in net.list_egress to remove"),
            },
        ],
    }
}

impl<F: BrokerFs> BrokerEngine<F> {
    /// Loads known Wi-Fi profiles from `/etc/net/wifi.cfg` into `self.wifi.saved_profiles`.
    pub(crate) fn load_wifi_profiles_from_fs(&mut self) {
        self.wifi.saved_profiles_loaded = true;
        let Ok(raw) = self.fs.read_file(WIFI_CFG_PATH) else {
            return;
        };
        let Ok(text) = core::str::from_utf8(&raw) else {
            return;
        };
        let (_, known) = parse_wifi_cfg(text);
        self.wifi.saved_profiles = known;
        self.wifi.saved_ssids = self
            .wifi
            .saved_profiles
            .iter()
            .map(|p| p.ssid.clone())
            .collect();
    }

    /// Persists sanitized non-secret Wi-Fi profile metadata to `/etc/net/wifi.cfg` and,
    /// when `save_profile` is true and `/vault` is unlocked, stores the passphrase in
    /// the encrypted keyring under `wifi/<ssid>` (never plaintext on disk).
    pub(super) fn persist_wifi_profile(
        &mut self,
        ssid: &str,
        security: &str,
        channel: u64,
        auto_connect: bool,
        passphrase: &str,
        save_profile: bool,
    ) {
        let current = SavedWifiProfile {
            ssid: String::from(ssid),
            security: String::from(security),
            channel,
            auto_connect,
        };
        self.wifi.saved_profiles.retain(|p| p.ssid != ssid);
        self.wifi.saved_profiles.insert(0, current.clone());
        if self.wifi.saved_profiles.len() > MAX_SAVED_WIFI_PROFILES {
            self.wifi.saved_profiles.truncate(MAX_SAVED_WIFI_PROFILES);
        }
        self.wifi.saved_ssids = self
            .wifi
            .saved_profiles
            .iter()
            .map(|p| p.ssid.clone())
            .collect();

        let _ = self.fs.mkdir("/etc");
        let _ = self.fs.mkdir("/etc/net");
        let cfg = encode_wifi_cfg(&current, &self.wifi.saved_profiles);
        let _ = self.fs.write_file(WIFI_CFG_PATH, cfg.as_bytes(), false);

        if save_profile && !passphrase.is_empty() && valid_secret_value(passphrase) {
            if self.ensure_keyring_unlocked().is_ok()
                && let Ok(mut map) = self.load_scoped_keyring_entries(None)
            {
                let entry_key = (String::from("wifi"), wifi_keyring_key(ssid));
                if map.contains_key(&entry_key) || map.len() < MAX_KEYRING_SECRETS {
                    map.insert(entry_key, KeyringEntry::plain(String::from(passphrase)));
                    let _ = self.save_scoped_keyring_entries(None, &map);
                }
            }
            if auto_connect {
                let _ = self.save_system_wifi_passphrase(ssid, passphrase);
            }
        }
    }

    /// Looks up a previously saved Wi-Fi passphrase from the unlocked `/vault` keyring
    /// (auto-mirroring `auto_connect` entries into `/var/wifi-system.rfsenc` if missing),
    /// falling back to `/var/wifi-system.rfsenc` when `/vault` is locked or absent.
    pub(super) fn lookup_saved_wifi_passphrase(&mut self, ssid: &str) -> Option<String> {
        if self.ensure_keyring_unlocked().is_ok()
            && let Ok(map) = self.load_scoped_keyring_entries(None)
        {
            let key = (String::from("wifi"), wifi_keyring_key(ssid));
            if let Some(entry) = map.get(&key) {
                let passphrase = entry.value.clone();
                let is_auto_connect = self
                    .wifi
                    .saved_profiles
                    .iter()
                    .any(|p| p.ssid == ssid && p.auto_connect);
                if is_auto_connect
                    && !passphrase.is_empty()
                    && valid_secret_value(&passphrase)
                    && !self.has_system_wifi_passphrase(ssid)
                {
                    let _ = self.save_system_wifi_passphrase(ssid, &passphrase);
                }
                return Some(passphrase);
            }
        }
        self.lookup_system_wifi_passphrase(ssid)
    }

    /// Configures firewall egress rules after acquiring an IP lease:
    /// - Upgrades `"offline"` -> `"public_web"` when `auto_public_web` is true.
    /// - Prunes stale `10.0.2.2`/`10.0.2.3` DNS rules unless actually leased.
    /// - Installs `udp:53 <effective_dns>` across `public_web`, `strict`, and `custom`.
    pub(super) fn autoconfig_firewall_after_lease(
        &mut self,
        leased_dns: [u8; 4],
        gateway: [u8; 4],
        ip: [u8; 4],
        auto_public_web: bool,
    ) -> (String, u64) {
        let effective_dns = effective_dns_for_lease(leased_dns, gateway, ip);
        if self.net_profile == "offline" && auto_public_web {
            self.net_profile = String::from("public_web");
            self.update_net_config_file(&[("profile", "public_dhcp")]);
        }
        let profile = self.net_profile.clone();
        if profile == "offline" {
            return (profile, 0);
        }

        let Some(net) = self.net.as_deref_mut() else {
            return (profile, 0);
        };

        let existing = net.list_egress().map(|l| l.rules).unwrap_or_default();
        let mut preserved: Vec<ParsedEgressRule> = Vec::new();
        for line in &existing {
            if is_stale_slirp_dns_rule(line, effective_dns, ip) {
                continue;
            }
            if let Some(parsed) = parse_egress_rule_line(line)
                && !preserved.contains(&parsed)
            {
                preserved.push(parsed);
            }
        }

        if net.clear_egress().is_err() {
            return (profile, existing.len() as u64);
        }

        let mut rule_count = 0u64;
        let mut has_dns_rule = false;
        let mut has_https_wild = false;
        let mut has_ntp_wild = false;

        for (host, proto, port, rule_ip) in &preserved {
            if host.is_none()
                && *proto == Protocol::Udp
                && *port == 53
                && *rule_ip == Some(effective_dns)
            {
                has_dns_rule = true;
            }
            if host.as_deref() == Some("*") && *proto == Protocol::Https && *port == 443 {
                has_https_wild = true;
            }
            if host.as_deref() == Some("*") && *proto == Protocol::Udp && *port == 123 {
                has_ntp_wild = true;
            }
            if let Ok(n) = net.allow_egress(host.as_deref(), *proto, *port, *rule_ip) {
                rule_count = n;
            }
        }

        if effective_dns != [0, 0, 0, 0]
            && !has_dns_rule
            && let Ok(n) = net.allow_egress(None, Protocol::Udp, 53, Some(effective_dns))
        {
            rule_count = n;
        }

        if profile == "public_web" {
            if !has_https_wild
                && let Ok(n) = net.allow_egress(Some("*"), Protocol::Https, 443, None)
            {
                rule_count = n;
            }
            if !has_ntp_wild && let Ok(n) = net.allow_egress(Some("*"), Protocol::Udp, 123, None) {
                rule_count = n;
            }
        }

        (profile, rule_count)
    }

    /// Automatically loads `/etc/ssl/ca-bundle.pem` with hardware CMOS/RTC epoch (`0`)
    /// whenever active profile is `"public_web"` and `net-srv` currently has `0` CA anchors.
    /// Gracefully returns `0` if `/etc/ssl/ca-bundle.pem` is absent in test environments.
    pub(super) fn auto_load_public_web_trust(&mut self) -> u64 {
        if self.net_profile != "public_web" {
            return self
                .net
                .as_deref_mut()
                .and_then(|n| n.info().ok())
                .map_or(0, |i| i.anchors);
        }
        let current_anchors = match self.net.as_deref_mut() {
            Some(net) => net.info().map_or(0, |i| i.anchors),
            None => return 0,
        };
        if current_anchors > 0 {
            return current_anchors;
        }
        let Ok(ca_bytes) = self.fs.read_file(DEFAULT_PUBLIC_CA_BUNDLE_PATH) else {
            return 0;
        };
        if ca_bytes.is_empty() {
            return 0;
        }
        let Some(net) = self.net.as_deref_mut() else {
            return 0;
        };
        if net.set_trust(&ca_bytes, 0).is_ok() {
            net.info().map_or(1, |i| i.anchors.max(1))
        } else {
            0
        }
    }

    /// Removes one egress firewall rule by exact `rule` line or zero-based `index`.
    pub(super) fn exec_net_remove_egress(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let target_rule = req.arg("rule").and_then(Value::as_str).map(str::trim);
        let target_idx = req.arg("index").and_then(Value::as_u64).map(|n| n as usize);
        if target_rule.is_none() && target_idx.is_none() {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "missing_rule_selector",
            ));
        }
        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let listed = net.list_egress().map_err(ExecFailure::from_net)?;
        let mut removed_any = false;
        let mut kept: Vec<ParsedEgressRule> = Vec::new();
        for (idx, line) in listed.rules.iter().enumerate() {
            let matches_idx = target_idx.is_some_and(|i| i == idx);
            let matches_rule = target_rule.is_some_and(|r| r == line.trim());
            if !removed_any && (matches_idx || matches_rule) {
                removed_any = true;
                continue;
            }
            if let Some(parsed) = parse_egress_rule_line(line) {
                kept.push(parsed);
            }
        }
        if !removed_any {
            return Err(ExecFailure::with_detail(
                RBusError::NotFound,
                "egress_rule_not_found",
            ));
        }
        net.clear_egress().map_err(ExecFailure::from_net)?;
        let mut count = 0u64;
        for (host, proto, port, ip) in &kept {
            count = net
                .allow_egress(host.as_deref(), *proto, *port, *ip)
                .map_err(ExecFailure::from_net)?;
        }
        let payload = Value::Map(vec![
            (String::from("removed"), Value::Bool(true)),
            (String::from("rules"), Value::U64(count)),
            (
                String::from("profile"),
                Value::Str(self.net_profile.clone()),
            ),
        ]);
        Ok((None, payload, String::from("service:net")))
    }

    pub(super) fn format_ip_str(ip: [u8; 4]) -> String {
        format_ipv4(ip)
    }
}
