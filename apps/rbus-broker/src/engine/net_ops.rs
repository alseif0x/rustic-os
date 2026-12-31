// SPDX-License-Identifier: Apache-2.0
//! `net.*` DNS, dual-stack IPv4/IPv6 HTTPS, WebSocket, SNTP, and per-app egress firewall handlers.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use rustic_net::{HttpMethod, Protocol};
use rustic_rbus::{ActionMask, CallRequest, RBusError, Value};

use crate::net_client::{HttpsResult, NetBackend};

use super::*;

impl<F: BrokerFs> BrokerEngine<F> {
    fn build_net_info_payload(
        &self,
        info: crate::net_client::NetInfo,
        v6_info: crate::net_client::Ipv6Info,
    ) -> Value {
        let (v6_global, v6_gw) = (v6_info.global, v6_info.gateway);
        let mac_str = format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            info.mac[0], info.mac[1], info.mac[2], info.mac[3], info.mac[4], info.mac[5]
        );
        let fmt_ip = |ip: [u8; 4]| format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]);
        let ipv6_ll =
            rustic_net::ipv6::format_ipv6(rustic_net::ipv6::link_local_from_mac(info.mac));
        let ipv6_global_str = v6_global
            .map(rustic_net::ipv6::format_ipv6)
            .unwrap_or_default();
        let ipv6_gw_str = v6_gw.map(rustic_net::ipv6::format_ipv6).unwrap_or_default();
        Value::Map(vec![
            (String::from("mac"), Value::Str(mac_str)),
            (String::from("ip"), Value::Str(fmt_ip(info.ip))),
            (String::from("netmask"), Value::Str(fmt_ip(info.netmask))),
            (String::from("gateway"), Value::Str(fmt_ip(info.gateway))),
            (String::from("dns"), Value::Str(fmt_ip(info.dns_server))),
            (String::from("ipv6"), Value::Str(ipv6_ll)),
            (String::from("ipv6_global"), Value::Str(ipv6_global_str)),
            (String::from("ipv6_gateway"), Value::Str(ipv6_gw_str)),
            (String::from("rules"), Value::U64(info.rules)),
            (String::from("anchors"), Value::U64(info.anchors)),
            (String::from("dhcp"), Value::Bool(info.dhcp_acquired)),
            (
                String::from("profile"),
                Value::Str(self.net_profile.clone()),
            ),
            (String::from("ntp_synced"), Value::Bool(self.ntp_synced)),
            (
                String::from("ntp_offset_secs"),
                Value::Str(format!("{}", self.ntp_offset_secs)),
            ),
            (
                String::from("ntp_unix_secs"),
                Value::U64(self.ntp_unix_secs),
            ),
        ])
    }

    pub(super) fn exec_net_info(&mut self) -> Result<ExecSuccess, ExecFailure> {
        if self.net.is_none() {
            return Err(ExecFailure::with_detail(
                RBusError::Unsupported,
                "net_unavailable",
            ));
        }
        let now_tick = self.last_tick;
        if self.net_info_backoff.in_backoff(now_tick) {
            if let Some((info, v6_info)) = self.cached_net_info {
                let payload = self.build_net_info_payload(info, v6_info);
                return Ok((None, payload, String::from("service:net")));
            }
            return Err(ExecFailure::with_detail(RBusError::Io, "timeout"));
        }
        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let info = match net.info() {
            Ok(info) => info,
            Err(err) => {
                if err.detail == "timeout" || err.rbus_error == RBusError::Io {
                    self.net_info_backoff.record_timeout(now_tick);
                    if err.detail == "timeout"
                        && let Some((cached_info, cached_v6)) = self.cached_net_info
                    {
                        let payload = self.build_net_info_payload(cached_info, cached_v6);
                        return Ok((None, payload, String::from("service:net")));
                    }
                }
                return Err(ExecFailure::from_net(err));
            }
        };
        let v6_info = match net.ipv6_info() {
            Ok(v6) => {
                self.net_info_backoff.record_success();
                v6
            }
            Err(err) => {
                if err.detail == "timeout" || err.rbus_error == RBusError::Io {
                    self.net_info_backoff.record_timeout(now_tick);
                }
                self.cached_net_info.map(|(_, v6)| v6).unwrap_or_default()
            }
        };
        self.cached_net_info = Some((info, v6_info));
        let payload = self.build_net_info_payload(info, v6_info);
        Ok((None, payload, String::from("service:net")))
    }

    pub(super) fn exec_net_load_trust(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let ca_raw = optional_str_arg(req, "ca_path")?.unwrap_or(DEFAULT_SSL_CA_PATH);
        let epoch_opt = optional_str_arg(req, "epoch_path")?;
        let ca_path = normalize_workspace_path(ca_raw)
            .map_err(|err| ExecFailure::with_detail(err, "invalid_path"))?;

        let ca_der = self
            .fs
            .read_file(&ca_path)
            .map_err(|err| ExecFailure::with_detail(map_vfs_error(err), "missing_ca_der"))?;

        // When `epoch_path == "rtc"`, pass `epoch = 0` so `net-srv` validates X.509
        // timestamps directly against the live hardware CMOS/RTC wall-clock (`WALL_NS`).
        // When `epoch_path` is omitted, read `/etc/ssl/epoch.txt` if present, or fall back
        // to live hardware CMOS/RTC (`0`) if no static epoch file exists.
        let epoch = match epoch_opt {
            Some("rtc") => 0u64,
            Some(explicit) => {
                let epoch_path = normalize_workspace_path(explicit)
                    .map_err(|err| ExecFailure::with_detail(err, "invalid_path"))?;
                let epoch_bytes = self
                    .fs
                    .read_file(&epoch_path)
                    .map_err(|err| ExecFailure::with_detail(map_vfs_error(err), "missing_epoch"))?;
                let epoch_str = core::str::from_utf8(&epoch_bytes)
                    .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "invalid_epoch"))?
                    .trim();
                epoch_str
                    .parse::<u64>()
                    .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "invalid_epoch"))?
            }
            None => match self.fs.read_file(DEFAULT_SSL_EPOCH_PATH) {
                Ok(epoch_bytes) => {
                    let epoch_str = core::str::from_utf8(&epoch_bytes)
                        .map_err(|_| ExecFailure::with_detail(RBusError::Invalid, "invalid_epoch"))?
                        .trim();
                    epoch_str.parse::<u64>().map_err(|_| {
                        ExecFailure::with_detail(RBusError::Invalid, "invalid_epoch")
                    })?
                }
                Err(VfsError::NotFound) => 0u64,
                Err(err) => {
                    return Err(ExecFailure::with_detail(
                        map_vfs_error(err),
                        "missing_epoch",
                    ));
                }
            },
        };

        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let (ca_bytes, installed_epoch) = net
            .set_trust(&ca_der, epoch)
            .map_err(ExecFailure::from_net)?;

        let payload = Value::Map(vec![
            (String::from("epoch"), Value::U64(installed_epoch)),
            (String::from("ca_bytes"), Value::U64(ca_bytes)),
            (String::from("rtc"), Value::Bool(epoch == 0)),
        ]);
        Ok((None, payload, String::from("service:net")))
    }

    pub(super) fn exec_net_allow_egress(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let host = optional_str_arg(req, "host")?.map(|h| {
            h.strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(h)
        });
        let proto_str = require_str_arg(req, "protocol")?;
        let protocol = parse_protocol(proto_str)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_protocol"))?;
        let port = require_port_arg(req, "port")?;
        let ip = match optional_str_arg(req, "ip")? {
            Some(raw) => Some(
                parse_ipv4_literal(raw)
                    .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_ip"))?,
            ),
            None => None,
        };
        if host.is_none() && ip.is_none() {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "missing_target",
            ));
        }

        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let rules = net
            .allow_egress(host, protocol, port, ip)
            .map_err(ExecFailure::from_net)?;
        if self.net_profile == "offline" {
            self.net_profile = String::from("custom");
        }

        let payload = Value::Map(vec![
            (String::from("allowed"), Value::Bool(true)),
            (String::from("rules"), Value::U64(rules)),
        ]);
        Ok((None, payload, String::from("service:net")))
    }

    pub(super) fn exec_net_clear_egress(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        net.clear_egress().map_err(ExecFailure::from_net)?;
        self.net_profile = String::from("offline");
        let payload = Value::Map(vec![(String::from("cleared"), Value::Bool(true))]);
        Ok((None, payload, String::from("service:net")))
    }

    pub(super) fn exec_net_list_egress(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let listed = net.list_egress().map_err(ExecFailure::from_net)?;
        let count = listed.rules.len() as u64;
        let rules_val = Value::List(listed.rules.into_iter().map(Value::Str).collect());
        let payload = Value::Map(vec![
            (
                String::from("profile"),
                Value::Str(self.net_profile.clone()),
            ),
            (String::from("count"), Value::U64(count)),
            (String::from("rules"), rules_val),
            (
                String::from("dns_cache_entries"),
                Value::U64(listed.dns_cache_entries),
            ),
            (
                String::from("dns_cache_hits"),
                Value::U64(listed.dns_cache_hits),
            ),
        ]);
        Ok((None, payload, String::from("service:net")))
    }

    pub(super) fn update_net_config_file(&mut self, updates: &[(&str, &str)]) {
        let _ = self.fs.mkdir("/etc");
        let _ = self.fs.mkdir("/etc/net");
        let existing = self
            .fs
            .read_file("/etc/net/config.cfg")
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_default();
        let mut entries: Vec<(String, String)> = Vec::new();
        for line in existing.lines().map(str::trim) {
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim();
                if !key.is_empty() {
                    entries.push((String::from(key), String::from(v.trim())));
                }
            }
        }
        for &(k, v) in updates {
            if let Some(slot) = entries.iter_mut().find(|(ek, _)| ek == k) {
                slot.1 = String::from(v);
            } else {
                entries.push((String::from(k), String::from(v)));
            }
        }
        let mut out = String::new();
        for (k, v) in entries {
            out.push_str(&format!("{k}={v}\n"));
        }
        let _ = self
            .fs
            .write_file("/etc/net/config.cfg", out.as_bytes(), false);
    }

    pub(super) fn exec_net_set_profile(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let profile = require_str_arg(req, "profile")?.trim();
        if !matches!(profile, "offline" | "strict" | "public_web") {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_net_profile",
            ));
        }
        let (info_ip, info_gw, raw_dns) = {
            let net = self.net.as_deref_mut().ok_or_else(|| {
                ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable")
            })?;
            net.info()
                .map(|i| (i.ip, i.gateway, i.dns_server))
                .unwrap_or(([10, 0, 2, 15], [10, 0, 2, 2], DEFAULT_DNS_SERVER_IP))
        };
        let dns_ip = super::net_autoconfig::effective_dns_for_lease(raw_dns, info_gw, info_ip);
        let is_slirp = info_ip == super::net_autoconfig::QEMU_SLIRP_IP;
        let rule_count = {
            let net = self.net.as_deref_mut().ok_or_else(|| {
                ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable")
            })?;
            net.clear_egress().map_err(ExecFailure::from_net)?;
            let mut rule_count = 0u64;
            if matches!(profile, "strict" | "public_web") {
                if dns_ip != [0, 0, 0, 0] {
                    rule_count = net
                        .allow_egress(None, Protocol::Udp, 53, Some(dns_ip))
                        .map_err(ExecFailure::from_net)?;
                }
                if is_slirp && dns_ip != DEFAULT_DNS_SERVER_IP {
                    rule_count = net
                        .allow_egress(None, Protocol::Udp, 53, Some(DEFAULT_DNS_SERVER_IP))
                        .map_err(ExecFailure::from_net)?;
                }
            }
            if profile == "public_web" {
                let _ = net
                    .allow_egress(Some("*"), Protocol::Https, 443, None)
                    .map_err(ExecFailure::from_net)?;
                rule_count = net
                    .allow_egress(Some("*"), Protocol::Udp, 123, None)
                    .map_err(ExecFailure::from_net)?;
            }
            rule_count
        };
        self.net_profile = String::from(profile);
        let persisted_profile = if profile == "public_web" {
            "public_dhcp"
        } else {
            profile
        };
        self.update_net_config_file(&[("profile", persisted_profile)]);
        let trust_anchors = if profile == "public_web" {
            self.auto_load_public_web_trust()
        } else {
            0
        };
        let payload = Value::Map(vec![
            (String::from("profile"), Value::Str(String::from(profile))),
            (String::from("rules"), Value::U64(rule_count)),
            (String::from("trust_anchors"), Value::U64(trust_anchors)),
        ]);
        Ok((None, payload, String::from("service:net")))
    }

    /// Permits UDP:53 egress to `dns` whenever the active network firewall profile allows DNS
    /// (`strict` or `public_web`), ensuring newly leased DHCP or static DNS servers are never
    /// blocked by stale boot-time `10.0.2.3` egress rules.
    pub(super) fn sync_dns_egress_for_current_profile(&mut self, dns: [u8; 4]) {
        if matches!(self.net_profile.as_str(), "strict" | "public_web")
            && dns != [0, 0, 0, 0]
            && let Some(net) = self.net.as_deref_mut()
        {
            let _ = net.allow_egress(None, Protocol::Udp, 53, Some(dns));
        }
    }

    pub(super) fn exec_net_set_static(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let ip_raw = require_str_arg(req, "ip")?.trim();
        let mask_raw = require_str_arg(req, "netmask")?.trim();
        let gw_raw = require_str_arg(req, "gateway")?.trim();
        let dns_raw = require_str_arg(req, "dns")?.trim();
        let ntp_opt = optional_str_arg(req, "ntp_server")?.map(str::trim);

        let ip = parse_ipv4_literal(ip_raw)
            .filter(|&a| a != [0, 0, 0, 0])
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_ip"))?;
        let netmask = parse_ipv4_literal(mask_raw)
            .filter(|&a| a != [0, 0, 0, 0])
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_netmask"))?;
        let gateway = parse_ipv4_literal(gw_raw)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_gateway"))?;
        let dns = parse_ipv4_literal(dns_raw)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_dns"))?;
        if let Some(ntp_s) = ntp_opt
            && !ntp_s.is_empty()
            && parse_ipv4_literal(ntp_s).is_none()
        {
            return Err(ExecFailure::with_detail(
                RBusError::Invalid,
                "invalid_ntp_server",
            ));
        }

        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let info = net
            .set_static(ip, netmask, gateway, dns)
            .map_err(ExecFailure::from_net)?;
        self.net_info_backoff.record_success();
        self.cached_net_info = None;
        self.sync_dns_egress_for_current_profile(dns);

        let fmt_ip = |a: [u8; 4]| format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]);
        let ip_s = fmt_ip(info.ip);
        let mask_s = fmt_ip(info.netmask);
        let gw_s = fmt_ip(info.gateway);
        let dns_s = fmt_ip(info.dns_server);
        let mut updates: Vec<(&str, &str)> = vec![
            ("mode", "static"),
            ("ip", ip_s.as_str()),
            ("netmask", mask_s.as_str()),
            ("gateway", gw_s.as_str()),
            ("dns", dns_s.as_str()),
        ];
        if let Some(ntp_s) = ntp_opt
            && !ntp_s.is_empty()
        {
            updates.push(("ntp_server", ntp_s));
        }
        self.update_net_config_file(&updates);

        let payload = Value::Map(vec![
            (String::from("mode"), Value::Str(String::from("static"))),
            (String::from("ip"), Value::Str(ip_s)),
            (String::from("netmask"), Value::Str(mask_s)),
            (String::from("gateway"), Value::Str(gw_s)),
            (String::from("dns"), Value::Str(dns_s)),
            (String::from("dhcp"), Value::Bool(info.dhcp_acquired)),
        ]);
        Ok((None, payload, String::from("service:net")))
    }

    pub(super) fn exec_net_dhcp(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let info = {
            let net = self.net.as_deref_mut().ok_or_else(|| {
                ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable")
            })?;
            net.dhcp_renew().map_err(ExecFailure::from_net)?
        };
        self.net_info_backoff.record_success();
        self.cached_net_info = None;
        if info.dhcp_acquired {
            let _ =
                self.autoconfig_firewall_after_lease(info.dns_server, info.gateway, info.ip, false);
            self.update_net_config_file(&[("mode", "dhcp")]);
        }
        let fmt_ip = |a: [u8; 4]| format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]);
        let payload = Value::Map(vec![
            (String::from("mode"), Value::Str(String::from("dhcp"))),
            (String::from("ip"), Value::Str(fmt_ip(info.ip))),
            (String::from("netmask"), Value::Str(fmt_ip(info.netmask))),
            (String::from("gateway"), Value::Str(fmt_ip(info.gateway))),
            (String::from("dns"), Value::Str(fmt_ip(info.dns_server))),
            (String::from("dhcp"), Value::Bool(info.dhcp_acquired)),
        ]);
        Ok((None, payload, String::from("service:net")))
    }

    pub(super) fn exec_net_dns(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let host = require_str_arg(req, "host")?;
        let server_port = match req.arg("server_port") {
            None | Some(Value::Null) => 53u16,
            Some(Value::U64(p)) => u16::try_from(*p)
                .ok()
                .filter(|&v| v != 0)
                .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_port"))?,
            _ => {
                return Err(ExecFailure::with_detail(RBusError::Invalid, "invalid_port"));
            }
        };
        let explicit_ip = match optional_str_arg(req, "server_ip")? {
            Some(raw) => Some(
                parse_ipv4_literal(raw)
                    .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_ip"))?,
            ),
            None => None,
        };
        let forced_ip = explicit_ip.map(format_ipv4);
        self.check_network_isolation(caller, host, forced_ip.as_deref(), tick)?;
        self.check_app_egress(
            caller,
            "dns",
            host,
            server_port,
            ActionMask::READ,
            forced_ip.as_deref(),
            tick,
        )?;

        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let server_ip = match explicit_ip {
            Some(ip) => ip,
            None if server_port != 53 => DEFAULT_DNS_SERVER_IP,
            None => net
                .info()
                .ok()
                .map(|i| i.dns_server)
                .filter(|&ip| ip != [0, 0, 0, 0])
                .unwrap_or(DEFAULT_DNS_SERVER_IP),
        };
        let ip = net
            .dns_resolve(host, server_ip, server_port)
            .map_err(ExecFailure::from_net)?;
        let ip_str = format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]);
        let payload = Value::Map(vec![
            (String::from("host"), Value::Str(String::from(host))),
            (String::from("ip"), Value::Str(ip_str)),
        ]);
        Ok((None, payload, String::from(host)))
    }

    pub(super) fn exec_net_dns_aaaa(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let host = require_str_arg(req, "host")?;
        let server_port = match req.arg("server_port") {
            None | Some(Value::Null) => 53u16,
            Some(Value::U64(p)) => u16::try_from(*p)
                .ok()
                .filter(|&v| v != 0)
                .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_port"))?,
            _ => {
                return Err(ExecFailure::with_detail(RBusError::Invalid, "invalid_port"));
            }
        };
        let explicit_ip = match optional_str_arg(req, "server_ip")? {
            Some(raw) => Some(
                parse_ipv4_literal(raw)
                    .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_ip"))?,
            ),
            None => None,
        };
        let forced_ip = explicit_ip.map(format_ipv4);
        self.check_network_isolation(caller, host, forced_ip.as_deref(), tick)?;
        self.check_app_egress(
            caller,
            "dns",
            host,
            server_port,
            ActionMask::READ,
            forced_ip.as_deref(),
            tick,
        )?;
        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let server_ip = match explicit_ip {
            Some(ip) => ip,
            None if server_port != 53 => DEFAULT_DNS_SERVER_IP,
            None => net
                .info()
                .ok()
                .map(|i| i.dns_server)
                .filter(|&ip| ip != [0, 0, 0, 0])
                .unwrap_or(DEFAULT_DNS_SERVER_IP),
        };
        let ip6 = net
            .dns_aaaa(host, server_ip, server_port)
            .map_err(ExecFailure::from_net)?;
        let ipv6_str = rustic_net::ipv6::format_ipv6(ip6);
        let payload = Value::Map(vec![
            (String::from("host"), Value::Str(String::from(host))),
            (String::from("ipv6"), Value::Str(ipv6_str)),
        ]);
        Ok((None, payload, String::from(host)))
    }

    pub(super) fn exec_net_ws_send(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let host = require_str_arg(req, "host")?;
        let port = require_port_arg(req, "port")?;
        let path = require_str_arg(req, "path")?;
        let message = require_str_arg(req, "message")?;
        let ip = match optional_str_arg(req, "ip")? {
            Some(raw) => Some(
                parse_ipv4_literal(raw)
                    .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_ip"))?,
            ),
            None => None,
        };
        let forced_ip = ip.map(format_ipv4);
        self.check_network_isolation(caller, host, forced_ip.as_deref(), tick)?;
        self.check_app_egress(
            caller,
            "https",
            host,
            port,
            ActionMask::WRITE,
            forced_ip.as_deref(),
            tick,
        )?;
        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let res = net
            .ws_exchange(host, ip, port, path, message.as_bytes())
            .map_err(ExecFailure::from_net)?;
        let reply_val = match String::from_utf8(res.payload) {
            Ok(text) => Value::Str(text),
            Err(err) => Value::Bytes(err.into_bytes()),
        };
        let payload = Value::Map(vec![
            (String::from("opcode"), Value::U64(u64::from(res.opcode))),
            (String::from("message"), reply_val),
        ]);
        Ok((None, payload, format!("wss://{host}:{port}{path}")))
    }

    pub(super) fn exec_net_ping(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let raw_target = optional_str_arg(req, "target")?
            .or(optional_str_arg(req, "ip")?)
            .or(optional_str_arg(req, "host")?)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "missing_target"))?;

        // Local loopback responds immediately without leaving the machine.
        if raw_target.eq_ignore_ascii_case("localhost") || raw_target == "127.0.0.1" {
            let ip_s = String::from("127.0.0.1");
            let payload = Value::Map(vec![
                (String::from("target"), Value::Str(String::from(raw_target))),
                (String::from("ip"), Value::Str(ip_s.clone())),
                (String::from("rtt_ticks"), Value::U64(0)),
                (String::from("bytes"), Value::U64(32)),
                (String::from("ttl"), Value::U64(64)),
            ]);
            return Ok((None, payload, ip_s));
        }
        if raw_target == "::1" {
            let ip_s = String::from("::1");
            let payload = Value::Map(vec![
                (String::from("target"), Value::Str(ip_s.clone())),
                (String::from("ip"), Value::Str(ip_s.clone())),
                (String::from("rtt_ticks"), Value::U64(0)),
                (String::from("bytes"), Value::U64(12)),
                (String::from("ttl"), Value::U64(64)),
            ]);
            return Ok((None, payload, ip_s));
        }

        // IPv6 literal target delegates cleanly to ICMPv6 Echo.
        if let Some(dst_v6) = rustic_net::parse_ipv6_literal(raw_target) {
            let canonical = rustic_net::format_ipv6(dst_v6);
            self.check_network_isolation(caller, raw_target, Some(&canonical), tick)?;
            self.check_app_egress(
                caller,
                "icmp6",
                raw_target,
                0,
                ActionMask::READ,
                Some(&canonical),
                tick,
            )?;
            let net = self.net.as_deref_mut().ok_or_else(|| {
                ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable")
            })?;
            let (rtt_ticks, bytes) = net.ping6(dst_v6).map_err(ExecFailure::from_net)?;
            let payload = Value::Map(vec![
                (String::from("target"), Value::Str(String::from(raw_target))),
                (String::from("ip"), Value::Str(canonical.clone())),
                (String::from("rtt_ticks"), Value::U64(rtt_ticks)),
                (String::from("bytes"), Value::U64(bytes)),
                (String::from("ttl"), Value::U64(64)),
            ]);
            return Ok((None, payload, canonical));
        }

        // IPv4 literal or DNS hostname resolution + ICMPv4 Echo.
        let explicit_v4 = parse_ipv4_literal(raw_target);
        let forced_ip = explicit_v4.map(format_ipv4);
        self.check_network_isolation(caller, raw_target, forced_ip.as_deref(), tick)?;
        self.check_app_egress(
            caller,
            "icmp",
            raw_target,
            0,
            ActionMask::READ,
            forced_ip.as_deref(),
            tick,
        )?;
        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let dst_ip = match explicit_v4 {
            Some(ip) => ip,
            None => {
                let dns_ip = net
                    .info()
                    .ok()
                    .map(|i| i.dns_server)
                    .filter(|&ip| ip != [0, 0, 0, 0])
                    .unwrap_or(DEFAULT_DNS_SERVER_IP);
                net.dns_resolve(raw_target, dns_ip, 53)
                    .map_err(ExecFailure::from_net)?
            }
        };
        let ip_str = format_ipv4(dst_ip);
        let (rtt_ticks, bytes, ttl) = if dst_ip[0] == 127 {
            (0, 32, 64)
        } else {
            net.ping4(dst_ip).map_err(ExecFailure::from_net)?
        };
        let payload = Value::Map(vec![
            (String::from("target"), Value::Str(String::from(raw_target))),
            (String::from("ip"), Value::Str(ip_str.clone())),
            (String::from("rtt_ticks"), Value::U64(rtt_ticks)),
            (String::from("bytes"), Value::U64(bytes)),
            (String::from("ttl"), Value::U64(u64::from(ttl))),
        ]);
        Ok((None, payload, ip_str))
    }

    pub(super) fn exec_net_ping6(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let ip_raw = require_str_arg(req, "ip")?;
        let dst_ip = rustic_net::parse_ipv6_literal(ip_raw)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_ipv6"))?;
        let canonical = rustic_net::format_ipv6(dst_ip);
        self.check_network_isolation(caller, ip_raw, Some(&canonical), tick)?;
        self.check_app_egress(
            caller,
            "icmp6",
            ip_raw,
            0,
            ActionMask::READ,
            Some(&canonical),
            tick,
        )?;
        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let (rtt_ticks, bytes) = net.ping6(dst_ip).map_err(ExecFailure::from_net)?;
        let payload = Value::Map(vec![
            (String::from("ip"), Value::Str(canonical.clone())),
            (String::from("rtt_ticks"), Value::U64(rtt_ticks)),
            (String::from("bytes"), Value::U64(bytes)),
        ]);
        Ok((None, payload, canonical))
    }

    pub(super) fn exec_net_https6(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let host = require_str_arg(req, "host")?;
        let port = require_port_arg(req, "port")?;
        let path = require_str_arg(req, "path")?;
        let ip6_raw = require_str_arg(req, "ip6")?;
        let ip6 = rustic_net::parse_ipv6_literal(ip6_raw)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_ipv6"))?;
        let method = match optional_str_arg(req, "method")? {
            None | Some("GET") | Some("get") => HttpMethod::Get,
            Some("POST") | Some("post") => HttpMethod::Post,
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "invalid_method",
                ));
            }
        };
        let body = optional_str_arg(req, "body")?.unwrap_or("");
        let required_action = match method {
            HttpMethod::Get => ActionMask::READ,
            HttpMethod::Post => ActionMask::WRITE,
        };
        let forced_ip = rustic_net::format_ipv6(ip6);
        self.check_network_isolation(caller, host, Some(&forced_ip), tick)?;
        self.check_app_egress(
            caller,
            "https",
            host,
            port,
            required_action,
            Some(&forced_ip),
            tick,
        )?;
        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let res = net
            .https_v6_request(method, host, ip6, port, path, body.as_bytes())
            .map_err(ExecFailure::from_net)?;
        let body_val = match String::from_utf8(res.body) {
            Ok(text) => Value::Str(text),
            Err(err) => Value::Bytes(err.into_bytes()),
        };
        let payload = Value::Map(vec![
            (String::from("status"), Value::U64(u64::from(res.status))),
            (String::from("body"), body_val),
            (
                String::from("proto"),
                Value::Str(String::from(if res.is_h2 { "h2" } else { "http/1.1" })),
            ),
            (String::from("reused"), Value::Bool(res.reused)),
        ]);
        Ok((None, payload, format!("https://[{ip6_raw}]:{port}{path}")))
    }

    pub(super) fn exec_net_https(
        &mut self,
        caller: CallerContext,
        method: HttpMethod,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let host = require_str_arg(req, "host")?;
        let port = require_port_arg(req, "port")?;
        let path = require_str_arg(req, "path")?;
        let ip = match optional_str_arg(req, "ip")? {
            Some(raw) => Some(
                parse_target_ip(raw)
                    .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_ip"))?,
            ),
            None => None,
        };
        let body: &[u8] = match method {
            HttpMethod::Get => b"",
            HttpMethod::Post => match req.arg("body") {
                Some(Value::Str(s)) => s.as_bytes(),
                Some(Value::Bytes(b)) => b.as_slice(),
                _ => {
                    return Err(ExecFailure::with_detail(RBusError::Invalid, "missing_body"));
                }
            },
        };
        let caller_headers = optional_str_arg(req, "headers")?.unwrap_or("");
        let credential = optional_str_arg(req, "credential")?;
        let required_action = match method {
            HttpMethod::Get => ActionMask::READ,
            HttpMethod::Post => ActionMask::WRITE,
        };
        let forced_ip = ip.map(TargetIp::to_canonical_string);
        self.check_network_isolation(caller, host, forced_ip.as_deref(), tick)?;
        self.check_app_egress(
            caller,
            "https",
            host,
            port,
            required_action,
            forced_ip.as_deref(),
            tick,
        )?;
        let effective_headers =
            self.resolve_credential_headers(host, caller_headers, credential)?;

        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let (resp, transport) = perform_dual_stack_https_with_headers(
            net,
            method,
            host,
            ip,
            port,
            path,
            &effective_headers,
            body,
        )
        .map_err(ExecFailure::from_net)?;

        let body_val = match String::from_utf8(resp.body) {
            Ok(text) => Value::Str(text),
            Err(err) => Value::Bytes(err.into_bytes()),
        };
        let payload = Value::Map(vec![
            (String::from("status"), Value::U64(u64::from(resp.status))),
            (String::from("body"), body_val),
            (
                String::from("transport"),
                Value::Str(String::from(transport)),
            ),
            (
                String::from("proto"),
                Value::Str(String::from(if resp.is_h2 { "h2" } else { "http/1.1" })),
            ),
            (String::from("reused"), Value::Bool(resp.reused)),
        ]);
        let display_host = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            String::from(host)
        };
        Ok((
            None,
            payload,
            format!("https://{display_host}:{port}{path}"),
        ))
    }

    pub(super) fn configured_ntp_server(&mut self) -> Option<[u8; 4]> {
        let raw = self.fs.read_file("/etc/net/config.cfg").ok()?;
        let text = core::str::from_utf8(&raw).ok()?;
        for line in text.lines().map(str::trim) {
            if let Some(val) = line.strip_prefix("ntp_server=")
                && let Some(ip) = parse_ipv4_literal(val.trim())
                && ip != [0, 0, 0, 0]
            {
                return Some(ip);
            }
        }
        None
    }

    pub(super) fn exec_net_ntp(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let configured_ntp = self.configured_ntp_server();
        let explicit_ip = match optional_str_arg(req, "server_ip")? {
            Some(raw) if !raw.trim().is_empty() => Some(
                parse_ipv4_literal(raw.trim())
                    .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_ip"))?,
            ),
            _ => None,
        };
        let server_port = match req.arg("server_port") {
            None | Some(Value::Null) => rustic_net::NTP_PORT,
            Some(Value::U64(p)) => u16::try_from(*p)
                .ok()
                .filter(|&v| v != 0)
                .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_port"))?,
            _ => {
                return Err(ExecFailure::with_detail(RBusError::Invalid, "invalid_port"));
            }
        };

        let server_ip = explicit_ip
            .or(configured_ntp)
            .or_else(|| {
                self.net
                    .as_deref_mut()
                    .and_then(|net| net.info().ok())
                    .map(|i| i.gateway)
                    .filter(|&g| g != [0, 0, 0, 0])
            })
            .unwrap_or(DEFAULT_DNS_SERVER_IP);
        let server_str = format_ipv4(server_ip);
        let forced_ip = explicit_ip.map(format_ipv4);
        self.check_network_isolation(caller, &server_str, forced_ip.as_deref(), tick)?;
        self.check_app_egress(
            caller,
            "udp",
            &server_str,
            server_port,
            ActionMask::READ,
            forced_ip.as_deref(),
            tick,
        )?;

        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let sample = net
            .ntp_query(server_ip, server_port)
            .map_err(ExecFailure::from_net)?;

        let rtc_secs = current_rtc_unix_secs();
        let offset_secs = if rtc_secs > 0 {
            (sample.unix_secs as i64).saturating_sub(rtc_secs as i64)
        } else {
            0
        };
        self.ntp_synced = true;
        self.ntp_offset_secs = offset_secs;
        self.ntp_unix_secs = sample.unix_secs;

        let payload = Value::Map(vec![
            (String::from("unix_secs"), Value::U64(sample.unix_secs)),
            (
                String::from("unix_nanos"),
                Value::U64(u64::from(sample.unix_nanos)),
            ),
            (
                String::from("stratum"),
                Value::U64(u64::from(sample.stratum)),
            ),
            (
                String::from("ntp_offset_secs"),
                Value::Str(format!("{offset_secs}")),
            ),
            (String::from("synced"), Value::Bool(true)),
        ]);
        Ok((None, payload, format!("ntp://{server_str}:{server_port}")))
    }

    pub(super) fn exec_net_set_doh(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let enabled = match req.arg("enabled") {
            Some(Value::Bool(b)) => *b,
            _ => {
                return Err(ExecFailure::with_detail(
                    RBusError::Invalid,
                    "missing_enabled",
                ));
            }
        };
        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        if !enabled {
            net.set_doh(None, 0, "", None)
                .map_err(ExecFailure::from_net)?;
            self.doh_server.clear();
            let payload = Value::Map(vec![
                (String::from("enabled"), Value::Bool(false)),
                (String::from("server"), Value::Str(String::new())),
            ]);
            return Ok((None, payload, String::from("service:net")));
        }
        let host = require_str_arg(req, "host")?;
        let port = match req.arg("port") {
            None | Some(Value::Null) => 443u16,
            Some(Value::U64(p)) => u16::try_from(*p)
                .ok()
                .filter(|&v| v != 0)
                .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_port"))?,
            _ => return Err(ExecFailure::with_detail(RBusError::Invalid, "invalid_port")),
        };
        let path = optional_str_arg(req, "path")?.unwrap_or("/dns-query");
        let ip = match optional_str_arg(req, "ip")? {
            Some(raw) if !raw.is_empty() => Some(
                parse_ipv4_literal(raw)
                    .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_ip"))?,
            ),
            _ => None,
        };
        let active = net
            .set_doh(Some(host), port, path, ip)
            .map_err(ExecFailure::from_net)?;
        self.doh_server = format!("https://{host}:{port}{path}");
        let payload = Value::Map(vec![
            (String::from("enabled"), Value::Bool(active)),
            (String::from("server"), Value::Str(self.doh_server.clone())),
        ]);
        Ok((None, payload, self.doh_server.clone()))
    }

    pub(super) fn exec_net_stats(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let st = net.stats().map_err(ExecFailure::from_net)?;
        let payload = Value::Map(vec![
            (String::from("h2_requests"), Value::U64(st.h2_requests)),
            (String::from("h1_requests"), Value::U64(st.h1_requests)),
            (String::from("pool_hits"), Value::U64(st.pool_hits)),
            (String::from("pool_misses"), Value::U64(st.pool_misses)),
            (String::from("pool_active"), Value::U64(st.pool_active)),
            (String::from("doh_enabled"), Value::Bool(st.doh_enabled)),
            (String::from("doh_queries"), Value::U64(st.doh_queries)),
            (
                String::from("doh_server"),
                Value::Str(self.doh_server.clone()),
            ),
            (
                String::from("dns_cache_entries"),
                Value::U64(st.dns_cache_entries),
            ),
            (
                String::from("dns_cache_hits"),
                Value::U64(st.dns_cache_hits),
            ),
        ]);
        Ok((None, payload, String::from("service:net")))
    }

    pub(super) fn exec_net_https_stream_start(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
        tick: u64,
    ) -> Result<ExecSuccess, ExecFailure> {
        let host = require_str_arg(req, "host")?;
        let port = require_port_arg(req, "port")?;
        let path = require_str_arg(req, "path")?;
        let headers = optional_str_arg(req, "headers")?.unwrap_or("");
        let body_bytes: Vec<u8> = match req.arg("body") {
            Some(Value::Str(s)) => s.as_bytes().to_vec(),
            Some(Value::Bytes(b)) => b.clone(),
            None => Vec::new(),
            _ => return Err(ExecFailure::with_detail(RBusError::Invalid, "invalid_body")),
        };
        let ip = match optional_str_arg(req, "ip")? {
            Some(raw) if !raw.trim().is_empty() => Some(
                parse_ipv4_literal(raw.trim())
                    .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_ip"))?,
            ),
            _ => None,
        };
        let credential = optional_str_arg(req, "credential")?;
        let forced_ip = ip.map(format_ipv4);
        self.check_network_isolation(caller, host, forced_ip.as_deref(), tick)?;
        self.check_app_egress(
            caller,
            "https",
            host,
            port,
            ActionMask::WRITE,
            forced_ip.as_deref(),
            tick,
        )?;
        let effective_headers = self.resolve_credential_headers(host, headers, credential)?;

        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let started = net
            .https_stream_start(
                HttpMethod::Post,
                host,
                ip,
                port,
                path,
                &effective_headers,
                &body_bytes,
            )
            .map_err(ExecFailure::from_net)?;
        self.net_stream_owners
            .insert(started.stream_id, caller.subject);

        let proto = if !started.headers_ready {
            "pending"
        } else if started.is_h2 {
            "h2"
        } else {
            "http/1.1"
        };
        let payload = Value::Map(vec![
            (
                String::from("status"),
                Value::U64(u64::from(started.status)),
            ),
            (
                String::from("headers_ready"),
                Value::Bool(started.headers_ready),
            ),
            (String::from("stream_id"), Value::U64(started.stream_id)),
            (String::from("proto"), Value::Str(String::from(proto))),
        ]);
        Ok((None, payload, format!("https://{host}:{port}{path}")))
    }

    pub(super) fn exec_net_https_stream_poll(
        &mut self,
        caller: CallerContext,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let stream_id = req
            .arg("stream_id")
            .and_then(Value::as_u64)
            .filter(|&id| id > 0)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "missing_stream_id"))?;
        let Some(&owner) = self.net_stream_owners.get(&stream_id) else {
            return Err(ExecFailure::with_detail(
                RBusError::NotFound,
                "unknown_stream_id",
            ));
        };
        if !caller.is_admin && owner != caller.subject {
            return Err(ExecFailure::with_detail(
                RBusError::Denied,
                "stream_owner_mismatch",
            ));
        }
        let net = self
            .net
            .as_deref_mut()
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable"))?;
        let chunk = match net.https_stream_poll(stream_id) {
            Ok(ch) => ch,
            Err(err) => {
                self.net_stream_owners.remove(&stream_id);
                return Err(ExecFailure::from_net(err));
            }
        };
        if chunk.done {
            self.net_stream_owners.remove(&stream_id);
        }
        let proto = if !chunk.headers_ready {
            "pending"
        } else if chunk.is_h2 {
            "h2"
        } else {
            "http/1.1"
        };
        let chunk_str = String::from_utf8_lossy(&chunk.data).into_owned();
        let payload = Value::Map(vec![
            (String::from("stream_id"), Value::U64(stream_id)),
            (String::from("status"), Value::U64(u64::from(chunk.status))),
            (
                String::from("headers_ready"),
                Value::Bool(chunk.headers_ready),
            ),
            (String::from("proto"), Value::Str(String::from(proto))),
            (String::from("bytes"), Value::U64(chunk.data.len() as u64)),
            (String::from("chunk"), Value::Str(chunk_str)),
            (String::from("done"), Value::Bool(chunk.done)),
        ]);
        Ok((None, payload, format!("stream:{stream_id}")))
    }
}

pub(super) fn parse_protocol(raw: &str) -> Option<Protocol> {
    if raw.eq_ignore_ascii_case("udp") {
        Some(Protocol::Udp)
    } else if raw.eq_ignore_ascii_case("tcp") {
        Some(Protocol::Tcp)
    } else if raw.eq_ignore_ascii_case("https") {
        Some(Protocol::Https)
    } else {
        None
    }
}

pub(super) fn current_rtc_unix_secs() -> u64 {
    #[cfg(all(target_arch = "x86_64", target_os = "none"))]
    {
        rustic_sdk::runtime::time_wall_ns() / rustic_sdk::time::NANOS_PER_SEC
    }
    #[cfg(not(all(target_arch = "x86_64", target_os = "none")))]
    {
        0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TargetIp {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl TargetIp {
    pub(super) fn to_canonical_string(self) -> String {
        match self {
            Self::V4(v4) => format_ipv4(v4),
            Self::V6(v6) => rustic_net::format_ipv6(v6),
        }
    }
}

pub(super) fn format_ipv4(ip: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

pub(super) fn parse_target_ip(s: &str) -> Option<TargetIp> {
    let bare = s
        .trim()
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(s.trim());
    if let Some(v4) = parse_ipv4_literal(bare) {
        return Some(TargetIp::V4(v4));
    }
    rustic_net::parse_ipv6_literal(bare).map(TargetIp::V6)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn perform_dual_stack_https(
    net: &mut dyn NetBackend,
    method: HttpMethod,
    host: &str,
    explicit_ip: Option<TargetIp>,
    port: u16,
    path: &str,
    body: &[u8],
) -> Result<(HttpsResult, &'static str), NetCallError> {
    perform_dual_stack_https_with_headers(net, method, host, explicit_ip, port, path, "", body)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn perform_dual_stack_https_with_headers(
    net: &mut dyn NetBackend,
    method: HttpMethod,
    host: &str,
    explicit_ip: Option<TargetIp>,
    port: u16,
    path: &str,
    headers: &str,
    body: &[u8],
) -> Result<(HttpsResult, &'static str), NetCallError> {
    let bare_host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Some(TargetIp::V6(ip6)) = explicit_ip {
        if !headers.is_empty() {
            return Err(NetCallError::new(
                RBusError::Unsupported,
                "ipv6_headers_unsupported",
            ));
        }
        let resp = net.https_v6_request(method, bare_host, ip6, port, path, body)?;
        return Ok((resp, "ipv6"));
    }
    if let Some(TargetIp::V4(ip4)) = explicit_ip {
        let resp = if headers.is_empty() {
            net.https_request(method, bare_host, Some(ip4), port, path, body)?
        } else {
            net.https_request_with_headers(method, bare_host, Some(ip4), port, path, headers, body)?
        };
        return Ok((resp, "ipv4"));
    }
    if let Some(ip6) = rustic_net::parse_ipv6_literal(bare_host) {
        if !headers.is_empty() {
            return Err(NetCallError::new(
                RBusError::Unsupported,
                "ipv6_headers_unsupported",
            ));
        }
        let resp = net.https_v6_request(method, bare_host, ip6, port, path, body)?;
        return Ok((resp, "ipv6"));
    }
    // Domain name without pinned IP: try IPv4 (A record), and if DNS returns NXDOMAIN
    // fall back transparently to RFC 3596 AAAA + native TCPv6 TLS 1.3!
    let v4_attempt = if headers.is_empty() {
        net.https_request(method, bare_host, None, port, path, body)
    } else {
        net.https_request_with_headers(method, bare_host, None, port, path, headers, body)
    };
    match v4_attempt {
        Ok(resp) => Ok((resp, "ipv4")),
        Err(v4_err) if v4_err.detail == "dns_nxdomain" => {
            let dns_ip = net
                .info()
                .ok()
                .map(|i| i.dns_server)
                .filter(|&ip| ip != [0, 0, 0, 0])
                .unwrap_or(DEFAULT_DNS_SERVER_IP);
            if let Ok(ip6) = net.dns_aaaa(bare_host, dns_ip, 53) {
                if !headers.is_empty() {
                    return Err(NetCallError::new(
                        RBusError::Unsupported,
                        "ipv6_headers_unsupported",
                    ));
                }
                let resp = net.https_v6_request(method, bare_host, ip6, port, path, body)?;
                return Ok((resp, "ipv6"));
            }
            Err(v4_err)
        }
        Err(err) => Err(err),
    }
}

pub(super) fn parse_ipv4_literal(s: &str) -> Option<[u8; 4]> {
    let mut parts = s.split('.');
    let mut out = [0u8; 4];
    for slot in &mut out {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 {
            return None;
        }
        if part.len() > 1 && part.starts_with('0') {
            return None;
        }
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *slot = part.parse::<u8>().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

pub(super) fn require_port_arg(req: &CallRequest, key: &str) -> Result<u16, ExecFailure> {
    match req.arg(key) {
        Some(Value::U64(n)) => u16::try_from(*n)
            .ok()
            .filter(|&p| p != 0)
            .ok_or_else(|| ExecFailure::with_detail(RBusError::Invalid, "invalid_port")),
        _ => Err(ExecFailure::with_detail(RBusError::Invalid, "missing_port")),
    }
}
