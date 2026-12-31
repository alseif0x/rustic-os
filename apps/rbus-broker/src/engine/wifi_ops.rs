// SPDX-License-Identifier: Apache-2.0
//! RBus `net.wifi_*` Driver Domain VM Wi-Fi & Bluetooth control handlers (`M72`).

use alloc::{boxed::Box, format, string::String, vec, vec::Vec};
use rustic_rbus::{
    ActionDesc, ActionMask, AuditOutcome, CallRequest, ParamDesc, ParamType, RBusError, Value,
};

use super::net_autoconfig::SavedWifiProfile;
use super::{BrokerEngine, BrokerFs, CallerContext, ExecFailure, ExecSuccess, require_str_arg};
use crate::driver_vm_client::DriverVmBackend;

/// One discovered 802.11 Wi-Fi Access Point reported by `driver-vm-srv`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WifiAp {
    pub ssid: String,
    pub bssid: String,
    pub channel: u64,
    pub rssi_dbm: i64,
    pub security: String,
}

/// Live VT-d Driver Domain VM and Wi-Fi/BT bridge state tracked inside `BrokerEngine`.
#[derive(Clone, Debug, Default)]
pub(crate) struct WifiDomainState {
    pub vtx_supported: bool,
    pub ept_supported: bool,
    pub vtd_enabled: bool,
    pub vm_running: bool,
    pub driver_domain_pkg: bool,
    pub bt_enabled: bool,
    pub guest_exits: u64,
    pub backend: String,
    pub pci_device: String,
    pub guest_log: String,
    pub guest_kind: String,
    pub virtio_mmio_exits: u64,
    pub tx_frames: u64,
    pub rx_frames: u64,
    pub vmresume_count: u64,
    pub virtio_mac: String,
    pub dd_agent_ready: bool,
    pub dd_kernel_ver: String,
    pub l2_bridged_tx: u64,
    pub l2_bridged_rx: u64,
    pub restart_count: u64,
    pub net_kind: String,
    pub storage_pci: String,
    pub storage_sectors: u64,
    pub storage_model: String,
    pub audio_pci: String,
    pub audio_streams: u64,
    pub input_pci: String,
    pub input_devices: u64,
    pub connected: bool,
    pub ssid: String,
    pub bssid: String,
    pub channel: u64,
    pub rssi_dbm: i64,
    pub security: String,
    pub networks: Vec<WifiAp>,
    pub saved_ssids: Vec<String>,
    pub saved_profiles: Vec<SavedWifiProfile>,
    pub saved_profiles_loaded: bool,
    pub user_disconnected: bool,
}

impl WifiDomainState {
    pub(crate) fn new() -> Self {
        Self {
            backend: String::from("standby"),
            pci_device: String::from("none"),
            guest_kind: String::from("none"),
            virtio_mac: String::from("none"),
            net_kind: String::from("none"),
            storage_pci: String::from("none"),
            storage_model: String::from("none"),
            audio_pci: String::from("none"),
            input_pci: String::from("none"),
            security: String::from("none"),
            ..Self::default()
        }
    }

    pub(crate) fn status_payload(&self) -> Value {
        Value::Map(vec![
            (
                String::from("vtx_supported"),
                Value::Bool(self.vtx_supported),
            ),
            (
                String::from("ept_supported"),
                Value::Bool(self.ept_supported),
            ),
            (String::from("vtd_enabled"), Value::Bool(self.vtd_enabled)),
            (String::from("vm_running"), Value::Bool(self.vm_running)),
            (
                String::from("driver_domain_pkg"),
                Value::Bool(self.driver_domain_pkg),
            ),
            (String::from("bt_enabled"), Value::Bool(self.bt_enabled)),
            (String::from("guest_exits"), Value::U64(self.guest_exits)),
            (String::from("backend"), Value::Str(self.backend.clone())),
            (
                String::from("pci_device"),
                Value::Str(self.pci_device.clone()),
            ),
            (
                String::from("guest_log"),
                Value::Str(self.guest_log.clone()),
            ),
            (
                String::from("guest_kind"),
                Value::Str(self.guest_kind.clone()),
            ),
            (
                String::from("virtio_mmio_exits"),
                Value::U64(self.virtio_mmio_exits),
            ),
            (String::from("tx_frames"), Value::U64(self.tx_frames)),
            (String::from("rx_frames"), Value::U64(self.rx_frames)),
            (
                String::from("vmresume_count"),
                Value::U64(self.vmresume_count),
            ),
            (
                String::from("virtio_mac"),
                Value::Str(self.virtio_mac.clone()),
            ),
            (
                String::from("dd_agent_ready"),
                Value::Bool(self.dd_agent_ready),
            ),
            (
                String::from("dd_kernel_ver"),
                Value::Str(self.dd_kernel_ver.clone()),
            ),
            (
                String::from("l2_bridged_tx"),
                Value::U64(self.l2_bridged_tx),
            ),
            (
                String::from("l2_bridged_rx"),
                Value::U64(self.l2_bridged_rx),
            ),
            (
                String::from("restart_count"),
                Value::U64(self.restart_count),
            ),
            (String::from("net_kind"), Value::Str(self.net_kind.clone())),
            (
                String::from("storage_pci"),
                Value::Str(self.storage_pci.clone()),
            ),
            (
                String::from("storage_sectors"),
                Value::U64(self.storage_sectors),
            ),
            (
                String::from("storage_model"),
                Value::Str(self.storage_model.clone()),
            ),
            (
                String::from("audio_pci"),
                Value::Str(self.audio_pci.clone()),
            ),
            (
                String::from("audio_streams"),
                Value::U64(self.audio_streams),
            ),
            (
                String::from("input_pci"),
                Value::Str(self.input_pci.clone()),
            ),
            (
                String::from("input_devices"),
                Value::U64(self.input_devices),
            ),
            (String::from("connected"), Value::Bool(self.connected)),
            (String::from("ssid"), Value::Str(self.ssid.clone())),
            (String::from("bssid"), Value::Str(self.bssid.clone())),
            (String::from("channel"), Value::U64(self.channel)),
            (
                String::from("rssi_dbm"),
                Value::Str(format!("{}", self.rssi_dbm)),
            ),
            (String::from("security"), Value::Str(self.security.clone())),
            (
                String::from("networks_count"),
                Value::U64(self.networks.len() as u64),
            ),
            (
                String::from("saved_ssids"),
                Value::List(self.saved_ssids.iter().cloned().map(Value::Str).collect()),
            ),
        ])
    }

    pub(crate) fn networks_value(&self) -> Value {
        Value::List(
            self.networks
                .iter()
                .map(|ap| {
                    Value::Map(vec![
                        (String::from("ssid"), Value::Str(ap.ssid.clone())),
                        (String::from("bssid"), Value::Str(ap.bssid.clone())),
                        (String::from("channel"), Value::U64(ap.channel)),
                        (
                            String::from("rssi_dbm"),
                            Value::Str(format!("{}", ap.rssi_dbm)),
                        ),
                        (String::from("security"), Value::Str(ap.security.clone())),
                    ])
                })
                .collect(),
        )
    }
}

fn clamp_str(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return String::from(raw);
    }
    let mut end = max_bytes;
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    String::from(&raw[..end])
}

pub(super) fn validate_ssid(raw: &str) -> Result<String, ExecFailure> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 32 || trimmed.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(ExecFailure::with_detail(RBusError::Invalid, "invalid_ssid"));
    }
    Ok(String::from(trimmed))
}

pub(super) fn validate_passphrase(raw: &str) -> Result<(), ExecFailure> {
    if raw.is_empty() {
        return Ok(());
    }
    if raw.len() < 8 || raw.len() > 63 || raw.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(ExecFailure::with_detail(
            RBusError::Invalid,
            "invalid_wifi_passphrase",
        ));
    }
    Ok(())
}

pub(super) fn parse_ap_lines(raw: &str) -> Vec<WifiAp> {
    let mut out = Vec::new();
    for line in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
        // Format: ssid|bssid|channel|rssi_dbm|security
        let mut parts = line.split('|');
        if let (Some(ssid), Some(bssid), Some(ch_s), Some(rssi_s), Some(sec)) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) && !ssid.is_empty()
            && ssid.len() <= 32
            && let (Ok(channel), Ok(rssi_dbm)) = (ch_s.parse::<u64>(), rssi_s.parse::<i64>())
        {
            out.push(WifiAp {
                ssid: String::from(ssid),
                bssid: String::from(bssid),
                channel: channel.clamp(1, 196),
                rssi_dbm: rssi_dbm.clamp(-100, -10),
                security: String::from(sec),
            });
            if out.len() >= 16 {
                break;
            }
        }
    }
    out
}

fn act(n: &str, d: &str, m: ActionMask, ps: &[(&str, ParamType, bool, &str)]) -> ActionDesc {
    ActionDesc {
        name: String::from(n),
        description: String::from(d),
        required_action: m,
        params: ps
            .iter()
            .map(|&(pn, kind, required, pd)| ParamDesc {
                name: String::from(pn),
                kind,
                required,
                description: String::from(pd),
            })
            .collect(),
    }
}

/// Registers the `net.wifi_*` and `net.set_wifi_domain` RBus actions on service `"net"`.
pub(super) fn wifi_action_descs() -> Vec<ActionDesc> {
    use ActionMask as M;
    use ParamType::{Bool, Str, U64};
    vec![
        act(
            "wifi_status",
            "Query VT-d Driver Domain VM Wi-Fi/Bluetooth bridge hardware and link status",
            M::READ,
            &[],
        ),
        act(
            "wifi_scan",
            "List Wi-Fi access points scanned by the isolated VT-d Driver Domain VM",
            M::READ,
            &[(
                "cached",
                Bool,
                false,
                "Return cached AP rows without triggering a live scan",
            )],
        ),
        act(
            "wifi_connect",
            "Connect to a Wi-Fi SSID (Open or WPA2/WPA3-PSK) via the Driver Domain VM",
            M::WRITE,
            &[
                ("ssid", Str, true, "Target Wi-Fi SSID (1..=32 bytes)"),
                (
                    "passphrase",
                    Str,
                    false,
                    "WPA2/WPA3 passphrase (8..=63 chars, empty for Open)",
                ),
            ],
        ),
        act(
            "wifi_disconnect",
            "Disconnect active Wi-Fi link in Driver Domain VM",
            M::WRITE,
            &[],
        ),
        act(
            "wifi_restart",
            "Admin: gracefully restart Driver Domain VM with PCIe FLR reset",
            M::ADMIN,
            &[],
        ),
        act(
            "set_wifi_domain",
            "Update VT-d Driver Domain VM telemetry and scanned Wi-Fi AP list (admin)",
            M::ADMIN,
            &[
                ("vtx_supported", Bool, false, "Intel VT-x CPU support"),
                ("ept_supported", Bool, false, "Intel EPT 4-level support"),
                ("vtd_enabled", Bool, false, "Intel VT-d IOMMU active"),
                ("vm_running", Bool, false, "Driver Domain VM active"),
                (
                    "driver_domain_pkg",
                    Bool,
                    false,
                    "driver-domain.rpkg present",
                ),
                ("bt_enabled", Bool, false, "Bluetooth HCI bridge active"),
                ("guest_exits", U64, false, "Executed VT-x guest VM-Exits"),
                ("backend", Str, false, "Active Driver Domain backend name"),
                ("pci_device", Str, false, "Detected PCIe Wi-Fi/NIC device"),
                ("guest_log", Str, false, "Guest serial handshake banner"),
                ("networks", Str, false, "Line-delimited AP scan table"),
                ("guest_kind", Str, false, "Driver VM guest kind"),
                ("virtio_mmio_exits", U64, false, "VirtIO-MMIO EPT exits"),
                ("tx_frames", U64, false, "Guest VirtIO-MMIO Net TX frames"),
                ("rx_frames", U64, false, "Guest VirtIO-MMIO Net RX frames"),
                ("vmresume_count", U64, false, "Hardware VMRESUME entries"),
                ("virtio_mac", Str, false, "VirtIO-MMIO Net guest MAC"),
                ("dd_agent_ready", Bool, false, "DD-CTRL v1 agent ready"),
                (
                    "dd_kernel_ver",
                    Str,
                    false,
                    "Driver-Domain Linux kernel version",
                ),
                ("l2_bridged_tx", U64, false, "Bridged L2 Ethernet TX frames"),
                ("l2_bridged_rx", U64, false, "Bridged L2 Ethernet RX frames"),
                ("restart_count", U64, false, "Driver-Domain VM FLR restarts"),
                ("net_kind", Str, false, "Driver-Domain NIC kind"),
                (
                    "storage_pci",
                    Str,
                    false,
                    "Detected PCIe Intel VMD/RAID storage controller",
                ),
                (
                    "storage_sectors",
                    U64,
                    false,
                    "Primary Driver-Domain guest block disk 512B sectors",
                ),
                (
                    "storage_model",
                    Str,
                    false,
                    "Primary Driver-Domain guest block disk model",
                ),
                (
                    "audio_pci",
                    Str,
                    false,
                    "Detected PCIe Intel SOF/HDA audio controller",
                ),
                (
                    "audio_streams",
                    U64,
                    false,
                    "Active Driver-Domain guest audio PCM streams",
                ),
                (
                    "input_pci",
                    Str,
                    false,
                    "Detected PCIe Intel LPSS I2C HID input controller",
                ),
                (
                    "input_devices",
                    U64,
                    false,
                    "Active Driver-Domain guest evdev input devices",
                ),
            ],
        ),
    ]
}

impl<F: BrokerFs> BrokerEngine<F> {
    /// Attaches (or replaces) the isolated Ring-3 `driver-vm-srv` live RPC backend.
    pub fn attach_driver_vm(&mut self, backend: Box<dyn DriverVmBackend>) {
        self.driver_vm = Some(backend);
        self.driver_vm_telemetry_backoff.record_success();
    }

    /// Records an administrative `broker.attach_driver_vm` attempt in the audit log.
    pub fn record_driver_vm_attach(
        &mut self,
        caller: CallerContext,
        outcome: AuditOutcome,
        detail: &str,
        tick: u64,
    ) -> u64 {
        self.record_audit(
            tick,
            caller.subject,
            None,
            "broker",
            "attach_driver_vm",
            "service:net",
            outcome,
            detail,
        )
    }

    pub(super) fn exec_net_wifi_status(&mut self) -> Result<ExecSuccess, ExecFailure> {
        if !self.wifi.saved_profiles_loaded {
            self.load_wifi_profiles_from_fs();
        }
        let mut bt_ready_addr: Option<Option<String>> = None;
        let now_tick = self.last_tick;
        if !self.driver_vm_telemetry_backoff.in_backoff(now_tick)
            && let Some(vm) = self.driver_vm.as_mut()
        {
            match vm.live_status() {
                Ok(live) => {
                    self.driver_vm_telemetry_backoff.record_success();
                    self.wifi.vm_running = live.vm_running;
                    self.wifi.dd_agent_ready = live.dd_agent_ready;
                    self.wifi.restart_count = live.restart_count;
                    self.wifi.l2_bridged_tx = live.l2_bridged_tx;
                    self.wifi.l2_bridged_rx = live.l2_bridged_rx;
                    if live.l2_bridged_tx > self.wifi.tx_frames {
                        self.wifi.tx_frames = live.l2_bridged_tx;
                    }
                    if live.l2_bridged_rx > self.wifi.rx_frames {
                        self.wifi.rx_frames = live.l2_bridged_rx;
                    }
                    self.wifi.vmresume_count = live.vmresume_count;
                    if live.guest_exits > 0 {
                        self.wifi.guest_exits = live.guest_exits;
                    }
                    if live.virtio_mmio_exits > 0 {
                        self.wifi.virtio_mmio_exits = live.virtio_mmio_exits;
                    }
                    if let Some(log) = live.guest_log
                        && !log.is_empty()
                    {
                        if let Some(addr_opt) = super::bt_ops::parse_bt_ready_log(&log) {
                            bt_ready_addr = Some(addr_opt);
                        }
                        self.wifi.guest_log = log;
                    }
                    if let Some(kver) = live.dd_kernel_ver
                        && !kver.is_empty()
                    {
                        self.wifi.dd_kernel_ver = kver;
                    }
                    match vm.wifi_link_status() {
                        Ok(link) if link.link_known => {
                            self.wifi.connected = link.connected;
                            if link.connected {
                                if !link.ssid.is_empty() {
                                    self.wifi.ssid = link.ssid;
                                }
                                if !link.security.is_empty() {
                                    self.wifi.security = link.security;
                                }
                                if link.channel > 0 {
                                    self.wifi.channel = link.channel;
                                }
                                if link.rssi_dbm != 0 {
                                    self.wifi.rssi_dbm = i64::from(link.rssi_dbm);
                                }
                            } else {
                                self.wifi.ssid.clear();
                                self.wifi.bssid.clear();
                                self.wifi.channel = 0;
                                self.wifi.rssi_dbm = 0;
                                self.wifi.security = String::from("none");
                            }
                        }
                        Ok(_) => {}
                        Err(err)
                            if err.rbus_error == RBusError::Io
                                || err.detail.contains("timeout") =>
                        {
                            self.driver_vm_telemetry_backoff.record_timeout(now_tick);
                        }
                        Err(_) => {}
                    }
                }
                Err(err) if err.rbus_error == RBusError::Io || err.detail.contains("timeout") => {
                    self.driver_vm_telemetry_backoff.record_timeout(now_tick);
                }
                Err(_) => {}
            }
        }
        if let Some(addr_opt) = bt_ready_addr {
            self.mark_bt_driver_vm_ready(addr_opt.as_deref());
        }
        let autoconnect_ssid = self.compute_autoconnect_ssid();
        let connect_stage = String::from(self.wifi_async.connect.stage.as_str());
        let mut payload = self.wifi.status_payload();
        if let Value::Map(ref mut entries) = payload {
            entries.push((
                String::from("autoconnect_ssid"),
                Value::Str(autoconnect_ssid),
            ));
            entries.push((String::from("connect_stage"), Value::Str(connect_stage)));
            entries.push((
                String::from("user_disconnected"),
                Value::Bool(self.wifi.user_disconnected),
            ));
        }
        Ok((None, payload, String::from("service:net")))
    }

    fn compute_autoconnect_ssid(&mut self) -> String {
        if self.wifi.user_disconnected || self.wifi.connected {
            return String::new();
        }
        let candidates: Vec<(String, bool)> = self
            .wifi
            .saved_profiles
            .iter()
            .filter(|p| p.auto_connect)
            .map(|p| (p.ssid.clone(), p.security.eq_ignore_ascii_case("Open")))
            .collect();
        for (ssid, is_open) in candidates {
            if is_open
                || self.has_system_wifi_passphrase(&ssid)
                || self.lookup_saved_wifi_passphrase(&ssid).is_some()
            {
                return ssid;
            }
        }
        String::new()
    }

    pub(super) fn exec_net_wifi_scan(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let cached_only = req.arg("cached").and_then(Value::as_bool).unwrap_or(false);
        if let Some(vm) = self.driver_vm.as_mut() {
            let scan_res = if cached_only {
                vm.wifi_scan_cached()
            } else {
                vm.wifi_scan()
            };
            if let Ok(raw) = scan_res {
                let parsed = parse_ap_lines(&raw);
                if !parsed.is_empty() {
                    self.wifi.networks = parsed;
                }
            }
        }
        let payload = Value::Map(vec![
            (
                String::from("vm_running"),
                Value::Bool(self.wifi.vm_running),
            ),
            (
                String::from("backend"),
                Value::Str(self.wifi.backend.clone()),
            ),
            (
                String::from("count"),
                Value::U64(self.wifi.networks.len() as u64),
            ),
            (String::from("networks"), self.wifi.networks_value()),
        ]);
        Ok((None, payload, String::from("service:net")))
    }

    pub(super) fn exec_net_wifi_connect(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let ssid = validate_ssid(require_str_arg(req, "ssid")?)?;
        let raw_pass = req.arg("passphrase").and_then(Value::as_str).unwrap_or("");
        validate_passphrase(raw_pass)?;

        if !self.wifi.vm_running && self.wifi.networks.is_empty() && self.driver_vm.is_none() {
            return Err(ExecFailure::with_detail(
                RBusError::Unsupported,
                "wifi_driver_vm_inactive",
            ));
        }

        let effective_pass = if raw_pass.is_empty() {
            self.lookup_saved_wifi_passphrase(&ssid).unwrap_or_default()
        } else {
            String::from(raw_pass)
        };

        let matched = self
            .wifi
            .networks
            .iter()
            .find(|ap| ap.ssid == ssid)
            .cloned();
        let (bssid, channel, rssi_dbm, security) = match matched {
            Some(ap) => {
                if ap.security != "Open" && effective_pass.is_empty() {
                    return Err(ExecFailure::with_detail(
                        RBusError::Invalid,
                        "passphrase_required",
                    ));
                }
                (ap.bssid, ap.channel, ap.rssi_dbm, ap.security)
            }
            None => (
                String::from("02:52:55:53:54:01"),
                36,
                -52,
                if effective_pass.is_empty() {
                    String::from("Open")
                } else {
                    String::from("WPA3-SAE")
                },
            ),
        };

        if let Some(vm) = self.driver_vm.as_mut() {
            vm.wifi_connect(&ssid, &effective_pass)
                .map_err(|e| ExecFailure::with_detail(e.rbus_error, e.detail))?;
            self.driver_vm_telemetry_backoff.record_success();
            let force_dhcp = req
                .arg("auto_dhcp")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let lease_info = if let Some(net) = self.net.as_deref_mut()
                && let Ok(cur) = net.info()
                && (force_dhcp
                    || cur.dhcp_acquired
                    || cur.ip == [10, 0, 2, 15]
                    || cur.ip == [0, 0, 0, 0])
                && let Ok(info) = net.dhcp_renew()
                && info.dhcp_acquired
            {
                Some(info)
            } else {
                None
            };
            if let Some(info) = lease_info {
                self.update_net_config_file(&[("mode", "dhcp")]);
                let _ = self.autoconfig_firewall_after_lease(
                    info.dns_server,
                    info.gateway,
                    info.ip,
                    true,
                );
                let _ = self.auto_load_public_web_trust();
            }
        }

        self.wifi.connected = true;
        self.wifi.user_disconnected = false;
        self.wifi.ssid = ssid.clone();
        self.wifi.bssid = bssid;
        self.wifi.channel = channel;
        self.wifi.rssi_dbm = rssi_dbm;
        self.wifi.security = security.clone();

        // Persist sanitized non-secret Wi-Fi profile metadata (+ encrypted keyring if unlocked).
        self.persist_wifi_profile(&ssid, &security, channel, true, &effective_pass, true);

        Ok((
            None,
            self.wifi.status_payload(),
            String::from("service:net"),
        ))
    }

    pub(super) fn exec_net_wifi_disconnect(&mut self) -> Result<ExecSuccess, ExecFailure> {
        if let Some(vm) = self.driver_vm.as_mut() {
            vm.wifi_disconnect()
                .map_err(|e| ExecFailure::with_detail(e.rbus_error, e.detail))?;
            self.driver_vm_telemetry_backoff.record_success();
        }
        self.wifi.connected = false;
        self.wifi.user_disconnected = true;
        self.wifi.ssid.clear();
        self.wifi.bssid.clear();
        self.wifi.channel = 0;
        self.wifi.rssi_dbm = 0;
        self.wifi.security = String::from("none");
        self.wifi_async.reset_on_disconnect();
        Ok((
            None,
            self.wifi.status_payload(),
            String::from("service:net"),
        ))
    }

    pub(super) fn exec_net_wifi_restart(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let Some(vm) = self.driver_vm.as_mut() else {
            return Err(ExecFailure::with_detail(
                RBusError::Unsupported,
                "driver_vm_not_attached",
            ));
        };
        let (restart_count, flr_performed) = vm
            .restart_domain()
            .map_err(|e| ExecFailure::with_detail(e.rbus_error, e.detail))?;
        self.driver_vm_telemetry_backoff.record_success();
        self.wifi.restart_count = restart_count;
        self.wifi.connected = false;
        self.wifi.ssid.clear();
        self.wifi.bssid.clear();
        self.wifi.channel = 0;
        self.wifi.rssi_dbm = 0;
        self.wifi.security = String::from("none");
        self.wifi_async.reset_on_disconnect();
        let mut payload = self.wifi.status_payload();
        if let Value::Map(ref mut entries) = payload {
            entries.push((String::from("flr_performed"), Value::Bool(flr_performed)));
        }
        Ok((None, payload, String::from("service:net")))
    }

    pub(super) fn exec_net_set_wifi_domain(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        if let Some(v) = req.arg("vtx_supported").and_then(Value::as_bool) {
            self.wifi.vtx_supported = v;
        }
        if let Some(v) = req.arg("ept_supported").and_then(Value::as_bool) {
            self.wifi.ept_supported = v;
        }
        if let Some(v) = req.arg("vtd_enabled").and_then(Value::as_bool) {
            self.wifi.vtd_enabled = v;
        }
        if let Some(v) = req.arg("vm_running").and_then(Value::as_bool) {
            self.wifi.vm_running = v;
        }
        if let Some(v) = req.arg("driver_domain_pkg").and_then(Value::as_bool) {
            self.wifi.driver_domain_pkg = v;
        }
        if let Some(v) = req.arg("bt_enabled").and_then(Value::as_bool) {
            self.wifi.bt_enabled = v;
            if v {
                self.mark_bt_driver_vm_ready(None);
            }
        }
        if let Some(v) = req.arg("guest_exits").and_then(Value::as_u64) {
            self.wifi.guest_exits = v;
        }
        if let Some(s) = req.arg("backend").and_then(Value::as_str)
            && s.len() <= 64
        {
            self.wifi.backend = String::from(s);
        }
        if let Some(s) = req.arg("pci_device").and_then(Value::as_str)
            && s.len() <= 64
        {
            self.wifi.pci_device = String::from(s);
        }
        if let Some(s) = req.arg("guest_log").and_then(Value::as_str)
            && s.len() <= 256
        {
            self.wifi.guest_log = String::from(s);
        }
        if let Some(s) = req.arg("guest_kind").and_then(Value::as_str)
            && s.len() <= 48
        {
            self.wifi.guest_kind = String::from(s);
        }
        if let Some(v) = req.arg("virtio_mmio_exits").and_then(Value::as_u64) {
            self.wifi.virtio_mmio_exits = v;
        }
        if let Some(v) = req.arg("tx_frames").and_then(Value::as_u64) {
            self.wifi.tx_frames = v;
        }
        if let Some(v) = req.arg("rx_frames").and_then(Value::as_u64) {
            self.wifi.rx_frames = v;
        }
        if let Some(v) = req.arg("vmresume_count").and_then(Value::as_u64) {
            self.wifi.vmresume_count = v;
        }
        if let Some(s) = req.arg("virtio_mac").and_then(Value::as_str)
            && s.len() <= 32
        {
            self.wifi.virtio_mac = String::from(s);
        }
        if let Some(v) = req.arg("dd_agent_ready").and_then(Value::as_bool) {
            self.wifi.dd_agent_ready = v;
        }
        if let Some(s) = req.arg("dd_kernel_ver").and_then(Value::as_str)
            && s.len() <= 64
        {
            self.wifi.dd_kernel_ver = String::from(s);
        }
        if let Some(v) = req.arg("l2_bridged_tx").and_then(Value::as_u64) {
            self.wifi.l2_bridged_tx = v;
        }
        if let Some(v) = req.arg("l2_bridged_rx").and_then(Value::as_u64) {
            self.wifi.l2_bridged_rx = v;
        }
        if let Some(v) = req.arg("restart_count").and_then(Value::as_u64) {
            self.wifi.restart_count = v;
        }
        if let Some(s) = req.arg("net_kind").and_then(Value::as_str)
            && s.len() <= 32
        {
            self.wifi.net_kind = String::from(s);
        }
        if let Some(s) = req.arg("storage_pci").and_then(Value::as_str) {
            self.wifi.storage_pci = clamp_str(s, 64);
        }
        if let Some(v) = req.arg("storage_sectors").and_then(Value::as_u64) {
            self.wifi.storage_sectors = v;
        }
        if let Some(s) = req.arg("storage_model").and_then(Value::as_str) {
            self.wifi.storage_model = clamp_str(s, 64);
        }
        if let Some(s) = req.arg("audio_pci").and_then(Value::as_str) {
            self.wifi.audio_pci = clamp_str(s, 64);
        }
        if let Some(v) = req.arg("audio_streams").and_then(Value::as_u64) {
            self.wifi.audio_streams = v;
        }
        if let Some(s) = req.arg("input_pci").and_then(Value::as_str) {
            self.wifi.input_pci = clamp_str(s, 64);
        }
        if let Some(v) = req.arg("input_devices").and_then(Value::as_u64) {
            self.wifi.input_devices = v;
        }
        if let Some(aps) = req.arg("networks").and_then(Value::as_str) {
            self.wifi.networks = parse_ap_lines(aps);
        }
        Ok((
            None,
            self.wifi.status_payload(),
            String::from("service:net"),
        ))
    }
}

#[cfg(test)]
#[path = "wifi_ops_tests.rs"]
mod tests;
