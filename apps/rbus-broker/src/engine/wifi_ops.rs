// SPDX-License-Identifier: Apache-2.0
//! RBus `net.wifi_*` Driver Domain VM Wi-Fi & Bluetooth control handlers (`M72`).

use alloc::{boxed::Box, format, string::String, vec, vec::Vec};
use rustic_rbus::{
    ActionDesc, ActionMask, AuditOutcome, CallRequest, ParamDesc, ParamType, RBusError, Value,
};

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
    pub connected: bool,
    pub ssid: String,
    pub bssid: String,
    pub channel: u64,
    pub rssi_dbm: i64,
    pub security: String,
    pub networks: Vec<WifiAp>,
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

fn validate_ssid(raw: &str) -> Result<String, ExecFailure> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 32 || trimmed.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(ExecFailure::with_detail(RBusError::Invalid, "invalid_ssid"));
    }
    Ok(String::from(trimmed))
}

fn validate_passphrase(raw: &str) -> Result<(), ExecFailure> {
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

fn parse_ap_lines(raw: &str) -> Vec<WifiAp> {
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
            &[],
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
            ],
        ),
    ]
}

impl<F: BrokerFs> BrokerEngine<F> {
    /// Attaches (or replaces) the isolated Ring-3 `driver-vm-srv` live RPC backend.
    pub fn attach_driver_vm(&mut self, backend: Box<dyn DriverVmBackend>) {
        self.driver_vm = Some(backend);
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
        if let Some(vm) = self.driver_vm.as_mut()
            && let Ok(live) = vm.live_status()
        {
            self.wifi.vm_running = live.vm_running;
            self.wifi.dd_agent_ready = live.dd_agent_ready;
            self.wifi.restart_count = live.restart_count;
            self.wifi.l2_bridged_tx = live.l2_bridged_tx;
            self.wifi.l2_bridged_rx = live.l2_bridged_rx;
            self.wifi.vmresume_count = live.vmresume_count;
        }
        Ok((
            None,
            self.wifi.status_payload(),
            String::from("service:net"),
        ))
    }

    pub(super) fn exec_net_wifi_scan(&mut self) -> Result<ExecSuccess, ExecFailure> {
        if let Some(vm) = self.driver_vm.as_mut()
            && let Ok(raw) = vm.wifi_scan()
        {
            let parsed = parse_ap_lines(&raw);
            if !parsed.is_empty() {
                self.wifi.networks = parsed;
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
        let passphrase = req.arg("passphrase").and_then(Value::as_str).unwrap_or("");
        validate_passphrase(passphrase)?;

        if !self.wifi.vm_running && self.wifi.networks.is_empty() && self.driver_vm.is_none() {
            return Err(ExecFailure::with_detail(
                RBusError::Unsupported,
                "wifi_driver_vm_inactive",
            ));
        }

        let matched = self
            .wifi
            .networks
            .iter()
            .find(|ap| ap.ssid == ssid)
            .cloned();
        let (bssid, channel, rssi_dbm, security) = match matched {
            Some(ap) => {
                if ap.security != "Open" && passphrase.is_empty() {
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
                if passphrase.is_empty() {
                    String::from("Open")
                } else {
                    String::from("WPA3-SAE")
                },
            ),
        };

        if let Some(vm) = self.driver_vm.as_mut() {
            vm.wifi_connect(&ssid, passphrase)
                .map_err(|e| ExecFailure::with_detail(e.rbus_error, e.detail))?;
        }

        self.wifi.connected = true;
        self.wifi.ssid = ssid.clone();
        self.wifi.bssid = bssid;
        self.wifi.channel = channel;
        self.wifi.rssi_dbm = rssi_dbm;
        self.wifi.security = security.clone();

        // Persist sanitized non-secret Wi-Fi profile metadata (never plaintext passphrases).
        let _ = self.fs.mkdir("/etc");
        let _ = self.fs.mkdir("/etc/net");
        let cfg = format!("ssid={ssid}\nsecurity={security}\nchannel={channel}\n");
        let _ = self
            .fs
            .write_file("/etc/net/wifi.cfg", cfg.as_bytes(), false);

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
        }
        self.wifi.connected = false;
        self.wifi.ssid.clear();
        self.wifi.bssid.clear();
        self.wifi.channel = 0;
        self.wifi.rssi_dbm = 0;
        self.wifi.security = String::from("none");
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
        self.wifi.restart_count = restart_count;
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
mod tests {
    use super::super::mock_fs::MockFs;
    use super::super::tests_core::{ADMIN, AGENT};
    use super::*;

    #[test]
    fn net_wifi_driver_domain_status_scan_connect_disconnect_and_validation() {
        let mut engine = BrokerEngine::new(MockFs::new());

        // Verify schema exposes all 6 optional M79 telemetry parameters on net.set_wifi_domain.
        let set_desc = engine
            .schema
            .find_action("net", "set_wifi_domain")
            .expect("net.set_wifi_domain schema");
        for (name, expected_kind) in [
            ("guest_kind", rustic_rbus::ParamType::Str),
            ("virtio_mmio_exits", rustic_rbus::ParamType::U64),
            ("tx_frames", rustic_rbus::ParamType::U64),
            ("rx_frames", rustic_rbus::ParamType::U64),
            ("vmresume_count", rustic_rbus::ParamType::U64),
            ("virtio_mac", rustic_rbus::ParamType::Str),
        ] {
            let p = set_desc
                .params
                .iter()
                .find(|p| p.name == name)
                .expect("M79 param registered");
            assert_eq!(p.kind, expected_kind);
            assert!(!p.required);
        }

        // 0. Initial wifi_status reports safe M79 defaults before any Driver Domain update.
        let initial = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("net"),
                action: String::from("wifi_status"),
                resource: String::from("service:net"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            9,
        );
        assert_eq!(initial.status, Ok(()));
        assert_eq!(
            initial.payload.get("guest_kind").and_then(Value::as_str),
            Some("none")
        );
        assert_eq!(
            initial
                .payload
                .get("virtio_mmio_exits")
                .and_then(Value::as_u64),
            Some(0)
        );
        assert_eq!(
            initial.payload.get("tx_frames").and_then(Value::as_u64),
            Some(0)
        );
        assert_eq!(
            initial.payload.get("rx_frames").and_then(Value::as_u64),
            Some(0)
        );
        assert_eq!(
            initial
                .payload
                .get("vmresume_count")
                .and_then(Value::as_u64),
            Some(0)
        );
        assert_eq!(
            initial.payload.get("virtio_mac").and_then(Value::as_str),
            Some("none")
        );

        // 1. Unprivileged caller cannot mutate Driver Domain telemetry (`ADMIN` required).
        let set_req = CallRequest {
            service: String::from("net"),
            action: String::from("set_wifi_domain"),
            resource: String::from("service:net"),
            args: vec![
                (String::from("vtx_supported"), Value::Bool(true)),
                (String::from("ept_supported"), Value::Bool(true)),
                (String::from("vtd_enabled"), Value::Bool(true)),
                (String::from("vm_running"), Value::Bool(true)),
                (String::from("driver_domain_pkg"), Value::Bool(false)),
                (String::from("bt_enabled"), Value::Bool(true)),
                (String::from("guest_exits"), Value::U64(12)),
                (
                    String::from("backend"),
                    Value::Str(String::from("vtd-vm:iwlwifi")),
                ),
                (
                    String::from("pci_device"),
                    Value::Str(String::from("Intel Wi-Fi 6E AX210 (8086:2725 @00:05.0)")),
                ),
                (
                    String::from("guest_log"),
                    Value::Str(String::from("DRVVM:OK")),
                ),
                (
                    String::from("guest_kind"),
                    Value::Str(String::from("linux-bzimage")),
                ),
                (String::from("virtio_mmio_exits"), Value::U64(42)),
                (String::from("tx_frames"), Value::U64(3)),
                (String::from("rx_frames"), Value::U64(5)),
                (String::from("vmresume_count"), Value::U64(18)),
                (
                    String::from("virtio_mac"),
                    Value::Str(String::from("52:54:00:79:01:02")),
                ),
                (
                    String::from("networks"),
                    Value::Str(String::from(
                        "RusticLab-5G|02:52:55:53:05:01|36|-44|WPA3-SAE\n\
                         RusticLab-Open|02:52:55:53:05:02|6|-60|Open",
                    )),
                ),
            ],
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        assert_eq!(
            engine.handle_call(AGENT, &set_req, 10).status,
            Err(RBusError::Denied)
        );

        // 2. Admin / driver-vm-srv publishes real VT-x/VT-d Driver Domain telemetry.
        let published = engine.handle_call(ADMIN, &set_req, 11);
        assert_eq!(published.status, Ok(()));
        assert_eq!(
            published.payload.get("vm_running").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            published.payload.get("guest_exits").and_then(Value::as_u64),
            Some(12)
        );
        assert_eq!(
            published.payload.get("guest_log").and_then(Value::as_str),
            Some("DRVVM:OK")
        );
        assert_eq!(
            published.payload.get("guest_kind").and_then(Value::as_str),
            Some("linux-bzimage")
        );
        assert_eq!(
            published
                .payload
                .get("virtio_mmio_exits")
                .and_then(Value::as_u64),
            Some(42)
        );
        assert_eq!(
            published.payload.get("tx_frames").and_then(Value::as_u64),
            Some(3)
        );
        assert_eq!(
            published.payload.get("rx_frames").and_then(Value::as_u64),
            Some(5)
        );
        assert_eq!(
            published
                .payload
                .get("vmresume_count")
                .and_then(Value::as_u64),
            Some(18)
        );
        assert_eq!(
            published.payload.get("virtio_mac").and_then(Value::as_str),
            Some("52:54:00:79:01:02")
        );

        // 2b. Over-length guest_kind (>48) and virtio_mac (>32) are ignored; status reads back intact.
        let overlong = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("net"),
                action: String::from("set_wifi_domain"),
                resource: String::from("service:net"),
                args: vec![
                    (String::from("guest_kind"), Value::Str("k".repeat(49))),
                    (String::from("virtio_mac"), Value::Str("m".repeat(33))),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            11,
        );
        assert_eq!(overlong.status, Ok(()));
        let status_after = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("net"),
                action: String::from("wifi_status"),
                resource: String::from("service:net"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            11,
        );
        assert_eq!(status_after.status, Ok(()));
        assert_eq!(
            status_after
                .payload
                .get("guest_kind")
                .and_then(Value::as_str),
            Some("linux-bzimage")
        );
        assert_eq!(
            status_after
                .payload
                .get("virtio_mmio_exits")
                .and_then(Value::as_u64),
            Some(42)
        );
        assert_eq!(
            status_after
                .payload
                .get("tx_frames")
                .and_then(Value::as_u64),
            Some(3)
        );
        assert_eq!(
            status_after
                .payload
                .get("rx_frames")
                .and_then(Value::as_u64),
            Some(5)
        );
        assert_eq!(
            status_after
                .payload
                .get("vmresume_count")
                .and_then(Value::as_u64),
            Some(18)
        );
        assert_eq!(
            status_after
                .payload
                .get("virtio_mac")
                .and_then(Value::as_str),
            Some("52:54:00:79:01:02")
        );

        // 3. Scan returns the parsed AP catalog.
        let scan = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("net"),
                action: String::from("wifi_scan"),
                resource: String::from("service:net"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            12,
        );
        assert_eq!(scan.status, Ok(()));
        assert_eq!(scan.payload.get("count").and_then(Value::as_u64), Some(2));

        // 4. Reject invalid SSID, too-short passphrase, and missing passphrase on WPA3 AP.
        let bad_ssid = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("net"),
                action: String::from("wifi_connect"),
                resource: String::from("service:net"),
                args: vec![(String::from("ssid"), Value::Str(String::from("   ")))],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            13,
        );
        assert_eq!(bad_ssid.status, Err(RBusError::Invalid));

        let short_pass = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("net"),
                action: String::from("wifi_connect"),
                resource: String::from("service:net"),
                args: vec![
                    (
                        String::from("ssid"),
                        Value::Str(String::from("RusticLab-5G")),
                    ),
                    (String::from("passphrase"), Value::Str(String::from("1234"))),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            14,
        );
        assert_eq!(short_pass.status, Err(RBusError::Invalid));

        let missing_pass = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("net"),
                action: String::from("wifi_connect"),
                resource: String::from("service:net"),
                args: vec![(
                    String::from("ssid"),
                    Value::Str(String::from("RusticLab-5G")),
                )],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            15,
        );
        assert_eq!(missing_pass.status, Err(RBusError::Invalid));
        assert_eq!(
            missing_pass.payload.get("error").and_then(Value::as_str),
            Some("passphrase_required")
        );

        // 5. Valid WPA3-SAE connect updates live status and saves non-secret profile only.
        let secret = "RusticOS-WPA3-Secret!";
        let conn = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("net"),
                action: String::from("wifi_connect"),
                resource: String::from("service:net"),
                args: vec![
                    (
                        String::from("ssid"),
                        Value::Str(String::from("RusticLab-5G")),
                    ),
                    (String::from("passphrase"), Value::Str(String::from(secret))),
                ],
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            16,
        );
        assert_eq!(conn.status, Ok(()));
        assert_eq!(
            conn.payload.get("connected").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            conn.payload.get("ssid").and_then(Value::as_str),
            Some("RusticLab-5G")
        );
        let saved = String::from_utf8(engine.fs.read_file("/etc/net/wifi.cfg").unwrap()).unwrap();
        assert!(saved.contains("ssid=RusticLab-5G"));
        assert!(saved.contains("security=WPA3-SAE"));
        assert!(!saved.contains(secret));

        // 6. Disconnect clears active association.
        let disc = engine.handle_call(
            ADMIN,
            &CallRequest {
                service: String::from("net"),
                action: String::from("wifi_disconnect"),
                resource: String::from("service:net"),
                args: Vec::new(),
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            17,
        );
        assert_eq!(disc.status, Ok(()));
        assert_eq!(
            disc.payload.get("connected").and_then(Value::as_bool),
            Some(false)
        );
    }

    struct MockDriverVmBackend {
        wifi_scan_rows: String,
        bt_scan_rows: String,
        connects: alloc::rc::Rc<core::cell::RefCell<Vec<(String, usize)>>>,
        disconnects: alloc::rc::Rc<core::cell::Cell<u64>>,
        bt_pairs: alloc::rc::Rc<core::cell::RefCell<Vec<String>>>,
        bt_disconnects: alloc::rc::Rc<core::cell::RefCell<Vec<Option<String>>>>,
        restarts: alloc::rc::Rc<core::cell::Cell<u64>>,
        flr_performed: bool,
        fail_connect: bool,
    }

    impl DriverVmBackend for MockDriverVmBackend {
        fn wifi_scan(&mut self) -> Result<String, crate::driver_vm_client::DriverVmCallError> {
            Ok(self.wifi_scan_rows.clone())
        }

        fn wifi_connect(
            &mut self,
            ssid: &str,
            passphrase: &str,
        ) -> Result<(), crate::driver_vm_client::DriverVmCallError> {
            if self.fail_connect {
                return Err(crate::driver_vm_client::DriverVmCallError::new(
                    RBusError::Io,
                    "driver_vm_io",
                ));
            }
            // Record only SSID and passphrase length, never plaintext.
            self.connects
                .borrow_mut()
                .push((String::from(ssid), passphrase.len()));
            Ok(())
        }

        fn wifi_disconnect(&mut self) -> Result<(), crate::driver_vm_client::DriverVmCallError> {
            self.disconnects.set(self.disconnects.get() + 1);
            Ok(())
        }

        fn bt_scan(&mut self) -> Result<String, crate::driver_vm_client::DriverVmCallError> {
            Ok(self.bt_scan_rows.clone())
        }

        fn bt_pair(
            &mut self,
            addr: &str,
        ) -> Result<(), crate::driver_vm_client::DriverVmCallError> {
            self.bt_pairs.borrow_mut().push(String::from(addr));
            Ok(())
        }

        fn bt_disconnect(
            &mut self,
            addr: Option<&str>,
        ) -> Result<(), crate::driver_vm_client::DriverVmCallError> {
            self.bt_disconnects
                .borrow_mut()
                .push(addr.map(String::from));
            Ok(())
        }

        fn restart_domain(
            &mut self,
        ) -> Result<(u64, bool), crate::driver_vm_client::DriverVmCallError> {
            let next = self.restarts.get() + 1;
            self.restarts.set(next);
            Ok((next, self.flr_performed))
        }
    }

    fn net_call(
        engine: &mut BrokerEngine<MockFs>,
        caller: CallerContext,
        action: &str,
        args: Vec<(String, Value)>,
        tick: u64,
    ) -> rustic_rbus::CallResponse {
        engine.handle_call(
            caller,
            &CallRequest {
                service: String::from("net"),
                action: String::from(action),
                resource: String::from("service:net"),
                args,
                expected_version: None,
                idempotency_key: None,
                confirmed: false,
            },
            tick,
        )
    }

    #[test]
    fn m97_live_driver_vm_backend_forwards_wifi_bt_restart_and_telemetry() {
        use alloc::rc::Rc;
        use core::cell::{Cell, RefCell};

        let mut engine = BrokerEngine::new(MockFs::new());

        // 1. Without an attached backend, net.wifi_restart returns Unsupported(driver_vm_not_attached)
        //    for admin and Denied for non-admin.
        assert_eq!(
            net_call(&mut engine, AGENT, "wifi_restart", Vec::new(), 1).status,
            Err(RBusError::Denied)
        );
        let unattached = net_call(&mut engine, ADMIN, "wifi_restart", Vec::new(), 2);
        assert_eq!(unattached.status, Err(RBusError::Unsupported));
        assert_eq!(
            unattached.payload.get("error").and_then(Value::as_str),
            Some("driver_vm_not_attached")
        );

        // 2. Extended M97 telemetry params update wifi_status and enforce length bounds.
        let set_resp = net_call(
            &mut engine,
            ADMIN,
            "set_wifi_domain",
            vec![
                (String::from("vm_running"), Value::Bool(true)),
                (String::from("bt_enabled"), Value::Bool(true)),
                (String::from("dd_agent_ready"), Value::Bool(true)),
                (
                    String::from("dd_kernel_ver"),
                    Value::Str(String::from("6.12.24-rusticos-dd")),
                ),
                (String::from("l2_bridged_tx"), Value::U64(120)),
                (String::from("l2_bridged_rx"), Value::U64(340)),
                (String::from("restart_count"), Value::U64(2)),
                (String::from("net_kind"), Value::Str(String::from("wifi"))),
            ],
            3,
        );
        assert_eq!(set_resp.status, Ok(()));
        assert_eq!(
            set_resp.payload.get("dd_agent_ready"),
            Some(&Value::Bool(true))
        );
        assert_eq!(
            set_resp
                .payload
                .get("dd_kernel_ver")
                .and_then(Value::as_str),
            Some("6.12.24-rusticos-dd")
        );
        assert_eq!(
            set_resp.payload.get("l2_bridged_tx"),
            Some(&Value::U64(120))
        );
        assert_eq!(
            set_resp.payload.get("l2_bridged_rx"),
            Some(&Value::U64(340))
        );
        assert_eq!(set_resp.payload.get("restart_count"), Some(&Value::U64(2)));
        assert_eq!(
            set_resp.payload.get("net_kind").and_then(Value::as_str),
            Some("wifi")
        );

        // 3. Attach live mock backend and verify Wi-Fi scan/connect/disconnect, BT scan/pair/disconnect,
        //    FLR restart, and zero passphrase persistence.
        let connects = Rc::new(RefCell::new(Vec::new()));
        let disconnects = Rc::new(Cell::new(0u64));
        let bt_pairs = Rc::new(RefCell::new(Vec::new()));
        let bt_disconnects = Rc::new(RefCell::new(Vec::new()));
        let restarts = Rc::new(Cell::new(2u64));

        engine.attach_driver_vm(Box::new(MockDriverVmBackend {
            wifi_scan_rows: String::from(
                "Office-6E|aa:bb:cc:dd:ee:01|149|-41|WPA3-SAE\nGuest-Open|aa:bb:cc:dd:ee:02|6|-65|Open",
            ),
            bt_scan_rows: String::from(
                "11:22:33:44:55:AA|StudioHeadset|-45|Audio\n22:33:44:55:66:BB|Trackpad|-58|HID",
            ),
            connects: Rc::clone(&connects),
            disconnects: Rc::clone(&disconnects),
            bt_pairs: Rc::clone(&bt_pairs),
            bt_disconnects: Rc::clone(&bt_disconnects),
            restarts: Rc::clone(&restarts),
            flr_performed: true,
            fail_connect: false,
        }));

        let scan = net_call(&mut engine, ADMIN, "wifi_scan", Vec::new(), 4);
        assert_eq!(scan.status, Ok(()));
        assert_eq!(scan.payload.get("count"), Some(&Value::U64(2)));

        let secret = "SuperSecret-M97-Key!";
        let conn = net_call(
            &mut engine,
            ADMIN,
            "wifi_connect",
            vec![
                (String::from("ssid"), Value::Str(String::from("Office-6E"))),
                (String::from("passphrase"), Value::Str(String::from(secret))),
            ],
            5,
        );
        assert_eq!(conn.status, Ok(()));
        assert_eq!(conn.payload.get("connected"), Some(&Value::Bool(true)));
        assert_eq!(
            connects.borrow().as_slice(),
            &[(String::from("Office-6E"), secret.len())]
        );
        let saved = String::from_utf8(engine.fs.read_file("/etc/net/wifi.cfg").unwrap()).unwrap();
        assert!(saved.contains("ssid=Office-6E"));
        assert!(!saved.contains(secret));

        let disc = net_call(&mut engine, ADMIN, "wifi_disconnect", Vec::new(), 6);
        assert_eq!(disc.status, Ok(()));
        assert_eq!(disconnects.get(), 1);

        let bt_scan = net_call(&mut engine, ADMIN, "bt_scan", Vec::new(), 7);
        assert_eq!(bt_scan.status, Ok(()));
        assert_eq!(bt_scan.payload.get("count"), Some(&Value::U64(2)));

        let bt_pair = net_call(
            &mut engine,
            ADMIN,
            "bt_pair",
            vec![(
                String::from("addr"),
                Value::Str(String::from("11:22:33:44:55:aa")),
            )],
            8,
        );
        assert_eq!(bt_pair.status, Ok(()));
        assert_eq!(
            bt_pairs.borrow().as_slice(),
            &[String::from("11:22:33:44:55:AA")]
        );

        let bt_disc = net_call(
            &mut engine,
            ADMIN,
            "bt_disconnect",
            vec![(
                String::from("addr"),
                Value::Str(String::from("11:22:33:44:55:aa")),
            )],
            9,
        );
        assert_eq!(bt_disc.status, Ok(()));
        assert_eq!(
            bt_disconnects.borrow().as_slice(),
            &[Some(String::from("11:22:33:44:55:AA"))]
        );

        // Non-admin still denied on net.wifi_restart even when backend is attached.
        assert_eq!(
            net_call(&mut engine, AGENT, "wifi_restart", Vec::new(), 10).status,
            Err(RBusError::Denied)
        );
        let restarted = net_call(&mut engine, ADMIN, "wifi_restart", Vec::new(), 11);
        assert_eq!(restarted.status, Ok(()));
        assert_eq!(restarted.payload.get("restart_count"), Some(&Value::U64(3)));
        assert_eq!(
            restarted.payload.get("flr_performed"),
            Some(&Value::Bool(true))
        );

        // 4. Error from live backend propagates on wifi_connect without marking connected.
        engine.attach_driver_vm(Box::new(MockDriverVmBackend {
            wifi_scan_rows: String::new(),
            bt_scan_rows: String::new(),
            connects: Rc::clone(&connects),
            disconnects: Rc::clone(&disconnects),
            bt_pairs: Rc::clone(&bt_pairs),
            bt_disconnects: Rc::clone(&bt_disconnects),
            restarts: Rc::clone(&restarts),
            flr_performed: false,
            fail_connect: true,
        }));
        let failed = net_call(
            &mut engine,
            ADMIN,
            "wifi_connect",
            vec![
                (String::from("ssid"), Value::Str(String::from("Office-6E"))),
                (String::from("passphrase"), Value::Str(String::from(secret))),
            ],
            12,
        );
        assert_eq!(failed.status, Err(RBusError::Io));
        assert!(!engine.wifi.connected);
    }

    #[test]
    fn m98_storage_domain_telemetry_defaults_updates_and_clamping() {
        let mut engine = BrokerEngine::new(MockFs::new());

        // 1. Schema exposes optional M98 storage-domain parameters on net.set_wifi_domain.
        let set_desc = engine
            .schema
            .find_action("net", "set_wifi_domain")
            .expect("net.set_wifi_domain schema");
        for (name, expected_kind) in [
            ("storage_pci", rustic_rbus::ParamType::Str),
            ("storage_sectors", rustic_rbus::ParamType::U64),
            ("storage_model", rustic_rbus::ParamType::Str),
        ] {
            let p = set_desc
                .params
                .iter()
                .find(|p| p.name == name)
                .expect("M98 storage param registered");
            assert_eq!(p.kind, expected_kind);
            assert!(!p.required);
        }

        // 2. Initial defaults in net.wifi_status.
        let init = net_call(&mut engine, ADMIN, "wifi_status", Vec::new(), 1);
        assert_eq!(init.status, Ok(()));
        assert_eq!(
            init.payload.get("storage_pci").and_then(Value::as_str),
            Some("none")
        );
        assert_eq!(
            init.payload.get("storage_sectors").and_then(Value::as_u64),
            Some(0)
        );
        assert_eq!(
            init.payload.get("storage_model").and_then(Value::as_str),
            Some("none")
        );

        // 3. Valid update populates storage_pci, storage_sectors, and storage_model.
        let updated = net_call(
            &mut engine,
            ADMIN,
            "set_wifi_domain",
            vec![
                (
                    String::from("storage_pci"),
                    Value::Str(String::from("Intel VMD Alder Lake (8086:467f @00:0e.0)")),
                ),
                (String::from("storage_sectors"), Value::U64(1_048_576)),
                (
                    String::from("storage_model"),
                    Value::Str(String::from("NVMe-VMD")),
                ),
            ],
            2,
        );
        assert_eq!(updated.status, Ok(()));
        assert_eq!(
            updated.payload.get("storage_pci").and_then(Value::as_str),
            Some("Intel VMD Alder Lake (8086:467f @00:0e.0)")
        );
        assert_eq!(
            updated
                .payload
                .get("storage_sectors")
                .and_then(Value::as_u64),
            Some(1_048_576)
        );
        assert_eq!(
            updated.payload.get("storage_model").and_then(Value::as_str),
            Some("NVMe-VMD")
        );

        // 4. Over-length storage_pci and storage_model (>64 bytes) are clamped safely <= 64 bytes.
        let long_pci = "P".repeat(90);
        let mut long_model = "M".repeat(63);
        long_model.push('é'); // 2-byte UTF-8 char straddling byte 64 boundary
        long_model.push_str("trailing");
        let clamped = net_call(
            &mut engine,
            ADMIN,
            "set_wifi_domain",
            vec![
                (String::from("storage_pci"), Value::Str(long_pci)),
                (String::from("storage_model"), Value::Str(long_model)),
            ],
            3,
        );
        assert_eq!(clamped.status, Ok(()));
        let status = net_call(&mut engine, ADMIN, "wifi_status", Vec::new(), 4);
        assert_eq!(status.status, Ok(()));
        let got_pci = status
            .payload
            .get("storage_pci")
            .and_then(Value::as_str)
            .expect("storage_pci");
        let got_model = status
            .payload
            .get("storage_model")
            .and_then(Value::as_str)
            .expect("storage_model");
        assert_eq!(got_pci.len(), 64);
        assert_eq!(got_pci, &"P".repeat(64));
        assert_eq!(got_model.len(), 63);
        assert_eq!(got_model, &"M".repeat(63));
    }
}
