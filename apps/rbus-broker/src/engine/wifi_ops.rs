// SPDX-License-Identifier: Apache-2.0
//! RBus `net.wifi_*` Driver Domain VM Wi-Fi & Bluetooth control handlers (`M72`).

use alloc::{format, string::String, vec, vec::Vec};
use rustic_rbus::{CallRequest, RBusError, Value};

use super::{BrokerEngine, BrokerFs, ExecFailure, ExecSuccess, require_str_arg};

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

impl<F: BrokerFs> BrokerEngine<F> {
    pub(super) fn exec_net_wifi_status(&self) -> Result<ExecSuccess, ExecFailure> {
        Ok((
            None,
            self.wifi.status_payload(),
            String::from("service:net"),
        ))
    }

    pub(super) fn exec_net_wifi_scan(&self) -> Result<ExecSuccess, ExecFailure> {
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

        if !self.wifi.vm_running && self.wifi.networks.is_empty() {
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
}
