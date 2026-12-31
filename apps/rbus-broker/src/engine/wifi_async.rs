// SPDX-License-Identifier: Apache-2.0
//! Non-blocking RBus state machines for Wi-Fi scan, Wi-Fi connect + autoconfig,
//! DHCPv4 renewal, and Bluetooth scan (`Phase 2`).
//!
//! Every `*_start` / `*_poll` / `*_cancel` handler executes at most one `<1 ms`
//! non-blocking downstream RPC and advances at most one FSM step so `rbus-broker`
//! never stalls sibling desktop apps (`settings`, `compositor`, `supervisor`).

use alloc::{format, string::String, vec, vec::Vec};

use rustic_rbus::{ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, Value};

use crate::driver_vm_client::{DriverVmConnectState, DriverVmScanState};
use crate::net_client::{DhcpPollResult, DhcpState};

use super::bt_ops::parse_bt_device_lines;
use super::net_autoconfig::effective_dns_for_lease;
use super::wifi_ops::{parse_ap_lines, validate_passphrase, validate_ssid};
use super::{BrokerEngine, BrokerFs, ExecFailure, ExecSuccess, require_str_arg};

/// Progressive UI/broker stage of an asynchronous Wi-Fi connection job.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum WifiConnectStage {
    #[default]
    Idle,
    Authenticating,
    ObtainingIp,
    ConfiguringFirewall,
    LoadingTrust,
    Connected,
    Failed,
}

impl WifiConnectStage {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Authenticating => "authenticating",
            Self::ObtainingIp => "obtaining_ip",
            Self::ConfiguringFirewall => "configuring_firewall",
            Self::LoadingTrust => "loading_trust",
            Self::Connected => "connected",
            Self::Failed => "failed",
        }
    }

    pub const fn progress_pct(self) -> u64 {
        match self {
            Self::Idle => 0,
            Self::Authenticating => 25,
            Self::ObtainingIp => 50,
            Self::ConfiguringFirewall => 75,
            Self::LoadingTrust => 90,
            Self::Connected => 100,
            Self::Failed => 0,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct WifiScanJob {
    pub job_id: u64,
    pub running: bool,
    pub done: bool,
    pub error: String,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct BtScanJob {
    pub job_id: u64,
    pub running: bool,
    pub done: bool,
    pub error: String,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct DhcpJob {
    pub job_id: u64,
    pub last: DhcpPollResult,
    pub persisted: bool,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct WifiConnectJob {
    pub job_id: u64,
    pub stage: WifiConnectStage,
    pub ssid: String,
    pub bssid: String,
    pub channel: u64,
    pub rssi_dbm: i64,
    pub security: String,
    pub passphrase_temp: String,
    pub auto_dhcp: bool,
    pub auto_public_web: bool,
    pub save_profile: bool,
    pub driver_already_associated: bool,
    pub dhcp_started: bool,
    pub dhcp_acquired: bool,
    pub ip: [u8; 4],
    pub netmask: [u8; 4],
    pub gateway: [u8; 4],
    pub dns: [u8; 4],
    pub trust_anchors: u64,
    pub error: String,
}

impl WifiConnectJob {
    pub fn clear_secret(&mut self) {
        self.passphrase_temp.clear();
    }
}

/// Non-blocking Wi-Fi, DHCP, and Bluetooth job tracker owned by [`BrokerEngine`].
#[derive(Clone, Debug)]
pub(crate) struct WifiAsyncState {
    pub next_job_id: u64,
    pub wifi_scan: WifiScanJob,
    pub bt_scan: BtScanJob,
    pub dhcp: DhcpJob,
    pub connect: WifiConnectJob,
}

impl WifiAsyncState {
    pub fn new() -> Self {
        Self {
            next_job_id: 1,
            wifi_scan: WifiScanJob::default(),
            bt_scan: BtScanJob::default(),
            dhcp: DhcpJob::default(),
            connect: WifiConnectJob::default(),
        }
    }

    pub fn alloc_job_id(&mut self) -> u64 {
        let id = self.next_job_id;
        self.next_job_id = id.wrapping_add(1).max(1);
        id
    }

    pub fn reset_on_disconnect(&mut self) {
        self.connect.clear_secret();
        self.connect = WifiConnectJob::default();
        self.dhcp = DhcpJob::default();
    }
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

/// Registers all non-blocking `net.*_start` / `*_poll` / `*_cancel` actions on service `"net"`.
pub(super) fn wifi_async_action_descs() -> Vec<ActionDesc> {
    use ActionMask as M;
    use ParamType::{Bool, Str, U64};
    vec![
        act(
            "wifi_scan_start",
            "Start a non-blocking Wi-Fi AP scan in Driver Domain VM",
            M::READ,
            &[],
        ),
        act(
            "wifi_scan_poll",
            "Poll non-blocking Wi-Fi AP scan progress and results",
            M::READ,
            &[("job_id", U64, false, "Optional scan job ID")],
        ),
        act(
            "wifi_connect_start",
            "Start a non-blocking Wi-Fi connect + DHCP + firewall + TLS autoconfig job",
            M::WRITE,
            &[
                ("ssid", Str, true, "Target Wi-Fi SSID (1..=32 bytes)"),
                (
                    "passphrase",
                    Str,
                    false,
                    "WPA2/WPA3 passphrase (8..=63 chars, empty for Open or saved keyring)",
                ),
                (
                    "auto_dhcp",
                    Bool,
                    false,
                    "Automatically acquire DHCPv4 lease after association (default true)",
                ),
                (
                    "auto_public_web",
                    Bool,
                    false,
                    "Automatically upgrade offline firewall to public_web (default true)",
                ),
                (
                    "save_profile",
                    Bool,
                    false,
                    "Persist known network profile and encrypted keyring secret (default true)",
                ),
            ],
        ),
        act(
            "wifi_connect_poll",
            "Advance and poll non-blocking Wi-Fi connect + autoconfig FSM (1 step per call)",
            M::READ,
            &[("job_id", U64, false, "Optional connect job ID")],
        ),
        act(
            "wifi_connect_cancel",
            "Cancel an in-flight non-blocking Wi-Fi connection job",
            M::WRITE,
            &[("job_id", U64, false, "Optional connect job ID")],
        ),
        act(
            "dhcp_start",
            "Admin: start a non-blocking DHCPv4 lease acquisition in net-srv",
            M::ADMIN,
            &[("flags", U64, false, "Optional DHCP start flags")],
        ),
        act(
            "dhcp_poll",
            "Poll non-blocking DHCPv4 state machine progress in net-srv",
            M::READ,
            &[("job_id", U64, false, "Optional DHCP job ID")],
        ),
        act(
            "bt_scan_start",
            "Start a non-blocking Bluetooth LE/Audio scan in Driver Domain VM",
            M::READ,
            &[],
        ),
        act(
            "bt_scan_poll",
            "Poll non-blocking Bluetooth scan progress and discovered devices",
            M::READ,
            &[("job_id", U64, false, "Optional BT scan job ID")],
        ),
    ]
}

impl<F: BrokerFs> BrokerEngine<F> {
    fn wifi_scan_job_payload(&self) -> Value {
        let j = &self.wifi_async.wifi_scan;
        Value::Map(vec![
            (String::from("job_id"), Value::U64(j.job_id)),
            (String::from("running"), Value::Bool(j.running)),
            (String::from("done"), Value::Bool(j.done)),
            (String::from("error"), Value::Str(j.error.clone())),
            (
                String::from("count"),
                Value::U64(self.wifi.networks.len() as u64),
            ),
            (String::from("networks"), self.wifi.networks_value()),
        ])
    }

    fn wifi_connect_job_payload(&self) -> Value {
        let j = &self.wifi_async.connect;
        Value::Map(vec![
            (String::from("job_id"), Value::U64(j.job_id)),
            (
                String::from("stage"),
                Value::Str(String::from(j.stage.as_str())),
            ),
            (
                String::from("progress_pct"),
                Value::U64(j.stage.progress_pct()),
            ),
            (String::from("ssid"), Value::Str(j.ssid.clone())),
            (String::from("ip"), Value::Str(Self::format_ip_str(j.ip))),
            (
                String::from("netmask"),
                Value::Str(Self::format_ip_str(j.netmask)),
            ),
            (
                String::from("gateway"),
                Value::Str(Self::format_ip_str(j.gateway)),
            ),
            (String::from("dns"), Value::Str(Self::format_ip_str(j.dns))),
            (
                String::from("profile"),
                Value::Str(self.net_profile.clone()),
            ),
            (String::from("trust_anchors"), Value::U64(j.trust_anchors)),
            (String::from("error"), Value::Str(j.error.clone())),
        ])
    }

    fn dhcp_job_payload(&self) -> Value {
        let d = &self.wifi_async.dhcp;
        let r = &d.last;
        Value::Map(vec![
            (String::from("job_id"), Value::U64(d.job_id)),
            (
                String::from("state"),
                Value::Str(String::from(r.state.as_str())),
            ),
            (String::from("attempt"), Value::U64(u64::from(r.attempt))),
            (String::from("elapsed_ms"), Value::U64(r.elapsed_ms)),
            (String::from("running"), Value::Bool(r.state.is_running())),
            (String::from("done"), Value::Bool(r.state.is_done())),
            (String::from("dhcp"), Value::Bool(r.dhcp_acquired)),
            (String::from("ip"), Value::Str(Self::format_ip_str(r.ip))),
            (
                String::from("netmask"),
                Value::Str(Self::format_ip_str(r.netmask)),
            ),
            (
                String::from("gateway"),
                Value::Str(Self::format_ip_str(r.gateway)),
            ),
            (
                String::from("dns"),
                Value::Str(Self::format_ip_str(r.dns_server)),
            ),
            (
                String::from("error"),
                Value::Str(String::from(r.error_detail().unwrap_or(""))),
            ),
        ])
    }

    fn bt_scan_job_payload(&self) -> Value {
        let j = &self.wifi_async.bt_scan;
        Value::Map(vec![
            (String::from("job_id"), Value::U64(j.job_id)),
            (String::from("running"), Value::Bool(j.running)),
            (String::from("done"), Value::Bool(j.done)),
            (String::from("error"), Value::Str(j.error.clone())),
            (
                String::from("count"),
                Value::U64(self.bt.devices.len() as u64),
            ),
            (String::from("devices"), self.bt.devices_value()),
        ])
    }

    pub(super) fn exec_net_wifi_scan_start(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let job_id = self.wifi_async.alloc_job_id();
        if let Some(vm) = self.driver_vm.as_mut() {
            match vm.wifi_scan_start() {
                Ok(started) => {
                    let done = matches!(
                        started.state,
                        DriverVmScanState::Done | DriverVmScanState::Error
                    );
                    self.wifi_async.wifi_scan = WifiScanJob {
                        job_id: if started.job_id != 0 {
                            started.job_id
                        } else {
                            job_id
                        },
                        running: started.state == DriverVmScanState::Running,
                        done,
                        error: if started.state == DriverVmScanState::Error {
                            String::from("wifi_scan_failed")
                        } else {
                            String::new()
                        },
                    };
                }
                Err(err) => {
                    self.wifi_async.wifi_scan = WifiScanJob {
                        job_id,
                        running: false,
                        done: true,
                        error: String::from(err.detail),
                    };
                }
            }
        } else {
            self.wifi_async.wifi_scan = WifiScanJob {
                job_id,
                running: false,
                done: true,
                error: String::new(),
            };
        }
        Ok((
            None,
            self.wifi_scan_job_payload(),
            String::from("service:net"),
        ))
    }

    pub(super) fn exec_net_wifi_scan_poll(&mut self) -> Result<ExecSuccess, ExecFailure> {
        if let Some(vm) = self.driver_vm.as_mut() {
            match vm.wifi_scan_poll() {
                Ok(poll) => {
                    if poll.job_id != 0 {
                        self.wifi_async.wifi_scan.job_id = poll.job_id;
                    }
                    match poll.state {
                        DriverVmScanState::Running => {
                            self.wifi_async.wifi_scan.running = true;
                            self.wifi_async.wifi_scan.done = false;
                            self.wifi_async.wifi_scan.error.clear();
                        }
                        DriverVmScanState::Done => {
                            let parsed = parse_ap_lines(&poll.payload);
                            if !parsed.is_empty() {
                                self.wifi.networks = parsed;
                            }
                            self.wifi_async.wifi_scan.running = false;
                            self.wifi_async.wifi_scan.done = true;
                            self.wifi_async.wifi_scan.error.clear();
                        }
                        DriverVmScanState::Error => {
                            self.wifi_async.wifi_scan.running = false;
                            self.wifi_async.wifi_scan.done = true;
                            self.wifi_async.wifi_scan.error = if poll.payload.trim().is_empty() {
                                String::from("wifi_scan_failed")
                            } else {
                                String::from(poll.payload.trim())
                            };
                        }
                        DriverVmScanState::Idle => {
                            self.wifi_async.wifi_scan.running = false;
                            self.wifi_async.wifi_scan.done = true;
                        }
                    }
                }
                Err(err) => {
                    self.wifi_async.wifi_scan.running = false;
                    self.wifi_async.wifi_scan.done = true;
                    self.wifi_async.wifi_scan.error = String::from(err.detail);
                }
            }
        }
        Ok((
            None,
            self.wifi_scan_job_payload(),
            String::from("service:net"),
        ))
    }

    pub(super) fn exec_net_wifi_connect_start(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let ssid = validate_ssid(require_str_arg(req, "ssid")?)?;
        let raw_pass = req.arg("passphrase").and_then(Value::as_str).unwrap_or("");
        validate_passphrase(raw_pass)?;
        let auto_dhcp = req
            .arg("auto_dhcp")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let auto_public_web = req
            .arg("auto_public_web")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let save_profile = req
            .arg("save_profile")
            .and_then(Value::as_bool)
            .unwrap_or(true);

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

        let job_id = self.wifi_async.alloc_job_id();
        let mut driver_already_associated = self.driver_vm.is_none();
        if let Some(vm) = self.driver_vm.as_mut() {
            let started = vm
                .wifi_connect_start(&ssid, &effective_pass)
                .map_err(|e| ExecFailure::with_detail(e.rbus_error, e.detail))?;
            if started.state == DriverVmConnectState::Error {
                return Err(ExecFailure::with_detail(
                    RBusError::Io,
                    "wifi_connect_failed",
                ));
            }
            if started.state == DriverVmConnectState::Associated {
                driver_already_associated = true;
            }
        }

        self.wifi.user_disconnected = false;
        self.wifi_async.connect.clear_secret();
        self.wifi_async.connect = WifiConnectJob {
            job_id,
            stage: WifiConnectStage::Authenticating,
            ssid,
            bssid,
            channel,
            rssi_dbm,
            security,
            passphrase_temp: effective_pass,
            auto_dhcp,
            auto_public_web,
            save_profile,
            driver_already_associated,
            dhcp_started: false,
            dhcp_acquired: false,
            ip: [0, 0, 0, 0],
            netmask: [255, 255, 255, 0],
            gateway: [0, 0, 0, 0],
            dns: [0, 0, 0, 0],
            trust_anchors: 0,
            error: String::new(),
        };
        Ok((
            None,
            self.wifi_connect_job_payload(),
            String::from("service:net"),
        ))
    }

    pub(super) fn exec_net_wifi_connect_poll(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let stage = self.wifi_async.connect.stage;
        match stage {
            WifiConnectStage::Idle | WifiConnectStage::Connected | WifiConnectStage::Failed => {}
            WifiConnectStage::Authenticating => self.step_wifi_connect_authenticating(),
            WifiConnectStage::ObtainingIp => self.step_wifi_connect_obtaining_ip(),
            WifiConnectStage::ConfiguringFirewall => self.step_wifi_connect_firewall(),
            WifiConnectStage::LoadingTrust => self.step_wifi_connect_loading_trust(),
        }
        Ok((
            None,
            self.wifi_connect_job_payload(),
            String::from("service:net"),
        ))
    }

    fn step_wifi_connect_authenticating(&mut self) {
        let associated = if self.wifi_async.connect.driver_already_associated {
            true
        } else if let Some(vm) = self.driver_vm.as_mut() {
            match vm.wifi_connect_poll() {
                Ok(poll) => match poll.state {
                    DriverVmConnectState::Authenticating => false,
                    DriverVmConnectState::Associated => true,
                    DriverVmConnectState::Error | DriverVmConnectState::Idle => {
                        let detail = if poll.detail.trim().is_empty() {
                            String::from("wifi_auth_failed")
                        } else {
                            String::from(poll.detail.trim())
                        };
                        self.wifi_async.connect.stage = WifiConnectStage::Failed;
                        self.wifi_async.connect.error = detail;
                        self.wifi_async.connect.clear_secret();
                        self.wifi.connected = false;
                        return;
                    }
                },
                Err(err) => {
                    self.wifi_async.connect.stage = WifiConnectStage::Failed;
                    self.wifi_async.connect.error = String::from(err.detail);
                    self.wifi_async.connect.clear_secret();
                    self.wifi.connected = false;
                    return;
                }
            }
        } else {
            true
        };

        if !associated {
            return;
        }

        // L2 association succeeded!
        self.wifi.connected = true;
        self.wifi.ssid = self.wifi_async.connect.ssid.clone();
        self.wifi.bssid = self.wifi_async.connect.bssid.clone();
        self.wifi.channel = self.wifi_async.connect.channel;
        self.wifi.rssi_dbm = self.wifi_async.connect.rssi_dbm;
        self.wifi.security = self.wifi_async.connect.security.clone();

        if self.wifi_async.connect.auto_dhcp && self.net.is_some() {
            self.wifi_async.connect.stage = WifiConnectStage::ObtainingIp;
            if let Some(net) = self.net.as_deref_mut() {
                match net.dhcp_start(0) {
                    Ok(_) => {
                        self.wifi_async.connect.dhcp_started = true;
                    }
                    Err(err) => {
                        self.wifi_async.connect.stage = WifiConnectStage::Failed;
                        self.wifi_async.connect.error = format!("dhcp_start_{}", err.detail);
                        self.wifi_async.connect.clear_secret();
                    }
                }
            }
        } else {
            if let Some(net) = self.net.as_deref_mut()
                && let Ok(info) = net.info()
            {
                self.wifi_async.connect.ip = info.ip;
                self.wifi_async.connect.netmask = info.netmask;
                self.wifi_async.connect.gateway = info.gateway;
                self.wifi_async.connect.dns =
                    effective_dns_for_lease(info.dns_server, info.gateway, info.ip);
                self.wifi_async.connect.dhcp_acquired = info.dhcp_acquired;
            }
            self.wifi_async.connect.stage = WifiConnectStage::ConfiguringFirewall;
        }
    }

    fn step_wifi_connect_obtaining_ip(&mut self) {
        let Some(net) = self.net.as_deref_mut() else {
            self.wifi_async.connect.stage = WifiConnectStage::ConfiguringFirewall;
            return;
        };
        if !self.wifi_async.connect.dhcp_started {
            match net.dhcp_start(0) {
                Ok(_) => {
                    self.wifi_async.connect.dhcp_started = true;
                    return;
                }
                Err(err) => {
                    self.wifi_async.connect.stage = WifiConnectStage::Failed;
                    self.wifi_async.connect.error = format!("dhcp_start_{}", err.detail);
                    self.wifi_async.connect.clear_secret();
                    return;
                }
            }
        }
        match net.dhcp_poll() {
            Ok(poll) => {
                self.wifi_async.connect.ip = poll.ip;
                self.wifi_async.connect.netmask = poll.netmask;
                self.wifi_async.connect.gateway = poll.gateway;
                self.wifi_async.connect.dns =
                    effective_dns_for_lease(poll.dns_server, poll.gateway, poll.ip);
                self.wifi_async.connect.dhcp_acquired = poll.dhcp_acquired;
                match poll.state {
                    DhcpState::Discovering | DhcpState::Requesting | DhcpState::Slaac => {}
                    DhcpState::Bound if poll.dhcp_acquired => {
                        self.update_net_config_file(&[("mode", "dhcp")]);
                        self.wifi_async.connect.stage = WifiConnectStage::ConfiguringFirewall;
                    }
                    DhcpState::Bound | DhcpState::Failed | DhcpState::Idle => {
                        self.wifi_async.connect.stage = WifiConnectStage::Failed;
                        self.wifi_async.connect.error =
                            String::from(poll.error_detail().unwrap_or("dhcp_timeout"));
                        self.wifi_async.connect.clear_secret();
                    }
                }
            }
            Err(err) => {
                self.wifi_async.connect.stage = WifiConnectStage::Failed;
                self.wifi_async.connect.error = String::from(err.detail);
                self.wifi_async.connect.clear_secret();
            }
        }
    }

    fn step_wifi_connect_firewall(&mut self) {
        let dns = self.wifi_async.connect.dns;
        let gw = self.wifi_async.connect.gateway;
        let ip = self.wifi_async.connect.ip;
        let auto_pub = self.wifi_async.connect.auto_public_web;
        let _ = self.autoconfig_firewall_after_lease(dns, gw, ip, auto_pub);
        self.wifi_async.connect.stage = WifiConnectStage::LoadingTrust;
    }

    fn step_wifi_connect_loading_trust(&mut self) {
        let anchors = self.auto_load_public_web_trust();
        self.wifi_async.connect.trust_anchors = anchors;

        let ssid = self.wifi_async.connect.ssid.clone();
        let security = self.wifi_async.connect.security.clone();
        let channel = self.wifi_async.connect.channel;
        let save_profile = self.wifi_async.connect.save_profile;
        let pass = core::mem::take(&mut self.wifi_async.connect.passphrase_temp);
        self.persist_wifi_profile(&ssid, &security, channel, true, &pass, save_profile);
        self.wifi_async.connect.stage = WifiConnectStage::Connected;
    }

    pub(super) fn exec_net_wifi_connect_cancel(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let prev_id = self.wifi_async.connect.job_id;
        let was_active = matches!(
            self.wifi_async.connect.stage,
            WifiConnectStage::Authenticating
                | WifiConnectStage::ObtainingIp
                | WifiConnectStage::ConfiguringFirewall
                | WifiConnectStage::LoadingTrust
        );
        if was_active {
            if let Some(vm) = self.driver_vm.as_mut() {
                let _ = vm.wifi_disconnect();
            }
            self.wifi.connected = false;
            self.wifi.ssid.clear();
            self.wifi.bssid.clear();
            self.wifi.channel = 0;
            self.wifi.rssi_dbm = 0;
            self.wifi.security = String::from("none");
        }
        self.wifi.user_disconnected = true;
        self.wifi_async.connect.clear_secret();
        self.wifi_async.connect = WifiConnectJob::default();
        let payload = Value::Map(vec![
            (String::from("cancelled"), Value::Bool(was_active)),
            (String::from("job_id"), Value::U64(prev_id)),
            (String::from("stage"), Value::Str(String::from("idle"))),
        ]);
        Ok((None, payload, String::from("service:net")))
    }

    pub(super) fn exec_net_dhcp_start(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let flags = req.arg("flags").and_then(Value::as_u64).unwrap_or(0);
        let fallback_id = self.wifi_async.alloc_job_id();
        let started = {
            let net = self.net.as_deref_mut().ok_or_else(|| {
                ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable")
            })?;
            net.dhcp_start(flags).map_err(ExecFailure::from_net)?
        };
        let job_id = if started.job_id != 0 {
            started.job_id
        } else {
            fallback_id
        };
        self.wifi_async.dhcp = DhcpJob {
            job_id,
            last: DhcpPollResult {
                job_id,
                state: started.state,
                ..DhcpPollResult::default()
            },
            persisted: false,
        };
        Ok((None, self.dhcp_job_payload(), String::from("service:net")))
    }

    pub(super) fn exec_net_dhcp_poll(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let poll = {
            let net = self.net.as_deref_mut().ok_or_else(|| {
                ExecFailure::with_detail(RBusError::Unsupported, "net_unavailable")
            })?;
            net.dhcp_poll().map_err(ExecFailure::from_net)?
        };
        if poll.job_id != 0 {
            self.wifi_async.dhcp.job_id = poll.job_id;
        }
        self.wifi_async.dhcp.last = poll;
        if poll.state == DhcpState::Bound && poll.dhcp_acquired && !self.wifi_async.dhcp.persisted {
            self.wifi_async.dhcp.persisted = true;
            self.update_net_config_file(&[("mode", "dhcp")]);
            let _ =
                self.autoconfig_firewall_after_lease(poll.dns_server, poll.gateway, poll.ip, false);
        }
        Ok((None, self.dhcp_job_payload(), String::from("service:net")))
    }

    pub(super) fn exec_net_bt_scan_start(&mut self) -> Result<ExecSuccess, ExecFailure> {
        let job_id = self.wifi_async.alloc_job_id();
        if let Some(vm) = self.driver_vm.as_mut() {
            match vm.bt_scan_start() {
                Ok(started) => {
                    let done = matches!(
                        started.state,
                        DriverVmScanState::Done | DriverVmScanState::Error
                    );
                    self.wifi_async.bt_scan = BtScanJob {
                        job_id: if started.job_id != 0 {
                            started.job_id
                        } else {
                            job_id
                        },
                        running: started.state == DriverVmScanState::Running,
                        done,
                        error: if started.state == DriverVmScanState::Error {
                            String::from("bt_scan_failed")
                        } else {
                            String::new()
                        },
                    };
                }
                Err(err) => {
                    self.wifi_async.bt_scan = BtScanJob {
                        job_id,
                        running: false,
                        done: true,
                        error: String::from(err.detail),
                    };
                }
            }
        } else {
            self.wifi_async.bt_scan = BtScanJob {
                job_id,
                running: false,
                done: true,
                error: String::new(),
            };
        }
        Ok((
            None,
            self.bt_scan_job_payload(),
            String::from("service:net"),
        ))
    }

    pub(super) fn exec_net_bt_scan_poll(&mut self) -> Result<ExecSuccess, ExecFailure> {
        if let Some(vm) = self.driver_vm.as_mut() {
            match vm.bt_scan_poll() {
                Ok(poll) => {
                    if poll.job_id != 0 {
                        self.wifi_async.bt_scan.job_id = poll.job_id;
                    }
                    match poll.state {
                        DriverVmScanState::Running => {
                            self.wifi_async.bt_scan.running = true;
                            self.wifi_async.bt_scan.done = false;
                            self.wifi_async.bt_scan.error.clear();
                        }
                        DriverVmScanState::Done => {
                            let parsed = parse_bt_device_lines(&poll.payload, &self.bt.paired_addr);
                            if !parsed.is_empty() {
                                self.bt.devices = parsed;
                                self.mark_bt_driver_vm_ready(None);
                            }
                            self.wifi_async.bt_scan.running = false;
                            self.wifi_async.bt_scan.done = true;
                            self.wifi_async.bt_scan.error.clear();
                        }
                        DriverVmScanState::Error => {
                            self.wifi_async.bt_scan.running = false;
                            self.wifi_async.bt_scan.done = true;
                            self.wifi_async.bt_scan.error = if poll.payload.trim().is_empty() {
                                String::from("bt_scan_failed")
                            } else {
                                String::from(poll.payload.trim())
                            };
                        }
                        DriverVmScanState::Idle => {
                            self.wifi_async.bt_scan.running = false;
                            self.wifi_async.bt_scan.done = true;
                        }
                    }
                }
                Err(err) => {
                    self.wifi_async.bt_scan.running = false;
                    self.wifi_async.bt_scan.done = true;
                    self.wifi_async.bt_scan.error = String::from(err.detail);
                }
            }
        }
        Ok((
            None,
            self.bt_scan_job_payload(),
            String::from("service:net"),
        ))
    }
}
