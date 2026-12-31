// SPDX-License-Identifier: Apache-2.0
//! End-to-end unit tests for Phase 2 non-blocking Wi-Fi / DHCP / BT state machines
//! and post-connect autoconfiguration (`wifi_async.rs`, `net_autoconfig.rs`).

use alloc::boxed::Box;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;

use rustic_net::{HttpMethod, Protocol};
use rustic_rbus::{CallRequest, RBusError, Value};

use crate::driver_vm_client::{
    DriverVmBackend, DriverVmCallError, DriverVmConnectPoll, DriverVmConnectStart,
    DriverVmConnectState, DriverVmLiveStatus, DriverVmScanPoll, DriverVmScanStart,
    DriverVmScanState, DriverVmWifiLinkStatus,
};
use crate::net_client::{
    DhcpPollResult, DhcpStartResult, DhcpState, EgressListResult, HttpsResult, NET_STATUS_OK,
    NET_STATUS_TIMEOUT, NetBackend, NetCallError, NetInfo,
};

use super::mock_fs::MockFs;
use super::tests_core::ADMIN;
use super::*;

#[derive(Default)]
struct AsyncVmShared {
    scan_polls_left: u32,
    scan_rows: String,
    bt_polls_left: u32,
    bt_rows: String,
    bt_cached_calls: u32,
    bt_live_calls: u32,
    connect_polls_left: u32,
    connect_fail_detail: Option<String>,
    disconnects: u32,
    link_known: bool,
    link_connected: bool,
    link_ssid: String,
    link_rssi: i32,
    link_channel: u64,
    last_connect_pass: String,
}

struct AsyncMockVm(Rc<RefCell<AsyncVmShared>>);

impl DriverVmBackend for AsyncMockVm {
    fn wifi_scan(&mut self) -> Result<String, DriverVmCallError> {
        Ok(self.0.borrow().scan_rows.clone())
    }
    fn wifi_scan_start(&mut self) -> Result<DriverVmScanStart, DriverVmCallError> {
        Ok(DriverVmScanStart {
            job_id: 11,
            state: DriverVmScanState::Running,
        })
    }
    fn wifi_scan_poll(&mut self) -> Result<DriverVmScanPoll, DriverVmCallError> {
        let mut s = self.0.borrow_mut();
        if s.scan_polls_left > 0 {
            s.scan_polls_left -= 1;
            return Ok(DriverVmScanPoll {
                job_id: 11,
                state: DriverVmScanState::Running,
                elapsed_ms: 100,
                payload: String::new(),
            });
        }
        Ok(DriverVmScanPoll {
            job_id: 11,
            state: DriverVmScanState::Done,
            elapsed_ms: 420,
            payload: s.scan_rows.clone(),
        })
    }
    fn wifi_connect(&mut self, _ssid: &str, pass: &str) -> Result<(), DriverVmCallError> {
        self.0.borrow_mut().last_connect_pass = String::from(pass);
        Ok(())
    }
    fn wifi_connect_start(
        &mut self,
        ssid: &str,
        pass: &str,
    ) -> Result<DriverVmConnectStart, DriverVmCallError> {
        let mut s = self.0.borrow_mut();
        s.last_connect_pass = String::from(pass);
        s.link_ssid = String::from(ssid);
        Ok(DriverVmConnectStart {
            job_id: 21,
            state: DriverVmConnectState::Authenticating,
        })
    }
    fn wifi_connect_poll(&mut self) -> Result<DriverVmConnectPoll, DriverVmCallError> {
        let mut s = self.0.borrow_mut();
        if s.connect_polls_left > 0 {
            s.connect_polls_left -= 1;
            return Ok(DriverVmConnectPoll {
                job_id: 21,
                state: DriverVmConnectState::Authenticating,
                elapsed_ms: 250,
                detail: String::from("authenticating"),
            });
        }
        if let Some(err) = s.connect_fail_detail.clone() {
            s.link_connected = false;
            return Ok(DriverVmConnectPoll {
                job_id: 21,
                state: DriverVmConnectState::Error,
                elapsed_ms: 500,
                detail: err,
            });
        }
        s.link_known = true;
        s.link_connected = true;
        s.link_rssi = -49;
        s.link_channel = 36;
        Ok(DriverVmConnectPoll {
            job_id: 21,
            state: DriverVmConnectState::Associated,
            elapsed_ms: 600,
            detail: String::from("associated"),
        })
    }
    fn wifi_disconnect(&mut self) -> Result<(), DriverVmCallError> {
        let mut s = self.0.borrow_mut();
        s.disconnects += 1;
        s.link_connected = false;
        s.link_ssid.clear();
        Ok(())
    }
    fn wifi_link_status(&mut self) -> Result<DriverVmWifiLinkStatus, DriverVmCallError> {
        let s = self.0.borrow();
        Ok(DriverVmWifiLinkStatus {
            connected: s.link_connected,
            connecting: false,
            link_known: s.link_known,
            rssi_dbm: s.link_rssi,
            channel: s.link_channel,
            ssid: s.link_ssid.clone(),
            security: String::from("WPA3-SAE"),
            detail: String::new(),
        })
    }
    fn bt_scan(&mut self) -> Result<String, DriverVmCallError> {
        let mut s = self.0.borrow_mut();
        s.bt_live_calls += 1;
        Ok(s.bt_rows.clone())
    }
    fn bt_scan_cached(&mut self) -> Result<String, DriverVmCallError> {
        let mut s = self.0.borrow_mut();
        s.bt_cached_calls += 1;
        Ok(s.bt_rows.clone())
    }
    fn bt_scan_start(&mut self) -> Result<DriverVmScanStart, DriverVmCallError> {
        Ok(DriverVmScanStart {
            job_id: 31,
            state: DriverVmScanState::Running,
        })
    }
    fn bt_scan_poll(&mut self) -> Result<DriverVmScanPoll, DriverVmCallError> {
        let mut s = self.0.borrow_mut();
        if s.bt_polls_left > 0 {
            s.bt_polls_left -= 1;
            return Ok(DriverVmScanPoll {
                job_id: 31,
                state: DriverVmScanState::Running,
                elapsed_ms: 100,
                payload: String::new(),
            });
        }
        Ok(DriverVmScanPoll {
            job_id: 31,
            state: DriverVmScanState::Done,
            elapsed_ms: 300,
            payload: s.bt_rows.clone(),
        })
    }
    fn bt_pair(&mut self, _: &str) -> Result<(), DriverVmCallError> {
        Ok(())
    }
    fn bt_disconnect(&mut self, _: Option<&str>) -> Result<(), DriverVmCallError> {
        Ok(())
    }
    fn restart_domain(&mut self) -> Result<(u64, bool), DriverVmCallError> {
        Ok((1, true))
    }
    fn live_status(&mut self) -> Result<DriverVmLiveStatus, DriverVmCallError> {
        let s = self.0.borrow();
        Ok(DriverVmLiveStatus {
            vm_running: true,
            dd_agent_ready: true,
            passthrough_bound: true,
            flr_supported: true,
            wifi_link_up: s.link_connected,
            ..DriverVmLiveStatus::default()
        })
    }
}

struct AsyncNetShared {
    info: NetInfo,
    rules: Vec<String>,
    dhcp_polls_left: u32,
    dhcp_fail: bool,
    lease_ip: [u8; 4],
    lease_gw: [u8; 4],
    lease_dns: [u8; 4],
    trust_epochs: Vec<u64>,
}

struct AsyncMockNet(Rc<RefCell<AsyncNetShared>>);

impl NetBackend for AsyncMockNet {
    fn info(&mut self) -> Result<NetInfo, NetCallError> {
        Ok(self.0.borrow().info)
    }
    fn dhcp_renew(&mut self) -> Result<NetInfo, NetCallError> {
        let mut s = self.0.borrow_mut();
        if s.dhcp_fail {
            s.info.dhcp_acquired = false;
            return Ok(s.info);
        }
        s.info.ip = s.lease_ip;
        s.info.gateway = s.lease_gw;
        s.info.dns_server = s.lease_dns;
        s.info.dhcp_acquired = true;
        Ok(s.info)
    }
    fn dhcp_start(&mut self, _flags: u64) -> Result<DhcpStartResult, NetCallError> {
        Ok(DhcpStartResult {
            job_id: 41,
            state: DhcpState::Discovering,
        })
    }
    fn dhcp_poll(&mut self) -> Result<DhcpPollResult, NetCallError> {
        let mut s = self.0.borrow_mut();
        if s.dhcp_polls_left > 0 {
            s.dhcp_polls_left -= 1;
            return Ok(DhcpPollResult {
                job_id: 41,
                state: DhcpState::Requesting,
                attempt: 1,
                dhcp_acquired: false,
                elapsed_ms: 400,
                ip: [0, 0, 0, 0],
                netmask: [255, 255, 255, 0],
                gateway: [0, 0, 0, 0],
                dns_server: [0, 0, 0, 0],
                err_status: NET_STATUS_OK,
            });
        }
        if s.dhcp_fail {
            s.info.dhcp_acquired = false;
            return Ok(DhcpPollResult {
                job_id: 41,
                state: DhcpState::Failed,
                attempt: 6,
                dhcp_acquired: false,
                elapsed_ms: 15_000,
                ip: [0, 0, 0, 0],
                netmask: [255, 255, 255, 0],
                gateway: [0, 0, 0, 0],
                dns_server: [0, 0, 0, 0],
                err_status: NET_STATUS_TIMEOUT,
            });
        }
        s.info.ip = s.lease_ip;
        s.info.netmask = [255, 255, 255, 0];
        s.info.gateway = s.lease_gw;
        s.info.dns_server = s.lease_dns;
        s.info.dhcp_acquired = true;
        Ok(DhcpPollResult {
            job_id: 41,
            state: DhcpState::Bound,
            attempt: 2,
            dhcp_acquired: true,
            elapsed_ms: 900,
            ip: s.lease_ip,
            netmask: [255, 255, 255, 0],
            gateway: s.lease_gw,
            dns_server: s.lease_dns,
            err_status: NET_STATUS_OK,
        })
    }
    fn set_trust(&mut self, ca_der: &[u8], now_unix_secs: u64) -> Result<(u64, u64), NetCallError> {
        let mut s = self.0.borrow_mut();
        s.trust_epochs.push(now_unix_secs);
        s.info.anchors = 12;
        Ok((ca_der.len() as u64, now_unix_secs))
    }
    fn allow_egress(
        &mut self,
        host: Option<&str>,
        protocol: Protocol,
        port: u16,
        ip: Option<[u8; 4]>,
    ) -> Result<u64, NetCallError> {
        let mut s = self.0.borrow_mut();
        let proto = match protocol {
            Protocol::Udp => "udp",
            Protocol::Tcp => "tcp",
            Protocol::Https => "https",
        };
        let target = match (host, ip) {
            (Some(h), Some(a)) => alloc::format!("{h}@{}.{}.{}.{}", a[0], a[1], a[2], a[3]),
            (Some(h), None) => String::from(h),
            (None, Some(a)) => alloc::format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]),
            (None, None) => String::new(),
        };
        let line = alloc::format!("{proto}:{port} {target}");
        if !s.rules.contains(&line) {
            s.rules.push(line);
        }
        s.info.rules = s.rules.len() as u64;
        Ok(s.info.rules)
    }
    fn clear_egress(&mut self) -> Result<(), NetCallError> {
        let mut s = self.0.borrow_mut();
        s.rules.clear();
        s.info.rules = 0;
        Ok(())
    }
    fn list_egress(&mut self) -> Result<EgressListResult, NetCallError> {
        let s = self.0.borrow();
        Ok(EgressListResult {
            rules: s.rules.clone(),
            dns_cache_entries: 0,
            dns_cache_hits: 0,
        })
    }
    fn dns_resolve(&mut self, _: &str, _: [u8; 4], _: u16) -> Result<[u8; 4], NetCallError> {
        Ok([93, 184, 216, 34])
    }
    fn https_request(
        &mut self,
        _: HttpMethod,
        _: &str,
        _: Option<[u8; 4]>,
        _: u16,
        _: &str,
        _: &[u8],
    ) -> Result<HttpsResult, NetCallError> {
        Err(NetCallError::new(RBusError::Unsupported, "mock"))
    }
}

fn call_net(
    engine: &mut BrokerEngine<MockFs>,
    action: &str,
    args: Vec<(String, Value)>,
    tick: u64,
) -> rustic_rbus::CallResponse {
    engine.handle_call(
        ADMIN,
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
fn wifi_connect_async_fsm_autoconfigs_dhcp_firewall_trust_and_keyring() {
    let mut fs = MockFs::new();
    let _ = fs.mkdir("/etc");
    let _ = fs.mkdir("/etc/net");
    let _ = fs.mkdir("/etc/ssl");
    let _ = fs.write_file(
        "/etc/net/config.cfg",
        b"mode=static\nprofile=offline\n",
        false,
    );
    let _ = fs.write_file(
        "/etc/ssl/ca-bundle.pem",
        b"-----BEGIN CERTIFICATE-----\nTEST\n",
        false,
    );
    let _ = fs.vault_unlock("test-vault-pass");

    let mut engine = BrokerEngine::new(fs);
    let vm_state = Rc::new(RefCell::new(AsyncVmShared {
        scan_polls_left: 1,
        scan_rows: String::from(
            "HEMMET_AJ|aa:bb:cc:dd:ee:01|36|-52|WPA3-SAE\nOpenCafe|aa:bb:cc:dd:ee:02|6|-64|Open",
        ),
        bt_polls_left: 1,
        bt_rows: String::from("11:22:33:44:55:AA|ZenBuds|-47|Audio"),
        connect_polls_left: 1,
        ..AsyncVmShared::default()
    }));
    let net_state = Rc::new(RefCell::new(AsyncNetShared {
        info: NetInfo {
            mac: [0x52, 0x54, 0, 1, 2, 3],
            ip: [192, 168, 50, 10], // stale static IP overridden by auto_dhcp!
            netmask: [255, 255, 255, 0],
            gateway: [192, 168, 50, 1],
            dns_server: [10, 0, 2, 3],
            rules: 2,
            anchors: 0,
            dhcp_acquired: false,
        },
        // Stale QEMU SLIRP rules must be pruned!
        rules: vec![
            String::from("udp:53 10.0.2.2"),
            String::from("udp:53 10.0.2.3"),
            String::from("tcp:8443 custom.example.com"),
        ],
        dhcp_polls_left: 1,
        dhcp_fail: false,
        lease_ip: [192, 168, 1, 42],
        lease_gw: [192, 168, 1, 1],
        lease_dns: [10, 0, 2, 3], // stale SLIRP DNS -> must fall back to gateway 192.168.1.1!
        trust_epochs: Vec::new(),
    }));
    engine.attach_driver_vm(Box::new(AsyncMockVm(Rc::clone(&vm_state))));
    engine.attach_net(Box::new(AsyncMockNet(Rc::clone(&net_state))));

    // 1. Non-blocking Wi-Fi scan start -> poll (running, suppressed from audit) -> poll (done).
    let s0 = call_net(&mut engine, "wifi_scan_start", Vec::new(), 1);
    assert_eq!(s0.status, Ok(()));
    assert_eq!(s0.payload.get("running"), Some(&Value::Bool(true)));
    let audit_before_poll = engine.audit_log().entries().len();
    let s1 = call_net(&mut engine, "wifi_scan_poll", Vec::new(), 2);
    assert_eq!(s1.payload.get("running"), Some(&Value::Bool(true)));
    assert_eq!(engine.audit_log().entries().len(), audit_before_poll);
    let s2 = call_net(&mut engine, "wifi_scan_poll", Vec::new(), 3);
    assert_eq!(s2.payload.get("done"), Some(&Value::Bool(true)));
    assert_eq!(s2.payload.get("count"), Some(&Value::U64(2)));

    // 2. Non-blocking Wi-Fi connect FSM progresses through all 4 phases cleanly.
    let secret = "MyStrongWPA3Key!";
    let c0 = call_net(
        &mut engine,
        "wifi_connect_start",
        vec![
            (String::from("ssid"), Value::Str(String::from("HEMMET_AJ"))),
            (String::from("passphrase"), Value::Str(String::from(secret))),
        ],
        4,
    );
    assert_eq!(c0.status, Ok(()));
    assert_eq!(
        c0.payload.get("stage").and_then(Value::as_str),
        Some("authenticating")
    );

    // Poll 1: still authenticating (suppressed from audit).
    let audit_before_conn_poll = engine.audit_log().entries().len();
    let c1 = call_net(&mut engine, "wifi_connect_poll", Vec::new(), 5);
    assert_eq!(
        c1.payload.get("stage").and_then(Value::as_str),
        Some("authenticating")
    );
    assert_eq!(engine.audit_log().entries().len(), audit_before_conn_poll);

    // Poll 2: associated -> enters obtaining_ip and calls dhcp_start.
    let c2 = call_net(&mut engine, "wifi_connect_poll", Vec::new(), 6);
    assert_eq!(
        c2.payload.get("stage").and_then(Value::as_str),
        Some("obtaining_ip")
    );

    // Poll 3: DHCP still requesting.
    let c3 = call_net(&mut engine, "wifi_connect_poll", Vec::new(), 7);
    assert_eq!(
        c3.payload.get("stage").and_then(Value::as_str),
        Some("obtaining_ip")
    );

    // Poll 4: DHCP bound -> persists mode=dhcp -> configuring_firewall.
    let c4 = call_net(&mut engine, "wifi_connect_poll", Vec::new(), 8);
    assert_eq!(
        c4.payload.get("stage").and_then(Value::as_str),
        Some("configuring_firewall")
    );
    assert_eq!(
        c4.payload.get("ip").and_then(Value::as_str),
        Some("192.168.1.42")
    );
    assert_eq!(
        c4.payload.get("dns").and_then(Value::as_str),
        Some("192.168.1.1")
    );

    // Poll 5: firewall upgraded offline->public_web, stale 10.0.2.x pruned, custom rule kept.
    let c5 = call_net(&mut engine, "wifi_connect_poll", Vec::new(), 9);
    assert_eq!(
        c5.payload.get("stage").and_then(Value::as_str),
        Some("loading_trust")
    );
    assert_eq!(
        c5.payload.get("profile").and_then(Value::as_str),
        Some("public_web")
    );
    {
        let rules = &net_state.borrow().rules;
        assert!(
            !rules
                .iter()
                .any(|r| r.contains("10.0.2.2") || r.contains("10.0.2.3")),
            "{rules:?}"
        );
        assert!(
            rules.contains(&String::from("udp:53 192.168.1.1")),
            "{rules:?}"
        );
        assert!(rules.contains(&String::from("https:443 *")), "{rules:?}");
        assert!(rules.contains(&String::from("udp:123 *")), "{rules:?}");
        assert!(
            rules.contains(&String::from("tcp:8443 custom.example.com")),
            "{rules:?}"
        );
    }

    // Poll 6: loads /etc/ssl/ca-bundle.pem with RTC epoch (0) -> connected!
    let c6 = call_net(&mut engine, "wifi_connect_poll", Vec::new(), 10);
    assert_eq!(
        c6.payload.get("stage").and_then(Value::as_str),
        Some("connected")
    );
    assert_eq!(c6.payload.get("progress_pct"), Some(&Value::U64(100)));
    assert_eq!(c6.payload.get("trust_anchors"), Some(&Value::U64(12)));
    assert_eq!(net_state.borrow().trust_epochs, vec![0]);

    // Verify /etc/net/config.cfg persisted mode=dhcp and /etc/net/wifi.cfg has no plaintext secret.
    let net_cfg = String::from_utf8(engine.fs.read_file("/etc/net/config.cfg").unwrap()).unwrap();
    assert!(net_cfg.contains("mode=dhcp"), "{net_cfg}");
    let wifi_cfg = String::from_utf8(engine.fs.read_file("/etc/net/wifi.cfg").unwrap()).unwrap();
    assert!(wifi_cfg.contains("ssid=HEMMET_AJ"), "{wifi_cfg}");
    assert!(!wifi_cfg.contains(secret));

    // Verify net.wifi_status exposes saved_ssids and syncs real link state drop!
    let st1 = call_net(&mut engine, "wifi_status", Vec::new(), 11);
    assert_eq!(st1.payload.get("connected"), Some(&Value::Bool(true)));
    let saved_list = st1.payload.get("saved_ssids").and_then(|v| match v {
        Value::List(items) => Some(items.clone()),
        _ => None,
    });
    assert_eq!(
        saved_list,
        Some(vec![Value::Str(String::from("HEMMET_AJ"))])
    );

    // Simulate firmware drop -> wifi_status immediately reflects connected=false!
    vm_state.borrow_mut().link_connected = false;
    let st2 = call_net(&mut engine, "wifi_status", Vec::new(), 12);
    assert_eq!(st2.payload.get("connected"), Some(&Value::Bool(false)));

    // Reconnect using saved keyring passphrase (omitting passphrase arg)!
    vm_state.borrow_mut().last_connect_pass.clear();
    let recon = call_net(
        &mut engine,
        "wifi_connect_start",
        vec![(String::from("ssid"), Value::Str(String::from("HEMMET_AJ")))],
        13,
    );
    assert_eq!(recon.status, Ok(()));
    assert_eq!(vm_state.borrow().last_connect_pass, secret);

    // Cancel active connect cleanly.
    let cancel = call_net(&mut engine, "wifi_connect_cancel", Vec::new(), 14);
    assert_eq!(cancel.status, Ok(()));
    assert_eq!(cancel.payload.get("cancelled"), Some(&Value::Bool(true)));
    assert_eq!(vm_state.borrow().disconnects, 1);

    // Verify BT cached vs live + async bt_scan_start/poll.
    let bt_c = call_net(&mut engine, "bt_scan", Vec::new(), 15);
    assert_eq!(bt_c.status, Ok(()));
    assert_eq!(vm_state.borrow().bt_cached_calls, 1);
    assert_eq!(vm_state.borrow().bt_live_calls, 0);
    let _ = call_net(
        &mut engine,
        "bt_scan",
        vec![(String::from("cached"), Value::Bool(false))],
        16,
    );
    assert_eq!(vm_state.borrow().bt_live_calls, 1);
    let _ = call_net(&mut engine, "bt_scan_start", Vec::new(), 17);
    let _ = call_net(&mut engine, "bt_scan_poll", Vec::new(), 18);
    let bt_done = call_net(&mut engine, "bt_scan_poll", Vec::new(), 19);
    assert_eq!(bt_done.payload.get("done"), Some(&Value::Bool(true)));
    assert_eq!(bt_done.payload.get("count"), Some(&Value::U64(1)));
}

#[test]
fn dhcp_failure_does_not_persist_mode_dhcp_and_remove_egress_works() {
    let mut fs = MockFs::new();
    let _ = fs.mkdir("/etc");
    let _ = fs.mkdir("/etc/net");
    let _ = fs.mkdir("/etc/ssl");
    let _ = fs.write_file("/etc/net/config.cfg", b"mode=static\n", false);
    let _ = fs.write_file("/etc/ssl/ca-bundle.pem", b"CA-BUNDLE", false);
    let mut engine = BrokerEngine::new(fs);

    let net_state = Rc::new(RefCell::new(AsyncNetShared {
        info: NetInfo {
            mac: [0x52, 0x54, 0, 1, 2, 4],
            ip: [192, 168, 10, 5],
            netmask: [255, 255, 255, 0],
            gateway: [192, 168, 10, 1],
            dns_server: [192, 168, 10, 1],
            rules: 0,
            anchors: 0,
            dhcp_acquired: false,
        },
        rules: Vec::new(),
        dhcp_polls_left: 0,
        dhcp_fail: true,
        lease_ip: [0, 0, 0, 0],
        lease_gw: [0, 0, 0, 0],
        lease_dns: [0, 0, 0, 0],
        trust_epochs: Vec::new(),
    }));
    engine.attach_net(Box::new(AsyncMockNet(Rc::clone(&net_state))));

    // Sync net.dhcp failure MUST NOT overwrite mode=static with mode=dhcp!
    let r = call_net(&mut engine, "dhcp", Vec::new(), 1);
    assert_eq!(r.status, Ok(()));
    assert_eq!(r.payload.get("dhcp"), Some(&Value::Bool(false)));
    let cfg = String::from_utf8(engine.fs.read_file("/etc/net/config.cfg").unwrap()).unwrap();
    assert!(cfg.contains("mode=static"), "{cfg}");
    assert!(!cfg.contains("mode=dhcp"), "{cfg}");

    // Async net.dhcp_start + net.dhcp_poll failure also MUST NOT persist mode=dhcp!
    let _ = call_net(&mut engine, "dhcp_start", Vec::new(), 2);
    let dp = call_net(&mut engine, "dhcp_poll", Vec::new(), 3);
    assert_eq!(
        dp.payload.get("state").and_then(Value::as_str),
        Some("failed")
    );
    assert_eq!(
        dp.payload.get("error").and_then(Value::as_str),
        Some("timeout")
    );
    let cfg2 = String::from_utf8(engine.fs.read_file("/etc/net/config.cfg").unwrap()).unwrap();
    assert!(!cfg2.contains("mode=dhcp"), "{cfg2}");

    // set_profile("public_web") auto-loads /etc/ssl/ca-bundle.pem and avoids stale 10.0.2.2!
    let sp = call_net(
        &mut engine,
        "set_profile",
        vec![(
            String::from("profile"),
            Value::Str(String::from("public_web")),
        )],
        4,
    );
    assert_eq!(sp.status, Ok(()));
    assert_eq!(sp.payload.get("trust_anchors"), Some(&Value::U64(12)));
    assert!(
        !net_state
            .borrow()
            .rules
            .iter()
            .any(|r| r.contains("10.0.2.2"))
    );

    // remove_egress removes a single rule cleanly without clearing the rest.
    let rm = call_net(
        &mut engine,
        "remove_egress",
        vec![(String::from("rule"), Value::Str(String::from("udp:123 *")))],
        5,
    );
    assert_eq!(rm.status, Ok(()));
    assert_eq!(rm.payload.get("removed"), Some(&Value::Bool(true)));
    assert!(
        !net_state
            .borrow()
            .rules
            .contains(&String::from("udp:123 *"))
    );
    assert!(
        net_state
            .borrow()
            .rules
            .contains(&String::from("https:443 *"))
    );
}

#[test]
fn pre_login_wifi_autoconnect_uses_system_store_while_vault_locked_and_respects_user_disconnect() {
    use super::wifi_system_store::{WIFI_SYSTEM_KEY_PATH, WIFI_SYSTEM_STORE_PATH};

    let mut fs = MockFs::new();
    let _ = fs.mkdir("/etc");
    let _ = fs.mkdir("/etc/net");
    let _ = fs.mkdir("/etc/ssl");
    let _ = fs.write_file(
        "/etc/net/config.cfg",
        b"mode=static\nprofile=offline\n",
        false,
    );
    let _ = fs.write_file(
        "/etc/ssl/ca-bundle.pem",
        b"-----BEGIN CERTIFICATE-----\nTEST\n",
        false,
    );
    // Unlock vault for initial user connection, save profile, then lock vault to simulate reboot.
    fs.vault_unlock("user-vault-pw").unwrap();

    let secret = "HemmetPreLoginKey!";
    let mut engine = BrokerEngine::new(fs);
    engine.tpm.pcr0_hw = true;
    engine.tpm.pcr0_hex =
        String::from("1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef");

    let vm_state = Rc::new(RefCell::new(AsyncVmShared {
        scan_rows: String::from("HEMMET_AJ|aa:bb:cc:dd:ee:01|36|-50|WPA3-SAE"),
        connect_polls_left: 0,
        ..AsyncVmShared::default()
    }));
    let net_state = Rc::new(RefCell::new(AsyncNetShared {
        info: NetInfo {
            mac: [0x52, 0x54, 0, 1, 2, 5],
            ip: [0, 0, 0, 0],
            netmask: [255, 255, 255, 0],
            gateway: [0, 0, 0, 0],
            dns_server: [0, 0, 0, 0],
            rules: 0,
            anchors: 0,
            dhcp_acquired: false,
        },
        rules: Vec::new(),
        dhcp_polls_left: 0,
        dhcp_fail: false,
        lease_ip: [192, 168, 1, 88],
        lease_gw: [192, 168, 1, 1],
        lease_dns: [192, 168, 1, 1],
        trust_epochs: Vec::new(),
    }));
    engine.attach_driver_vm(Box::new(AsyncMockVm(Rc::clone(&vm_state))));
    engine.attach_net(Box::new(AsyncMockNet(Rc::clone(&net_state))));

    // Initial connect while unlocked writes /etc/net/wifi.cfg (no plaintext) + /var/wifi-system.rfsenc.
    let _ = call_net(&mut engine, "wifi_scan", Vec::new(), 1);
    let c0 = call_net(
        &mut engine,
        "wifi_connect_start",
        vec![
            (String::from("ssid"), Value::Str(String::from("HEMMET_AJ"))),
            (String::from("passphrase"), Value::Str(String::from(secret))),
        ],
        2,
    );
    assert_eq!(c0.status, Ok(()));
    for tick in 3..=6 {
        let _ = call_net(&mut engine, "wifi_connect_poll", Vec::new(), tick);
    }
    assert_eq!(
        call_net(&mut engine, "wifi_connect_poll", Vec::new(), 7)
            .payload
            .get("stage")
            .and_then(Value::as_str),
        Some("connected")
    );
    assert!(engine.fs.read_file(WIFI_SYSTEM_STORE_PATH).is_ok());
    assert!(engine.fs.read_file(WIFI_SYSTEM_KEY_PATH).is_ok());

    let wifi_cfg = String::from_utf8(engine.fs.read_file("/etc/net/wifi.cfg").unwrap()).unwrap();
    assert!(wifi_cfg.contains("ssid=HEMMET_AJ"), "{wifi_cfg}");
    assert!(!wifi_cfg.contains(secret));

    // Simulate clean reboot BEFORE user login: fresh BrokerEngine on same persisted fs, /vault LOCKED!
    let mut rebooted_fs = engine.fs.clone();
    rebooted_fs.vault_lock().unwrap();
    let mut prelogin = BrokerEngine::new(rebooted_fs);
    prelogin.session_locked = true;
    prelogin.tpm.pcr0_hw = true;
    prelogin.tpm.pcr0_hex =
        String::from("1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef");

    let vm2_state = Rc::new(RefCell::new(AsyncVmShared {
        scan_rows: String::from("HEMMET_AJ|aa:bb:cc:dd:ee:01|36|-50|WPA3-SAE"),
        connect_polls_left: 0,
        ..AsyncVmShared::default()
    }));
    prelogin.attach_driver_vm(Box::new(AsyncMockVm(Rc::clone(&vm2_state))));
    prelogin.attach_net(Box::new(AsyncMockNet(Rc::clone(&net_state))));

    // 1. Pre-login net.wifi_status advertises autoconnect_ssid="HEMMET_AJ" with /vault locked!
    let st_boot = call_net(&mut prelogin, "wifi_status", Vec::new(), 10);
    assert_eq!(st_boot.status, Ok(()));
    assert_eq!(st_boot.payload.get("connected"), Some(&Value::Bool(false)));
    assert_eq!(
        st_boot
            .payload
            .get("autoconnect_ssid")
            .and_then(Value::as_str),
        Some("HEMMET_AJ")
    );
    assert_eq!(
        st_boot.payload.get("connect_stage").and_then(Value::as_str),
        Some("idle")
    );
    assert_eq!(
        st_boot.payload.get("user_disconnected"),
        Some(&Value::Bool(false))
    );

    // 2. Pre-login wifi_connect_start WITHOUT passphrase succeeds while /vault is LOCKED!
    let start = call_net(
        &mut prelogin,
        "wifi_connect_start",
        vec![(String::from("ssid"), Value::Str(String::from("HEMMET_AJ")))],
        11,
    );
    assert_eq!(start.status, Ok(()));
    assert_eq!(vm2_state.borrow().last_connect_pass, secret);
    let st_connecting = call_net(&mut prelogin, "wifi_status", Vec::new(), 12);
    assert_eq!(
        st_connecting
            .payload
            .get("connect_stage")
            .and_then(Value::as_str),
        Some("authenticating")
    );

    // Finish async FSM to connected -> autoconnect_ssid becomes empty while connected.
    for tick in 13..=17 {
        let _ = call_net(&mut prelogin, "wifi_connect_poll", Vec::new(), tick);
    }
    let st_conn = call_net(&mut prelogin, "wifi_status", Vec::new(), 18);
    assert_eq!(st_conn.payload.get("connected"), Some(&Value::Bool(true)));
    assert_eq!(
        st_conn
            .payload
            .get("autoconnect_ssid")
            .and_then(Value::as_str),
        Some("")
    );
    assert_eq!(
        st_conn.payload.get("connect_stage").and_then(Value::as_str),
        Some("connected")
    );

    // 3. Explicit wifi_disconnect sets user_disconnected=true and suppresses autoconnect_ssid.
    let disc = call_net(&mut prelogin, "wifi_disconnect", Vec::new(), 19);
    assert_eq!(disc.status, Ok(()));
    let st_disc = call_net(&mut prelogin, "wifi_status", Vec::new(), 20);
    assert_eq!(st_disc.payload.get("connected"), Some(&Value::Bool(false)));
    assert_eq!(
        st_disc.payload.get("user_disconnected"),
        Some(&Value::Bool(true))
    );
    assert_eq!(
        st_disc
            .payload
            .get("autoconnect_ssid")
            .and_then(Value::as_str),
        Some("")
    );

    // 4. Explicit wifi_connect_start resets user_disconnected=false; wifi_connect_cancel sets it true again.
    let recon = call_net(
        &mut prelogin,
        "wifi_connect_start",
        vec![(String::from("ssid"), Value::Str(String::from("HEMMET_AJ")))],
        21,
    );
    assert_eq!(recon.status, Ok(()));
    let st_recon = call_net(&mut prelogin, "wifi_status", Vec::new(), 22);
    assert_eq!(
        st_recon.payload.get("user_disconnected"),
        Some(&Value::Bool(false))
    );

    let cancel = call_net(&mut prelogin, "wifi_connect_cancel", Vec::new(), 23);
    assert_eq!(cancel.status, Ok(()));
    let st_cancel = call_net(&mut prelogin, "wifi_status", Vec::new(), 24);
    assert_eq!(
        st_cancel.payload.get("user_disconnected"),
        Some(&Value::Bool(true))
    );
    assert_eq!(
        st_cancel
            .payload
            .get("autoconnect_ssid")
            .and_then(Value::as_str),
        Some("")
    );

    // Verify zero plaintext secrets leaked into /etc/net/wifi.cfg or /var/audit.log.
    let cfg_final = String::from_utf8(prelogin.fs.read_file("/etc/net/wifi.cfg").unwrap()).unwrap();
    assert!(!cfg_final.contains(secret));
    if let Ok(audit_raw) = prelogin.fs.read_file("/var/audit.log") {
        let audit_txt = String::from_utf8_lossy(&audit_raw);
        assert!(!audit_txt.contains(secret));
    }
}
