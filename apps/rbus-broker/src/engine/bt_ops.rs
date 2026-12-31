// SPDX-License-Identifier: Apache-2.0
//! RBus `net.bt_*` Bluetooth LE / Audio HCI control-plane handlers (`M80`).

use alloc::{format, string::String, vec, vec::Vec};
use rustic_rbus::{ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, Value};

use super::{BrokerEngine, BrokerFs, ExecFailure, ExecSuccess, require_str_arg};

const STANDBY_PROFILE: &str = "standby";
const DRIVER_VM_BT_BACKEND: &str = "driver-vm-hci";
const ZERO_BD_ADDR: &str = "00:00:00:00:00:00";

/// One discovered Bluetooth LE / Audio peripheral reported by `driver-vm-srv`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BtDevice {
    pub addr: String,
    pub name: String,
    pub rssi_dbm: i64,
    pub class: String,
    pub paired: bool,
}

/// Live Bluetooth HCI controller and pairing state tracked inside `BrokerEngine`.
#[derive(Clone, Debug)]
pub(crate) struct BtDomainState {
    pub enabled: bool,
    pub backend: String,
    pub controller_addr: String,
    pub audio_profile: String,
    pub paired_addr: String,
    pub paired_name: String,
    pub hci_cmds: u64,
    pub hci_events: u64,
    pub devices: Vec<BtDevice>,
}

fn kv(k: &str, v: Value) -> (String, Value) {
    (String::from(k), v)
}

fn kvs(k: &str, v: &str) -> (String, Value) {
    kv(k, Value::Str(String::from(v)))
}

fn ok_net(val: Value) -> Result<ExecSuccess, ExecFailure> {
    Ok((None, val, String::from("service:net")))
}

fn fail(err: RBusError, detail: &'static str) -> ExecFailure {
    ExecFailure::with_detail(err, detail)
}

impl BtDomainState {
    pub(crate) fn new() -> Self {
        Self {
            enabled: false,
            backend: String::from("hci-standby"),
            controller_addr: String::from("00:00:00:00:00:00"),
            audio_profile: String::from(STANDBY_PROFILE),
            paired_addr: String::new(),
            paired_name: String::new(),
            hci_cmds: 0,
            hci_events: 0,
            devices: Vec::new(),
        }
    }

    pub(crate) fn status_payload(&self) -> Value {
        Value::Map(vec![
            kv("enabled", Value::Bool(self.enabled)),
            kvs("backend", &self.backend),
            kvs("controller_addr", &self.controller_addr),
            kvs("audio_profile", &self.audio_profile),
            kvs("paired_addr", &self.paired_addr),
            kvs("paired_name", &self.paired_name),
            kv("devices_count", Value::U64(self.devices.len() as u64)),
            kv("hci_cmds", Value::U64(self.hci_cmds)),
            kv("hci_events", Value::U64(self.hci_events)),
        ])
    }

    pub(crate) fn devices_value(&self) -> Value {
        Value::List(
            self.devices
                .iter()
                .map(|d| {
                    Value::Map(vec![
                        kvs("addr", &d.addr),
                        kvs("name", &d.name),
                        kv("rssi_dbm", Value::Str(format!("{}", d.rssi_dbm))),
                        kvs("class", &d.class),
                        kv("paired", Value::Bool(d.paired)),
                    ])
                })
                .collect(),
        )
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

/// Registers the 5 `net.bt_*` / `net.set_bt_domain` RBus actions on service `"net"`.
pub(super) fn bt_action_descs() -> Vec<ActionDesc> {
    use ActionMask as M;
    use ParamType::{Bool, Str, U64};
    vec![
        act("bt_status", "Query BT HCI status", M::READ, &[]),
        act(
            "bt_scan",
            "List BT LE/Audio devices",
            M::READ,
            &[(
                "cached",
                Bool,
                false,
                "Return cached BT rows without triggering a live scan (default true)",
            )],
        ),
        act(
            "bt_pair",
            "Pair BT device by BD_ADDR",
            M::WRITE,
            &[("addr", Str, true, "BD_ADDR"), ("name", Str, false, "Name")],
        ),
        act(
            "bt_disconnect",
            "Disconnect BT pairing",
            M::WRITE,
            &[("addr", Str, false, "Optional BD_ADDR")],
        ),
        act(
            "set_bt_domain",
            "Admin: update BT HCI domain",
            M::ADMIN,
            &[
                ("enabled", Bool, false, "HCI active"),
                ("backend", Str, false, "HCI backend"),
                ("controller_addr", Str, false, "BD_ADDR"),
                ("audio_profile", Str, false, "Audio profile"),
                ("hci_cmds", U64, false, "HCI cmds"),
                ("hci_events", U64, false, "HCI events"),
                ("devices", Str, false, "addr|name|rssi|class"),
            ],
        ),
    ]
}

fn validate_bd_addr(raw: &str) -> Result<String, ExecFailure> {
    let s = raw.trim();
    let b = s.as_bytes();
    let ok = b.len() == 17
        && b.iter()
            .enumerate()
            .all(|(i, &c)| (i % 3 == 2 && c == b':') || (i % 3 != 2 && c.is_ascii_hexdigit()));
    if !ok {
        return Err(fail(RBusError::Invalid, "invalid_bt_addr"));
    }
    Ok(s.to_ascii_uppercase())
}

fn bounded_str<'a>(req: &'a CallRequest, key: &str, max: usize) -> Option<&'a str> {
    req.arg(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= max)
}

pub(super) fn parse_bt_device_lines(raw: &str, paired_addr: &str) -> Vec<BtDevice> {
    let mut out = Vec::new();
    for line in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let mut p = line.split('|');
        if let (Some(a), Some(name), Some(rssi_s), Some(class)) =
            (p.next(), p.next(), p.next(), p.next())
            && let Ok(addr) = validate_bd_addr(a)
            && !name.is_empty()
            && name.len() <= 64
            && !class.is_empty()
            && class.len() <= 32
            && let Ok(rssi_dbm) = rssi_s.parse::<i64>()
        {
            out.push(BtDevice {
                paired: !paired_addr.is_empty() && addr == paired_addr,
                addr,
                name: String::from(name),
                rssi_dbm: rssi_dbm.clamp(-127, 20),
                class: String::from(class),
            });
            if out.len() >= 16 {
                break;
            }
        }
    }
    out
}

pub(super) fn parse_bt_ready_log(log: &str) -> Option<Option<String>> {
    let mut found: Option<Option<String>> = None;
    for line in log.lines() {
        let Some(idx) = line.find("RUSTIC-DD:BT-READY") else {
            continue;
        };
        let mut addr = None;
        for tok in line[idx..].split_whitespace() {
            if let Some(raw_addr) = tok.strip_prefix("addr=")
                && let Ok(valid) = validate_bd_addr(raw_addr)
                && valid != ZERO_BD_ADDR
            {
                addr = Some(valid);
            }
        }
        found = Some(addr);
    }
    found
}

impl<F: BrokerFs> BrokerEngine<F> {
    pub(super) fn mark_bt_driver_vm_ready(&mut self, controller_addr: Option<&str>) {
        self.bt.enabled = true;
        self.wifi.bt_enabled = true;
        if self.bt.backend.is_empty() || self.bt.backend == "hci-standby" {
            self.bt.backend = String::from(DRIVER_VM_BT_BACKEND);
        }
        if let Some(raw) = controller_addr
            && let Ok(valid) = validate_bd_addr(raw)
            && valid != ZERO_BD_ADDR
        {
            self.bt.controller_addr = valid;
        }
    }

    fn sync_bt_from_driver_vm(&mut self) {
        if let Some(addr_opt) = parse_bt_ready_log(&self.wifi.guest_log) {
            self.mark_bt_driver_vm_ready(addr_opt.as_deref());
        } else if self.wifi.bt_enabled {
            self.mark_bt_driver_vm_ready(None);
        }

        let now_tick = self.last_tick;
        if self.driver_vm_telemetry_backoff.in_backoff(now_tick) {
            return;
        }

        let live_res = self.driver_vm.as_mut().map(|vm| vm.live_status());
        match live_res {
            Some(Ok(live)) => {
                self.driver_vm_telemetry_backoff.record_success();
                self.wifi.vm_running = live.vm_running;
                self.wifi.dd_agent_ready = live.dd_agent_ready;
                if live.bt_ready {
                    self.mark_bt_driver_vm_ready(live.bt_controller_addr.as_deref());
                }
                if let Some(log) = live.guest_log
                    && !log.is_empty()
                {
                    if let Some(addr_opt) = parse_bt_ready_log(&log) {
                        self.mark_bt_driver_vm_ready(addr_opt.as_deref());
                    }
                    self.wifi.guest_log = log;
                }
            }
            Some(Err(err)) if err.rbus_error == RBusError::Io || err.detail.contains("timeout") => {
                self.driver_vm_telemetry_backoff.record_timeout(now_tick);
                return;
            }
            _ => {}
        }

        if !self.bt.enabled || self.bt.devices.is_empty() {
            match self.driver_vm.as_mut().map(|vm| vm.bt_scan_cached()) {
                Some(Ok(raw)) => {
                    let parsed = parse_bt_device_lines(&raw, &self.bt.paired_addr);
                    if !parsed.is_empty() {
                        self.bt.devices = parsed;
                        self.mark_bt_driver_vm_ready(None);
                    }
                }
                Some(Err(err))
                    if err.rbus_error == RBusError::Io || err.detail.contains("timeout") =>
                {
                    self.driver_vm_telemetry_backoff.record_timeout(now_tick);
                }
                _ => {}
            }
        }
    }

    pub(super) fn exec_net_bt_status(&mut self) -> Result<ExecSuccess, ExecFailure> {
        self.sync_bt_from_driver_vm();
        ok_net(self.bt.status_payload())
    }

    pub(super) fn exec_net_bt_scan(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let cached_only = req.arg("cached").and_then(Value::as_bool).unwrap_or(true);
        let mut discovered = false;
        if let Some(vm) = self.driver_vm.as_mut() {
            let scan_res = if cached_only {
                vm.bt_scan_cached()
            } else {
                vm.bt_scan()
            };
            if let Ok(raw) = scan_res {
                let parsed = parse_bt_device_lines(&raw, &self.bt.paired_addr);
                if !parsed.is_empty() {
                    self.bt.devices = parsed;
                    discovered = true;
                }
            }
        }
        if discovered {
            self.mark_bt_driver_vm_ready(None);
        } else if !self.bt.enabled {
            self.sync_bt_from_driver_vm();
        }
        ok_net(Value::Map(vec![
            kv("enabled", Value::Bool(self.bt.enabled)),
            kvs("backend", &self.bt.backend),
            kv("count", Value::U64(self.bt.devices.len() as u64)),
            kv("devices", self.bt.devices_value()),
        ]))
    }

    pub(super) fn exec_net_bt_pair(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let addr = validate_bd_addr(require_str_arg(req, "addr")?)?;
        let name_opt = req
            .arg("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if name_opt.is_some_and(|s| s.len() > 64 || s.bytes().any(|b| b < 0x20 || b == 0x7F)) {
            return Err(fail(RBusError::Invalid, "invalid_bt_name"));
        }
        if !self.bt.enabled && self.bt.devices.is_empty() && self.driver_vm.is_none() {
            return Err(fail(RBusError::Unsupported, "bt_controller_inactive"));
        }
        if let Some(vm) = self.driver_vm.as_mut() {
            vm.bt_pair(&addr)
                .map_err(|e| fail(e.rbus_error, e.detail))?;
        }

        let (mut resolved, mut class) = (
            String::from(name_opt.unwrap_or(&addr)),
            String::from("LE-Peripheral"),
        );
        for dev in &mut self.bt.devices {
            dev.paired = dev.addr == addr;
            if dev.paired {
                resolved = String::from(name_opt.unwrap_or(&dev.name));
                class = dev.class.clone();
            }
        }
        self.bt.paired_addr = addr.clone();
        self.bt.paired_name = resolved.clone();
        let profile = if class.contains("Audio") {
            "A2DP/HFP"
        } else {
            "GATT-LE"
        };
        self.bt.audio_profile = String::from(profile);

        let _ = (self.fs.mkdir("/etc"), self.fs.mkdir("/etc/net"));
        let cfg = format!("paired_addr={addr}\npaired_name={resolved}\naudio_profile={profile}\n");
        let _ = self.fs.write_file("/etc/net/bt.cfg", cfg.as_bytes(), false);
        ok_net(self.bt.status_payload())
    }

    pub(super) fn exec_net_bt_disconnect(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let target = match req.arg("addr").and_then(Value::as_str).map(str::trim) {
            Some(s) if !s.is_empty() => Some(validate_bd_addr(s)?),
            _ => None,
        };
        if let Some(vm) = self.driver_vm.as_mut() {
            vm.bt_disconnect(target.as_deref())
                .map_err(|e| fail(e.rbus_error, e.detail))?;
        }
        for dev in &mut self.bt.devices {
            if target.as_ref().is_none_or(|t| t == &dev.addr) {
                dev.paired = false;
            }
        }
        if target
            .as_ref()
            .is_none_or(|t| t == &self.bt.paired_addr || self.bt.paired_addr.is_empty())
        {
            self.bt.paired_addr.clear();
            self.bt.paired_name.clear();
            self.bt.audio_profile = String::from(STANDBY_PROFILE);
        }
        ok_net(self.bt.status_payload())
    }

    pub(super) fn exec_net_set_bt_domain(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        if let Some(v) = req.arg("enabled").and_then(Value::as_bool) {
            self.bt.enabled = v;
            self.wifi.bt_enabled = v;
        }
        if let Some(s) = bounded_str(req, "backend", 64) {
            self.bt.backend = String::from(s);
        }
        if let Some(s) = bounded_str(req, "controller_addr", 32) {
            self.bt.controller_addr = validate_bd_addr(s).unwrap_or_else(|_| String::from(s));
        }
        if let Some(s) = bounded_str(req, "audio_profile", 32) {
            self.bt.audio_profile = String::from(s);
        }
        if let Some(v) = req.arg("hci_cmds").and_then(Value::as_u64) {
            self.bt.hci_cmds = v;
        }
        if let Some(v) = req.arg("hci_events").and_then(Value::as_u64) {
            self.bt.hci_events = v;
        }
        if let Some(raw) = req.arg("devices").and_then(Value::as_str) {
            self.bt.devices = parse_bt_device_lines(raw, &self.bt.paired_addr);
        }
        ok_net(self.bt.status_payload())
    }
}

#[cfg(test)]
mod tests {
    use super::super::mock_fs::MockFs;
    use super::super::tests_core::{ADMIN, AGENT};
    use super::*;

    fn call(
        e: &mut BrokerEngine<MockFs>,
        who: super::super::CallerContext,
        action: &str,
        args: Vec<(String, Value)>,
    ) -> rustic_rbus::CallResponse {
        let r = CallRequest {
            service: String::from("net"),
            action: String::from(action),
            resource: String::from("service:net"),
            args,
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        e.handle_call(who, &r, 1)
    }

    fn sf<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
        v.get(k).and_then(Value::as_str)
    }

    #[test]
    fn bt_schema_standby_admin_validation_pair_persist_and_disconnect() {
        let mut e = BrokerEngine::new(MockFs::new());
        for (n, m) in [
            ("bt_status", ActionMask::READ),
            ("bt_scan", ActionMask::READ),
            ("bt_pair", ActionMask::WRITE),
            ("bt_disconnect", ActionMask::WRITE),
            ("set_bt_domain", ActionMask::ADMIN),
        ] {
            assert_eq!(e.schema.find_action("net", n).unwrap().required_action, m);
        }

        let r = call(&mut e, ADMIN, "bt_status", Vec::new());
        assert_eq!(r.status, Ok(()));
        assert_eq!(r.payload.get("enabled"), Some(&Value::Bool(false)));
        assert_eq!(sf(&r.payload, "backend"), Some("hci-standby"));
        assert_eq!(sf(&r.payload, "controller_addr"), Some("00:00:00:00:00:00"));
        assert_eq!(sf(&r.payload, "audio_profile"), Some("standby"));

        let r = call(
            &mut e,
            ADMIN,
            "bt_pair",
            vec![kvs("addr", "aa:bb:cc:dd:ee:ff")],
        );
        assert_eq!(r.status, Err(RBusError::Unsupported));
        assert_eq!(sf(&r.payload, "error"), Some("bt_controller_inactive"));

        let devs = "aa:bb:cc:dd:ee:ff|RusticBuds|-48|Audio\n11:22:33:44:55:66|LE-Mouse|-63|HID";
        let args = vec![
            kv("enabled", Value::Bool(true)),
            kvs("backend", "hci-virtio-bt"),
            kvs("controller_addr", "10:20:30:40:50:ab"),
            kv("hci_cmds", Value::U64(4)),
            kv("hci_events", Value::U64(6)),
            kvs("devices", devs),
        ];
        assert_eq!(
            call(&mut e, AGENT, "set_bt_domain", args.clone()).status,
            Err(RBusError::Denied)
        );
        let r = call(&mut e, ADMIN, "set_bt_domain", args);
        assert_eq!(r.status, Ok(()));
        assert_eq!(sf(&r.payload, "controller_addr"), Some("10:20:30:40:50:AB"));

        let r = call(&mut e, ADMIN, "bt_scan", Vec::new());
        assert_eq!(r.status, Ok(()));
        assert_eq!(r.payload.get("count"), Some(&Value::U64(2)));
        for bad in ["bad", "AA:BB:CC:DD:EE:GG", "AA-BB-CC-DD-EE-FF", "AA:BB:CC"] {
            assert_eq!(
                call(&mut e, ADMIN, "bt_pair", vec![kvs("addr", bad)]).status,
                Err(RBusError::Invalid)
            );
        }

        let r = call(
            &mut e,
            ADMIN,
            "bt_pair",
            vec![kvs("addr", "aa:bb:cc:dd:ee:ff")],
        );
        assert_eq!(r.status, Ok(()));
        assert_eq!(sf(&r.payload, "paired_addr"), Some("AA:BB:CC:DD:EE:FF"));
        assert_eq!(sf(&r.payload, "paired_name"), Some("RusticBuds"));
        assert_eq!(sf(&r.payload, "audio_profile"), Some("A2DP/HFP"));
        let cfg = String::from_utf8(e.fs.read_file("/etc/net/bt.cfg").unwrap()).unwrap();
        assert!(cfg.contains("paired_addr=AA:BB:CC:DD:EE:FF"));
        assert!(cfg.contains("audio_profile=A2DP/HFP"));

        let r = call(
            &mut e,
            ADMIN,
            "bt_pair",
            vec![kvs("addr", "11:22:33:44:55:66")],
        );
        assert_eq!(sf(&r.payload, "audio_profile"), Some("GATT-LE"));

        let r = call(&mut e, ADMIN, "bt_disconnect", Vec::new());
        assert_eq!(r.status, Ok(()));
        assert_eq!(sf(&r.payload, "paired_addr"), Some(""));
        assert_eq!(sf(&r.payload, "audio_profile"), Some("standby"));
    }

    struct MockBtDriverVm {
        guest_log: Option<String>,
        bt_rows: String,
    }

    impl crate::driver_vm_client::DriverVmBackend for MockBtDriverVm {
        fn wifi_scan(&mut self) -> Result<String, crate::driver_vm_client::DriverVmCallError> {
            Ok(String::new())
        }
        fn wifi_connect(
            &mut self,
            _ssid: &str,
            _passphrase: &str,
        ) -> Result<(), crate::driver_vm_client::DriverVmCallError> {
            Ok(())
        }
        fn wifi_disconnect(&mut self) -> Result<(), crate::driver_vm_client::DriverVmCallError> {
            Ok(())
        }
        fn bt_scan(&mut self) -> Result<String, crate::driver_vm_client::DriverVmCallError> {
            Ok(self.bt_rows.clone())
        }
        fn bt_pair(
            &mut self,
            _addr: &str,
        ) -> Result<(), crate::driver_vm_client::DriverVmCallError> {
            Ok(())
        }
        fn bt_disconnect(
            &mut self,
            _addr: Option<&str>,
        ) -> Result<(), crate::driver_vm_client::DriverVmCallError> {
            Ok(())
        }
        fn restart_domain(
            &mut self,
        ) -> Result<(u64, bool), crate::driver_vm_client::DriverVmCallError> {
            Ok((1, false))
        }
        fn live_status(
            &mut self,
        ) -> Result<
            crate::driver_vm_client::DriverVmLiveStatus,
            crate::driver_vm_client::DriverVmCallError,
        > {
            Ok(crate::driver_vm_client::DriverVmLiveStatus {
                vm_running: true,
                dd_agent_ready: true,
                guest_log: self.guest_log.clone(),
                ..Default::default()
            })
        }
    }

    #[test]
    fn bt_status_surfaces_async_driver_vm_hci_ready_and_cached_devices() {
        let mut e = BrokerEngine::new(MockFs::new());
        // 1. Standby when Driver Domain reports neither BT-READY nor cached devices.
        e.attach_driver_vm(alloc::boxed::Box::new(MockBtDriverVm {
            guest_log: Some(String::from("RUSTIC-DD:READY kernel=6.12\n")),
            bt_rows: String::new(),
        }));
        let standby = call(&mut e, ADMIN, "bt_status", Vec::new());
        assert_eq!(standby.status, Ok(()));
        assert_eq!(standby.payload.get("enabled"), Some(&Value::Bool(false)));
        assert_eq!(sf(&standby.payload, "backend"), Some("hci-standby"));

        // 2. Async `hci0` bring-up logged by `dd-agent` promotes `bt_status` to `driver-vm-hci`
        //    with controller BD_ADDR automatically.
        e.attach_driver_vm(alloc::boxed::Box::new(MockBtDriverVm {
            guest_log: Some(String::from(
                "RUSTIC-DD:READY kernel=6.12\nRUSTIC-DD:BT-READY dev=hci0 addr=40:ec:99:11:22:33\n",
            )),
            bt_rows: String::new(),
        }));
        let ready = call(&mut e, ADMIN, "bt_status", Vec::new());
        assert_eq!(ready.status, Ok(()));
        assert_eq!(ready.payload.get("enabled"), Some(&Value::Bool(true)));
        assert_eq!(sf(&ready.payload, "backend"), Some("driver-vm-hci"));
        assert_eq!(
            sf(&ready.payload, "controller_addr"),
            Some("40:EC:99:11:22:33")
        );

        // 3. Cached BT scan rows alone also promote `enabled=true` + `backend="driver-vm-hci"`.
        let mut e2 = BrokerEngine::new(MockFs::new());
        e2.attach_driver_vm(alloc::boxed::Box::new(MockBtDriverVm {
            guest_log: None,
            bt_rows: String::from("11:22:33:44:55:66|Headphones|-42|Audio\n"),
        }));
        let from_scan = call(&mut e2, ADMIN, "bt_status", Vec::new());
        assert_eq!(from_scan.status, Ok(()));
        assert_eq!(from_scan.payload.get("enabled"), Some(&Value::Bool(true)));
        assert_eq!(sf(&from_scan.payload, "backend"), Some("driver-vm-hci"));
        assert_eq!(from_scan.payload.get("devices_count"), Some(&Value::U64(1)));

        // 4. Direct `bt_ready` + `bt_controller_addr` in `live_status()` promotes `bt_status`
        //    even after serial logs have scrolled past `RUSTIC-DD:BT-READY`.
        use crate::driver_vm_client::{DriverVmBackend, DriverVmCallError, DriverVmLiveStatus};
        struct MockDirectBtStatusVm;
        impl DriverVmBackend for MockDirectBtStatusVm {
            fn wifi_scan(&mut self) -> Result<String, DriverVmCallError> {
                Ok(String::new())
            }
            fn wifi_connect(&mut self, _: &str, _: &str) -> Result<(), DriverVmCallError> {
                Ok(())
            }
            fn wifi_disconnect(&mut self) -> Result<(), DriverVmCallError> {
                Ok(())
            }
            fn bt_scan(&mut self) -> Result<String, DriverVmCallError> {
                Ok(String::new())
            }
            fn bt_pair(&mut self, _: &str) -> Result<(), DriverVmCallError> {
                Ok(())
            }
            fn bt_disconnect(&mut self, _: Option<&str>) -> Result<(), DriverVmCallError> {
                Ok(())
            }
            fn restart_domain(&mut self) -> Result<(u64, bool), DriverVmCallError> {
                Ok((0, false))
            }
            fn live_status(&mut self) -> Result<DriverVmLiveStatus, DriverVmCallError> {
                Ok(DriverVmLiveStatus {
                    vm_running: true,
                    dd_agent_ready: true,
                    bt_ready: true,
                    bt_controller_addr: Some(String::from("B0:3C:DC:89:C7:3F")),
                    guest_log: Some(String::from("RUSTIC-DD:DHCP RX type=ACK\n")),
                    ..Default::default()
                })
            }
        }
        let mut e3 = BrokerEngine::new(MockFs::new());
        e3.attach_driver_vm(alloc::boxed::Box::new(MockDirectBtStatusVm));
        let direct = call(&mut e3, ADMIN, "bt_status", Vec::new());
        assert_eq!(direct.status, Ok(()));
        assert_eq!(direct.payload.get("enabled"), Some(&Value::Bool(true)));
        assert_eq!(sf(&direct.payload, "backend"), Some("driver-vm-hci"));
        assert_eq!(
            sf(&direct.payload, "controller_addr"),
            Some("B0:3C:DC:89:C7:3F")
        );
    }

    #[test]
    fn driver_vm_passive_telemetry_backs_off_across_wifi_and_bt_status_after_timeout() {
        use alloc::sync::Arc;
        use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct SlowDriverVm {
            live_calls: Arc<AtomicUsize>,
            link_calls: Arc<AtomicUsize>,
            fail: Arc<AtomicBool>,
        }

        impl crate::driver_vm_client::DriverVmBackend for SlowDriverVm {
            fn wifi_scan(&mut self) -> Result<String, crate::driver_vm_client::DriverVmCallError> {
                Ok(String::new())
            }
            fn wifi_connect(
                &mut self,
                _: &str,
                _: &str,
            ) -> Result<(), crate::driver_vm_client::DriverVmCallError> {
                Ok(())
            }
            fn wifi_disconnect(
                &mut self,
            ) -> Result<(), crate::driver_vm_client::DriverVmCallError> {
                Ok(())
            }
            fn bt_scan(&mut self) -> Result<String, crate::driver_vm_client::DriverVmCallError> {
                Ok(String::new())
            }
            fn bt_pair(
                &mut self,
                _: &str,
            ) -> Result<(), crate::driver_vm_client::DriverVmCallError> {
                Ok(())
            }
            fn bt_disconnect(
                &mut self,
                _: Option<&str>,
            ) -> Result<(), crate::driver_vm_client::DriverVmCallError> {
                Ok(())
            }
            fn restart_domain(
                &mut self,
            ) -> Result<(u64, bool), crate::driver_vm_client::DriverVmCallError> {
                Ok((1, false))
            }
            fn live_status(
                &mut self,
            ) -> Result<
                crate::driver_vm_client::DriverVmLiveStatus,
                crate::driver_vm_client::DriverVmCallError,
            > {
                self.live_calls.fetch_add(1, Ordering::Relaxed);
                if self.fail.load(Ordering::Relaxed) {
                    return Err(crate::driver_vm_client::DriverVmCallError::new(
                        RBusError::Io,
                        "driver_vm_rpc_timeout",
                    ));
                }
                Ok(crate::driver_vm_client::DriverVmLiveStatus {
                    vm_running: true,
                    dd_agent_ready: true,
                    ..Default::default()
                })
            }
            fn wifi_link_status(
                &mut self,
            ) -> Result<
                crate::driver_vm_client::DriverVmWifiLinkStatus,
                crate::driver_vm_client::DriverVmCallError,
            > {
                self.link_calls.fetch_add(1, Ordering::Relaxed);
                Ok(crate::driver_vm_client::DriverVmWifiLinkStatus::default())
            }
        }

        let live_calls = Arc::new(AtomicUsize::new(0));
        let link_calls = Arc::new(AtomicUsize::new(0));
        let fail = Arc::new(AtomicBool::new(true));
        let mut e = BrokerEngine::new(MockFs::new());
        e.attach_driver_vm(alloc::boxed::Box::new(SlowDriverVm {
            live_calls: live_calls.clone(),
            link_calls: link_calls.clone(),
            fail: fail.clone(),
        }));

        let wifi_req = CallRequest {
            service: String::from("net"),
            action: String::from("wifi_status"),
            resource: String::from("service:net"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };
        let bt_req = CallRequest {
            service: String::from("net"),
            action: String::from("bt_status"),
            resource: String::from("service:net"),
            args: Vec::new(),
            expected_version: None,
            idempotency_key: None,
            confirmed: false,
        };

        // First timeout at tick 10 skips wifi_link_status and engages backoff until tick 210.
        assert_eq!(e.handle_call(ADMIN, &wifi_req, 10).status, Ok(()));
        assert_eq!(live_calls.load(Ordering::Relaxed), 1);
        assert_eq!(link_calls.load(Ordering::Relaxed), 0);

        // Subsequent wifi_status and bt_status polls during backoff return cached immediately.
        assert_eq!(e.handle_call(ADMIN, &wifi_req, 50).status, Ok(()));
        assert_eq!(e.handle_call(ADMIN, &bt_req, 100).status, Ok(()));
        assert_eq!(live_calls.load(Ordering::Relaxed), 1);

        // After backoff expires at tick 210 and backend recovers, live status + link status run.
        fail.store(false, Ordering::Relaxed);
        assert_eq!(e.handle_call(ADMIN, &wifi_req, 210).status, Ok(()));
        assert_eq!(live_calls.load(Ordering::Relaxed), 2);
        assert_eq!(link_calls.load(Ordering::Relaxed), 1);
    }
}
