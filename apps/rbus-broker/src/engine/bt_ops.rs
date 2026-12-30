// SPDX-License-Identifier: Apache-2.0
//! RBus `net.bt_*` Bluetooth LE / Audio HCI control-plane handlers (`M80`).

use alloc::{format, string::String, vec, vec::Vec};
use rustic_rbus::{ActionDesc, ActionMask, CallRequest, ParamDesc, ParamType, RBusError, Value};

use super::{BrokerEngine, BrokerFs, ExecFailure, ExecSuccess, require_str_arg};

const STANDBY_PROFILE: &str = "standby";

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

impl<F: BrokerFs> BrokerEngine<F> {
    pub(super) fn exec_net_bt_status(&self) -> Result<ExecSuccess, ExecFailure> {
        ok_net(self.bt.status_payload())
    }

    pub(super) fn exec_net_bt_scan(
        &mut self,
        req: &CallRequest,
    ) -> Result<ExecSuccess, ExecFailure> {
        let cached_only = req.arg("cached").and_then(Value::as_bool).unwrap_or(true);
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
                }
            }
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
}
