// SPDX-License-Identifier: Apache-2.0
//! Unit tests for RBus `net.wifi_*` and Driver Domain VM telemetry (`M72`/`M97`/`M98`/`M99`).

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

    // 6. Disconnect clears active association, marks user_disconnected=true, and suppresses autoconnect_ssid.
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
    let st_after_disc = net_call(&mut engine, ADMIN, "wifi_status", Vec::new(), 18);
    assert_eq!(
        st_after_disc.payload.get("user_disconnected"),
        Some(&Value::Bool(true))
    );
    assert_eq!(
        st_after_disc
            .payload
            .get("autoconnect_ssid")
            .and_then(Value::as_str),
        Some("")
    );
    assert_eq!(
        st_after_disc
            .payload
            .get("connect_stage")
            .and_then(Value::as_str),
        Some("idle")
    );

    // 7. Explicit reconnect resets user_disconnected=false and succeeds without passphrase via system store.
    let recon = net_call(
        &mut engine,
        ADMIN,
        "wifi_connect",
        vec![(
            String::from("ssid"),
            Value::Str(String::from("RusticLab-5G")),
        )],
        19,
    );
    assert_eq!(recon.status, Ok(()));
    assert_eq!(recon.payload.get("connected"), Some(&Value::Bool(true)));
    let st_recon = net_call(&mut engine, ADMIN, "wifi_status", Vec::new(), 20);
    assert_eq!(
        st_recon.payload.get("user_disconnected"),
        Some(&Value::Bool(false))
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

    fn bt_pair(&mut self, addr: &str) -> Result<(), crate::driver_vm_client::DriverVmCallError> {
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

#[test]
fn m99_audio_and_input_domain_telemetry_defaults_updates_and_clamping() {
    let mut engine = BrokerEngine::new(MockFs::new());

    // 1. Schema exposes optional M99 audio & input domain parameters on net.set_wifi_domain.
    let set_desc = engine
        .schema
        .find_action("net", "set_wifi_domain")
        .expect("net.set_wifi_domain schema");
    for (name, expected_kind) in [
        ("audio_pci", rustic_rbus::ParamType::Str),
        ("audio_streams", rustic_rbus::ParamType::U64),
        ("input_pci", rustic_rbus::ParamType::Str),
        ("input_devices", rustic_rbus::ParamType::U64),
    ] {
        let p = set_desc
            .params
            .iter()
            .find(|p| p.name == name)
            .expect("M99 audio/input param registered");
        assert_eq!(p.kind, expected_kind);
        assert!(!p.required);
    }

    // 2. Initial defaults in net.wifi_status.
    let init = net_call(&mut engine, ADMIN, "wifi_status", Vec::new(), 1);
    assert_eq!(init.status, Ok(()));
    assert_eq!(
        init.payload.get("audio_pci").and_then(Value::as_str),
        Some("none")
    );
    assert_eq!(
        init.payload.get("audio_streams").and_then(Value::as_u64),
        Some(0)
    );
    assert_eq!(
        init.payload.get("input_pci").and_then(Value::as_str),
        Some("none")
    );
    assert_eq!(
        init.payload.get("input_devices").and_then(Value::as_u64),
        Some(0)
    );

    // 3. Unprivileged caller denied on net.set_wifi_domain; admin update succeeds.
    let update_args = vec![
        (
            String::from("audio_pci"),
            Value::Str(String::from("Intel Alder Lake SOF (8086:51c8 @00:1f.3)")),
        ),
        (String::from("audio_streams"), Value::U64(2)),
        (
            String::from("input_pci"),
            Value::Str(String::from("Intel LPSS I2C HID (8086:51e8 @00:15.0)")),
        ),
        (String::from("input_devices"), Value::U64(1)),
    ];
    assert_eq!(
        net_call(
            &mut engine,
            AGENT,
            "set_wifi_domain",
            update_args.clone(),
            2
        )
        .status,
        Err(RBusError::Denied)
    );
    let updated = net_call(&mut engine, ADMIN, "set_wifi_domain", update_args, 3);
    assert_eq!(updated.status, Ok(()));
    assert_eq!(
        updated.payload.get("audio_pci").and_then(Value::as_str),
        Some("Intel Alder Lake SOF (8086:51c8 @00:1f.3)")
    );
    assert_eq!(
        updated.payload.get("audio_streams").and_then(Value::as_u64),
        Some(2)
    );
    assert_eq!(
        updated.payload.get("input_pci").and_then(Value::as_str),
        Some("Intel LPSS I2C HID (8086:51e8 @00:15.0)")
    );
    assert_eq!(
        updated.payload.get("input_devices").and_then(Value::as_u64),
        Some(1)
    );

    // 4. Over-length audio_pci and input_pci (>64 bytes) clamp safely on UTF-8 char boundaries.
    let long_audio = "A".repeat(80);
    let mut long_input = "I".repeat(63);
    long_input.push('ñ'); // 2-byte UTF-8 char straddling byte 64 boundary
    long_input.push_str("tail");
    let clamped = net_call(
        &mut engine,
        ADMIN,
        "set_wifi_domain",
        vec![
            (String::from("audio_pci"), Value::Str(long_audio)),
            (String::from("input_pci"), Value::Str(long_input)),
        ],
        4,
    );
    assert_eq!(clamped.status, Ok(()));
    let status = net_call(&mut engine, ADMIN, "wifi_status", Vec::new(), 5);
    assert_eq!(status.status, Ok(()));
    let got_audio = status
        .payload
        .get("audio_pci")
        .and_then(Value::as_str)
        .expect("audio_pci");
    let got_input = status
        .payload
        .get("input_pci")
        .and_then(Value::as_str)
        .expect("input_pci");
    assert_eq!(got_audio.len(), 64);
    assert_eq!(got_audio, &"A".repeat(64));
    assert_eq!(got_input.len(), 63);
    assert_eq!(got_input, &"I".repeat(63));
}

#[test]
fn wifi_connect_renews_dhcp_on_default_fallback_and_preserves_static_lan_ip() {
    use crate::net_client::{HttpsResult, NetBackend, NetCallError, NetInfo};
    use alloc::{boxed::Box, rc::Rc};
    use core::cell::{Cell, RefCell};
    use rustic_net::{HttpMethod, Protocol};

    struct DhcpTrackingNet {
        info: NetInfo,
        renews: Rc<Cell<u64>>,
    }

    impl NetBackend for DhcpTrackingNet {
        fn info(&mut self) -> Result<NetInfo, NetCallError> {
            Ok(self.info)
        }
        fn dhcp_renew(&mut self) -> Result<NetInfo, NetCallError> {
            self.renews.set(self.renews.get() + 1);
            self.info.ip = [192, 168, 1, 77];
            self.info.gateway = [192, 168, 1, 1];
            self.info.dns_server = [1, 1, 1, 1];
            self.info.dhcp_acquired = true;
            Ok(self.info)
        }
        fn set_trust(&mut self, _: &[u8], _: u64) -> Result<(u64, u64), NetCallError> {
            Ok((0, 0))
        }
        fn allow_egress(
            &mut self,
            _: Option<&str>,
            _: Protocol,
            _: u16,
            _: Option<[u8; 4]>,
        ) -> Result<u64, NetCallError> {
            Ok(0)
        }
        fn clear_egress(&mut self) -> Result<(), NetCallError> {
            Ok(())
        }
        fn dns_resolve(&mut self, _: &str, _: [u8; 4], _: u16) -> Result<[u8; 4], NetCallError> {
            Ok([1, 1, 1, 1])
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
            Ok(HttpsResult {
                status: 200,
                body: Vec::new(),
                is_h2: false,
                reused: false,
            })
        }
    }

    let mut engine = BrokerEngine::new(MockFs::default());
    let renews = Rc::new(Cell::new(0u64));
    engine.attach_net(Box::new(DhcpTrackingNet {
        info: NetInfo {
            mac: [0x02, 0x52, 0x55, 0x53, 0x44, 0x01],
            ip: [10, 0, 2, 15],
            netmask: [255, 255, 255, 0],
            gateway: [10, 0, 2, 2],
            dns_server: [10, 0, 2, 3],
            rules: 0,
            anchors: 0,
            dhcp_acquired: false,
        },
        renews: Rc::clone(&renews),
    }));
    engine.attach_driver_vm(Box::new(MockDriverVmBackend {
        wifi_scan_rows: String::from("Home-5G|aa:bb:cc:dd:ee:01|36|-48|WPA2"),
        bt_scan_rows: String::new(),
        connects: Rc::new(RefCell::new(Vec::new())),
        disconnects: Rc::new(Cell::new(0)),
        bt_pairs: Rc::new(RefCell::new(Vec::new())),
        bt_disconnects: Rc::new(RefCell::new(Vec::new())),
        restarts: Rc::new(Cell::new(0)),
        flr_performed: false,
        fail_connect: false,
    }));

    // 1. Default 10.0.2.15 fallback automatically triggers DHCP renew after wifi_connect.
    let c1 = net_call(
        &mut engine,
        ADMIN,
        "wifi_connect",
        vec![
            (String::from("ssid"), Value::Str(String::from("Home-5G"))),
            (
                String::from("passphrase"),
                Value::Str(String::from("correcthorsebattery")),
            ),
        ],
        1,
    );
    assert_eq!(c1.status, Ok(()));
    assert_eq!(renews.get(), 1);

    // 2. Explicit static LAN IP (dhcp_acquired == false, ip != 10.0.2.15) is NOT overwritten.
    engine.attach_net(Box::new(DhcpTrackingNet {
        info: NetInfo {
            mac: [0x02, 0x52, 0x55, 0x53, 0x44, 0x01],
            ip: [192, 168, 1, 54],
            netmask: [255, 255, 255, 0],
            gateway: [192, 168, 1, 1],
            dns_server: [1, 1, 1, 1],
            rules: 0,
            anchors: 0,
            dhcp_acquired: false,
        },
        renews: Rc::clone(&renews),
    }));
    let c2 = net_call(
        &mut engine,
        ADMIN,
        "wifi_connect",
        vec![
            (String::from("ssid"), Value::Str(String::from("Home-5G"))),
            (
                String::from("passphrase"),
                Value::Str(String::from("correcthorsebattery")),
            ),
        ],
        2,
    );
    assert_eq!(c2.status, Ok(()));
    assert_eq!(renews.get(), 1);
}
