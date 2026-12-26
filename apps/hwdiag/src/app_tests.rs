// SPDX-License-Identifier: Apache-2.0
//! Unit tests for `/bin/hwdiag.elf` probing, USB report export, and Aurora Forge v5 rendering.

use super::*;

struct MockDiagBus {
    events: Vec<(u64, &'static str, &'static str)>,
    tones: u64,
    usb_mounted: bool,
    tpm_hw_present: bool,
    guest_kind: &'static str,
    virtio_mmio_exits: u64,
    tx_frames: u64,
    rx_frames: u64,
    vmresume_count: u64,
    virtio_mac: &'static str,
    exported_path: String,
    exported_body: String,
    use_legacy_summary_key: bool,
    last_dmesg_lines: Option<u64>,
    closed: bool,
    shell_accent: Option<&'static str>,
    ui_theme: Option<&'static str>,
}

impl HwDiagBus for MockDiagBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        let mut status = Ok(());
        let payload = match (req.service.as_str(), req.action.as_str()) {
            ("ui", "shell_config") => match self.shell_accent {
                Some(acc) => Value::Map(vec![(
                    String::from("accent"),
                    Value::Str(String::from(acc)),
                )]),
                None => Value::Null,
            },
            ("ui", "theme") => match self.ui_theme {
                Some(t) => Value::Map(vec![(String::from("theme"), Value::Str(String::from(t)))]),
                None => Value::Null,
            },
            ("ui", "open") => Value::Map(vec![(String::from("window_id"), Value::U64(8))]),
            ("ui", "info") => Value::Map(vec![
                (String::from("width"), Value::U64(1280)),
                (String::from("height"), Value::U64(800)),
                (String::from("gop"), Value::Bool(true)),
                (
                    String::from("backend"),
                    Value::Str(String::from("virtio-gpu")),
                ),
                (String::from("vsync_hz"), Value::U64(60)),
            ]),
            ("ui", "cursor") => Value::Map(vec![
                (String::from("devices"), Value::U64(2)),
                (String::from("events"), Value::U64(12)),
            ]),
            ("audio", "tone") => {
                self.tones += 1;
                Value::Map(vec![(String::from("tones"), Value::U64(self.tones))])
            }
            ("audio", "info") => Value::Map(vec![
                (String::from("streams"), Value::U64(2)),
                (String::from("sample_rate"), Value::U64(48_000)),
                (String::from("tones"), Value::U64(self.tones)),
            ]),
            ("net", "info") => Value::Map(vec![
                (String::from("ip"), Value::Str(String::from("10.0.2.15"))),
                (
                    String::from("mac"),
                    Value::Str(String::from("52:54:00:12:34:56")),
                ),
            ]),
            ("net", "wifi_status") => Value::Map(vec![
                (String::from("vtx_supported"), Value::Bool(true)),
                (String::from("vtd_enabled"), Value::Bool(true)),
                (String::from("vm_running"), Value::Bool(true)),
                (String::from("guest_exits"), Value::U64(12)),
                (
                    String::from("backend"),
                    Value::Str(String::from("vtx-driver-vm")),
                ),
                (String::from("connected"), Value::Bool(false)),
                (String::from("ssid"), Value::Str(String::new())),
                (
                    String::from("guest_kind"),
                    Value::Str(String::from(self.guest_kind)),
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
                    Value::Str(String::from(self.virtio_mac)),
                ),
            ]),
            ("vfs", "vault_status") => Value::Map(vec![
                (String::from("unlocked"), Value::Bool(false)),
                (String::from("exists"), Value::Bool(true)),
            ]),
            ("vfs", "write") => {
                if req.resource.starts_with("/mnt/usb/") && !self.usb_mounted {
                    status = Err(RBusError::NotFound);
                    Value::Null
                } else {
                    self.exported_path = req.resource.clone();
                    if let Some(Value::Str(s)) = req.arg("content") {
                        self.exported_body = s.clone();
                    } else if let Some(Value::Bytes(raw)) = req.arg("content") {
                        self.exported_body = String::from_utf8_lossy(raw).into_owned();
                    }
                    Value::Map(vec![(String::from("written"), Value::Bool(true))])
                }
            }
            ("sys", "hw_info") => {
                let key = if self.use_legacy_summary_key {
                    "summary"
                } else {
                    "hw_summary"
                };
                Value::Map(vec![(
                    String::from(key),
                    Value::Str(String::from("disk=nvme 512MiB\nnic=rtl8125")),
                )])
            }
            ("sys", "lspci") => Value::Map(vec![
                (String::from("count"), Value::U64(2)),
                (
                    String::from("text"),
                    Value::Str(String::from(
                        "00:00.0 8086:29c0 class=06:00:00 [Host Bridge] bar0=none@0x0(0) free\n\
                         00:04.0 144d:a808 class=01:08:02 [NVMe Controller] bar0=mem64@0xfe020000(16K) claimed\n",
                    )),
                ),
            ]),
            ("sys", "dmesg") => {
                self.last_dmesg_lines = req.arg("lines").and_then(Value::as_u64);
                Value::Map(vec![
                    (
                        String::from("text"),
                        Value::Str(String::from(
                            "[boot] RUSTIC SMP 4 CPUs online\n[pcie] enumerated 2 devices\n",
                        )),
                    ),
                    (String::from("bytes"), Value::U64(60)),
                    (String::from("lines"), Value::U64(2)),
                ])
            }
            ("sys", "power_info") => Value::Map(vec![
                (String::from("ac_online"), Value::Bool(true)),
                (String::from("battery_present"), Value::Bool(false)),
                (String::from("battery_pct"), Value::U64(100)),
                (String::from("temp_deci_c"), Value::U64(380)),
                (
                    String::from("pm_profile"),
                    Value::Str(String::from("Desktop")),
                ),
                (String::from("has_s5"), Value::Bool(true)),
                (String::from("ec_live"), Value::Bool(false)),
                (
                    String::from("nic_driver"),
                    Value::Str(String::from("usb-cdc-ecm")),
                ),
            ]),
            ("sys", "tpm_info") => Value::Map(vec![
                (
                    String::from("acpi_present"),
                    Value::Bool(self.tpm_hw_present),
                ),
                (String::from("hw_present"), Value::Bool(self.tpm_hw_present)),
                (
                    String::from("interface"),
                    Value::Str(String::from(if self.tpm_hw_present {
                        "crb"
                    } else {
                        "none"
                    })),
                ),
                (
                    String::from("vendor_id"),
                    Value::U64(if self.tpm_hw_present { 0x1014 } else { 0 }),
                ),
                (String::from("startup_ok"), Value::Bool(self.tpm_hw_present)),
                (String::from("pcr0_hw"), Value::Bool(self.tpm_hw_present)),
                (
                    String::from("pcr0_hex"),
                    Value::Str(String::from(
                        "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
                    )),
                ),
            ]),
            ("ui", "poll_event") => {
                if let Some((nid, act, arg)) = self.events.first().copied() {
                    self.events.remove(0);
                    Value::Map(vec![
                        (String::from("has_event"), Value::Bool(true)),
                        (String::from("node_id"), Value::U64(nid)),
                        (String::from("action"), Value::Str(String::from(act))),
                        (String::from("arg"), Value::Str(String::from(arg))),
                    ])
                } else {
                    Value::Map(vec![(String::from("has_event"), Value::Bool(false))])
                }
            }
            ("ui", "close") => {
                self.closed = true;
                Value::Null
            }
            _ => Value::Null,
        };
        Ok(CallResponse {
            status,
            new_version: None,
            payload,
            audit_seq: 1,
        })
    }

    fn clock_ticks(&self) -> u64 {
        500
    }

    fn sleep_briefly(&mut self) {}
}

#[test]
fn hwdiag_probes_all_subsystems_runs_selftest_and_exports_usb_report() {
    let mut bus = MockDiagBus {
        events: vec![
            (NODE_BTN_SELFTEST, "click", ""),
            (NODE_BTN_EXPORT_USB, "click", ""),
            (NODE_BTN_CLOSE, "click", ""),
        ],
        tones: 0,
        usb_mounted: true,
        tpm_hw_present: true,
        guest_kind: "linux-bzimage",
        virtio_mmio_exits: 42,
        tx_frames: 3,
        rx_frames: 5,
        vmresume_count: 18,
        virtio_mac: "52:54:00:79:01:02",
        exported_path: String::new(),
        exported_body: String::new(),
        use_legacy_summary_key: false,
        last_dmesg_lines: None,
        closed: false,
        shell_accent: None,
        ui_theme: None,
    };
    execute(&mut bus, &HwDiagConfig::default()).unwrap();
    assert_eq!(bus.tones, 1);
    assert!(bus.closed);
    assert_eq!(bus.exported_path, "/mnt/usb/rustic-hw-report.txt");
    assert_eq!(bus.last_dmesg_lines, Some(80));
    assert!(
        bus.exported_body
            .contains("Bare-Metal Hardware Diagnostic Report")
    );
    assert!(bus.exported_body.contains("usb-cdc-ecm"));
    assert!(bus.exported_body.contains("disk=nvme 512MiB"));
    assert!(
        bus.exported_body
            .contains("--- PCIe Bus Inventory (lspci) ---")
    );
    assert!(
        bus.exported_body
            .contains("00:04.0 144d:a808 class=01:08:02 [NVMe Controller]")
    );
    assert!(
        bus.exported_body
            .contains("--- Kernel Boot Log (dmesg) ---")
    );
    assert!(
        bus.exported_body
            .contains("[boot] RUSTIC SMP 4 CPUs online")
    );
    assert!(
        bus.exported_body.contains(
            "[OK] DriverVM: vtx-driver-vm [linux-bzimage] VT-x=1 VT-d=1 mmio=42 tx/rx=3/5"
        )
    );
    assert!(
        bus.exported_body
            .contains("[OK] TPM 2.0: crb vendor=0x1014")
    );

    // Legacy fallback: when `sys.hw_info` uses `summary` instead of `hw_summary`, export still succeeds.
    bus.use_legacy_summary_key = true;
    bus.exported_body.clear();
    let legacy_rep = probe_all(&mut bus, false);
    let _ = export_diagnostic_report(&mut bus, &legacy_rep);
    assert!(bus.exported_body.contains("disk=nvme 512MiB"));
    bus.use_legacy_summary_key = false;

    // Without USB mounted, export cleanly falls back to `/tmp/rustic-hw-report.txt`.
    bus.usb_mounted = false;
    bus.exported_path.clear();
    let rep = probe_all(&mut bus, false);
    assert_eq!(rep.passed_count, 9);
    assert!(rep.net_line.contains("usb-cdc-ecm"));
    assert_eq!(
        rep.wifi_line,
        "[OK] DriverVM: vtx-driver-vm [linux-bzimage] VT-x=1 VT-d=1 mmio=42 tx/rx=3/5"
    );
    assert!(rep.power_line.contains("AC 100%") && rep.power_line.contains("38.0C"));
    assert!(
        rep.tpm_line
            .contains("[OK] TPM 2.0: crb vendor=0x1014 startup=1 PCR0=abcdef012345...")
    );
    let (nodes, _) = build_scene(&rep, 600, 460);
    assert!(
        nodes
            .iter()
            .any(|n| n.get("id") == Some(&Value::U64(NODE_TPM)))
    );
    let msg = export_diagnostic_report(&mut bus, &rep);
    assert_eq!(bus.exported_path, "/tmp/rustic-hw-report.txt");
    assert!(msg.contains("/tmp/rustic-hw-report.txt"));

    // Honest degradation when no hardware/swtpm TPM 2.0 is attached and legacy DriverVM kind="none".
    bus.tpm_hw_present = false;
    bus.guest_kind = "none";
    let rep_no_tpm = probe_all(&mut bus, false);
    assert_eq!(rep_no_tpm.passed_count, 9);
    assert_eq!(
        rep_no_tpm.wifi_line,
        "[OK] DriverVM: vtx-driver-vm VT-x=1 VT-d=1 exits=12 Wi-Fi=ready"
    );
    assert!(
        rep_no_tpm
            .tpm_line
            .contains("[INFO] TPM 2.0: absent (no hw/swtpm) | SW boot-hash=abcdef012345...")
    );
}

#[test]
fn hwdiag_v5_theme_accent_sync_responsive_grid_and_cmd_budget() {
    use rustic_sdk::ui_kit::{AccentKind, ThemePalette};

    let mut bus = MockDiagBus {
        events: vec![
            (0, "resize", "320x240"),
            (NODE_BTN_REFRESH, "click", ""),
            (0, "resize", "1920x1080"),
            (NODE_BTN_CLOSE, "click", ""),
        ],
        tones: 0,
        usb_mounted: false,
        tpm_hw_present: true,
        guest_kind: "linux-bzimage",
        virtio_mmio_exits: 4,
        tx_frames: 1,
        rx_frames: 1,
        vmresume_count: 2,
        virtio_mac: "52:54:00:79:01:02",
        exported_path: String::new(),
        exported_body: String::new(),
        use_legacy_summary_key: false,
        last_dmesg_lines: None,
        closed: false,
        shell_accent: None,
        ui_theme: None,
    };
    let mut rep = probe_all(&mut bus, false);
    assert_eq!(rep.shell_theme, ShellThemeSnapshot::default());

    bus.shell_accent = Some("amethyst");
    bus.ui_theme = Some("light");
    let synced = probe_all(&mut bus, false);
    assert!(!synced.shell_theme.dark);
    assert_eq!(synced.shell_theme.accent, AccentKind::Amethyst);
    rep.set_shell_theme(synced.shell_theme);
    let light_pal = ThemePalette::for_theme(false, AccentKind::Amethyst);
    for (cw, ch) in [
        (320u64, 240u64),
        (360, 600),
        (600, 460),
        (1280, 800),
        (3840, 2160),
    ] {
        let (nodes, cmds) = build_scene(&rep, cw + 2, ch + 35);
        assert_eq!(nodes[0].get("w").and_then(Value::as_u64), Some(cw));
        assert_eq!(nodes[0].get("h").and_then(Value::as_u64), Some(ch));
        assert_eq!(
            cmds[0].get("color").and_then(Value::as_u64),
            Some(u64::from(light_pal.bg_window))
        );
        assert!(
            cmds.iter()
                .any(|c| c.get("kind").and_then(Value::as_str) == Some("icon"))
        );
        assert!(
            cmds.iter()
                .any(|c| c.get("kind").and_then(Value::as_str) == Some("rounded_rect"))
        );
        assert!(
            cmds.len() < 160,
            "hwdiag cmd count at {cw}x{ch} exceeded 160: {}",
            cmds.len()
        );
        // All 9 hardware subsystem semantic nodes + toolbar/footer actions present
        for req_id in [
            NODE_CPU,
            NODE_DISPLAY,
            NODE_INPUT,
            NODE_AUDIO,
            NODE_NET,
            NODE_STORAGE,
            NODE_POWER,
            NODE_WIFI,
            NODE_TPM,
            NODE_BTN_REFRESH,
            NODE_BTN_SELFTEST,
            NODE_BTN_EXPORT_USB,
            NODE_BTN_CLOSE,
        ] {
            assert!(
                nodes
                    .iter()
                    .any(|n| n.get("id") == Some(&Value::U64(req_id))),
                "missing semantic node {req_id} at {cw}x{ch}"
            );
        }
    }

    execute(&mut bus, &HwDiagConfig::default()).unwrap();
    assert_eq!(bus.tones, 0);
    assert!(bus.closed);
}
