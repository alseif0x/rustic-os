// SPDX-License-Identifier: Apache-2.0
//! Host unit tests for the RusticOS Live Installation Wizard event loop and state machine.

use super::*;
use alloc::collections::VecDeque;
use rustic_installer::install::InstallPlan;

struct MockWizardBus {
    events: VecDeque<(u64, &'static str, &'static str)>,
    queued_plan: Option<String>,
    power_requested: Option<String>,
    keymap_calls: Vec<String>,
    theme_calls: Vec<String>,
    status_polls: u64,
    net_dhcp_acquired: bool,
    wifi_agent_ready: bool,
    wifi_connected: bool,
    wifi_connected_ssid: String,
    dhcp_calls: u64,
}

impl MockWizardBus {
    fn new(events: Vec<(u64, &'static str, &'static str)>) -> Self {
        Self {
            events: events.into(),
            queued_plan: None,
            power_requested: None,
            keymap_calls: Vec::new(),
            theme_calls: Vec::new(),
            status_polls: 0,
            net_dhcp_acquired: true,
            wifi_agent_ready: true,
            wifi_connected: false,
            wifi_connected_ssid: String::new(),
            dhcp_calls: 0,
        }
    }
}

fn ok_resp(payload: Value) -> CallResponse {
    CallResponse {
        status: Ok(()),
        new_version: None,
        payload,
        audit_seq: 1,
    }
}

impl WizardBus for MockWizardBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        match (req.service.as_str(), req.action.as_str()) {
            ("ui", "open") => Ok(ok_resp(Value::Map(vec![(
                String::from("window_id"),
                Value::U64(1),
            )]))),
            ("ui", "set_scene") => {
                assert!(
                    matches!(req.arg("cmds"), Some(Value::List(v)) if !v.is_empty()),
                    "set_scene must pass non-empty `cmds` list"
                );
                Ok(ok_resp(Value::Null))
            }
            ("ui", "close") => Ok(ok_resp(Value::Null)),
            ("ui", "info") => Ok(ok_resp(Value::Map(vec![
                (String::from("width"), Value::U64(1280)),
                (String::from("height"), Value::U64(800)),
                (String::from("gop"), Value::Bool(true)),
            ]))),
            ("ui", "keymap") => {
                if let Some(l) = req.arg("layout").and_then(Value::as_str) {
                    self.keymap_calls.push(String::from(l));
                }
                Ok(ok_resp(Value::Null))
            }
            ("ui", "theme") => {
                if let Some(m) = req.arg("mode").and_then(Value::as_str) {
                    self.theme_calls.push(String::from(m));
                }
                Ok(ok_resp(Value::Null))
            }
            ("net", "info") => Ok(ok_resp(Value::Map(vec![
                (String::from("ip"), Value::Str(String::from("10.0.2.15"))),
                (
                    String::from("gateway"),
                    Value::Str(String::from("10.0.2.2")),
                ),
                (String::from("dns"), Value::Str(String::from("10.0.2.3"))),
                (String::from("dhcp"), Value::Bool(self.net_dhcp_acquired)),
            ]))),
            ("net", "dhcp") => {
                self.dhcp_calls += 1;
                Ok(ok_resp(Value::Map(vec![(
                    String::from("dhcp"),
                    Value::Bool(self.net_dhcp_acquired),
                )])))
            }
            ("net", "wifi_status") => Ok(ok_resp(Value::Map(vec![
                (String::from("vm_running"), Value::Bool(true)),
                (
                    String::from("dd_agent_ready"),
                    Value::Bool(self.wifi_agent_ready),
                ),
                (
                    String::from("pci_device"),
                    Value::Str(String::from("Intel CNVi AX211 (8086:51f0)")),
                ),
                (String::from("connected"), Value::Bool(self.wifi_connected)),
                (
                    String::from("ssid"),
                    Value::Str(self.wifi_connected_ssid.clone()),
                ),
                (
                    String::from("security"),
                    Value::Str(String::from("WPA3-SAE")),
                ),
                (String::from("rssi_dbm"), Value::Str(String::from("-49"))),
            ]))),
            ("net", "wifi_scan") => Ok(ok_resp(Value::Map(vec![(
                String::from("networks"),
                Value::List(vec![
                    Value::Map(vec![
                        (String::from("ssid"), Value::Str(String::from("Casa-5G"))),
                        (
                            String::from("bssid"),
                            Value::Str(String::from("aa:bb:cc:dd:ee:01")),
                        ),
                        (String::from("channel"), Value::U64(36)),
                        (String::from("rssi_dbm"), Value::Str(String::from("-49"))),
                        (
                            String::from("security"),
                            Value::Str(String::from("WPA3-SAE")),
                        ),
                    ]),
                    Value::Map(vec![
                        (String::from("ssid"), Value::Str(String::from("Oficina"))),
                        (
                            String::from("bssid"),
                            Value::Str(String::from("aa:bb:cc:dd:ee:02")),
                        ),
                        (String::from("channel"), Value::U64(6)),
                        (String::from("rssi_dbm"), Value::Str(String::from("-61"))),
                        (
                            String::from("security"),
                            Value::Str(String::from("WPA2-PSK")),
                        ),
                    ]),
                ]),
            )]))),
            ("net", "wifi_connect") => {
                let ssid = req.arg("ssid").and_then(Value::as_str).unwrap_or("");
                let pass = req.arg("passphrase").and_then(Value::as_str).unwrap_or("");
                if ssid.is_empty() || (!pass.is_empty() && pass.len() < 8) {
                    return Err(RBusError::Invalid);
                }
                self.wifi_connected = true;
                self.wifi_connected_ssid = String::from(ssid);
                self.net_dhcp_acquired = true;
                Ok(ok_resp(Value::Null))
            }
            ("net", "wifi_disconnect") => {
                self.wifi_connected = false;
                self.wifi_connected_ssid.clear();
                self.net_dhcp_acquired = false;
                Ok(ok_resp(Value::Null))
            }
            ("audio", "tone") => Ok(ok_resp(Value::Null)),
            ("sys", "hw_info") => Ok(ok_resp(Value::Map(vec![
                (
                    String::from("hw_summary"),
                    Value::Str(String::from(
                        "live=1\ndisks=ahci:524288:256,nvme:786432:384\nnet_drv=virtio-net-drv\naudio_drv=virtio-snd-drv\ninput_drv=virtio-input-drv\n",
                    )),
                ),
                (
                    String::from("install_state"),
                    Value::Str(String::from("idle")),
                ),
                (String::from("install_percent"), Value::U64(0)),
                (
                    String::from("install_message"),
                    Value::Str(String::from("Ready")),
                ),
            ]))),
            ("sys", "install_start") => {
                self.queued_plan = req.arg("plan").and_then(Value::as_str).map(String::from);
                Ok(ok_resp(Value::Null))
            }
            ("sys", "install_status") => {
                self.status_polls += 1;
                Ok(ok_resp(Value::Map(vec![
                    (String::from("state"), Value::Str(String::from("done"))),
                    (String::from("percent"), Value::U64(100)),
                    (String::from("message"), Value::Str(String::from("Done!"))),
                ])))
            }
            ("sys", "power") => {
                self.power_requested = req.arg("action").and_then(Value::as_str).map(String::from);
                Ok(ok_resp(Value::Null))
            }
            ("ui", "poll_event") => {
                if let Some((node_id, action, arg)) = self.events.pop_front() {
                    Ok(ok_resp(Value::Map(vec![
                        (String::from("has_event"), Value::Bool(true)),
                        (String::from("node_id"), Value::U64(node_id)),
                        (String::from("action"), Value::Str(String::from(action))),
                        (String::from("arg"), Value::Str(String::from(arg))),
                    ])))
                } else {
                    Ok(ok_resp(Value::Map(vec![(
                        String::from("has_event"),
                        Value::Bool(false),
                    )])))
                }
            }
            _ => Ok(ok_resp(Value::Null)),
        }
    }

    fn sleep_briefly(&mut self) {}
}

#[test]
fn full_seven_step_wizard_produces_exact_install_plan_and_power_action() {
    let mut bus = MockWizardBus::new(vec![
        (NODE_BTN_LANG_ES, "click", ""),
        (NODE_BTN_NEXT, "click", ""), // -> step 1 (keyboard/theme)
        (NODE_BTN_THEME_LIGHT, "click", ""),
        (NODE_BTN_NEXT, "click", ""),        // -> step 2 (timezone)
        (NODE_BTN_TZ_BASE + 1, "click", ""), // Europe/Madrid
        (NODE_BTN_NEXT, "click", ""),        // -> step 3 (network)
        (NODE_BTN_NET_PUBLIC, "click", ""),
        (NODE_BTN_NEXT, "click", ""), // -> step 4 (drivers/apps/AI)
        (NODE_BTN_AUDIO_TEST, "click", ""),
        (NODE_BTN_APP_WASM, "click", ""), // disable wasm-run
        (NODE_BTN_AI_RO, "click", ""),
        (NODE_BTN_NEXT, "click", ""), // -> step 5 (disk/account/vault)
        (NODE_BTN_DISK_BASE + 1, "click", ""), // choose NVMe (2nd disk)
        (NODE_INPUT_HOST, "set_value", "mi-pc-rustic"),
        (NODE_INPUT_USER, "set_value", "joe"),
        (NODE_INPUT_VAULT, "set_value", "secreto-123"),
        (NODE_BTN_NEXT, "click", ""), // -> step 6 (summary/install)
        (NODE_BTN_INSTALL, "click", ""),
    ]);
    let cfg = WizardConfig {
        max_idle_polls: 4,
        ..WizardConfig::default()
    };
    execute(&mut bus, &cfg).unwrap();

    let plan_raw = bus.queued_plan.expect("install_start must be called");
    let plan = InstallPlan::parse(&plan_raw);
    assert_eq!(plan.disk_driver, "nvme");
    assert_eq!(plan.lang, "es");
    assert_eq!(plan.keymap, "es");
    assert_eq!(plan.theme, "light");
    assert_eq!(plan.timezone, "Europe/Madrid");
    assert_eq!(plan.tz_offset_min, 60);
    assert_eq!(plan.net_profile, "public_dhcp");
    assert_eq!(plan.hostname, "mi-pc-rustic");
    assert_eq!(plan.username, "joe");
    assert_eq!(plan.profile, "custom");
    assert_eq!(plan.ai_policy, "readonly");
    assert_eq!(plan.vault_passphrase, "secreto-123");
    assert!(!plan.should_install_bin("wasm-run.elf"));
    assert!(plan.should_install_bin("browser-tab.elf"));
    assert!(bus.keymap_calls.contains(&String::from("es")));
    assert!(bus.theme_calls.contains(&String::from("light")));
    assert!(bus.status_polls >= 1);
    assert_eq!(plan.install_mode, "erase");
}

#[test]
fn vmd_flag_is_parsed_and_defaults_to_absent() {
    let mut state = WizardState::default();
    parse_hw_summary("live=1\ndisks=\nvmd=1\ntouchpad_err=5\n", &mut state);
    assert!(state.vmd_active && state.disks.is_empty());
    assert_eq!(state.touchpad_err, 5);
    parse_hw_summary("live=1\ndisks=\nvmd=0\n", &mut state);
    assert!(!state.vmd_active);
}

#[test]
fn dualboot_gpt_detection_auto_selects_and_toggles_install_mode() {
    let mut state = WizardState::default();
    parse_hw_summary(
        "live=1\n\
         disks=ahci:786432:384,nvme:524288:256\n\
         disk_gpt=ahci:1:1:2:190:Windows,nvme:0:0:0:256:Blank\n\
         net_drv=virtio-net-drv\n",
        &mut state,
    );
    assert_eq!(state.disks.len(), 2);
    assert!(state.disks[0].supports_dualboot());
    assert!(!state.disks[1].supports_dualboot());
    assert_eq!(state.install_mode, "dualboot");
    assert_eq!(state.build_install_plan().install_mode, "dualboot");

    // Switching to the blank NVMe disk falls back cleanly to erase mode.
    let mut bus = MockWizardBus::new(Vec::new());
    let (mut w, mut h) = (860, 560);
    handle_event(
        &mut bus,
        &mut state,
        NODE_BTN_DISK_BASE + 1,
        "click",
        "",
        &mut w,
        &mut h,
    );
    assert_eq!(state.install_mode, "erase");
    handle_event(
        &mut bus,
        &mut state,
        NODE_BTN_MODE_DUALBOOT,
        "click",
        "",
        &mut w,
        &mut h,
    );
    assert_eq!(state.install_mode, "erase");

    // Switching back to the Windows AHCI disk re-enables Dual-Boot cleanly.
    handle_event(
        &mut bus,
        &mut state,
        NODE_BTN_DISK_BASE,
        "click",
        "",
        &mut w,
        &mut h,
    );
    assert_eq!(state.install_mode, "dualboot");
    handle_event(
        &mut bus,
        &mut state,
        NODE_BTN_MODE_ERASE,
        "click",
        "",
        &mut w,
        &mut h,
    );
    assert_eq!(state.install_mode, "erase");
    handle_event(
        &mut bus,
        &mut state,
        NODE_BTN_MODE_DUALBOOT,
        "click",
        "",
        &mut w,
        &mut h,
    );
    assert_eq!(state.install_mode, "dualboot");
    let (nodes, cmds) = build_scene(&state, 860, 560);
    assert!(!nodes.is_empty() && !cmds.is_empty());
}

#[test]
fn account_step_requires_non_empty_password_before_proceeding_to_install() {
    let mut bus = MockWizardBus::new(Vec::new());
    let mut state = WizardState {
        step: 5,
        lang: Lang::En,
        ..WizardState::default()
    };
    let (mut w, mut h) = (860, 560);

    // Blank password blocks Next from Step 5 -> Step 6.
    handle_event(
        &mut bus,
        &mut state,
        NODE_BTN_NEXT,
        "click",
        "",
        &mut w,
        &mut h,
    );
    assert_eq!(state.step, 5);
    assert_eq!(state.focused_input, NODE_INPUT_VAULT);
    assert!(state.status_line.contains("Password required"));

    // Whitespace-only password also blocks Next and direct Install.
    handle_event(
        &mut bus,
        &mut state,
        NODE_INPUT_VAULT,
        "set_value",
        "   ",
        &mut w,
        &mut h,
    );
    handle_event(
        &mut bus,
        &mut state,
        NODE_BTN_NEXT,
        "click",
        "",
        &mut w,
        &mut h,
    );
    assert_eq!(state.step, 5);
    handle_event(
        &mut bus,
        &mut state,
        NODE_BTN_INSTALL,
        "click",
        "",
        &mut w,
        &mut h,
    );
    assert!(bus.queued_plan.is_none());
    assert_eq!(state.step, 5);

    // Non-empty password unlocks Step 6 and permits install_start.
    handle_event(
        &mut bus,
        &mut state,
        NODE_INPUT_VAULT,
        "set_value",
        "secret123",
        &mut w,
        &mut h,
    );
    handle_event(
        &mut bus,
        &mut state,
        NODE_BTN_NEXT,
        "click",
        "",
        &mut w,
        &mut h,
    );
    assert_eq!(state.step, 6);
    handle_event(
        &mut bus,
        &mut state,
        NODE_BTN_INSTALL,
        "click",
        "",
        &mut w,
        &mut h,
    );
    let plan = InstallPlan::parse(bus.queued_plan.as_deref().expect("install plan queued"));
    assert_eq!(plan.vault_passphrase, "secret123");
}

#[test]
fn vmd_driver_domain_disk_is_parsed_and_selected() {
    let mut state = WizardState::default();
    parse_hw_summary(
        "live=1\n\
         disks=driver-vm:1048576:512\n\
         disk_gpt=driver-vm:1:1:3:256000:Windows\n\
         vmd=1\n",
        &mut state,
    );
    assert!(state.vmd_active);
    assert_eq!(state.disks.len(), 1);
    assert_eq!(state.selected_disk, 0);
    let disk = &state.disks[0];
    assert!(is_vmd_driver_domain_disk(disk));
    assert_eq!(disk.sectors, 1_048_576);
    assert_eq!(disk.mib, 512);
    assert!(disk.has_gpt && disk.has_esp);
    assert_eq!(disk.part_count, 3);
    assert_eq!(disk.free_mib, 256_000);
    assert_eq!(disk.os_label, "Windows");
    assert_eq!(
        disk_display_name(disk, Lang::Es),
        "NVMe / RAID (Intel VMD Driver-Domain)"
    );
    assert_eq!(
        disk_display_name(disk, Lang::En),
        "NVMe / RAID (Intel VMD Driver-Domain)"
    );
    assert_eq!(state.install_mode, "dualboot");
    let plan = state.build_install_plan();
    assert_eq!(plan.disk_driver, "driver-vm");
    assert_eq!(plan.install_mode, "dualboot");
}

#[test]
fn step4_honest_dhcp_fallback_and_wifi_scan_connect_disconnect_flow() {
    let mut bus = MockWizardBus::new(Vec::new());
    bus.net_dhcp_acquired = false;
    let mut state = WizardState {
        step: 3,
        lang: Lang::Es,
        net_drv: String::from("driver-vm-srv"),
        ..WizardState::default()
    };
    let (mut w, mut h) = (860, 560);

    // With dhcp=false and 10.0.2.15 internal fallback, installer must NEVER claim "Online".
    refresh_net_status(&mut bus, &mut state);
    assert!(!state.net_online);
    assert!(!state.net_status.contains("Online"));
    assert!(!state.net_status.contains("10.0.2.15"));
    assert!(state.net_status.contains("Sin conexion"));

    // Scan Wi-Fi -> select row 0 ("Casa-5G") -> type passphrase -> Connect -> clears password & triggers DHCP.
    handle_event(
        &mut bus,
        &mut state,
        NODE_BTN_WIFI_SCAN,
        "click",
        "",
        &mut w,
        &mut h,
    );
    assert_eq!(state.wifi_aps.len(), 2);
    handle_event(
        &mut bus,
        &mut state,
        NODE_WIFI_ROW_BASE,
        "click",
        "",
        &mut w,
        &mut h,
    );
    assert_eq!(state.wifi_ssid_input, "Casa-5G");
    assert_eq!(state.focused_input, NODE_INPUT_WIFI_PASS);
    handle_event(
        &mut bus,
        &mut state,
        NODE_INPUT_WIFI_PASS,
        "set_value",
        "mi-clave-wifi",
        &mut w,
        &mut h,
    );
    handle_event(
        &mut bus,
        &mut state,
        NODE_BTN_WIFI_CONNECT,
        "click",
        "",
        &mut w,
        &mut h,
    );
    assert!(state.wifi_connected && state.net_online);
    assert_eq!(state.wifi_ssid, "Casa-5G");
    assert!(state.wifi_pass_input.is_empty());
    assert_eq!(bus.dhcp_calls, 1);
    assert!(state.net_status.contains("Wi-Fi: Casa-5G"));

    // Disconnect clears online status honestly; Offline tab sets net_profile="offline".
    handle_event(
        &mut bus,
        &mut state,
        NODE_BTN_WIFI_DISCONNECT,
        "click",
        "",
        &mut w,
        &mut h,
    );
    assert!(!state.wifi_connected && !state.net_online);
    handle_event(
        &mut bus,
        &mut state,
        NODE_BTN_NET_OFFLINE,
        "click",
        "",
        &mut w,
        &mut h,
    );
    assert_eq!(state.net_tab, NetTab::Offline);
    assert_eq!(state.net_profile, "offline");
    handle_event(
        &mut bus,
        &mut state,
        NODE_BTN_NET_TAB_WIFI,
        "click",
        "",
        &mut w,
        &mut h,
    );
    assert_eq!(state.net_tab, NetTab::Wifi);
    assert_eq!(state.net_profile, "public_dhcp");
}

#[test]
fn install_progress_polls_and_redraws_without_requiring_window_events() {
    let mut bus = MockWizardBus::new(Vec::new());
    let mut state = WizardState {
        step: 6,
        install_state: String::from("running"),
        install_percent: 30,
        install_message: String::from("[3/5] Formatting..."),
        ..WizardState::default()
    };
    assert!(poll_install_progress(&mut bus, &mut state));
    assert_eq!(state.install_state, "done");
    assert_eq!(state.install_percent, 100);
    assert_eq!(state.install_message, "Done!");
    // Identical subsequent poll returns false (no redundant redraw).
    assert!(!poll_install_progress(&mut bus, &mut state));
}
