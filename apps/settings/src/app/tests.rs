// SPDX-License-Identifier: Apache-2.0
//! Host unit tests for RusticOS Settings.

use super::*;

struct MockSettingsBus {
    keymap: String,
    theme: String,
    timezone: String,
    volume: u64,
    tones: u64,
    vault_unlocked: bool,
    passwd_updated: bool,
    users: Vec<(String, String)>,
    net_profile: String,
    net_rules: Vec<String>,
    ssh_available: bool,
    ssh_enabled: bool,
    ssh_running: bool,
    ssh_port: u64,
    ssh_keys: u64,
    ssh_fp: String,
    wifi_connected: bool,
    wifi_ssid: String,
    wifi_restart_count: u64,
    wifi_flr_ok: bool,
    wifi_restart_calls: u64,
    bt_enabled: bool,
    bt_backend: String,
    bt_controller_addr: String,
    bt_audio_profile: String,
    bt_paired_addr: String,
    bt_paired_name: String,
    bt_devices: Vec<(String, String, String, String)>,
    bt_hci_cmds: u64,
    bt_hci_events: u64,
    display_w: u64,
    display_h: u64,
    shell_accent: String,
    shell_wallpaper: String,
    shell_layout: String,
    shell_topbar: String,
    shell_controls: String,
    shell_config_calls: u64,
    ejected_usb: bool,
    logged_out: bool,
    events: Vec<(u64, &'static str, &'static str)>,
    closed: bool,
}

impl Default for MockSettingsBus {
    fn default() -> Self {
        Self {
            keymap: String::from("us"),
            theme: String::from("dark"),
            timezone: String::from("UTC"),
            volume: 80,
            tones: 0,
            vault_unlocked: true,
            passwd_updated: false,
            users: vec![(String::from("joe"), String::from("admin"))],
            net_profile: String::from("offline"),
            net_rules: Vec::new(),
            ssh_available: true,
            ssh_enabled: false,
            ssh_running: false,
            ssh_port: 22,
            ssh_keys: 1,
            ssh_fp: String::from("SHA256:rusticSshTest"),
            wifi_connected: false,
            wifi_ssid: String::new(),
            wifi_restart_count: 0,
            wifi_flr_ok: true,
            wifi_restart_calls: 0,
            bt_enabled: true,
            bt_backend: String::from("hci-virtio-bt"),
            bt_controller_addr: String::from("02:52:55:53:42:54"),
            bt_audio_profile: String::from("standby"),
            bt_paired_addr: String::new(),
            bt_paired_name: String::new(),
            bt_devices: vec![(
                String::from("AA:BB:CC:DD:EE:01"),
                String::from("RusticPods Pro"),
                String::from("-48"),
                String::from("audio-headset"),
            )],
            bt_hci_cmds: 4,
            bt_hci_events: 6,
            display_w: 1024,
            display_h: 768,
            shell_accent: String::from("ember"),
            shell_wallpaper: String::from("ember"),
            shell_layout: String::from("dock"),
            shell_topbar: String::from("adaptive"),
            shell_controls: String::from("right"),
            shell_config_calls: 0,
            ejected_usb: false,
            logged_out: false,
            events: Vec::new(),
            closed: false,
        }
    }
}

impl MockSettingsBus {
    fn bt_status_payload(&self) -> Value {
        Value::Map(vec![
            (String::from("enabled"), Value::Bool(self.bt_enabled)),
            (String::from("backend"), Value::Str(self.bt_backend.clone())),
            (
                String::from("controller_addr"),
                Value::Str(self.bt_controller_addr.clone()),
            ),
            (
                String::from("audio_profile"),
                Value::Str(self.bt_audio_profile.clone()),
            ),
            (
                String::from("paired_addr"),
                Value::Str(self.bt_paired_addr.clone()),
            ),
            (
                String::from("paired_name"),
                Value::Str(self.bt_paired_name.clone()),
            ),
            (
                String::from("devices_count"),
                Value::U64(self.bt_devices.len() as u64),
            ),
            (String::from("hci_cmds"), Value::U64(self.bt_hci_cmds)),
            (String::from("hci_events"), Value::U64(self.bt_hci_events)),
        ])
    }
}

impl SettingsBus for MockSettingsBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
        let payload = match (req.service.as_str(), req.action.as_str()) {
            ("ui", "open") => Value::Map(vec![(String::from("window_id"), Value::U64(5))]),
            ("ui", "keymap") => {
                if let Some(l) = req.arg("layout").and_then(Value::as_str) {
                    self.keymap = String::from(l);
                }
                Value::Map(vec![(
                    String::from("keymap"),
                    Value::Str(self.keymap.clone()),
                )])
            }
            ("ui", "theme") => {
                if let Some(m) = req.arg("mode").and_then(Value::as_str) {
                    self.theme = String::from(m);
                }
                Value::Map(vec![(
                    String::from("theme"),
                    Value::Str(self.theme.clone()),
                )])
            }
            ("ui", "shell_config") => Value::Map(vec![
                (
                    String::from("accent"),
                    Value::Str(self.shell_accent.clone()),
                ),
                (
                    String::from("wallpaper"),
                    Value::Str(self.shell_wallpaper.clone()),
                ),
                (
                    String::from("layout"),
                    Value::Str(self.shell_layout.clone()),
                ),
                (
                    String::from("topbar"),
                    Value::Str(self.shell_topbar.clone()),
                ),
                (
                    String::from("controls"),
                    Value::Str(self.shell_controls.clone()),
                ),
            ]),
            ("ui", "set_shell_config") => {
                self.shell_config_calls += 1;
                if let Some(a) = req.arg("accent").and_then(Value::as_str) {
                    self.shell_accent = String::from(a);
                }
                if let Some(wp) = req.arg("wallpaper").and_then(Value::as_str) {
                    self.shell_wallpaper = String::from(wp);
                }
                if let Some(l) = req.arg("layout").and_then(Value::as_str) {
                    self.shell_layout = String::from(l);
                }
                if let Some(tb) = req.arg("topbar").and_then(Value::as_str) {
                    self.shell_topbar = String::from(tb);
                }
                if let Some(c) = req.arg("controls").and_then(Value::as_str) {
                    self.shell_controls = String::from(c);
                }
                if let Some(t) = req.arg("theme").and_then(Value::as_str) {
                    self.theme = String::from(t);
                }
                Value::Map(vec![
                    (
                        String::from("accent"),
                        Value::Str(self.shell_accent.clone()),
                    ),
                    (
                        String::from("wallpaper"),
                        Value::Str(self.shell_wallpaper.clone()),
                    ),
                    (
                        String::from("layout"),
                        Value::Str(self.shell_layout.clone()),
                    ),
                    (
                        String::from("topbar"),
                        Value::Str(self.shell_topbar.clone()),
                    ),
                    (
                        String::from("controls"),
                        Value::Str(self.shell_controls.clone()),
                    ),
                ])
            }
            ("ui", "info") => Value::Map(vec![
                (String::from("width"), Value::U64(self.display_w)),
                (String::from("height"), Value::U64(self.display_h)),
                (
                    String::from("backend"),
                    Value::Str(String::from("virtio-gpu")),
                ),
                (String::from("virgl"), Value::Bool(false)),
                (String::from("vsync_hz"), Value::U64(60)),
            ]),
            ("ui", "set_display_mode") => {
                self.display_w = req.arg("width").and_then(Value::as_u64).unwrap_or(1280);
                self.display_h = req.arg("height").and_then(Value::as_u64).unwrap_or(800);
                Value::Map(vec![
                    (String::from("width"), Value::U64(self.display_w)),
                    (String::from("height"), Value::U64(self.display_h)),
                    (String::from("blits"), Value::U64(2)),
                ])
            }
            ("session", "status") => Value::Map(vec![
                (String::from("theme"), Value::Str(self.theme.clone())),
                (String::from("timezone"), Value::Str(self.timezone.clone())),
                (String::from("user"), Value::Str(String::from("joe"))),
                (String::from("role"), Value::Str(String::from("admin"))),
                (String::from("is_admin"), Value::Bool(true)),
                (String::from("home"), Value::Str(String::from("/home/joe"))),
                (String::from("usb_mounted"), Value::Bool(!self.ejected_usb)),
            ]),
            ("session", "users") => Value::Map(vec![
                (String::from("count"), Value::U64(self.users.len() as u64)),
                (String::from("active_user"), Value::Str(String::from("joe"))),
                (
                    String::from("users"),
                    Value::List(
                        self.users
                            .iter()
                            .map(|(u, r)| {
                                Value::Map(vec![
                                    (String::from("username"), Value::Str(u.clone())),
                                    (String::from("role"), Value::Str(r.clone())),
                                    (String::from("home"), Value::Str(format!("/home/{u}"))),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ]),
            ("session", "create_user") => {
                let u = req
                    .arg("username")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .into();
                let r = req
                    .arg("role")
                    .and_then(Value::as_str)
                    .unwrap_or("standard")
                    .into();
                self.users.push((u, r));
                Value::Map(vec![(String::from("created"), Value::Bool(true))])
            }
            ("session", "delete_user") => {
                if let Some(u) = req.arg("username").and_then(Value::as_str) {
                    self.users.retain(|(name, _)| name != u);
                }
                Value::Map(vec![(String::from("deleted"), Value::Bool(true))])
            }
            ("session", "logout") => {
                self.logged_out = true;
                Value::Map(vec![(String::from("locked"), Value::Bool(true))])
            }
            ("session", "set_password") => {
                self.passwd_updated = true;
                Value::Map(vec![(String::from("updated"), Value::Bool(true))])
            }
            ("sys", "eject_usb") => {
                self.ejected_usb = true;
                Value::Map(vec![(String::from("accepted"), Value::Bool(true))])
            }
            ("sys", "set_timezone") => {
                if let Some(tz) = req.arg("timezone").and_then(Value::as_str) {
                    self.timezone = String::from(tz);
                }
                Value::Map(vec![(
                    String::from("timezone"),
                    Value::Str(self.timezone.clone()),
                )])
            }
            ("audio", "info") => Value::Map(vec![
                (String::from("volume"), Value::U64(self.volume)),
                (String::from("tones"), Value::U64(self.tones)),
            ]),
            ("audio", "volume") => {
                if let Some(v) = req.arg("level").and_then(Value::as_u64) {
                    self.volume = v;
                }
                Value::Map(vec![(String::from("volume"), Value::U64(self.volume))])
            }
            ("audio", "tone") => {
                self.tones += 1;
                Value::Map(vec![(String::from("tones"), Value::U64(self.tones))])
            }
            ("vfs", "vault_status") => Value::Map(vec![(
                String::from("unlocked"),
                Value::Bool(self.vault_unlocked),
            )]),
            ("vfs", "vault_unlock") => {
                self.vault_unlocked = true;
                Value::Map(vec![(String::from("unlocked"), Value::Bool(true))])
            }
            ("vfs", "vault_lock") => {
                self.vault_unlocked = false;
                Value::Map(vec![(String::from("unlocked"), Value::Bool(false))])
            }
            ("net", "info") => Value::Map(vec![
                (String::from("ip"), Value::Str(String::from("10.0.2.15"))),
                (
                    String::from("netmask"),
                    Value::Str(String::from("255.255.255.0")),
                ),
                (
                    String::from("gateway"),
                    Value::Str(String::from("10.0.2.2")),
                ),
                (String::from("dns"), Value::Str(String::from("10.0.2.3"))),
                (
                    String::from("mac"),
                    Value::Str(String::from("52:54:00:aa:bb:28")),
                ),
                (String::from("dhcp"), Value::Bool(true)),
                (String::from("ntp_synced"), Value::Bool(false)),
                (
                    String::from("profile"),
                    Value::Str(self.net_profile.clone()),
                ),
                (String::from("anchors"), Value::U64(1)),
            ]),
            ("net", "set_static") => Value::Map(vec![
                (String::from("mode"), Value::Str(String::from("static"))),
                (String::from("dhcp"), Value::Bool(false)),
            ]),
            ("net", "dhcp") => Value::Map(vec![
                (String::from("mode"), Value::Str(String::from("dhcp"))),
                (String::from("dhcp"), Value::Bool(true)),
            ]),
            ("net", "ntp") => Value::Map(vec![
                (String::from("unix_secs"), Value::U64(1_780_272_000)),
                (String::from("synced"), Value::Bool(true)),
            ]),
            ("net", "list_egress") => Value::Map(vec![
                (
                    String::from("profile"),
                    Value::Str(self.net_profile.clone()),
                ),
                (
                    String::from("rules"),
                    Value::List(
                        self.net_rules
                            .iter()
                            .map(|r| Value::Str(r.clone()))
                            .collect(),
                    ),
                ),
                (String::from("dns_cache_entries"), Value::U64(1)),
                (String::from("dns_cache_hits"), Value::U64(2)),
            ]),
            ("net", "set_profile") => {
                let p = req
                    .arg("profile")
                    .and_then(Value::as_str)
                    .unwrap_or("offline");
                self.net_profile = String::from(p);
                self.net_rules.clear();
                if p == "strict" || p == "public_web" {
                    self.net_rules.push(String::from("udp 10.0.2.3:53"));
                }
                if p == "public_web" {
                    self.net_rules.push(String::from("https *:443"));
                }
                Value::Map(vec![(
                    String::from("profile"),
                    Value::Str(self.net_profile.clone()),
                )])
            }
            ("net", "allow_egress") => {
                let proto = req
                    .arg("protocol")
                    .and_then(Value::as_str)
                    .unwrap_or("https");
                let port = req.arg("port").and_then(Value::as_u64).unwrap_or(443);
                let target = req
                    .arg("host")
                    .or_else(|| req.arg("ip"))
                    .and_then(Value::as_str)
                    .unwrap_or("*");
                self.net_rules.push(format!("{proto} {target}:{port}"));
                Value::Map(vec![(String::from("allowed"), Value::Bool(true))])
            }
            ("net", "clear_egress") => {
                self.net_rules.clear();
                self.net_profile = String::from("offline");
                Value::Map(vec![(String::from("cleared"), Value::Bool(true))])
            }
            ("net", "remove_egress") => {
                let idx = req.arg("index").and_then(Value::as_u64).unwrap_or(0) as usize;
                if idx < self.net_rules.len() {
                    self.net_rules.remove(idx);
                }
                Value::Map(vec![(String::from("removed"), Value::Bool(true))])
            }
            ("ssh", "status") => {
                if !self.ssh_available {
                    return Ok(CallResponse {
                        status: Err(RBusError::Unsupported),
                        new_version: None,
                        payload: Value::Map(vec![(
                            String::from("error"),
                            Value::Str(String::from("ssh_unavailable")),
                        )]),
                        audit_seq: 1,
                    });
                }
                Value::Map(vec![
                    (String::from("enabled"), Value::Bool(self.ssh_enabled)),
                    (String::from("running"), Value::Bool(self.ssh_running)),
                    (String::from("port"), Value::U64(self.ssh_port)),
                    (
                        String::from("pid"),
                        Value::U64(if self.ssh_running { 42 } else { 0 }),
                    ),
                    (
                        String::from("host_fingerprint"),
                        Value::Str(self.ssh_fp.clone()),
                    ),
                    (
                        String::from("authorized_keys_count"),
                        Value::U64(self.ssh_keys),
                    ),
                    (String::from("active_sessions"), Value::U64(0)),
                    (String::from("total_logins"), Value::U64(0)),
                    (String::from("failed_auths"), Value::U64(0)),
                ])
            }
            ("ssh", "enable") => {
                if !self.ssh_available {
                    return Ok(CallResponse {
                        status: Err(RBusError::Denied),
                        new_version: None,
                        payload: Value::Map(vec![(
                            String::from("error"),
                            Value::Str(String::from("ssh_denied")),
                        )]),
                        audit_seq: 1,
                    });
                }
                self.ssh_port = req.arg("port").and_then(Value::as_u64).unwrap_or(22);
                self.ssh_enabled = true;
                self.ssh_running = true;
                Value::Map(vec![
                    (String::from("enabled"), Value::Bool(true)),
                    (String::from("port"), Value::U64(self.ssh_port)),
                    (
                        String::from("action"),
                        Value::Str(format!("start:{}", self.ssh_port)),
                    ),
                ])
            }
            ("ssh", "disable") => {
                if !self.ssh_available {
                    return Ok(CallResponse {
                        status: Err(RBusError::Denied),
                        new_version: None,
                        payload: Value::Map(vec![(
                            String::from("error"),
                            Value::Str(String::from("ssh_denied")),
                        )]),
                        audit_seq: 1,
                    });
                }
                self.ssh_enabled = false;
                self.ssh_running = false;
                Value::Map(vec![
                    (String::from("enabled"), Value::Bool(false)),
                    (String::from("port"), Value::U64(self.ssh_port)),
                    (String::from("action"), Value::Str(String::from("stop"))),
                ])
            }
            ("ui", "poll_event") => {
                if let Some((node_id, action, arg)) = self.events.first().copied() {
                    self.events.remove(0);
                    Value::Map(vec![
                        (String::from("has_event"), Value::Bool(true)),
                        (String::from("node_id"), Value::U64(node_id)),
                        (String::from("action"), Value::Str(String::from(action))),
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
            ("net", "wifi_status") => Value::Map(vec![
                (String::from("vtx_supported"), Value::Bool(true)),
                (String::from("ept_supported"), Value::Bool(true)),
                (String::from("vtd_enabled"), Value::Bool(true)),
                (String::from("vm_running"), Value::Bool(true)),
                (String::from("bt_enabled"), Value::Bool(true)),
                (String::from("guest_exits"), Value::U64(12)),
                (
                    String::from("backend"),
                    Value::Str(String::from("vtx-driver-vm")),
                ),
                (String::from("pci_device"), Value::Str(String::from("none"))),
                (
                    String::from("guest_log"),
                    Value::Str(String::from("DRVVM:OK")),
                ),
                (String::from("connected"), Value::Bool(self.wifi_connected)),
                (String::from("ssid"), Value::Str(self.wifi_ssid.clone())),
                (
                    String::from("security"),
                    Value::Str(String::from("WPA3-SAE")),
                ),
                (String::from("rssi_dbm"), Value::Str(String::from("-42"))),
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
                (String::from("dd_agent_ready"), Value::Bool(true)),
                (
                    String::from("dd_kernel_ver"),
                    Value::Str(String::from("6.12.24-rusticos")),
                ),
                (String::from("l2_bridged_tx"), Value::U64(120)),
                (String::from("l2_bridged_rx"), Value::U64(340)),
                (
                    String::from("restart_count"),
                    Value::U64(self.wifi_restart_count),
                ),
                (String::from("net_kind"), Value::Str(String::from("wifi"))),
            ]),
            ("net", "wifi_restart") => {
                self.wifi_restart_calls += 1;
                self.wifi_restart_count += 1;
                Value::Map(vec![
                    (
                        String::from("restart_count"),
                        Value::U64(self.wifi_restart_count),
                    ),
                    (String::from("flr_performed"), Value::Bool(self.wifi_flr_ok)),
                ])
            }
            ("net", "wifi_scan") | ("net", "wifi_scan_start") => Value::Map(vec![
                (String::from("vm_running"), Value::Bool(true)),
                (String::from("running"), Value::Bool(false)),
                (String::from("done"), Value::Bool(true)),
                (String::from("count"), Value::U64(1)),
                (
                    String::from("networks"),
                    Value::List(vec![Value::Map(vec![
                        (
                            String::from("ssid"),
                            Value::Str(String::from("RusticOS-VTx-Bridge")),
                        ),
                        (
                            String::from("bssid"),
                            Value::Str(String::from("02:52:55:53:56:01")),
                        ),
                        (String::from("channel"), Value::U64(44)),
                        (String::from("rssi_dbm"), Value::Str(String::from("-42"))),
                        (
                            String::from("security"),
                            Value::Str(String::from("WPA3-SAE")),
                        ),
                    ])]),
                ),
            ]),
            ("net", "wifi_connect") | ("net", "wifi_connect_start") => {
                self.wifi_connected = true;
                self.wifi_ssid = req
                    .arg("ssid")
                    .and_then(Value::as_str)
                    .map(String::from)
                    .unwrap_or_default();
                Value::Map(vec![
                    (String::from("connected"), Value::Bool(true)),
                    (String::from("stage"), Value::Str(String::from("connected"))),
                    (String::from("progress_pct"), Value::U64(100)),
                ])
            }
            ("net", "wifi_disconnect") => {
                self.wifi_connected = false;
                self.wifi_ssid.clear();
                Value::Map(vec![(String::from("connected"), Value::Bool(false))])
            }
            ("net", "bt_status") => self.bt_status_payload(),
            ("net", "bt_scan") | ("net", "bt_scan_start") => {
                self.bt_hci_cmds += 1;
                self.bt_hci_events += 1;
                Value::Map(vec![
                    (String::from("enabled"), Value::Bool(self.bt_enabled)),
                    (String::from("backend"), Value::Str(self.bt_backend.clone())),
                    (String::from("running"), Value::Bool(false)),
                    (String::from("done"), Value::Bool(true)),
                    (
                        String::from("count"),
                        Value::U64(self.bt_devices.len() as u64),
                    ),
                    (
                        String::from("devices"),
                        Value::List(
                            self.bt_devices
                                .iter()
                                .map(|(addr, name, rssi, class)| {
                                    Value::Map(vec![
                                        (String::from("addr"), Value::Str(addr.clone())),
                                        (String::from("name"), Value::Str(name.clone())),
                                        (String::from("rssi_dbm"), Value::Str(rssi.clone())),
                                        (String::from("class"), Value::Str(class.clone())),
                                        (
                                            String::from("paired"),
                                            Value::Bool(self.bt_paired_addr == *addr),
                                        ),
                                    ])
                                })
                                .collect(),
                        ),
                    ),
                ])
            }
            ("net", "bt_pair") => {
                if !self.bt_enabled && self.bt_devices.is_empty() {
                    return Ok(CallResponse {
                        status: Err(RBusError::Unsupported),
                        new_version: None,
                        payload: Value::Map(vec![(
                            String::from("error"),
                            Value::Str(String::from("bt_controller_inactive")),
                        )]),
                        audit_seq: 1,
                    });
                }
                let addr = req.arg("addr").and_then(Value::as_str).unwrap_or("").into();
                let name = req
                    .arg("name")
                    .and_then(Value::as_str)
                    .map(String::from)
                    .or_else(|| {
                        self.bt_devices
                            .iter()
                            .find(|(a, _, _, _)| *a == addr)
                            .map(|(_, n, _, _)| n.clone())
                    })
                    .unwrap_or_else(|| String::from("BT-Audio"));
                self.bt_hci_cmds += 1;
                self.bt_hci_events += 1;
                self.bt_paired_addr = addr;
                self.bt_paired_name = name;
                self.bt_audio_profile = String::from("a2dp-sbc");
                self.bt_status_payload()
            }
            ("net", "bt_disconnect") => {
                self.bt_hci_cmds += 1;
                self.bt_hci_events += 1;
                self.bt_paired_addr.clear();
                self.bt_paired_name.clear();
                self.bt_audio_profile = String::from("standby");
                self.bt_status_payload()
            }
            _ => Value::Null,
        };
        Ok(CallResponse {
            status: Ok(()),
            new_version: None,
            payload,
            audit_seq: 1,
        })
    }

    fn sleep_briefly(&mut self) {}
}

#[test]
fn settings_switches_keymap_theme_timezone_audio_vault_and_password() {
    let mut bus = MockSettingsBus {
        vault_unlocked: false,
        events: vec![
            (NODE_BTN_ES, "click", ""),
            (NODE_BTN_THEME_LIGHT, "click", ""),
            (NODE_BTN_DISP_1920, "click", ""),
            (NODE_BTN_TZ_TOKYO, "click", ""),
            (NODE_BTN_VOL_UP, "click", ""),
            (NODE_BTN_TONE, "click", ""),
            (NODE_VAULT_INPUT, "set_value", "secret-pass"),
            (NODE_BTN_VAULT_UNLOCK, "click", ""),
            (NODE_OLD_PASS_INPUT, "set_value", "old123"),
            (NODE_NEW_PASS_INPUT, "set_value", "new456"),
            (NODE_BTN_PASSWD, "click", ""),
            (NODE_BTN_CLOSE, "click", ""),
        ],
        ..MockSettingsBus::default()
    };
    execute(&mut bus, &SettingsConfig::default()).unwrap();
    assert_eq!(bus.keymap, "es");
    assert_eq!(bus.theme, "light");
    assert_eq!((bus.display_w, bus.display_h), (1920, 1080));
    assert_eq!(bus.timezone, "Asia/Tokyo");
    assert_eq!(bus.volume, 90);
    assert_eq!(bus.tones, 1);
    assert!(bus.vault_unlocked);
    assert!(bus.passwd_updated);
    assert!(bus.closed);
}

#[test]
fn settings_users_tab_creates_deletes_ejects_usb_and_switches_user() {
    let mut bus = MockSettingsBus {
        events: vec![
            (NODE_TAB_USERS, "click", ""),
            (NODE_NEW_USER_INPUT, "set_value", "alice"),
            (NODE_NEW_USER_PASS_INPUT, "set_value", "AlicePass#26"),
            (NODE_BTN_CREATE_USER, "click", ""),
            (NODE_BTN_EJECT_USB, "click", ""),
            (NODE_BTN_DELETE_USER, "click", ""),
            (NODE_BTN_LOGOUT, "click", ""),
        ],
        ..MockSettingsBus::default()
    };
    execute(&mut bus, &SettingsConfig::default()).unwrap();
    assert_eq!(bus.users.len(), 1);
    assert_eq!(bus.users[0].0, "joe");
    assert!(bus.ejected_usb);
    assert!(bus.logged_out);
    assert!(bus.closed);
}

#[test]
fn settings_network_tab_switches_profiles_and_manages_egress_rules() {
    let mut bus = MockSettingsBus {
        events: vec![
            (NODE_TAB_NETWORK, "click", ""),
            (NODE_BTN_NET_STRICT, "click", ""),
            (NODE_NET_HOST_INPUT, "set_value", "api.rustic.test"),
            (NODE_NET_PORT_INPUT, "set_value", "8443"),
            (NODE_BTN_NET_ADD_RULE, "click", ""),
            (NODE_BTN_NET_PUBLIC, "click", ""),
            (NODE_BTN_NET_CLEAR, "click", ""),
            (NODE_BTN_CLOSE, "click", ""),
        ],
        ..MockSettingsBus::default()
    };
    execute(&mut bus, &SettingsConfig::default()).unwrap();
    assert_eq!(bus.net_profile, "offline");
    assert!(bus.net_rules.is_empty());
    assert!(bus.closed);
}

#[test]
fn settings_network_tab_ssh_toggle_and_non_overlapping_bounds() {
    // 1. Clicking NODE_BTN_SSH_TOGGLE enables SSH, then disables it on second click.
    let mut bus = MockSettingsBus {
        events: vec![
            (NODE_TAB_NETWORK, "click", ""),
            (NODE_BTN_SSH_TOGGLE, "click", ""),
            (NODE_BTN_CLOSE, "click", ""),
        ],
        ..MockSettingsBus::default()
    };
    execute(&mut bus, &SettingsConfig::default()).unwrap();
    assert!(bus.ssh_enabled);
    assert!(bus.ssh_running);
    assert!(bus.closed);

    bus.closed = false;
    bus.events = vec![
        (NODE_TAB_NETWORK, "click", ""),
        (NODE_BTN_SSH_TOGGLE, "click", ""),
        (NODE_BTN_CLOSE, "click", ""),
    ];
    execute(&mut bus, &SettingsConfig::default()).unwrap();
    assert!(!bus.ssh_enabled);
    assert!(!bus.ssh_running);
    assert!(bus.closed);

    // 2. Graceful fallback when service:ssh is unavailable.
    let mut no_ssh_bus = MockSettingsBus {
        ssh_available: false,
        ..MockSettingsBus::default()
    };
    let mut fallback_state = SettingsState {
        active_tab: SettingsTab::Network,
        ssh_enabled: true,
        ssh_running: true,
        ssh_port: 2222,
        ssh_keys: 5,
        ssh_fp: String::from("SHA256:stale"),
        ..SettingsState::default()
    };
    refresh_network(&mut no_ssh_bus, &mut fallback_state);
    assert!(!fallback_state.ssh_enabled);
    assert!(!fallback_state.ssh_running);
    assert_eq!(fallback_state.ssh_port, 22);
    assert_eq!(fallback_state.ssh_keys, 0);
    assert!(fallback_state.ssh_fp.is_empty());

    let (off_nodes, _) = build_scene(&fallback_state, 600, 548);
    let off_status = off_nodes
        .iter()
        .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_SSH_STATUS))
        .expect("NODE_SSH_STATUS");
    assert_eq!(
        off_status.get("text").and_then(Value::as_str),
        Some("SSH: Disabled (port 22)")
    );
    let off_btn = off_nodes
        .iter()
        .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_BTN_SSH_TOGGLE))
        .expect("NODE_BTN_SSH_TOGGLE");
    assert_eq!(
        off_btn.get("text").and_then(Value::as_str),
        Some("Enable SSH")
    );

    // 3. Running state + full 4 egress rules renders cleanly with zero node or text overlap.
    let mut full_state = SettingsState {
        active_tab: SettingsTab::Network,
        net_available: true,
        net_profile: String::from("public_web"),
        net_rules: vec![
            String::from("udp 10.0.2.3:53"),
            String::from("https *:443"),
            String::from("tcp api.rustic.test:8443"),
            String::from("https updates.rustic.test:443"),
        ],
        ssh_enabled: true,
        ssh_running: true,
        ssh_port: 22,
        ssh_keys: 1,
        ssh_fp: String::from("SHA256:rusticSshTest"),
        status_line: String::from("SSH Remote Access enabled (port 22)"),
        ..SettingsState::default()
    };
    toggle_ssh(&mut bus, &mut full_state);
    // Re-enable so we assert running scene text & Disable SSH label.
    toggle_ssh(&mut bus, &mut full_state);
    assert!(full_state.ssh_enabled);
    assert!(full_state.ssh_running);
    assert_eq!(
        full_state.status_line,
        "SSH Remote Access enabled (port 22)"
    );

    let cfg = SettingsConfig::default();
    let (nodes, cmds) = build_scene(&full_state, cfg.w, cfg.h);
    let ssh_label = nodes
        .iter()
        .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_SSH_STATUS))
        .expect("NODE_SSH_STATUS");
    assert_eq!(
        ssh_label.get("name").and_then(Value::as_str),
        Some("SshStatus")
    );
    assert_eq!(
        ssh_label.get("text").and_then(Value::as_str),
        Some("SSH: Running (:22) | Keys: 1 | SHA256:rusticSshTest")
    );
    let ssh_btn = nodes
        .iter()
        .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_BTN_SSH_TOGGLE))
        .expect("NODE_BTN_SSH_TOGGLE");
    assert_eq!(
        ssh_btn.get("name").and_then(Value::as_str),
        Some("ToggleSsh")
    );
    assert_eq!(
        ssh_btn.get("text").and_then(Value::as_str),
        Some("Disable SSH")
    );

    let win = nodes
        .iter()
        .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_WINDOW))
        .expect("window node");
    let win_w = win.get("w").and_then(Value::as_u64).unwrap();
    let win_h = win.get("h").and_then(Value::as_u64).unwrap();
    let child_ids: Vec<u64> = match win.get("children") {
        Some(Value::List(list)) => list.iter().filter_map(Value::as_u64).collect(),
        _ => Vec::new(),
    };
    let mut rects: Vec<(u64, u64, u64, u64, u64)> = Vec::new();
    for n in &nodes {
        let id = n.get("id").and_then(Value::as_u64).unwrap();
        if id == NODE_WINDOW {
            continue;
        }
        assert!(
            child_ids.contains(&id),
            "node {id} missing from NODE_WINDOW children"
        );
        let x = n.get("x").and_then(Value::as_u64).unwrap();
        let y = n.get("y").and_then(Value::as_u64).unwrap();
        let w = n.get("w").and_then(Value::as_u64).unwrap();
        let h = n.get("h").and_then(Value::as_u64).unwrap();
        assert!(
            x + w <= win_w && y + h <= win_h,
            "node {id} ({x},{y},{w},{h}) exceeds window ({win_w}x{win_h})"
        );
        rects.push((id, x, y, w, h));
    }
    assert_eq!(rects.len(), child_ids.len());
    for i in 0..rects.len() {
        for j in (i + 1)..rects.len() {
            let (id_a, ax, ay, aw, ah) = rects[i];
            let (id_b, bx, by, bw, bh) = rects[j];
            let overlap = ax < bx + bw && bx < ax + aw && ay < by + bh && by < ay + ah;
            assert!(
                !overlap,
                "nodes {id_a} ({ax},{ay},{aw},{ah}) and {id_b} ({bx},{by},{bw},{bh}) overlap"
            );
        }
    }

    let text_boxes: Vec<(u64, u64, u64, &str)> = cmds
        .iter()
        .filter(|c| {
            matches!(
                c.get("kind").and_then(Value::as_str),
                Some("text" | "text_px" | "text_mono")
            )
        })
        .map(|c| {
            let x = c.get("x").and_then(Value::as_u64).unwrap();
            let y = c.get("y").and_then(Value::as_u64).unwrap();
            let s = c.get("text").and_then(Value::as_str).unwrap();
            let w = (s.chars().count() as u64) * 8;
            (x, y, w, s)
        })
        .collect();
    for i in 0..text_boxes.len() {
        let (ax, ay, aw, as_str) = text_boxes[i];
        assert!(
            ay + 16 <= win_h,
            "text '{as_str}' at y={ay} overflows window height {win_h}"
        );
        for &(bx, by, bw, bs_str) in text_boxes.iter().skip(i + 1) {
            let overlap = ax < bx + bw && bx < ax + aw && ay < by + 16 && by < ay + 16;
            assert!(
                !overlap,
                "text '{as_str}' ({ax},{ay},w={aw}) overlaps '{bs_str}' ({bx},{by},w={bw})"
            );
        }
    }
}

#[test]
fn settings_appearance_studio_updates_shell_config_and_renders_cleanly() {
    let mut bus = MockSettingsBus {
        events: vec![
            (NODE_TAB_APPEARANCE, "click", ""),
            (NODE_BTN_THEME_LIGHT, "click", ""),
            (NODE_BTN_ACCENT_EMERALD, "click", ""),
            (NODE_BTN_WP_FJORD, "click", ""),
            (NODE_BTN_LAYOUT_TASKBAR, "click", ""),
            (NODE_BTN_TOPBAR_FLOATING, "click", ""),
            (NODE_BTN_CTRL_LEFT, "click", ""),
            (NODE_BTN_ACCENT_COPPER, "click", ""),
            (NODE_BTN_CLOSE, "click", ""),
        ],
        ..MockSettingsBus::default()
    };
    execute(&mut bus, &SettingsConfig::default()).unwrap();
    assert_eq!(bus.theme, "light");
    assert_eq!(bus.shell_accent, "ember");
    assert_eq!(bus.shell_wallpaper, "fjord");
    assert_eq!(bus.shell_layout, "taskbar");
    assert_eq!(bus.shell_topbar, "floating");
    assert_eq!(bus.shell_controls, "left");
    assert!(bus.shell_config_calls >= 7);
    assert!(bus.closed);

    let cfg = SettingsConfig::default();
    for tab in [
        SettingsTab::Appearance,
        SettingsTab::General,
        SettingsTab::Users,
        SettingsTab::Network,
        SettingsTab::Wifi,
        SettingsTab::Bluetooth,
    ] {
        for theme in ["dark", "light"] {
            let state = SettingsState {
                active_tab: tab,
                theme: String::from(theme),
                ..SettingsState::default()
            };
            let (nodes, cmds) = build_scene(&state, cfg.w, cfg.h);
            assert!(!nodes.is_empty());
            assert!(
                cmds.len() < 160,
                "settings tab {tab:?} ({theme}) emitted {} cmds >= 160",
                cmds.len()
            );
            // Verify zero semantic node overlaps on every tab.
            let win = &nodes[0];
            let win_w = win.get("w").and_then(Value::as_u64).unwrap();
            let win_h = win.get("h").and_then(Value::as_u64).unwrap();
            let rects: Vec<(u64, u64, u64, u64, u64)> = nodes
                .iter()
                .skip(1)
                .map(|n| {
                    (
                        n.get("id").and_then(Value::as_u64).unwrap(),
                        n.get("x").and_then(Value::as_u64).unwrap(),
                        n.get("y").and_then(Value::as_u64).unwrap(),
                        n.get("w").and_then(Value::as_u64).unwrap(),
                        n.get("h").and_then(Value::as_u64).unwrap(),
                    )
                })
                .collect();
            for &(id, x, y, w, h) in &rects {
                assert!(
                    x + w <= win_w && y + h <= win_h,
                    "tab {tab:?} node {id} ({x},{y},{w},{h}) exceeds ({win_w}x{win_h})"
                );
            }
            for i in 0..rects.len() {
                for j in (i + 1)..rects.len() {
                    let (ia, ax, ay, aw, ah) = rects[i];
                    let (ib, bx, by, bw, bh) = rects[j];
                    assert!(
                        !(ax < bx + bw && bx < ax + aw && ay < by + bh && by < ay + ah),
                        "tab {tab:?} nodes {ia} ({ax},{ay},{aw},{ah}) and {ib} ({bx},{by},{bw},{bh}) overlap"
                    );
                }
            }
        }
    }
}

#[test]
fn settings_resize_uses_client_dimensions_without_double_chrome_subtraction() {
    struct ResizeBus {
        events: Vec<(u64, &'static str, &'static str)>,
        scene_sizes: Vec<(u64, u64)>,
        last_nodes: Vec<Value>,
    }
    impl SettingsBus for ResizeBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            let ok = |payload: Value| {
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload,
                    audit_seq: 1,
                })
            };
            match (req.service.as_str(), req.action.as_str()) {
                ("ui", "open") => ok(Value::Map(vec![(String::from("window_id"), Value::U64(4))])),
                ("ui", "set_scene") => {
                    if let Some(Value::List(nodes)) = req.arg("nodes") {
                        if let Some(win) = nodes.first() {
                            let w = win.get("w").and_then(Value::as_u64).unwrap_or(0);
                            let h = win.get("h").and_then(Value::as_u64).unwrap_or(0);
                            self.scene_sizes.push((w, h));
                        }
                        self.last_nodes = nodes.clone();
                    }
                    ok(Value::Null)
                }
                ("ui", "poll_event") => {
                    if let Some((nid, act, arg)) = self.events.first().copied() {
                        self.events.remove(0);
                        ok(Value::Map(vec![
                            (String::from("has_event"), Value::Bool(true)),
                            (String::from("node_id"), Value::U64(nid)),
                            (String::from("action"), Value::Str(String::from(act))),
                            (String::from("arg"), Value::Str(String::from(arg))),
                        ]))
                    } else {
                        ok(Value::Map(vec![(
                            String::from("has_event"),
                            Value::Bool(false),
                        )]))
                    }
                }
                _ => ok(Value::Null),
            }
        }
        fn sleep_briefly(&mut self) {}
    }

    let mut bus = ResizeBus {
        events: vec![
            (0, "resize", "760x540"),
            (0, "window_blur", ""),
            (NODE_BTN_CLOSE, "click", ""),
        ],
        scene_sizes: Vec::new(),
        last_nodes: Vec::new(),
    };
    let cfg = SettingsConfig {
        w: 800,
        h: 588,
        max_idle_polls: 2,
        ..SettingsConfig::default()
    };
    // Run resize + blur first (without closing in the same batch so we observe resized scene).
    bus.events.pop();
    execute(&mut bus, &cfg).unwrap();
    // Initial open subtracts CSD chrome (2, 2) ONCE: (800-2, 588-2) = (798, 586).
    assert_eq!(
        bus.scene_sizes[0],
        (800 - SETTINGS_CHROME_W, 588 - SETTINGS_CHROME_H)
    );
    // Compositor resize arg "760x540" is already client size -> MUST NOT subtract (2, 36) again!
    assert_eq!(bus.scene_sizes[1], (760, 540));
    // After window_blur, zero nodes declare focused: true.
    assert!(
        bus.last_nodes
            .iter()
            .all(|n| n.get("focused").and_then(Value::as_bool) != Some(true)),
        "window_blur must clear focus on all Settings nodes"
    );
}

#[test]
fn settings_scroll_paginates_wifi_hardware_and_compat_and_single_focus_on_tabs() {
    let mut state = SettingsState {
        active_tab: SettingsTab::Wifi,
        ..SettingsState::default()
    };
    for i in 0..14 {
        state.wifi_aps.push(WifiApRow {
            ssid: alloc::format!("Net-{i}"),
            bssid: alloc::format!("00:11:22:33:44:{i:02x}"),
            channel: 6,
            rssi_dbm: alloc::format!("{}", -45 - i),
            security: String::from("WPA2"),
        });
    }
    actions::handle_scroll_event(&mut state, "-1", 720, 544);
    assert_eq!(state.wifi_flow.wifi_page, 1);
    actions::handle_scroll_event(&mut state, "1", 720, 544);
    assert_eq!(state.wifi_flow.wifi_page, 0);

    state.active_tab = SettingsTab::Hardware;
    for i in 0..10 {
        state.hardware.devices.push(PciInventoryRow {
            bdf: alloc::format!("00:0{i}.0"),
            vid_did: String::from("8086:1234"),
            class_name: String::from("Net"),
            owner: String::from("native"),
            detail: String::from("ok"),
        });
    }
    actions::handle_scroll_event(&mut state, "-1", 720, 544);
    assert_eq!(state.hardware.pci_page, 1);
    actions::handle_scroll_event(&mut state, "1", 720, 544);
    assert_eq!(state.hardware.pci_page, 0);

    state.active_tab = SettingsTab::Compat;
    for i in 0..10 {
        state.compat.apps.push(CompatAppRow {
            id: alloc::format!("app{i}"),
            name: alloc::format!("App {i}"),
            exec: alloc::format!("/bin/app{i}"),
            domain: String::from("linux"),
            icon: String::new(),
            categories: String::new(),
        });
    }
    actions::handle_scroll_event(&mut state, "-1", 720, 544);
    assert_eq!(state.compat.app_page, 1);
    actions::handle_scroll_event(&mut state, "1", 720, 544);
    assert_eq!(state.compat.app_page, 0);

    // focus_changed updates/clears focused_input cleanly.
    actions::apply_focus_event(
        &mut state,
        "focus_changed",
        &alloc::format!("{NODE_WIFI_PASS_INPUT}"),
    );
    assert_eq!(state.focused_input, NODE_WIFI_PASS_INPUT);
    actions::apply_focus_event(&mut state, "focus_changed", "0");
    assert_eq!(state.focused_input, 0);

    // Appearance tab should have ZERO focused: true nodes (accent/wallpaper selections are not focus).
    state.active_tab = SettingsTab::Appearance;
    let (app_nodes, _) = build_scene_client(&state, 760, 540);
    assert!(
        app_nodes
            .iter()
            .all(|n| n.get("focused").and_then(Value::as_bool) != Some(true)),
        "Appearance accent/wallpaper swatches must not hijack focus"
    );
}
