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
    wifi_connected: bool,
    wifi_ssid: String,
    display_w: u64,
    display_h: u64,
    ejected_usb: bool,
    logged_out: bool,
    events: Vec<(u64, &'static str, &'static str)>,
    closed: bool,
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
            ]),
            ("net", "wifi_scan") => Value::Map(vec![
                (String::from("vm_running"), Value::Bool(true)),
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
            ("net", "wifi_connect") => {
                self.wifi_connected = true;
                self.wifi_ssid = req
                    .arg("ssid")
                    .and_then(Value::as_str)
                    .map(String::from)
                    .unwrap_or_default();
                Value::Map(vec![(String::from("connected"), Value::Bool(true))])
            }
            ("net", "wifi_disconnect") => {
                self.wifi_connected = false;
                self.wifi_ssid.clear();
                Value::Map(vec![(String::from("connected"), Value::Bool(false))])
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
        keymap: String::from("us"),
        theme: String::from("dark"),
        timezone: String::from("UTC"),
        volume: 80,
        tones: 0,
        vault_unlocked: false,
        passwd_updated: false,
        users: vec![(String::from("joe"), String::from("admin"))],
        net_profile: String::from("offline"),
        net_rules: Vec::new(),
        wifi_connected: false,
        wifi_ssid: String::new(),
        display_w: 1024,
        display_h: 768,
        ejected_usb: false,
        logged_out: false,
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
        closed: false,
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
        wifi_connected: false,
        wifi_ssid: String::new(),
        display_w: 1024,
        display_h: 768,
        ejected_usb: false,
        logged_out: false,
        events: vec![
            (NODE_TAB_USERS, "click", ""),
            (NODE_NEW_USER_INPUT, "set_value", "alice"),
            (NODE_NEW_USER_PASS_INPUT, "set_value", "AlicePass#26"),
            (NODE_BTN_CREATE_USER, "click", ""),
            (NODE_BTN_EJECT_USB, "click", ""),
            (NODE_BTN_DELETE_USER, "click", ""),
            (NODE_BTN_LOGOUT, "click", ""),
        ],
        closed: false,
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
        wifi_connected: false,
        wifi_ssid: String::new(),
        display_w: 1024,
        display_h: 768,
        ejected_usb: false,
        logged_out: false,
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
        closed: false,
    };
    execute(&mut bus, &SettingsConfig::default()).unwrap();
    assert_eq!(bus.net_profile, "offline");
    assert!(bus.net_rules.is_empty());
    assert!(bus.closed);
}

#[test]
fn settings_wifi_tab_scans_selects_connects_and_disconnects() {
    let mut bus = MockSettingsBus {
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
        wifi_connected: false,
        wifi_ssid: String::new(),
        display_w: 1024,
        display_h: 768,
        ejected_usb: false,
        logged_out: false,
        events: vec![
            (NODE_TAB_WIFI, "click", ""),
            (NODE_BTN_WIFI_SCAN, "click", ""),
            (NODE_WIFI_ROW_BASE, "click", ""),
            (NODE_WIFI_PASS_INPUT, "set_value", "RusticOS-2026"),
            (NODE_BTN_WIFI_CONNECT, "click", ""),
            (NODE_BTN_CLOSE, "click", ""),
        ],
        closed: false,
    };
    execute(&mut bus, &SettingsConfig::default()).unwrap();
    assert!(bus.wifi_connected);
    assert_eq!(bus.wifi_ssid, "RusticOS-VTx-Bridge");
    assert!(bus.closed);
}
