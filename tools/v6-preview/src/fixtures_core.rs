// SPDX-License-Identifier: Apache-2.0
//! Canonical Desktop v6 preview fixtures for views `01` through `16`:
//! Desktop workspace, Quick Settings, Notification Center, Settings tabs (Wi-Fi, Appearance,
//! Updates, General, Hardware), Files (full + ConfirmDelete modal), Terminal multi-tab
//! (`scene_bin`), Launcher (real shrink-to-fit calculator + 4x3 App Grid), RusticBrowser,
//! Fullscreen Login, and Mission Control Overview.

use std::collections::VecDeque;
use std::path::Path;

use rustic_browser_tab::build_preview_scene as build_browser_preview_scene;
use rustic_compositor::wire::{ExtRequest, Request, SHELL_CTRL_SET_OVERLAY};
use rustic_desktop_term::term::{TermState, scene as term_scene};
use rustic_files::app::{DirRow, FilesState};
use rustic_launcher::app::{LauncherBus, LauncherConfig, NODE_QUERY, execute as execute_launcher};
use rustic_login_gui::app::{LoginMode, LoginState, NODE_INPUT_PASS};
use rustic_login_gui::scene as login_scene;
use rustic_login_gui::view::LoginViewState;
use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};
use rustic_sdk::ui_kit::ShellThemeSnapshot;
use rustic_settings::app::{
    HardwareDomainState, PciInventoryRow, PowerDomainState, SettingsState, SettingsTab,
    UpdatesState, WifiApRow, build_scene_client,
};
use rustic_ui::compositor::ShellOverlayKind;
use rustic_ui::{
    Rect, WIN_FLAG_CENTERED, WIN_FLAG_FRAMELESS, WIN_FLAG_FULLSCREEN, WIN_FLAG_OVERLAY,
    WIN_FLAG_UNIFIED_HEADER,
};

use crate::harness::{
    QaStats, ThemeSpec, new_service, open_and_set_decoded_scene, open_and_set_scene,
    open_notification_center, save_shot,
};
use crate::scene_conv::{DecodedScene, convert_via_scene_bin, decode_set_scene_request};

/// CSD unified-header client width (`outer_w - 2`).
const fn csd_client_w(bounds: Rect) -> u32 {
    bounds.w.saturating_sub(2)
}

/// CSD unified-header client height (`outer_h - 2`).
const fn csd_client_h(bounds: Rect) -> u32 {
    bounds.h.saturating_sub(2)
}

fn sample_hardware() -> HardwareDomainState {
    HardwareDomainState {
        loaded: true,
        config_path: String::from("/etc/sys/driver-domains.cfg"),
        mode: String::from("consolidated"),
        effective_mode: String::from("consolidated"),
        strict_mode_eligible: true,
        total_ram_mib: 16_384,
        net_fallback: String::from("auto"),
        storage_fallback: String::from("auto"),
        audio_fallback: String::from("auto"),
        input_fallback: String::from("auto"),
        overrides: String::from("none"),
        vm_running: true,
        dd_agent_ready: true,
        dd_kernel_ver: String::from("6.12.14-rusticos-dd"),
        backend: String::from("intel-vtx-ept"),
        vtx_supported: true,
        ept_supported: true,
        vtd_enabled: true,
        driver_domain_pkg: true,
        restart_count: 0,
        bios_guidance: String::new(),
        net_pci: String::from("00:14.3"),
        net_kind: String::from("iwlwifi-ax211"),
        storage_pci: String::from("01:00.0"),
        storage_sectors: 2_000_409_264,
        storage_model: String::from("Micron 3400 NVMe 1TB"),
        audio_pci: String::from("00:1f.3"),
        audio_streams: 2,
        input_pci: String::from("00:15.0"),
        input_devices: 3,
        device_count: 6,
        devices: vec![
            PciInventoryRow {
                bdf: String::from("00:02.0"),
                vid_did: String::from("8086:a7a0"),
                class_name: String::from("Display"),
                owner: String::from("native"),
                detail: String::from("Intel Iris Xe · 2560x1600@60Hz OLED"),
            },
            PciInventoryRow {
                bdf: String::from("00:14.3"),
                vid_did: String::from("8086:51f1"),
                class_name: String::from("Wi-Fi 6E"),
                owner: String::from("driver-domain"),
                detail: String::from("AX211 160MHz · HEMMET_AJ (-51 dBm)"),
            },
            PciInventoryRow {
                bdf: String::from("01:00.0"),
                vid_did: String::from("1344:5411"),
                class_name: String::from("NVMe"),
                owner: String::from("native"),
                detail: String::from("Micron 3400 1TB · RusticFS CoW"),
            },
            PciInventoryRow {
                bdf: String::from("00:1f.3"),
                vid_did: String::from("8086:51ca"),
                class_name: String::from("Audio"),
                owner: String::from("driver-domain"),
                detail: String::from("Intel HDA / SOF · 48kHz Stereo"),
            },
            PciInventoryRow {
                bdf: String::from("00:14.0"),
                vid_did: String::from("8086:51ed"),
                class_name: String::from("USB xHCI"),
                owner: String::from("bridge"),
                detail: String::from("Thunderbolt 4 / USB 3.2 Gen2"),
            },
            PciInventoryRow {
                bdf: String::from("00:15.0"),
                vid_did: String::from("8086:51e8"),
                class_name: String::from("I2C HID"),
                owner: String::from("native"),
                detail: String::from("Precision Touchpad + Keyboard"),
            },
        ],
        pci_page: 0,
        reboot_required: false,
    }
}

fn sample_settings(tab: SettingsTab, snap: ShellThemeSnapshot) -> SettingsState {
    let theme = if snap.dark {
        String::from("dark")
    } else {
        String::from("light")
    };
    SettingsState {
        active_tab: tab,
        theme,
        shell_theme: snap,
        username: String::from("joe"),
        is_admin: true,
        keymap: String::from("es"),
        volume: 80,
        audio_available: true,
        display_width: 2560,
        display_height: 1600,
        display_vsync_hz: 60,
        display_backend: String::from("uefi-gop-2x"),
        net_available: true,
        net_dhcp: true,
        net_ntp_synced: true,
        net_ip: String::from("192.168.1.36"),
        net_netmask: String::from("255.255.255.0"),
        net_gateway: String::from("192.168.1.1"),
        net_dns: String::from("80.58.61.250"),
        net_profile: String::from("public_web"),
        net_anchors: 36,
        net_rules: vec![
            String::from("udp:53 80.58.61.250"),
            String::from("tcp:443 *"),
            String::from("udp:123 *"),
        ],
        ssh_enabled: true,
        ssh_running: true,
        ssh_port: 22,
        ssh_fp: String::from("SHA256:qj5j6UGc1x9J4..."),
        wifi_connected: true,
        wifi_ssid: String::from("HEMMET_AJ"),
        wifi_security: String::from("WPA3"),
        wifi_rssi: String::from("-51"),
        wifi_aps: vec![
            WifiApRow {
                ssid: String::from("HEMMET_AJ"),
                bssid: String::from("dc:08:da:c9:83:3e"),
                channel: 36,
                rssi_dbm: String::from("-51"),
                security: String::from("WPA3"),
            },
            WifiApRow {
                ssid: String::from("MOVISTAR_F1EE"),
                bssid: String::from("aa:11:22:33:44:55"),
                channel: 1,
                rssi_dbm: String::from("-68"),
                security: String::from("WPA2"),
            },
            WifiApRow {
                ssid: String::from("DIGIFIBRA-d33e"),
                bssid: String::from("bb:11:22:33:44:55"),
                channel: 6,
                rssi_dbm: String::from("-74"),
                security: String::from("WPA2"),
            },
            WifiApRow {
                ssid: String::from("Studio-5G"),
                bssid: String::from("cc:11:22:33:44:55"),
                channel: 44,
                rssi_dbm: String::from("-79"),
                security: String::from("WPA3"),
            },
            WifiApRow {
                ssid: String::from("Guest_Cafe"),
                bssid: String::from("dd:11:22:33:44:55"),
                channel: 11,
                rssi_dbm: String::from("-84"),
                security: String::from("Open"),
            },
        ],
        hardware: sample_hardware(),
        power: PowerDomainState {
            brightness_pct: 82,
            has_backlight: true,
            ui_scale_pct: 100,
            power_mode: String::from("balanced"),
            ac_online: true,
            battery_present: true,
            battery_pct: 96,
            charging: true,
            discharging: false,
            temp_deci_c: 510,
            has_s3: true,
            audio_muted: false,
            last_unmuted_volume: 80,
            mic_hw_present: true,
            mic_capturing: true,
            mic_peak_pct: 64,
            mic_rms_pct: 42,
            mic_frames: 4096,
            ..PowerDomainState::default()
        },
        updates: UpdatesState {
            os_version: String::from("6.0.0+v6"),
            active_slot: String::from("B"),
            pending_slot: String::from("-"),
            boot_active_slot: String::from("B"),
            boot_pending_slot: String::from("-"),
            health_confirmed: true,
            rollback_snapshot: String::from("pre-v6-5.3.0"),
            esp_mounted: true,
            ota_host: String::from("updates.rusticos.org"),
            ota_state: String::from("up_to_date"),
            checked_once: true,
            ..UpdatesState::default()
        },
        status_line: String::from("Connected to HEMMET_AJ (192.168.1.36)"),
        ..SettingsState::default()
    }
}

fn sample_files(snap: ShellThemeSnapshot, client_w: u32, client_h: u32) -> FilesState {
    let mut f = FilesState::new(
        String::from("RusticOS Files"),
        String::from("/home/joe"),
        client_w,
        client_h,
    );
    f.set_shell_theme(snap);
    f.set_usb_mounted(true);
    f.seed_preview_fixture(
        vec![
            DirRow {
                name: String::from("Documents"),
                is_dir: true,
                size: 0,
            },
            DirRow {
                name: String::from("Downloads"),
                is_dir: true,
                size: 0,
            },
            DirRow {
                name: String::from("Projects"),
                is_dir: true,
                size: 0,
            },
            DirRow {
                name: String::from("README.md"),
                is_dir: false,
                size: 4_812,
            },
            DirRow {
                name: String::from("rusticos-v6.rs"),
                is_dir: false,
                size: 12_400,
            },
            DirRow {
                name: String::from("wallpaper-notes.txt"),
                is_dir: false,
                size: 2_310,
            },
        ],
        Some(String::from("/home/joe/README.md")),
        vec![
            String::from("# RusticOS Desktop v6"),
            String::from(""),
            String::from("- Native 2560x1600 2x HiDPI"),
            String::from("- Inter 4.1 4-weight + JetBrainsMono"),
            String::from("- Analytic 256-level AA + Gamma sRGB"),
            String::from("- Client-Side Decorated unified headerbar"),
        ],
    );
    f
}

fn sample_terminal(
    snap: ShellThemeSnapshot,
    client_w: u32,
    client_h: u32,
    multi_tab: bool,
) -> TermState {
    let mut t = TermState::new(String::from("RusticOS Terminal"), client_w, client_h);
    t.set_shell_theme(snap);
    for line in [
        "rustic-gui> uname -a",
        "RusticOS 6.0 x86_64 UEFI — Native 2560x1600 (2x HiDPI)",
        "rustic-gui> ping 1.1.1.1 3",
        "64 bytes from 1.1.1.1: icmp_seq=1 ttl=58 time=2 ticks",
        "64 bytes from 1.1.1.1: icmp_seq=2 ttl=58 time=2 ticks",
        "64 bytes from 1.1.1.1: icmp_seq=3 ttl=58 time=3 ticks",
        "3 packets transmitted, 3 received, 0% packet loss",
        "rustic-gui> power",
        "mode=balanced ac=1 bat=96% temp=51.0C hwp=1 bl=82%",
    ] {
        t.push_line(line);
    }
    if multi_tab {
        assert!(t.new_tab(), "opening second terminal tab must succeed");
        for line in [
            "rustic-gui> snap list",
            "pre-v6-5.3.0   gen=142  root=/  verified",
            "ai-pre-1       gen=148  root=/  verified",
        ] {
            t.push_line(line);
        }
        assert!(t.new_tab(), "opening third terminal tab must succeed");
        t.push_ansi_line(String::from(
            "\x1b[32m✓\x1b[0m \x1b[1mscene_bin\x1b[0m binary wire active (2048 cmd budget)",
        ));
        t.push_ansi_line(String::from(
            "\x1b[36mHEMMET_AJ\x1b[0m 192.168.1.36/24 WPA3 \x1b[33m-51 dBm\x1b[0m",
        ));
        assert!(
            t.switch_tab(0),
            "switching back to primary tab must succeed"
        );
        t.push_ansi_line(String::from(
            "\x1b[32m[ok]\x1b[0m All 6 Ring-3 driver domains healthy (0 recoveries)",
        ));
    }
    t
}

struct PreviewLauncherBus {
    spec: ThemeSpec,
    events: VecDeque<Option<(u64, &'static str, &'static str)>>,
    win_w: u64,
    win_h: u64,
    last_scene: Option<CallRequest>,
}

impl PreviewLauncherBus {
    fn new(
        spec: ThemeSpec,
        init_w: u64,
        init_h: u64,
        events: Vec<Option<(u64, &'static str, &'static str)>>,
    ) -> Self {
        Self {
            spec,
            events: events.into(),
            win_w: init_w,
            win_h: init_h,
            last_scene: None,
        }
    }
}

impl LauncherBus for PreviewLauncherBus {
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
            ("ui", "shell_config") => ok(self.spec.shell_config_value()),
            ("ui", "theme") => ok(Value::Map(vec![(
                String::from("theme"),
                Value::Str(String::from(if self.spec.dark { "dark" } else { "light" })),
            )])),
            ("session", "status") => ok(Value::Map(vec![
                (String::from("username"), Value::Str(String::from("joe"))),
                (String::from("home"), Value::Str(String::from("/home/joe"))),
                (
                    String::from("theme"),
                    Value::Str(String::from(if self.spec.dark { "dark" } else { "light" })),
                ),
            ])),
            ("ui", "open") => ok(Value::Map(vec![(
                String::from("window_id"),
                Value::U64(14),
            )])),
            ("ui", "resize") => {
                if let Some(w) = req.arg("w").and_then(Value::as_u64) {
                    self.win_w = w;
                }
                if let Some(h) = req.arg("h").and_then(Value::as_u64) {
                    self.win_h = h;
                }
                ok(Value::Map(vec![
                    (String::from("w"), Value::U64(self.win_w)),
                    (String::from("h"), Value::U64(self.win_h)),
                ]))
            }
            ("ui", "set_scene") => {
                self.last_scene = Some(req.clone());
                ok(Value::Null)
            }
            ("ui", "poll_event") => match self.events.pop_front() {
                Some(Some((nid, act, arg))) => ok(Value::Map(vec![
                    (String::from("has_event"), Value::Bool(true)),
                    (String::from("node_id"), Value::U64(nid)),
                    (String::from("action"), Value::Str(String::from(act))),
                    (String::from("arg"), Value::Str(String::from(arg))),
                ])),
                _ => ok(Value::Map(vec![(
                    String::from("has_event"),
                    Value::Bool(false),
                )])),
            },
            ("ui", "close") => ok(Value::Null),
            ("vfs", "list") => ok(Value::Map(vec![(
                String::from("entries"),
                Value::List(Vec::new()),
            )])),
            ("apps", "list") => ok(Value::Map(vec![
                (String::from("firefox_available"), Value::Bool(true)),
                (String::from("apps"), Value::List(Vec::new())),
            ])),
            _ => Err(RBusError::NotFound),
        }
    }

    fn sleep_briefly(&mut self) {}
}

fn capture_launcher_scene(spec: ThemeSpec, query: Option<&'static str>) -> (Rect, DecodedScene) {
    let init_w = 700u64;
    let init_h = 480u64;
    let events = match query {
        Some(q) => vec![
            Some((NODE_QUERY, "set_value", q)),
            None, // End 16-event drain so Launcher runs sync_modal_height + push_scene.
            Some((0, "close", "")),
        ],
        None => vec![Some((0, "close", ""))],
    };
    let mut bus = PreviewLauncherBus::new(spec, init_w, init_h, events);
    let cfg = LauncherConfig {
        x: 290,
        y: 96,
        w: init_w,
        h: init_h,
        scope: String::from("/home/joe"),
        max_idle_polls: 4,
    };
    execute_launcher(&mut bus, &cfg).expect("rustic_launcher::app::execute failed");
    let req = bus
        .last_scene
        .expect("Launcher must emit at least one ui.set_scene");
    let label = if query.is_some() {
        "RusticOS Launcher (Calc)"
    } else {
        "RusticOS Launcher (App Grid)"
    };
    let decoded = decode_set_scene_request(label, &req, false);
    if query.is_some() {
        assert!(
            bus.win_h < init_h,
            "Launcher calculator mode must shrink-to-fit below {init_h}dp, got {}dp",
            bus.win_h
        );
    }
    let bounds = Rect::new(290, 96, bus.win_w as u32, bus.win_h as u32);
    (bounds, decoded)
}

/// Renders canonical views `01` through `16` for one theme pack.
pub fn render_core_views(
    tdir: &Path,
    phys_w: u32,
    phys_h: u32,
    ds: u8,
    spec: ThemeSpec,
    qa: &mut QaStats,
) {
    let snap = spec.snapshot();

    // 01. Desktop workspace (Terminal via scene_bin + CSD Files + CSD Settings Wi-Fi),
    // 02. Quick Settings popover,
    // 03. Notification Center popover,
    // 16. Mission Control Overview over the exact same desktop.
    {
        let mut svc = new_service(phys_w, phys_h, ds, spec);

        let term_b = Rect::new(28, 48, 560, 320);
        let term_st = sample_terminal(snap.clone(), term_b.w - 2, term_b.h - 36, true);
        let (tn, tc) = term_scene::encode_scene(&term_st);
        let term_dec = convert_via_scene_bin("RusticOS Terminal (Workspace)", &tn, &tc);
        open_and_set_decoded_scene(&mut svc, 10, "RusticOS Terminal", term_b, 0, &term_dec, qa);

        let files_b = Rect::new(28, 384, 560, 328);
        let files_st = sample_files(snap.clone(), csd_client_w(files_b), csd_client_h(files_b));
        let (fnodes, fcmds) = files_st.encode_scene();
        open_and_set_scene(
            &mut svc,
            11,
            "RusticOS Files",
            files_b,
            WIN_FLAG_UNIFIED_HEADER,
            &fnodes,
            &fcmds,
            qa,
        );

        let set_b = Rect::new(608, 48, 644, 664);
        let set_st = sample_settings(SettingsTab::Wifi, snap.clone());
        let (sn, sc) = build_scene_client(
            &set_st,
            u64::from(csd_client_w(set_b)),
            u64::from(csd_client_h(set_b)),
        );
        open_and_set_scene(
            &mut svc,
            12,
            "RusticOS Settings",
            set_b,
            WIN_FLAG_UNIFIED_HEADER,
            &sn,
            &sc,
            qa,
        );

        save_shot(
            &mut svc,
            &tdir.join("01_desktop_workspace.png"),
            phys_w,
            phys_h,
            qa,
        );

        // 02. Quick Settings open over the exact same desktop.
        let cc_rep = svc.dispatch(
            Request::Ext(ExtRequest::ShellControl(
                SHELL_CTRL_SET_OVERLAY,
                ShellOverlayKind::ControlCenter as u64,
                0,
            )),
            None,
        );
        assert_eq!(cc_rep.status, 0);
        save_shot(
            &mut svc,
            &tdir.join("02_quick_settings.png"),
            phys_w,
            phys_h,
            qa,
        );

        // 16. Mission Control Overview over the exact same desktop (before moving pointer to clock).
        let mc_rep = svc.dispatch(
            Request::Ext(ExtRequest::ShellControl(
                SHELL_CTRL_SET_OVERLAY,
                ShellOverlayKind::MissionControl as u64,
                0,
            )),
            None,
        );
        assert_eq!(mc_rep.status, 0);
        save_shot(
            &mut svc,
            &tdir.join("16_overview_mission_control.png"),
            phys_w,
            phys_h,
            qa,
        );

        // Close Mission Control before opening Notification Center via Top Bar clock click.
        let _ = svc.dispatch(
            Request::Ext(ExtRequest::ShellControl(
                SHELL_CTRL_SET_OVERLAY,
                ShellOverlayKind::None as u64,
                0,
            )),
            None,
        );
        open_notification_center(&mut svc);
        save_shot(
            &mut svc,
            &tdir.join("03_notification_center.png"),
            phys_w,
            phys_h,
            qa,
        );
    }

    // 04-08. Settings CSD windows across 5 key tabs.
    for (fname, tab) in [
        ("04_settings_wifi.png", SettingsTab::Wifi),
        ("05_settings_appearance.png", SettingsTab::Appearance),
        ("06_settings_updates.png", SettingsTab::Updates),
        ("07_settings_general.png", SettingsTab::General),
        ("08_settings_hardware.png", SettingsTab::Hardware),
    ] {
        let mut svc = new_service(phys_w, phys_h, ds, spec);
        let set_b = Rect::new(190, 56, 900, 640);
        let set_st = sample_settings(tab, snap.clone());
        let (sn, sc) = build_scene_client(
            &set_st,
            u64::from(csd_client_w(set_b)),
            u64::from(csd_client_h(set_b)),
        );
        open_and_set_scene(
            &mut svc,
            12,
            "RusticOS Settings",
            set_b,
            WIN_FLAG_UNIFIED_HEADER,
            &sn,
            &sc,
            qa,
        );
        save_shot(&mut svc, &tdir.join(fname), phys_w, phys_h, qa);
    }

    // 09. Files Manager full CSD window & 10. Files ConfirmDelete modal with focus ring.
    {
        let mut svc = new_service(phys_w, phys_h, ds, spec);
        let files_b = Rect::new(160, 56, 960, 640);
        let mut files_st = sample_files(snap.clone(), csd_client_w(files_b), csd_client_h(files_b));
        let (fnodes, fcmds) = files_st.encode_scene();
        open_and_set_scene(
            &mut svc,
            11,
            "RusticOS Files",
            files_b,
            WIN_FLAG_UNIFIED_HEADER,
            &fnodes,
            &fcmds,
            qa,
        );
        save_shot(
            &mut svc,
            &tdir.join("09_files_manager.png"),
            phys_w,
            phys_h,
            qa,
        );

        let mut svc_del = new_service(phys_w, phys_h, ds, spec);
        assert!(
            files_st.open_delete_modal(4),
            "opening ConfirmDelete modal for rusticos-v6.rs must succeed"
        );
        let (dnodes, dcmds) = files_st.encode_scene();
        let cancel_nid = dnodes
            .iter()
            .find(|n| {
                n.get("role").and_then(Value::as_str) == Some("button")
                    && n.get("text").and_then(Value::as_str) == Some("Cancel")
            })
            .and_then(|n| n.get("id").and_then(Value::as_u64))
            .expect("ConfirmDelete modal must emit Cancel button");
        let del_wid = open_and_set_scene(
            &mut svc_del,
            11,
            "RusticOS Files",
            files_b,
            WIN_FLAG_UNIFIED_HEADER,
            &dnodes,
            &dcmds,
            qa,
        );
        // Focus the safe Cancel button via compositor FocusCycle so the focus ring renders.
        let mut focus_vmo = vec![0u8; 4096];
        let mut focused_cancel = false;
        for _ in 0..dnodes.len().max(8) {
            let frep = svc_del.dispatch(
                Request::Ext(ExtRequest::FocusCycle(
                    del_wid,
                    true,
                    0,
                    focus_vmo.len() as u64,
                )),
                Some(&mut focus_vmo),
            );
            if frep.status == 0 && frep.w1 == 1 && frep.w2 == cancel_nid {
                focused_cancel = true;
                break;
            }
        }
        assert!(
            focused_cancel,
            "FocusCycle must reach ConfirmDelete Cancel button (node_id={cancel_nid})"
        );
        save_shot(
            &mut svc_del,
            &tdir.join("10_files_delete_modal.png"),
            phys_w,
            phys_h,
            qa,
        );
    }

    // 11. Terminal Multi-Tab full window via real binary `scene_bin`.
    {
        let mut svc = new_service(phys_w, phys_h, ds, spec);
        let term_b = Rect::new(180, 56, 920, 620);
        let term_st = sample_terminal(snap.clone(), term_b.w - 2, term_b.h - 36, true);
        let (tn, tc) = term_scene::encode_scene(&term_st);
        let term_dec = convert_via_scene_bin("RusticOS Terminal (Multi-Tab)", &tn, &tc);
        open_and_set_decoded_scene(&mut svc, 10, "RusticOS Terminal", term_b, 0, &term_dec, qa);
        save_shot(
            &mut svc,
            &tdir.join("11_terminal_multitab.png"),
            phys_w,
            phys_h,
            qa,
        );
    }

    // 12. Real Launcher shrink-to-fit calculator palette on `= 1280 * 2`.
    {
        let mut svc = new_service(phys_w, phys_h, ds, spec);
        let (calc_b, calc_dec) = capture_launcher_scene(spec, Some("= 1280 * 2"));
        open_and_set_decoded_scene(
            &mut svc,
            14,
            "Spotlight",
            calc_b,
            WIN_FLAG_FRAMELESS | WIN_FLAG_OVERLAY | WIN_FLAG_CENTERED,
            &calc_dec,
            qa,
        );
        save_shot(
            &mut svc,
            &tdir.join("12_launcher_calc.png"),
            phys_w,
            phys_h,
            qa,
        );
    }

    // 13. Real Launcher 4x3 App Grid mode.
    {
        let mut svc = new_service(phys_w, phys_h, ds, spec);
        let (grid_b, grid_dec) = capture_launcher_scene(spec, None);
        open_and_set_decoded_scene(
            &mut svc,
            14,
            "Spotlight",
            grid_b,
            WIN_FLAG_FRAMELESS | WIN_FLAG_OVERLAY | WIN_FLAG_CENTERED,
            &grid_dec,
            qa,
        );
        save_shot(
            &mut svc,
            &tdir.join("13_launcher_app_grid.png"),
            phys_w,
            phys_h,
            qa,
        );
    }

    // 14. RusticBrowser v6 full window.
    {
        let mut svc = new_service(phys_w, phys_h, ds, spec);
        let br_b = Rect::new(120, 48, 1040, 656);
        let (bn, bc) = build_browser_preview_scene(snap.clone(), br_b.w - 2, br_b.h - 36);
        open_and_set_scene(&mut svc, 15, "RusticBrowser", br_b, 0, &bn, &bc, qa);
        save_shot(
            &mut svc,
            &tdir.join("14_rustic_browser.png"),
            phys_w,
            phys_h,
            qa,
        );
    }

    // 15. Fullscreen Login screen (60dp NTP clock, Spanish accents, Wi-Fi pill, single password caret).
    {
        let mut svc = new_service(phys_w, phys_h, ds, spec);
        let lw = phys_w / u32::from(ds);
        let lh = phys_h / u32::from(ds);
        let login_st = LoginState {
            mode: LoginMode::Login,
            lang: String::from("es"),
            theme: if spec.dark {
                String::from("dark")
            } else {
                String::from("light")
            },
            keymap: String::from("es"),
            shell_theme: snap,
            wall_secs: 1_767_224_700,
            ntp_offset_secs: 0,
            ntp_synced: true,
            tz_offset_min: Some(60),
            hostname: String::from("rustic-pc"),
            timezone: String::from("Europe/Madrid"),
            username: String::from("joe"),
            password: String::from("rustic-secret"),
            focused_input: NODE_INPUT_PASS,
            status_line: String::from("Introduce tu contraseña para acceder y desbloquear /vault"),
            error_flash: false,
            initial_setup: false,
            authenticated: false,
            refocus: false,
        };
        let mut view = LoginViewState::from_login_state(&login_st);
        view.wifi_known = true;
        view.wifi_connected = true;
        view.wifi_ssid = String::from("HEMMET_AJ");
        view.wifi_rssi_dbm = -51;
        view.battery_present = true;
        view.battery_pct = 96;
        view.battery_charging = true;
        view.ac_online = true;

        let (ln, lc) =
            login_scene::build_scene_with_ui(&login_st, &mut view, u64::from(lw), u64::from(lh));
        open_and_set_scene(
            &mut svc,
            20,
            "RusticOS Login",
            Rect::new(0, 0, lw, lh),
            WIN_FLAG_FRAMELESS | WIN_FLAG_FULLSCREEN,
            &ln,
            &lc,
            qa,
        );
        save_shot(
            &mut svc,
            &tdir.join("15_login_fullscreen.png"),
            phys_w,
            phys_h,
            qa,
        );
    }
}
