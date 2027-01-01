// SPDX-License-Identifier: Apache-2.0
//! Deterministic host-side native `2560x1600` (2x HiDPI) visual verification harness
//! for RusticOS Desktop v6.
//!
//! Instantiates the exact Ring-3 `CompositorService::new_hidpi`, feeds real app
//! `(nodes, cmds)` scenes through binary wire encode/decode, composites full frames,
//! and writes lossless PNGs via `rustic_ui::encode_surface_png`.

mod scene_conv;

use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use rustic_browser_tab::build_preview_scene as build_browser_preview_scene;
use rustic_compositor::service::{CompositorService, HeadlessSink};
use rustic_compositor::wire::{
    ExtRequest, Request, SHELL_CFG_MASK_ACCENT, SHELL_CFG_MASK_THEME_PACK,
    SHELL_CFG_MASK_WALLPAPER, SHELL_CTRL_SET_OVERLAY, encode_scene, pack_shell_config,
};
use rustic_desktop_term::term::{TermState, scene as term_scene};
use rustic_files::app::{DirRow, FilesState};
use rustic_launcher::app::{LauncherState, ResultTarget, SearchResult};
use rustic_launcher::scene as launcher_scene;
use rustic_login_gui::app::{LoginMode, LoginState, NODE_INPUT_PASS};
use rustic_login_gui::scene as login_scene;
use rustic_sdk::rbus::Value;
use rustic_sdk::ui_kit::{AccentKind, ShellThemeSnapshot, ThemePack as SdkThemePack};
use rustic_settings::app::{
    PowerDomainState, SettingsState, SettingsTab, UpdatesState, WifiApRow, build_scene_client,
};
use rustic_ui::compositor::{ShellOverlayKind, ThemePack};
use rustic_ui::{Rect, WindowId, encode_surface_png};

fn theme_to_pack(name: &str) -> Option<(ThemePack, SdkThemePack, bool, u8, u8)> {
    match name {
        "obsidian" => Some((ThemePack::Obsidian, SdkThemePack::Obsidian, true, 1, 1)),
        "alabaster" => Some((ThemePack::Alabaster, SdkThemePack::Alabaster, false, 1, 2)),
        "tokyo-night" => Some((ThemePack::TokyoNight, SdkThemePack::TokyoNight, true, 3, 1)),
        "catppuccin" => Some((
            ThemePack::CatppuccinMocha,
            SdkThemePack::CatppuccinMocha,
            true,
            3,
            3,
        )),
        "nord" => Some((ThemePack::Nord, SdkThemePack::Nord, true, 1, 1)),
        _ => None,
    }
}

fn new_service(
    phys_w: u32,
    phys_h: u32,
    ds: u8,
    pack: ThemePack,
    accent: u8,
    wp: u8,
) -> CompositorService<HeadlessSink> {
    let mut svc = CompositorService::new_hidpi(phys_w, phys_h, ds, HeadlessSink);
    let mask = SHELL_CFG_MASK_THEME_PACK | SHELL_CFG_MASK_ACCENT | SHELL_CFG_MASK_WALLPAPER;
    let packed = pack_shell_config(accent, wp, 0, 0, 0, pack as u8, mask);
    let _ = svc.dispatch(Request::Ext(ExtRequest::SetShellConfig(packed)), None);

    // Populate realistic top bar clock + battery 100% + Wi-Fi connected.
    let mut vmo = vec![0u8; 65_536];
    let status = b"23:45";
    vmo[..status.len()].copy_from_slice(status);
    let packed_ymd: u64 = (2026u64 << 16) | (12u64 << 8) | 31u64;
    // Battery 100%, AC=1, present=1, balanced=1.
    let packed_power: u64 = 100u64 | (1u64 << 8) | (1u64 << 9) | (1u64 << 16);
    let _ = svc.dispatch(
        Request::SetStatus {
            in_offset: 0,
            in_len: status.len() as u64,
            volume_tagged: 80 | (1u64 << 32),
            packed_ymd,
            packed_power,
        },
        Some(&mut vmo),
    );
    svc
}

fn open_and_set_scene(
    svc: &mut CompositorService<HeadlessSink>,
    pid: u64,
    title: &str,
    bounds: Rect,
    flags: u8,
    raw_nodes: &[Value],
    raw_cmds: &[Value],
) -> WindowId {
    let mut vmo = vec![0u8; 65_536];
    let tb = title.as_bytes();
    vmo[..tb.len()].copy_from_slice(tb);
    let rep = svc.dispatch(
        Request::OpenWindow {
            owner_pid: pid,
            title_offset: 0,
            title_len: tb.len() as u64,
            bounds,
            flags,
        },
        Some(&mut vmo),
    );
    let wid = rep.w1 as WindowId;

    let nodes = scene_conv::convert_nodes(raw_nodes);
    let cmds = scene_conv::convert_cmds(raw_cmds);
    let encoded = encode_scene(&nodes, &cmds).expect("encode_scene");
    assert!(
        encoded.len() <= vmo.len(),
        "encoded scene exceeds 64 KiB VMO"
    );
    vmo[..encoded.len()].copy_from_slice(&encoded);
    let srep = svc.dispatch(
        Request::SetScene {
            window_id: wid,
            caller_pid: pid,
            is_admin: true,
            in_offset: 0,
            in_len: encoded.len() as u64,
        },
        Some(&mut vmo),
    );
    assert_eq!(
        srep.status, 0,
        "SetScene failed for {title}: status={}",
        srep.status
    );
    wid
}

fn save_shot(svc: &mut CompositorService<HeadlessSink>, out_path: &PathBuf) {
    let t0 = Instant::now();
    svc.render_and_blit();
    let surf = svc.desktop().surface();
    let (w, h, png) = encode_surface_png(surf, None).expect("encode_surface_png");
    fs::write(out_path, &png).expect("write png");
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!(
        "  {} ({}x{}, {:.1} KiB, {:.1} ms)",
        out_path.display(),
        w,
        h,
        png.len() as f64 / 1024.0,
        ms
    );
}

fn sample_theme(pack: SdkThemePack, dark: bool) -> ShellThemeSnapshot {
    ShellThemeSnapshot {
        dark,
        theme_pack: pack,
        accent: AccentKind::Azure,
        wallpaper: String::from("fjord"),
        layout_mode: String::from("dock"),
        top_bar_mode: String::from("adaptive"),
        controls_side: String::from("right"),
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

fn sample_launcher(snap: ShellThemeSnapshot) -> LauncherState {
    let mut l = LauncherState::new(String::from("/home/joe"));
    l.theme = if snap.dark {
        String::from("dark")
    } else {
        String::from("light")
    };
    l.shell_theme = snap;
    l.query = String::from("= 1280 * 2");
    l.query_field.set_text("= 1280 * 2");
    l.results = vec![
        SearchResult {
            badge: "CALC",
            label: String::from("= 2560"),
            detail: String::from("Press Enter to copy result to clipboard"),
            target: ResultTarget::CalcCopy(String::from("2560")),
        },
        SearchResult {
            badge: "APP",
            label: String::from("Settings"),
            detail: String::from("Display, Wi-Fi, Audio, Updates & Theme Packs"),
            target: ResultTarget::App(String::from("settings")),
        },
        SearchResult {
            badge: "APP",
            label: String::from("Files"),
            detail: String::from("File Manager & RusticFS CoW Snapshots"),
            target: ResultTarget::App(String::from("files")),
        },
        SearchResult {
            badge: "APP",
            label: String::from("Terminal"),
            detail: String::from("Multi-Tab POSIX & VT100 Terminal"),
            target: ResultTarget::App(String::from("terminal")),
        },
        SearchResult {
            badge: "APP",
            label: String::from("RusticBrowser"),
            detail: String::from("Isolated Web Browser + Firefox Handoff"),
            target: ResultTarget::App(String::from("browser")),
        },
    ];
    l
}

fn sample_files(snap: ShellThemeSnapshot, client_w: u32, client_h: u32) -> FilesState {
    let mut f = FilesState::new(
        String::from("RusticOS Files"),
        String::from("/home/joe"),
        client_w,
        client_h,
    );
    f.set_shell_theme(snap);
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
        ],
        Some(String::from("/home/joe/README.md")),
        vec![
            String::from("# RusticOS Desktop v6"),
            String::from(""),
            String::from("- Native 2560x1600 2x HiDPI"),
            String::from("- Inter 4.1 4-weight + JetBrainsMono"),
            String::from("- Analytic 256-level AA + Gamma sRGB"),
        ],
    );
    f
}

fn sample_terminal(snap: ShellThemeSnapshot, client_w: u32, client_h: u32) -> TermState {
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
        "mode=balanced ac=1 bat=100% temp=51.0C hwp=1 bl=100%",
    ] {
        t.push_output_line(String::from(line));
    }
    t
}

fn main() {
    let mut out_dir = PathBuf::from("target/v6-preview");
    let mut themes = vec![
        String::from("obsidian"),
        String::from("alabaster"),
        String::from("tokyo-night"),
    ];
    let mut phys_w = 2560u32;
    let mut phys_h = 1600u32;
    let mut ds = 2u8;

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" if i + 1 < args.len() => {
                out_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--themes" if i + 1 < args.len() => {
                themes = args[i + 1]
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect();
                i += 2;
            }
            "--size" if i + 1 < args.len() => {
                if let Some((w, h)) = args[i + 1].split_once('x') {
                    phys_w = w.parse().unwrap_or(2560);
                    phys_h = h.parse().unwrap_or(1600);
                }
                i += 2;
            }
            "--scale" if i + 1 < args.len() => {
                let s: u32 = args[i + 1].parse().unwrap_or(200);
                ds = if s >= 150 { 2 } else { 1 };
                i += 2;
            }
            _ => i += 1,
        }
    }

    fs::create_dir_all(&out_dir).expect("create out_dir");

    for tname in &themes {
        let Some((pack, sdk_pack, dark, accent, wp)) = theme_to_pack(tname) else {
            eprintln!("skipping unknown theme: {tname}");
            continue;
        };
        let tdir = out_dir.join(tname);
        fs::create_dir_all(&tdir).expect("create theme dir");
        println!("Rendering theme `{tname}` at {phys_w}x{phys_h} (scale={ds}x):");
        let snap = sample_theme(sdk_pack, dark);

        // 1. Desktop tiled: Terminal + Files + Settings Wi-Fi.
        {
            let mut svc = new_service(phys_w, phys_h, ds, pack, accent, wp);
            let term_b = Rect::new(28, 48, 560, 320);
            let term_st = sample_terminal(snap.clone(), term_b.w - 2, term_b.h - 36);
            let (tn, tc) = term_scene::encode_scene(&term_st);
            open_and_set_scene(&mut svc, 10, "RusticOS Terminal", term_b, 0, &tn, &tc);

            let files_b = Rect::new(28, 384, 560, 328);
            let files_st = sample_files(snap.clone(), files_b.w - 2, files_b.h - 36);
            let (fnodes, fcmds) = files_st.encode_scene();
            open_and_set_scene(&mut svc, 11, "RusticOS Files", files_b, 0, &fnodes, &fcmds);

            let set_b = Rect::new(608, 48, 644, 664);
            let set_st = sample_settings(SettingsTab::Wifi, snap.clone());
            let (sn, sc) =
                build_scene_client(&set_st, u64::from(set_b.w - 2), u64::from(set_b.h - 36));
            open_and_set_scene(&mut svc, 12, "RusticOS Settings", set_b, 0, &sn, &sc);

            save_shot(&mut svc, &tdir.join("01_desktop_workspace.png"));

            // 2. Quick Settings open over the exact same desktop.
            let _ = svc.dispatch(
                Request::Ext(ExtRequest::ShellControl(
                    SHELL_CTRL_SET_OVERLAY,
                    ShellOverlayKind::ControlCenter as u64,
                    0,
                )),
                None,
            );
            save_shot(&mut svc, &tdir.join("02_quick_settings.png"));

            // 12. Mission Control Overview over the exact same desktop.
            let _ = svc.dispatch(
                Request::Ext(ExtRequest::ShellControl(
                    SHELL_CTRL_SET_OVERLAY,
                    ShellOverlayKind::MissionControl as u64,
                    0,
                )),
                None,
            );
            save_shot(&mut svc, &tdir.join("12_overview_mission_control.png"));
        }

        // 3. Settings Wi-Fi focus shot.
        for (fname, tab) in [
            ("03_settings_wifi.png", SettingsTab::Wifi),
            ("04_settings_appearance.png", SettingsTab::Appearance),
            ("05_settings_updates.png", SettingsTab::Updates),
            ("06_settings_general.png", SettingsTab::General),
        ] {
            let mut svc = new_service(phys_w, phys_h, ds, pack, accent, wp);
            let set_b = Rect::new(190, 56, 900, 640);
            let set_st = sample_settings(tab, snap.clone());
            let (sn, sc) =
                build_scene_client(&set_st, u64::from(set_b.w - 2), u64::from(set_b.h - 36));
            open_and_set_scene(&mut svc, 12, "RusticOS Settings", set_b, 0, &sn, &sc);
            save_shot(&mut svc, &tdir.join(fname));
        }

        // 7. Files Manager full window.
        {
            let mut svc = new_service(phys_w, phys_h, ds, pack, accent, wp);
            let files_b = Rect::new(160, 56, 960, 640);
            let files_st = sample_files(snap.clone(), files_b.w - 2, files_b.h - 36);
            let (fnodes, fcmds) = files_st.encode_scene();
            open_and_set_scene(&mut svc, 11, "RusticOS Files", files_b, 0, &fnodes, &fcmds);
            save_shot(&mut svc, &tdir.join("07_files_manager.png"));
        }

        // 8. Terminal Multi-Tab full window.
        {
            let mut svc = new_service(phys_w, phys_h, ds, pack, accent, wp);
            let term_b = Rect::new(200, 64, 880, 600);
            let term_st = sample_terminal(snap.clone(), term_b.w - 2, term_b.h - 36);
            let (tn, tc) = term_scene::encode_scene(&term_st);
            open_and_set_scene(&mut svc, 10, "RusticOS Terminal", term_b, 0, &tn, &tc);
            save_shot(&mut svc, &tdir.join("08_terminal_multitab.png"));
        }

        // 9. Walker / Spotlight Launcher palette.
        {
            let mut svc = new_service(phys_w, phys_h, ds, pack, accent, wp);
            let launch_b = Rect::new(290, 96, 700, 480);
            let launch_st = sample_launcher(snap.clone());
            let (ln, lc) = launcher_scene::build_scene(
                &launch_st,
                u64::from(launch_b.w),
                u64::from(launch_b.h),
            );
            open_and_set_scene(
                &mut svc,
                14,
                "RusticOS Launcher",
                launch_b,
                rustic_ui::WIN_FLAG_FRAMELESS
                    | rustic_ui::WIN_FLAG_OVERLAY
                    | rustic_ui::WIN_FLAG_CENTERED,
                &ln,
                &lc,
            );
            save_shot(&mut svc, &tdir.join("09_launcher_palette.png"));
        }

        // 10. RusticBrowser v6 full window.
        {
            let mut svc = new_service(phys_w, phys_h, ds, pack, accent, wp);
            let br_b = Rect::new(140, 52, 1000, 648);
            let (bn, bc) = build_browser_preview_scene(snap.clone(), br_b.w - 2, br_b.h - 36);
            open_and_set_scene(&mut svc, 15, "RusticBrowser", br_b, 0, &bn, &bc);
            save_shot(&mut svc, &tdir.join("10_rustic_browser.png"));
        }

        // 11. Fullscreen Login screen.
        {
            let mut svc = new_service(phys_w, phys_h, ds, pack, accent, wp);
            let lw = phys_w / u32::from(ds);
            let lh = phys_h / u32::from(ds);
            let login_st = LoginState {
                mode: LoginMode::Login,
                lang: String::from("es"),
                theme: if dark {
                    String::from("dark")
                } else {
                    String::from("light")
                },
                keymap: String::from("es"),
                shell_theme: snap.clone(),
                wall_secs: 1_767_224_700,
                ntp_offset_secs: 0,
                ntp_synced: true,
                tz_offset_min: Some(60),
                hostname: String::from("rustic-pc"),
                timezone: String::from("Europe/Madrid"),
                username: String::from("joe"),
                password: String::from("••••••"),
                focused_input: NODE_INPUT_PASS,
                status_line: String::from(
                    "Introduce tu contrasena para acceder y desbloquear /vault",
                ),
                error_flash: false,
                initial_setup: false,
                authenticated: false,
                refocus: false,
            };
            let (ln, lc) = login_scene::build_scene(&login_st, u64::from(lw), u64::from(lh));
            open_and_set_scene(
                &mut svc,
                20,
                "RusticOS Login",
                Rect::new(0, 0, lw, lh),
                rustic_ui::WIN_FLAG_FRAMELESS | rustic_ui::WIN_FLAG_FULLSCREEN,
                &ln,
                &lc,
            );
            save_shot(&mut svc, &tdir.join("11_login_fullscreen.png"));
        }
    }
}
