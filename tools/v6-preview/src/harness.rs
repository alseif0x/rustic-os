// SPDX-License-Identifier: Apache-2.0
//! Shared compositor testbed, synchronized theme pack configuration, telemetry/notification
//! seeding, binary/legacy scene dispatch, and automated PNG QA checks for `rustic-v6-preview`.

use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::time::Instant;

use rustic_compositor::service::{CompositorService, HeadlessSink};
use rustic_compositor::wire::{
    ExtRequest, Request, SHELL_CFG_MASK_ACCENT, SHELL_CFG_MASK_THEME_PACK,
    SHELL_CFG_MASK_WALLPAPER, SHELL_CTRL_SET_BRIGHTNESS, encode_scene, pack_shell_config,
};
use rustic_sdk::rbus::Value;
use rustic_sdk::ui_kit::{AccentKind, ShellThemeSnapshot, ThemePack as SdkThemePack};
use rustic_ui::compositor::{PowerProfile, ShellTelemetry, ThemePack};
use rustic_ui::{
    ABS_MAX, InputEvent, MouseButton, PowerStatus, Rect, WindowId, encode_surface_png,
};

use crate::scene_conv::{DecodedScene, convert_scene_payload};

/// Shared VMO scratch buffer capacity (`256 KiB`) for large binary `scene_bin` windows.
const PREVIEW_VMO_BYTES: usize = 256 * 1024;

/// Synchronized theme pack, accent, and wallpaper configuration shared identically between
/// the compositor shell and every rendered application.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThemeSpec {
    pub name: &'static str,
    pub pack: ThemePack,
    pub sdk_pack: SdkThemePack,
    pub dark: bool,
    pub accent_id: u8,
    pub accent: AccentKind,
    pub accent_wire: &'static str,
    pub wp_id: u8,
    pub wp_wire: &'static str,
}

impl ThemeSpec {
    /// Resolves a CLI theme name into a synchronized compositor + SDK theme specification.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "obsidian" => Some(Self {
                name: "obsidian",
                pack: ThemePack::Obsidian,
                sdk_pack: SdkThemePack::Obsidian,
                dark: true,
                accent_id: 1,
                accent: AccentKind::Azure,
                accent_wire: "azure",
                wp_id: 1,
                wp_wire: "fjord",
            }),
            "alabaster" => Some(Self {
                name: "alabaster",
                pack: ThemePack::Alabaster,
                sdk_pack: SdkThemePack::Alabaster,
                dark: false,
                accent_id: 1,
                accent: AccentKind::Azure,
                accent_wire: "azure",
                wp_id: 2,
                wp_wire: "alabaster",
            }),
            "tokyo-night" => Some(Self {
                name: "tokyo-night",
                pack: ThemePack::TokyoNight,
                sdk_pack: SdkThemePack::TokyoNight,
                dark: true,
                accent_id: 3,
                accent: AccentKind::Amethyst,
                accent_wire: "amethyst",
                wp_id: 1,
                wp_wire: "fjord",
            }),
            "catppuccin" => Some(Self {
                name: "catppuccin",
                pack: ThemePack::CatppuccinMocha,
                sdk_pack: SdkThemePack::CatppuccinMocha,
                dark: true,
                accent_id: 3,
                accent: AccentKind::Amethyst,
                accent_wire: "amethyst",
                wp_id: 3,
                wp_wire: "carbon",
            }),
            "nord" => Some(Self {
                name: "nord",
                pack: ThemePack::Nord,
                sdk_pack: SdkThemePack::Nord,
                dark: true,
                accent_id: 1,
                accent: AccentKind::Azure,
                accent_wire: "azure",
                wp_id: 1,
                wp_wire: "fjord",
            }),
            _ => None,
        }
    }

    /// Returns the exact `ShellThemeSnapshot` matching the compositor's active shell config.
    pub fn snapshot(&self) -> ShellThemeSnapshot {
        ShellThemeSnapshot {
            dark: self.dark,
            theme_pack: self.sdk_pack,
            accent: self.accent,
            wallpaper: String::from(self.wp_wire),
            layout_mode: String::from("dock"),
            top_bar_mode: String::from("adaptive"),
            controls_side: String::from("right"),
        }
    }

    /// Returns the `ui.shell_config` RBus response map consumed by live apps during preview runs.
    pub fn shell_config_value(&self) -> Value {
        Value::Map(vec![
            (
                String::from("theme"),
                Value::Str(String::from(if self.dark { "dark" } else { "light" })),
            ),
            (
                String::from("theme_pack"),
                Value::Str(String::from(self.sdk_pack.as_str())),
            ),
            (
                String::from("accent"),
                Value::Str(String::from(self.accent_wire)),
            ),
            (
                String::from("wallpaper"),
                Value::Str(String::from(self.wp_wire)),
            ),
            (String::from("layout"), Value::Str(String::from("dock"))),
            (String::from("topbar"), Value::Str(String::from("adaptive"))),
            (String::from("controls"), Value::Str(String::from("right"))),
        ])
    }
}

/// Summary statistics accumulated during a preview generation run.
#[derive(Clone, Debug, Default)]
pub struct QaStats {
    pub pngs_written: usize,
    pub scene_bin_apps_decoded: usize,
    pub total_windows_rendered: usize,
}

/// Advances compositor spring and tween animations until all overlays/windows settle cleanly.
pub fn settle_animations(svc: &mut CompositorService<HeadlessSink>) {
    for _ in 0..80 {
        if !svc.tick_animations(20) {
            break;
        }
    }
    svc.render_and_blit();
}

/// Seeds realistic system notifications into the Notification Center inbox while clearing
/// transient floating toasts so they do not obscure desktop window screenshots.
pub fn seed_notifications(svc: &mut CompositorService<HeadlessSink>) {
    let notes = [
        "Wi-Fi Connected\nAssociated with HEMMET_AJ (WPA3 · 5 GHz · -51 dBm)",
        "RusticFS CoW Snapshot\nCreated pre-v6-5.3.0 recovery snapshot on /",
        "Agent Guard\nMission #1 (Fix discounts) ready for diff review",
        "System Updates\nSlot B health confirmed — RusticOS 6.0.0+v6 up to date",
        "Backup Complete\nEncrypted /vault mirror verified with zero errors",
        "Thermal Profile\nBalanced HWP active — CPU 51.0 C, Battery 96% AC",
    ];
    let mut vmo = vec![0u8; 4096];
    for msg in notes {
        let b = msg.as_bytes();
        vmo[..b.len()].copy_from_slice(b);
        let rep = svc.dispatch(
            Request::Notify {
                in_offset: 0,
                in_len: b.len() as u64,
            },
            Some(&mut vmo),
        );
        assert_eq!(rep.status, 0, "Request::Notify failed for {msg}");
    }
    // Clear ephemeral floating toast strip while keeping all 6 entries in Notification Center inbox.
    let clear = svc.dispatch(
        Request::Notify {
            in_offset: 0,
            in_len: 0,
        },
        None,
    );
    assert_eq!(clear.status, 0, "clear floating toast strip failed");
}

/// Creates a `CompositorService` configured with synchronized theme pack, accent, wallpaper,
/// bare `23:45` clock, realistic battery/volume/Wi-Fi telemetry, `HEMMET_AJ` SSID, `82%` OLED
/// brightness, and Notification Center inbox history.
pub fn new_service(
    phys_w: u32,
    phys_h: u32,
    ds: u8,
    spec: ThemeSpec,
) -> CompositorService<HeadlessSink> {
    let mut svc = CompositorService::new_hidpi(phys_w, phys_h, ds, HeadlessSink);

    let mask = SHELL_CFG_MASK_THEME_PACK | SHELL_CFG_MASK_ACCENT | SHELL_CFG_MASK_WALLPAPER;
    let packed = pack_shell_config(spec.accent_id, spec.wp_id, 0, 0, 0, spec.pack as u8, mask);
    let cfg_rep = svc.dispatch(Request::Ext(ExtRequest::SetShellConfig(packed)), None);
    assert_eq!(cfg_rep.status, 0, "SetShellConfig failed");

    // Populate bare "23:45" clock (verifying bare HH:MM split_status_clock fix),
    // Thu Dec 31 2026 calendar date, 80% volume, and 96% AC battery power telemetry.
    let mut vmo = vec![0u8; 4096];
    let status = b"23:45";
    vmo[..status.len()].copy_from_slice(status);
    let packed_ymd: u64 = (2026u64 << 16) | (12u64 << 8) | 31u64;
    let packed_power = PowerStatus {
        ac_online: true,
        battery_present: true,
        battery_pct: 96,
        temp_deci_c: 510,
    }
    .pack_u64();
    let st_rep = svc.dispatch(
        Request::SetStatus {
            in_offset: 0,
            in_len: status.len() as u64,
            volume_tagged: 80 | 0x8000_0000,
            packed_ymd,
            packed_power,
        },
        Some(&mut vmo),
    );
    assert_eq!(st_rep.status, 0, "SetStatus failed");

    // Live shell telemetry: Wi-Fi connected (-51 dBm), Bluetooth enabled, CoW healthy, SSH active.
    let telemetry = ShellTelemetry {
        cpu_pct: 18,
        ram_pct: 34,
        pending_approvals: 2,
        fps: 60,
        power_profile: PowerProfile::Balanced,
        ssh_active: true,
        cow_healthy: true,
        net_online: true,
        bt_enabled: true,
        wifi_connected: true,
        wifi_rssi: -51,
    };
    let tel_rep = svc.dispatch(
        Request::Ext(ExtRequest::SetTelemetry(telemetry.pack_u64())),
        None,
    );
    assert_eq!(tel_rep.status, 0, "SetTelemetry failed");

    // Live Wi-Fi SSID label ("HEMMET_AJ") displayed in Quick Settings.
    let ssid = b"HEMMET_AJ";
    vmo[..ssid.len()].copy_from_slice(ssid);
    let ssid_rep = svc.dispatch(
        Request::Ext(ExtRequest::SetWifiSsid(0, ssid.len() as u64)),
        Some(&mut vmo),
    );
    assert_eq!(ssid_rep.status, 0, "SetWifiSsid failed");

    // OLED display brightness at 82% for Quick Settings slider parity.
    let br_rep = svc.dispatch(
        Request::Ext(ExtRequest::ShellControl(SHELL_CTRL_SET_BRIGHTNESS, 82, 0)),
        None,
    );
    assert_eq!(br_rep.status, 0, "SHELL_CTRL_SET_BRIGHTNESS failed");

    seed_notifications(&mut svc);
    settle_animations(&mut svc);
    svc
}

/// Clicks the Top Bar clock pill to open the Calendar & Notification Center popover,
/// settles its slide-in animation, and asserts the popover is open.
pub fn open_notification_center(svc: &mut CompositorService<HeadlessSink>) {
    let clk = svc
        .desktop()
        .clock_rect()
        .expect("Top Bar clock rect must exist");
    let max_x = svc.desktop().surface().width().saturating_sub(1).max(1);
    let max_y = svc.desktop().surface().height().saturating_sub(1).max(1);
    let cx = (clk.x + (clk.w as i32) / 2).clamp(0, max_x as i32) as u64;
    let cy = (clk.y + (clk.h as i32) / 2).clamp(0, max_y as i32) as u64;
    let x_norm = ((cx * u64::from(ABS_MAX) + u64::from(max_x) / 2) / u64::from(max_x)) as u16;
    let y_norm = ((cy * u64::from(ABS_MAX) + u64::from(max_y) / 2) / u64::from(max_y)) as u16;

    svc.handle_input_event(InputEvent::PointerMoveAbs { x_norm, y_norm });
    svc.handle_input_event(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: true,
    });
    svc.handle_input_event(InputEvent::PointerButton {
        button: MouseButton::Left,
        pressed: false,
    });
    settle_animations(svc);
    assert_eq!(
        svc.desktop().active_tray_popup(),
        Some("calendar"),
        "clicking Top Bar clock must open Notification Center popover"
    );
}

/// Opens a compositor window and submits a pre-decoded [`DecodedScene`] (from either
/// binary `scene_bin` or legacy map `cmds`), updating QA statistics.
pub fn open_and_set_decoded_scene(
    svc: &mut CompositorService<HeadlessSink>,
    pid: u64,
    title: &str,
    bounds: Rect,
    flags: u8,
    decoded: &DecodedScene,
    qa: &mut QaStats,
) -> WindowId {
    assert!(
        !decoded.nodes.is_empty(),
        "window `{title}` emitted zero semantic nodes"
    );
    assert!(
        !decoded.cmds.is_empty(),
        "window `{title}` emitted zero draw commands"
    );
    let mut vmo = vec![0u8; PREVIEW_VMO_BYTES];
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
    assert_eq!(
        rep.status, 0,
        "OpenWindow failed for `{title}`: status={}",
        rep.status
    );
    let wid = rep.w1 as WindowId;

    let encoded = encode_scene(&decoded.nodes, &decoded.cmds)
        .unwrap_or_else(|err| panic!("encode_scene failed for `{title}`: status={err}"));
    assert!(
        encoded.len() <= vmo.len(),
        "encoded scene for `{title}` ({} B) exceeds {} KiB VMO",
        encoded.len(),
        PREVIEW_VMO_BYTES / 1024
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
        "SetScene failed for `{title}`: status={}",
        srep.status
    );
    qa.total_windows_rendered += 1;
    if decoded.used_scene_bin {
        qa.scene_bin_apps_decoded += 1;
    }
    wid
}

/// Convenience helper for legacy `(nodes, cmds)` apps.
#[allow(clippy::too_many_arguments)]
pub fn open_and_set_scene(
    svc: &mut CompositorService<HeadlessSink>,
    pid: u64,
    title: &str,
    bounds: Rect,
    flags: u8,
    raw_nodes: &[Value],
    raw_cmds: &[Value],
    qa: &mut QaStats,
) -> WindowId {
    let decoded = convert_scene_payload(title, raw_nodes, Some(raw_cmds), None);
    open_and_set_decoded_scene(svc, pid, title, bounds, flags, &decoded, qa)
}

/// Settles animations, composites the frame, runs automated pixel QA assertions
/// (exact resolution, non-blank color diversity, PNG signature), and writes the PNG to disk.
pub fn save_shot(
    svc: &mut CompositorService<HeadlessSink>,
    out_path: &Path,
    expected_w: u32,
    expected_h: u32,
    qa: &mut QaStats,
) {
    let t0 = Instant::now();
    settle_animations(svc);
    let surf = svc.desktop().surface();
    assert_eq!(
        (surf.width(), surf.height()),
        (expected_w, expected_h),
        "surface dimensions mismatch for {}",
        out_path.display()
    );

    // Automated non-blank frame verification across an evenly strided sample grid.
    let pixels = surf.pixels();
    assert_eq!(
        pixels.len(),
        (expected_w as usize) * (expected_h as usize),
        "pixel buffer size mismatch for {}",
        out_path.display()
    );
    let mut distinct = HashSet::new();
    let mut non_black = 0usize;
    let step = (pixels.len() / 8192).max(1);
    for &px in pixels.iter().step_by(step) {
        let rgb = px & 0x00FF_FFFF;
        if rgb != 0 {
            non_black += 1;
        }
        distinct.insert(rgb);
    }
    assert!(
        non_black > 64 && distinct.len() >= 16,
        "rendered frame {} appears blank or collapsed (non_black={}, distinct_rgb={})",
        out_path.display(),
        non_black,
        distinct.len()
    );

    let (w, h, png) = encode_surface_png(surf, None).expect("encode_surface_png");
    assert_eq!((w, h), (expected_w, expected_h));
    assert!(
        png.len() > 1024 && png.starts_with(b"\x89PNG\r\n\x1a\n"),
        "invalid or unexpectedly tiny PNG for {} ({} bytes)",
        out_path.display(),
        png.len()
    );
    fs::write(out_path, &png).expect("write png");
    qa.pngs_written += 1;

    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!(
        "  {} ({}x{}, {:.1} KiB, {} colors, {:.1} ms)",
        out_path.display(),
        w,
        h,
        png.len() as f64 / 1024.0,
        distinct.len(),
        ms
    );
}
