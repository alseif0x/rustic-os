// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 Compatibility (Linux & Windows) tab (`M105`) for RusticOS Settings.
//!
//! Hydrates live Linux & Windows App-Domain telemetry (`apps.status`), isolated per-app Wine
//! prefixes (`apps.wine_prefixes`), and discovered guest desktop applications (`apps.list`),
//! and exposes domain enable toggles, VM RAM budget pills, Default Browser routing, one-click
//! Wine prefix reset (`apps.wine_reset_prefix`), and quick-launch controls (`apps.launch`).

use alloc::{format, string::String, vec::Vec};
use rustic_sdk::{
    rbus::Value,
    ui_kit::{
        BadgeTone, ButtonStyle, FAMILY_SANS, SceneBuilder, ThemePalette, WEIGHT_BOLD,
        WEIGHT_REGULAR, center_text_y,
    },
};

pub use super::compat_model::{
    CompatAppRow, CompatState, MAX_VISIBLE_COMPAT_APPS, MAX_VISIBLE_WINE_PREFIXES,
    NODE_BTN_COMPAT_APP_LAUNCH_BASE, NODE_BTN_COMPAT_APP_NEXT, NODE_BTN_COMPAT_APP_PREV,
    NODE_BTN_COMPAT_BROWSER_AUTO, NODE_BTN_COMPAT_BROWSER_FIREFOX, NODE_BTN_COMPAT_BROWSER_LITE,
    NODE_BTN_COMPAT_LINUX_TOGGLE, NODE_BTN_COMPAT_PFX_NEXT, NODE_BTN_COMPAT_PFX_PREV,
    NODE_BTN_COMPAT_PFX_RESET_BASE, NODE_BTN_COMPAT_RAM_512, NODE_BTN_COMPAT_RAM_1024,
    NODE_BTN_COMPAT_RAM_2048, NODE_BTN_COMPAT_REFRESH, NODE_BTN_COMPAT_WIN_TOGGLE, NODE_TAB_COMPAT,
    WinePrefixRow, parse_compat_apps_tsv, parse_wine_prefixes_tsv, refresh_compat,
};
pub(super) use super::compat_model::{
    apply_apps_status_payload, handle_compat_click, read_bool, read_str, read_u64, resp_err_detail,
};
use super::scene::{choice_style, fit_line};
use super::scene_compat_mac as mac;
use super::scene_v6::{
    begin_v6_shell, clamped_scroll, clip_viewport_nodes, finish_v6_shell, scrolled_item_y,
};
use super::wifi_flow::tab_index;
use super::{SettingsState, SettingsTab};

/// Virtual scrollable content height of the Compatibility tab.
pub(super) const COMPAT_CONTENT_H: u64 = 424;

#[allow(clippy::too_many_arguments)]
pub(super) fn draw_pager(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    ids: (u64, u64),
    names: (&str, &str),
    page: usize,
    total: usize,
    inner_x: u64,
    inner_w: u64,
    y: u64,
) {
    let btns = [
        (
            ids.0,
            names.0,
            "Prev",
            page > 0,
            inner_w.saturating_sub(118),
        ),
        (
            ids.1,
            names.1,
            "Next",
            page + 1 < total,
            inner_w.saturating_sub(56),
        ),
    ];
    for (id, name, lbl, enabled, dx) in btns {
        let st = if enabled {
            ButtonStyle::Secondary
        } else {
            ButtonStyle::Ghost
        };
        sb.button(id, name, lbl, st, inner_x + dx, y, 56, 20, pal);
    }
}

fn draw_linux_card(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    state: &SettingsState,
    x: u64,
    cw: u64,
    card_y: u64,
) {
    let (inner_x, inner_w, c) = (x + 12, cw.saturating_sub(24), &state.compat);
    sb.card(pal, x, card_y, cw, 110, 10);

    let active_br = if state.effective_browser == "firefox" {
        "Firefox"
    } else {
        "Lite"
    };
    let vm_st = if c.linux_running {
        "RUNNING"
    } else {
        "STANDBY"
    };
    let hdr = format!("Linux App-Domain: {vm_st} | Browser: {active_br}");
    let hdr_fg = if c.linux_running {
        pal.success
    } else {
        pal.text_muted
    };
    sb.text_px(
        inner_x,
        card_y + 5,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        hdr_fg,
        &fit_line(&hdr, inner_w),
    );

    let b_y = card_y + 23;
    let ok_tone = |ok| {
        if ok {
            BadgeTone::Success
        } else {
            BadgeTone::Neutral
        }
    };
    let b_tone = if c.bundle_present {
        BadgeTone::Info
    } else {
        BadgeTone::Warning
    };
    for (lbl, tone, dx, bw) in [
        ("Wayland", ok_tone(c.wayland_ready), 0u64, 68u64),
        ("Firefox", ok_tone(c.firefox_available), 74, 68),
        ("/home", ok_tone(c.home_mounted), 148, 54),
        ("Bundle", b_tone, 208, 62),
    ] {
        sb.badge(lbl, tone, inner_x + dx, b_y, bw, 18, pal);
    }
    let distro = if c.distro.is_empty() {
        "standby"
    } else {
        c.distro.as_str()
    };
    let meta = format!("{distro} | {} proc", c.running_count);
    sb.text_px(
        inner_x + 276,
        center_text_y(b_y, 18, 11),
        11,
        WEIGHT_REGULAR,
        FAMILY_SANS,
        pal.text_secondary,
        &fit_line(&meta, inner_w.saturating_sub(276)),
    );

    let r1_y = card_y + 47;
    let wide = inner_w >= 540;
    let (wt, w5, w10, w20) = if wide {
        (116u64, 86u64, 92u64, 92u64)
    } else {
        (104u64, 68u64, 72u64, 72u64)
    };
    let wr = inner_w.saturating_sub(wt + w5 + w10 + w20 + 24).max(72);
    let lin_st = if c.linux_enabled {
        ButtonStyle::Success
    } else {
        ButtonStyle::Warning
    };
    let mut bx = inner_x;
    for (id, name, lbl, st, bw) in [
        (
            NODE_BTN_COMPAT_LINUX_TOGGLE,
            "CompatLinuxToggle",
            if c.linux_enabled {
                "Linux: ON"
            } else {
                "Linux: OFF"
            },
            lin_st,
            wt,
        ),
        (
            NODE_BTN_COMPAT_RAM_512,
            "CompatRam512",
            if wide { "512 MiB" } else { "512M" },
            choice_style(c.ram_mib <= 512),
            w5,
        ),
        (
            NODE_BTN_COMPAT_RAM_1024,
            "CompatRam1024",
            if wide { "1024 MiB" } else { "1024M" },
            choice_style(c.ram_mib > 512 && c.ram_mib <= 1024),
            w10,
        ),
        (
            NODE_BTN_COMPAT_RAM_2048,
            "CompatRam2048",
            if wide { "2048 MiB" } else { "2048M" },
            choice_style(c.ram_mib > 1024),
            w20,
        ),
        (
            NODE_BTN_COMPAT_REFRESH,
            "CompatRefresh",
            "Refresh",
            ButtonStyle::Secondary,
            wr,
        ),
    ] {
        sb.button(id, name, lbl, st, bx, r1_y, bw, 24, pal);
        bx += bw + 6;
    }

    let r2_y = card_y + 77;
    sb.text_px(
        inner_x,
        center_text_y(r2_y, 24, 11),
        11,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_secondary,
        "Browser:",
    );
    let br_bw = (inner_w.saturating_sub(84)) / 3;
    for (i, (id, name, lbl, active)) in [
        (
            NODE_BTN_COMPAT_BROWSER_AUTO,
            "CompatBrowserAuto",
            "Auto (Firefox)",
            state.default_browser == "auto",
        ),
        (
            NODE_BTN_COMPAT_BROWSER_FIREFOX,
            "CompatBrowserFirefox",
            "Firefox",
            state.default_browser == "firefox",
        ),
        (
            NODE_BTN_COMPAT_BROWSER_LITE,
            "CompatBrowserLite",
            "Lite",
            state.default_browser == "browser-tab",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let px = inner_x + 72 + (i as u64) * (br_bw + 6);
        sb.button(
            id,
            name,
            lbl,
            choice_style(active),
            px,
            r2_y,
            br_bw,
            24,
            pal,
        );
    }
}

pub(super) fn draw_windows_card(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    c: &CompatState,
    x: u64,
    cw: u64,
    card_y: u64,
) {
    let (inner_x, inner_w) = (x + 12, cw.saturating_sub(24));
    sb.card(pal, x, card_y, cw, 138, 10);

    let pfx_total = c.wine_prefix_count.max(c.prefixes.len() as u64);
    let pfx_pages = c.prefix_total_pages();
    let pfx_page = c.prefix_page.min(pfx_pages.saturating_sub(1));
    let show_pager = c.prefixes.len() > MAX_VISIBLE_WINE_PREFIXES;
    let vm_st = if c.windows_running {
        "RUNNING"
    } else {
        "STANDBY"
    };
    let hdr = if show_pager {
        format!(
            "Windows App-Domain: {vm_st} | Prefixes: {pfx_total} ({}/{pfx_pages})",
            pfx_page + 1
        )
    } else {
        format!("Windows App-Domain (Wine): {vm_st} | Prefixes: {pfx_total}")
    };
    let hdr_w = mac::domain_header_width(inner_w, show_pager);
    let hdr_fg = if c.windows_running {
        pal.success
    } else {
        pal.text_muted
    };
    sb.text_px(
        inner_x,
        card_y + 6,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        hdr_fg,
        &fit_line(&hdr, hdr_w),
    );
    let (dom, sw_y) = (c.mac.active_domain, card_y + 4);
    mac::draw_domain_switcher(sb, pal, dom, inner_x, inner_w, sw_y, show_pager);
    if show_pager {
        draw_pager(
            sb,
            pal,
            (NODE_BTN_COMPAT_PFX_PREV, NODE_BTN_COMPAT_PFX_NEXT),
            ("CompatPfxPrev", "CompatPfxNext"),
            pfx_page,
            pfx_pages,
            inner_x,
            inner_w,
            card_y + 4,
        );
    }

    let w_row_y = card_y + 26;
    let rt_lbl = if c.wine_runtime.is_empty() {
        String::from("No Wine")
    } else {
        fit_line(&c.wine_runtime, 88)
    };
    let rt_tone = if c.wine_runtime.is_empty() {
        BadgeTone::Neutral
    } else {
        BadgeTone::Info
    };
    let dx_tone = if c.dxvk_enabled {
        BadgeTone::Success
    } else {
        BadgeTone::Neutral
    };
    let pkg_tone = if c.win_bundle_present {
        BadgeTone::Info
    } else {
        BadgeTone::Warning
    };
    for (lbl, tone, dx, bw) in [
        (rt_lbl.as_str(), rt_tone, 0u64, 102u64),
        (
            if c.dxvk_enabled {
                "DXVK: ON"
            } else {
                "DXVK: OFF"
            },
            dx_tone,
            108,
            84,
        ),
        (
            if c.win_bundle_present {
                "WinPkg"
            } else {
                "No Pkg"
            },
            pkg_tone,
            198,
            68,
        ),
    ] {
        sb.badge(lbl, tone, inner_x + dx, w_row_y + 2, bw, 20, pal);
    }
    let win_st = if c.windows_enabled {
        ButtonStyle::Success
    } else {
        ButtonStyle::Warning
    };
    let win_lbl = if c.windows_enabled {
        "Windows: ON"
    } else {
        "Windows: OFF"
    };
    sb.button(
        NODE_BTN_COMPAT_WIN_TOGGLE,
        "CompatWinToggle",
        win_lbl,
        win_st,
        inner_x + inner_w.saturating_sub(128),
        w_row_y,
        128,
        24,
        pal,
    );

    if c.prefixes.is_empty() {
        sb.text_px(
            inner_x,
            card_y + 62,
            11,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            pal.text_muted,
            &fit_line(
                "No isolated Wine prefixes yet (use 'wine <app.exe>' to create one).",
                inner_w,
            ),
        );
        return;
    }
    let (reset_w, info_w) = (64u64, inner_w.saturating_sub(72));
    let reset_x = inner_x + info_w + 8;
    for (idx, pfx) in c
        .prefixes
        .iter()
        .skip(pfx_page * MAX_VISIBLE_WINE_PREFIXES)
        .take(MAX_VISIBLE_WINE_PREFIXES)
        .enumerate()
    {
        let row_y = card_y + 56 + (idx as u64) * 26;
        let bg = if idx % 2 == 1 {
            pal.bg_row_alt
        } else {
            pal.bg_elevated
        };
        sb.rounded_rect(inner_x, row_y, info_w, 22, 6, bg);
        let line = format!(
            "{} | {} | DXVK:{} | {} exe",
            pfx.prefix,
            pfx.runtime,
            if pfx.dxvk { "ON" } else { "OFF" },
            pfx.exe_count
        );
        sb.text_px(
            inner_x + 8,
            center_text_y(row_y, 22, 11),
            11,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            pal.text_primary,
            &fit_line(&line, info_w.saturating_sub(16)),
        );
        sb.button(
            NODE_BTN_COMPAT_PFX_RESET_BASE + idx as u64,
            &format!("CompatPfxReset{idx}"),
            "Reset",
            ButtonStyle::Warning,
            reset_x,
            row_y,
            reset_w,
            22,
            pal,
        );
    }
}

fn draw_apps_card(
    sb: &mut SceneBuilder,
    pal: &ThemePalette,
    c: &CompatState,
    x: u64,
    cw: u64,
    card_y: u64,
) {
    let (inner_x, inner_w) = (x + 12, cw.saturating_sub(24));
    sb.card(pal, x, card_y, cw, 114, 10);

    let app_total = c.installed_count.max(c.apps.len() as u64);
    let app_pages = c.app_total_pages();
    let app_page = c.app_page.min(app_pages.saturating_sub(1));
    let show_pager = c.apps.len() > MAX_VISIBLE_COMPAT_APPS;
    let hdr = if show_pager {
        format!(
            "Discovered Apps ({app_total}, page {}/{app_pages})",
            app_page + 1
        )
    } else {
        format!("Discovered Apps ({app_total})")
    };
    let hdr_w = if show_pager {
        inner_w.saturating_sub(124)
    } else {
        inner_w
    };
    sb.text_px(
        inner_x,
        card_y + 6,
        12,
        WEIGHT_BOLD,
        FAMILY_SANS,
        pal.text_primary,
        &fit_line(&hdr, hdr_w),
    );
    if show_pager {
        draw_pager(
            sb,
            pal,
            (NODE_BTN_COMPAT_APP_PREV, NODE_BTN_COMPAT_APP_NEXT),
            ("CompatAppPrev", "CompatAppNext"),
            app_page,
            app_pages,
            inner_x,
            inner_w,
            card_y + 4,
        );
    }

    if c.apps.is_empty() {
        sb.text_px(
            inner_x,
            card_y + 38,
            11,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            pal.text_muted,
            &fit_line(
                "No Linux, Windows, macOS, Android, or iOS apps discovered yet (click Refresh).",
                inner_w,
            ),
        );
        return;
    }
    let (launch_w, info_w, badge_w) = (68u64, inner_w.saturating_sub(76), 64u64);
    let launch_x = inner_x + info_w + 8;
    for (idx, app) in c
        .apps
        .iter()
        .skip(app_page * MAX_VISIBLE_COMPAT_APPS)
        .take(MAX_VISIBLE_COMPAT_APPS)
        .enumerate()
    {
        let row_y = card_y + 30 + (idx as u64) * 26;
        let bg = if idx % 2 == 1 {
            pal.bg_row_alt
        } else {
            pal.bg_elevated
        };
        sb.rounded_rect(inner_x, row_y, info_w, 22, 6, bg);
        let (dom_lbl, dom_tone) = mac::compat_domain_badge(&app.domain);
        sb.badge(dom_lbl, dom_tone, inner_x + 4, row_y + 2, badge_w, 18, pal);
        let label = if app.categories.is_empty() {
            format!("{} ({})", app.name, app.id)
        } else {
            format!("{} — {}", app.name, app.categories)
        };
        sb.text_px(
            inner_x + badge_w + 10,
            center_text_y(row_y, 22, 11),
            11,
            WEIGHT_REGULAR,
            FAMILY_SANS,
            pal.text_primary,
            &fit_line(&label, info_w.saturating_sub(badge_w + 16)),
        );
        sb.button(
            NODE_BTN_COMPAT_APP_LAUNCH_BASE + idx as u64,
            &format!("CompatAppLaunch{idx}"),
            "Launch",
            ButtonStyle::ActivePill,
            launch_x,
            row_y,
            launch_w,
            22,
            pal,
        );
    }
}

pub(super) fn build_compat_scene(
    state: &SettingsState,
    w: u64,
    h: u64,
) -> (Vec<Value>, Vec<Value>) {
    let (mut sb, pal, lay) =
        begin_v6_shell(state, w, h, "Compat (Linux/Win/macOS/Android/iOS)", false);
    let vp = lay.viewport;
    let scroll = clamped_scroll(
        state.scroll[tab_index(SettingsTab::Compat)],
        COMPAT_CONTENT_H,
        vp,
    );
    let off = scroll.offset_y;

    let vp_nodes_start = sb.nodes.len();
    sb.push_clip(vp.x, vp.y, vp.w, vp.h, 0);
    if let Some(y1) = scrolled_item_y(2, 110, off, vp) {
        draw_linux_card(&mut sb, &pal, state, lay.content.x, lay.content.w, y1);
    }
    if let Some(y2) = scrolled_item_y(118, 138, off, vp) {
        mac::draw_compat_domain_card(
            &mut sb,
            &pal,
            &state.compat,
            lay.content.x,
            lay.content.w,
            y2,
        );
    }
    if let Some(y3) = scrolled_item_y(262, 148, off, vp) {
        draw_apps_card(
            &mut sb,
            &pal,
            &state.compat,
            lay.content.x,
            lay.content.w,
            y3,
        );
    }
    sb.pop_clip();
    clip_viewport_nodes(&mut sb, vp, vp_nodes_start);
    scroll.draw_scrollbar(&mut sb, vp, &pal);

    finish_v6_shell(sb, &pal, &lay, state)
}

#[cfg(test)]
mod tests {
    use alloc::{string::String, vec, vec::Vec};
    use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};

    use super::*;
    use crate::app::{
        NODE_BTN_CLOSE, NODE_WINDOW, SettingsBus, SettingsConfig, SettingsTab, build_scene,
        execute, refresh_state,
    };

    fn kb(k: &str, v: bool) -> (String, Value) {
        (String::from(k), Value::Bool(v))
    }
    fn ks(k: &str, v: &str) -> (String, Value) {
        (String::from(k), Value::Str(String::from(v)))
    }
    fn ku(k: &str, v: u64) -> (String, Value) {
        (String::from(k), Value::U64(v))
    }

    struct MockCompatBus {
        default_browser: String,
        linux_enabled: bool,
        windows_enabled: bool,
        ram_mib: u64,
        prefixes_tsv: String,
        apps_tsv: String,
        apps_err: Option<RBusError>,
        set_config_calls: Vec<(String, String)>,
        reset_calls: Vec<String>,
        launch_calls: Vec<(String, String)>,
        events: Vec<(u64, &'static str, &'static str)>,
        closed: bool,
    }

    impl Default for MockCompatBus {
        fn default() -> Self {
            Self {
                default_browser: String::from("auto"),
                linux_enabled: true,
                windows_enabled: true,
                ram_mib: 1024,
                prefixes_tsv: String::from(
                    "notepadpp\twine-wow64\t1\t2\tready\n\
                     blender-win\tproton-ge\t1\t3\tready\n\
                     putty\twine-wow64\t0\t1\tready\n\
                     foobar2000\tproton-ge\t1\t1\tready\n",
                ),
                apps_tsv: String::from(
                    "gimp\tGIMP Image Editor\t/usr/bin/gimp\tlinux\tgimp\tGraphics\n\
                     notepadpp\tNotepad++\tnotepad++.exe\twindows\tnotepadpp\tEditor\n\
                     vlc\tVLC Media Player\t/usr/bin/vlc\tlinux\tvlc\tMedia\n\
                     putty\tPuTTY SSH\tputty.exe\twindows\tputty\tNetwork\n",
                ),
                apps_err: None,
                set_config_calls: Vec::new(),
                reset_calls: Vec::new(),
                launch_calls: Vec::new(),
                events: Vec::new(),
                closed: false,
            }
        }
    }

    impl SettingsBus for MockCompatBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            let ok = |payload| {
                Ok(CallResponse {
                    status: Ok(()),
                    new_version: None,
                    payload,
                    audit_seq: 1,
                })
            };
            let cnt = |s: &str| s.lines().filter(|l| !l.trim().is_empty()).count() as u64;
            match (req.service.as_str(), req.action.as_str()) {
                ("ui", "open") => ok(Value::Map(vec![ku("window_id", 5)])),
                ("ui", "close") => {
                    self.closed = true;
                    ok(Value::Null)
                }
                ("ui", "poll_event") => {
                    if let Some((nid, act, arg)) = self.events.first().copied() {
                        self.events.remove(0);
                        ok(Value::Map(vec![
                            kb("has_event", true),
                            ku("node_id", nid),
                            ks("action", act),
                            ks("arg", arg),
                        ]))
                    } else {
                        ok(Value::Map(vec![kb("has_event", false)]))
                    }
                }
                ("apps", _) if self.apps_err.is_some() => Err(self.apps_err.unwrap()),
                ("apps", "status") => {
                    let eff = if self.default_browser == "browser-tab" {
                        "browser-tab"
                    } else {
                        "firefox"
                    };
                    ok(Value::Map(vec![
                        kb("linux_running", true),
                        kb("windows_running", true),
                        ks("distro", "alpine"),
                        ks("kernel_ver", "6.12.24-appvm"),
                        kb("wayland_ready", true),
                        kb("firefox_available", true),
                        kb("wine_available", true),
                        kb("home_mounted", true),
                        kb("bundle_present", true),
                        kb("win_bundle_present", true),
                        ks("wine_runtime", "wine-wow64"),
                        kb("dxvk_enabled", true),
                        ku("wine_prefix_count", cnt(&self.prefixes_tsv)),
                        ks("default_browser", &self.default_browser),
                        ks("effective_browser", eff),
                        ku("installed_count", cnt(&self.apps_tsv)),
                        ku("running_count", 2),
                        kb("linux_enabled", self.linux_enabled),
                        kb("windows_enabled", self.windows_enabled),
                        ku("ram_mib", self.ram_mib),
                    ]))
                }
                ("apps", "wine_prefixes") => ok(Value::Map(vec![
                    ku("count", cnt(&self.prefixes_tsv)),
                    ks("prefixes", &self.prefixes_tsv),
                    ks("wine_runtime", "wine-wow64"),
                    kb("dxvk_enabled", true),
                    kb("win_bundle_present", true),
                    kb("windows_running", true),
                ])),
                ("apps", "list") => ok(Value::Map(vec![
                    ku("count", cnt(&self.apps_tsv)),
                    ks("apps", &self.apps_tsv),
                    ks("procs", ""),
                ])),
                ("apps", "set_config") => {
                    if let Some(db) = req.arg("default_browser").and_then(Value::as_str) {
                        self.default_browser = String::from(db);
                        self.set_config_calls
                            .push((String::from("default_browser"), String::from(db)));
                    }
                    if let Some(en) = req.arg("linux_enabled").and_then(Value::as_bool) {
                        self.linux_enabled = en;
                        self.set_config_calls
                            .push((String::from("linux_enabled"), format!("{en}")));
                    }
                    if let Some(en) = req.arg("windows_enabled").and_then(Value::as_bool) {
                        self.windows_enabled = en;
                        self.set_config_calls
                            .push((String::from("windows_enabled"), format!("{en}")));
                    }
                    if let Some(ram) = req.arg("ram_mib").and_then(Value::as_u64) {
                        self.ram_mib = ram;
                        self.set_config_calls
                            .push((String::from("ram_mib"), format!("{ram}")));
                    }
                    ok(Value::Map(vec![
                        kb("ok", true),
                        ks("default_browser", &self.default_browser),
                        kb("linux_enabled", self.linux_enabled),
                        kb("windows_enabled", self.windows_enabled),
                        ku("ram_mib", self.ram_mib),
                    ]))
                }
                ("apps", "wine_reset_prefix") => {
                    let pfx = req.arg("prefix").and_then(Value::as_str).unwrap_or("");
                    self.reset_calls.push(String::from(pfx));
                    ok(Value::Map(vec![
                        kb("ok", true),
                        kb("queued", true),
                        ku("request_id", self.reset_calls.len() as u64),
                        ks("prefix", pfx),
                    ]))
                }
                ("apps", "launch") => {
                    let app_id = req.arg("app_id").and_then(Value::as_str).unwrap_or("");
                    let domain = req.arg("domain").and_then(Value::as_str).unwrap_or("linux");
                    self.launch_calls
                        .push((String::from(app_id), String::from(domain)));
                    ok(Value::Map(vec![
                        kb("ok", true),
                        kb("queued", true),
                        ku("request_id", self.launch_calls.len() as u64),
                        ks("app_id", app_id),
                        ks("domain", domain),
                    ]))
                }
                _ => ok(Value::Null),
            }
        }
        fn sleep_briefly(&mut self) {}
    }

    fn assert_compat_scene_clean(state: &SettingsState, w: u64, h: u64) {
        let (nodes, cmds) = build_scene(state, w, h);
        assert!(
            cmds.len() < 160,
            "Compat ({w}x{h}) cmds={} >= 160",
            cmds.len()
        );
        let win = nodes
            .iter()
            .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_WINDOW))
            .expect("window node");
        let (win_w, win_h) = (
            win.get("w").and_then(Value::as_u64).unwrap(),
            win.get("h").and_then(Value::as_u64).unwrap(),
        );
        let rects: Vec<(u64, u64, u64, u64, u64)> = nodes
            .iter()
            .filter_map(|n| {
                let id = n.get("id").and_then(Value::as_u64)?;
                (id != NODE_WINDOW).then(|| {
                    (
                        id,
                        n.get("x").and_then(Value::as_u64).unwrap(),
                        n.get("y").and_then(Value::as_u64).unwrap(),
                        n.get("w").and_then(Value::as_u64).unwrap(),
                        n.get("h").and_then(Value::as_u64).unwrap(),
                    )
                })
            })
            .collect();
        for &(id, x, y, nw, nh) in &rects {
            assert!(
                x + nw <= win_w && y + nh <= win_h,
                "node {id} ({x},{y},{nw},{nh}) exceeds ({win_w}x{win_h})"
            );
        }
        for i in 0..rects.len() {
            for j in (i + 1)..rects.len() {
                let ((ia, ax, ay, aw, ah), (ib, bx, by, bw, bh)) = (rects[i], rects[j]);
                assert!(
                    !(ax < bx + bw && bx < ax + aw && ay < by + bh && by < ay + ah),
                    "nodes {ia} and {ib} overlap at {w}x{h}"
                );
            }
        }
        let texts: Vec<(u64, u64, u64, &str)> = cmds
            .iter()
            .filter(|c| {
                matches!(
                    c.get("kind").and_then(Value::as_str),
                    Some("text" | "text_px" | "text_mono")
                )
            })
            .map(|c| {
                let s = c.get("text").and_then(Value::as_str).unwrap();
                (
                    c.get("x").and_then(Value::as_u64).unwrap(),
                    c.get("y").and_then(Value::as_u64).unwrap(),
                    (s.chars().count() as u64) * 8,
                    s,
                )
            })
            .collect();
        for i in 0..texts.len() {
            let (ax, ay, aw, a_str) = texts[i];
            assert!(ay + 16 <= win_h, "text '{a_str}' overflows {win_h}");
            for &(bx, by, bw, b_str) in texts.iter().skip(i + 1) {
                assert!(
                    !(ax < bx + bw && bx < ax + aw && ay < by + 16 && by < ay + 16),
                    "text '{a_str}' overlaps '{b_str}' at {w}x{h}"
                );
            }
        }
    }

    #[test]
    fn compat_hydration_populates_status_prefixes_apps_and_tolerates_legacy_errors() {
        let mut bus = MockCompatBus::default();
        let mut state = SettingsState::default();
        refresh_state(&mut bus, &mut state);

        assert!(state.compat.loaded && state.compat.linux_running && state.compat.windows_running);
        assert_eq!(state.compat.distro, "alpine");
        assert!(state.compat.wayland_ready && state.compat.firefox_available);
        assert!(state.compat.home_mounted && state.compat.win_bundle_present);
        assert_eq!(state.compat.wine_runtime, "wine-wow64");
        assert!(state.compat.dxvk_enabled);
        assert_eq!(state.compat.prefixes.len(), 4);
        assert_eq!(state.compat.prefixes[0].prefix, "notepadpp");
        assert_eq!(state.compat.prefixes[1].runtime, "proton-ge");
        assert_eq!(state.compat.apps.len(), 4);
        assert_eq!(state.compat.apps[0].domain, "linux");
        assert_eq!(state.compat.apps[1].domain, "windows");
        assert_eq!(
            (
                state.default_browser.as_str(),
                state.effective_browser.as_str()
            ),
            ("auto", "firefox")
        );

        let mut legacy = MockCompatBus {
            apps_err: Some(RBusError::NotFound),
            ..MockCompatBus::default()
        };
        let mut fallback = SettingsState::default();
        refresh_state(&mut legacy, &mut fallback);
        assert!(
            !fallback.compat.loaded
                && fallback.compat.prefixes.is_empty()
                && fallback.compat.apps.is_empty()
        );
    }

    #[test]
    fn compat_tab_toggles_browser_ram_prefix_reset_and_quick_launch_end_to_end() {
        let mut bus = MockCompatBus {
            events: vec![
                (NODE_TAB_COMPAT, "click", ""),
                (NODE_BTN_COMPAT_LINUX_TOGGLE, "click", ""),
                (NODE_BTN_COMPAT_WIN_TOGGLE, "click", ""),
                (NODE_BTN_COMPAT_RAM_2048, "click", ""),
                (NODE_BTN_COMPAT_BROWSER_FIREFOX, "click", ""),
                (NODE_BTN_COMPAT_BROWSER_LITE, "click", ""),
                (NODE_BTN_COMPAT_PFX_RESET_BASE, "click", ""),
                (NODE_BTN_COMPAT_PFX_NEXT, "click", ""),
                (NODE_BTN_COMPAT_PFX_RESET_BASE, "click", ""),
                (NODE_BTN_COMPAT_APP_LAUNCH_BASE, "click", ""),
                (NODE_BTN_COMPAT_APP_LAUNCH_BASE + 1, "click", ""),
                (NODE_BTN_COMPAT_REFRESH, "click", ""),
                (NODE_BTN_CLOSE, "click", ""),
            ],
            ..MockCompatBus::default()
        };
        execute(&mut bus, &SettingsConfig::default()).unwrap();
        assert!(bus.closed && !bus.linux_enabled && !bus.windows_enabled);
        assert_eq!(bus.ram_mib, 2048);
        assert_eq!(bus.default_browser, "browser-tab");
        assert_eq!(
            bus.set_config_calls,
            vec![
                (String::from("linux_enabled"), String::from("false")),
                (String::from("windows_enabled"), String::from("false")),
                (String::from("ram_mib"), String::from("2048")),
                (String::from("default_browser"), String::from("firefox")),
                (String::from("default_browser"), String::from("browser-tab")),
            ]
        );
        assert_eq!(
            bus.reset_calls,
            vec![String::from("notepadpp"), String::from("foobar2000")]
        );
        assert_eq!(
            bus.launch_calls,
            vec![
                (String::from("gimp"), String::from("linux")),
                (String::from("notepadpp"), String::from("windows")),
            ]
        );
    }

    #[test]
    fn compat_tab_renders_zero_overlap_bounds_across_sizes_and_themes() {
        let mut bus = MockCompatBus::default();
        let mut state = SettingsState {
            active_tab: SettingsTab::Compat,
            ..SettingsState::default()
        };
        refresh_compat(&mut bus, &mut state);

        for theme in ["dark", "light"] {
            state.theme = String::from(theme);
            for (w, h) in [(800, 588), (600, 548), (560, 460)] {
                assert_compat_scene_clean(&state, w, h);
            }
        }

        let (nodes, cmds) = build_scene(&state, 600, 460);
        let tab = nodes
            .iter()
            .find(|n| n.get("id").and_then(Value::as_u64) == Some(NODE_TAB_COMPAT))
            .expect("TabCompat sidebar node");
        let sw = nodes
            .iter()
            .find(|n| n.get("name").and_then(Value::as_str) == Some("SwitchUser"))
            .expect("SwitchUser sidebar node");
        let tc_bottom = tab.get("y").and_then(Value::as_u64).unwrap()
            + tab.get("h").and_then(Value::as_u64).unwrap();
        let sw_top = sw.get("y").and_then(Value::as_u64).unwrap();
        assert!(tc_bottom + 12 <= sw_top);
        assert!(
            cmds.iter()
                .any(|c| c.get("text").and_then(Value::as_str) == Some("[Win]"))
        );
        assert!(
            cmds.iter()
                .any(|c| c.get("text").and_then(Value::as_str) == Some("[Linux]"))
        );
    }
}
