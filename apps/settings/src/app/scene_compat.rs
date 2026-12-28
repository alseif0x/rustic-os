// SPDX-License-Identifier: Apache-2.0
//! Aurora Forge v5 Compatibility (Linux & Windows) tab (`M105`) for RusticOS Settings.
//!
//! Hydrates live Linux & Windows App-Domain telemetry (`apps.status`), isolated per-app Wine
//! prefixes (`apps.wine_prefixes`), and discovered guest desktop applications (`apps.list`),
//! and exposes domain enable toggles, VM RAM budget pills, Default Browser routing, one-click
//! Wine prefix reset (`apps.wine_reset_prefix`), and quick-launch controls (`apps.launch`).

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::{
    rbus::{CallResponse, Value},
    ui_kit::{
        BadgeTone, ButtonStyle, FAMILY_SANS, SceneBuilder, ThemePalette, WEIGHT_BOLD,
        WEIGHT_REGULAR, center_text_y,
    },
};

use super::actions::set_default_browser;
use super::scene::{begin_settings_shell, choice_style, finish_settings_shell, fit_line};
use super::scene_compat_mac as mac;
use super::scene_compat_mobile as mobile;
use super::{SettingsBus, SettingsState, SettingsTab, rbus_req};

pub const NODE_TAB_COMPAT: u64 = 150;
pub const NODE_BTN_COMPAT_LINUX_TOGGLE: u64 = 151;
pub const NODE_BTN_COMPAT_RAM_512: u64 = 152;
pub const NODE_BTN_COMPAT_RAM_1024: u64 = 153;
pub const NODE_BTN_COMPAT_RAM_2048: u64 = 154;
pub const NODE_BTN_COMPAT_BROWSER_AUTO: u64 = 155;
pub const NODE_BTN_COMPAT_BROWSER_FIREFOX: u64 = 156;
pub const NODE_BTN_COMPAT_BROWSER_LITE: u64 = 157;
pub const NODE_BTN_COMPAT_REFRESH: u64 = 158;
pub const NODE_BTN_COMPAT_WIN_TOGGLE: u64 = 159;
pub const NODE_BTN_COMPAT_PFX_PREV: u64 = 160;
pub const NODE_BTN_COMPAT_PFX_NEXT: u64 = 161;
pub const NODE_BTN_COMPAT_PFX_RESET_BASE: u64 = 162;
pub const NODE_BTN_COMPAT_APP_PREV: u64 = 166;
pub const NODE_BTN_COMPAT_APP_NEXT: u64 = 167;
pub const NODE_BTN_COMPAT_APP_LAUNCH_BASE: u64 = 170;

pub const MAX_VISIBLE_WINE_PREFIXES: usize = 3;
pub const MAX_VISIBLE_COMPAT_APPS: usize = 3;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WinePrefixRow {
    pub prefix: String,
    pub runtime: String,
    pub dxvk: bool,
    pub exe_count: u64,
    pub status: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompatAppRow {
    pub id: String,
    pub name: String,
    pub exec: String,
    pub domain: String,
    pub icon: String,
    pub categories: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompatState {
    pub loaded: bool,
    pub linux_running: bool,
    pub windows_running: bool,
    pub distro: String,
    pub kernel_ver: String,
    pub wayland_ready: bool,
    pub firefox_available: bool,
    pub wine_available: bool,
    pub home_mounted: bool,
    pub bundle_present: bool,
    pub win_bundle_present: bool,
    pub wine_runtime: String,
    pub dxvk_enabled: bool,
    pub wine_prefix_count: u64,
    pub default_browser: String,
    pub effective_browser: String,
    pub installed_count: u64,
    pub running_count: u64,
    pub linux_enabled: bool,
    pub windows_enabled: bool,
    pub ram_mib: u64,
    pub prefixes: Vec<WinePrefixRow>,
    pub prefix_page: usize,
    pub apps: Vec<CompatAppRow>,
    pub app_page: usize,
    pub mac: mac::MacCompatState,
    pub android: mobile::AndroidCompatState,
}

impl Default for CompatState {
    fn default() -> Self {
        Self {
            loaded: false,
            linux_running: false,
            windows_running: false,
            distro: String::new(),
            kernel_ver: String::new(),
            wayland_ready: false,
            firefox_available: false,
            wine_available: false,
            home_mounted: false,
            bundle_present: false,
            win_bundle_present: false,
            wine_runtime: String::new(),
            dxvk_enabled: false,
            wine_prefix_count: 0,
            default_browser: String::from("auto"),
            effective_browser: String::from("browser-tab"),
            installed_count: 0,
            running_count: 0,
            linux_enabled: true,
            windows_enabled: false,
            ram_mib: 1024,
            prefixes: Vec::new(),
            prefix_page: 0,
            apps: Vec::new(),
            app_page: 0,
            mac: mac::MacCompatState::default(),
            android: mobile::AndroidCompatState::default(),
        }
    }
}

impl CompatState {
    pub fn prefix_total_pages(&self) -> usize {
        self.prefixes
            .len()
            .div_ceil(MAX_VISIBLE_WINE_PREFIXES)
            .max(1)
    }

    pub fn app_total_pages(&self) -> usize {
        self.apps.len().div_ceil(MAX_VISIBLE_COMPAT_APPS).max(1)
    }

    pub fn clamp_pages(&mut self) {
        self.prefix_page = self
            .prefix_page
            .min(self.prefix_total_pages().saturating_sub(1));
        self.app_page = self.app_page.min(self.app_total_pages().saturating_sub(1));
        self.mac.clamp_pages();
        self.android.clamp_pages();
    }

    pub fn step_prefix_page(&mut self, forward: bool) {
        if forward {
            self.prefix_page = self.prefix_page.saturating_add(1);
        } else {
            self.prefix_page = self.prefix_page.saturating_sub(1);
        }
        self.clamp_pages();
    }

    pub fn step_app_page(&mut self, forward: bool) {
        if forward {
            self.app_page = self.app_page.saturating_add(1);
        } else {
            self.app_page = self.app_page.saturating_sub(1);
        }
        self.clamp_pages();
    }
}

pub fn parse_wine_prefixes_tsv(tsv: &str) -> Vec<WinePrefixRow> {
    let mut rows = Vec::new();
    for raw in tsv.lines() {
        let line = raw.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let mut cols = line.split('\t');
        let Some(prefix) = cols.next().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let runtime = cols
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("wine");
        let dxvk = cols
            .next()
            .is_some_and(|v| matches!(v.trim(), "1" | "true"));
        let exe_count = cols
            .next()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let status = cols
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("ready");
        rows.push(WinePrefixRow {
            prefix: String::from(prefix),
            runtime: String::from(runtime),
            dxvk,
            exe_count,
            status: String::from(status),
        });
    }
    rows
}

pub fn parse_compat_apps_tsv(tsv: &str) -> Vec<CompatAppRow> {
    let mut rows = Vec::new();
    for raw in tsv.lines() {
        let line = raw.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 3 {
            continue;
        }
        let (id, name, exec) = (cols[0].trim(), cols[1].trim(), cols[2].trim());
        if id.is_empty() || name.is_empty() {
            continue;
        }
        let domain = match cols.get(3).map(|d| d.trim()) {
            Some(d) if d.eq_ignore_ascii_case("windows") => "windows",
            Some(d) if d.eq_ignore_ascii_case("macos") => "macos",
            Some(d) if d.eq_ignore_ascii_case("android") => "android",
            _ => "linux",
        };
        rows.push(CompatAppRow {
            id: String::from(id),
            name: String::from(name),
            exec: String::from(exec),
            domain: String::from(domain),
            icon: String::from(cols.get(4).map_or("", |s| s.trim())),
            categories: String::from(cols.get(5).map_or("", |s| s.trim())),
        });
    }
    rows
}

pub(super) fn read_bool(p: &Value, key: &str, dst: &mut bool) {
    if let Some(b) = p.get(key).and_then(Value::as_bool) {
        *dst = b;
    }
}

pub(super) fn read_str(p: &Value, key: &str, dst: &mut String, allow_empty: bool) {
    if let Some(s) = p.get(key).and_then(Value::as_str)
        && (allow_empty || !s.is_empty())
    {
        *dst = String::from(s);
    }
}

pub(super) fn read_u64(p: &Value, key: &str, dst: &mut u64, positive_only: bool) {
    if let Some(n) = p.get(key).and_then(Value::as_u64)
        && (!positive_only || n > 0)
    {
        *dst = n;
    }
}

pub(super) fn apply_apps_status_payload(state: &mut SettingsState, payload: &Value) {
    if payload.as_map().is_none() {
        return;
    }
    let c = &mut state.compat;
    c.loaded = true;
    read_bool(payload, "linux_running", &mut c.linux_running);
    read_bool(payload, "windows_running", &mut c.windows_running);
    read_str(payload, "distro", &mut c.distro, true);
    read_str(payload, "kernel_ver", &mut c.kernel_ver, true);
    read_bool(payload, "wayland_ready", &mut c.wayland_ready);
    read_bool(payload, "firefox_available", &mut c.firefox_available);
    read_bool(payload, "wine_available", &mut c.wine_available);
    read_bool(payload, "home_mounted", &mut c.home_mounted);
    read_bool(payload, "bundle_present", &mut c.bundle_present);
    read_bool(payload, "win_bundle_present", &mut c.win_bundle_present);
    read_str(payload, "wine_runtime", &mut c.wine_runtime, true);
    read_bool(payload, "dxvk_enabled", &mut c.dxvk_enabled);
    read_u64(
        payload,
        "wine_prefix_count",
        &mut c.wine_prefix_count,
        false,
    );
    read_str(payload, "default_browser", &mut c.default_browser, false);
    read_str(
        payload,
        "effective_browser",
        &mut c.effective_browser,
        false,
    );
    read_u64(payload, "installed_count", &mut c.installed_count, false);
    read_u64(payload, "running_count", &mut c.running_count, false);
    read_bool(payload, "linux_enabled", &mut c.linux_enabled);
    read_bool(payload, "windows_enabled", &mut c.windows_enabled);
    read_u64(payload, "ram_mib", &mut c.ram_mib, true);
    mac::apply_ext_status_payload(c, payload);

    if payload.get("firefox_available").is_some() {
        state.firefox_available = c.firefox_available;
    }
    if payload
        .get("default_browser")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
    {
        state.default_browser = c.default_browser.clone();
    }
    if payload
        .get("effective_browser")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
    {
        state.effective_browser = c.effective_browser.clone();
    }
}

/// Hydrates Linux & Windows App-Domain status, Wine prefixes, and discovered guest apps.
pub fn refresh_compat(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    if let Ok(resp) = bus.call(&rbus_req("apps", "status", "service:apps", Vec::new()))
        && resp.status.is_ok()
    {
        apply_apps_status_payload(state, &resp.payload);
    }
    if let Ok(resp) = bus.call(&rbus_req(
        "apps",
        "wine_prefixes",
        "service:apps",
        Vec::new(),
    )) && resp.status.is_ok()
        && resp.payload.as_map().is_some()
    {
        let c = &mut state.compat;
        read_str(&resp.payload, "wine_runtime", &mut c.wine_runtime, true);
        read_bool(&resp.payload, "dxvk_enabled", &mut c.dxvk_enabled);
        read_bool(
            &resp.payload,
            "win_bundle_present",
            &mut c.win_bundle_present,
        );
        read_bool(&resp.payload, "windows_running", &mut c.windows_running);
        if let Some(tsv) = resp.payload.get("prefixes").and_then(Value::as_str) {
            c.prefixes = parse_wine_prefixes_tsv(tsv);
        }
        c.wine_prefix_count = resp
            .payload
            .get("count")
            .and_then(Value::as_u64)
            .unwrap_or(c.prefixes.len() as u64);
        c.clamp_pages();
    }
    mac::refresh_ext_domains(bus, &mut state.compat);
    if let Ok(resp) = bus.call(&rbus_req(
        "apps",
        "list",
        "service:apps",
        vec![(String::from("domain"), Value::Str(String::from("all")))],
    )) && resp.status.is_ok()
        && resp.payload.as_map().is_some()
    {
        let c = &mut state.compat;
        if let Some(tsv) = resp.payload.get("apps").and_then(Value::as_str) {
            c.apps = parse_compat_apps_tsv(tsv);
        }
        c.installed_count = resp
            .payload
            .get("count")
            .and_then(Value::as_u64)
            .unwrap_or(c.apps.len() as u64);
        c.clamp_pages();
    }
}

pub(super) fn resp_err_detail<'a>(resp: &'a CallResponse, fallback: &'a str) -> &'a str {
    resp.payload
        .get("error")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| resp.status.err().map_or(fallback, |e| e.as_str()))
}

fn set_domain_enabled(
    bus: &mut impl SettingsBus,
    state: &mut SettingsState,
    key: &str,
    label: &str,
    next: bool,
) {
    let args = vec![(String::from(key), Value::Bool(next))];
    match bus.call(&rbus_req("apps", "set_config", "service:apps", args)) {
        Ok(resp) if resp.status.is_ok() => {
            refresh_compat(bus, state);
            if key == "linux_enabled" {
                state.compat.linux_enabled = next;
            } else {
                state.compat.windows_enabled = next;
            }
            state.status_line = format!(
                "{label} App-Domain {} & saved",
                if next { "enabled" } else { "disabled" }
            );
        }
        Ok(resp) => {
            state.status_line = format!(
                "{label} domain update rejected: {}",
                resp_err_detail(&resp, "denied")
            );
        }
        Err(_) => state.status_line = format!("{label} domain IPC error"),
    }
}

fn set_compat_ram(bus: &mut impl SettingsBus, state: &mut SettingsState, ram_mib: u64) {
    let args = vec![(String::from("ram_mib"), Value::U64(ram_mib))];
    match bus.call(&rbus_req("apps", "set_config", "service:apps", args)) {
        Ok(resp) if resp.status.is_ok() => {
            let saved = resp
                .payload
                .get("ram_mib")
                .and_then(Value::as_u64)
                .unwrap_or(ram_mib);
            refresh_compat(bus, state);
            state.compat.ram_mib = saved;
            state.status_line = format!("App-Domain RAM budget set to {saved} MiB");
        }
        Ok(resp) => {
            state.status_line =
                format!("RAM budget rejected: {}", resp_err_detail(&resp, "denied"));
        }
        Err(_) => state.status_line = String::from("RAM budget IPC error"),
    }
}

fn reset_wine_prefix(bus: &mut impl SettingsBus, state: &mut SettingsState, visible_idx: usize) {
    let abs_idx = state.compat.prefix_page * MAX_VISIBLE_WINE_PREFIXES + visible_idx;
    let Some(prefix) = state.compat.prefixes.get(abs_idx).map(|p| p.prefix.clone()) else {
        return;
    };
    let args = vec![(String::from("prefix"), Value::Str(prefix.clone()))];
    match bus.call(&rbus_req("apps", "wine_reset_prefix", "service:apps", args)) {
        Ok(resp) if resp.status.is_ok() => {
            let req_id = resp
                .payload
                .get("request_id")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            state.status_line = format!("Queued Wine prefix reset for '{prefix}' (req #{req_id})");
        }
        Ok(resp) => {
            state.status_line = format!(
                "Wine prefix reset rejected: {}",
                resp_err_detail(&resp, "denied")
            );
        }
        Err(_) => state.status_line = String::from("Wine prefix reset IPC error"),
    }
}

fn launch_compat_app(bus: &mut impl SettingsBus, state: &mut SettingsState, visible_idx: usize) {
    let abs_idx = state.compat.app_page * MAX_VISIBLE_COMPAT_APPS + visible_idx;
    let Some(app) = state.compat.apps.get(abs_idx).cloned() else {
        return;
    };
    let args = vec![
        (String::from("app_id"), Value::Str(app.id.clone())),
        (String::from("domain"), Value::Str(app.domain.clone())),
    ];
    match bus.call(&rbus_req("apps", "launch", "service:apps", args)) {
        Ok(resp) if resp.status.is_ok() => {
            let req_id = resp
                .payload
                .get("request_id")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let dom = match app.domain.as_str() {
                "windows" => "Win",
                "macos" => "Mac",
                "android" => "And",
                _ => "Linux",
            };
            state.status_line = format!("Launched {} [{dom}] (req #{req_id})", app.name);
        }
        Ok(resp) => {
            state.status_line = format!(
                "Launch '{}' rejected: {}",
                app.name,
                resp_err_detail(&resp, "denied")
            );
        }
        Err(_) => state.status_line = format!("Launch '{}' IPC error", app.name),
    }
}

pub(super) fn handle_compat_click(
    node_id: u64,
    bus: &mut impl SettingsBus,
    state: &mut SettingsState,
) -> bool {
    if state.active_tab != SettingsTab::Compat {
        return false;
    }
    match node_id {
        NODE_BTN_COMPAT_LINUX_TOGGLE => {
            let next = !state.compat.linux_enabled;
            set_domain_enabled(bus, state, "linux_enabled", "Linux", next);
        }
        NODE_BTN_COMPAT_WIN_TOGGLE => {
            let next = !state.compat.windows_enabled;
            set_domain_enabled(bus, state, "windows_enabled", "Windows", next);
        }
        NODE_BTN_COMPAT_RAM_512 => set_compat_ram(bus, state, 512),
        NODE_BTN_COMPAT_RAM_1024 => set_compat_ram(bus, state, 1024),
        NODE_BTN_COMPAT_RAM_2048 => set_compat_ram(bus, state, 2048),
        NODE_BTN_COMPAT_BROWSER_AUTO => set_default_browser(bus, state, "auto"),
        NODE_BTN_COMPAT_BROWSER_FIREFOX => set_default_browser(bus, state, "firefox"),
        NODE_BTN_COMPAT_BROWSER_LITE => set_default_browser(bus, state, "browser-tab"),
        NODE_BTN_COMPAT_REFRESH => {
            refresh_compat(bus, state);
            state.status_line = String::from("Refreshed App-Domains (Linux/Win/macOS/Android)");
        }
        NODE_BTN_COMPAT_PFX_PREV | NODE_BTN_COMPAT_PFX_NEXT => {
            state
                .compat
                .step_prefix_page(node_id == NODE_BTN_COMPAT_PFX_NEXT);
            state.status_line = format!(
                "Wine prefixes page {}/{}",
                state.compat.prefix_page + 1,
                state.compat.prefix_total_pages()
            );
        }
        NODE_BTN_COMPAT_APP_PREV | NODE_BTN_COMPAT_APP_NEXT => {
            state
                .compat
                .step_app_page(node_id == NODE_BTN_COMPAT_APP_NEXT);
            state.status_line = format!(
                "Discovered apps page {}/{}",
                state.compat.app_page + 1,
                state.compat.app_total_pages()
            );
        }
        id if (NODE_BTN_COMPAT_PFX_RESET_BASE
            ..NODE_BTN_COMPAT_PFX_RESET_BASE + MAX_VISIBLE_WINE_PREFIXES as u64)
            .contains(&id) =>
        {
            reset_wine_prefix(bus, state, (id - NODE_BTN_COMPAT_PFX_RESET_BASE) as usize);
        }
        id if (NODE_BTN_COMPAT_APP_LAUNCH_BASE
            ..NODE_BTN_COMPAT_APP_LAUNCH_BASE + MAX_VISIBLE_COMPAT_APPS as u64)
            .contains(&id) =>
        {
            launch_compat_app(bus, state, (id - NODE_BTN_COMPAT_APP_LAUNCH_BASE) as usize);
        }
        id if mac::handle_mac_click(id, bus, state) => {}
        _ => return false,
    }
    true
}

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
                "No Linux, Windows, macOS, or Android apps discovered yet (click Refresh).",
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
        let (dom_lbl, dom_tone) = match app.domain.as_str() {
            "windows" => ("[Win]", BadgeTone::Warning),
            "macos" => ("[MAC]", BadgeTone::Accent),
            "android" => ("[AND]", BadgeTone::Success),
            _ => ("[Linux]", BadgeTone::Info),
        };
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
    let (mut sb, pal, lay) = begin_settings_shell(state, w, h, "Compat (Linux/Win/macOS/Android)");
    draw_linux_card(&mut sb, &pal, state, lay.main_x, lay.main_w, 32);
    mac::draw_compat_domain_card(&mut sb, &pal, &state.compat, lay.main_x, lay.main_w, 148);
    draw_apps_card(&mut sb, &pal, &state.compat, lay.main_x, lay.main_w, 292);
    finish_settings_shell(sb, &pal, &lay, state)
}

#[cfg(test)]
mod tests {
    use alloc::{string::String, vec, vec::Vec};
    use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};

    use super::*;
    use crate::app::{
        NODE_BTN_CLOSE, NODE_WINDOW, SettingsConfig, SettingsTab, build_scene, execute,
        refresh_state,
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
