// SPDX-License-Identifier: Apache-2.0
//! Data model, TSV parsers, `RBus` telemetry hydration, and interactive action handlers
//! for the RusticOS Settings Compatibility tab (`M105`).

#![forbid(unsafe_code)]

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{CallResponse, Value};

use super::actions::set_default_browser;
use super::scene_compat_ios as ios;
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
    pub ios: ios::IosCompatState,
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
            ios: ios::IosCompatState::default(),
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
        self.ios.clamp_pages();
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
        let domain = mac::normalize_compat_domain(cols.get(3).copied());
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
            let dom = mac::compat_domain_short(&app.domain);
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
            state.status_line = String::from("Refreshed App-Domains (Linux/Win/macOS/Android/iOS)");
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
