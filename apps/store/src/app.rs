// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` state machine and `RBus` controller for `/bin/store.elf`.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};
use rustic_sdk::ui_kit::{
    ShellThemeSnapshot, TextFieldOutcome, TextFieldState, ThemePack, parse_shell_config,
    query_shell_config_request,
};

use crate::input::handle_store_text_event;
use crate::scene::{STORE_CHROME_H, STORE_CHROME_W, build_scene_client_mut, visible_package_rows};

#[path = "ota_config.rs"]
pub mod ota_config;

pub use ota_config::{
    DEFAULT_LAN_REPO_URL, DEFAULT_PUBLIC_REPO_URL, OTA_CONF_PATH, OtaConfig, OtaJobProgress,
};

pub const NODE_WINDOW: u64 = 0;
pub const NODE_HEADING: u64 = 1;
pub const NODE_BTN_TAB_APPS: u64 = 2;
pub const NODE_BTN_TAB_SYSTEM: u64 = 3;
pub const NODE_BTN_REFRESH: u64 = 4;
pub const NODE_INPUT_REPO_URL: u64 = 5;
pub const NODE_INPUT_UPGRADE_PATH: u64 = 6;
pub const NODE_BTN_APPLY_UPGRADE: u64 = 7;
pub const NODE_BTN_CONFIRM_HEALTH: u64 = 8;
pub const NODE_BTN_ROLLBACK_SLOT: u64 = 9;
pub const NODE_STATUS: u64 = 10;
pub const NODE_BTN_CHECK_OTA: u64 = 11;
pub const NODE_BTN_SYS_UPGRADE: u64 = 12;
pub const NODE_BTN_TAB_INSTALLED: u64 = 13;
pub const NODE_BTN_TAB_REPOS: u64 = 14;
pub const NODE_BTN_CHANNEL_TOGGLE: u64 = 15;
pub const NODE_BTN_REBOOT_NOW: u64 = 16;
pub const NODE_BTN_CANCEL_OTA: u64 = 17;
pub const NODE_ROW_ACTION_BASE: u64 = 40;
pub const NODE_ROW_LAUNCH_BASE: u64 = 80;
pub const MAX_VISIBLE_ROWS: usize = 28;
/// Poll `pkg.ota_poll` every 6 idle iterations (~18 ticks / ~180 ms) while an OTA job runs.
const OTA_POLL_INTERVAL_LOOPS: u64 = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreTab {
    Apps,
    Installed,
    SystemAb,
    Repos,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PkgKind {
    Installed,
    RepoAvailable,
    LocalArchive,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreItem {
    pub name: String,
    pub version: String,
    pub kind: PkgKind,
    /// Snapshot name (when Installed), archive path (when LocalArchive), or repo path.
    pub source: String,
    /// Package size in bytes (when advertised by remote signed repository index).
    pub size_bytes: u64,
    /// Discovered launchable executable path in `/apps/` or `/opt/` (when Installed).
    pub launch_exec: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlotInfo {
    pub active_slot: String,
    pub active_version: String,
    pub pending_slot: String,
    pub rollback_snapshot: String,
    pub health_confirmed: bool,
    pub upgrade_seq: u64,
    pub esp_mounted: bool,
    pub boot_active_slot: String,
    pub boot_healthy_slot: String,
    pub boot_pending_slot: String,
    pub reboot_required: bool,
    pub os_version: String,
    pub available_version: String,
    pub update_available: bool,
}

impl Default for SlotInfo {
    fn default() -> Self {
        Self {
            active_slot: String::from("A"),
            active_version: String::from("0.1.0"),
            pending_slot: String::from("-"),
            rollback_snapshot: String::from("-"),
            health_confirmed: true,
            upgrade_seq: 0,
            esp_mounted: false,
            boot_active_slot: String::from("A"),
            boot_healthy_slot: String::from("A"),
            boot_pending_slot: String::from("-"),
            reboot_required: false,
            os_version: String::from("0.1.0"),
            available_version: String::new(),
            update_available: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreConfig {
    pub x: u64,
    pub y: u64,
    pub w: u64,
    pub h: u64,
    pub repo_url: String,
    pub repo_ip: String,
    pub repo_overridden: bool,
    pub initial_pkg: Option<String>,
    pub max_idle_polls: u64,
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self {
            x: 180,
            y: 68,
            w: 680,
            h: 480,
            repo_url: String::from(DEFAULT_PUBLIC_REPO_URL),
            repo_ip: String::new(),
            repo_overridden: false,
            initial_pkg: None,
            max_idle_polls: 0,
        }
    }
}

impl StoreConfig {
    pub fn parse(raw: &str) -> Self {
        let mut cfg = Self::default();
        for tok in raw.split_whitespace() {
            if let Some((k, v)) = tok.split_once('=') {
                match k {
                    "repo" if !v.is_empty() => {
                        cfg.repo_url = String::from(v);
                        cfg.repo_overridden = true;
                    }
                    "ip" if !v.is_empty() => {
                        cfg.repo_ip = String::from(v);
                        cfg.repo_overridden = true;
                    }
                    "pkg" if !v.is_empty() => cfg.initial_pkg = Some(String::from(v)),
                    _ => {
                        if let Ok(n) = v.parse::<u64>() {
                            match k {
                                "win_x" => cfg.x = n,
                                "win_y" => cfg.y = n,
                                "win_w" => cfg.w = n.clamp(480, 3840),
                                "win_h" => cfg.h = n.clamp(360, 2160),
                                "max_polls" => cfg.max_idle_polls = n,
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
        cfg
    }
}

pub trait StoreBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError>;
    fn sleep_briefly(&mut self);
}

#[derive(Clone, Debug)]
pub struct StoreState {
    pub theme: ShellThemeSnapshot,
    pub tab: StoreTab,
    pub repo_url: String,
    pub repo_url_field: TextFieldState,
    pub repo_ip: String,
    pub ota_channel: String,
    pub public_repo_url: String,
    pub lan_repo_url: String,
    pub lan_repo_ip: String,
    pub auto_check: bool,
    pub auto_confirm: bool,
    pub upgrade_path: String,
    pub upgrade_path_field: TextFieldState,
    pub focused_input: u64,
    pub window_focused: bool,
    pub list_scroll: usize,
    pub items: Vec<StoreItem>,
    pub slots: SlotInfo,
    pub ota_job: OtaJobProgress,
    pub status_line: String,
    pub status_is_error: bool,
}

impl StoreState {
    fn new(cfg: &StoreConfig) -> Self {
        let upgrade_path = cfg
            .initial_pkg
            .clone()
            .unwrap_or_else(|| String::from("/packages/sys-update.rpkg"));
        let explicit_repo = cfg.repo_overridden
            || cfg.repo_url != DEFAULT_PUBLIC_REPO_URL
            || !cfg.repo_ip.is_empty();
        let mut ota_channel = String::from("public");
        let mut public_repo_url = String::from(DEFAULT_PUBLIC_REPO_URL);
        let mut lan_repo_url = String::from(DEFAULT_LAN_REPO_URL);
        let mut lan_repo_ip = String::new();
        if explicit_repo {
            let inferred = ota_config::infer_channel_for_explicit_repo(&cfg.repo_url, &cfg.repo_ip);
            ota_channel = String::from(inferred);
            if inferred == "lan" {
                lan_repo_url = cfg.repo_url.clone();
                lan_repo_ip = cfg.repo_ip.clone();
            } else {
                public_repo_url = cfg.repo_url.clone();
            }
        }
        let repo_url_field = TextFieldState::with_text(&cfg.repo_url, DEFAULT_PUBLIC_REPO_URL);
        let upgrade_path_field =
            TextFieldState::with_text(&upgrade_path, "/packages/sys-update.rpkg");
        Self {
            theme: ShellThemeSnapshot::default(),
            tab: StoreTab::Apps,
            repo_url: cfg.repo_url.clone(),
            repo_url_field,
            repo_ip: cfg.repo_ip.clone(),
            ota_channel,
            public_repo_url,
            lan_repo_url,
            lan_repo_ip,
            auto_check: false,
            auto_confirm: false,
            upgrade_path,
            upgrade_path_field,
            focused_input: 0,
            window_focused: true,
            list_scroll: 0,
            items: Vec::new(),
            slots: SlotInfo::default(),
            ota_job: OtaJobProgress::default(),
            status_line: String::from("Ready — Ed25519 package store & A/B updater"),
            status_is_error: false,
        }
    }

    pub(crate) fn sync_input_focus(&mut self) {
        self.repo_url_field.focused =
            self.window_focused && self.focused_input == NODE_INPUT_REPO_URL;
        self.upgrade_path_field.focused =
            self.window_focused && self.focused_input == NODE_INPUT_UPGRADE_PATH;
    }

    pub(crate) fn set_repo_url(&mut self, url: &str) {
        self.repo_url_field.set_text(url);
        self.repo_url = self.repo_url_field.text.clone();
    }

    fn apply_ota_config(&mut self, ota: OtaConfig) {
        self.ota_channel = ota.channel;
        self.public_repo_url = ota.public_repo_url;
        self.lan_repo_url = ota.lan_repo_url;
        self.lan_repo_ip = ota.lan_repo_ip;
        self.auto_check = ota.auto_check;
        self.auto_confirm = ota.auto_confirm;
        if self.ota_channel == "lan" {
            let url = self.lan_repo_url.clone();
            self.set_repo_url(&url);
            self.repo_ip = self.lan_repo_ip.clone();
        } else {
            let url = self.public_repo_url.clone();
            self.set_repo_url(&url);
            self.repo_ip.clear();
        }
    }
}

pub(crate) fn rbus_req(
    service: &str,
    action: &str,
    resource: &str,
    args: Vec<(String, Value)>,
) -> CallRequest {
    CallRequest {
        service: String::from(service),
        action: String::from(action),
        resource: String::from(resource),
        args,
        expected_version: None,
        idempotency_key: None,
        confirmed: false,
    }
}

pub(crate) fn err_detail(resp: &CallResponse, fallback: RBusError) -> &str {
    resp.payload
        .get("error")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback.as_str())
}

/// Parses `https://host[:port]/path` or `https://[ipv6][:port]/path` into `(host, port, path)`.
pub fn parse_https_url(url: &str) -> Option<(String, u64, String)> {
    let rest = url.trim().strip_prefix("https://")?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/repo/index.sig"),
    };
    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let (v6, tail) = after_open.split_once(']')?;
        if v6.is_empty() || !v6.contains(':') {
            return None;
        }
        let p = if tail.is_empty() {
            443u64
        } else {
            let ps = tail.strip_prefix(':')?;
            ps.parse::<u64>().ok()?
        };
        (v6, p)
    } else {
        match authority.split_once(':') {
            Some((h, p)) => (h, p.parse::<u64>().ok()?),
            None => (authority, 443),
        }
    };
    if host.is_empty() || !(1..=65535).contains(&port) {
        return None;
    }
    Some((String::from(host), port, String::from(path)))
}

/// Scans `/apps` and `/opt` (read-only) to map installed package names to launchable executables.
fn discover_launch_execs(bus: &mut impl StoreBus) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for dir in ["/apps", "/opt"] {
        let Ok(resp) = bus.call(&rbus_req(
            "vfs",
            "list",
            dir,
            vec![(String::from("path"), Value::Str(String::from(dir)))],
        )) else {
            continue;
        };
        if resp.status.is_err() {
            continue;
        }
        let Some(Value::List(entries)) = resp.payload.get("entries") else {
            continue;
        };
        for e in entries {
            let Some(fname) = e.get("name").and_then(Value::as_str) else {
                continue;
            };
            if let Some(stem) = fname.strip_suffix(".app") {
                let manifest_path = format!("{dir}/{fname}");
                if let Ok(mresp) = bus.call(&rbus_req(
                    "vfs",
                    "read",
                    &manifest_path,
                    vec![(String::from("path"), Value::Str(manifest_path.clone()))],
                )) && mresp.status.is_ok()
                    && let Some(content) = mresp.payload.get("content").and_then(Value::as_str)
                {
                    let mut exec = String::new();
                    for line in content.lines() {
                        if let Some(v) = line.trim().strip_prefix("exec=") {
                            exec = String::from(v.trim());
                        }
                    }
                    if exec.starts_with('/') && !exec.contains("..") {
                        found.push((String::from(stem), exec));
                    }
                }
            } else if let Some(stem) = fname
                .strip_suffix(".elf")
                .or_else(|| fname.strip_suffix(".wasm"))
            {
                let full = format!("{dir}/{fname}");
                if !found.iter().any(|(k, _)| k == stem) {
                    found.push((String::from(stem), full));
                }
            }
        }
    }
    found
}

fn refresh_theme(bus: &mut impl StoreBus, state: &mut StoreState) -> bool {
    let mut next = ShellThemeSnapshot::default();
    let mut got_theme_from_shell = false;
    if let Ok(resp) = bus.call(&query_shell_config_request())
        && resp.status.is_ok()
    {
        got_theme_from_shell = resp.payload.get("theme").and_then(Value::as_str).is_some()
            || resp
                .payload
                .get("theme_pack")
                .and_then(Value::as_str)
                .is_some();
        next = parse_shell_config(&resp.payload);
    }
    if !got_theme_from_shell
        && let Ok(resp) = bus.call(&rbus_req("ui", "theme", "service:ui", Vec::new()))
        && resp.status.is_ok()
        && let Some(t) = resp.payload.get("theme").and_then(Value::as_str)
    {
        next.dark = !t.eq_ignore_ascii_case("light");
        next.theme_pack = if next.dark {
            if matches!(next.theme_pack, ThemePack::Alabaster) {
                ThemePack::Obsidian
            } else {
                next.theme_pack
            }
        } else {
            ThemePack::Alabaster
        };
        got_theme_from_shell = true;
    }
    if !got_theme_from_shell
        && let Ok(resp) = bus.call(&rbus_req(
            "session",
            "status",
            "service:session",
            Vec::new(),
        ))
        && resp.status.is_ok()
        && let Some(t) = resp.payload.get("theme").and_then(Value::as_str)
    {
        next.dark = !t.eq_ignore_ascii_case("light");
        next.theme_pack = if next.dark {
            if matches!(next.theme_pack, ThemePack::Alabaster) {
                ThemePack::Obsidian
            } else {
                next.theme_pack
            }
        } else {
            ThemePack::Alabaster
        };
    }
    if next != state.theme {
        state.theme = next;
        true
    } else {
        false
    }
}

pub(crate) fn refresh_slots(bus: &mut impl StoreBus, state: &mut StoreState) {
    if let Ok(resp) = bus.call(&rbus_req("pkg", "slots", "service:pkg", Vec::new()))
        && resp.status.is_ok()
    {
        apply_slots_payload(&resp.payload, &mut state.slots);
    }
}

pub(crate) fn apply_slots_payload(payload: &Value, slots: &mut SlotInfo) {
    if let Some(s) = payload.get("active_slot").and_then(Value::as_str) {
        slots.active_slot = String::from(s);
    }
    if let Some(v) = payload.get("active_version").and_then(Value::as_str) {
        slots.active_version = String::from(v);
    }
    if let Some(p) = payload.get("pending_slot").and_then(Value::as_str) {
        slots.pending_slot = String::from(p);
    }
    if let Some(r) = payload.get("rollback_snapshot").and_then(Value::as_str) {
        slots.rollback_snapshot = String::from(r);
    }
    if let Some(h) = payload.get("health_confirmed").and_then(Value::as_bool) {
        slots.health_confirmed = h;
    }
    if let Some(seq) = payload.get("upgrade_seq").and_then(Value::as_u64) {
        slots.upgrade_seq = seq;
    }
    if let Some(esp) = payload.get("esp_mounted").and_then(Value::as_bool) {
        slots.esp_mounted = esp;
    }
    if let Some(bs) = payload
        .get("boot_active_slot")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        slots.boot_active_slot = String::from(bs);
    }
    if let Some(bh) = payload
        .get("boot_healthy_slot")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        slots.boot_healthy_slot = String::from(bh);
    }
    if let Some(bp) = payload
        .get("boot_pending_slot")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        slots.boot_pending_slot = String::from(bp);
    }
    if let Some(rr) = payload.get("reboot_required").and_then(Value::as_bool) {
        slots.reboot_required = rr;
    }
    if let Some(ov) = payload
        .get("os_version")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        slots.os_version = String::from(ov);
    } else if let Some(av) = payload
        .get("active_version")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        && slots.os_version == "0.1.0"
    {
        slots.os_version = String::from(av);
    }
}

fn refresh_catalog(bus: &mut impl StoreBus, state: &mut StoreState, query_remote: bool) {
    let mut items = Vec::new();
    let mut installed_names = Vec::new();
    let launch_execs = discover_launch_execs(bus);

    // 1. Installed package receipts (`/var/pkg/*.meta`).
    if let Ok(resp) = bus.call(&rbus_req("pkg", "list", "service:pkg", Vec::new()))
        && resp.status.is_ok()
        && let Some(Value::List(pkgs)) = resp.payload.get("packages")
    {
        for p in pkgs {
            let Some(name) = p.get("name").and_then(Value::as_str) else {
                continue;
            };
            let ver = p.get("version").and_then(Value::as_str).unwrap_or("0.1.0");
            let snap = p.get("snapshot").and_then(Value::as_str).unwrap_or("");
            let launch_exec = launch_execs
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, path)| path.clone());
            installed_names.push(String::from(name));
            items.push(StoreItem {
                name: String::from(name),
                version: String::from(ver),
                kind: PkgKind::Installed,
                source: String::from(snap),
                size_bytes: 0,
                launch_exec,
            });
        }
    }

    // 2. Local signed `.rpkg` archives in `/packages`.
    if let Ok(resp) = bus.call(&rbus_req(
        "vfs",
        "list",
        "/packages",
        vec![(String::from("path"), Value::Str(String::from("/packages")))],
    )) && resp.status.is_ok()
        && let Some(Value::List(entries)) = resp.payload.get("entries")
    {
        for e in entries {
            let Some(fname) = e.get("name").and_then(Value::as_str) else {
                continue;
            };
            let Some(stem) = fname.strip_suffix(".rpkg") else {
                continue;
            };
            if installed_names.iter().any(|n| n == stem) {
                continue;
            }
            let size_bytes = e.get("size").and_then(Value::as_u64).unwrap_or(0);
            items.push(StoreItem {
                name: String::from(stem),
                version: String::from("local"),
                kind: PkgKind::LocalArchive,
                source: format!("/packages/{fname}"),
                size_bytes,
                launch_exec: None,
            });
        }
    }

    // 3. Optional Ed25519-signed remote HTTPS repository index (IPv4 or IPv6).
    let mut remote_note = String::new();
    if query_remote && let Some((host, port, path)) = parse_https_url(&state.repo_url) {
        let mut args = vec![
            (String::from("host"), Value::Str(host)),
            (String::from("port"), Value::U64(port)),
            (String::from("path"), Value::Str(path)),
        ];
        if !state.repo_ip.is_empty() {
            args.push((String::from("ip"), Value::Str(state.repo_ip.clone())));
        }
        match bus.call(&rbus_req("pkg", "repo_list", "service:pkg", args)) {
            Ok(resp) if resp.status.is_ok() => {
                let channel = resp
                    .payload
                    .get("channel")
                    .and_then(Value::as_str)
                    .unwrap_or("stable");
                let mut added = 0usize;
                if let Some(Value::List(entries)) = resp.payload.get("entries") {
                    for e in entries {
                        let Some(name) = e.get("name").and_then(Value::as_str) else {
                            continue;
                        };
                        if items.iter().any(|it| it.name == name) {
                            continue;
                        }
                        let ver = e.get("version").and_then(Value::as_str).unwrap_or("0.1.0");
                        let rpath = e.get("path").and_then(Value::as_str).unwrap_or("");
                        let size_bytes = e.get("size").and_then(Value::as_u64).unwrap_or(0);
                        items.push(StoreItem {
                            name: String::from(name),
                            version: String::from(ver),
                            kind: PkgKind::RepoAvailable,
                            source: String::from(rpath),
                            size_bytes,
                            launch_exec: None,
                        });
                        added += 1;
                    }
                }
                remote_note = format!(" | Repo '{channel}' verified ({added} remote)");
            }
            Ok(resp) => {
                let detail = err_detail(&resp, resp.status.err().unwrap_or(RBusError::Invalid));
                remote_note = format!(" | Repo offline ({detail})");
            }
            Err(_) => {
                remote_note = String::from(" | Repo unavailable");
            }
        }
    }

    state.items = items;
    state.status_is_error = false;
    state.status_line = format!(
        "Catalog refreshed: {} packages{remote_note}",
        state.items.len()
    );
}

fn handle_row_launch(bus: &mut impl StoreBus, state: &mut StoreState, idx: usize) {
    let Some(item) = state.items.get(idx).cloned() else {
        return;
    };
    let Some(exec_path) = item.launch_exec else {
        state.status_is_error = true;
        state.status_line = format!("No launchable binary found for {}", item.name);
        return;
    };
    match bus.call(&rbus_req(
        "sys",
        "open_file",
        "service:sys",
        vec![(String::from("path"), Value::Str(exec_path.clone()))],
    )) {
        Ok(resp) if resp.status.is_ok() => {
            state.status_is_error = false;
            state.status_line = format!("Launched {} ({exec_path})", item.name);
        }
        Ok(resp) => {
            state.status_is_error = true;
            state.status_line = format!(
                "Launch failed for {}: {}",
                item.name,
                err_detail(&resp, resp.status.err().unwrap_or(RBusError::Denied))
            );
        }
        Err(_) => {
            state.status_is_error = true;
            state.status_line = String::from("Launch IPC error");
        }
    }
}

fn handle_row_action(
    bus: &mut impl StoreBus,
    window_id: u64,
    w: u64,
    h: u64,
    state: &mut StoreState,
    idx: usize,
) {
    let Some(item) = state.items.get(idx).cloned() else {
        return;
    };
    match item.kind {
        PkgKind::Installed => {
            if item.source.is_empty() {
                state.status_is_error = true;
                state.status_line = format!("No CoW rollback snapshot recorded for {}", item.name);
                return;
            }
            match bus.call(&rbus_req(
                "pkg",
                "rollback",
                "service:pkg",
                vec![(String::from("snapshot"), Value::Str(item.source.clone()))],
            )) {
                Ok(resp) if resp.status.is_ok() => {
                    refresh_catalog(bus, state, false);
                    state.status_is_error = false;
                    state.status_line =
                        format!("Rolled back {} via snapshot {}", item.name, item.source);
                }
                Ok(resp) => {
                    state.status_is_error = true;
                    state.status_line = format!(
                        "Rollback failed: {}",
                        err_detail(&resp, resp.status.err().unwrap_or(RBusError::Invalid))
                    );
                }
                Err(_) => {
                    state.status_is_error = true;
                    state.status_line = String::from("Rollback IPC error");
                }
            }
        }
        PkgKind::LocalArchive => {
            state.status_is_error = false;
            state.status_line = format!("Installing {} (Ed25519 + CoW snapshot)...", item.name);
            let _ = push_scene(bus, window_id, state, w, h);
            install_local_rpkg(bus, state, &item.source, &item.name);
        }
        PkgKind::RepoAvailable => {
            let Some((host, port, index_path)) = parse_https_url(&state.repo_url) else {
                state.status_is_error = true;
                state.status_line = String::from("Invalid HTTPS repository URL");
                return;
            };
            state.status_is_error = false;
            state.status_line = format!(
                "Downloading {} over TLS 1.3 & verifying Ed25519...",
                item.name
            );
            let _ = push_scene(bus, window_id, state, w, h);

            let dest = format!("/packages/{}.rpkg", item.name);
            let mut args = vec![
                (String::from("host"), Value::Str(host)),
                (String::from("port"), Value::U64(port)),
                (String::from("index_path"), Value::Str(index_path)),
                (String::from("name"), Value::Str(item.name.clone())),
                (String::from("dest"), Value::Str(dest.clone())),
            ];
            if !state.repo_ip.is_empty() {
                args.push((String::from("ip"), Value::Str(state.repo_ip.clone())));
            }
            match bus.call(&rbus_req("pkg", "fetch", "service:pkg", args)) {
                Ok(resp) if resp.status.is_ok() => {
                    state.status_line = format!("Installing {} (CoW snapshot)...", item.name);
                    let _ = push_scene(bus, window_id, state, w, h);
                    install_local_rpkg(bus, state, &dest, &item.name);
                }
                Ok(resp) => {
                    state.status_is_error = true;
                    state.status_line = format!(
                        "Fetch/verify failed for {}: {}",
                        item.name,
                        err_detail(&resp, resp.status.err().unwrap_or(RBusError::Invalid))
                    );
                }
                Err(_) => {
                    state.status_is_error = true;
                    state.status_line = String::from("Package fetch IPC error");
                }
            }
        }
    }
}

fn install_local_rpkg(bus: &mut impl StoreBus, state: &mut StoreState, path: &str, name: &str) {
    match bus.call(&rbus_req(
        "pkg",
        "install",
        "service:pkg",
        vec![(String::from("path"), Value::Str(String::from(path)))],
    )) {
        Ok(resp) if resp.status.is_ok() => {
            let ver = resp
                .payload
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or("0.1.0");
            refresh_catalog(bus, state, false);
            state.status_is_error = false;
            state.status_line = format!("Installed {name} v{ver} (Ed25519 + CoW snapshot ok)");
        }
        Ok(resp) => {
            state.status_is_error = true;
            state.status_line = format!(
                "Install rejected for {name}: {}",
                err_detail(&resp, resp.status.err().unwrap_or(RBusError::Denied))
            );
        }
        Err(_) => {
            state.status_is_error = true;
            state.status_line = String::from("Package install IPC error");
        }
    }
}

fn apply_ab_upgrade(bus: &mut impl StoreBus, state: &mut StoreState) {
    if state.ota_job.active {
        state.status_is_error = false;
        state.status_line = String::from("OTA update already in progress");
        return;
    }
    let path = state.upgrade_path.trim();
    if path.is_empty() || !path.starts_with('/') {
        state.status_is_error = true;
        state.status_line =
            String::from("Enter an absolute .rpkg path (e.g. /packages/sys-update.rpkg)");
        return;
    }
    let args = vec![(String::from("path"), Value::Str(String::from(path)))];
    if !matches!(
        ota_config::try_start_async_ota(bus, state, args.clone()),
        ota_config::AsyncOtaStart::Unsupported
    ) {
        return;
    }
    match bus.call(&rbus_req("pkg", "upgrade", "service:pkg", args)) {
        Ok(resp) if resp.status.is_ok() => {
            apply_slots_payload(&resp.payload, &mut state.slots);
            state.status_is_error = false;
            state.status_line = format!(
                "Upgraded to Slot {} (v{}) — confirm health or rollback!",
                state.slots.active_slot, state.slots.active_version
            );
        }
        Ok(resp) => {
            state.status_is_error = true;
            state.status_line = format!(
                "A/B upgrade failed: {}",
                err_detail(&resp, resp.status.err().unwrap_or(RBusError::Invalid))
            );
        }
        Err(_) => {
            state.status_is_error = true;
            state.status_line = String::from("A/B upgrade IPC error");
        }
    }
}

fn confirm_slot_health(bus: &mut impl StoreBus, state: &mut StoreState) {
    match bus.call(&rbus_req(
        "pkg",
        "health_confirm",
        "service:pkg",
        Vec::new(),
    )) {
        Ok(resp) if resp.status.is_ok() => {
            apply_slots_payload(&resp.payload, &mut state.slots);
            state.status_is_error = false;
            state.status_line = format!("Slot {} confirmed healthy!", state.slots.active_slot);
        }
        Ok(resp) => {
            state.status_is_error = true;
            state.status_line = format!(
                "Health confirm failed: {}",
                err_detail(&resp, resp.status.err().unwrap_or(RBusError::Invalid))
            );
        }
        Err(_) => {
            state.status_is_error = true;
            state.status_line = String::from("Health confirm IPC error");
        }
    }
}

fn rollback_ab_slot(bus: &mut impl StoreBus, state: &mut StoreState) {
    match bus.call(&rbus_req("pkg", "slot_rollback", "service:pkg", Vec::new())) {
        Ok(resp) if resp.status.is_ok() => {
            apply_slots_payload(&resp.payload, &mut state.slots);
            state.status_is_error = false;
            state.status_line = format!(
                "Rolled back cleanly to Slot {} (v{})",
                state.slots.active_slot, state.slots.active_version
            );
        }
        Ok(resp) => {
            state.status_is_error = true;
            state.status_line = format!(
                "Slot rollback failed: {}",
                err_detail(&resp, resp.status.err().unwrap_or(RBusError::Invalid))
            );
        }
        Err(_) => {
            state.status_is_error = true;
            state.status_line = String::from("Slot rollback IPC error");
        }
    }
}

fn build_ota_args(state: &StoreState) -> Option<Vec<(String, Value)>> {
    let (host, port, index_path) = parse_https_url(&state.repo_url)?;
    let mut args = vec![
        (String::from("host"), Value::Str(host)),
        (String::from("port"), Value::U64(port)),
        (String::from("index_path"), Value::Str(index_path)),
    ];
    if !state.repo_ip.is_empty() {
        args.push((String::from("ip"), Value::Str(state.repo_ip.clone())));
    }
    Some(args)
}

fn toggle_ota_channel(state: &mut StoreState) {
    if state.ota_channel == "lan" {
        state.ota_channel = String::from("public");
        let url = state.public_repo_url.clone();
        state.set_repo_url(&url);
        state.repo_ip.clear();
        state.status_line = format!("OTA channel: Public ({})", state.repo_url);
    } else {
        state.ota_channel = String::from("lan");
        let url = state.lan_repo_url.clone();
        state.set_repo_url(&url);
        state.repo_ip = state.lan_repo_ip.clone();
        state.status_line = if state.repo_ip.is_empty() {
            format!("OTA channel: LAN Dev ({})", state.repo_url)
        } else {
            format!(
                "OTA channel: LAN Dev ({} @ {})",
                state.repo_url, state.repo_ip
            )
        };
    }
    state.slots.update_available = false;
    state.slots.available_version.clear();
    state.status_is_error = false;
}

fn request_system_reboot(bus: &mut impl StoreBus, state: &mut StoreState) {
    match bus.call(&rbus_req(
        "sys",
        "power",
        "service:sys",
        vec![(String::from("action"), Value::Str(String::from("reboot")))],
    )) {
        Ok(resp) if resp.status.is_ok() => {
            state.status_is_error = false;
            state.status_line = String::from("Rebooting into updated A/B slot...");
        }
        Ok(resp) => {
            state.status_is_error = true;
            state.status_line = format!(
                "Reboot failed: {}",
                err_detail(&resp, resp.status.err().unwrap_or(RBusError::Denied))
            );
        }
        Err(_) => {
            state.status_is_error = true;
            state.status_line = String::from("Reboot IPC error");
        }
    }
}

fn check_ota_update(bus: &mut impl StoreBus, state: &mut StoreState) {
    let Some(args) = build_ota_args(state) else {
        state.status_is_error = true;
        state.status_line = String::from("Invalid HTTPS OTA repository URL");
        return;
    };
    ota_config::ensure_custom_ota_egress(bus, &state.repo_url, &state.repo_ip);
    match bus.call(&rbus_req("pkg", "check_update", "service:pkg", args)) {
        Ok(resp) if resp.status.is_ok() => {
            let update_available = resp
                .payload
                .get("update_available")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let current = resp
                .payload
                .get("current_version")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or(&state.slots.active_version);
            let available = resp
                .payload
                .get("available_version")
                .and_then(Value::as_str)
                .unwrap_or("");
            let size_bytes = resp
                .payload
                .get("size_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            state.slots.update_available = update_available;
            state.slots.available_version = String::from(available);
            state.status_is_error = false;
            if update_available {
                let size_str = if size_bytes >= 1024 {
                    format!("{} KiB", size_bytes.div_ceil(1024))
                } else {
                    format!("{size_bytes} B")
                };
                state.status_line = format!(
                    "OTA update available: v{available} (current v{current}, {size_str}) — click Install OTA"
                );
            } else {
                state.status_line = format!("System up to date (v{current})");
            }
        }
        Ok(resp) => {
            state.status_is_error = true;
            state.status_line = format!(
                "OTA check failed: {}",
                err_detail(&resp, resp.status.err().unwrap_or(RBusError::Invalid))
            );
        }
        Err(_) => {
            state.status_is_error = true;
            state.status_line = String::from("OTA check IPC error");
        }
    }
}

fn install_ota_upgrade(
    bus: &mut impl StoreBus,
    window_id: u64,
    w: u64,
    h: u64,
    state: &mut StoreState,
) {
    if state.ota_job.active {
        state.status_is_error = false;
        state.status_line = String::from("OTA update already in progress");
        return;
    }
    let Some(args) = build_ota_args(state) else {
        state.status_is_error = true;
        state.status_line = String::from("Invalid HTTPS OTA repository URL");
        return;
    };
    ota_config::ensure_custom_ota_egress(bus, &state.repo_url, &state.repo_ip);
    if !matches!(
        ota_config::try_start_async_ota(bus, state, args.clone()),
        ota_config::AsyncOtaStart::Unsupported
    ) {
        return;
    }

    state.status_is_error = false;
    state.status_line = String::from("Installing signed OTA update over TLS 1.3...");
    let _ = push_scene(bus, window_id, state, w, h);

    match bus.call(&rbus_req("pkg", "sys_upgrade", "service:pkg", args)) {
        Ok(resp) if resp.status.is_ok() => {
            apply_slots_payload(&resp.payload, &mut state.slots);
            let reboot_required = resp
                .payload
                .get("reboot_required")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let esp_flashed = resp
                .payload
                .get("esp_flashed")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let target_slot = resp
                .payload
                .get("boot_active_slot")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    resp.payload
                        .get("active_slot")
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                })
                .map(String::from)
                .unwrap_or_else(|| state.slots.active_slot.clone());
            refresh_slots(bus, state);
            if reboot_required || esp_flashed {
                state.slots.reboot_required = true;
            }
            state.slots.update_available = false;
            state.status_is_error = false;
            if reboot_required || esp_flashed {
                state.status_line = format!(
                    "OTA installed to Slot {target_slot} (v{}) — reboot to activate",
                    state.slots.active_version
                );
            } else {
                state.status_line = format!(
                    "OTA installed to Slot {target_slot} (v{}) — confirm health or rollback!",
                    state.slots.active_version
                );
            }
        }
        Ok(resp) => {
            state.status_is_error = true;
            state.status_line = format!(
                "OTA install failed: {}",
                err_detail(&resp, resp.status.err().unwrap_or(RBusError::Invalid))
            );
        }
        Err(_) => {
            state.status_is_error = true;
            state.status_line = String::from("OTA install IPC error");
        }
    }
}

fn push_scene(
    bus: &mut impl StoreBus,
    window_id: u64,
    state: &mut StoreState,
    client_w: u64,
    client_h: u64,
) -> Result<(), &'static str> {
    state.sync_input_focus();
    let (nodes, cmds) = build_scene_client_mut(state, client_w, client_h);
    let resp = bus
        .call(&rbus_req(
            "ui",
            "set_scene",
            "service:ui",
            vec![
                (String::from("window_id"), Value::U64(window_id)),
                (String::from("nodes"), Value::List(nodes)),
                (String::from("cmds"), Value::List(cmds)),
            ],
        ))
        .map_err(|_| "set_scene_failed")?;
    if resp.status.is_err() {
        return Err("set_scene_rejected");
    }
    Ok(())
}

/// Runs the interactive RusticOS Graphical App Store & A/B System Updater loop.
pub fn execute(bus: &mut impl StoreBus, cfg: &StoreConfig) -> Result<(), &'static str> {
    let mut state = StoreState::new(cfg);
    let explicit_repo =
        cfg.repo_overridden || cfg.repo_url != DEFAULT_PUBLIC_REPO_URL || !cfg.repo_ip.is_empty();
    if !explicit_repo && let Some(ota) = ota_config::load_ota_conf(bus) {
        state.apply_ota_config(ota);
    }
    refresh_theme(bus, &mut state);
    refresh_slots(bus, &mut state);
    ota_config::sync_existing_ota_job(bus, &mut state);
    refresh_catalog(bus, &mut state, false);

    let open = bus
        .call(&rbus_req(
            "ui",
            "open",
            "service:ui",
            vec![
                (
                    String::from("title"),
                    Value::Str(String::from("RusticOS App Store")),
                ),
                (String::from("x"), Value::U64(cfg.x)),
                (String::from("y"), Value::U64(cfg.y)),
                (String::from("w"), Value::U64(cfg.w)),
                (String::from("h"), Value::U64(cfg.h)),
            ],
        ))
        .map_err(|_| "open_failed")?;
    if open.status.is_err() {
        return Err("open_rejected");
    }
    let window_id = open
        .payload
        .get("window_id")
        .and_then(Value::as_u64)
        .ok_or("missing_window_id")?;

    // Track client-area dimensions directly: subtract v5 window chrome ONCE on initial open;
    // compositor `"resize"` events already deliver client-area `WxH`.
    let mut client_w = cfg.w.saturating_sub(STORE_CHROME_W).max(480);
    let mut client_h = cfg.h.saturating_sub(STORE_CHROME_H).max(360);
    push_scene(bus, window_id, &mut state, client_w, client_h)?;

    let mut idle_polls = 0u64;
    let mut ota_poll_ticks = 0u64;
    loop {
        let mut handled_any = false;
        let mut closed = false;
        for _ in 0..16 {
            let poll = bus
                .call(&rbus_req(
                    "ui",
                    "poll_event",
                    "service:ui",
                    vec![(String::from("window_id"), Value::U64(window_id))],
                ))
                .map_err(|_| "poll_failed")?;
            if poll.status.is_err() {
                closed = true;
                break;
            }
            let has_event = poll
                .payload
                .get("has_event")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !has_event {
                break;
            }
            handled_any = true;
            idle_polls = 0;

            let node_id = poll
                .payload
                .get("node_id")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let action = poll
                .payload
                .get("action")
                .and_then(Value::as_str)
                .unwrap_or("");
            let arg = poll
                .payload
                .get("arg")
                .and_then(Value::as_str)
                .unwrap_or("");

            if action == "close" {
                closed = true;
                break;
            }
            if action == "shell_config_changed" {
                refresh_theme(bus, &mut state);
                continue;
            }
            if action == "open_path" {
                let path = arg.trim();
                if path.starts_with('/') && !path.contains("..") {
                    state.upgrade_path = String::from(path);
                    state.upgrade_path_field.set_text(path);
                    let pkg_name = path
                        .rsplit('/')
                        .next()
                        .unwrap_or(path)
                        .trim_end_matches(".rpkg");
                    if !pkg_name.is_empty()
                        && !state
                            .items
                            .iter()
                            .any(|it| it.kind == PkgKind::LocalArchive && it.source == path)
                    {
                        state.items.insert(
                            0,
                            StoreItem {
                                name: String::from(pkg_name),
                                version: String::from("local"),
                                kind: PkgKind::LocalArchive,
                                source: String::from(path),
                                size_bytes: 0,
                                launch_exec: None,
                            },
                        );
                    }
                    state.tab = StoreTab::Apps;
                    state.list_scroll = 0;
                    state.status_is_error = false;
                    state.status_line = format!("Staged local package: {path}");
                }
                continue;
            }
            if action == "resize" {
                if let Some((rw, rh)) = arg.split_once('x')
                    && let (Ok(nw), Ok(nh)) = (rw.parse::<u64>(), rh.parse::<u64>())
                {
                    client_w = nw.clamp(480, 3840);
                    client_h = nh.clamp(360, 2160);
                    if matches!(state.tab, StoreTab::Apps | StoreTab::Installed) {
                        let installed_only = state.tab == StoreTab::Installed;
                        let total = state
                            .items
                            .iter()
                            .filter(|it| !installed_only || it.kind == PkgKind::Installed)
                            .count();
                        let vis = visible_package_rows(client_h, installed_only);
                        state.list_scroll = state.list_scroll.min(total.saturating_sub(vis));
                    }
                }
                continue;
            }
            if action == "window_blur" {
                state.window_focused = false;
                state.focused_input = 0;
                state.sync_input_focus();
                continue;
            }
            if action == "focus_changed" {
                let fid = arg.trim().parse::<u64>().unwrap_or(0);
                let was_unfocused = !state.window_focused;
                state.window_focused = fid != 0;
                state.focused_input = match fid {
                    NODE_INPUT_REPO_URL | NODE_INPUT_UPGRADE_PATH => fid,
                    _ => 0,
                };
                state.sync_input_focus();
                if state.window_focused && was_unfocused {
                    refresh_theme(bus, &mut state);
                }
                continue;
            }
            if action == "scroll" {
                if matches!(state.tab, StoreTab::Apps | StoreTab::Installed) {
                    let delta = arg.trim().parse::<i64>().unwrap_or(0);
                    let installed_only = state.tab == StoreTab::Installed;
                    let total = state
                        .items
                        .iter()
                        .filter(|it| !installed_only || it.kind == PkgKind::Installed)
                        .count();
                    let visible_rows = visible_package_rows(client_h, installed_only);
                    let max_scroll = total.saturating_sub(visible_rows);
                    if delta < 0 {
                        state.list_scroll = (state.list_scroll + 1).min(max_scroll);
                    } else if delta > 0 {
                        state.list_scroll = state.list_scroll.saturating_sub(1);
                    }
                }
                continue;
            }

            if let Some((target, outcome)) =
                handle_store_text_event(&mut state, node_id, action, arg, bus)
            {
                if outcome == TextFieldOutcome::Submitted {
                    if target == NODE_INPUT_REPO_URL {
                        refresh_catalog(bus, &mut state, true);
                    } else if target == NODE_INPUT_UPGRADE_PATH {
                        apply_ab_upgrade(bus, &mut state);
                        ota_poll_ticks = 0;
                    }
                }
                continue;
            }

            match (node_id, action) {
                (NODE_BTN_TAB_APPS, "click") => {
                    state.tab = StoreTab::Apps;
                    state.list_scroll = 0;
                    state.focused_input = 0;
                    state.sync_input_focus();
                    refresh_catalog(bus, &mut state, false);
                }
                (NODE_BTN_TAB_INSTALLED, "click") => {
                    state.tab = StoreTab::Installed;
                    state.list_scroll = 0;
                    state.focused_input = 0;
                    state.sync_input_focus();
                    refresh_catalog(bus, &mut state, false);
                }
                (NODE_BTN_TAB_SYSTEM, "click") => {
                    state.tab = StoreTab::SystemAb;
                    state.focused_input = 0;
                    state.sync_input_focus();
                    refresh_slots(bus, &mut state);
                }
                (NODE_BTN_TAB_REPOS, "click") => {
                    state.tab = StoreTab::Repos;
                    state.focused_input = 0;
                    state.sync_input_focus();
                }
                (NODE_BTN_REFRESH, "click") => {
                    refresh_theme(bus, &mut state);
                    refresh_slots(bus, &mut state);
                    refresh_catalog(bus, &mut state, true);
                }
                (NODE_BTN_APPLY_UPGRADE, "click") => {
                    apply_ab_upgrade(bus, &mut state);
                    ota_poll_ticks = 0;
                }
                (NODE_BTN_CONFIRM_HEALTH, "click") => {
                    confirm_slot_health(bus, &mut state);
                }
                (NODE_BTN_ROLLBACK_SLOT, "click") => {
                    rollback_ab_slot(bus, &mut state);
                }
                (NODE_BTN_CHECK_OTA, "click") => {
                    check_ota_update(bus, &mut state);
                }
                (NODE_BTN_SYS_UPGRADE, "click") => {
                    install_ota_upgrade(bus, window_id, client_w, client_h, &mut state);
                    ota_poll_ticks = 0;
                }
                (NODE_BTN_CANCEL_OTA, "click") => {
                    ota_config::cancel_ota_upgrade(bus, &mut state);
                    ota_poll_ticks = 0;
                }
                (NODE_BTN_CHANNEL_TOGGLE, "click") => {
                    toggle_ota_channel(&mut state);
                }
                (NODE_BTN_REBOOT_NOW, "click") => {
                    request_system_reboot(bus, &mut state);
                }
                (id, "click") if (NODE_ROW_ACTION_BASE..NODE_ROW_LAUNCH_BASE).contains(&id) => {
                    handle_row_action(
                        bus,
                        window_id,
                        client_w,
                        client_h,
                        &mut state,
                        (id - NODE_ROW_ACTION_BASE) as usize,
                    );
                }
                (id, "click")
                    if (NODE_ROW_LAUNCH_BASE..NODE_ROW_LAUNCH_BASE + 40).contains(&id) =>
                {
                    handle_row_launch(bus, &mut state, (id - NODE_ROW_LAUNCH_BASE) as usize);
                }
                _ => {}
            }
        }

        if closed {
            break;
        }
        if handled_any {
            if state.ota_job.active {
                ota_poll_ticks += 1;
                if ota_poll_ticks >= OTA_POLL_INTERVAL_LOOPS {
                    ota_poll_ticks = 0;
                    let _ = ota_config::poll_active_ota_job(bus, &mut state);
                }
            }
            push_scene(bus, window_id, &mut state, client_w, client_h)?;
            continue;
        }

        idle_polls += 1;
        let mut needs_redraw = false;
        if state.ota_job.active {
            ota_poll_ticks += 1;
            if ota_poll_ticks >= OTA_POLL_INTERVAL_LOOPS {
                ota_poll_ticks = 0;
                if ota_config::poll_active_ota_job(bus, &mut state) {
                    needs_redraw = true;
                }
            }
        } else {
            ota_poll_ticks = 0;
        }
        if idle_polls.is_multiple_of(24) && refresh_theme(bus, &mut state) {
            needs_redraw = true;
        }
        if needs_redraw {
            push_scene(bus, window_id, &mut state, client_w, client_h)?;
        }
        if cfg.max_idle_polls > 0 && idle_polls >= cfg.max_idle_polls {
            let _ = bus.call(&rbus_req(
                "ui",
                "close",
                "service:ui",
                vec![(String::from("window_id"), Value::U64(window_id))],
            ));
            break;
        }
        bus.sleep_briefly();
    }
    Ok(())
}

#[cfg(test)]
#[path = "app_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests_v6.rs"]
mod tests_v6;
