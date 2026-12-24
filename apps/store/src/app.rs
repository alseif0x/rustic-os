// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` state machine and `RBus` controller for `/bin/store.elf`.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};

use crate::scene::build_scene;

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
pub const NODE_ROW_ACTION_BASE: u64 = 40;
pub const NODE_ROW_LAUNCH_BASE: u64 = 80;
pub const MAX_VISIBLE_ROWS: usize = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreTab {
    Apps,
    SystemAb,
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
            repo_url: String::from("https://repo.rustic.test:443/repo/index.sig"),
            repo_ip: String::new(),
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
                    "repo" if !v.is_empty() => cfg.repo_url = String::from(v),
                    "ip" if !v.is_empty() => cfg.repo_ip = String::from(v),
                    "pkg" if !v.is_empty() => cfg.initial_pkg = Some(String::from(v)),
                    _ => {
                        if let Ok(n) = v.parse::<u64>() {
                            match k {
                                "win_x" => cfg.x = n,
                                "win_y" => cfg.y = n,
                                "win_w" => cfg.w = n.clamp(600, 1100),
                                "win_h" => cfg.h = n.clamp(400, 740),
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
    pub theme: String,
    pub tab: StoreTab,
    pub repo_url: String,
    pub repo_ip: String,
    pub upgrade_path: String,
    pub focused_input: u64,
    pub items: Vec<StoreItem>,
    pub slots: SlotInfo,
    pub status_line: String,
    pub status_is_error: bool,
}

impl StoreState {
    fn new(cfg: &StoreConfig) -> Self {
        let upgrade_path = cfg
            .initial_pkg
            .clone()
            .unwrap_or_else(|| String::from("/packages/sys-update.rpkg"));
        Self {
            theme: String::from("dark"),
            tab: StoreTab::Apps,
            repo_url: cfg.repo_url.clone(),
            repo_ip: cfg.repo_ip.clone(),
            upgrade_path,
            focused_input: 0,
            items: Vec::new(),
            slots: SlotInfo::default(),
            status_line: String::from("Ready — Ed25519 package store & A/B updater"),
            status_is_error: false,
        }
    }
}

fn rbus_req(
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

fn err_detail(resp: &CallResponse, fallback: RBusError) -> &str {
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

fn refresh_theme(bus: &mut impl StoreBus, state: &mut StoreState) {
    if let Ok(resp) = bus.call(&rbus_req(
        "session",
        "status",
        "service:session",
        Vec::new(),
    )) && resp.status.is_ok()
        && let Some(t) = resp.payload.get("theme").and_then(Value::as_str)
    {
        state.theme = String::from(t);
    }
}

fn refresh_slots(bus: &mut impl StoreBus, state: &mut StoreState) {
    if let Ok(resp) = bus.call(&rbus_req("pkg", "slots", "service:pkg", Vec::new()))
        && resp.status.is_ok()
    {
        apply_slots_payload(&resp.payload, &mut state.slots);
    }
}

fn apply_slots_payload(payload: &Value, slots: &mut SlotInfo) {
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
    let path = state.upgrade_path.trim();
    if path.is_empty() || !path.starts_with('/') {
        state.status_is_error = true;
        state.status_line =
            String::from("Enter an absolute .rpkg path (e.g. /packages/sys-update.rpkg)");
        return;
    }
    match bus.call(&rbus_req(
        "pkg",
        "upgrade",
        "service:pkg",
        vec![(String::from("path"), Value::Str(String::from(path)))],
    )) {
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

fn push_scene(
    bus: &mut impl StoreBus,
    window_id: u64,
    state: &StoreState,
    w: u64,
    h: u64,
) -> Result<(), &'static str> {
    let (nodes, cmds) = build_scene(state, w, h);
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
    refresh_theme(bus, &mut state);
    refresh_slots(bus, &mut state);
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

    let mut w = cfg.w;
    let mut h = cfg.h;
    push_scene(bus, window_id, &state, w, h)?;

    let mut idle_polls = 0u64;
    loop {
        let mut handled_any = false;
        let mut closed = false;
        for _ in 0..32 {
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
            if action == "resize" {
                if let Some((rw, rh)) = arg.split_once('x')
                    && let (Ok(nw), Ok(nh)) = (rw.parse::<u64>(), rh.parse::<u64>())
                {
                    w = nw.clamp(600, 1100);
                    h = nh.clamp(400, 740);
                }
                continue;
            }

            match (node_id, action) {
                (NODE_BTN_TAB_APPS, "click") => {
                    state.tab = StoreTab::Apps;
                    refresh_catalog(bus, &mut state, false);
                }
                (NODE_BTN_TAB_SYSTEM, "click") => {
                    state.tab = StoreTab::SystemAb;
                    refresh_slots(bus, &mut state);
                }
                (NODE_BTN_REFRESH, "click") => {
                    refresh_theme(bus, &mut state);
                    refresh_slots(bus, &mut state);
                    refresh_catalog(bus, &mut state, true);
                }
                (NODE_INPUT_REPO_URL, "focus" | "click") => {
                    state.focused_input = NODE_INPUT_REPO_URL;
                }
                (NODE_INPUT_REPO_URL, "set_value") => {
                    state.focused_input = NODE_INPUT_REPO_URL;
                    state.repo_url = String::from(arg);
                }
                (NODE_INPUT_REPO_URL, "submit") => {
                    refresh_catalog(bus, &mut state, true);
                }
                (NODE_INPUT_UPGRADE_PATH, "focus" | "click") => {
                    state.focused_input = NODE_INPUT_UPGRADE_PATH;
                }
                (NODE_INPUT_UPGRADE_PATH, "set_value") => {
                    state.focused_input = NODE_INPUT_UPGRADE_PATH;
                    state.upgrade_path = String::from(arg);
                }
                (NODE_INPUT_UPGRADE_PATH, "submit") | (NODE_BTN_APPLY_UPGRADE, "click") => {
                    apply_ab_upgrade(bus, &mut state);
                }
                (NODE_BTN_CONFIRM_HEALTH, "click") => {
                    confirm_slot_health(bus, &mut state);
                }
                (NODE_BTN_ROLLBACK_SLOT, "click") => {
                    rollback_ab_slot(bus, &mut state);
                }
                (id, "click")
                    if (NODE_ROW_ACTION_BASE..NODE_ROW_ACTION_BASE + MAX_VISIBLE_ROWS as u64)
                        .contains(&id) =>
                {
                    handle_row_action(
                        bus,
                        window_id,
                        w,
                        h,
                        &mut state,
                        (id - NODE_ROW_ACTION_BASE) as usize,
                    );
                }
                (id, "click")
                    if (NODE_ROW_LAUNCH_BASE..NODE_ROW_LAUNCH_BASE + MAX_VISIBLE_ROWS as u64)
                        .contains(&id) =>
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
            push_scene(bus, window_id, &state, w, h)?;
            continue;
        }

        idle_polls += 1;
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
mod tests {
    use super::*;
    use alloc::collections::VecDeque;

    struct MockStoreBus {
        events: VecDeque<(u64, &'static str, &'static str)>,
        installed: bool,
        active_slot: &'static str,
        health_confirmed: bool,
        calls: Vec<String>,
    }

    fn ok_resp(payload: Value) -> CallResponse {
        CallResponse {
            status: Ok(()),
            new_version: None,
            payload,
            audit_seq: 1,
        }
    }

    impl StoreBus for MockStoreBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            let key = format!("{}.{}", req.service, req.action);
            if key != "ui.poll_event" && key != "ui.set_scene" {
                self.calls.push(key);
            }
            match (req.service.as_str(), req.action.as_str()) {
                ("ui", "open") => Ok(ok_resp(Value::Map(vec![(
                    String::from("window_id"),
                    Value::U64(9),
                )]))),
                ("ui", "set_scene") => {
                    assert!(matches!(req.arg("cmds"), Some(Value::List(v)) if !v.is_empty()));
                    Ok(ok_resp(Value::Null))
                }
                ("session", "status") => Ok(ok_resp(Value::Map(vec![(
                    String::from("theme"),
                    Value::Str(String::from("light")),
                )]))),
                ("pkg", "list") => {
                    let pkgs = if self.installed {
                        vec![Value::Map(vec![
                            (String::from("name"), Value::Str(String::from("demo"))),
                            (String::from("version"), Value::Str(String::from("1.0.0"))),
                            (
                                String::from("snapshot"),
                                Value::Str(String::from("pkg-pre-1")),
                            ),
                        ])]
                    } else {
                        Vec::new()
                    };
                    Ok(ok_resp(Value::Map(vec![(
                        String::from("packages"),
                        Value::List(pkgs),
                    )])))
                }
                ("vfs", "list") => {
                    let entries = if req.arg("path").and_then(Value::as_str) == Some("/apps")
                        && self.installed
                    {
                        vec![Value::Map(vec![(
                            String::from("name"),
                            Value::Str(String::from("demo.elf")),
                        )])]
                    } else {
                        Vec::new()
                    };
                    Ok(ok_resp(Value::Map(vec![(
                        String::from("entries"),
                        Value::List(entries),
                    )])))
                }
                ("pkg", "repo_list") => Ok(ok_resp(Value::Map(vec![
                    (String::from("channel"), Value::Str(String::from("stable"))),
                    (
                        String::from("entries"),
                        Value::List(vec![Value::Map(vec![
                            (String::from("name"), Value::Str(String::from("demo"))),
                            (String::from("version"), Value::Str(String::from("1.0.0"))),
                            (
                                String::from("path"),
                                Value::Str(String::from("/repo/demo.rpkg")),
                            ),
                            (String::from("size"), Value::U64(113_598)),
                        ])]),
                    ),
                ]))),
                ("pkg", "fetch") => Ok(ok_resp(Value::Map(vec![(
                    String::from("dest"),
                    Value::Str(String::from("/packages/demo.rpkg")),
                )]))),
                ("pkg", "install") => {
                    self.installed = true;
                    Ok(ok_resp(Value::Map(vec![(
                        String::from("version"),
                        Value::Str(String::from("1.0.0")),
                    )])))
                }
                ("pkg", "slots") => Ok(ok_resp(Value::Map(vec![
                    (
                        String::from("active_slot"),
                        Value::Str(String::from(self.active_slot)),
                    ),
                    (
                        String::from("active_version"),
                        Value::Str(String::from(if self.active_slot == "B" {
                            "0.2.0"
                        } else {
                            "0.1.0"
                        })),
                    ),
                    (
                        String::from("health_confirmed"),
                        Value::Bool(self.health_confirmed),
                    ),
                ]))),
                ("pkg", "upgrade") => {
                    self.active_slot = "B";
                    self.health_confirmed = false;
                    Ok(ok_resp(Value::Map(vec![
                        (String::from("active_slot"), Value::Str(String::from("B"))),
                        (
                            String::from("active_version"),
                            Value::Str(String::from("0.2.0")),
                        ),
                        (String::from("health_confirmed"), Value::Bool(false)),
                    ])))
                }
                ("pkg", "health_confirm") => {
                    self.health_confirmed = true;
                    Ok(ok_resp(Value::Map(vec![
                        (String::from("active_slot"), Value::Str(String::from("B"))),
                        (String::from("health_confirmed"), Value::Bool(true)),
                    ])))
                }
                ("pkg", "slot_rollback") => {
                    self.active_slot = "A";
                    self.health_confirmed = true;
                    Ok(ok_resp(Value::Map(vec![
                        (String::from("active_slot"), Value::Str(String::from("A"))),
                        (String::from("health_confirmed"), Value::Bool(true)),
                    ])))
                }
                ("ui", "poll_event") => {
                    if let Some((nid, act, arg)) = self.events.pop_front() {
                        Ok(ok_resp(Value::Map(vec![
                            (String::from("has_event"), Value::Bool(true)),
                            (String::from("node_id"), Value::U64(nid)),
                            (String::from("action"), Value::Str(String::from(act))),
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
    fn store_fetches_signed_repo_installs_launches_and_drives_ab_slots() {
        assert_eq!(
            parse_https_url("https://[fec0::2]:8443/repo/index.sig"),
            Some((
                String::from("fec0::2"),
                8443,
                String::from("/repo/index.sig")
            ))
        );
        let mut bus = MockStoreBus {
            events: VecDeque::from(vec![
                (NODE_BTN_REFRESH, "click", ""),
                (NODE_ROW_ACTION_BASE, "click", ""), // Fetch + Install `demo`
                (NODE_ROW_LAUNCH_BASE, "click", ""), // Launch `/apps/demo.elf` directly!
                (NODE_BTN_TAB_SYSTEM, "click", ""),
                (NODE_BTN_APPLY_UPGRADE, "click", ""),
                (NODE_BTN_CONFIRM_HEALTH, "click", ""),
                (NODE_BTN_ROLLBACK_SLOT, "click", ""),
                (0, "close", ""),
            ]),
            installed: false,
            active_slot: "A",
            health_confirmed: true,
            calls: Vec::new(),
        };
        execute(&mut bus, &StoreConfig::default()).unwrap();
        assert!(bus.installed);
        assert_eq!(bus.active_slot, "A");
        assert!(bus.calls.iter().any(|c| c == "pkg.repo_list"));
        assert!(bus.calls.iter().any(|c| c == "pkg.fetch"));
        assert!(bus.calls.iter().any(|c| c == "pkg.install"));
        assert!(bus.calls.iter().any(|c| c == "sys.open_file"));
        assert!(bus.calls.iter().any(|c| c == "pkg.upgrade"));
        assert!(bus.calls.iter().any(|c| c == "pkg.health_confirm"));
        assert!(bus.calls.iter().any(|c| c == "pkg.slot_rollback"));
    }
}
