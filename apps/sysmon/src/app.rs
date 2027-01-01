// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` System Monitor state machine and semantic scene renderer.
//!
//! Displays live kernel physical memory & RAM bar, Ring-3 hardware driver / GPU /
//! Network / Audio / Vault telemetry, active Ring-3 processes, and safe admin-gated
//! termination of non-protected user applications (`sys.kill_app`).

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};
use rustic_sdk::ui_kit::{
    ShellThemeSnapshot, ThemePack, encode_cmds_to_binary, parse_shell_config,
    query_shell_config_request, query_theme_request, set_scene_binary_request,
};

pub use crate::scene::build_scene;

pub const NODE_WINDOW: u64 = 0;
pub const NODE_HEADING: u64 = 1;
pub const NODE_UPTIME: u64 = 2;
pub const NODE_DESKTOP: u64 = 3;
pub const NODE_NET: u64 = 4;
pub const NODE_AUDIO: u64 = 5;
pub const NODE_VAULT: u64 = 6;
pub const NODE_BTN_REFRESH: u64 = 7;
pub const NODE_BTN_CLOSE: u64 = 8;
pub const NODE_BTN_KILL: u64 = 9;
pub const NODE_STATUS: u64 = 10;
pub const NODE_BTN_RESTART_AUDIO: u64 = 11;
pub const NODE_PROC_ROW_BASE: u64 = 20;
pub const MAX_VISIBLE_PROCS: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SysMonConfig {
    pub x: u64,
    pub y: u64,
    pub w: u64,
    pub h: u64,
    pub max_idle_polls: u64,
}

impl Default for SysMonConfig {
    fn default() -> Self {
        Self {
            x: 150,
            y: 54,
            w: 580,
            h: 462,
            max_idle_polls: 0,
        }
    }
}

impl SysMonConfig {
    pub fn parse(raw: &str) -> Self {
        let mut cfg = Self::default();
        for tok in raw.split_whitespace() {
            if let Some((k, v)) = tok.split_once('=')
                && let Ok(n) = v.parse::<u64>()
            {
                match k {
                    "win_x" => cfg.x = n,
                    "win_y" => cfg.y = n,
                    "win_w" => cfg.w = n.clamp(322, 3842),
                    "win_h" => cfg.h = n.clamp(275, 2195),
                    "max_polls" => cfg.max_idle_polls = n,
                    _ => {}
                }
            }
        }
        cfg
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcEntry {
    pub pid: u64,
    pub name: String,
    pub role: String,
    pub killable: bool,
    pub cpu_pct: u64,
    pub stack_top: u64,
    pub heap_base: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TelemetrySnapshot {
    pub theme: String,
    pub shell_theme: ShellThemeSnapshot,
    pub is_admin: bool,
    pub uptime_ticks: u64,
    pub free_frames: u64,
    pub total_frames: u64,
    pub heap_pages: u64,
    pub ipc_channels: u64,
    pub cpu_usage_pct: u64,
    pub cpu_cores: u64,
    pub cpu_core_pcts: Vec<u64>,
    pub aslr_source: String,
    pub smp_migrations: u64,
    pub fb_summary: String,
    pub net_summary: String,
    pub audio_summary: String,
    pub vault_summary: String,
    pub drivers_summary: String,
    pub driver_recoveries: u64,
    pub last_recovery: String,
    pub procs: Vec<ProcEntry>,
    pub selected_pid: u64,
    pub proc_scroll: usize,
    pub status_line: String,
    pub refreshes: u64,
}

impl TelemetrySnapshot {
    /// Updates the live Aurora Forge Dark/Light + Accent snapshot.
    pub fn set_shell_theme(&mut self, snap: ShellThemeSnapshot) {
        self.theme = String::from(if snap.dark { "dark" } else { "light" });
        self.shell_theme = snap;
    }

    /// Resolves the effective [`ShellThemeSnapshot`], honoring manual `theme` overrides.
    pub fn effective_shell_theme(&self) -> ShellThemeSnapshot {
        let mut snap = self.shell_theme.clone();
        if self.theme.eq_ignore_ascii_case("light") {
            snap.dark = false;
            snap.theme_pack = ThemePack::Alabaster;
        }
        snap
    }
}

pub trait SysMonBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError>;
    fn clock_ticks(&self) -> u64;
    fn sleep_briefly(&mut self);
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

fn extract_drivers_line(hw_summary: &str) -> String {
    for line in hw_summary.lines() {
        if let Some(rest) = line.strip_prefix("drivers=") {
            return format!("Drivers: {rest}");
        }
    }
    String::from("Drivers: Ring-3 isolated capabilities active")
}

fn query_live_theme(bus: &mut impl SysMonBus, session_theme: Option<&str>) -> ShellThemeSnapshot {
    let mut snap = ShellThemeSnapshot::default();
    let mut got_theme = false;
    if let Ok(resp) = bus.call(&query_shell_config_request())
        && resp.status.is_ok()
        && resp.payload.as_map().is_some()
    {
        got_theme = resp.payload.get("theme").and_then(Value::as_str).is_some()
            || resp
                .payload
                .get("theme_pack")
                .and_then(Value::as_str)
                .is_some();
        snap = parse_shell_config(&resp.payload);
    }
    if !got_theme
        && let Ok(resp) = bus.call(&query_theme_request())
        && resp.status.is_ok()
        && let Some(t) = resp.payload.get("theme").and_then(Value::as_str)
    {
        snap.dark = !t.eq_ignore_ascii_case("light");
        snap.theme_pack = if snap.dark {
            if matches!(snap.theme_pack, ThemePack::Alabaster) {
                ThemePack::Obsidian
            } else {
                snap.theme_pack
            }
        } else {
            ThemePack::Alabaster
        };
        got_theme = true;
    }
    if !got_theme && let Some(t) = session_theme {
        snap.dark = !t.eq_ignore_ascii_case("light");
        snap.theme_pack = if snap.dark {
            if matches!(snap.theme_pack, ThemePack::Alabaster) {
                ThemePack::Obsidian
            } else {
                snap.theme_pack
            }
        } else {
            ThemePack::Alabaster
        };
    }
    snap
}

fn sync_live_theme(bus: &mut impl SysMonBus, snap: &mut TelemetrySnapshot) -> bool {
    let session_theme = bus
        .call(&rbus_req(
            "session",
            "status",
            "service:session",
            Vec::new(),
        ))
        .ok()
        .filter(|r| r.status.is_ok())
        .and_then(|r| {
            r.payload
                .get("theme")
                .and_then(Value::as_str)
                .map(String::from)
        });
    let next = query_live_theme(bus, session_theme.as_deref());
    let changed = next != snap.shell_theme;
    snap.set_shell_theme(next);
    changed
}

pub fn collect_snapshot(
    bus: &mut impl SysMonBus,
    refreshes: u64,
    prev_selected_pid: u64,
    status_line: String,
) -> TelemetrySnapshot {
    let uptime_ticks = bus.clock_ticks();
    let mut session_theme: Option<String> = None;
    let mut is_admin = true;
    if let Ok(r) = bus.call(&rbus_req(
        "session",
        "status",
        "service:session",
        Vec::new(),
    )) && r.status.is_ok()
    {
        if let Some(t) = r.payload.get("theme").and_then(Value::as_str) {
            session_theme = Some(String::from(t));
        }
        if let Some(a) = r.payload.get("is_admin").and_then(Value::as_bool) {
            is_admin = a;
        }
    }
    let shell_theme = query_live_theme(bus, session_theme.as_deref());
    let theme = String::from(if shell_theme.dark { "dark" } else { "light" });

    let fb_summary = match bus.call(&rbus_req("ui", "info", "service:ui", Vec::new())) {
        Ok(r) if r.status.is_ok() => {
            let w = r.payload.get("width").and_then(Value::as_u64).unwrap_or(0);
            let h = r.payload.get("height").and_then(Value::as_u64).unwrap_or(0);
            let wins = r
                .payload
                .get("windows")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let backend = r
                .payload
                .get("backend")
                .and_then(Value::as_str)
                .unwrap_or("gop");
            format!("Display: {w}x{h} ({backend}) | wins={wins}")
        }
        _ => String::from("Display: unavailable"),
    };

    let net_summary = match bus.call(&rbus_req("net", "info", "service:net", Vec::new())) {
        Ok(r) if r.status.is_ok() => {
            let ip = r
                .payload
                .get("ip")
                .and_then(Value::as_str)
                .unwrap_or("none");
            let rules = r
                .payload
                .get("rules")
                .or_else(|| r.payload.get("egress_rules"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            format!("Net: {ip} (rules={rules})")
        }
        _ => String::from("Net: offline"),
    };

    let audio_summary = match bus.call(&rbus_req("audio", "info", "service:audio", Vec::new())) {
        Ok(r) if r.status.is_ok() => {
            let vol = r.payload.get("volume").and_then(Value::as_u64).unwrap_or(0);
            format!("VirtIO-Snd {vol}%")
        }
        _ => String::from("Audio: N/A"),
    };

    let vault_summary = match bus.call(&rbus_req("vfs", "vault_status", "/vault", Vec::new())) {
        Ok(r) if r.status.is_ok() => {
            let unlocked = r
                .payload
                .get("unlocked")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if unlocked {
                String::from("Vault: UNLOCKED")
            } else {
                String::from("Vault: LOCKED")
            }
        }
        _ => String::from("Vault: N/A"),
    };

    let mut free_frames = 0u64;
    let mut total_frames = 0u64;
    let mut heap_pages = 0u64;
    let mut ipc_channels = 0u64;
    let mut cpu_usage_pct = 0u64;
    let mut cpu_cores = 1u64;
    let mut cpu_core_pcts = Vec::new();
    let mut aslr_source = String::from("TSC+SplitMix64");
    let mut smp_migrations = 0u64;
    let mut driver_recoveries = 0u64;
    let mut last_recovery = String::new();
    let mut drivers_summary = String::from("Drivers: Ring-3 isolated capabilities active");
    let mut procs = Vec::new();

    if let Ok(r) = bus.call(&rbus_req("sys", "telemetry", "service:sys", Vec::new()))
        && r.status.is_ok()
    {
        free_frames = r
            .payload
            .get("free_frames")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        total_frames = r
            .payload
            .get("total_frames")
            .and_then(Value::as_u64)
            .unwrap_or(free_frames);
        heap_pages = r
            .payload
            .get("heap_pages")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        ipc_channels = r
            .payload
            .get("ipc_channels")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        cpu_usage_pct = r
            .payload
            .get("cpu_usage_pct")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .min(100);
        cpu_cores = r
            .payload
            .get("cpu_cores")
            .and_then(Value::as_u64)
            .unwrap_or(1)
            .max(1);
        if let Some(Value::List(core_vals)) = r.payload.get("cpu_core_pcts") {
            for v in core_vals.iter().take(6) {
                cpu_core_pcts.push(v.as_u64().unwrap_or(0).min(100));
            }
        }
        if let Some(src) = r.payload.get("aslr_source").and_then(Value::as_str)
            && !src.is_empty()
        {
            aslr_source = String::from(src);
        }
        smp_migrations = r
            .payload
            .get("smp_migrations")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if let Some(hw) = r.payload.get("hw_summary").and_then(Value::as_str)
            && !hw.is_empty()
        {
            drivers_summary = extract_drivers_line(hw);
        }
        driver_recoveries = r
            .payload
            .get("driver_recoveries")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        if let Some(last) = r.payload.get("last_recovery").and_then(Value::as_str) {
            last_recovery = String::from(last);
        }
        if let Some(Value::List(items)) = r.payload.get("procs") {
            for item in items {
                let pid = item.get("pid").and_then(Value::as_u64).unwrap_or(0);
                if pid == 0 {
                    continue;
                }
                let name = item.get("name").and_then(Value::as_str).unwrap_or("proc");
                let role = item.get("role").and_then(Value::as_str).unwrap_or("System");
                let killable = item
                    .get("killable")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let cpu_pct = item
                    .get("cpu_pct")
                    .and_then(Value::as_u64)
                    .unwrap_or(0)
                    .min(100);
                let stack_top = item.get("stack_top").and_then(Value::as_u64).unwrap_or(0);
                let heap_base = item.get("heap_base").and_then(Value::as_u64).unwrap_or(0);
                procs.push(ProcEntry {
                    pid,
                    name: String::from(name),
                    role: String::from(role),
                    killable,
                    cpu_pct,
                    stack_top,
                    heap_base,
                });
            }
        }
        let drv_names: Vec<&str> = procs
            .iter()
            .filter(|p| p.name.ends_with("-drv"))
            .map(|p| p.name.as_str())
            .collect();
        if !drv_names.is_empty() {
            drivers_summary = if driver_recoveries > 0 && !last_recovery.is_empty() {
                format!(
                    "Watchdog: {} rec ({}) | {} drvs",
                    driver_recoveries,
                    last_recovery,
                    drv_names.len()
                )
            } else {
                format!(
                    "Watchdog: OK (0 rec) | Drivers ({}): {}",
                    drv_names.len(),
                    drv_names.join(", ")
                )
            };
        }
    }

    let selected_pid = if prev_selected_pid != 0 && procs.iter().any(|p| p.pid == prev_selected_pid)
    {
        prev_selected_pid
    } else {
        procs
            .iter()
            .find(|p| p.killable)
            .or_else(|| procs.first())
            .map(|p| p.pid)
            .unwrap_or(0)
    };

    TelemetrySnapshot {
        theme,
        shell_theme,
        is_admin,
        uptime_ticks,
        free_frames,
        total_frames,
        heap_pages,
        ipc_channels,
        cpu_usage_pct,
        cpu_cores,
        cpu_core_pcts,
        aslr_source,
        smp_migrations,
        fb_summary,
        net_summary,
        audio_summary,
        vault_summary,
        drivers_summary,
        driver_recoveries,
        last_recovery,
        procs,
        selected_pid,
        proc_scroll: 0,
        status_line,
        refreshes,
    }
}

pub fn execute(bus: &mut impl SysMonBus, cfg: &SysMonConfig) -> Result<(), &'static str> {
    let open = bus
        .call(&rbus_req(
            "ui",
            "open",
            "service:ui",
            vec![
                (
                    String::from("title"),
                    Value::Str(String::from("System Monitor")),
                ),
                (String::from("x"), Value::U64(cfg.x)),
                (String::from("y"), Value::U64(cfg.y)),
                (String::from("w"), Value::U64(cfg.w)),
                (String::from("h"), Value::U64(cfg.h)),
            ],
        ))
        .map_err(|_| "open_failed")?;
    if open.status.is_err() {
        return Err("open_denied");
    }
    let window_id = open
        .payload
        .get("window_id")
        .and_then(Value::as_u64)
        .ok_or("missing_window_id")?;

    let mut w = cfg.w;
    let mut h = cfg.h;
    let mut refreshes = 1u64;
    let mut snap = collect_snapshot(bus, refreshes, 0, String::from("Ready"));
    push_scene(bus, window_id, &snap, w, h)?;

    let mut idle_polls = 0u64;
    loop {
        let mut handled_any = false;
        let mut should_close = false;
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
                should_close = true;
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

            if action == "close" || (node_id == NODE_BTN_CLOSE && action == "click") {
                let _ = bus.call(&rbus_req(
                    "ui",
                    "close",
                    "service:ui",
                    vec![(String::from("window_id"), Value::U64(window_id))],
                ));
                should_close = true;
                break;
            } else if action == "resize" {
                if let Some((rw, rh)) = arg.split_once('x')
                    && let (Ok(nw), Ok(nh)) = (rw.parse::<u64>(), rh.parse::<u64>())
                {
                    w = nw.clamp(320, 3840).saturating_add(2);
                    h = nh.clamp(240, 2160).saturating_add(35);
                    let vis = crate::scene::visible_proc_capacity(w, h);
                    snap.proc_scroll = snap.proc_scroll.min(snap.procs.len().saturating_sub(vis));
                }
            } else if action == "shell_config_changed" {
                let _ = sync_live_theme(bus, &mut snap);
            } else if action == "focus_changed" {
                let fid = arg.trim().parse::<u64>().unwrap_or(0);
                if fid != 0 {
                    let _ = sync_live_theme(bus, &mut snap);
                }
            } else if node_id == NODE_BTN_REFRESH && action == "click" {
                let prev_scroll = snap.proc_scroll;
                refreshes += 1;
                snap = collect_snapshot(
                    bus,
                    refreshes,
                    snap.selected_pid,
                    format!("Refresh #{refreshes}"),
                );
                let vis = crate::scene::visible_proc_capacity(w, h);
                snap.proc_scroll = prev_scroll.min(snap.procs.len().saturating_sub(vis));
            } else if node_id == NODE_BTN_KILL && action == "click" {
                if snap.selected_pid == 0 {
                    snap.status_line = String::from("Select a process first");
                } else {
                    let target = snap.selected_pid;
                    let status = match bus.call(&rbus_req(
                        "sys",
                        "kill_app",
                        "service:sys",
                        vec![(String::from("pid"), Value::U64(target))],
                    )) {
                        Ok(r) if r.status.is_ok() => format!("Ended PID {target}"),
                        Ok(r) => {
                            let detail = r
                                .payload
                                .get("error")
                                .and_then(Value::as_str)
                                .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
                            if detail == "protected_system_process" {
                                String::from("Refused: protected PID")
                            } else {
                                format!("Refused: {detail}")
                            }
                        }
                        Err(_) => String::from("Kill IPC error"),
                    };
                    refreshes += 1;
                    snap = collect_snapshot(bus, refreshes, 0, status);
                }
            } else if node_id == NODE_BTN_RESTART_AUDIO && action == "click" {
                let status = match bus.call(&rbus_req(
                    "sys",
                    "restart_driver",
                    "service:sys",
                    vec![(String::from("driver"), Value::Str(String::from("audio")))],
                )) {
                    Ok(r) if r.status.is_ok() => String::from("Audio driver restart queued"),
                    Ok(r) => {
                        let detail = r
                            .payload
                            .get("error")
                            .and_then(Value::as_str)
                            .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
                        format!("Restart refused: {detail}")
                    }
                    Err(_) => String::from("Restart IPC error"),
                };
                let prev_scroll = snap.proc_scroll;
                refreshes += 1;
                snap = collect_snapshot(bus, refreshes, snap.selected_pid, status);
                let vis = crate::scene::visible_proc_capacity(w, h);
                snap.proc_scroll = prev_scroll.min(snap.procs.len().saturating_sub(vis));
            } else if matches!(
                action,
                "scroll" | "scroll_up" | "scroll_down" | "page_up" | "page_down"
            ) {
                let vis = crate::scene::visible_proc_capacity(w, h);
                let max_scroll = snap.procs.len().saturating_sub(vis);
                match action {
                    "scroll" => {
                        let delta = arg.trim().parse::<i64>().unwrap_or(0);
                        if delta < 0 {
                            snap.proc_scroll = snap.proc_scroll.saturating_add(1).min(max_scroll);
                        } else if delta > 0 {
                            snap.proc_scroll = snap.proc_scroll.saturating_sub(1);
                        }
                    }
                    "scroll_down" => {
                        snap.proc_scroll = snap.proc_scroll.saturating_add(1).min(max_scroll);
                    }
                    "scroll_up" => {
                        snap.proc_scroll = snap.proc_scroll.saturating_sub(1);
                    }
                    "page_down" => {
                        snap.proc_scroll =
                            snap.proc_scroll.saturating_add(vis.max(1)).min(max_scroll);
                    }
                    "page_up" => {
                        snap.proc_scroll = snap.proc_scroll.saturating_sub(vis.max(1));
                    }
                    _ => {}
                }
            } else if action == "click" && node_id >= NODE_PROC_ROW_BASE {
                let vis = crate::scene::visible_proc_capacity(w, h);
                let slot = (node_id - NODE_PROC_ROW_BASE) as usize;
                if slot < vis {
                    let scroll = snap.proc_scroll.min(snap.procs.len().saturating_sub(vis));
                    let idx = scroll + slot;
                    if let Some(p) = snap.procs.get(idx) {
                        snap.selected_pid = p.pid;
                        snap.status_line = if p.killable {
                            format!("Selected {} (PID {}) — ready to end", p.name, p.pid)
                        } else {
                            format!(
                                "Selected {} (PID {}) — protected system process",
                                p.name, p.pid
                            )
                        };
                    }
                }
            }
        }

        if should_close {
            break;
        }
        if handled_any {
            push_scene(bus, window_id, &snap, w, h)?;
            continue;
        }
        idle_polls += 1;
        if idle_polls.is_multiple_of(24) && sync_live_theme(bus, &mut snap) {
            push_scene(bus, window_id, &snap, w, h)?;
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

fn push_scene(
    bus: &mut impl SysMonBus,
    window_id: u64,
    snap: &TelemetrySnapshot,
    w: u64,
    h: u64,
) -> Result<(), &'static str> {
    let (nodes, cmds) = build_scene(snap, w, h);
    let bin = encode_cmds_to_binary(&cmds);
    let resp = bus
        .call(&set_scene_binary_request(window_id, nodes, bin))
        .map_err(|_| "scene_failed")?;
    if resp.status.is_err() {
        return Err("scene_denied");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockBus {
        ticks: u64,
        events: Vec<(u64, &'static str, &'static str)>,
        killed_pids: Vec<u64>,
        restarted_drivers: Vec<String>,
        driver_recoveries: u64,
        last_recovery: String,
        scenes: usize,
        closed: bool,
        shell_accent: Option<&'static str>,
        ui_theme: Option<&'static str>,
    }

    impl SysMonBus for MockBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            let (status, payload) = match (req.service.as_str(), req.action.as_str()) {
                ("ui", "shell_config") => match self.shell_accent {
                    Some(acc) => (
                        Ok(()),
                        Value::Map(vec![(
                            String::from("accent"),
                            Value::Str(String::from(acc)),
                        )]),
                    ),
                    None => (Ok(()), Value::Null),
                },
                ("ui", "theme") => match self.ui_theme {
                    Some(t) => (
                        Ok(()),
                        Value::Map(vec![(String::from("theme"), Value::Str(String::from(t)))]),
                    ),
                    None => (Ok(()), Value::Null),
                },
                ("ui", "open") => (
                    Ok(()),
                    Value::Map(vec![(String::from("window_id"), Value::U64(4))]),
                ),
                ("ui", "info") => (
                    Ok(()),
                    Value::Map(vec![
                        (String::from("width"), Value::U64(1280)),
                        (String::from("height"), Value::U64(800)),
                        (String::from("windows"), Value::U64(2)),
                        (
                            String::from("backend"),
                            Value::Str(String::from("virtio-gpu")),
                        ),
                    ]),
                ),
                ("session", "status") => (
                    Ok(()),
                    Value::Map(vec![
                        (String::from("theme"), Value::Str(String::from("dark"))),
                        (String::from("is_admin"), Value::Bool(true)),
                    ]),
                ),
                ("net", "info") => (
                    Ok(()),
                    Value::Map(vec![
                        (String::from("ip"), Value::Str(String::from("10.0.2.15"))),
                        (String::from("rules"), Value::U64(2)),
                    ]),
                ),
                ("audio", "info") => (
                    Ok(()),
                    Value::Map(vec![(String::from("volume"), Value::U64(80))]),
                ),
                ("vfs", "vault_status") => (
                    Ok(()),
                    Value::Map(vec![(String::from("unlocked"), Value::Bool(true))]),
                ),
                ("sys", "telemetry") => (
                    Ok(()),
                    Value::Map(vec![
                        (String::from("free_frames"), Value::U64(90_000)),
                        (String::from("total_frames"), Value::U64(120_000)),
                        (String::from("heap_pages"), Value::U64(128)),
                        (String::from("ipc_channels"), Value::U64(18)),
                        (
                            String::from("hw_summary"),
                            Value::Str(String::from("drivers=nvme-drv,virtio-gpu-drv,xhci-drv")),
                        ),
                        (
                            String::from("driver_recoveries"),
                            Value::U64(self.driver_recoveries),
                        ),
                        (
                            String::from("last_recovery"),
                            Value::Str(self.last_recovery.clone()),
                        ),
                        (
                            String::from("procs"),
                            Value::List(vec![
                                Value::Map(vec![
                                    (String::from("pid"), Value::U64(25)),
                                    (String::from("name"), Value::Str(String::from("wasm-run"))),
                                    (String::from("role"), Value::Str(String::from("User App"))),
                                    (String::from("killable"), Value::Bool(true)),
                                    (String::from("cpu_pct"), Value::U64(37)),
                                ]),
                                Value::Map(vec![
                                    (String::from("pid"), Value::U64(10)),
                                    (
                                        String::from("name"),
                                        Value::Str(String::from("virtio-snd-drv")),
                                    ),
                                    (String::from("role"), Value::Str(String::from("Driver"))),
                                    (String::from("killable"), Value::Bool(false)),
                                ]),
                                Value::Map(vec![
                                    (String::from("pid"), Value::U64(1)),
                                    (String::from("name"), Value::Str(String::from("supervisor"))),
                                    (String::from("role"), Value::Str(String::from("System"))),
                                    (String::from("killable"), Value::Bool(false)),
                                ]),
                            ]),
                        ),
                    ]),
                ),
                ("sys", "restart_driver") => {
                    let drv = req.arg("driver").and_then(Value::as_str).unwrap_or("audio");
                    self.restarted_drivers.push(String::from(drv));
                    self.driver_recoveries += 1;
                    self.last_recovery = String::from("virtio-snd-drv PID 10->15");
                    (
                        Ok(()),
                        Value::Map(vec![(String::from("accepted"), Value::Bool(true))]),
                    )
                }
                ("sys", "kill_app") => {
                    let pid = req.arg("pid").and_then(Value::as_u64).unwrap_or(0);
                    if pid == 25 {
                        self.killed_pids.push(pid);
                        (
                            Ok(()),
                            Value::Map(vec![(String::from("accepted"), Value::Bool(true))]),
                        )
                    } else {
                        (
                            Err(RBusError::Denied),
                            Value::Map(vec![(
                                String::from("error"),
                                Value::Str(String::from("protected_system_process")),
                            )]),
                        )
                    }
                }
                ("ui", "set_scene") => {
                    self.scenes += 1;
                    (Ok(()), Value::Null)
                }
                ("ui", "poll_event") => {
                    if let Some((node_id, action, arg)) = self.events.first().copied() {
                        self.events.remove(0);
                        (
                            Ok(()),
                            Value::Map(vec![
                                (String::from("has_event"), Value::Bool(true)),
                                (String::from("node_id"), Value::U64(node_id)),
                                (String::from("action"), Value::Str(String::from(action))),
                                (String::from("arg"), Value::Str(String::from(arg))),
                            ]),
                        )
                    } else {
                        (
                            Ok(()),
                            Value::Map(vec![(String::from("has_event"), Value::Bool(false))]),
                        )
                    }
                }
                ("ui", "close") => {
                    self.closed = true;
                    (Ok(()), Value::Null)
                }
                _ => (Ok(()), Value::Null),
            };
            Ok(CallResponse {
                status,
                new_version: None,
                payload,
                audit_seq: 1,
            })
        }

        fn clock_ticks(&self) -> u64 {
            self.ticks
        }

        fn sleep_briefly(&mut self) {
            self.ticks += 5;
        }
    }

    #[test]
    fn sysmon_renders_telemetry_kills_user_app_and_closes() {
        let mut bus = MockBus {
            ticks: 1200,
            events: vec![
                (NODE_PROC_ROW_BASE + 2, "click", ""), // select protected PID 1
                (NODE_BTN_KILL, "click", ""),          // refused
                (NODE_PROC_ROW_BASE, "click", ""),     // select user app PID 25
                (NODE_BTN_KILL, "click", ""),          // accepted!
                (NODE_BTN_RESTART_AUDIO, "click", ""), // trigger watchdog audio driver restart
                (NODE_BTN_REFRESH, "click", ""),
                (NODE_BTN_CLOSE, "click", ""),
            ],
            killed_pids: Vec::new(),
            restarted_drivers: Vec::new(),
            driver_recoveries: 0,
            last_recovery: String::new(),
            scenes: 0,
            closed: false,
            shell_accent: None,
            ui_theme: None,
        };
        let snap = collect_snapshot(&mut bus, 2, 0, String::from("Refresh #2"));
        assert!(snap.audio_summary.contains("VirtIO-Snd"));
        assert!(snap.drivers_summary.contains("Watchdog: OK (0 rec)"));
        let (nodes, _) = build_scene(&snap, 580, 462);
        assert!(nodes.iter().any(|n| {
            n.get("text")
                .and_then(Value::as_str)
                .is_some_and(|t| t.contains("VirtIO-Snd"))
        }));
        assert!(
            nodes
                .iter()
                .any(|n| n.get("text").and_then(Value::as_str) == Some("Refresh #2"))
        );
        execute(&mut bus, &SysMonConfig::default()).unwrap();
        assert_eq!(bus.killed_pids, vec![25]);
        assert_eq!(bus.restarted_drivers, vec![String::from("audio")]);
        let post = collect_snapshot(&mut bus, 3, 0, String::from("Refresh #3"));
        assert!(
            post.drivers_summary
                .contains("Watchdog: 1 rec (virtio-snd-drv PID 10->15)")
        );
        assert!(bus.scenes >= 1);
        assert!(bus.closed);
    }

    #[test]
    fn sysmon_v5_theme_accent_sync_responsive_resize_and_cmd_budget() {
        use rustic_sdk::ui_kit::{AccentKind, ThemePalette};

        let mut bus = MockBus {
            ticks: 4200,
            events: vec![
                (0, "resize", "320x240"),
                (0, "resize", "1920x1080"),
                (NODE_BTN_CLOSE, "click", ""),
            ],
            killed_pids: Vec::new(),
            restarted_drivers: Vec::new(),
            driver_recoveries: 0,
            last_recovery: String::new(),
            scenes: 0,
            closed: false,
            shell_accent: None,
            ui_theme: None,
        };
        let mut snap = collect_snapshot(&mut bus, 1, 0, String::from("Ready"));
        // Graceful fallback to Dark + Copper when shell_config isn't mocked
        assert_eq!(snap.shell_theme, ShellThemeSnapshot::default());

        // Live ui.shell_config + ui.theme sync
        bus.shell_accent = Some("azure");
        bus.ui_theme = Some("light");
        let live_snap = collect_snapshot(&mut bus, 2, 0, String::from("Synced"));
        assert!(!live_snap.shell_theme.dark);
        assert_eq!(live_snap.shell_theme.accent, AccentKind::Azure);
        snap.set_shell_theme(live_snap.shell_theme);
        let light_pal = ThemePalette::for_theme(false, AccentKind::Azure);
        for (cw, ch) in [(320u64, 240u64), (580, 462), (1280, 800), (3840, 2160)] {
            let (nodes, cmds) = build_scene(&snap, cw + 2, ch + 35);
            assert_eq!(nodes[0].get("w").and_then(Value::as_u64), Some(cw));
            assert_eq!(nodes[0].get("h").and_then(Value::as_u64), Some(ch));
            assert_eq!(
                cmds[0].get("color").and_then(Value::as_u64),
                Some(u64::from(light_pal.bg_window))
            );
            assert!(
                cmds.iter()
                    .any(|c| c.get("kind").and_then(Value::as_str) == Some("icon"))
            );
            assert!(
                cmds.iter()
                    .any(|c| c.get("kind").and_then(Value::as_str) == Some("rounded_rect"))
            );
            assert!(
                cmds.len() < 160,
                "sysmon cmd count at {cw}x{ch} exceeded 160: {}",
                cmds.len()
            );
        }

        execute(&mut bus, &SysMonConfig::default()).unwrap();
        assert!(bus.closed);
    }

    #[test]
    fn sysmon_scrolls_process_list_and_rows_never_hijack_focus() {
        struct ScrollBus {
            events: Vec<(u64, &'static str, &'static str)>,
            killed_pids: Vec<u64>,
            last_nodes: Vec<Value>,
        }
        impl SysMonBus for ScrollBus {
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
                    ("ui", "open") => {
                        ok(Value::Map(vec![(String::from("window_id"), Value::U64(9))]))
                    }
                    ("ui", "set_scene") => {
                        if let Some(Value::List(nodes)) = req.arg("nodes") {
                            self.last_nodes = nodes.clone();
                        }
                        ok(Value::Null)
                    }
                    ("sys", "telemetry") => {
                        let mut procs = Vec::new();
                        for pid in 10..26u64 {
                            procs.push(Value::Map(vec![
                                (String::from("pid"), Value::U64(pid)),
                                (String::from("name"), Value::Str(format!("proc-{pid}"))),
                                (String::from("role"), Value::Str(String::from("User App"))),
                                (String::from("killable"), Value::Bool(true)),
                                (String::from("cpu_pct"), Value::U64(2)),
                            ]));
                        }
                        ok(Value::Map(vec![
                            (String::from("free_frames"), Value::U64(2000)),
                            (String::from("total_frames"), Value::U64(4000)),
                            (String::from("procs"), Value::List(procs)),
                        ]))
                    }
                    ("sys", "kill_app") => {
                        if let Some(pid) = req.arg("pid").and_then(Value::as_u64) {
                            self.killed_pids.push(pid);
                        }
                        ok(Value::Null)
                    }
                    ("ui", "poll_event") => {
                        if !self.events.is_empty() {
                            let (nid, act, arg) = self.events.remove(0);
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
            fn clock_ticks(&self) -> u64 {
                1000
            }
            fn sleep_briefly(&mut self) {}
        }

        let mut bus = ScrollBus {
            events: vec![
                (0, "scroll", "-1"),
                (0, "scroll", "-1"),
                (NODE_PROC_ROW_BASE, "click", ""), // Should select PID 12 (scrolled by 2)!
                (NODE_BTN_KILL, "click", ""),
            ],
            killed_pids: Vec::new(),
            last_nodes: Vec::new(),
        };
        let cfg = SysMonConfig {
            w: 580,
            h: 440,
            max_idle_polls: 1,
            ..SysMonConfig::default()
        };
        execute(&mut bus, &cfg).unwrap();
        assert_eq!(
            bus.killed_pids,
            vec![12],
            "scrolling down twice must map slot 0 click to PID 12"
        );
        assert!(
            bus.last_nodes
                .iter()
                .all(|n| n.get("focused").and_then(Value::as_bool) != Some(true)),
            "SysMon process rows must not declare focused: true"
        );
    }

    #[test]
    fn sysmon_v6_theme_packs_calm_rows_clip_and_text_v6() {
        use rustic_sdk::ui_kit::{AccentKind, ThemePack};

        let mut snap = TelemetrySnapshot {
            total_frames: 4000,
            free_frames: 1500,
            cpu_usage_pct: 62,
            cpu_cores: 4,
            cpu_core_pcts: vec![55, 68, 42, 83],
            uptime_ticks: 12_340,
            aslr_source: String::from("RDRAND"),
            fb_summary: String::from("Display: 1280x800 (virtio-gpu) | wins=2"),
            net_summary: String::from("Net: 10.0.2.15 (2 rules)"),
            audio_summary: String::from("Audio: VirtIO-Snd 80%"),
            vault_summary: String::from("Vault: unlocked"),
            drivers_summary: String::from("Watchdog: OK (0 rec)"),
            status_line: String::from("Selected app-1 (PID 11) — ready to end"),
            selected_pid: 11,
            refreshes: 3,
            ..TelemetrySnapshot::default()
        };
        for pid in 10..26u64 {
            snap.procs.push(ProcEntry {
                pid,
                name: format!("app-{pid}"),
                role: String::from("User App"),
                killable: pid % 2 == 1,
                cpu_pct: pid % 10,
                stack_top: 0,
                heap_base: 0,
            });
        }

        for pack in ThemePack::ALL {
            snap.set_shell_theme(ShellThemeSnapshot {
                dark: pack.is_dark(),
                theme_pack: pack,
                accent: AccentKind::Azure,
                ..ShellThemeSnapshot::default()
            });
            let expected = snap.effective_shell_theme().palette();
            let (_nodes, cmds) = build_scene(&snap, 802, 535);
            assert_eq!(
                cmds[0].get("color").and_then(Value::as_u64),
                Some(u64::from(expected.bg_window)),
                "SysMon bg_window must match ThemePack::{pack:?}"
            );
            assert!(
                cmds.iter()
                    .any(|c| c.get("kind").and_then(Value::as_str) == Some("text_v6")),
                "SysMon must emit text_v6 commands"
            );
            assert!(
                cmds.iter()
                    .any(|c| c.get("kind").and_then(Value::as_str) == Some("push_clip"))
                    && cmds
                        .iter()
                        .any(|c| c.get("kind").and_then(Value::as_str) == Some("pop_clip")),
                "SysMon process table must wrap rows in push_clip/pop_clip"
            );
            assert!(
                !cmds.iter().any(|c| {
                    c.get("kind").and_then(Value::as_str) == Some("rounded_border")
                        && c.get("color").and_then(Value::as_u64)
                            == Some(u64::from(expected.accent))
                        && c.get("h").and_then(Value::as_u64) == Some(24)
                }),
                "Selected process rows must use calm tonal fills with zero neon accent borders"
            );
            assert!(
                cmds.len() <= 2048,
                "SysMon cmds exceeded binary MAX_CMDS: {}",
                cmds.len()
            );
        }
    }
}

#[cfg(test)]
#[path = "tests_v6.rs"]
mod tests_v6;
