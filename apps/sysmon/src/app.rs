// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` System Monitor state machine and semantic scene renderer.
//!
//! Displays live kernel physical memory & RAM bar, Ring-3 hardware driver / GPU /
//! Network / Audio / Vault telemetry, active Ring-3 processes, and safe admin-gated
//! termination of non-protected user applications (`sys.kill_app`).

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};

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
pub const MAX_VISIBLE_PROCS: usize = 7;

struct Palette {
    bg: u64,
    card: u64,
    border: u64,
    accent: u64,
    green: u64,
    warn: u64,
    danger: u64,
    row_bg: u64,
    bar_bg: u64,
    text: u64,
    muted: u64,
    btn_text: u64,
}

fn palette_for(theme: &str) -> Palette {
    if theme == "light" {
        Palette {
            bg: 0xFFF2_F5FA,
            card: 0xFFFF_FFFF,
            border: 0xFFB8_C7DC,
            accent: 0xFF2B_6CB0,
            green: 0xFF1F_8A5B,
            warn: 0xFFA6_6A1E,
            danger: 0xFFC5_3030,
            row_bg: 0xFFF4_F7FB,
            bar_bg: 0xFFD8_E2EE,
            text: 0xFF14_2030,
            muted: 0xFF4A_607A,
            btn_text: 0xFFFF_FFFF,
        }
    } else {
        Palette {
            bg: 0xFF10_1822,
            card: 0xFF17_2331,
            border: 0xFF2D_4660,
            accent: 0xFF2E_7AD1,
            green: 0xFF25_7A4F,
            warn: 0xFFA6_6A1E,
            danger: 0xFFB8_3B4A,
            row_bg: 0xFF0C_121A,
            bar_bg: 0xFF0B_131D,
            text: 0xFFE8_F1FA,
            muted: 0xFF8F_A9C4,
            btn_text: 0xFFFF_FFFF,
        }
    }
}

fn fit_line(text: &str, max_px: u64) -> String {
    let max_chars = (max_px / 8) as usize;
    if max_chars <= 3 || text.chars().count() <= max_chars {
        return String::from(text);
    }
    let mut out: String = text.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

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
                    "win_w" => cfg.w = n.clamp(480, 1024),
                    "win_h" => cfg.h = n.clamp(380, 740),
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
    pub status_line: String,
    pub refreshes: u64,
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

pub fn collect_snapshot(
    bus: &mut impl SysMonBus,
    refreshes: u64,
    prev_selected_pid: u64,
    status_line: String,
) -> TelemetrySnapshot {
    let uptime_ticks = bus.clock_ticks();
    let mut theme = String::from("dark");
    let mut is_admin = true;
    if let Ok(r) = bus.call(&rbus_req(
        "session",
        "status",
        "service:session",
        Vec::new(),
    )) && r.status.is_ok()
    {
        if let Some(t) = r.payload.get("theme").and_then(Value::as_str) {
            theme = String::from(t);
        }
        if let Some(a) = r.payload.get("is_admin").and_then(Value::as_bool) {
            is_admin = a;
        }
    }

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
        status_line,
        refreshes,
    }
}

pub fn build_scene(snap: &TelemetrySnapshot, w: u64, h: u64) -> (Vec<Value>, Vec<Value>) {
    let cw = w.saturating_sub(4).max(476);
    let ch = h.saturating_sub(28).max(352);
    let card_w = cw.saturating_sub(28);
    let pal = palette_for(&snap.theme);
    let footer_y = ch.saturating_sub(38);

    let free_mib = (snap.free_frames * 4) / 1024;
    let total_mib = (snap.total_frames.max(snap.free_frames) * 4) / 1024;
    let used_frames = snap.total_frames.saturating_sub(snap.free_frames);
    let used_mib = total_mib.saturating_sub(free_mib);
    let used_pct = used_frames
        .saturating_mul(100)
        .checked_div(snap.total_frames)
        .unwrap_or(0)
        .min(100);
    let cpu_pct = snap.cpu_usage_pct.min(100);
    let cores = snap.cpu_cores.max(1);
    let core_display: Vec<u64> = if !snap.cpu_core_pcts.is_empty() {
        snap.cpu_core_pcts.clone()
    } else {
        vec![cpu_pct; cores.min(4) as usize]
    };
    let core_summary = if core_display.len() >= 2 {
        let mut s = String::new();
        for (i, pct) in core_display.iter().take(4).enumerate() {
            if i > 0 {
                s.push(' ');
            }
            s.push_str(&format!("C{i}:{pct}%"));
        }
        s
    } else {
        format!("CPU ({cores}c): {cpu_pct}%")
    };
    let mem_line = format!(
        "{core_summary} | RAM: {used_mib}/{total_mib}MiB ({used_pct}%) | IPC: {} | mig:{}",
        snap.ipc_channels, snap.smp_migrations
    );
    let sub_line = format!(
        "{} | {} | {}",
        snap.net_summary, snap.audio_summary, snap.vault_summary
    );
    let hdr_right = format!("Uptime: {}s | #{}", snap.uptime_ticks / 100, snap.refreshes);
    let aslr_badge = if snap.aslr_source.contains("RDRAND") {
        String::from("ASLR: ON (RDRAND)")
    } else {
        String::from("ASLR: ON (TSC)")
    };

    let visible_procs = snap.procs.len().min(MAX_VISIBLE_PROCS);
    let mut children = vec![
        NODE_HEADING,
        NODE_UPTIME,
        NODE_DESKTOP,
        NODE_NET,
        NODE_AUDIO,
        NODE_VAULT,
        NODE_BTN_REFRESH,
        NODE_BTN_KILL,
        NODE_BTN_RESTART_AUDIO,
        NODE_BTN_CLOSE,
        NODE_STATUS,
    ];
    for idx in 0..visible_procs {
        children.push(NODE_PROC_ROW_BASE + idx as u64);
    }

    let cpu_brand = rustic_sdk::cpuid::detect().brand;
    let desktop_line = if cpu_brand.is_empty() {
        snap.fb_summary.clone()
    } else {
        format!("{} | {}", snap.fb_summary, cpu_brand)
    };
    let mut nodes = vec![
        node(
            NODE_WINDOW,
            "window",
            "SystemMonitor",
            "",
            "",
            false,
            (0, 0, cw, ch),
            &[],
            &children,
        ),
        node(
            NODE_HEADING,
            "heading",
            "Title",
            "RusticOS System Monitor",
            "",
            false,
            (14, 10, 260, 22),
            &[],
            &[],
        ),
        node(
            NODE_UPTIME,
            "label",
            "Memory",
            &mem_line,
            "",
            false,
            (22, 42, card_w.saturating_sub(16), 20),
            &[],
            &[],
        ),
        node(
            NODE_DESKTOP,
            "label",
            "Desktop",
            &desktop_line,
            "",
            false,
            (22, 86, card_w.saturating_sub(16), 20),
            &[],
            &[],
        ),
        node(
            NODE_NET,
            "label",
            "Subsystems",
            &sub_line,
            "",
            false,
            (22, 108, card_w.saturating_sub(16), 20),
            &[],
            &[],
        ),
        node(
            NODE_AUDIO,
            "label",
            "Drivers",
            &snap.drivers_summary,
            "",
            false,
            (22, 130, card_w.saturating_sub(16), 20),
            &[],
            &[],
        ),
        node(
            NODE_VAULT,
            "label",
            "ProcHeader",
            &format!("Active Ring-3 Processes ({} total):", snap.procs.len()),
            "",
            false,
            (22, 168, card_w.saturating_sub(16), 20),
            &[],
            &[],
        ),
        node(
            NODE_BTN_REFRESH,
            "button",
            "Refresh",
            "Refresh",
            "",
            false,
            (14, footer_y, 76, 28),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_KILL,
            "button",
            "EndApp",
            "End App",
            "",
            false,
            (96, footer_y, 78, 28),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_RESTART_AUDIO,
            "button",
            "RestartAudio",
            "Restart Audio",
            "",
            false,
            (180, footer_y, 118, 28),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_STATUS,
            "label",
            "Status",
            &snap.status_line,
            "",
            false,
            (304, footer_y + 6, cw.saturating_sub(388), 20),
            &[],
            &[],
        ),
        node(
            NODE_BTN_CLOSE,
            "button",
            "Close",
            "Close",
            "",
            false,
            (cw.saturating_sub(78), footer_y, 64, 28),
            &["focus", "click"],
            &[],
        ),
    ];

    let bar_w = card_w.saturating_sub(16);
    let half_w = bar_w.saturating_sub(12) / 2;
    let ram_x = 22 + half_w + 12;
    let fill_w = (half_w.saturating_mul(used_pct.max(3))) / 100;
    let bar_col = if used_pct >= 80 {
        pal.danger
    } else if used_pct >= 60 {
        pal.warn
    } else {
        pal.green
    };

    let mut cmds = vec![
        cmd_rect("fill_rect", 0, 0, cw, ch, pal.bg),
        cmd_text(14, 12, pal.text, "RusticOS System Monitor"),
        cmd_rect("fill_rect", 214, 8, 152, 20, pal.green),
        cmd_text(222, 11, pal.btn_text, &fit_line(&aslr_badge, 140)),
        cmd_text(cw.saturating_sub(156), 12, pal.muted, &hdr_right),
        // Card 1: Per-Core SMP CPU Bars + Physical RAM Bar + Drivers + Subsystems
        cmd_rect("fill_rect", 14, 36, card_w, 120, pal.card),
        cmd_rect("border", 14, 36, card_w, 120, pal.border),
        cmd_text(
            22,
            42,
            pal.text,
            &fit_line(&mem_line, card_w.saturating_sub(16)),
        ),
    ];
    // Left half: Individual per-core SMP utilization bars (CPU0..CPU3)
    let visible_cores = core_display.len().clamp(1, 4) as u64;
    let core_gap = 6u64;
    let each_w = half_w.saturating_sub(core_gap.saturating_mul(visible_cores.saturating_sub(1)))
        / visible_cores;
    for (idx, &cpct) in core_display.iter().take(4).enumerate() {
        let bx = 22 + (idx as u64) * (each_w + core_gap);
        let fill = (each_w.saturating_mul(cpct.max(2))) / 100;
        let col = if cpct >= 80 {
            pal.danger
        } else if cpct >= 55 {
            pal.warn
        } else {
            pal.accent
        };
        cmds.push(cmd_rect("fill_rect", bx, 64, each_w, 14, pal.bar_bg));
        cmds.push(cmd_rect("fill_rect", bx, 64, fill.min(each_w), 14, col));
        cmds.push(cmd_rect("border", bx, 64, each_w, 14, pal.border));
    }
    cmds.extend(vec![
        // Right half: Physical RAM %
        cmd_rect("fill_rect", ram_x, 64, half_w, 14, pal.bar_bg),
        cmd_rect("fill_rect", ram_x, 64, fill_w.min(half_w), 14, bar_col),
        cmd_rect("border", ram_x, 64, half_w, 14, pal.border),
        cmd_text(
            22,
            86,
            pal.text,
            &fit_line(&desktop_line, card_w.saturating_sub(16)),
        ),
        cmd_text(
            22,
            108,
            pal.muted,
            &fit_line(&sub_line, card_w.saturating_sub(16)),
        ),
        cmd_text(
            22,
            130,
            pal.muted,
            &fit_line(&snap.drivers_summary, card_w.saturating_sub(16)),
        ),
        // Card 2: Active Ring-3 Processes
        cmd_rect("fill_rect", 14, 162, card_w, 224, pal.card),
        cmd_rect("border", 14, 162, card_w, 224, pal.border),
        cmd_text(
            22,
            168,
            pal.text,
            &format!(
                "Active Ring-3 Processes ({} total) — select a User App:",
                snap.procs.len()
            ),
        ),
    ]);

    if visible_procs == 0 {
        cmds.push(cmd_text(
            22,
            198,
            pal.muted,
            "Telemetry pending — click Refresh.",
        ));
    } else {
        for (idx, p) in snap.procs.iter().take(MAX_VISIBLE_PROCS).enumerate() {
            let row_y = 194 + (idx as u64) * 26;
            let row_id = NODE_PROC_ROW_BASE + idx as u64;
            let is_sel = p.pid == snap.selected_pid;
            let tag = if p.killable { "[User]" } else { "[Sys] " };
            let label = format!(
                "PID {:<3} {:>3}% {tag} {:<17} ({})",
                p.pid, p.cpu_pct, p.name, p.role
            );
            nodes.push(node(
                row_id,
                "button",
                &format!("ProcRow{idx}"),
                &label,
                &format!("{}", p.pid),
                false,
                (22, row_y, card_w.saturating_sub(16), 22),
                &["focus", "click"],
                &[],
            ));
            let row_bg = if is_sel { pal.accent } else { pal.row_bg };
            let row_fg = if is_sel {
                pal.btn_text
            } else if p.killable {
                pal.text
            } else {
                pal.muted
            };
            cmds.push(cmd_rect(
                "fill_rect",
                22,
                row_y,
                card_w.saturating_sub(16),
                22,
                row_bg,
            ));
            cmds.push(cmd_text(
                28,
                row_y + 4,
                row_fg,
                &fit_line(&label, card_w.saturating_sub(28)),
            ));
        }
    }

    // Footer buttons + status
    cmds.extend(vec![
        cmd_rect("fill_rect", 14, footer_y, 76, 28, pal.accent),
        cmd_text(24, footer_y + 6, pal.btn_text, "Refresh"),
        cmd_rect("fill_rect", 96, footer_y, 78, 28, pal.danger),
        cmd_text(106, footer_y + 6, pal.btn_text, "End App"),
        cmd_rect("fill_rect", 180, footer_y, 118, 28, pal.green),
        cmd_text(187, footer_y + 6, pal.btn_text, "Restart Audio"),
        cmd_text(
            304,
            footer_y + 6,
            pal.muted,
            &fit_line(&snap.status_line, cw.saturating_sub(388)),
        ),
        cmd_rect(
            "fill_rect",
            cw.saturating_sub(78),
            footer_y,
            64,
            28,
            pal.warn,
        ),
        cmd_text(cw.saturating_sub(66), footer_y + 6, pal.btn_text, "Close"),
    ]);

    (nodes, cmds)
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
                    w = nw.clamp(480, 1024);
                    h = nh.clamp(380, 740);
                }
            } else if node_id == NODE_BTN_REFRESH && action == "click" {
                refreshes += 1;
                snap = collect_snapshot(
                    bus,
                    refreshes,
                    snap.selected_pid,
                    format!("Refresh #{refreshes}"),
                );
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
                refreshes += 1;
                snap = collect_snapshot(bus, refreshes, snap.selected_pid, status);
            } else if action == "click"
                && (NODE_PROC_ROW_BASE..NODE_PROC_ROW_BASE + MAX_VISIBLE_PROCS as u64)
                    .contains(&node_id)
            {
                let idx = (node_id - NODE_PROC_ROW_BASE) as usize;
                if let Some(p) = snap.procs.get(idx) {
                    snap.selected_pid = p.pid;
                    snap.status_line = format!("Selected {} (PID {})", p.name, p.pid);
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
        .map_err(|_| "scene_failed")?;
    if resp.status.is_err() {
        return Err("scene_denied");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn node(
    id: u64,
    role: &str,
    name: &str,
    text: &str,
    value: &str,
    focused: bool,
    bounds: (u64, u64, u64, u64),
    actions: &[&str],
    children: &[u64],
) -> Value {
    Value::Map(vec![
        (String::from("id"), Value::U64(id)),
        (String::from("role"), Value::Str(String::from(role))),
        (String::from("name"), Value::Str(String::from(name))),
        (String::from("text"), Value::Str(String::from(text))),
        (String::from("value"), Value::Str(String::from(value))),
        (String::from("href"), Value::Str(String::new())),
        (String::from("focused"), Value::Bool(focused)),
        (String::from("x"), Value::U64(bounds.0)),
        (String::from("y"), Value::U64(bounds.1)),
        (String::from("w"), Value::U64(bounds.2)),
        (String::from("h"), Value::U64(bounds.3)),
        (
            String::from("actions"),
            Value::List(
                actions
                    .iter()
                    .map(|&a| Value::Str(String::from(a)))
                    .collect(),
            ),
        ),
        (
            String::from("children"),
            Value::List(children.iter().map(|&c| Value::U64(c)).collect()),
        ),
    ])
}

fn cmd_rect(kind: &str, x: u64, y: u64, w: u64, h: u64, color: u64) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from(kind))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("w"), Value::U64(w)),
        (String::from("h"), Value::U64(h)),
        (String::from("color"), Value::U64(color)),
    ])
}

fn cmd_text(x: u64, y: u64, color: u64, text: &str) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from("text"))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("color"), Value::U64(color)),
        (String::from("text"), Value::Str(String::from(text))),
    ])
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
    }

    impl SysMonBus for MockBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            let (status, payload) = match (req.service.as_str(), req.action.as_str()) {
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
}
