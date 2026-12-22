// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` System Monitor state machine and semantic scene renderer.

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

const COLOR_BG: u64 = 0xFF10_1822;
const COLOR_CARD: u64 = 0xFF17_2331;
const COLOR_BORDER: u64 = 0xFF2D_4660;
const COLOR_ACCENT: u64 = 0xFF2E_7AD1;
const COLOR_DANGER: u64 = 0xFFB8_3B4A;
const COLOR_TEXT: u64 = 0xFFE8_F1FA;
const COLOR_MUTED: u64 = 0xFF8F_A9C4;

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
            x: 72,
            y: 56,
            w: 480,
            h: 340,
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
                    "win_w" => cfg.w = n.clamp(360, 1024),
                    "win_h" => cfg.h = n.clamp(280, 720),
                    "max_polls" => cfg.max_idle_polls = n,
                    _ => {}
                }
            }
        }
        cfg
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TelemetrySnapshot {
    pub uptime_ticks: u64,
    pub fb_summary: String,
    pub net_summary: String,
    pub audio_summary: String,
    pub vault_summary: String,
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

pub fn collect_snapshot(bus: &mut impl SysMonBus, refreshes: u64) -> TelemetrySnapshot {
    let uptime_ticks = bus.clock_ticks();

    let fb_summary = match bus.call(&rbus_req("ui", "info", "service:ui", Vec::new())) {
        Ok(r) if r.status.is_ok() => {
            let w = r.payload.get("width").and_then(Value::as_u64).unwrap_or(0);
            let h = r.payload.get("height").and_then(Value::as_u64).unwrap_or(0);
            let wins = r
                .payload
                .get("windows")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let blits = r.payload.get("blits").and_then(Value::as_u64).unwrap_or(0);
            format!("Desktop: {w}x{h} | windows={wins} | blits={blits}")
        }
        _ => String::from("Desktop: unavailable"),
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
                .get("egress_rules")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            format!("Network: IP={ip} | egress_rules={rules}")
        }
        _ => String::from("Network: offline / unavailable"),
    };

    let audio_summary = match bus.call(&rbus_req("audio", "info", "service:audio", Vec::new())) {
        Ok(r) if r.status.is_ok() => {
            let streams = r
                .payload
                .get("streams")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let vol = r.payload.get("volume").and_then(Value::as_u64).unwrap_or(0);
            let tones = r.payload.get("tones").and_then(Value::as_u64).unwrap_or(0);
            format!("Audio: VirtIO-Snd streams={streams} | vol={vol}% | tones={tones}")
        }
        _ => String::from("Audio: no VirtIO Sound device"),
    };

    let vault_summary = match bus.call(&rbus_req("vfs", "vault_status", "/vault", Vec::new())) {
        Ok(r) if r.status.is_ok() => {
            let unlocked = r
                .payload
                .get("unlocked")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let blocks = r.payload.get("blocks").and_then(Value::as_u64).unwrap_or(0);
            if unlocked {
                format!("Vault (/vault): UNLOCKED ({blocks} x 4KiB encrypted blocks)")
            } else {
                String::from("Vault (/vault): LOCKED (ChaCha20-Poly1305)")
            }
        }
        _ => String::from("Vault (/vault): status unavailable"),
    };

    TelemetrySnapshot {
        uptime_ticks,
        fb_summary,
        net_summary,
        audio_summary,
        vault_summary,
        refreshes,
    }
}

pub fn build_scene(snap: &TelemetrySnapshot, w: u64, h: u64) -> (Vec<Value>, Vec<Value>) {
    let cw = w.saturating_sub(4);
    let ch = h.saturating_sub(28);
    let card_w = cw.saturating_sub(28);
    let uptime_text = format!(
        "Uptime: {} ticks | Refresh #{}",
        snap.uptime_ticks, snap.refreshes
    );

    let nodes = vec![
        node(
            NODE_WINDOW,
            "window",
            "SystemMonitor",
            "",
            "",
            false,
            (0, 0, cw, ch),
            &[],
            &[
                NODE_HEADING,
                NODE_UPTIME,
                NODE_DESKTOP,
                NODE_NET,
                NODE_AUDIO,
                NODE_VAULT,
                NODE_BTN_REFRESH,
                NODE_BTN_CLOSE,
            ],
        ),
        node(
            NODE_HEADING,
            "heading",
            "Title",
            "RusticOS System Monitor",
            "",
            false,
            (14, 10, card_w, 24),
            &[],
            &[],
        ),
        node(
            NODE_UPTIME,
            "label",
            "Uptime",
            &uptime_text,
            "",
            false,
            (22, 46, card_w.saturating_sub(16), 24),
            &[],
            &[],
        ),
        node(
            NODE_DESKTOP,
            "label",
            "Desktop",
            &snap.fb_summary,
            "",
            false,
            (22, 82, card_w.saturating_sub(16), 24),
            &[],
            &[],
        ),
        node(
            NODE_NET,
            "label",
            "Network",
            &snap.net_summary,
            "",
            false,
            (22, 118, card_w.saturating_sub(16), 24),
            &[],
            &[],
        ),
        node(
            NODE_AUDIO,
            "label",
            "Audio",
            &snap.audio_summary,
            "",
            false,
            (22, 154, card_w.saturating_sub(16), 24),
            &[],
            &[],
        ),
        node(
            NODE_VAULT,
            "label",
            "Vault",
            &snap.vault_summary,
            "",
            false,
            (22, 190, card_w.saturating_sub(16), 24),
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
            (14, 240, 110, 32),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_CLOSE,
            "button",
            "Close",
            "Close",
            "",
            false,
            (136, 240, 96, 32),
            &["focus", "click"],
            &[],
        ),
    ];

    let cmds = vec![
        cmd_rect("fill_rect", 0, 0, cw, ch, COLOR_BG),
        cmd_text(14, 12, COLOR_TEXT, "RusticOS System Monitor"),
        cmd_rect("fill_rect", 14, 40, card_w, 184, COLOR_CARD),
        cmd_rect("border", 14, 40, card_w, 184, COLOR_BORDER),
        cmd_text(22, 50, COLOR_TEXT, &uptime_text),
        cmd_text(22, 86, COLOR_TEXT, &snap.fb_summary),
        cmd_text(22, 122, COLOR_MUTED, &snap.net_summary),
        cmd_text(22, 158, COLOR_TEXT, &snap.audio_summary),
        cmd_text(22, 194, COLOR_TEXT, &snap.vault_summary),
        cmd_rect("fill_rect", 14, 240, 110, 32, COLOR_ACCENT),
        cmd_text(38, 249, COLOR_TEXT, "Refresh"),
        cmd_rect("fill_rect", 136, 240, 96, 32, COLOR_DANGER),
        cmd_text(162, 249, COLOR_TEXT, "Close"),
    ];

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
    let mut snap = collect_snapshot(bus, refreshes);
    push_scene(bus, window_id, &snap, w, h)?;

    let mut idle_polls = 0u64;
    loop {
        let poll = bus
            .call(&rbus_req(
                "ui",
                "poll_event",
                "service:ui",
                vec![(String::from("window_id"), Value::U64(window_id))],
            ))
            .map_err(|_| "poll_failed")?;
        if poll.status.is_err() {
            break;
        }
        let has_event = poll
            .payload
            .get("has_event")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !has_event {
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
            continue;
        }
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
            break;
        } else if action == "resize" {
            if let Some((rw, rh)) = arg.split_once('x')
                && let (Ok(nw), Ok(nh)) = (rw.parse::<u64>(), rh.parse::<u64>())
            {
                w = nw.clamp(360, 1024);
                h = nh.clamp(280, 720);
            }
            push_scene(bus, window_id, &snap, w, h)?;
        } else if node_id == NODE_BTN_REFRESH && action == "click" {
            refreshes += 1;
            snap = collect_snapshot(bus, refreshes);
            push_scene(bus, window_id, &snap, w, h)?;
        }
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
        scenes: usize,
        closed: bool,
    }

    impl SysMonBus for MockBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            let payload = match (req.service.as_str(), req.action.as_str()) {
                ("ui", "open") => Value::Map(vec![(String::from("window_id"), Value::U64(4))]),
                ("ui", "info") => Value::Map(vec![
                    (String::from("width"), Value::U64(1024)),
                    (String::from("height"), Value::U64(768)),
                    (String::from("windows"), Value::U64(2)),
                    (String::from("blits"), Value::U64(9)),
                ]),
                ("net", "info") => Value::Map(vec![
                    (String::from("ip"), Value::Str(String::from("10.0.2.15"))),
                    (String::from("egress_rules"), Value::U64(1)),
                ]),
                ("audio", "info") => Value::Map(vec![
                    (String::from("streams"), Value::U64(2)),
                    (String::from("volume"), Value::U64(80)),
                    (String::from("tones"), Value::U64(1)),
                ]),
                ("vfs", "vault_status") => Value::Map(vec![
                    (String::from("unlocked"), Value::Bool(true)),
                    (String::from("blocks"), Value::U64(94)),
                ]),
                ("ui", "set_scene") => {
                    self.scenes += 1;
                    Value::Null
                }
                ("ui", "poll_event") => {
                    if let Some((node_id, action, arg)) = self.events.first().copied() {
                        self.events.remove(0);
                        Value::Map(vec![
                            (String::from("has_event"), Value::Bool(true)),
                            (String::from("node_id"), Value::U64(node_id)),
                            (String::from("action"), Value::Str(String::from(action))),
                            (String::from("arg"), Value::Str(String::from(arg))),
                        ])
                    } else {
                        Value::Map(vec![(String::from("has_event"), Value::Bool(false))])
                    }
                }
                ("ui", "close") => {
                    self.closed = true;
                    Value::Null
                }
                _ => Value::Null,
            };
            Ok(CallResponse {
                status: Ok(()),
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
    fn sysmon_renders_telemetry_refreshes_and_closes() {
        let mut bus = MockBus {
            ticks: 120,
            events: vec![
                (NODE_BTN_REFRESH, "click", ""),
                (NODE_BTN_CLOSE, "click", ""),
            ],
            scenes: 0,
            closed: false,
        };
        execute(&mut bus, &SysMonConfig::default()).unwrap();
        assert_eq!(bus.scenes, 2);
        assert!(bus.closed);
    }
}
