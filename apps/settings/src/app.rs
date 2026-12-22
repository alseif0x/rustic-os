// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` RusticOS Settings GUI state machine and semantic scene renderer.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::{CallRequest, CallResponse, RBusError, Value};

pub const NODE_WINDOW: u64 = 0;
pub const NODE_HEADING: u64 = 1;
pub const NODE_KEYMAP_LABEL: u64 = 2;
pub const NODE_BTN_US: u64 = 3;
pub const NODE_BTN_ES: u64 = 4;
pub const NODE_AUDIO_LABEL: u64 = 5;
pub const NODE_BTN_VOL_DOWN: u64 = 6;
pub const NODE_BTN_VOL_UP: u64 = 7;
pub const NODE_BTN_TONE: u64 = 8;
pub const NODE_VAULT_LABEL: u64 = 9;
pub const NODE_VAULT_INPUT: u64 = 10;
pub const NODE_BTN_VAULT_UNLOCK: u64 = 11;
pub const NODE_BTN_VAULT_LOCK: u64 = 12;
pub const NODE_STATUS: u64 = 13;
pub const NODE_BTN_CLOSE: u64 = 14;

const COLOR_BG: u64 = 0xFF10_1822;
const COLOR_CARD: u64 = 0xFF17_2331;
const COLOR_BORDER: u64 = 0xFF2D_4660;
const COLOR_ACCENT: u64 = 0xFF2E_7AD1;
const COLOR_GREEN: u64 = 0xFF25_7A4F;
const COLOR_WARN: u64 = 0xFFA6_6A1E;
const COLOR_DANGER: u64 = 0xFFB8_3B4A;
const COLOR_INPUT: u64 = 0xFF0C_121A;
const COLOR_TEXT: u64 = 0xFFE8_F1FA;
const COLOR_MUTED: u64 = 0xFF8F_A9C4;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsConfig {
    pub x: u64,
    pub y: u64,
    pub w: u64,
    pub h: u64,
    pub max_idle_polls: u64,
}

impl Default for SettingsConfig {
    fn default() -> Self {
        Self {
            x: 112,
            y: 68,
            w: 500,
            h: 390,
            max_idle_polls: 0,
        }
    }
}

impl SettingsConfig {
    pub fn parse(raw: &str) -> Self {
        let mut cfg = Self::default();
        for tok in raw.split_whitespace() {
            if let Some((k, v)) = tok.split_once('=')
                && let Ok(n) = v.parse::<u64>()
            {
                match k {
                    "win_x" => cfg.x = n,
                    "win_y" => cfg.y = n,
                    "win_w" => cfg.w = n.clamp(420, 1024),
                    "win_h" => cfg.h = n.clamp(340, 720),
                    "max_polls" => cfg.max_idle_polls = n,
                    _ => {}
                }
            }
        }
        cfg
    }
}

pub trait SettingsBus {
    fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError>;
    fn sleep_briefly(&mut self);
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsState {
    pub keymap: String,
    pub audio_available: bool,
    pub volume: u64,
    pub tones: u64,
    pub vault_unlocked: bool,
    pub passphrase: String,
    pub status_line: String,
}

impl Default for SettingsState {
    fn default() -> Self {
        Self {
            keymap: String::from("us"),
            audio_available: false,
            volume: 80,
            tones: 0,
            vault_unlocked: false,
            passphrase: String::new(),
            status_line: String::from("Ready"),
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

pub fn refresh_state(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    if let Ok(resp) = bus.call(&rbus_req("ui", "keymap", "service:ui", Vec::new()))
        && resp.status.is_ok()
        && let Some(km) = resp.payload.get("keymap").and_then(Value::as_str)
    {
        state.keymap = String::from(km);
    }
    if let Ok(resp) = bus.call(&rbus_req("audio", "info", "service:audio", Vec::new()))
        && resp.status.is_ok()
    {
        state.audio_available = true;
        state.volume = resp
            .payload
            .get("volume")
            .and_then(Value::as_u64)
            .unwrap_or(80);
        state.tones = resp
            .payload
            .get("tones")
            .and_then(Value::as_u64)
            .unwrap_or(0);
    } else {
        state.audio_available = false;
    }
    if let Ok(resp) = bus.call(&rbus_req("vfs", "vault_status", "/vault", Vec::new()))
        && resp.status.is_ok()
    {
        state.vault_unlocked = resp
            .payload
            .get("unlocked")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    }
}

pub fn build_scene(state: &SettingsState, w: u64, h: u64) -> (Vec<Value>, Vec<Value>) {
    let cw = w.saturating_sub(4);
    let ch = h.saturating_sub(28);
    let card_w = cw.saturating_sub(28);

    let keymap_text = format!("Keyboard Layout: {}", state.keymap.to_ascii_uppercase());
    let audio_text = if state.audio_available {
        format!(
            "Audio Mixer: Volume {}% | Tones played: {}",
            state.volume, state.tones
        )
    } else {
        String::from("Audio Mixer: VirtIO Sound unavailable")
    };
    let vault_text = if state.vault_unlocked {
        String::from("Encrypted Vault (/vault): UNLOCKED")
    } else {
        String::from("Encrypted Vault (/vault): LOCKED")
    };
    let masked = if state.passphrase.is_empty() {
        String::from("(enter passphrase)")
    } else {
        "*".repeat(state.passphrase.len().min(24))
    };

    let nodes = vec![
        node(
            NODE_WINDOW,
            "window",
            "Settings",
            "",
            "",
            false,
            (0, 0, cw, ch),
            &[],
            &[
                NODE_HEADING,
                NODE_KEYMAP_LABEL,
                NODE_BTN_US,
                NODE_BTN_ES,
                NODE_AUDIO_LABEL,
                NODE_BTN_VOL_DOWN,
                NODE_BTN_VOL_UP,
                NODE_BTN_TONE,
                NODE_VAULT_LABEL,
                NODE_VAULT_INPUT,
                NODE_BTN_VAULT_UNLOCK,
                NODE_BTN_VAULT_LOCK,
                NODE_STATUS,
                NODE_BTN_CLOSE,
            ],
        ),
        node(
            NODE_HEADING,
            "heading",
            "Title",
            "RusticOS Settings",
            "",
            false,
            (14, 10, card_w, 22),
            &[],
            &[],
        ),
        node(
            NODE_KEYMAP_LABEL,
            "label",
            "KeymapLabel",
            &keymap_text,
            "",
            false,
            (22, 42, card_w.saturating_sub(16), 20),
            &[],
            &[],
        ),
        node(
            NODE_BTN_US,
            "button",
            "KeymapUS",
            "US Layout",
            "",
            false,
            (22, 68, 108, 28),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_ES,
            "button",
            "KeymapES",
            "ES ISO-ES",
            "",
            false,
            (140, 68, 114, 28),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_AUDIO_LABEL,
            "label",
            "AudioLabel",
            &audio_text,
            "",
            false,
            (22, 118, card_w.saturating_sub(16), 20),
            &[],
            &[],
        ),
        node(
            NODE_BTN_VOL_DOWN,
            "button",
            "VolDown",
            "Vol -",
            "",
            false,
            (22, 144, 76, 28),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_VOL_UP,
            "button",
            "VolUp",
            "Vol +",
            "",
            false,
            (108, 144, 76, 28),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_TONE,
            "button",
            "TestTone",
            "Test Tone",
            "",
            false,
            (194, 144, 108, 28),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_VAULT_LABEL,
            "label",
            "VaultLabel",
            &vault_text,
            "",
            false,
            (22, 194, card_w.saturating_sub(16), 20),
            &[],
            &[],
        ),
        node(
            NODE_VAULT_INPUT,
            "text_input",
            "VaultPassphrase",
            "",
            &state.passphrase,
            true,
            (22, 220, card_w.saturating_sub(24), 28),
            &["focus", "set_value", "submit"],
            &[],
        ),
        node(
            NODE_BTN_VAULT_UNLOCK,
            "button",
            "UnlockVault",
            "Unlock Vault",
            "",
            false,
            (22, 256, 124, 28),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_VAULT_LOCK,
            "button",
            "LockVault",
            "Lock Vault",
            "",
            false,
            (156, 256, 112, 28),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_STATUS,
            "label",
            "Status",
            &state.status_line,
            "",
            false,
            (14, 304, card_w.saturating_sub(100), 22),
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
            (cw.saturating_sub(102), 300, 88, 28),
            &["focus", "click"],
            &[],
        ),
    ];

    let us_col = if state.keymap == "us" {
        COLOR_GREEN
    } else {
        COLOR_ACCENT
    };
    let es_col = if state.keymap == "es" {
        COLOR_GREEN
    } else {
        COLOR_ACCENT
    };

    let cmds = vec![
        cmd_rect("fill_rect", 0, 0, cw, ch, COLOR_BG),
        cmd_text(14, 12, COLOR_TEXT, "RusticOS Settings"),
        cmd_rect("fill_rect", 14, 36, card_w, 68, COLOR_CARD),
        cmd_rect("border", 14, 36, card_w, 68, COLOR_BORDER),
        cmd_text(22, 44, COLOR_TEXT, &keymap_text),
        cmd_rect("fill_rect", 22, 68, 108, 28, us_col),
        cmd_text(36, 76, COLOR_TEXT, "US Layout"),
        cmd_rect("fill_rect", 140, 68, 114, 28, es_col),
        cmd_text(154, 76, COLOR_TEXT, "ES ISO-ES"),
        cmd_rect("fill_rect", 14, 112, card_w, 68, COLOR_CARD),
        cmd_rect("border", 14, 112, card_w, 68, COLOR_BORDER),
        cmd_text(22, 120, COLOR_TEXT, &audio_text),
        cmd_rect("fill_rect", 22, 144, 76, 28, COLOR_ACCENT),
        cmd_text(40, 152, COLOR_TEXT, "Vol -"),
        cmd_rect("fill_rect", 108, 144, 76, 28, COLOR_ACCENT),
        cmd_text(126, 152, COLOR_TEXT, "Vol +"),
        cmd_rect("fill_rect", 194, 144, 108, 28, COLOR_GREEN),
        cmd_text(210, 152, COLOR_TEXT, "Test Tone"),
        cmd_rect("fill_rect", 14, 188, card_w, 104, COLOR_CARD),
        cmd_rect("border", 14, 188, card_w, 104, COLOR_BORDER),
        cmd_text(22, 196, COLOR_TEXT, &vault_text),
        cmd_rect(
            "fill_rect",
            22,
            220,
            card_w.saturating_sub(24),
            28,
            COLOR_INPUT,
        ),
        cmd_rect(
            "border",
            22,
            220,
            card_w.saturating_sub(24),
            28,
            COLOR_BORDER,
        ),
        cmd_text(30, 228, COLOR_MUTED, &masked),
        cmd_rect("fill_rect", 22, 256, 124, 28, COLOR_GREEN),
        cmd_text(34, 264, COLOR_TEXT, "Unlock Vault"),
        cmd_rect("fill_rect", 156, 256, 112, 28, COLOR_WARN),
        cmd_text(170, 264, COLOR_TEXT, "Lock Vault"),
        cmd_text(14, 308, COLOR_MUTED, &state.status_line),
        cmd_rect(
            "fill_rect",
            cw.saturating_sub(102),
            300,
            88,
            28,
            COLOR_DANGER,
        ),
        cmd_text(cw.saturating_sub(78), 308, COLOR_TEXT, "Close"),
    ];

    (nodes, cmds)
}

pub fn execute(bus: &mut impl SettingsBus, cfg: &SettingsConfig) -> Result<(), &'static str> {
    let open = bus
        .call(&rbus_req(
            "ui",
            "open",
            "service:ui",
            vec![
                (
                    String::from("title"),
                    Value::Str(String::from("RusticOS Settings")),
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
    let mut state = SettingsState::default();
    refresh_state(bus, &mut state);
    push_scene(bus, window_id, &state, w, h)?;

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
        }

        match (node_id, action) {
            (_, "resize") => {
                if let Some((rw, rh)) = arg.split_once('x')
                    && let (Ok(nw), Ok(nh)) = (rw.parse::<u64>(), rh.parse::<u64>())
                {
                    w = nw.clamp(420, 1024);
                    h = nh.clamp(340, 720);
                }
            }
            (NODE_BTN_US, "click") => {
                set_keymap(bus, &mut state, "us");
            }
            (NODE_BTN_ES, "click") => {
                set_keymap(bus, &mut state, "es");
            }
            (NODE_BTN_VOL_DOWN, "click") => {
                let next = state.volume.saturating_sub(10);
                set_volume(bus, &mut state, next);
            }
            (NODE_BTN_VOL_UP, "click") => {
                let next = (state.volume + 10).min(100);
                set_volume(bus, &mut state, next);
            }
            (NODE_BTN_TONE, "click") => {
                play_test_tone(bus, &mut state);
            }
            (NODE_VAULT_INPUT, "set_value") => {
                state.passphrase = String::from(arg);
            }
            (NODE_VAULT_INPUT, "submit") | (NODE_BTN_VAULT_UNLOCK, "click") => {
                unlock_vault(bus, &mut state);
            }
            (NODE_BTN_VAULT_LOCK, "click") => {
                lock_vault(bus, &mut state);
            }
            _ => {}
        }

        push_scene(bus, window_id, &state, w, h)?;
    }

    Ok(())
}

fn set_keymap(bus: &mut impl SettingsBus, state: &mut SettingsState, layout: &str) {
    match bus.call(&rbus_req(
        "ui",
        "keymap",
        "service:ui",
        vec![(String::from("layout"), Value::Str(String::from(layout)))],
    )) {
        Ok(resp) if resp.status.is_ok() => {
            state.keymap = String::from(layout);
            state.status_line = format!("Keymap set to {}", layout.to_ascii_uppercase());
        }
        _ => {
            state.status_line = String::from("Failed to switch keymap");
        }
    }
}

fn set_volume(bus: &mut impl SettingsBus, state: &mut SettingsState, level: u64) {
    match bus.call(&rbus_req(
        "audio",
        "volume",
        "service:audio",
        vec![(String::from("level"), Value::U64(level))],
    )) {
        Ok(resp) if resp.status.is_ok() => {
            state.audio_available = true;
            state.volume = resp
                .payload
                .get("volume")
                .and_then(Value::as_u64)
                .unwrap_or(level);
            state.status_line = format!("Volume set to {}%", state.volume);
        }
        _ => {
            state.status_line = String::from("Audio unavailable");
        }
    }
}

fn play_test_tone(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    match bus.call(&rbus_req(
        "audio",
        "tone",
        "service:audio",
        vec![
            (String::from("freq_hz"), Value::U64(440)),
            (String::from("duration_ms"), Value::U64(80)),
        ],
    )) {
        Ok(resp) if resp.status.is_ok() => {
            state.audio_available = true;
            state.tones = resp
                .payload
                .get("tones")
                .and_then(Value::as_u64)
                .unwrap_or(state.tones + 1);
            state.status_line = format!("Played 440Hz tone (total={})", state.tones);
        }
        _ => {
            state.status_line = String::from("Audio tone failed");
        }
    }
}

fn unlock_vault(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    if state.passphrase.is_empty() {
        state.status_line = String::from("Enter a passphrase first");
        return;
    }
    match bus.call(&rbus_req(
        "vfs",
        "vault_unlock",
        "/vault",
        vec![(
            String::from("passphrase"),
            Value::Str(state.passphrase.clone()),
        )],
    )) {
        Ok(resp) if resp.status.is_ok() => {
            state.vault_unlocked = true;
            state.passphrase.clear();
            state.status_line = String::from("Vault unlocked at /vault");
        }
        Ok(resp) => {
            let err = resp.status.err().map_or("failed", |e| e.as_str());
            state.status_line = format!("Vault unlock rejected: {err}");
        }
        Err(_) => {
            state.status_line = String::from("Vault unlock IPC error");
        }
    }
}

fn lock_vault(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    match bus.call(&rbus_req("vfs", "vault_lock", "/vault", Vec::new())) {
        Ok(resp) if resp.status.is_ok() => {
            state.vault_unlocked = false;
            state.status_line = String::from("Vault locked and persisted");
        }
        _ => {
            state.status_line = String::from("Vault lock failed");
        }
    }
}

fn push_scene(
    bus: &mut impl SettingsBus,
    window_id: u64,
    state: &SettingsState,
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

    struct MockSettingsBus {
        keymap: String,
        volume: u64,
        tones: u64,
        vault_unlocked: bool,
        events: Vec<(u64, &'static str, &'static str)>,
        closed: bool,
    }

    impl SettingsBus for MockSettingsBus {
        fn call(&mut self, req: &CallRequest) -> Result<CallResponse, RBusError> {
            let payload = match (req.service.as_str(), req.action.as_str()) {
                ("ui", "open") => Value::Map(vec![(String::from("window_id"), Value::U64(5))]),
                ("ui", "keymap") => {
                    if let Some(l) = req.arg("layout").and_then(Value::as_str) {
                        self.keymap = String::from(l);
                    }
                    Value::Map(vec![(
                        String::from("keymap"),
                        Value::Str(self.keymap.clone()),
                    )])
                }
                ("audio", "info") => Value::Map(vec![
                    (String::from("volume"), Value::U64(self.volume)),
                    (String::from("tones"), Value::U64(self.tones)),
                ]),
                ("audio", "volume") => {
                    if let Some(v) = req.arg("level").and_then(Value::as_u64) {
                        self.volume = v;
                    }
                    Value::Map(vec![(String::from("volume"), Value::U64(self.volume))])
                }
                ("audio", "tone") => {
                    self.tones += 1;
                    Value::Map(vec![(String::from("tones"), Value::U64(self.tones))])
                }
                ("vfs", "vault_status") => Value::Map(vec![(
                    String::from("unlocked"),
                    Value::Bool(self.vault_unlocked),
                )]),
                ("vfs", "vault_unlock") => {
                    self.vault_unlocked = true;
                    Value::Map(vec![(String::from("unlocked"), Value::Bool(true))])
                }
                ("vfs", "vault_lock") => {
                    self.vault_unlocked = false;
                    Value::Map(vec![(String::from("unlocked"), Value::Bool(false))])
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

        fn sleep_briefly(&mut self) {}
    }

    #[test]
    fn settings_switches_keymap_controls_audio_and_unlocks_vault() {
        let mut bus = MockSettingsBus {
            keymap: String::from("us"),
            volume: 80,
            tones: 0,
            vault_unlocked: false,
            events: vec![
                (NODE_BTN_ES, "click", ""),
                (NODE_BTN_VOL_UP, "click", ""),
                (NODE_BTN_TONE, "click", ""),
                (NODE_VAULT_INPUT, "set_value", "secret-pass"),
                (NODE_BTN_VAULT_UNLOCK, "click", ""),
                (NODE_BTN_CLOSE, "click", ""),
            ],
            closed: false,
        };
        execute(&mut bus, &SettingsConfig::default()).unwrap();
        assert_eq!(bus.keymap, "es");
        assert_eq!(bus.volume, 90);
        assert_eq!(bus.tones, 1);
        assert!(bus.vault_unlocked);
        assert!(bus.closed);
    }
}
