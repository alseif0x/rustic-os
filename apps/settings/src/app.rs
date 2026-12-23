// SPDX-License-Identifier: Apache-2.0
//! Pure `#![no_std]` RusticOS Settings GUI state machine and semantic scene renderer.
//!
//! Controls keyboard layout (`ui.keymap`), live Dark/Light theme (`ui.theme`),
//! persisted timezone (`sys.set_timezone`), VirtIO/HDA audio mixer (`audio.*`),
//! ChaCha20-Poly1305 `/vault` unlock/lock (`vfs.vault_*`), and KDF account
//! password updates (`session.set_password`) over scoped `RBus`.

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
pub const NODE_BTN_THEME_DARK: u64 = 15;
pub const NODE_BTN_THEME_LIGHT: u64 = 16;
pub const NODE_BTN_TZ_UTC: u64 = 17;
pub const NODE_BTN_TZ_MADRID: u64 = 18;
pub const NODE_BTN_TZ_NY: u64 = 19;
pub const NODE_BTN_TZ_TOKYO: u64 = 20;
pub const NODE_OLD_PASS_INPUT: u64 = 21;
pub const NODE_NEW_PASS_INPUT: u64 = 22;
pub const NODE_BTN_PASSWD: u64 = 23;

struct Palette {
    bg: u64,
    card: u64,
    border: u64,
    accent: u64,
    green: u64,
    warn: u64,
    danger: u64,
    input: u64,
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
            input: 0xFFF8_FAFC,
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
            input: 0xFF0C_121A,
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
            y: 64,
            w: 600,
            h: 468,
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
                    "win_w" => cfg.w = n.clamp(500, 1024),
                    "win_h" => cfg.h = n.clamp(440, 740),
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
    pub theme: String,
    pub timezone: String,
    pub username: String,
    pub home: String,
    pub audio_available: bool,
    pub volume: u64,
    pub tones: u64,
    pub vault_unlocked: bool,
    pub passphrase: String,
    pub old_pass: String,
    pub new_pass: String,
    pub focused_input: u64,
    pub status_line: String,
}

impl Default for SettingsState {
    fn default() -> Self {
        Self {
            keymap: String::from("us"),
            theme: String::from("dark"),
            timezone: String::from("UTC"),
            username: String::from("user"),
            home: String::from("/home/user"),
            audio_available: false,
            volume: 80,
            tones: 0,
            vault_unlocked: false,
            passphrase: String::new(),
            old_pass: String::new(),
            new_pass: String::new(),
            focused_input: NODE_VAULT_INPUT,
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
    if let Ok(resp) = bus.call(&rbus_req(
        "session",
        "status",
        "service:session",
        Vec::new(),
    )) && resp.status.is_ok()
    {
        if let Some(t) = resp.payload.get("theme").and_then(Value::as_str) {
            state.theme = String::from(t);
        }
        if let Some(tz) = resp.payload.get("timezone").and_then(Value::as_str) {
            state.timezone = String::from(tz);
        }
        if let Some(u) = resp.payload.get("user").and_then(Value::as_str) {
            state.username = String::from(u);
        }
        if let Some(h) = resp.payload.get("home").and_then(Value::as_str) {
            state.home = String::from(h);
        }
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
    let cw = w.saturating_sub(4).max(500);
    let ch = h.saturating_sub(28).max(420);
    let card_w = cw.saturating_sub(28);
    let pal = palette_for(&state.theme);

    let keymap_text = format!(
        "Keyboard: {}   |   Theme: {}",
        state.keymap.to_ascii_uppercase(),
        state.theme.to_ascii_uppercase()
    );
    let tz_text = format!("Timezone (RTC Clock): {}", state.timezone);
    let audio_text = if state.audio_available {
        format!(
            "Audio Mixer: Volume {}% | Tones played: {}",
            state.volume, state.tones
        )
    } else {
        String::from("Audio Mixer: Audio device unavailable")
    };
    let vault_text = if state.vault_unlocked {
        String::from("Encrypted Vault (/vault): UNLOCKED")
    } else {
        String::from("Encrypted Vault (/vault): LOCKED")
    };
    let acct_text = format!(
        "Account: {} ({}) — Update Shadow Password:",
        state.username, state.home
    );

    let masked_vault = if state.passphrase.is_empty() {
        String::from("(vault passphrase)")
    } else {
        "*".repeat(state.passphrase.len().min(24))
    };
    let masked_old = if state.old_pass.is_empty() {
        String::from("(current pass)")
    } else {
        "*".repeat(state.old_pass.len().min(18))
    };
    let masked_new = if state.new_pass.is_empty() {
        String::from("(new password)")
    } else {
        "*".repeat(state.new_pass.len().min(18))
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
                NODE_BTN_THEME_DARK,
                NODE_BTN_THEME_LIGHT,
                NODE_BTN_TZ_UTC,
                NODE_BTN_TZ_MADRID,
                NODE_BTN_TZ_NY,
                NODE_BTN_TZ_TOKYO,
                NODE_AUDIO_LABEL,
                NODE_BTN_VOL_DOWN,
                NODE_BTN_VOL_UP,
                NODE_BTN_TONE,
                NODE_VAULT_LABEL,
                NODE_VAULT_INPUT,
                NODE_BTN_VAULT_UNLOCK,
                NODE_BTN_VAULT_LOCK,
                NODE_OLD_PASS_INPUT,
                NODE_NEW_PASS_INPUT,
                NODE_BTN_PASSWD,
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
        // Card 1: Keyboard + Theme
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
            (22, 66, 98, 26),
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
            (128, 66, 102, 26),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_THEME_DARK,
            "button",
            "ThemeDark",
            "Dark Theme",
            "",
            false,
            (256, 66, 104, 26),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_THEME_LIGHT,
            "button",
            "ThemeLight",
            "Light Theme",
            "",
            false,
            (368, 66, 112, 26),
            &["focus", "click"],
            &[],
        ),
        // Card 2: Timezone
        node(
            NODE_BTN_TZ_UTC,
            "button",
            "TzUTC",
            "UTC",
            "",
            false,
            (22, 136, 74, 26),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_TZ_MADRID,
            "button",
            "TzMadrid",
            "Madrid (+1)",
            "",
            false,
            (104, 136, 112, 26),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_TZ_NY,
            "button",
            "TzNewYork",
            "New York (-5)",
            "",
            false,
            (224, 136, 128, 26),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_TZ_TOKYO,
            "button",
            "TzTokyo",
            "Tokyo (+9)",
            "",
            false,
            (360, 136, 108, 26),
            &["focus", "click"],
            &[],
        ),
        // Card 3: Audio
        node(
            NODE_AUDIO_LABEL,
            "label",
            "AudioLabel",
            &audio_text,
            "",
            false,
            (22, 182, card_w.saturating_sub(16), 20),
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
            (22, 206, 76, 26),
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
            (106, 206, 76, 26),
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
            (190, 206, 108, 26),
            &["focus", "click"],
            &[],
        ),
        // Card 4: Vault
        node(
            NODE_VAULT_LABEL,
            "label",
            "VaultLabel",
            &vault_text,
            "",
            false,
            (22, 252, card_w.saturating_sub(16), 20),
            &[],
            &[],
        ),
        node(
            NODE_VAULT_INPUT,
            "text_input",
            "VaultPassphrase",
            "",
            &state.passphrase,
            state.focused_input == NODE_VAULT_INPUT,
            (22, 276, card_w.saturating_sub(260).max(160), 26),
            &["focus", "set_value", "submit"],
            &[],
        ),
        node(
            NODE_BTN_VAULT_UNLOCK,
            "button",
            "UnlockVault",
            "Unlock",
            "",
            false,
            (cw.saturating_sub(246), 276, 108, 26),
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
            (cw.saturating_sub(130), 276, 106, 26),
            &["focus", "click"],
            &[],
        ),
        // Card 5: Account Password
        node(
            NODE_OLD_PASS_INPUT,
            "text_input",
            "OldPassInput",
            "",
            &state.old_pass,
            state.focused_input == NODE_OLD_PASS_INPUT,
            (22, 356, 174, 26),
            &["focus", "set_value", "submit"],
            &[],
        ),
        node(
            NODE_NEW_PASS_INPUT,
            "text_input",
            "NewPassInput",
            "",
            &state.new_pass,
            state.focused_input == NODE_NEW_PASS_INPUT,
            (204, 356, 174, 26),
            &["focus", "set_value", "submit"],
            &[],
        ),
        node(
            NODE_BTN_PASSWD,
            "button",
            "UpdatePassword",
            "Update Password",
            "",
            false,
            (386, 356, 148, 26),
            &["focus", "click"],
            &[],
        ),
        // Footer
        node(
            NODE_STATUS,
            "label",
            "Status",
            &state.status_line,
            "",
            false,
            (14, ch.saturating_sub(36), card_w.saturating_sub(100), 22),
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
            (cw.saturating_sub(102), ch.saturating_sub(40), 88, 28),
            &["focus", "click"],
            &[],
        ),
    ];

    let us_col = if state.keymap == "us" {
        pal.green
    } else {
        pal.accent
    };
    let es_col = if state.keymap == "es" {
        pal.green
    } else {
        pal.accent
    };
    let dark_col = if state.theme == "dark" {
        pal.green
    } else {
        pal.accent
    };
    let light_col = if state.theme == "light" {
        pal.green
    } else {
        pal.accent
    };
    let tz_col = |id: &str| {
        if state.timezone == id {
            pal.green
        } else {
            pal.accent
        }
    };

    let vault_in_w = card_w.saturating_sub(260).max(160);
    let footer_y = ch.saturating_sub(40);

    let cmds = vec![
        cmd_rect("fill_rect", 0, 0, cw, ch, pal.bg),
        cmd_text(14, 12, pal.text, "RusticOS Settings"),
        // Card 1: Keyboard + Theme
        cmd_rect("fill_rect", 14, 36, card_w, 64, pal.card),
        cmd_rect("border", 14, 36, card_w, 64, pal.border),
        cmd_text(22, 42, pal.text, &keymap_text),
        cmd_rect("fill_rect", 22, 66, 98, 26, us_col),
        cmd_text(32, 72, pal.btn_text, "US Layout"),
        cmd_rect("fill_rect", 128, 66, 102, 26, es_col),
        cmd_text(138, 72, pal.btn_text, "ES ISO-ES"),
        cmd_rect("fill_rect", 256, 66, 104, 26, dark_col),
        cmd_text(266, 72, pal.btn_text, "Dark Theme"),
        cmd_rect("fill_rect", 368, 66, 112, 26, light_col),
        cmd_text(378, 72, pal.btn_text, "Light Theme"),
        // Card 2: Timezone
        cmd_rect("fill_rect", 14, 108, card_w, 62, pal.card),
        cmd_rect("border", 14, 108, card_w, 62, pal.border),
        cmd_text(22, 114, pal.text, &tz_text),
        cmd_rect("fill_rect", 22, 136, 74, 26, tz_col("UTC")),
        cmd_text(44, 142, pal.btn_text, "UTC"),
        cmd_rect("fill_rect", 104, 136, 112, 26, tz_col("Europe/Madrid")),
        cmd_text(114, 142, pal.btn_text, "Madrid (+1)"),
        cmd_rect("fill_rect", 224, 136, 128, 26, tz_col("America/New_York")),
        cmd_text(234, 142, pal.btn_text, "New York (-5)"),
        cmd_rect("fill_rect", 360, 136, 108, 26, tz_col("Asia/Tokyo")),
        cmd_text(370, 142, pal.btn_text, "Tokyo (+9)"),
        // Card 3: Audio
        cmd_rect("fill_rect", 14, 176, card_w, 64, pal.card),
        cmd_rect("border", 14, 176, card_w, 64, pal.border),
        cmd_text(22, 182, pal.text, &audio_text),
        cmd_rect("fill_rect", 22, 206, 76, 26, pal.accent),
        cmd_text(40, 212, pal.btn_text, "Vol -"),
        cmd_rect("fill_rect", 106, 206, 76, 26, pal.accent),
        cmd_text(124, 212, pal.btn_text, "Vol +"),
        cmd_rect("fill_rect", 190, 206, 108, 26, pal.green),
        cmd_text(204, 212, pal.btn_text, "Test Tone"),
        // Card 4: Vault
        cmd_rect("fill_rect", 14, 246, card_w, 66, pal.card),
        cmd_rect("border", 14, 246, card_w, 66, pal.border),
        cmd_text(22, 252, pal.text, &vault_text),
        cmd_rect("fill_rect", 22, 276, vault_in_w, 26, pal.input),
        cmd_rect(
            "border",
            22,
            276,
            vault_in_w,
            26,
            if state.focused_input == NODE_VAULT_INPUT {
                pal.accent
            } else {
                pal.border
            },
        ),
        cmd_text(
            30,
            282,
            if state.passphrase.is_empty() {
                pal.muted
            } else {
                pal.text
            },
            &fit_line(&masked_vault, vault_in_w.saturating_sub(16)),
        ),
        cmd_rect("fill_rect", cw.saturating_sub(246), 276, 108, 26, pal.green),
        cmd_text(cw.saturating_sub(222), 282, pal.btn_text, "Unlock"),
        cmd_rect("fill_rect", cw.saturating_sub(130), 276, 106, 26, pal.warn),
        cmd_text(cw.saturating_sub(118), 282, pal.btn_text, "Lock Vault"),
        // Card 5: Account & Shadow Password
        cmd_rect("fill_rect", 14, 320, card_w, 72, pal.card),
        cmd_rect("border", 14, 320, card_w, 72, pal.border),
        cmd_text(
            22,
            330,
            pal.text,
            &fit_line(&acct_text, card_w.saturating_sub(16)),
        ),
        cmd_rect("fill_rect", 22, 356, 174, 26, pal.input),
        cmd_rect(
            "border",
            22,
            356,
            174,
            26,
            if state.focused_input == NODE_OLD_PASS_INPUT {
                pal.accent
            } else {
                pal.border
            },
        ),
        cmd_text(
            30,
            362,
            if state.old_pass.is_empty() {
                pal.muted
            } else {
                pal.text
            },
            &fit_line(&masked_old, 158),
        ),
        cmd_rect("fill_rect", 204, 356, 174, 26, pal.input),
        cmd_rect(
            "border",
            204,
            356,
            174,
            26,
            if state.focused_input == NODE_NEW_PASS_INPUT {
                pal.accent
            } else {
                pal.border
            },
        ),
        cmd_text(
            212,
            362,
            if state.new_pass.is_empty() {
                pal.muted
            } else {
                pal.text
            },
            &fit_line(&masked_new, 158),
        ),
        cmd_rect("fill_rect", 386, 356, 148, 26, pal.green),
        cmd_text(398, 362, pal.btn_text, "Update Password"),
        // Footer
        cmd_text(
            14,
            footer_y + 6,
            pal.muted,
            &fit_line(&state.status_line, card_w.saturating_sub(100)),
        ),
        cmd_rect(
            "fill_rect",
            cw.saturating_sub(102),
            footer_y,
            88,
            28,
            pal.danger,
        ),
        cmd_text(cw.saturating_sub(78), footer_y + 6, pal.btn_text, "Close"),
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
            }

            match (node_id, action) {
                (_, "resize") => {
                    if let Some((rw, rh)) = arg.split_once('x')
                        && let (Ok(nw), Ok(nh)) = (rw.parse::<u64>(), rh.parse::<u64>())
                    {
                        w = nw.clamp(500, 1024);
                        h = nh.clamp(440, 740);
                    }
                }
                (NODE_BTN_US, "click") => set_keymap(bus, &mut state, "us"),
                (NODE_BTN_ES, "click") => set_keymap(bus, &mut state, "es"),
                (NODE_BTN_THEME_DARK, "click") => set_theme(bus, &mut state, "dark"),
                (NODE_BTN_THEME_LIGHT, "click") => set_theme(bus, &mut state, "light"),
                (NODE_BTN_TZ_UTC, "click") => set_timezone(bus, &mut state, "UTC", "0"),
                (NODE_BTN_TZ_MADRID, "click") => {
                    set_timezone(bus, &mut state, "Europe/Madrid", "60")
                }
                (NODE_BTN_TZ_NY, "click") => {
                    set_timezone(bus, &mut state, "America/New_York", "-300")
                }
                (NODE_BTN_TZ_TOKYO, "click") => set_timezone(bus, &mut state, "Asia/Tokyo", "540"),
                (NODE_BTN_VOL_DOWN, "click") => {
                    let next = state.volume.saturating_sub(10);
                    set_volume(bus, &mut state, next);
                }
                (NODE_BTN_VOL_UP, "click") => {
                    let next = (state.volume + 10).min(100);
                    set_volume(bus, &mut state, next);
                }
                (NODE_BTN_TONE, "click") => play_test_tone(bus, &mut state),
                (NODE_VAULT_INPUT, "focus" | "click") => state.focused_input = NODE_VAULT_INPUT,
                (NODE_VAULT_INPUT, "set_value") => {
                    state.focused_input = NODE_VAULT_INPUT;
                    state.passphrase = String::from(arg);
                }
                (NODE_VAULT_INPUT, "submit") | (NODE_BTN_VAULT_UNLOCK, "click") => {
                    unlock_vault(bus, &mut state);
                }
                (NODE_BTN_VAULT_LOCK, "click") => lock_vault(bus, &mut state),
                (NODE_OLD_PASS_INPUT, "focus" | "click") => {
                    state.focused_input = NODE_OLD_PASS_INPUT
                }
                (NODE_OLD_PASS_INPUT, "set_value") => {
                    state.focused_input = NODE_OLD_PASS_INPUT;
                    state.old_pass = String::from(arg);
                }
                (NODE_OLD_PASS_INPUT, "submit") => state.focused_input = NODE_NEW_PASS_INPUT,
                (NODE_NEW_PASS_INPUT, "focus" | "click") => {
                    state.focused_input = NODE_NEW_PASS_INPUT
                }
                (NODE_NEW_PASS_INPUT, "set_value") => {
                    state.focused_input = NODE_NEW_PASS_INPUT;
                    state.new_pass = String::from(arg);
                }
                (NODE_NEW_PASS_INPUT, "submit") | (NODE_BTN_PASSWD, "click") => {
                    update_password(bus, &mut state);
                }
                _ => {}
            }
        }

        if should_close {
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

fn set_theme(bus: &mut impl SettingsBus, state: &mut SettingsState, mode: &str) {
    match bus.call(&rbus_req(
        "ui",
        "theme",
        "service:ui",
        vec![(String::from("mode"), Value::Str(String::from(mode)))],
    )) {
        Ok(resp) if resp.status.is_ok() => {
            state.theme = String::from(mode);
            state.status_line = format!("Theme switched to {} & saved", mode.to_ascii_uppercase());
        }
        _ => {
            state.status_line = String::from("Failed to switch theme");
        }
    }
}

fn set_timezone(bus: &mut impl SettingsBus, state: &mut SettingsState, tz: &str, offset_min: &str) {
    match bus.call(&rbus_req(
        "sys",
        "set_timezone",
        "service:sys",
        vec![
            (String::from("timezone"), Value::Str(String::from(tz))),
            (
                String::from("tz_offset_min"),
                Value::Str(String::from(offset_min)),
            ),
        ],
    )) {
        Ok(resp) if resp.status.is_ok() => {
            state.timezone = String::from(tz);
            state.status_line = format!("Timezone set to {tz}");
        }
        _ => {
            state.status_line = String::from("Failed to update timezone");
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

fn update_password(bus: &mut impl SettingsBus, state: &mut SettingsState) {
    if state.new_pass.is_empty() {
        state.status_line = String::from("Enter a new password first");
        return;
    }
    let mut args = vec![
        (String::from("username"), Value::Str(state.username.clone())),
        (
            String::from("new_password"),
            Value::Str(state.new_pass.clone()),
        ),
    ];
    if !state.old_pass.is_empty() {
        args.push((
            String::from("old_password"),
            Value::Str(state.old_pass.clone()),
        ));
    }
    let resp = bus.call(&rbus_req(
        "session",
        "set_password",
        "service:session",
        args,
    ));
    state.old_pass.clear();
    state.new_pass.clear();
    match resp {
        Ok(r) if r.status.is_ok() => {
            state.status_line =
                format!("Password updated for {} (/etc/shadow.cfg)", state.username);
        }
        Ok(r) => {
            let detail = r
                .payload
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or_else(|| r.status.err().map_or("denied", |e| e.as_str()));
            state.status_line = format!("Password update rejected: {detail}");
        }
        Err(_) => {
            state.status_line = String::from("Password update IPC error");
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
        theme: String,
        timezone: String,
        volume: u64,
        tones: u64,
        vault_unlocked: bool,
        passwd_updated: bool,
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
                ("ui", "theme") => {
                    if let Some(m) = req.arg("mode").and_then(Value::as_str) {
                        self.theme = String::from(m);
                    }
                    Value::Map(vec![(
                        String::from("theme"),
                        Value::Str(self.theme.clone()),
                    )])
                }
                ("session", "status") => Value::Map(vec![
                    (String::from("theme"), Value::Str(self.theme.clone())),
                    (String::from("timezone"), Value::Str(self.timezone.clone())),
                    (String::from("user"), Value::Str(String::from("joe"))),
                    (String::from("home"), Value::Str(String::from("/home/joe"))),
                ]),
                ("session", "set_password") => {
                    self.passwd_updated = true;
                    Value::Map(vec![(String::from("updated"), Value::Bool(true))])
                }
                ("sys", "set_timezone") => {
                    if let Some(tz) = req.arg("timezone").and_then(Value::as_str) {
                        self.timezone = String::from(tz);
                    }
                    Value::Map(vec![(
                        String::from("timezone"),
                        Value::Str(self.timezone.clone()),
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
    fn settings_switches_keymap_theme_timezone_audio_vault_and_password() {
        let mut bus = MockSettingsBus {
            keymap: String::from("us"),
            theme: String::from("dark"),
            timezone: String::from("UTC"),
            volume: 80,
            tones: 0,
            vault_unlocked: false,
            passwd_updated: false,
            events: vec![
                (NODE_BTN_ES, "click", ""),
                (NODE_BTN_THEME_LIGHT, "click", ""),
                (NODE_BTN_TZ_TOKYO, "click", ""),
                (NODE_BTN_VOL_UP, "click", ""),
                (NODE_BTN_TONE, "click", ""),
                (NODE_VAULT_INPUT, "set_value", "secret-pass"),
                (NODE_BTN_VAULT_UNLOCK, "click", ""),
                (NODE_OLD_PASS_INPUT, "set_value", "old123"),
                (NODE_NEW_PASS_INPUT, "set_value", "new456"),
                (NODE_BTN_PASSWD, "click", ""),
                (NODE_BTN_CLOSE, "click", ""),
            ],
            closed: false,
        };
        execute(&mut bus, &SettingsConfig::default()).unwrap();
        assert_eq!(bus.keymap, "es");
        assert_eq!(bus.theme, "light");
        assert_eq!(bus.timezone, "Asia/Tokyo");
        assert_eq!(bus.volume, 90);
        assert_eq!(bus.tones, 1);
        assert!(bus.vault_unlocked);
        assert!(bus.passwd_updated);
        assert!(bus.closed);
    }
}
