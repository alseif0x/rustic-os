// SPDX-License-Identifier: Apache-2.0
//! Theme palette, shared widgets, and General tab scene renderer for RusticOS Settings.

use alloc::{format, string::String, vec, vec::Vec};
use rustic_sdk::rbus::Value;

use super::scene_tabs::{build_network_scene, build_users_scene};
use super::scene_wifi::build_wifi_scene;
use super::*;

pub(super) struct Palette {
    pub(super) bg: u64,
    pub(super) card: u64,
    pub(super) border: u64,
    pub(super) accent: u64,
    pub(super) green: u64,
    pub(super) warn: u64,
    pub(super) danger: u64,
    pub(super) input: u64,
    pub(super) text: u64,
    pub(super) muted: u64,
    pub(super) btn_text: u64,
}

pub(super) fn palette_for(theme: &str) -> Palette {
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

pub(super) fn fit_line(text: &str, max_px: u64) -> String {
    let max_chars = (max_px / 8) as usize;
    if max_chars <= 3 || text.chars().count() <= max_chars {
        return String::from(text);
    }
    let mut out: String = text.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

pub fn build_scene(state: &SettingsState, w: u64, h: u64) -> (Vec<Value>, Vec<Value>) {
    match state.active_tab {
        SettingsTab::General => build_general_scene(state, w, h),
        SettingsTab::Users => build_users_scene(state, w, h),
        SettingsTab::Network => build_network_scene(state, w, h),
        SettingsTab::Wifi => build_wifi_scene(state, w, h),
    }
}

pub(super) fn header_nodes_and_cmds(
    state: &SettingsState,
    cw: u64,
    pal: &Palette,
) -> (Vec<Value>, Vec<Value>) {
    let gen_col = if state.active_tab == SettingsTab::General {
        pal.green
    } else {
        pal.accent
    };
    let usr_col = if state.active_tab == SettingsTab::Users {
        pal.green
    } else {
        pal.accent
    };
    let net_col = if state.active_tab == SettingsTab::Network {
        pal.green
    } else {
        pal.accent
    };
    let wifi_col = if state.active_tab == SettingsTab::Wifi {
        pal.green
    } else {
        pal.accent
    };
    let switch_x = cw.saturating_sub(114);
    let wifi_x = switch_x.saturating_sub(62);
    let net_x = wifi_x.saturating_sub(76);
    let users_x = net_x.saturating_sub(62);
    let gen_x = users_x.saturating_sub(76);
    let title = fit_line("RusticOS Settings", gen_x.saturating_sub(20));
    let nodes = vec![
        node(
            NODE_HEADING,
            "heading",
            "Title",
            "RusticOS Settings",
            "",
            false,
            (14, 10, gen_x.saturating_sub(20), 22),
            &[],
            &[],
        ),
        node(
            NODE_TAB_GENERAL,
            "button",
            "TabGeneral",
            "General",
            "",
            false,
            (gen_x, 7, 70, 24),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_TAB_USERS,
            "button",
            "TabUsers",
            "Users",
            "",
            false,
            (users_x, 7, 56, 24),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_TAB_NETWORK,
            "button",
            "TabNetwork",
            "Network",
            "",
            false,
            (net_x, 7, 70, 24),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_TAB_WIFI,
            "button",
            "TabWifi",
            "Wi-Fi",
            "",
            false,
            (wifi_x, 7, 56, 24),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_SWITCH_USER,
            "button",
            "SwitchUser",
            "Switch User",
            "",
            false,
            (switch_x, 7, 100, 24),
            &["focus", "click"],
            &[],
        ),
    ];
    let cmds = vec![
        cmd_text(14, 12, pal.text, &title),
        cmd_rect("fill_rect", gen_x, 7, 70, 24, gen_col),
        cmd_text(gen_x + 7, 12, pal.btn_text, "General"),
        cmd_rect("fill_rect", users_x, 7, 56, 24, usr_col),
        cmd_text(users_x + 8, 12, pal.btn_text, "Users"),
        cmd_rect("fill_rect", net_x, 7, 70, 24, net_col),
        cmd_text(net_x + 7, 12, pal.btn_text, "Network"),
        cmd_rect("fill_rect", wifi_x, 7, 56, 24, wifi_col),
        cmd_text(wifi_x + 8, 12, pal.btn_text, "Wi-Fi"),
        cmd_rect("fill_rect", switch_x, 7, 100, 24, pal.warn),
        cmd_text(switch_x + 6, 12, pal.btn_text, "Switch User"),
    ];
    (nodes, cmds)
}

fn build_general_scene(state: &SettingsState, w: u64, h: u64) -> (Vec<Value>, Vec<Value>) {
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
    let disp_text = format!(
        "Display: {}x{} @ {}Hz ({} | VirGL: {})",
        state.display_width,
        state.display_height,
        state.display_vsync_hz,
        state.display_backend,
        if state.display_virgl { "3D" } else { "2D" }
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

    let (hdr_nodes, hdr_cmds) = header_nodes_and_cmds(state, cw, &pal);
    let mut nodes = vec![node(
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
            NODE_TAB_GENERAL,
            NODE_TAB_USERS,
            NODE_TAB_NETWORK,
            NODE_TAB_WIFI,
            NODE_BTN_SWITCH_USER,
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
            NODE_DISPLAY_LABEL,
            NODE_BTN_DISP_1024,
            NODE_BTN_DISP_1280,
            NODE_BTN_DISP_1920,
            NODE_STATUS,
            NODE_BTN_CLOSE,
        ],
    )];
    nodes.extend(hdr_nodes);
    nodes.extend(vec![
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
        // Card 6: Display Resolution & GPU
        node(
            NODE_DISPLAY_LABEL,
            "label",
            "DisplayLabel",
            &disp_text,
            "",
            false,
            (22, 404, card_w.saturating_sub(16), 20),
            &[],
            &[],
        ),
        node(
            NODE_BTN_DISP_1024,
            "button",
            "Disp1024",
            "1024x768",
            "",
            false,
            (22, 428, 104, 26),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_DISP_1280,
            "button",
            "Disp1280",
            "1280x800",
            "",
            false,
            (134, 428, 104, 26),
            &["focus", "click"],
            &[],
        ),
        node(
            NODE_BTN_DISP_1920,
            "button",
            "Disp1920",
            "1920x1080",
            "",
            false,
            (246, 428, 112, 26),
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
    ]);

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
    let disp_col = |dw: u64, dh: u64| {
        if state.display_width == dw && state.display_height == dh {
            pal.green
        } else {
            pal.accent
        }
    };

    let vault_in_w = card_w.saturating_sub(260).max(160);
    let footer_y = ch.saturating_sub(40);

    let mut cmds = vec![cmd_rect("fill_rect", 0, 0, cw, ch, pal.bg)];
    cmds.extend(hdr_cmds);
    cmds.extend(vec![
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
        // Card 6: Display Resolution & GPU
        cmd_rect("fill_rect", 14, 398, card_w, 64, pal.card),
        cmd_rect("border", 14, 398, card_w, 64, pal.border),
        cmd_text(
            22,
            404,
            pal.text,
            &fit_line(&disp_text, card_w.saturating_sub(16)),
        ),
        cmd_rect("fill_rect", 22, 428, 104, 26, disp_col(1024, 768)),
        cmd_text(36, 434, pal.btn_text, "1024x768"),
        cmd_rect("fill_rect", 134, 428, 104, 26, disp_col(1280, 800)),
        cmd_text(148, 434, pal.btn_text, "1280x800"),
        cmd_rect("fill_rect", 246, 428, 112, 26, disp_col(1920, 1080)),
        cmd_text(260, 434, pal.btn_text, "1920x1080"),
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
    ]);

    (nodes, cmds)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn node(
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

pub(super) fn cmd_rect(kind: &str, x: u64, y: u64, w: u64, h: u64, color: u64) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from(kind))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("w"), Value::U64(w)),
        (String::from("h"), Value::U64(h)),
        (String::from("color"), Value::U64(color)),
    ])
}

pub(super) fn cmd_text(x: u64, y: u64, color: u64, text: &str) -> Value {
    Value::Map(vec![
        (String::from("kind"), Value::Str(String::from("text"))),
        (String::from("x"), Value::U64(x)),
        (String::from("y"), Value::U64(y)),
        (String::from("color"), Value::U64(color)),
        (String::from("text"), Value::Str(String::from(text))),
    ])
}
